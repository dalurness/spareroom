//! Periodic local reconciliation under the worker's exclusive receiver lock.
//! A cursor is expendable. Only staging and committed unlink intents can remove files.
use crate::{
    Kind, ObjectId, inventory,
    receiver::{ReceiveError, Receiver, object},
    volume::Volume,
};
use rusqlite::params;
use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
use std::{
    ffi::OsStr,
    fs::{self, File, ReadDir},
    io,
    os::fd::AsRawFd,
};

#[derive(Default)]
pub struct Sweep {
    high_row: Option<i64>,
    row: i64,
    shard_number: u16,
    shard: Option<(File, ReadDir)>,
}

#[derive(Default, Debug)]
pub struct Totals {
    pub verified: u64,
    pub pending: u64,
    pub missing: u64,
    pub corrupt: u64,
    pub orphans: u64,
    pub removed_staging: u64,
    pub removed_released: u64,
    pub unexpected: u64,
}

fn open_regular(volume: &Volume, shard: &File, name: &OsStr) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file = File::from(openat(shard, name, flags, Mode::empty())?);
    volume.check_file(&file)?;
    Ok(file)
}

fn inspect_bytes(file: File, id: ObjectId, bytes: u64) -> io::Result<()> {
    if bytes > spareroom_protocol::envelope::MAX_ENVELOPE as u64 || file.metadata()?.len() != bytes
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected object size",
        ));
    }
    crate::verify_stream(file, bytes, id, io::sink())
}

fn staging(name: &str) -> bool {
    // tempfile v3's default private shard filename. Evidence is in another tree.
    name.strip_prefix(".tmp").is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
    })
}

impl Receiver {
    /// Inspect at most `budget` journal rows, directory entries or shard positions.
    /// Pass the same cursor and totals until true, then start the next sweep with defaults.
    /// Caller owns all volume writers. Replaying an interrupted pass is safe.
    pub fn reconcile_step(
        &mut self,
        volume: &Volume,
        sweep: &mut Sweep,
        totals: &mut Totals,
        budget: usize,
    ) -> Result<bool, ReceiveError> {
        volume.check()?;
        if budget == 0 {
            return Err(io::Error::other("empty reconciliation budget").into());
        }
        let high = match sweep.high_row {
            Some(value) => value,
            None => {
                let value =
                    self.db
                        .query_row("SELECT coalesce(max(rowid),0) FROM transfers", [], |r| {
                            r.get(0)
                        })?;
                sweep.high_row = Some(value);
                value
            }
        };
        for _ in 0..budget {
            if sweep.row < high {
                let mut stmt = self.db.prepare_cached(
                    "SELECT transfer,generation,claim,receipt,rowid,
                     EXISTS(SELECT 1 FROM released WHERE released.transfer=transfers.transfer),
                     EXISTS(SELECT 1 FROM pending_unlink_v1 WHERE pending_unlink_v1.transfer=transfers.transfer)
                     FROM transfers WHERE rowid>?1 AND rowid<=?2 ORDER BY rowid LIMIT 1",
                )?;
                let mut rows = stmt.query(params![sweep.row, high])?;
                if let Some(row) = rows.next()? {
                    if !row.get::<_, bool>(5)? {
                        let (claim, signed) = self.audit_row(row)?;
                        let (kind, id) = object(claim);
                        let name = id.hex();
                        let checked = volume
                            .shard(&self.store.root, kind, &name[..2])
                            .and_then(|shard| open_regular(volume, &shard, name.as_ref()))
                            .and_then(|file| inspect_bytes(file, id, claim.bytes));
                        match checked {
                            Ok(()) if signed => totals.verified += 1,
                            Ok(()) => totals.pending += 1,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => totals.missing += 1,
                            Err(e) if crate::object_corruption(&e) => totals.corrupt += 1,
                            Err(e) => return Err(e.into()),
                        }
                    } else if row.get::<_, bool>(6)? {
                        let (claim, signed) = self.audit_row(row)?;
                        if !signed {
                            return Err(ReceiveError::JournalMismatch);
                        }
                        let active: bool = self.db.query_row(
                            "SELECT EXISTS(SELECT 1 FROM transfers WHERE substr(claim,66,33)=?1
                             AND transfer NOT IN (SELECT transfer FROM released))",
                            [&claim.claim_bytes()[65..98]],
                            |r| r.get(0),
                        )?;
                        if !active {
                            let (kind, id) = object(claim);
                            let name = id.hex();
                            let shard = volume.shard(&self.store.root, kind, &name[..2])?;
                            match open_regular(volume, &shard, name.as_ref()) {
                                Ok(file) => match inspect_bytes(file, id, claim.bytes) {
                                    Ok(()) => {
                                        unlinkat(&shard, name.as_str(), AtFlags::empty())
                                            .map_err(io::Error::from)?;
                                        totals.removed_released += 1;
                                    }
                                    // Retain mismatches for the reverse pass to report.
                                    Err(e) if crate::object_corruption(&e) => {}
                                    Err(e) => return Err(e.into()),
                                },
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                                Err(e) => return Err(e.into()),
                            }
                            shard.sync_all()?;
                        }
                        self.db.execute(
                            "DELETE FROM pending_unlink_v1 WHERE transfer=?1",
                            [&claim.transfer],
                        )?;
                    }
                    sweep.row = row.get(4)?;
                } else {
                    sweep.row = high;
                }
                continue;
            }
            if sweep.shard_number == 512 {
                return Ok(true);
            }
            let kind = if sweep.shard_number < 256 {
                Kind::Chunk
            } else {
                Kind::Metadata
            };
            let prefix = format!("{:02x}", sweep.shard_number % 256);
            if let Some((shard, entries)) = &mut sweep.shard {
                if let Some(entry) = entries.next().transpose()? {
                    let filename = entry.file_name();
                    let name = filename.to_str().unwrap_or("");
                    let file = match open_regular(volume, shard, &filename) {
                        Ok(file) => file,
                        // A committed release can unlink a buffered directory entry between ticks.
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e.into()),
                    };
                    if staging(name) {
                        unlinkat(&*shard, &filename, AtFlags::empty()).map_err(io::Error::from)?;
                        shard.sync_all()?;
                        totals.removed_staging += 1;
                    } else if let Some(id) = inventory::parse(name, &prefix) {
                        let mut key = [0; 33];
                        key[0] = match kind {
                            Kind::Chunk => 1,
                            Kind::Metadata => 2,
                        };
                        key[1..].copy_from_slice(&id.0);
                        let claimed: bool = self.db.query_row(
                            "SELECT EXISTS(SELECT 1 FROM transfers WHERE substr(claim,66,33)=?1
                             AND NOT EXISTS(SELECT 1 FROM released WHERE released.transfer=transfers.transfer))",
                            [&key], |r| r.get(0))?;
                        if !claimed {
                            totals.orphans += 1;
                            let len = file.metadata()?.len();
                            if let Err(e) = inspect_bytes(file, id, len) {
                                if !crate::object_corruption(&e) {
                                    return Err(e.into());
                                }
                                totals.corrupt += 1;
                            }
                        }
                    } else {
                        totals.unexpected += 1;
                    }
                } else {
                    sweep.shard = None;
                    sweep.shard_number += 1;
                }
            } else {
                match volume.shard(&self.store.root, kind, &prefix) {
                    Ok(shard) => {
                        let entries = fs::read_dir(format!("/proc/self/fd/{}", shard.as_raw_fd()))?;
                        sweep.shard = Some((shard, entries));
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => sweep.shard_number += 1,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        volume.check()?;
        Ok(sweep.row == high && sweep.shard_number == 512)
    }
}
