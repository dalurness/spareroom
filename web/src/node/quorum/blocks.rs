//! The mutable tail stays in raft_log. Each immutable block preserves all
//! indices and terms so lagging voters still use ordinary AppendEntries.
use super::*;
use miniz_oxide::{deflate::compress_to_vec_zlib, inflate::decompress_to_vec_zlib_with_limit};
use raft::{GetEntriesContext, RaftState, Storage, StorageError, eraftpb::Snapshot};
const COUNT: u64 = 64;
const LIMIT: usize = 8 * 1024 * 1024;

pub(super) fn schema(db: &Connection) -> io::Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS raft_blocks_v1(last_idx INTEGER PRIMARY KEY, payload BLOB NOT NULL,digest BLOB NOT NULL) STRICT;").map_err(io::Error::other)
}
pub(super) fn boundary(db: &Connection) -> io::Result<u64> {
    db.query_row(
        "SELECT coalesce(max(last_idx),0) FROM raft_blocks_v1",
        [],
        |r| r.get::<_, i64>(0).map(|idx| idx as u64),
    )
    .map_err(io::Error::other)
}
pub(super) fn last(db: &Connection) -> io::Result<u64> {
    let end: u64 = db
        .query_row("SELECT coalesce(max(idx),0) FROM raft_log", [], |r| {
            r.get::<_, i64>(0).map(|idx| idx as u64)
        })
        .map_err(io::Error::other)?;
    Ok(end.max(boundary(db)?))
}
fn block(db: &Connection, end: u64) -> io::Result<Vec<Entry>> {
    let (payload, digest): (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT payload,digest FROM raft_blocks_v1 WHERE last_idx=?1",
            [end as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(io::Error::other)?;
    if Sha256::digest(&payload)[..] != digest {
        return Err(invalid());
    }
    let raw = decompress_to_vec_zlib_with_limit(&payload, LIMIT).map_err(|_| invalid())?;
    let entries = Message::parse_from_bytes(&raw)
        .map_err(io::Error::other)?
        .take_entries()
        .into_vec();
    if entries.len() != COUNT as usize
        || entries
            .iter()
            .enumerate()
            .any(|(i, e)| e.index != end - COUNT + 1 + i as u64)
    {
        return Err(invalid());
    }
    Ok(entries)
}
pub(super) fn read(db: &Connection, mut low: u64, high: u64, max: u64) -> io::Result<Vec<Entry>> {
    let through = boundary(db)?;
    let mut output = vec![];
    let mut size = 0u64;
    while low < high {
        let end = low.div_ceil(COUNT) * COUNT;
        let mut batch = if low <= through {
            block(db, end)?
        } else {
            let mut query = db
                .prepare_cached(
                    "SELECT idx,entry FROM raft_log WHERE idx>=?1 AND idx<?2 ORDER BY idx",
                )
                .map_err(io::Error::other)?;
            let mut rows = query
                .query(params![low as i64, high.min(end + 1) as i64])
                .map_err(io::Error::other)?;
            let mut entries = vec![];
            while let Some(row) = rows.next().map_err(io::Error::other)? {
                let idx = row.get::<_, i64>(0).map_err(io::Error::other)? as u64;
                let wire: Vec<u8> = row.get(1).map_err(io::Error::other)?;
                let entry = Entry::parse_from_bytes(&wire).map_err(io::Error::other)?;
                if entry.index != idx {
                    return Err(invalid());
                }
                entries.push(entry);
            }
            entries
        };
        let before = low;
        for entry in batch
            .drain(..)
            .filter(|e| e.index >= before && e.index < high)
        {
            if entry.index != low {
                return Err(invalid());
            }
            size += u64::from(entry.compute_size());
            if !output.is_empty() && size > max {
                return Ok(output);
            }
            output.push(entry);
            low += 1;
        }
        if low != high.min(end + 1) {
            return Err(invalid());
        }
    }
    Ok(output)
}
pub(super) fn compact(db: &mut Connection, commit: u64) -> io::Result<()> {
    schema(db)?;
    let mut low = boundary(db)? + 1;
    while low + COUNT - 1 <= commit {
        let end = low + COUNT - 1;
        let mut message = Message::default();
        message.set_entries(read(db, low, end + 1, u64::MAX)?.into());
        let bytes = message.write_to_bytes().map_err(io::Error::other)?;
        // Never write a block which cannot be read back.
        if bytes.len() > LIMIT {
            return Err(invalid());
        }
        let payload = compress_to_vec_zlib(&bytes, 3);
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let tx = db.transaction().map_err(io::Error::other)?;
        tx.execute(
            "INSERT INTO raft_blocks_v1 VALUES(?1,?2,?3)",
            params![end as i64, payload, digest],
        )
        .map_err(io::Error::other)?;
        if tx
            .execute("DELETE FROM raft_log WHERE idx<=?1", [end as i64])
            .map_err(io::Error::other)?
            != COUNT as usize
        {
            return Err(invalid());
        }
        tx.commit().map_err(io::Error::other)?;
        low = end + 1;
    }
    Ok(())
}
// Called inside the epoch transaction. Unpack only the partial boundary
// block, then remove all later blocks and ordinary rows.
pub(super) fn truncate(db: &Connection, idx: u64) -> io::Result<()> {
    if idx < boundary(db)? && !idx.is_multiple_of(COUNT) {
        for entry in block(db, idx.div_ceil(COUNT) * COUNT)?
            .into_iter()
            .take_while(|e| e.index <= idx)
        {
            db.execute(
                "INSERT INTO raft_log VALUES(?1,?2)",
                params![
                    entry.index as i64,
                    entry.write_to_bytes().map_err(io::Error::other)?
                ],
            )
            .map_err(io::Error::other)?;
        }
    }
    db.execute("DELETE FROM raft_blocks_v1 WHERE last_idx>?1", [idx as i64])
        .map_err(io::Error::other)?;
    db.execute("DELETE FROM raft_log WHERE idx>?1", [idx as i64])
        .map_err(io::Error::other)?;
    Ok(())
}
pub(super) struct Store {
    pub db: Connection,
    pub state: RaftState,
}
impl Store {
    pub fn save(&mut self, entries: &[Entry], hard: Option<&HardState>) -> io::Result<()> {
        if entries
            .first()
            .is_some_and(|e| e.index <= self.state.hard_state.commit)
        {
            return Err(invalid());
        }
        persist(&mut self.db, entries, hard)?;
        if let Some(h) = hard {
            if h.commit / COUNT > self.state.hard_state.commit / COUNT {
                compact(&mut self.db, h.commit)?;
            }
            self.state.hard_state = h.clone();
        }
        Ok(())
    }
}
fn failure(error: io::Error) -> raft::Error {
    StorageError::Other(Box::new(error)).into()
}
impl Storage for Store {
    fn initial_state(&self) -> raft::Result<RaftState> {
        Ok(self.state.clone())
    }
    fn entries(
        &self,
        low: u64,
        high: u64,
        max: impl Into<Option<u64>>,
        _: GetEntriesContext,
    ) -> raft::Result<Vec<Entry>> {
        read(&self.db, low, high, max.into().unwrap_or(u64::MAX)).map_err(failure)
    }
    fn term(&self, idx: u64) -> raft::Result<u64> {
        if idx == 0 {
            return Ok(0);
        }
        if idx > self.last_index()? {
            return Err(StorageError::Unavailable.into());
        }
        Ok(read(&self.db, idx, idx + 1, 0).map_err(failure)?[0].term)
    }
    fn first_index(&self) -> raft::Result<u64> {
        Ok(1)
    }
    fn last_index(&self) -> raft::Result<u64> {
        last(&self.db).map_err(failure)
    }
    fn snapshot(&self, _: u64, _: u64) -> raft::Result<Snapshot> {
        Err(StorageError::SnapshotTemporarilyUnavailable.into())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compacted_prefix_survives_restart_and_rollback() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = Connection::open(file.path()).unwrap();
        db.execute_batch("CREATE TABLE raft_log(idx INTEGER PRIMARY KEY,entry BLOB NOT NULL) STRICT; CREATE TABLE raft_state(id INTEGER PRIMARY KEY,hard BLOB); INSERT INTO raft_state VALUES (1,x'');").unwrap();
        let entries: Vec<Entry> = (1..=130)
            .map(|index| Entry {
                index,
                term: 1,
                data: if index == 64 {
                    Default::default()
                } else {
                    format!("record-{index}-{:?}", Sha256::digest(index.to_be_bytes()))
                        .into_bytes()
                        .into()
                },
                ..Default::default()
            })
            .collect();
        let hard = HardState {
            term: 1,
            commit: 129,
            ..Default::default()
        };
        persist(&mut db, &entries, Some(&hard)).unwrap();
        let size = |query: &str| db.query_row(query, [], |r| r.get::<_, i64>(0)).unwrap();
        let before = size("SELECT sum(length(entry)) FROM raft_log WHERE idx<=128");
        db.execute_batch("CREATE TRIGGER power_loss BEFORE DELETE ON raft_log WHEN old.idx=80 BEGIN SELECT RAISE(ABORT, 'interrupted'); END;").unwrap();
        assert!(compact(&mut db, hard.commit).is_err());
        assert_eq!(boundary(&db).unwrap(), 64);
        drop(db);
        let mut db = Connection::open(file.path()).unwrap();
        db.execute_batch("DROP TRIGGER power_loss").unwrap();
        assert_eq!(read(&db, 1, 131, u64::MAX).unwrap(), entries);
        compact(&mut db, hard.commit).unwrap();
        let after = db
            .query_row(
                "SELECT sum(length(payload)+length(digest)) FROM raft_blocks_v1",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        eprintln!("synthetic prefix payload {before} -> {after}");
        assert!(after < before);
        assert_eq!(boundary(&db).unwrap(), 128);
        drop(db);

        let mut db = Connection::open(file.path()).unwrap();
        assert_eq!(read(&db, 1, 131, u64::MAX).unwrap(), entries);
        assert_eq!(read(&db, 64, 131, 0).unwrap(), entries[63..64]);
        let expected: Vec<String> = entries[..129]
            .iter()
            .filter(|e| !e.data.is_empty())
            .map(|e| String::from_utf8(e.data.to_vec()).unwrap())
            .collect();
        assert_eq!(export(&db, &hard, 130).unwrap(), expected);
        let mut hs = hard;
        activate_epoch(&mut db, 1, &mut hs, 130, Some(75)).unwrap();
        assert_eq!(boundary(&db).unwrap(), 64);
        assert_eq!(last(&db).unwrap(), 75);
        assert_eq!(read(&db, 1, 76, u64::MAX).unwrap(), entries[..75]);
        assert_eq!((hs.commit, hs.term), (75, 2));
        assert_eq!(export(&db, &hs, 75).unwrap(), expected[..74]);
        db.execute_batch("UPDATE raft_blocks_v1 SET payload=x'01'")
            .unwrap();
        assert!(export(&db, &hs, 75).is_err());
    }

    #[test]
    fn leader_replays_compacted_commits_and_publishes_more() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE raft_log(idx INTEGER PRIMARY KEY,entry BLOB NOT NULL) STRICT; CREATE TABLE raft_state(id INTEGER PRIMARY KEY,hard BLOB); INSERT INTO raft_state VALUES (1,x'');").unwrap();
        schema(&db).unwrap();
        let mut store = Store {
            db,
            state: RaftState::new(HardState::default(), (vec![1], vec![]).into()),
        };
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        for round in 1..=2 {
            let mut raft = RawNode::new(
                &Config {
                    id: 1,
                    max_committed_size_per_ready: 120,
                    ..Default::default()
                },
                store,
                &logger,
            )
            .unwrap();
            raft.campaign().unwrap();
            let mut applied = vec![];
            for i in 1..=70 {
                while raft.has_ready() {
                    let mut ready = raft.ready();
                    raft.mut_store().save(ready.entries(), ready.hs()).unwrap();
                    applied.extend(ready.take_committed_entries());
                    let mut light = raft.advance(ready);
                    if let Some(commit) = light.commit_index() {
                        let mut hard = raft.store().state.hard_state.clone();
                        hard.commit = commit;
                        raft.mut_store().save(&[], Some(&hard)).unwrap();
                    }
                    applied.extend(light.take_committed_entries());
                    raft.advance_apply();
                }
                if i < 70 {
                    raft.propose(vec![], vec![i; 32]).unwrap();
                }
            }
            assert_eq!(applied.len(), round * 70);
            assert!(
                applied
                    .iter()
                    .enumerate()
                    .all(|(i, e)| e.index == i as u64 + 1)
            );
            assert_eq!(boundary(&raft.store().db).unwrap(), round as u64 * 64);
            store = raft.raft.r.raft_log.store;
        }
    }
}
