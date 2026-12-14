//! Bounded verified ciphertext reads. Authorization happens at the peer boundary.
use crate::{Kind, ObjectId, Store, verify_stream};
use spareroom_protocol::envelope::MAX_ENVELOPE;
use std::{fs::File, io};

impl Store {
    /// Return the same bytes that were checked, never a path to reopen.
    /// The single-object bound also applies to metadata and signed heads.
    pub fn read_verified(&self, kind: Kind, id: ObjectId, size: u64) -> io::Result<Vec<u8>> {
        if !(1..=MAX_ENVELOPE as u64).contains(&size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "object size out of bounds",
            ));
        }
        let mut result = Vec::with_capacity(size as usize);
        verify_stream(
            File::open(self.object_path(kind, id))?,
            size,
            id,
            &mut result,
        )?;
        Ok(result)
    }
}
