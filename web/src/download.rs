//! Internal peer downloads. No listener is installed by this module.
//! Resolve an exact grant from trusted local state, not from a request frame.
use crate::peer_tls;
use rustls::{ClientConnection, CommonState, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use spareroom_protocol::{
    envelope::MAX_ENVELOPE, head::Dependency, receipt::ObjectKind, registry::Registry,
};
use spareroom_storage::{Kind, ObjectId, Store};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
};

type Id = [u8; 16];

pub struct Grant {
    pub cluster: Id,
    pub requester_owner: Id,
    pub requester: Id,
    pub worker_owner: Id,
    pub worker: Id,
    pub object: Dependency,
    pub expires: u64,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid peer download")
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "peer read denied")
}

impl Grant {
    fn authorize(
        &self,
        conn: &CommonState,
        registry: &Registry,
        owner: Id,
        peer: Id,
        now: u64,
    ) -> io::Result<()> {
        if now >= self.expires || self.requester == self.worker {
            return Err(denied());
        }
        let leaf = peer_tls::authenticated_leaf(conn)?;
        registry
            .authorize(self.cluster, owner, peer, leaf)
            .ok_or_else(denied)?;
        Ok(())
    }

    /// The caller establishes mutual TLS and configures socket deadlines first.
    /// A digest failure is retryable only against another authorized grant.
    pub fn fetch(
        &self,
        mut connection: StreamOwned<ClientConnection, TcpStream>,
        registry: &Registry,
        now: u64,
    ) -> io::Result<Vec<u8>> {
        self.authorize(
            &connection.conn,
            registry,
            self.worker_owner,
            self.worker,
            now,
        )?;
        fetch(&mut connection, self.object)
    }

    /// This worker must have a current allocation for the exact object.
    /// Separate policy must authorize the requester to read that allocation.
    pub fn serve(
        &self,
        mut connection: StreamOwned<ServerConnection, TcpStream>,
        registry: &Registry,
        store: &Store,
        now: u64,
    ) -> io::Result<()> {
        self.authorize(
            &connection.conn,
            registry,
            self.requester_owner,
            self.requester,
            now,
        )?;
        serve(&mut connection, self.object, || {
            let kind = match self.object.kind {
                ObjectKind::Chunk => Kind::Chunk,
                ObjectKind::Metadata => Kind::Metadata,
            };
            store.read_verified(
                kind,
                ObjectId::from_digest(self.object.id),
                self.object.bytes,
            )
        })
    }
}

fn request(object: Dependency) -> io::Result<[u8; 45]> {
    if !(1..=MAX_ENVELOPE as u64).contains(&object.bytes) {
        return Err(invalid());
    }
    let mut bytes = [0; 45];
    bytes[..4].copy_from_slice(b"SRD1");
    bytes[4] = object.kind as u8;
    bytes[5..37].copy_from_slice(&object.id);
    bytes[37..].copy_from_slice(&object.bytes.to_be_bytes());
    Ok(bytes)
}

fn fetch(stream: &mut (impl Read + Write), object: Dependency) -> io::Result<Vec<u8>> {
    stream.write_all(&request(object)?)?;
    stream.flush()?;
    let mut status = [0];
    stream.read_exact(&mut status)?;
    if status != [1] {
        return Err(invalid());
    }
    let mut body = vec![0; object.bytes as usize];
    stream.read_exact(&mut body)?;
    let digest: [u8; 32] = Sha256::digest(&body).into();
    if digest != object.id {
        return Err(invalid());
    }
    Ok(body)
}

fn serve(
    stream: &mut (impl Read + Write),
    object: Dependency,
    load: impl FnOnce() -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let expected = request(object)?;
    let mut incoming = [0; 45];
    stream.read_exact(&mut incoming)?;
    if incoming != expected {
        return Err(denied());
    }
    // Verify before writing a success byte. The loader returns checked bytes.
    let body = load()?;
    if body.len() as u64 != object.bytes {
        return Err(invalid());
    }
    stream.write_all(&[1])?;
    stream.write_all(&body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[derive(Default)]
    struct Stream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Stream {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for Stream {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.output.write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    const BODY: &[u8] = b"synthetic storage";
    fn dependency() -> Dependency {
        Dependency {
            kind: ObjectKind::Chunk,
            id: Sha256::digest(BODY).into(),
            bytes: BODY.len() as u64,
        }
    }

    #[test]
    fn wrong_identifier_or_kind_never_reads_the_store() {
        let object = dependency();
        for offset in [0, 4, 5, 44] {
            let mut input = request(object).unwrap();
            input[offset] ^= 1;
            let mut stream = Stream {
                input: Cursor::new(input.to_vec()),
                ..Default::default()
            };
            assert_eq!(
                serve(&mut stream, object, || panic!("unauthorized read"))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(stream.output.is_empty());
        }
    }

    #[test]
    fn short_or_corrupt_replies_never_return_bytes() {
        let object = dependency();
        for response in [vec![1], [vec![1], vec![0; BODY.len()]].concat()] {
            let mut stream = Stream {
                input: Cursor::new(response),
                ..Default::default()
            };
            assert!(fetch(&mut stream, object).is_err());
        }
        let mut stream = Stream {
            input: Cursor::new([&[1], BODY].concat()),
            ..Default::default()
        };
        assert_eq!(fetch(&mut stream, object).unwrap(), BODY);
        assert_eq!(stream.output, request(object).unwrap());
    }

    #[test]
    fn oversized_requests_and_corrupt_local_objects_fail_before_reply() {
        let object = dependency();
        let mut stream = Stream::default();
        assert!(
            fetch(
                &mut stream,
                Dependency {
                    bytes: MAX_ENVELOPE as u64 + 1,
                    ..object
                }
            )
            .is_err()
        );
        assert!(stream.output.is_empty());
        stream.input = Cursor::new(request(object).unwrap().to_vec());
        assert!(serve(&mut stream, object, || Err(invalid())).is_err());
        assert!(stream.output.is_empty());
    }
}
