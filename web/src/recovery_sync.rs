//! Pull one signed account record over an enrolled peer session. This is a
//! replica transport, not a consensus protocol or proof of freshness.
use crate::{
    peer_tls,
    recovery_catalog::{
        MAX_RECORD_FRAME, SignedRecord,
        durable::{DurableCatalog, Error as CacheError},
    },
};
use rustls::{ClientConnection, CommonState, ServerConnection, StreamOwned};
use spareroom_protocol::registry::Registry;
use std::{
    io::{self, Read, Write},
    net::TcpStream,
};

type Id = [u8; 16];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Peer {
    pub owner: Id,
    pub device: Id,
}

/// Trusted local policy for this one export. Never construct this scope from
/// an unapproved wire request. Only recovery replicas may exchange bundles.
#[derive(Clone)]
pub struct Scope {
    pub cluster: Id,
    pub account: Id,
    pub replica: Peer,
    pub requester: Peer,
    pub expires: u64,
}

impl Scope {
    fn authorize(
        &self,
        connection: &CommonState,
        registry: &Registry,
        peer: Peer,
        now: u64,
    ) -> io::Result<()> {
        if now >= self.expires
            || self.requester.device == self.replica.device
            || self.account == [0; 16]
        {
            return Err(denied());
        }
        registry
            .authorize(
                self.cluster,
                peer.owner,
                peer.device,
                peer_tls::authenticated_leaf(connection)?,
            )
            .ok_or_else(denied)?;
        Ok(())
    }

    /// Bounds allocations and checks requested scope, but does not yet trust
    /// the returned record. Combine successful peers' records in one catalog
    /// ingestion so pinned-signature, rollback and fork checks run together.
    /// A missing record never overrides a cached tombstone or implies freshness.
    pub fn fetch(
        &self,
        mut connection: StreamOwned<ClientConnection, TcpStream>,
        registry: &Registry,
        now: u64,
    ) -> io::Result<Option<SignedRecord>> {
        self.authorize(&connection.conn, registry, self.replica, now)?;
        fetch(&mut connection, self)
    }

    /// Caller supplies a registered mutual TLS connection with bounded
    /// deadlines, and selects this exact export using trusted replica policy.
    pub fn serve(
        &self,
        mut connection: StreamOwned<ServerConnection, TcpStream>,
        registry: &Registry,
        catalog: &DurableCatalog,
        now: u64,
    ) -> io::Result<()> {
        self.authorize(&connection.conn, registry, self.requester, now)?;
        if catalog.cluster() != self.cluster {
            return Err(denied());
        }
        serve(&mut connection, self, || {
            catalog
                .replica_record(self.account)
                .map_err(|_| io::Error::other("recovery catalog unavailable"))
        })
    }

    fn request(&self) -> [u8; 36] {
        let mut request = [0; 36];
        request[..4].copy_from_slice(b"SRR1");
        request[4..20].copy_from_slice(&self.cluster);
        request[20..].copy_from_slice(&self.account);
        request
    }
}

/// Reconcile one trusted account's results from at most three selected
/// replicas. Verify each independently so a malicious relay cannot suppress a
/// valid revocation by including a forged record in the same refresh. A signed
/// conflict is never filtered out. No result here proves quorum freshness.
pub fn reconcile(
    catalog: &mut DurableCatalog,
    account: Id,
    candidates: [Option<SignedRecord>; 3],
) -> Result<(), CacheError> {
    let verified = candidates
        .into_iter()
        .flatten()
        .filter(|signed| signed.record.account == account && catalog.recognizes(signed))
        .collect();
    catalog.ingest(verified)
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid recovery replica frame")
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "recovery replica denied")
}

fn fetch(stream: &mut (impl Read + Write), scope: &Scope) -> io::Result<Option<SignedRecord>> {
    stream.write_all(&scope.request())?;
    stream.flush()?;
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header) as usize;
    if size == 0 {
        return Ok(None);
    }
    if size > MAX_RECORD_FRAME {
        return Err(invalid());
    }
    let mut frame = vec![0; size];
    stream.read_exact(&mut frame)?;
    let signed = SignedRecord::decode(&frame).map_err(|_| invalid())?;
    if signed.record.cluster != scope.cluster || signed.record.account != scope.account {
        return Err(invalid());
    }
    Ok(Some(signed))
}

fn serve(
    stream: &mut (impl Read + Write),
    scope: &Scope,
    load: impl FnOnce() -> io::Result<Option<SignedRecord>>,
) -> io::Result<()> {
    let mut request = [0; 36];
    stream.read_exact(&mut request)?;
    if request != scope.request() {
        return Err(denied());
    }
    if let Some(signed) = load()? {
        if signed.record.cluster != scope.cluster || signed.record.account != scope.account {
            return Err(invalid());
        }
        let frame = signed.encode().map_err(|_| invalid())?;
        stream.write_all(&(frame.len() as u32).to_be_bytes())?;
        stream.write_all(&frame)?;
    } else {
        stream.write_all(&[0; 4])?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_catalog::RecoveryRecord;
    use spareroom_protocol::receipt::SigningKey;
    use std::io::Cursor;

    fn scope() -> Scope {
        Scope {
            cluster: [1; 16],
            account: [2; 16],
            requester: Peer {
                owner: [3; 16],
                device: [4; 16],
            },
            replica: Peer {
                owner: [5; 16],
                device: [6; 16],
            },
            expires: 10,
        }
    }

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

    #[test]
    fn out_of_scope_requests_do_not_load_or_disclose_records() {
        let scope = scope();
        let mut request = scope.request();
        request[20] ^= 1;
        let mut stream = Stream {
            input: Cursor::new(request.to_vec()),
            output: vec![],
        };
        let error = serve(&mut stream, &scope, || panic!("must not load")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(stream.output.is_empty());
    }

    #[test]
    fn client_distinguishes_absence_from_bad_or_oversized_frames() {
        let scope = scope();
        let mut stream = Stream {
            input: Cursor::new(vec![0; 4]),
            output: Vec::new(),
        };
        assert!(fetch(&mut stream, &scope).unwrap().is_none());
        stream.input = Cursor::new(((MAX_RECORD_FRAME + 1) as u32).to_be_bytes().to_vec());
        assert_eq!(
            fetch(&mut stream, &scope).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        stream.input = Cursor::new(vec![0, 0, 0, 4, 1]);
        assert_eq!(
            fetch(&mut stream, &scope).err().unwrap().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn valid_revocation_is_applied_despite_a_forged_candidate() {
        let scope = scope();
        let key = SigningKey::from_bytes(&[10; 32]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.sqlite");
        let mut catalog =
            DurableCatalog::initialize(&path, scope.cluster, key.verifying_key()).unwrap();
        let active = RecoveryRecord {
            cluster: scope.cluster,
            account: scope.account,
            revision: 1,
            login: "demo".into(),
            credential: Some(crate::recovery_catalog::Credential {
                public: SigningKey::from_bytes(&[12; 32]).verifying_key(),
                sealed_bundle: vec![42],
            }),
        };
        let signed_active = active.clone().sign(&key).unwrap();
        catalog.ingest(vec![signed_active.clone()]).unwrap();
        let revoked = RecoveryRecord {
            credential: None,
            revision: 2,
            ..active.clone()
        }
        .sign(&key)
        .unwrap();
        let forged = RecoveryRecord {
            revision: 3,
            ..active
        }
        .sign(&SigningKey::from_bytes(&[13; 32]))
        .unwrap();
        reconcile(
            &mut catalog,
            scope.account,
            [Some(forged), Some(signed_active), Some(revoked)],
        )
        .unwrap();
        assert!(catalog.current_key(scope.account).is_none());
    }

    #[test]
    fn transfers_a_tombstone_but_rejects_a_signed_substitution() {
        let scope = scope();
        let tombstone = RecoveryRecord {
            cluster: scope.cluster,
            account: scope.account,
            revision: 2,
            login: "demo".into(),
            credential: None,
        };
        let key = SigningKey::from_bytes(&[10; 32]);
        let signed = tombstone.clone().sign(&key).unwrap();
        let mut server = Stream {
            input: Cursor::new(scope.request().to_vec()),
            output: vec![],
        };
        serve(&mut server, &scope, || Ok(Some(signed))).unwrap();
        let mut client = Stream {
            input: Cursor::new(server.output),
            output: vec![],
        };
        assert_eq!(
            fetch(&mut client, &scope).unwrap().unwrap().record,
            tombstone
        );
        let other = Scope {
            account: [11; 16],
            ..scope
        };
        client.input.set_position(0);
        assert_eq!(
            fetch(&mut client, &other).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
