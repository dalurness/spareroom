//! One authorized transfer per connection after mutual TLS. Resolve the
//! allocation from trusted local state and set socket deadlines first.
use crate::{peer_tls, wire};
use rustls::{ClientConnection, CommonState, ServerConnection, StreamOwned};
use spareroom_protocol::{
    receipt::{RECEIPT_LEN, Receipt, VerifyingKey},
    registry::Registry,
};
use spareroom_storage::{
    admission::{Admission, Usage},
    receiver::Receiver,
};
use std::{
    io::{self, Read},
    net::TcpStream,
};
type Id = [u8; 16];
pub struct Allocation {
    pub sender_owner: Id,
    pub sender: Id,
    pub worker_owner: Id,
    pub claim: Receipt,
    pub expires: u64,
}
fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "transfer denied")
}
impl Allocation {
    fn authorize(
        &self,
        conn: &CommonState,
        registry: &Registry,
        owner: Id,
        peer: Id,
        now: u64,
    ) -> io::Result<VerifyingKey> {
        if now >= self.expires || self.sender == self.claim.worker {
            return Err(denied());
        }
        let leaf = peer_tls::authenticated_leaf(conn)?;
        let device = registry
            .authorize(self.claim.cluster, owner, peer, leaf)
            .ok_or_else(denied)?;
        VerifyingKey::from_bytes(&device.key).map_err(|_| denied())
    }
    pub fn send(
        &self,
        mut connection: StreamOwned<ClientConnection, TcpStream>,
        registry: &Registry,
        now: u64,
        source: impl Read,
    ) -> io::Result<[u8; RECEIPT_LEN]> {
        let claim = self.claim;
        let key = self.authorize(
            &connection.conn,
            registry,
            self.worker_owner,
            claim.worker,
            now,
        )?;
        let signed = wire::send(&mut connection, &claim.claim_bytes(), claim.bytes, source)?;
        let verified =
            Receipt::verify(&signed, claim.cluster, claim.worker, &key).map_err(|_| denied())?;
        if verified != claim {
            return Err(denied());
        }
        Ok(signed)
    }
}
pub struct Worker<'a> {
    pub receiver: &'a Receiver,
    pub admission: &'a Admission,
    pub overhead: u64,
    pub zone_revision: u64,
}
impl Worker<'_> {
    pub fn receive(
        &self,
        mut connection: StreamOwned<ServerConnection, TcpStream>,
        registry: &Registry,
        grant: &Allocation,
        now: u64,
        sample: impl FnOnce() -> io::Result<Usage>,
    ) -> io::Result<()> {
        let claim = grant.claim;
        if claim.zone_revision != self.zone_revision {
            return Err(denied());
        }
        grant.authorize(
            &connection.conn,
            registry,
            grant.sender_owner,
            grant.sender,
            now,
        )?;
        wire::accept(&mut connection, &claim.claim_bytes(), claim.bytes, |body| {
            self.receiver
                .receive_admitted(claim, body, self.admission, self.overhead, sample)
                .map_err(io::Error::other)
        })
    }
}
