use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConnection, ServerConnection};
use spareroom_protocol::{
    device_proof,
    envelope::{Context, seal},
    head::{Dependency, Head, Scope},
    membership::Membership,
    pairing::Device,
    receipt::{ObjectKind, Receipt, SigningKey},
    registry::Registry,
};
use spareroom_storage::{
    Store,
    admission::{Admission, Usage},
    receiver::Receiver,
};
use spareroom_web::download::Grant;
use spareroom_web::peer_tls::{identity, peer_leaf};
use spareroom_web::recovery_catalog::{Credential, RecoveryRecord, durable::DurableCatalog};
use spareroom_web::recovery_gate::{Gateway, ReadRequest, ReadSession, ReadView, Replica};
use spareroom_web::recovery_sync;
use spareroom_web::transfer::{Allocation, Worker};
use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    path::PathBuf,
    thread,
    time::Duration,
};

#[test]
#[ignore = "run tests/peer_tls.sh to generate ephemeral credentials"]
fn mutual_tls_and_pin_mismatch() -> io::Result<()> {
    let root = PathBuf::from(std::env::var_os("SPAREROOM_TLS_FIXTURE").unwrap());
    let cert = |name: &str| fs::read(root.join(format!("{name}.der"))).unwrap();
    let config = |name: &str| {
        identity(
            CertificateDer::from(cert("ca")),
            vec![CertificateDer::from(cert(name))],
            PrivatePkcs8KeyDer::from(fs::read(root.join(format!("{name}.pk8"))).unwrap()).into(),
        )
        .unwrap()
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (_, server) = config("receiver");
    let (client, _) = config("sender");
    let (unpaired, _) = config("stranger");
    let sender = cert("sender");
    let stranger = cert("stranger");
    let mut registry =
        Registry::new(Membership::initialize([1; 16], [2; 16], "owner", [3; 32]).unwrap());
    let enroll = |r: &mut Registry, id: u8, der: &[u8]| {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = SigningKey::from_bytes(&seed);
        let device = Device {
            id: [id; 16],
            key: key.verifying_key().to_bytes(),
        };
        let c = r.issue([2; 16], true, device, [id; 32], 1).unwrap();
        let proof = device_proof::sign(&c, der, &key).unwrap();
        r.approve([2; 16], true, c, 2, der, &proof).unwrap();
        key
    };
    let sender_key = enroll(&mut registry, 4, &sender);
    let worker_key = enroll(&mut registry, 5, &cert("receiver"));
    let obj = seal(
        Context {
            cluster: [1; 16],
            owner: [2; 16],
            source: [4; 16],
            kind: ObjectKind::Chunk,
        },
        b"synthetic transfer",
    )
    .unwrap();
    let claim = Receipt {
        cluster: [1; 16],
        worker: [5; 16],
        transfer: [6; 16],
        kind: ObjectKind::Chunk,
        digest: obj.id,
        bytes: obj.bytes.len() as u64,
        zone_revision: 1,
        allocation_generation: 7,
    };
    let grant = std::sync::Arc::new(Allocation {
        sender_owner: [2; 16],
        sender: [4; 16],
        worker_owner: [2; 16],
        claim,
        expires: 100,
    });
    let registry = std::sync::Arc::new(registry);
    let worker_verify = worker_key.verifying_key();
    let download_grant = Grant {
        cluster: claim.cluster,
        requester_owner: [2; 16],
        requester: [4; 16],
        worker_owner: [2; 16],
        worker: claim.worker,
        object: Dependency {
            id: claim.digest,
            kind: claim.kind,
            bytes: claim.bytes,
        },
        expires: 100,
    };
    let sync_scope = recovery_sync::Scope {
        cluster: [1; 16],
        account: [2; 16],
        requester: recovery_sync::Peer {
            owner: [2; 16],
            device: [4; 16],
        },
        replica: recovery_sync::Peer {
            owner: [2; 16],
            device: [5; 16],
        },
        expires: 100,
    };
    let catalog_authority = SigningKey::from_bytes(&[91; 32]);
    let public = catalog_authority.verifying_key();
    let active = RecoveryRecord {
        cluster: sync_scope.cluster,
        account: sync_scope.account,
        revision: 1,
        login: "synthetic".into(),
        credential: Some(Credential {
            public: sender_key.verifying_key(),
            sealed_bundle: vec![1, 2, 3],
        }),
    };
    let revoked = RecoveryRecord {
        credential: None,
        revision: 2,
        ..active.clone()
    }
    .sign(&catalog_authority)
    .unwrap();
    let active = active.sign(&catalog_authority).unwrap();
    let inbound = grant.clone();
    let read_grant = download_grant;
    let members = registry.clone();
    let export = sync_scope.clone();
    let worker = thread::spawn(move || {
        let mut conn = ServerConnection::new(server.clone()).unwrap();
        assert!(peer_leaf(&conn, &sender).is_err());
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        conn.complete_io(&mut socket).unwrap();
        assert!(peer_leaf(&conn, &stranger).is_err());
        assert!(peer_leaf(&conn, &sender).is_ok());
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage");
        let state = dir.path().join("state");
        fs::create_dir(&storage).unwrap();
        fs::create_dir(&state).unwrap();
        let receiver = Receiver::open(
            Store::open(&storage).unwrap(),
            &state,
            claim.cluster,
            claim.worker,
            worker_key,
        )
        .unwrap();
        let worker = Worker {
            receiver: &receiver,
            admission: &Admission::new(65536),
            overhead: 4096,
            zone_revision: 1,
        };
        worker
            .receive(
                rustls::StreamOwned::new(conn, socket),
                &members,
                &inbound,
                3,
                || {
                    Ok(Usage {
                        occupied: 0,
                        temporary: 0,
                        capacity: 65536,
                        free: 65536,
                    })
                },
            )
            .unwrap();
        let receipt = receiver.resume(claim).unwrap();
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut conn = ServerConnection::new(server.clone()).unwrap();
        conn.complete_io(&mut socket).unwrap();
        read_grant
            .serve(
                rustls::StreamOwned::new(conn, socket),
                &members,
                &Store::open(storage).unwrap(),
                3,
            )
            .unwrap();
        let mut replica =
            DurableCatalog::initialize(&state.join("recovery.sqlite"), export.cluster, public)
                .unwrap();
        replica.ingest(vec![revoked]).unwrap();
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut conn = ServerConnection::new(server.clone()).unwrap();
        conn.complete_io(&mut socket).unwrap();
        export
            .serve(
                rustls::StreamOwned::new(conn, socket),
                &members,
                &replica,
                3,
            )
            .unwrap();
        // A CA-valid but unpaired certificate is denied before an export.
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut conn = ServerConnection::new(server).unwrap();
        conn.complete_io(&mut socket).unwrap();
        let rejection = export
            .serve(
                rustls::StreamOwned::new(conn, socket),
                &members,
                &replica,
                3,
            )
            .unwrap_err();
        assert_eq!(rejection.kind(), io::ErrorKind::PermissionDenied);
        receipt
    });
    let mut socket = TcpStream::connect(addr)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut conn = ClientConnection::new(
        client.clone(),
        ServerName::try_from("receiver.test").unwrap(),
    )
    .unwrap();
    conn.complete_io(&mut socket)?;
    peer_leaf(&conn, &cert("receiver"))?;
    let receipt = grant.send(
        rustls::StreamOwned::new(conn, socket),
        &registry,
        3,
        obj.bytes.as_slice(),
    )?;
    let scope = Scope {
        cluster: claim.cluster,
        account: [2; 16],
        source: [4; 16],
    };
    let root = Dependency {
        id: [9; 32],
        kind: ObjectKind::Metadata,
        bytes: 128,
    };
    let object = Dependency {
        id: claim.digest,
        kind: claim.kind,
        bytes: claim.bytes,
    };
    let device_key = sender_key;
    let candidate = Head::next(scope, None, root.id, [root, object]).unwrap();
    let verified = Head::verify(
        &candidate.sign(&device_key),
        scope,
        &device_key.verifying_key(),
        [root, object],
    )
    .unwrap();
    let read_view = ReadView::from_published(verified, [root, object]).unwrap();
    let gateway = Gateway {
        owner: [2; 16],
        device: [4; 16],
    };
    let grants = read_view
        .resolve(
            gateway,
            ReadSession {
                cluster: scope.cluster,
                account: scope.account,
                gateway,
                expires: 100,
            },
            ReadRequest {
                id: object.id,
                kind: object.kind,
            },
            3,
            [Replica {
                scope,
                allocation: claim,
                worker_owner: [2; 16],
                worker_key: &worker_verify,
                signed_receipt: &receipt,
                current_zone_revision: 1,
                servable: true,
                valid_until: 100,
            }],
        )
        .unwrap();
    assert_eq!(grants.len(), 1);
    let mut socket = TcpStream::connect(addr)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut conn = ClientConnection::new(
        client.clone(),
        ServerName::try_from("receiver.test").unwrap(),
    )
    .unwrap();
    conn.complete_io(&mut socket)?;
    assert_eq!(
        grants[0].fetch(rustls::StreamOwned::new(conn, socket), &registry, 3)?,
        obj.bytes,
    );
    let local = tempfile::tempdir()?;
    let mut stale = DurableCatalog::initialize(
        &local.path().join("gateway.sqlite"),
        sync_scope.cluster,
        public,
    )
    .unwrap();
    stale.ingest(vec![active.clone()]).unwrap();
    assert_eq!(stale.current_key(sync_scope.account).unwrap().revision, 1);
    let mut socket = TcpStream::connect(addr)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut conn =
        ClientConnection::new(client, ServerName::try_from("receiver.test").unwrap()).unwrap();
    conn.complete_io(&mut socket)?;
    let newer = sync_scope
        .fetch(rustls::StreamOwned::new(conn, socket), &registry, 3)?
        .unwrap();
    recovery_sync::reconcile(
        &mut stale,
        sync_scope.account,
        [Some(newer), Some(active), None],
    )
    .unwrap();
    assert!(stale.current_key(sync_scope.account).is_none());
    let mut socket = TcpStream::connect(addr)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut conn =
        ClientConnection::new(unpaired, ServerName::try_from("receiver.test").unwrap()).unwrap();
    conn.complete_io(&mut socket)?;
    assert_eq!(receipt, worker.join().unwrap());
    Ok(())
}
