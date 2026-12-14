use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConnection, ServerConnection};
use spareroom_web::peer_tls::{identity, peer_leaf};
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
    let sender = cert("sender");
    let stranger = cert("stranger");
    let worker = thread::spawn(move || {
        let mut conn = ServerConnection::new(server).unwrap();
        assert!(peer_leaf(&conn, &sender).is_err());
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        conn.complete_io(&mut socket).unwrap();
        assert!(peer_leaf(&conn, &stranger).is_err());
        assert!(peer_leaf(&conn, &sender).is_ok());
    });
    let mut socket = TcpStream::connect(addr)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut conn =
        ClientConnection::new(client, ServerName::try_from("receiver.test").unwrap()).unwrap();
    conn.complete_io(&mut socket)?;
    peer_leaf(&conn, &cert("receiver"))?;
    worker.join().unwrap();
    Ok(())
}
