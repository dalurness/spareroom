//! Only for connections built with this cluster's private trust store.
//! Compare the enrolled certificate on every operation. Membership, device
//! revocation and object-specific permissions are additional required checks.
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, CommonState, RootCertStore, ServerConfig};
use std::{io, sync::Arc};

const PROTOCOL: &[u8] = b"spareroom-peer/1";

pub fn identity(
    ca: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    identities([ca], chain, key)
}

pub fn identities(
    cas: impl IntoIterator<Item = CertificateDer<'static>>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    #[allow(
        deprecated,
        reason = "The prototype explicitly uses ring for private TLS 1.3; this provider does not offer PQ groups."
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for ca in cas {
        roots.add(ca).map_err(io::Error::other)?;
    }
    let roots = Arc::new(roots);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .map_err(io::Error::other)?;
    let versions = &[&rustls::version::TLS13];
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain.clone(), key.clone_key())
        .map_err(io::Error::other)?;
    client.alpn_protocols = vec![PROTOCOL.to_vec()];
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(io::Error::other)?;
    server.alpn_protocols = vec![PROTOCOL.to_vec()];
    server.send_tls13_tickets = 0;
    Ok((Arc::new(client), Arc::new(server)))
}

pub(crate) fn authenticated_leaf(connection: &CommonState) -> io::Result<&[u8]> {
    if !connection.is_handshaking()
        && connection.alpn_protocol() == Some(PROTOCOL)
        && let Some(leaf) = connection
            .peer_certificates()
            .and_then(|certs| certs.first())
    {
        return Ok(leaf.as_ref());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "missing authenticated peer",
    ))
}

/// The pin must come from the committed pairing, never the remote request.
pub fn peer_leaf(connection: &CommonState, expected: &[u8]) -> io::Result<()> {
    if !expected.is_empty() && authenticated_leaf(connection)? == expected {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unrecognized peer",
    ))
}
