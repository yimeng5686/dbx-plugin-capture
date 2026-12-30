//! TLS engine: server-side terminator with dynamic leaf certificates plus a
//! client-side connector trusting public roots.

use std::sync::Arc;

use rustls::server::ServerConfig;
use rustls::ClientConfig;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::certs::CertAuthority;

pub struct TlsEngine {
    authority: Arc<CertAuthority>,
    server_config: Arc<ServerConfig>,
    client_config: Arc<ClientConfig>,
}

impl TlsEngine {
    /// Builds both sides. `authority` must outlive all acceptor activity.
    /// `extra_root_pems` (PEM strings) are added to the upstream trust store on
    /// top of the public roots — used to trust self-hosted test servers.
    pub fn new(authority: Arc<CertAuthority>, extra_root_pems: &[&str]) -> Result<Self, String> {
        let mut server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(authority.cert_resolver());
        // MVP serves HTTP/1.1 inside tunnels; h2 is negotiated in a later phase.
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_config = Arc::new(server_config);

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for pem in extra_root_pems {
            for cert in rustls_pemfile::certs(&mut pem.as_bytes()) {
                let cert = cert.map_err(|e| format!("invalid root cert: {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("cannot add root cert: {e}"))?;
            }
        }
        let client_config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client_config = Arc::new(client_config);

        Ok(Self { authority, server_config, client_config })
    }

    /// ALPN protocols offered to tunnel clients.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.server_config.alpn_protocols
    }

    pub fn authority(&self) -> &Arc<CertAuthority> {
        &self.authority
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::clone(&self.server_config))
    }

    pub fn connector(&self) -> TlsConnector {
        TlsConnector::from(Arc::clone(&self.client_config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::CertAuthority;

    #[test]
    fn builds_engine_with_dynamic_and_fixed_roots() {
        let dir = std::env::temp_dir().join(format!("dbx-capture-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let authority = Arc::new(CertAuthority::load_or_create(&dir).expect("authority"));
        let engine = TlsEngine::new(Arc::clone(&authority), &[]).expect("engine");
        // ALPN must steer clients to HTTP/1.1 for the MVP.
        assert_eq!(engine.alpn_protocols(), &[b"http/1.1".to_vec()]);
        assert!(engine.authority.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
