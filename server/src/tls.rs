//! TLS termination for the primary Axum listener.
#[cfg(test)]
pub(crate) mod tests;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use axum::serve::Listener;
use ring::digest::{digest, SHA256};
use tokio::{net::{TcpListener, TcpStream}, task::JoinSet, time::timeout};
use tokio_rustls::{rustls::{pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer}, ServerConfig},
    server::TlsStream, TlsAcceptor};

pub(crate) fn provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    // Match ureq's existing ring backend on both cross-compilation targets.
    #[expect(deprecated, reason = "rustls 0.23.49 marks ring as lacking post-quantum algorithms")]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    provider
}

pub struct Identity {
    pub pin: String,
    acceptor: TlsAcceptor,
}

pub fn load(cert: &str, key: &str, http: &str) -> Result<Option<Identity>, String> {
    if cert.is_empty() && key.is_empty() && http.is_empty() {
        return Ok(None);
    }
    if cert.is_empty() || key.is_empty() {
        return Err("Pro HTTPS nastavte AO_TLS_CERT i AO_TLS_KEY. AO_LISTEN_HTTP vyžaduje zapnuté HTTPS.".into());
    }
    let cert_error = |e| format!("Nelze načíst certifikát AO_TLS_CERT ({cert}): {e}");
    let chain = CertificateDer::pem_file_iter(cert).map_err(cert_error)?
        .collect::<Result<Vec<_>, _>>().map_err(cert_error)?;
    let leaf = chain.first().ok_or("AO_TLS_CERT neobsahuje certifikát PEM.")?;
    let pin = digest(&SHA256, leaf.as_ref()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let private = PrivateKeyDer::from_pem_file(key)
        .map_err(|_| format!("Nelze načíst privátní klíč AO_TLS_KEY ({key}). Zkontrolujte oprávnění a formát PEM."))?;
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions().map_err(|e| format!("Nelze nastavit TLS: {e}"))?
        .with_no_client_auth().with_single_cert(chain, private)
        .map_err(|e| format!("Neplatný certifikát AO_TLS_CERT nebo neodpovídající klíč AO_TLS_KEY: {e}"))?;
    Ok(Some(Identity { pin, acceptor: TlsAcceptor::from(Arc::new(config)) }))
}

type Connection = (TlsStream<TcpStream>, SocketAddr);

pub struct Https {
    socket: TcpListener,
    acceptor: TlsAcceptor,
    pending: JoinSet<Option<Connection>>,
}

impl Https {
    pub fn new(socket: TcpListener, identity: Identity) -> Self {
        Self { socket, acceptor: identity.acceptor, pending: JoinSet::new() }
    }
}

impl Listener for Https {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    fn local_addr(&self) -> io::Result<SocketAddr> { self.socket.local_addr() }

    async fn accept(&mut self) -> Connection {
        // Bound slow handshakes without blocking other clients or the HTTP listener.
        loop {
            tokio::select! {
                result = self.pending.join_next(), if !self.pending.is_empty() => {
                    if let Some(Ok(Some(connection))) = result { return connection; }
                }
                (stream, addr) = Listener::accept(&mut self.socket), if self.pending.len() < 128 => {
                    let acceptor = self.acceptor.clone();
                    self.pending.spawn(async move {
                        let tls = timeout(Duration::from_secs(10), acceptor.accept(stream)).await.ok()?.ok()?;
                        Some((tls, addr))
                    });
                }
            }
        }
    }
}
