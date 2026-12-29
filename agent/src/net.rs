//! Connections to the server (WP-13).
//!
//! - `http://` works as before; `ao-agent status` warns that it is unencrypted.
//! - `https://` without a pin: rustls with the public CA roots bundled in ureq.
//! - `https://` with `ServerCertSha256`: only the certificate with exactly that
//!   SHA-256 (of its DER encoding) is accepted. No certificate authority, name
//!   or validity period counts, so a self-signed server certificate works and a
//!   certificate from any CA, even a trusted one, is refused. The handshake
//!   signature is still verified, so the peer must hold the certificate's key.
//!   The check runs in the handshake, before the token or the station key leave
//!   the station.
//!
//! TLS comes from rustls with the *ring* provider, re-exported by ureq's `tls`
//! feature; the server already uses the same crates.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use proto::station::{ct_eq, from_hex, hex, sha256, short};
use ureq::rustls;
use ureq::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use ureq::rustls::crypto::CryptoProvider;
use ureq::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use ureq::rustls::{DigitallySignedStruct, SignatureScheme};

use crate::config::Config;

/// Start of the error text when the certificate does not match; `status` looks for it.
pub const PIN_MISMATCH: &str = "otisk certifikátu serveru nesouhlasí";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Plain,
    PublicCa,
    Pinned,
}

pub fn mode(cfg: &Config) -> Mode {
    if !cfg.server.trim().to_ascii_lowercase().starts_with("https://") {
        Mode::Plain
    } else if cfg.pin.is_empty() {
        Mode::PublicCa
    } else {
        Mode::Pinned
    }
}

/// One line for `ao-agent status`.
pub fn describe(cfg: &Config) -> String {
    match mode(cfg) {
        Mode::Plain => "NEŠIFROVANÉ SPOJENÍ (http://), token a klíč stanice lze v síti odposlechnout".into(),
        Mode::PublicCa => "TLS, certifikát ověřen podle veřejných certifikačních autorit (bez otisku)".into(),
        Mode::Pinned => format!("TLS s ověřením otisku certifikátu {}", short(&cfg.pin)),
    }
}

/// Accepts exactly one certificate, by SHA-256 of its DER encoding.
#[derive(Debug)]
pub struct Pinned {
    pin: [u8; 32],
    /// Fingerprint the server presented in the last handshake.
    seen: Mutex<Option<[u8; 32]>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = sha256(end_entity.as_ref());
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(got);
        }
        if ct_eq(&got, &self.pin) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(PIN_MISMATCH.into()))
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The *ring* provider, the same one ureq's own TLS uses. rustls 0.23.48 marks it
/// deprecated only because *ring* lacks post-quantum key exchange; the alternative
/// (aws-lc-rs) needs CMake and NASM, which the Zig and mingw builds do not have.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// An HTTP agent for the configured server, and the pin check it uses (if any).
pub struct Client {
    pub agent: ureq::Agent,
    pinned: Option<Arc<Pinned>>,
}

impl Client {
    pub fn new(cfg: &Config, connect: Duration, total: Duration) -> Result<Client, String> {
        cfg.check()?;
        let mut b = ureq::AgentBuilder::new().timeout_connect(connect).timeout(total).redirects(0);
        let mut pinned = None;
        if mode(cfg) == Mode::Pinned {
            let pin: [u8; 32] = from_hex(&cfg.pin).and_then(|v| v.try_into().ok()).ok_or("neplatný otisk certifikátu")?;
            let provider = provider();
            let p = Arc::new(Pinned { pin, seen: Mutex::new(None), provider: provider.clone() });
            let tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(p.clone())
                .with_no_client_auth();
            b = b.tls_config(Arc::new(tls));
            pinned = Some(p);
        }
        Ok(Client { agent: b.build(), pinned })
    }

    /// Error text for a failed request; a pin mismatch names both fingerprints
    /// so the administrator can tell an old pin from a foreign server.
    pub fn explain(&self, url: &str, e: &ureq::Error) -> String {
        if let Some(p) = &self.pinned {
            if let Some(got) = p.seen.lock().ok().and_then(|s| *s) {
                if !ct_eq(&got, &p.pin) {
                    return format!("{PIN_MISMATCH}: server {url} má {}, očekáváno {} (ServerCertSha256)", hex(&got), hex(&p.pin));
                }
            }
        }
        format!("spojení se serverem {url}: {e}")
    }
}

/// Replace secrets in text that came back from the server (an error body may echo the request).
pub fn scrub(text: &str, cfg: &Config) -> String {
    let mut out = text.to_string();
    if let Some(k) = &cfg.station_key {
        out = out.replace(k.wire(), "***");
    }
    if cfg.token.len() >= 4 {
        out = out.replace(&cfg.token, "***");
    }
    out
}

#[cfg(test)]
pub mod tests {
    //! A TLS server on 127.0.0.1 with test certificates generated for this
    //! purpose (agent/src/testdata, see README there). Synthetic only.

    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc::{channel, Receiver};
    use ureq::rustls::pki_types::PrivateKeyDer;

    pub const CERT_A: &[u8] = include_bytes!("testdata/server-a.der");
    pub const KEY_A: &[u8] = include_bytes!("testdata/server-a.key.der");
    pub const CERT_B: &[u8] = include_bytes!("testdata/server-b.der");
    pub const KEY_B: &[u8] = include_bytes!("testdata/server-b.key.der");

    pub fn fp(cert: &[u8]) -> String {
        hex(&sha256(cert))
    }

    /// Serve HTTPS with the given certificate. Every request is answered with
    /// `{"ok":true}` (or `status` with the request echoed back) and sent to the channel.
    pub fn tls_server(cert: &'static [u8], key: &'static [u8], status: u16) -> (u16, Receiver<String>) {
        let provider = provider();
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert.to_vec())], PrivateKeyDer::try_from(key.to_vec()).unwrap())
            .unwrap();
        let cfg = Arc::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut tcp) = conn else { return };
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let Ok(mut tls) = rustls::ServerConnection::new(cfg.clone()) else { continue };
                let mut s = rustls::Stream::new(&mut tls, &mut tcp);
                let req = read_request(&mut s);
                if req.is_empty() {
                    // Handshake refused by the client: nothing was sent.
                    let _ = tx.send(String::new());
                    continue;
                }
                let body = if status == 200 { r#"{"ok":true}"#.to_string() } else { format!("echo: {req}") };
                let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.flush();
                s.conn.send_close_notify();
                let _ = s.flush();
                let _ = tx.send(req);
            }
        });
        (port, rx)
    }

    /// Head and body of one HTTP request; empty when the connection fails first.
    pub fn read_request(s: &mut impl Read) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            let text = String::from_utf8_lossy(&buf);
            if let Some(h) = text.find("\r\n\r\n") {
                let len = text[..h]
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                    .unwrap_or(0);
                if buf.len() >= h + 4 + len {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn cfg(server: String, pin: &str) -> Config {
        Config { server, token: "test-token-1234567890".into(), interval_min: 15, pin: pin.into(), ..Default::default() }
    }

    fn get(c: &Config) -> Result<String, String> {
        let client = Client::new(c, Duration::from_secs(5), Duration::from_secs(10))?;
        let url = format!("{}/api/v1/report", c.server);
        client.agent.post(&url).set("Authorization", &format!("Bearer {}", c.token)).send_string("{}").map(|r| r.into_string().unwrap()).map_err(|e| client.explain(&url, &e))
    }

    #[test]
    fn fixtures_are_distinct_certificates() {
        assert_ne!(fp(CERT_A), fp(CERT_B));
        // Same value as `openssl x509 -noout -fingerprint -sha256` prints for the certificate.
        let openssl = "BD:72:57:97:B9:65:5E:88:33:0E:AD:5A:7E:E2:84:F5:AA:13:33:68:47:9A:F9:37:11:30:DF:59:9F:93:F7:B8";
        assert_eq!(crate::config::normalize_pin(openssl).unwrap(), fp(CERT_A));
    }

    #[test]
    fn pinned_certificate_passes() {
        let (port, rx) = tls_server(CERT_A, KEY_A, 200);
        let c = cfg(format!("https://127.0.0.1:{port}"), &fp(CERT_A));
        assert_eq!(mode(&c), Mode::Pinned);
        assert_eq!(get(&c).unwrap(), r#"{"ok":true}"#);
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(req.contains("Bearer test-token-1234567890"), "{req}");
        // Name and CA do not matter: the self-signed certificate is for 127.0.0.1, "localhost" works too.
        assert!(get(&cfg(format!("https://localhost:{port}"), &fp(CERT_A).to_uppercase())).is_ok());
    }

    #[test]
    fn other_certificate_is_refused_before_sending() {
        // The server presents B, the station expects A.
        let (port, rx) = tls_server(CERT_B, KEY_B, 200);
        let c = cfg(format!("https://127.0.0.1:{port}"), &fp(CERT_A));
        let e = get(&c).unwrap_err();
        assert!(e.starts_with(PIN_MISMATCH), "{e}");
        assert!(e.contains(&fp(CERT_B)) && e.contains(&fp(CERT_A)), "{e}");
        // The token never reached the server.
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!req.contains("test-token"), "{req}");
    }

    #[test]
    fn https_without_pin_needs_a_public_ca() {
        // Without a pin the self-signed test certificate is not trusted.
        let (port, rx) = tls_server(CERT_A, KEY_A, 200);
        let c = cfg(format!("https://127.0.0.1:{port}"), "");
        assert_eq!(mode(&c), Mode::PublicCa);
        let e = get(&c).unwrap_err();
        assert!(!e.starts_with(PIN_MISMATCH), "{e}");
        assert!(!rx.recv_timeout(Duration::from_secs(5)).unwrap().contains("test-token"));
    }

    #[test]
    fn plain_http_works_as_before() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = tx.send(read_request(&mut s));
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{{\"ok\":true}}");
        });
        let c = cfg(format!("http://127.0.0.1:{port}"), "");
        assert_eq!(mode(&c), Mode::Plain);
        assert!(describe(&c).contains("NEŠIFROVANÉ"));
        assert_eq!(get(&c).unwrap(), r#"{"ok":true}"#);
        assert!(rx.recv().unwrap().starts_with("POST /api/v1/report HTTP/1.1"));
        // A pin with http:// is refused instead of being ignored.
        let e = get(&cfg(format!("http://127.0.0.1:{port}"), &fp(CERT_A))).unwrap_err();
        assert!(e.contains("https://"), "{e}");
    }

    #[test]
    fn scrub_removes_secrets() {
        let mut c = cfg("https://x".into(), "");
        c.station_key = Some(crate::stationkey::StationKey::from_bytes([7; 32]));
        let key = c.station_key.clone().unwrap();
        let text = format!("echo X-AO-Station-Key: {} Authorization: Bearer test-token-1234567890", key.wire());
        let s = scrub(&text, &c);
        assert!(!s.contains(key.wire()) && !s.contains("test-token"), "{s}");
    }
}
