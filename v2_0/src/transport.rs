use crate::{Result, contract::*, protocol::*};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};
fn head(e: &Endpoint) -> String {
    format!(
        "POST /v4 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nAO-Key: ",
        e.authority(e.ingest)
    )
}
const ACK: &str = "HTTP/1.1 204 No Content\r\nConnection: close\r\nAO-Receipt: ";
#[derive(Serialize, Deserialize, Clone)]
pub struct Tls {
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
}
// The pinned ring provider is classical only. No post-quantum claim in this lab.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
impl Tls {
    pub fn server(&self) -> Result<Arc<ServerConfig>> {
        Ok(Arc::new(
            ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(self.cert.clone())],
                    PrivatePkcs8KeyDer::from(self.key.clone()).into(),
                )?,
        ))
    }
}
pub fn socket(s: &TcpStream) -> std::io::Result<()> {
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.set_write_timeout(Some(Duration::from_secs(2)))
}
// Limit the full connection lifetime even when a peer trickles bytes.
pub struct Timed {
    stream: TcpStream,
    until: std::time::Instant,
}
impl Timed {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,

            until: std::time::Instant::now() + Duration::from_secs(4),
        }
    }
    fn remaining(&self) -> std::io::Result<Duration> {
        let d = self
            .until
            .saturating_duration_since(std::time::Instant::now());
        if d.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(d.min(Duration::from_secs(2)))
    }
}
impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.remaining()?;
        self.stream.set_read_timeout(Some(remaining))?;
        (&self.stream).read(buf)
    }
}
impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        (&self.stream).write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}
pub fn request(e: &Endpoint, p: &Packet) -> Vec<u8> {
    let header = head(e);
    let mut raw = format!(
        "{header}{}\r\nAO-Frame: {}\r\nContent-Length: {}\r\n\r\n",
        p.kid,
        p.proof,
        p.body.len()
    )
    .into_bytes();
    raw.extend(&p.body);
    raw
}
pub fn decode(e: &Endpoint, bytes: &[u8]) -> Option<Packet> {
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    if end > 1536 || bytes.len() - end - 4 > LIMIT {
        return None;
    }
    let h = std::str::from_utf8(&bytes[..end])
        .ok()?
        .strip_prefix(head(e).as_str())?;
    let (kid, h) = h.split_once("\r\nAO-Frame: ")?;
    let (proof, _) = h.split_once("\r\nContent-Length: ")?;
    if kid.len() != 43
        || proof.len() > 1024
        || !proof
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return None;
    }
    let p = Packet {
        kid: kid.into(),
        proof: proof.into(),
        body: bytes[end + 4..].to_vec(),
    };
    (request(e, &p) == bytes).then_some(p)
}
pub fn reply(sig: &str) -> Vec<u8> {
    format!("{ACK}{sig}\r\n\r\n").into_bytes()
}
pub fn receive(mut stream: impl Read) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    (&mut stream)
        .take((LIMIT + 1541) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > LIMIT + 1540 {
        return Err("size".into());
    }
    Ok(raw)
}
pub fn respond<T: Read + Write>(
    s: &mut StreamOwned<ServerConnection, T>,
    raw: &[u8],
) -> Result<()> {
    s.write_all(raw)?;
    s.conn.send_close_notify();
    s.flush()?;
    Ok(())
}
fn connect(t: &Trust, port: u16) -> Result<StreamOwned<ClientConnection, Timed>> {
    t.endpoint.validate()?;
    let ca = &t.ca;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec()))?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from(t.endpoint.name.clone())?,
    )?;
    let tcp = TcpStream::connect_timeout(&(t.endpoint.ip, port).into(), Duration::from_secs(2))?;
    socket(&tcp)?;
    Ok(StreamOwned::new(conn, Timed::new(tcp)))
}
fn send_request(t: &Trust, port: u16, raw: &[u8]) -> Result<Vec<u8>> {
    let mut s = connect(t, port)?;
    s.write_all(raw)?;
    s.conn.send_close_notify();
    s.flush()?;
    receive(&mut s)
}
pub fn register(t: &Trust, k: &Key, code: Option<String>) -> Result<Answer> {
    let mut stream = connect(t, t.endpoint.enroll)?;
    let mut nonce = [0u8; 32];
    stream.read_exact(&mut nonce)?;
    let r = Registration::new(k, t, code, b(&nonce));
    stream.write_all(&serde_json::to_vec(&r)?)?;
    stream.conn.send_close_notify();
    stream.flush()?;
    Ok(serde_json::from_slice(&receive(stream)?)?)
}
pub fn transmit(t: &Trust, p: &Packet) -> Result<String> {
    let raw = send_request(t, t.endpoint.ingest, &request(&t.endpoint, p))?;
    let sig = std::str::from_utf8(&raw)?
        .strip_prefix(ACK)
        .and_then(|v| v.strip_suffix("\r\n\r\n"))
        .filter(|v| v.len() == 86)
        .ok_or("receipt")?;
    Ok(sig.to_owned())
}
pub fn probe(t: &Trust) -> Result<()> {
    let nonce = b(&random());
    let msg = format!("ao-check|{}|{nonce}", t.audience());
    let answer = send_request(t, t.endpoint.ingest, msg.as_bytes())?;
    if !valid(&t.receipt, msg.as_bytes(), std::str::from_utf8(&answer)?) {
        return Err("probe signature".into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authority_and_signed_destination_agree() {
        let k = Key::load(&Key::generate());
        let mut t = Trust {
            endpoint: Endpoint {
                ip: std::net::Ipv4Addr::LOCALHOST,
                name: "ao.test".into(),
                web: 443,
                ingest: 9443,
                enroll: 9444,
            },
            issuer: k.public(),
            receipt: k.public(),
            ca: Vec::new(),
        };
        t.endpoint.validate().unwrap();
        let grant = Grant::issue(&k, &t.audience(), k.public(), 2, MASK, 10, 20);
        let frame = Frame(
            4,
            1,
            11,
            1,
            vec![[11, 10, 0, 0, 0, 1], [18, 11, 0, 0, 0, 1]],
        );
        let packet = grant.seal(&k, &frame);
        let bytes = request(&t.endpoint, &packet);
        assert!(
            decode(&t.endpoint, &bytes)
                .is_some_and(|p| grant.verify(&p, &t.issuer, 11) == Some(frame))
        );
        t.endpoint.ingest = 9345;
        assert!(decode(&t.endpoint, &bytes).is_none());
        assert!(!t.accepts(&grant, &k.public(), 11));
        t.endpoint.ip = std::net::Ipv4Addr::UNSPECIFIED;
        assert!(t.endpoint.validate().is_err());
    }
}
