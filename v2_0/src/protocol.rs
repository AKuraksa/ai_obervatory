use crate::{Result, contract::*};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
pub const PRODUCTS: [(u64, &str); 4] = [
    (11, "Cursor"),
    (13, "Ollama"),
    (16, "ChatGPT Desktop"),
    (18, "Codex Desktop"),
];
pub const MASK: u64 = (1 << 10) | (1 << 12) | (1 << 15) | (1 << 17);
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}
pub fn day() -> i32 {
    (now() / 86400) as i32
}
pub fn fingerprint(pk: &[u8]) -> String {
    hash(pk).iter().map(|b| format!("{b:02X}")).collect()
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub ip: Ipv4Addr,
    pub name: String,
    pub web: u16,
    pub ingest: u16,
    pub enroll: u16,
}
impl Endpoint {
    pub fn validate(&self) -> Result<()> {
        let ports = [self.web, self.ingest, self.enroll];
        if self.ip.is_unspecified()
            || self.ip.is_multicast()
            || self.ip.is_broadcast()
            || self.ip.octets()[0] == 0
            || ports.contains(&0)
            || ports[1..].contains(&self.web)
            || self.ingest == self.enroll
            || self.name.len() > 253
            || !self.name.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            })
            || self.name.parse::<Ipv4Addr>().is_ok_and(|v| v != self.ip)
        {
            return Err("invalid endpoint".into());
        }
        rustls::pki_types::ServerName::try_from(self.name.clone())?;
        Ok(())
    }
    pub fn authority(&self, port: u16) -> String {
        if port == 443 {
            self.name.clone()
        } else {
            format!("{}:{port}", self.name)
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub endpoint: Endpoint,
    pub issuer: Vec<u8>,
    pub receipt: Vec<u8>,
    pub ca: Vec<u8>,
}
impl Trust {
    pub fn audience(&self) -> String {
        format!(
            "https://{}/v4#{}",
            self.endpoint.authority(self.endpoint.ingest),
            b(&hash(&self.issuer))
        )
    }
    pub fn accepts(&self, g: &Grant, pk: &[u8], today: u64) -> bool {
        g.pk == pk
            && g.audience == self.audience()
            && g.scope == 2
            && g.mask == MASK
            && g.current(&self.issuer, today)
    }
}
pub fn batch(f: &Frame) -> bool {
    !f.4.is_empty()
        && f.4.len() <= 8
        && f.4
            .iter()
            .all(|&[s, m, a, b, c, n]| n == 1 && allowed(2, MASK, [s, m, a, b, c]))
        && f.4.windows(2).all(|p| p[0][..2] < p[1][..2])
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub pk: Vec<u8>,
    pub nonce: String,
    pub code: Option<String>,
    pub proof: String,
}
impl Registration {
    fn message(&self, t: &Trust) -> Vec<u8> {
        format!(
            "ao-enroll-v4|{}|{}|{}|{}|{}",
            t.endpoint.authority(t.endpoint.enroll),
            t.audience(),
            b(&self.pk),
            self.nonce,
            b(&hash(self.code.as_deref().unwrap_or("").as_bytes()))
        )
        .into_bytes()
    }
    pub fn new(k: &Key, t: &Trust, code: Option<String>, nonce: String) -> Self {
        let mut r = Self {
            pk: k.public(),
            nonce,
            code,
            proof: String::new(),
        };
        r.proof = k.sign(&r.message(t));
        r
    }
    #[cfg(any(feature = "server", test))]
    pub fn verify(&self, t: &Trust) -> bool {
        self.pk.len() == 65
            && self.nonce.len() == 43
            && self.code.as_ref().is_none_or(|s| s.len() == 43)
            && valid(&self.pk, &self.message(t), &self.proof)
    }
}
#[derive(Serialize, Deserialize)]
pub enum Answer {
    Pending,
    Authorized(Grant),
    Rejected,
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_is_bound_to_key_code_and_destination() {
        let k = Key::load(&Key::generate());
        let mut t = Trust {
            endpoint: Endpoint {
                ip: Ipv4Addr::LOCALHOST,
                name: "127.0.0.1".into(),
                web: 443,
                ingest: 9443,
                enroll: 9444,
            },
            issuer: k.public(),
            receipt: k.public(),
            ca: vec![],
        };
        let mut r = Registration::new(&k, &t, Some(b(&random())), b(&random()));
        assert!(r.verify(&t));
        t.endpoint.enroll = 9000;
        assert!(!r.verify(&t));
        t.endpoint.enroll = 9444;
        r.code = None;
        assert!(!r.verify(&t));
        let g = Grant::issue(&k, &t.audience(), k.public(), 2, MASK, 10, 20);
        assert!(t.accepts(&g, &k.public(), 15));
        assert!(!t.accepts(&g, &k.public(), 21));
        t.endpoint.ingest = 8000;
        assert!(!t.accepts(&g, &k.public(), 15));
    }
    #[test]
    fn rejects_test_visits_duplicates_and_unapproved_apps() {
        for rows in [
            vec![[1, 1, 0, 0, 0, 1]],
            vec![[11, 10, 0, 0, 0, 1]; 2],
            vec![[12, 10, 0, 0, 0, 1]],
            vec![[16, 11, 0, 0, 0, 2]],
        ] {
            assert!(!batch(&Frame(4, 1, 1, 1, rows)))
        }
    }
}
