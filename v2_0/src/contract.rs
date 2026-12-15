use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, KeyPair},
};
use serde::{Deserialize, Serialize};

pub const MAX: u64 = 9_007_199_254_740_991;
pub const LIMIT: usize = 16384;
pub type Cell = [u64; 5];
pub type Row = [u64; 6];
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame(pub u64, pub u64, pub u64, pub u64, pub Vec<Row>);
pub fn allowed(scope: u64, mask: u64, [s, m, d, b, p]: Cell) -> bool {
    matches!(s, 1..=34)
        && mask & (1 << (s - 1)) != 0
        && matches!(
            (scope, s, m, d, b, p),
            (1, 1..=6, 1 | 2, 0, 0, 0)
                | (1, 1..=6, 3, 1..=6, 0, 1..=5)
                | (1, 1..=6, 4..=7, 1..=12, 1..=6, 0)
                | (2, 11..=18, 10 | 11, 0, 0, 0)
                | (2, 21..=23, 12, 0, 0, 0)
                | (2, 31..=34, 13, 0, 0, 0)
        )
}
impl Frame {
    pub fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("numeric")
    }
    pub fn parse(raw: &[u8], today: u64, scope: u64, mask: u64) -> Option<Self> {
        if raw.is_empty() || raw.len() > LIMIT {
            return None;
        }
        let (mut depth, mut digits, mut rows) = (0, 0, 0);
        for &c in raw {
            if c.is_ascii_digit() {
                digits += 1;
                if digits > 16 {
                    return None;
                }
                continue;
            }
            digits = 0;
            match c {
                b'[' if depth < 3 => {
                    depth += 1;
                    if depth == 3 {
                        rows += 1;
                        if rows > 100 {
                            return None;
                        }
                    }
                }
                b']' if depth > 0 => depth -= 1,
                b',' => (),
                _ => return None,
            }
        }
        let f: Self = serde_json::from_slice(raw).ok()?;
        if f.0 != 4
            || f.1 != 1
            || f.2 > today
            || today - f.2 > 8
            || !(1..=MAX).contains(&f.3)
            || !(1..=100).contains(&f.4.len())
            || f.4.windows(2).any(|p| p[0][..5] >= p[1][..5])
            || f.4.iter().any(|r| {
                !allowed(scope, mask, r[..5].try_into().unwrap()) || !(1..=1000).contains(&r[5])
            })
            || f.bytes() != raw
        {
            return None;
        }
        Some(f)
    }
}

pub fn b(data: &[u8]) -> String {
    B.encode(data)
}
pub fn unb(encoded: &str) -> Option<Vec<u8>> {
    B.decode(encoded).ok()
}
pub fn hash(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}
pub fn random() -> Vec<u8> {
    let mut a = vec![0; 32];
    SystemRandom::new().fill(&mut a).unwrap();
    a
}
pub struct Key(signature::EcdsaKeyPair);
impl Key {
    pub fn generate() -> Vec<u8> {
        signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .unwrap()
        .as_ref()
        .to_vec()
    }
    pub fn load(k: &[u8]) -> Self {
        Self(
            signature::EcdsaKeyPair::from_pkcs8(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                k,
                &SystemRandom::new(),
            )
            .expect("fixture key"),
        )
    }
    pub fn public(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }
    pub(crate) fn sign(&self, data: &[u8]) -> String {
        b(self.0.sign(&SystemRandom::new(), data).unwrap().as_ref())
    }
}
pub(crate) fn valid(pk: &[u8], data: &[u8], sig: &str) -> bool {
    sig.len() == 86
        && unb(sig).is_some_and(|s| {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pk)
                .verify(data, &s)
                .is_ok()
        })
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Grant {
    pub audience: String,
    pub pk: Vec<u8>,
    pub scope: u64,
    pub mask: u64,
    pub first: u64,
    pub last: u64,
    pub proof: String,
}
#[cfg(test)]
pub const SENTINELS: [&str; 8] = [
    "AO_PROMPT_01",
    "AO_RESPONSE_02",
    "AO_PATH_03",
    "AO_FILENAME_04",
    "AO_BYTES_05",
    "AO_PROFILE_06",
    "AO_QUERY_07",
    "AO_CLIPBOARD_08",
];
impl Grant {
    // Fixed malformed laboratory input. There is no signing interface for caller text.
    #[cfg(test)]
    pub fn negative_fixture(&self, k: &Key) -> Packet {
        let body = format!("[4,1,20010,1,[[1,1,0,0,0,3]],{}]", SENTINELS.join("|")).into_bytes();
        let proof = self.detached(k, "ao-frame", &body);
        assert!(self.check(&self.pk, "ao-frame", &body, &proof));
        Packet {
            body,
            kid: self.kid(),
            proof,
        }
    }
    pub fn kid(&self) -> String {
        b(&hash(&self.pk))
    }
    fn protected(&self, pk: &[u8], purpose: &str) -> String {
        b(format!(r#"{{"alg":"ES256","kid":"{}","typ":"{}","aud":"{}","org":"lab","path":"/v4","v":4,"r":1,"gen":1,"sub":"{}","scope":{},"mask":{},"from":{},"until":{}}}"#,b(&hash(pk)),purpose,self.audience,self.kid(),self.scope,self.mask,self.first,self.last).as_bytes())
    }
    fn detached(&self, k: &Key, purpose: &str, data: &[u8]) -> String {
        let h = self.protected(&k.public(), purpose);
        format!("{h}..{}", k.sign(format!("{h}.{}", b(data)).as_bytes()))
    }
    fn check(&self, pk: &[u8], purpose: &str, data: &[u8], proof: &str) -> bool {
        let h = self.protected(pk, purpose);
        proof
            .strip_prefix(&format!("{h}.."))
            .is_some_and(|s| valid(pk, format!("{h}.{}", b(data)).as_bytes(), s))
    }
    pub fn issue(
        issuer: &Key,
        audience: &str,
        pk: Vec<u8>,
        scope: u64,
        mask: u64,
        first: u64,
        last: u64,
    ) -> Self {
        let mut g = Self {
            audience: audience.into(),
            pk,
            scope,
            mask,
            first,
            last,
            proof: String::new(),
        };
        g.proof = g.detached(issuer, "ao-grant", b(&g.pk).as_bytes());
        g
    }
    pub fn current(&self, issuer: &[u8], today: u64) -> bool {
        let domain = match self.scope {
            1 => 63,
            2 => (255 << 10) | (7 << 20) | (15 << 30),
            _ => return false,
        };
        self.pk.len() == 65
            && self.mask > 0
            && self.mask & !domain == 0
            && (self.first..=self.last).contains(&today)
            && self.check(issuer, "ao-grant", b(&self.pk).as_bytes(), &self.proof)
    }
    pub fn seal(&self, k: &Key, f: &Frame) -> Packet {
        let body = f.bytes();
        Packet {
            kid: self.kid(),
            proof: self.detached(k, "ao-frame", &body),
            body,
        }
    }
    pub fn verify(&self, p: &Packet, issuer: &[u8], today: u64) -> Option<Frame> {
        if p.kid != self.kid()
            || !self.current(issuer, today)
            || p.body.len() > LIMIT
            || !self.check(&self.pk, "ao-frame", &p.body, &p.proof)
        {
            return None;
        }
        let f = Frame::parse(&p.body, today, self.scope, self.mask)?;
        (f.2 >= self.first).then_some(f)
    }
    fn binding(&self, pk: &[u8], f: &Frame) -> Vec<u8> {
        let payload = format!(
            "committed|1|{}|{}|{}",
            self.kid(),
            f.3,
            b(&hash(&f.bytes()))
        );
        format!(
            "{}.{}",
            self.protected(pk, "ao-commit"),
            b(payload.as_bytes())
        )
        .into_bytes()
    }
    pub fn receipt(&self, k: &Key, f: &Frame) -> String {
        k.sign(&self.binding(&k.public(), f))
    }
    pub fn confirms(&self, pk: &[u8], f: &Frame, sig: &str) -> bool {
        valid(pk, &self.binding(pk, f), sig)
    }
    pub fn witness(&self, secret: &[u8], day: u64, row: &Row) -> Vec<u8> {
        let k = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let mut ctx = hmac::Context::with_key(&k);
        let mut part = |p: &[u8]| {
            ctx.update(&(p.len() as u32).to_be_bytes());
            ctx.update(p)
        };
        part(b"ao-witness");
        part(b"lab");
        part(&day.to_be_bytes());
        part(&self.scope.to_be_bytes());
        for x in &row[..5] {
            part(&x.to_be_bytes())
        }
        part(&1u64.to_be_bytes());
        part(self.kid().as_bytes());
        ctx.sign().as_ref().to_vec()
    }
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kid: String,
    pub proof: String,
    pub body: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_es256() {
        // RFC 7515 Appendix A.3, public point and signature only.
        let mut pk = vec![4];
        for s in [
            "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        ] {
            pk.extend(unb(s).unwrap())
        }
        assert!(valid(&pk,b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ","DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"))
    }
    #[test]
    fn independent_openssl_wire() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/interop.json")).unwrap();
        let field = |k: &str| v[k].as_str().unwrap();
        let g = Grant {
            audience: "ao-loopback".into(),
            pk: unb(field("device")).unwrap(),
            scope: 1,
            mask: 1,
            first: 19999,
            last: 20001,
            proof: field("grant").into(),
        };
        let p = Packet {
            kid: g.kid(),
            proof: field("frame").into(),
            body: field("body").as_bytes().to_vec(),
        };
        let f = g.verify(&p, &unb(field("issuer")).unwrap(), 20000).unwrap();
        let pk = unb(field("verifier")).unwrap();
        let (header, sig) = field("receipt").split_once("..").unwrap();
        assert_eq!(header, g.protected(&pk, "ao-commit"));
        assert!(g.confirms(&pk, &f, sig));
        assert_eq!(
            g.binding(&pk, &f),
            format!("{header}.{}", b(field("committed").as_bytes())).as_bytes()
        );
    }
    #[test]
    fn complete_registry() {
        let mut counts = [0; 2];
        for scope in [1, 2] {
            for s in 0..=35 {
                for m in 0..=14 {
                    for d in 0..=13 {
                        for z in 0..=7 {
                            for p in 0..=6 {
                                counts[scope as usize - 1] +=
                                    usize::from(allowed(scope, u64::MAX, [s, m, d, z, p]));
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(counts, [1920, 23]);
    }
    #[test]
    fn signatures_scopes_and_expiry() {
        let issuer = Key::load(&Key::generate());
        let k = Key::load(&Key::generate());
        let mut g = Grant::issue(&issuer, "test", k.public(), 1, 1, 19999, 20001);
        let f = Frame(4, 1, 20000, 1, vec![[1, 1, 0, 0, 0, 3]]);
        let mut p = g.seal(&k, &f);
        assert!(g.verify(&p, &issuer.public(), 20000).is_some());
        assert!(g.verify(&p, &issuer.public(), 20002).is_none());
        assert!(g.verify(&p, &k.public(), 20000).is_none());
        p.body[1] = b'5';
        assert!(g.verify(&p, &issuer.public(), 20000).is_none());
        let sig = g.receipt(&issuer, &f);
        assert!(!g.confirms(&k.public(), &f, &sig));
        assert!(!g.confirms(&issuer.public(), &Frame(4, 1, 20000, 2, f.4.clone()), &sig));
        g.mask = 3;
        assert!(!g.current(&issuer.public(), 20000));
    }
    #[test]
    fn shared_corpus() {
        let cases: Vec<(u64, bool, String)> =
            serde_json::from_str(include_str!("../tests/vectors.json")).unwrap();
        for (i, (scope, ok, raw)) in cases.iter().enumerate() {
            assert_eq!(
                Frame::parse(raw.as_bytes(), 20000, *scope, u64::MAX).is_some(),
                *ok,
                "case {i}"
            )
        }
    }
    #[test]
    fn hard_limits() {
        for bytes in [
            vec![b'['; 16385],
            vec![b'1'; 17],
            vec![0; 16384],
            Frame(4, 1, 20000, 1, vec![[1, 1, 0, 0, 0, 1]; 101]).bytes(),
        ] {
            assert!(Frame::parse(&bytes, 20000, 1, 1).is_none());
        }
    }
}
