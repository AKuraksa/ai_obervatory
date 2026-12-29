//! Station key (WP-14): reference implementation shared by the agent and the server.
//!
//! Every station generates its own random 256-bit key and sends it with each
//! report in the `X-AO-Station-Key` header, as 64 lowercase hex characters.
//! The server never stores the key itself, only its fingerprint
//! (`fingerprint`, SHA-256 of the 32 key bytes). It binds the fingerprint to
//! the hostname on first contact (trust on first use) and from then on refuses
//! reports for that hostname with another key, until an administrator removes
//! the binding. A report without the header comes from an older agent.
//!
//! The key is a bearer secret, like the shared token: TLS with a pinned server
//! certificate (WP-13) keeps it from being read on the network.

/// HTTP header with the station key.
pub const HEADER: &str = "X-AO-Station-Key";

/// Key length in bytes (256 bits).
pub const KEY_BYTES: usize = 32;

/// What the server makes of the station key header of one report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presented {
    /// No header: an agent older than WP-14, shown as "bez klíče".
    Missing,
    /// A well-formed key; the value is its fingerprint (64 hex characters).
    Key(String),
    /// A header that is not 64 hex characters: refuse the report (HTTP 400).
    Malformed,
}

/// Classify the header value (`None` when the header is absent).
pub fn presented(header: Option<&str>) -> Presented {
    match header {
        None => Presented::Missing,
        Some(v) => fingerprint(v).map_or(Presented::Malformed, Presented::Key),
    }
}

/// Decode a key in its wire form (64 hex characters, either case, surrounding whitespace ignored).
pub fn parse_key(s: &str) -> Option<[u8; KEY_BYTES]> {
    let v = from_hex(s.trim())?;
    v.try_into().ok()
}

/// Wire form of a key: 64 lowercase hex characters.
pub fn encode_key(key: &[u8; KEY_BYTES]) -> String {
    hex(key)
}

/// Fingerprint the server stores and compares: lowercase hex SHA-256 of the
/// 32 key bytes. `None` when the value is not a key in wire form.
pub fn fingerprint(key: &str) -> Option<String> {
    parse_key(key).map(|k| hex(&sha256(&k)))
}

/// Short form for the dashboard and `ao-agent status`: the first 16 hex
/// characters of a fingerprint in groups of four, e.g. "3f2a 9c1b 77d0 e412".
pub fn short(fingerprint: &str) -> String {
    let head: Vec<char> = fingerprint.chars().take(16).collect();
    head.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")
}

/// The binding decision for a hostname, given the stored fingerprint
/// (`None` = no binding yet) and what the report presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Store this fingerprint for the hostname, then accept.
    Bind(String),
    /// The key matches the binding: accept.
    Accept,
    /// Old agent without a key and no binding: accept and mark "bez klíče".
    AcceptWithoutKey,
    /// Refuse (HTTP 403): a different key, or no key although the station is bound.
    Refuse,
    /// Refuse (HTTP 400): malformed header.
    Malformed,
}

pub fn verdict(bound: Option<&str>, presented: &Presented) -> Verdict {
    match (bound, presented) {
        (_, Presented::Malformed) => Verdict::Malformed,
        (None, Presented::Missing) => Verdict::AcceptWithoutKey,
        (None, Presented::Key(fp)) => Verdict::Bind(fp.clone()),
        (Some(_), Presented::Missing) => Verdict::Refuse,
        (Some(b), Presented::Key(fp)) => {
            if ct_eq(b.as_bytes(), fp.as_bytes()) {
                Verdict::Accept
            } else {
                Verdict::Refuse
            }
        }
    }
}

/// Constant-time comparison of two byte strings of equal length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Decode hex of even length, either case. No separators.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    b.chunks(2).map(|p| Some(nib(p[0])? << 4 | nib(p[1])?)).collect()
}

/// SHA-256 (FIPS 180-4). Used for the key fingerprint and the pinned server certificate.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
        0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
        0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_answers() {
        // FIPS 180-4 / NIST examples, plus lengths around the padding boundary.
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(hex(&sha256(&[b'a'; 1_000_000])), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
        assert_eq!(hex(&sha256(&[0u8; 55])), "02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7");
        assert_eq!(hex(&sha256(&[0u8; 64])), "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b");
    }

    #[test]
    fn key_wire_form_and_fingerprint() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let wire = encode_key(&key);
        assert_eq!(wire, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        assert_eq!(parse_key(&wire), Some(key));
        assert_eq!(parse_key(&wire.to_uppercase()), Some(key));
        assert_eq!(parse_key(&format!(" {wire}\r\n")), Some(key));
        // The fingerprint hashes the 32 bytes, not the hex text.
        let fp = fingerprint(&wire).unwrap();
        assert_eq!(fp, hex(&sha256(&key)));
        assert_eq!(fp, "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd");
        assert_eq!(fingerprint(&wire.to_uppercase()).unwrap(), fp);
        assert_eq!(short(&fp), "630d cd29 66c4 3366");
        for bad in ["", "abc", &wire[..62], &format!("{wire}00"), &wire.replace('0', "g"), "Bearer x"] {
            assert_eq!(fingerprint(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn binding_decisions() {
        let a = encode_key(&[1; 32]);
        let b = encode_key(&[2; 32]);
        let fa = fingerprint(&a).unwrap();
        let pa = presented(Some(&a));
        assert_eq!(pa, Presented::Key(fa.clone()));
        // First contact binds; the same key is accepted, another one refused.
        assert_eq!(verdict(None, &pa), Verdict::Bind(fa.clone()));
        assert_eq!(verdict(Some(&fa), &pa), Verdict::Accept);
        assert_eq!(verdict(Some(&fa), &presented(Some(&b))), Verdict::Refuse);
        // An old agent is accepted until the station has a key, then refused.
        assert_eq!(verdict(None, &presented(None)), Verdict::AcceptWithoutKey);
        assert_eq!(verdict(Some(&fa), &presented(None)), Verdict::Refuse);
        // A malformed header never binds.
        assert_eq!(presented(Some("nonsense")), Presented::Malformed);
        assert_eq!(verdict(None, &presented(Some("nonsense"))), Verdict::Malformed);
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"abc", b"ab"));
    }
}
