//! Synthetic LDAPS controller. No directory, DNS or domain credentials required.
use super::*;
use ber::{field, message, operation, receive, take};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    OnceLock,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        ServerConfig,
    },
    TlsAcceptor,
};

const BASE: &str = "DC=demo,DC=test";
const ADMIN: &str = "CN=Admins,OU=Test,DC=demo,DC=test";
const READER: &str = "CN=Readers,OU=Test,DC=demo,DC=test";
const SUCCESS: &[u8] = &[10, 1, 0, 4, 0, 4, 0];

fn settings(url: &str, pin: &str) -> std::result::Result<Option<Directory>, &'static str> {
    Directory::parse(|key, default| {
        match key {
            "AO_LDAP_URL" => url,
            "AO_LDAP_DOMAIN" => "LAB,demo.test",
            "AO_LDAP_BASE_DN" => BASE,
            "AO_LDAP_ADMIN_GROUP" => ADMIN,
            "AO_LDAP_READER_GROUP" => READER,
            "AO_LDAP_PIN" => pin,
            _ => default,
        }
        .into()
    })
}

#[test]
fn config_rejects_plaintext_missing_trust_and_foreign_domains() {
    let pin = "a5".repeat(32);
    assert!(settings("", "").unwrap().is_none());
    for url in [
        "ldap://127.0.0.1:389",
        "127.0.0.1",
        "ldaps://user@127.0.0.1",
        "ldaps://127.0.0.1:0",
        "ldaps://127.0.0.1/x",
    ] {
        assert!(settings(url, &pin).is_err());
    }
    for bad in ["", "face", "invalid"] {
        assert!(settings("ldaps://127.0.0.1", bad).is_err());
    }
    assert!(transport::client("Cargo.toml", "").is_err());
    assert!(transport::client("Cargo.toml", &pin).is_err());
    let d = settings("ldaps://127.0.0.1", &pin).unwrap().unwrap();
    assert_eq!((d.port, d.max_session), (636, 28800));
    for name in ["Alice", r"lab\ALICE", "alice@DEMO.test"] {
        assert_eq!(d.account(name).as_deref(), Some(r"LAB\alice"));
    }
    for name in [
        "alice@foreign.test",
        r"FOREIGN\alice",
        "user@demo.test@demo.test",
        r"LAB\user@demo.test",
        "a\0b",
        "x*)(cn=*)",
        "",
        r"LAB\",
    ] {
        assert!(d.account(name).is_none());
    }
}

struct Certificates {
    accept: TlsAcceptor,
    ca: Arc<ClientConfig>,
    pin: String,
}

fn certs() -> &'static Certificates {
    static CERTS: OnceLock<Certificates> = OnceLock::new();
    CERTS.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("ao-ldaps-{}-{}", std::process::id(), crate::now()));
        std::fs::create_dir(&dir).unwrap();
        crate::tls::tests::generate(&dir);
        let path = dir.join("cert.pem");
        let ca = transport::client(path.to_str().unwrap(), "").unwrap();
        let leaf = CertificateDer::from_pem_file(&path).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
        let pin = proto::station::hex(&proto::station::sha256(leaf.as_ref()));
        let config = ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(dir.join("key.pem")).unwrap();
        std::fs::remove_dir(dir).unwrap();
        Certificates {
            accept: TlsAcceptor::from(Arc::new(config)),
            ca,
            pin,
        }
    })
}

// Inspect the actual BER fields, including matching rule tags and the search limit.
async fn serve(io: &mut (impl AsyncRead + AsyncWrite + Unpin), seq: usize) -> Result<()> {
    let frame = receive(io).await?;
    let (tag, mut body) = operation(&frame, 1)?;
    assert_eq!(tag, 0x60);
    assert_eq!(take(&mut body, 2)?, [3]);
    let upn = std::str::from_utf8(take(&mut body, 4)?).unwrap();
    let sam = upn.strip_suffix("@demo.test").unwrap();
    let password = take(&mut body, 0x80)?;
    assert!(body.is_empty() && !password.is_empty());
    if password != b"sample-AD-secret" {
        let rejected = [&[10, 1, 49, 4, 0][..], &field(4, b"private-diagnostic")].concat();
        io.write_all(&message(1, 0x61, &rejected)).await?;
        return Ok(());
    }
    io.write_all(&message(1, 0x61, SUCCESS)).await?;
    let frame = receive(io).await?;
    let (tag, mut body) = operation(&frame, 2)?;
    assert_eq!(tag, 0x77);
    assert_eq!(take(&mut body, 0x80)?, b"1.3.6.1.4.1.4203.1.11.3");
    assert!(body.is_empty());
    let who = match sam {
        "alias" => r"u:LAB\other".into(),
        "sid" => "u:S-1-5-21-99".into(),
        _ => format!(r"u:LAB\{sam}"),
    };
    io.write_all(&message(2, 0x78, &[SUCCESS, &field(0x8b, who.as_bytes())].concat()))
        .await?;
    if sam == "alias" {
        return Ok(());
    }
    for id in [3, 4] {
        let frame = receive(io).await?;
        let (tag, mut body) = operation(&frame, id)?;
        assert_eq!(tag, 0x63);
        assert_eq!(take(&mut body, 4)?, BASE.as_bytes());
        assert_eq!(take(&mut body, 10)?, [2]);
        assert_eq!(take(&mut body, 10)?, [0]);
        assert_eq!(take(&mut body, 2)?, [2]);
        assert_eq!(take(&mut body, 2)?, [5]);
        assert_eq!(take(&mut body, 1)?, [0]);
        let mut filters = take(&mut body, 0xa0)?;
        let mut eq = take(&mut filters, 0xa3)?;
        assert_eq!(take(&mut eq, 4)?, b"sAMAccountName");
        assert_eq!(take(&mut eq, 4)?, sam.as_bytes());
        assert!(eq.is_empty());
        if sam == "sid" {
            let mut eq = take(&mut filters, 0xa3)?;
            assert_eq!(take(&mut eq, 4)?, b"objectSid");
            assert_eq!(take(&mut eq, 4)?, [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 99, 0, 0, 0]);
        }
        let mut rule = take(&mut filters, 0xa9)?;
        assert_eq!(take(&mut rule, 0x81)?, b"1.2.840.113556.1.4.1941");
        assert_eq!(take(&mut rule, 0x82)?, b"memberOf");
        let group = if id == 3 { ADMIN } else { READER };
        assert_eq!(take(&mut rule, 0x83)?, group.as_bytes());
        assert!(filters.is_empty() && rule.is_empty());
        assert_eq!(take(&mut body, 0x30)?, field(4, b"1.1"));
        assert!(body.is_empty());
        let matches = match sam {
            "alice" | "sid" | "error" => id == 3,
            "bob" => (seq == 0 && id == 3) || (seq == 1 && id == 4) || (seq >= 3 && id == 3),
            "root" => id == 4,
            _ => false,
        };
        if matches {
            let entry = [field(4, b"CN=Test,DC=demo,DC=test"), field(0x30, &[])].concat();
            io.write_all(&message(id, 0x64, &entry)).await?;
        }
        let done = if sam == "error" {
            &[10, 1, 50, 4, 0, 4, 0][..]
        } else {
            SUCCESS
        };
        io.write_all(&message(id, 0x65, done)).await?;
        if matches {
            break;
        }
    }
    Ok(())
}

pub(in crate::auth) async fn controller() -> (Directory, Arc<AtomicUsize>) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let directory = settings(&format!("ldaps://{}", socket.local_addr().unwrap()), &certs().pin)
        .unwrap()
        .unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = socket.accept().await {
            tcp.set_nodelay(true).unwrap();
            let Ok(mut io) = certs().accept.accept(tcp).await else {
                continue;
            };
            let n = calls.fetch_add(1, Ordering::SeqCst);
            serve(&mut io, n).await.unwrap();
            let _ = io.shutdown().await;
        }
    });
    (directory, count)
}

#[tokio::test]
async fn verifies_ca_and_pin_and_rejects_wrong_identity_or_failed_search() {
    let (mut d, calls) = controller().await;
    let pw = "sample-AD-secret";
    d.tls = transport::client("", &"01".repeat(32)).unwrap();
    assert_eq!(d.check(r"LAB\alice", pw).await, Outcome::Unavailable);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    d.tls = certs().ca.clone();
    assert_eq!(d.check(r"LAB\alice", pw).await, Outcome::Member { admin: true });
    assert_eq!(d.check(r"LAB\alias", pw).await, Outcome::Invalid);
    assert_eq!(d.check(r"LAB\sid", pw).await, Outcome::Member { admin: true });
    assert_eq!(d.check(r"LAB\error", pw).await, Outcome::Unavailable);
    assert_eq!(d.check(r"LAB\nobody", pw).await, Outcome::NoGroup);
    d.server_name = ServerName::try_from("wrong.test").unwrap();
    assert_eq!(d.check(r"LAB\alice", pw).await, Outcome::Unavailable);
}

#[tokio::test]
async fn stalled_controller_times_out_before_returning_a_role() {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldaps://{}", socket.local_addr().unwrap());
    let d = settings(&url, &certs().pin).unwrap().unwrap();
    let pending = tokio::spawn(async move {
        let (tcp, _) = socket.accept().await.unwrap();
        let mut io = certs().accept.accept(tcp).await.unwrap();
        let bind = receive(&mut io).await.unwrap();
        assert_eq!(operation(&bind, 1).unwrap().0, 0x60);
        assert!(receive(&mut io).await.is_err());
    });
    let start = tokio::time::Instant::now();
    let outcome = timeout(Duration::from_secs(9), d.check(r"LAB\alice", "sample-AD-secret"))
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unavailable);
    assert!(start.elapsed() >= Duration::from_secs(5));
    timeout(Duration::from_secs(2), pending).await.unwrap().unwrap();
}

#[tokio::test]
async fn malformed_or_oversized_ber_never_authenticates() {
    for mut bytes in [&[0x30, 0x80][..], &[0x30, 0x83, 1, 0, 1], &[0x30, 1], &[0x31, 0]] {
        assert!(receive(&mut bytes).await.is_err());
    }
    let mut padded = &[0x30, 0x84, 0, 0, 0, 2, 1, 2][..];
    assert_eq!(receive(&mut padded).await.unwrap(), vec![1, 2]);
    assert!(operation(&[2, 1, 5, 0x61, 0], 1).is_err());
    assert!(operation(&[2, 1, 1, 0x61, 7], 1).is_err());
}

pub(in crate::auth) async fn offline() -> Directory {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldaps://{}", socket.local_addr().unwrap());
    settings(&url, &"ab".repeat(32)).unwrap().unwrap()
}
