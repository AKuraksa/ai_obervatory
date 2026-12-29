//! Synthetic LDAPS controller with a service account, for the settings tests.
//! Only 127.0.0.1, invented names and passwords, no real directory.
use super::ber::{field, message, receive, take};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex, OnceLock,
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

pub(crate) const BASE: &str = "DC=demo,DC=test";
pub(crate) const ADMINS: &str = "CN=Admins,OU=Test,DC=demo,DC=test";
pub(crate) const READERS: &str = "CN=Readers,OU=Test,DC=demo,DC=test";
pub(crate) const SERVICE: &str = "CN=svc-ao,OU=Test,DC=demo,DC=test";
pub(crate) const SERVICE_PASSWORD: &str = "service-sample-secret";

#[derive(Clone, Default)]
pub(crate) struct User {
    pub password: String,
    pub admin: bool,
    pub reader: bool,
    pub disabled: bool,
}

#[derive(Default)]
pub(crate) struct Directory {
    pub users: BTreeMap<String, User>,
}

pub(crate) struct Fake {
    pub url: String,
    pub pin: String,
    pub ca: String,
    pub directory: Arc<Mutex<Directory>>,
    pub connections: Arc<AtomicUsize>,
}

struct Certificates {
    accept: TlsAcceptor,
    pem: String,
    pin: String,
}

fn certs() -> &'static Certificates {
    static CERTS: OnceLock<Certificates> = OnceLock::new();
    CERTS.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("ao-fake-ldaps-{}-{}", std::process::id(), crate::now()));
        std::fs::create_dir(&dir).unwrap();
        crate::tls::tests::generate(&dir);
        let pem = std::fs::read_to_string(dir.join("cert.pem")).unwrap();
        let leaf = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let pin = proto::station::hex(&proto::station::sha256(leaf.as_ref()));
        let config = ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        Certificates { accept: TlsAcceptor::from(Arc::new(config)), pem, pin }
    })
}

pub(crate) fn user(password: &str, admin: bool, reader: bool) -> User {
    User { password: password.into(), admin, reader, disabled: false }
}

pub(crate) async fn start(users: &[(&str, User)]) -> Fake {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldaps://{}", socket.local_addr().unwrap());
    let directory = Arc::new(Mutex::new(Directory {
        users: users.iter().map(|(name, u)| ((*name).to_string(), u.clone())).collect(),
    }));
    let connections = Arc::new(AtomicUsize::new(0));
    let (dir, count) = (directory.clone(), connections.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = socket.accept().await {
            let Ok(mut io) = certs().accept.accept(tcp).await else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            let dir = dir.clone();
            tokio::spawn(async move {
                let _ = serve(&mut io, &dir).await;
                let _ = io.shutdown().await;
            });
        }
    });
    Fake { url, pin: certs().pin.clone(), ca: certs().pem.clone(), directory, connections }
}

const SUCCESS: &[u8] = &[10, 1, 0, 4, 0, 4, 0];

fn done(code: u8) -> Vec<u8> {
    vec![10, 1, code, 4, 0, 4, 0]
}

enum Bound {
    Nobody,
    Service,
    User(String),
}

#[derive(Default)]
struct Filter {
    equals: Vec<(String, String)>,
    group: Option<String>,
    enabled_only: bool,
    present: bool,
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn parse_filter(mut input: &[u8]) -> Option<Filter> {
    let mut filter = Filter::default();
    let tag = *input.first()?;
    if tag == 0x87 {
        filter.present = true;
        return Some(filter);
    }
    let mut items = take(&mut input, 0xa0).ok()?;
    while let Some(&tag) = items.first() {
        let mut item = take(&mut items, tag).ok()?;
        match tag {
            0xa3 => {
                let key = text(take(&mut item, 4).ok()?);
                let value = text(take(&mut item, 4).ok()?);
                filter.equals.push((key, value));
            }
            0xa9 => {
                take(&mut item, 0x81).ok()?;
                take(&mut item, 0x82).ok()?;
                filter.group = Some(text(take(&mut item, 0x83).ok()?));
            }
            0xa2 => filter.enabled_only = true,
            _ => return None,
        }
    }
    Some(filter)
}

async fn serve(io: &mut (impl AsyncRead + AsyncWrite + Unpin), dir: &Mutex<Directory>) -> super::Result<()> {
    let mut bound = Bound::Nobody;
    loop {
        let frame = receive(io).await?;
        let mut rest = &frame[..];
        let id = take(&mut rest, 2)?.first().copied().unwrap_or(0);
        let tag = *rest.first().ok_or(super::Failure::Unavailable)?;
        let mut body = take(&mut rest, tag)?;
        match tag {
            0x60 => {
                take(&mut body, 2)?;
                let name = text(take(&mut body, 4)?);
                let password = text(take(&mut body, 0x80)?);
                bound = if name == SERVICE && password == SERVICE_PASSWORD {
                    Bound::Service
                } else {
                    let users = dir.lock().unwrap();
                    match name.strip_suffix("@demo.test") {
                        Some(sam) if users.users.get(sam).is_some_and(|u| u.password == password && !u.disabled) => {
                            Bound::User(sam.to_string())
                        }
                        _ => Bound::Nobody,
                    }
                };
                let code = if matches!(bound, Bound::Nobody) { 49 } else { 0 };
                io.write_all(&message(id, 0x61, &done(code))).await?;
            }
            0x77 => {
                let Bound::User(sam) = &bound else { return Ok(()) };
                let who = format!(r"u:LAB\{sam}");
                io.write_all(&message(id, 0x78, &[SUCCESS, &field(0x8b, who.as_bytes())].concat())).await?;
            }
            0x63 => {
                let base = text(take(&mut body, 4)?);
                for tag in [10, 10, 2, 2, 1] {
                    take(&mut body, tag)?;
                }
                let filter_tag = *body.first().ok_or(super::Failure::Unavailable)?;
                let raw = take(&mut body, filter_tag)?;
                let whole = field(filter_tag, raw);
                if matches!(bound, Bound::Nobody) {
                    io.write_all(&message(id, 0x65, &done(1))).await?;
                    continue;
                }
                let Some(filter) = parse_filter(&whole) else { return Ok(()) };
                let mut entries = Vec::new();
                let code = if filter.present {
                    if [BASE, ADMINS, READERS].contains(&base.as_str()) {
                        entries.push(field(4, base.as_bytes()));
                        0
                    } else {
                        32
                    }
                } else {
                    let users = dir.lock().unwrap();
                    let group = filter.group.unwrap_or_default();
                    let sam = filter.equals.iter().find(|(k, _)| k == "sAMAccountName").map(|(_, v)| v.clone());
                    for (name, user) in &users.users {
                        let in_group = (group == ADMINS && user.admin) || (group == READERS && user.reader);
                        if !in_group || sam.as_ref().is_some_and(|s| s != name) || (filter.enabled_only && user.disabled) {
                            continue;
                        }
                        let dn = format!("CN={name},{BASE}");
                        let attribute = field(0x30, &[field(4, b"sAMAccountName"), field(0x31, &field(4, name.as_bytes()))].concat());
                        let attributes = if sam.is_some() { Vec::new() } else { attribute };
                        entries.push([field(4, dn.as_bytes()), field(0x30, &attributes)].concat());
                    }
                    0
                };
                for entry in entries {
                    let entry = if entry.first() == Some(&4) && filter.present {
                        [entry, field(0x30, &[])].concat()
                    } else {
                        entry
                    };
                    io.write_all(&message(id, 0x64, &entry)).await?;
                }
                io.write_all(&message(id, 0x65, &done(code))).await?;
            }
            _ => return Ok(()),
        }
    }
}
