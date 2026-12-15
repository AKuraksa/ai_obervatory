use crate::{Result, Settings, connect, contract::*, day, protocol::*, transport::*};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::{ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, net::TcpListener, sync::Arc, thread, time::Duration};

#[derive(Serialize, Deserialize)]
struct Keys {
    tls: Tls,
    ca: Vec<u8>,
    issuer: Vec<u8>,
    receipt: Vec<u8>,
}
fn keys() -> Result<Keys> {
    Ok(serde_json::from_slice(&fs::read("server.keys")?)?)
}
pub fn issuer() -> Result<Key> {
    Ok(Key::load(&keys()?.issuer))
}

pub fn initialize(cfg: &Settings) -> Result<()> {
    let mut db = connect("migrator", cfg.bootstrap.as_ref().ok_or("bootstrap")?)?;
    let mut tx = db.transaction()?;
    if tx
        .query_one("SELECT to_regclass('inventory.station') IS NOT NULL", &[])?
        .get::<_, bool>(0)
    {
        return Err("already initialized".into());
    }
    let key = KeyPair::generate()?;
    let mut root = CertificateParams::new(Vec::<String>::new())?;
    root.distinguished_name = rcgen::DistinguishedName::new();
    root.distinguished_name
        .push(rcgen::DnType::CommonName, "AI Observatory private CA");
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = root.self_signed(&key)?;
    let leaf = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec![cfg.endpoint.name.clone()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cfg.endpoint.name.clone());
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&leaf, &ca, &key)?;
    let k = Keys {
        tls: Tls {
            cert: cert.der().to_vec(),
            key: leaf.serialize_der(),
        },
        ca: ca.der().to_vec(),
        issuer: Key::generate(),
        receipt: Key::generate(),
    };
    fs::write("trust.json", serde_json::to_vec(&trust(&k, cfg))?)?;
    fs::write("admin-ca.crt", ca.pem())?;
    fs::write("server.keys", serde_json::to_vec(&k)?)?;
    tx.batch_execute(include_str!("../migrations/001.sql"))?;
    tx.batch_execute(include_str!("../migrations/004.sql"))?;
    for (role, password) in [
        ("reader", &cfg.reader),
        ("verifier", &cfg.verifier),
        ("publisher", &cfg.publisher),
        ("registrar", &cfg.registrar),
    ] {
        if password.len() != 64 || !password.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("credential".into());
        }
        tx.batch_execute(&format!("ALTER ROLE {role} PASSWORD '{password}'"))?;
    }
    tx.commit()?;
    Ok(())
}

// Persist secrets before sealing the plan. Keep old secrets until PostgreSQL
// has committed the closure, including when a restart crosses several days.
fn advance(password: &str, today: i32) -> Result<()> {
    let mut db = connect("publisher", password)?;
    let mut tx = db.transaction()?;
    let mut days: Vec<i32> = tx
        .query("SELECT d FROM vault.plan($1)", &[&today])?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut secrets = rusqlite::Connection::open("daily.sqlite")?;
    secrets.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; CREATE TABLE IF NOT EXISTS secrets(d INTEGER PRIMARY KEY, k BLOB NOT NULL)")?;
    let local = secrets.transaction()?;
    for d in today - 8..=today {
        if !days.contains(&d) {
            local.execute(
                "INSERT OR IGNORE INTO secrets VALUES(?1,?2)",
                rusqlite::params![d, random()],
            )?;
            days.push(d);
        }
    }
    let mut seals = Vec::new();
    for d in &days {
        let key: Vec<u8> =
            local.query_row("SELECT k FROM secrets WHERE d=?1", [d], |r| r.get(0))?;
        seals.push(hash(&key));
    }
    local.commit()?;
    tx.query_one("SELECT vault.advance($1,$2,$3)", &[&today, &days, &seals])?;
    tx.commit()?;
    secrets.execute("DELETE FROM secrets WHERE d<=?1", [today - 9])?;
    Ok(())
}

fn apply(packet: Packet, password: &str, trust: &Trust, receipt: &Key) -> Result<String> {
    let mut db = connect("verifier", password)?;
    let mut tx = db.transaction()?;
    let today: i32 = tx.query_one("SELECT vault.today()", &[])?.get(0);
    if today != day() {
        return Err("rollover".into());
    }
    let bytes: Vec<u8> = tx
        .query_one(
            "SELECT credential FROM vault.permit WHERE kid=$1",
            &[&packet.kid],
        )?
        .get(0);
    let grant: Grant = serde_json::from_slice(&bytes)?;
    let frame = grant
        .verify(&packet, &trust.issuer, today as u64)
        .ok_or("signature")?;
    if !trust.accepts(&grant, &grant.pk, today as u64) || !batch(&frame) {
        return Err("scope".into());
    }
    let local = rusqlite::Connection::open_with_flags(
        "daily.sqlite",
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let secret: Vec<u8> =
        local.query_row("SELECT k FROM secrets WHERE d=?1", [frame.2], |r| r.get(0))?;
    let vals: Vec<i32> = frame.4.iter().flatten().map(|&v| v as i32).collect();
    let tokens: Vec<_> = frame
        .4
        .iter()
        .map(|row| grant.witness(&secret, frame.2, row))
        .collect();
    let effect: String = tx
        .query_one(
            "SELECT vault.apply($1,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[
                &packet.kid,
                &(grant.scope as i32),
                &(grant.mask as i64),
                &(frame.2 as i32),
                &(frame.3 as i64),
                &hash(&packet.body),
                &vals,
                &tokens,
                &hash(&secret),
            ],
        )?
        .get(0);
    if !matches!(effect.as_str(), "applied" | "replayed") {
        return Err("apply".into());
    }

    tx.commit()?;
    Ok(grant.receipt(receipt, &frame))
}

fn trust(k: &Keys, cfg: &Settings) -> Trust {
    Trust {
        endpoint: cfg.endpoint.clone(),
        ca: k.ca.clone(),
        issuer: Key::load(&k.issuer).public(),
        receipt: Key::load(&k.receipt).public(),
    }
}
pub fn audience(cfg: &Settings) -> Result<String> {
    Ok(trust(&keys()?, cfg).audience())
}

fn enrollment(r: &Registration, pass: &str) -> Result<Answer> {
    let mut db = connect("registrar", pass)?;
    let kid = b(&hash(&r.pk));
    if let Some(row) = db.query_opt(
        "SELECT credential FROM inventory.approved WHERE kid=$1",
        &[&kid],
    )? {
        return Ok(Answer::Authorized(serde_json::from_slice(row.get(0))?));
    }
    if db
        .query_opt(
            "SELECT 1 FROM inventory.pending WHERE kid=$1 AND until_at>now()",
            &[&kid],
        )?
        .is_some()
    {
        return Ok(Answer::Pending);
    }
    let Some(code) = r.code.as_ref() else {
        return Ok(Answer::Rejected);
    };
    let mut tx = db.transaction()?;
    if tx.execute(
        "DELETE FROM inventory.invites WHERE digest=$1 AND until_at>clock_timestamp()",
        &[&hash(code.as_bytes())],
    )? != 1
    {
        return Ok(Answer::Rejected);
    }
    tx.execute("DELETE FROM inventory.pending WHERE until_at<=now()", &[])?;
    tx.execute(
        "INSERT INTO inventory.pending VALUES($1,$2,now()+interval '15 minutes')",
        &[&kid, &r.pk],
    )?;
    tx.commit()?;
    Ok(Answer::Pending)
}
type Config = Arc<rustls::ServerConfig>;
type Channel = StreamOwned<ServerConnection, Timed>;
fn listen(
    socket: TcpListener,
    tls: Config,
    handle: impl Fn(&mut Channel) -> Result<()> + Send + Sync + 'static,
) {
    let worker = Arc::new(handle);
    thread::spawn(move || {
        for tcp in socket.incoming().flatten() {
            if Arc::strong_count(&worker) > 24 {
                continue;
            }
            let Ok(conn) = ServerConnection::new(tls.clone()) else {
                continue;
            };
            let worker = worker.clone();
            thread::spawn(move || {
                let mut ch = StreamOwned::new(conn, Timed::new(tcp));
                let _ = worker(&mut ch);
            });
        }
    });
}
pub fn start(cfg: &Settings) -> Result<Config> {
    let k = keys()?;
    let t = trust(&k, cfg);
    if serde_json::to_vec(&t)? != fs::read("trust.json")? {
        return Err("endpoint changed".into());
    }
    let tls = k.tls.server()?;
    let ingest = TcpListener::bind((cfg.endpoint.ip, cfg.endpoint.ingest))?;
    let enroll = TcpListener::bind((cfg.endpoint.ip, cfg.endpoint.enroll))?;
    let mut published = day();
    advance(&cfg.publisher, published)?;
    let publisher = cfg.publisher.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(5));
            let next = day();
            if next > published && advance(&publisher, next).is_ok() {
                published = next
            }
        }
    });
    let registrar = cfg.registrar.clone();
    let pins = t.clone();
    listen(enroll, tls.clone(), move |ch| {
        let nonce = random();
        ch.write_all(&nonce)?;
        ch.flush()?;
        let r: Registration = serde_json::from_slice(&receive(&mut *ch)?)?;
        if r.nonce != b(&nonce) || !r.verify(&pins) {
            return Err("challenge".into());
        }
        respond(ch, &serde_json::to_vec(&enrollment(&r, &registrar)?)?)
    });
    let pass = cfg.verifier.clone();
    let receipt = Key::load(&k.receipt);
    listen(ingest, tls.clone(), move |ch| {
        let raw = receive(&mut *ch)?;
        let prefix = format!("ao-check|{}|", t.audience());
        if let Some(nonce) = raw.strip_prefix(prefix.as_bytes()) {
            if nonce.len() != 43
                || !nonce
                    .iter()
                    .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
            {
                return Err("probe".into());
            }
            return respond(ch, receipt.sign(&raw).as_bytes());
        }
        let packet = decode(&t.endpoint, &raw).ok_or("packet")?;
        let confirmation = apply(packet, &pass, &t, &receipt)?;
        respond(ch, &reply(&confirmation))
    });
    Ok(tls)
}
