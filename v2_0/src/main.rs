#![forbid(unsafe_code)]
#[allow(dead_code)]
mod contract;
mod dashboard;
mod devices;
#[allow(dead_code)]
mod protocol;
mod server;
#[allow(dead_code)]
mod transport;
mod web;
use postgres::{Client, Config, NoTls};
use protocol::day;
use std::time::Duration;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(serde::Deserialize)]
struct Settings {
    endpoint: protocol::Endpoint,
    reader: String,
    verifier: String,
    publisher: String,
    registrar: String,
    salt: [u8; 32],
    digest: [u8; 32],
    bootstrap: Option<String>,
}
fn connect(role: &str, password: &str) -> Result<Client> {
    let mut db = Config::new()
        .host("/run/ao-pg")
        .port(55404)
        .user(role)
        .password(password)
        .dbname("postgres")
        .connect_timeout(Duration::from_secs(3))
        .connect(NoTls)?;
    db.batch_execute("SET statement_timeout='5s'; SET lock_timeout='3s'")?;
    Ok(db)
}
fn run() -> Result<()> {
    if !cfg!(target_os = "linux") {
        return Err("Linux required".into());
    }
    let init = std::env::args().nth(1).as_deref() == Some("init");
    let cfg: Settings = if init {
        serde_json::from_reader(std::io::stdin().lock())?
    } else {
        serde_json::from_slice(&std::fs::read("config.json")?)?
    };
    cfg.endpoint.validate()?;
    if init {
        return server::initialize(&cfg);
    }
    if cfg.bootstrap.is_some() {
        return Err("configuration".into());
    }
    let tls = server::start(&cfg)?;
    web::serve(cfg, tls)
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("Interní chyba serveru.")));
    if let Err(e) = run() {
        let code = e
            .downcast_ref::<postgres::Error>()
            .and_then(|e| e.code())
            .map_or("", |c| c.code());
        eprintln!("Chyba spuštění serveru. {code}");
        std::process::exit(1)
    }
}
