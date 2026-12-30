//! AI Observatory server: receives agent reports and serves the dashboard.
//!
//! Configuration (environment, e.g. /etc/ai-observatory/server.env):
//!   AO_LISTEN          address to bind, default 0.0.0.0:8080
//!   AO_TLS_CERT        PEM certificate chain (leaf first)
//!   AO_TLS_KEY         matching PEM key
//!   AO_LISTEN_HTTP     optional plaintext address for older agents during migration
//!   AO_REQUIRE_STATION_KEY  reject reports without a station key when set to 1
//!   AO_DB              SQLite file, default /var/lib/ai-observatory/ao.db
//!   AO_TOKEN           shared token the agents send (required)
//!   AO_ADMIN_USER      dashboard login, default admin
//!   AO_ADMIN_PASSWORD  first administrator password, required on bootstrap
//!   AO_BASIC_AUTH      opt in to preemptive Basic for scripts (1)
//!   AO_ALLOW_HTTP_LOGIN  allow dashboard sign-in over plain HTTP from other hosts (1, debugging only)
//!   AO_SESSION_IDLE_SECONDS  idle session lifetime, default 28800
//!   AO_LDAP_URL        optional LDAPS controller (see README for domain, groups and trust)
//!   AO_RETENTION_DAYS  history kept for commands, usage and DNS, default 180
//!
//! AD, notifications, session idle time and retention can also be set on
//! /settings (stored in the database). A value in the environment wins.

pub mod charts;
mod admin;
mod auth;
mod backup;
mod settings;
use auth::Actor;
use axum::Extension;
mod coverage;
mod export;
mod db;
mod web;
mod web_usage;
mod filters;
mod risks;
mod score;
mod history;
mod notify;
mod availability;
mod tls;
use axum::serve::ListenerExt;
use filters::View;

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use rusqlite::Connection;

use proto::{Ack, Report};

type Database = Arc<Mutex<Connection>>;

struct AppState {
    require_station_key: bool,
    tls_pin: Option<String>,
    notifications: notify::Live,
    db: Database,
    reader: Database,
    token: String,
    auth: auth::Config,
    /// Dashboard settings (WP-26), including the retention period.
    settings: settings::Live,
    /// Agent build offered for download (filled by build.sh / install.sh).
    agent_dir: std::path::PathBuf,
}

/// Files the dashboard offers for download, nothing else from `agent_dir`.
const DOWNLOADS: &[(&str, &str)] = &[
    ("ao-agent.exe", "application/vnd.microsoft.portable-executable"),
    ("Install-AOAgent.ps1", "text/plain; charset=utf-8"),
    ("Uninstall-AOAgent.ps1", "text/plain; charset=utf-8"),
];

impl AppState {
    /// Version of the agent build in `agent_dir`, from the `ao-agent.version` file.
    fn available_agent(&self) -> Option<String> {
        if !self.agent_dir.join("ao-agent.exe").is_file() {
            return None;
        }
        let v = std::fs::read_to_string(self.agent_dir.join("ao-agent.version")).ok()?;
        let v = v.trim();
        (!v.is_empty() && v.len() < 100).then(|| v.to_string())
    }

    // Read the actual download, including any signature. A replacement can
    // have the same version. Keep disk I/O off the async and SQLite workers.
    async fn offered_agent(self: &Arc<Self>) -> (Option<String>, Option<String>) {
        let st = self.clone();
        tokio::task::spawn_blocking(move || {
            let version = st.available_agent();
            let sha = version.as_ref().and_then(|_| file_sha256(&st.agent_dir.join("ao-agent.exe")).ok());
            (version, sha)
        }).await.unwrap_or_default()
    }
}

fn file_sha256(path: &std::path::Path) -> std::io::Result<String> {
    use ring::digest::{Context, SHA256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut digest = Context::new(&SHA256);
    let mut buf = [0; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        digest.update(&buf[..n]);
    }
    Ok(proto::station::hex(digest.finish().as_ref()))
}

type Shared = Arc<AppState>;

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn env(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

/// Every answer on `/api/v1/report` passes through here, also axum's own
/// rejections (body too large, unsupported method): the station learns only
/// `{"ok":true}` or `{"ok":false}` and the HTTP status. Reasons stay in the
/// server log (WP-35).
async fn bare_ack(response: Response) -> Response {
    let status = response.status();
    (status, Json(Ack { ok: status.is_success(), message: String::new() })).into_response()
}

/// Logs why a report was refused, without the token or the station key.
fn refuse(status: StatusCode, ip: std::net::IpAddr, reason: &str) -> StatusCode {
    eprintln!("report odmítnut ({ip}, {}): {reason}", status.as_u16());
    status
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty() && h.len() <= 63 && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

async fn ingest(State(st): State<Shared>, ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(https): axum::Extension<bool>, headers: HeaderMap,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>) -> StatusCode {
    let peer = addr.ip();
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    if auth.strip_prefix("Bearer ") != Some(st.token.as_str()) {
        return refuse(StatusCode::UNAUTHORIZED, peer, "neplatný token");
    }
    let body = match body {
        Ok(b) => b,
        Err(e) => return refuse(e.status(), peer, &format!("tělo nelze přečíst: {}", e.body_text())),
    };
    let mut keys = headers.get_all(proto::station::HEADER).iter();
    let key = match (keys.next(), keys.next()) {
        (None, _) => proto::station::presented(None),
        (Some(value), None) => proto::station::presented(Some(value.to_str().unwrap_or(""))),
        _ => proto::station::Presented::Malformed,
    };
    let report: Report = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, peer, &format!("neplatný JSON: {e}")),
    };
    if !valid_hostname(&report.hostname) {
        return refuse(StatusCode::BAD_REQUEST, peer, "neplatný hostname");
    }
    let hostname = report.hostname.clone();
    let admin_list_reported = admin::inventory_reported(&report, &body);
    let ip = addr.ip().to_string();
    let mut conn = st.db.clone().lock_owned().await;
    let res = tokio::task::spawn_blocking(move || {
        let config = st.notifications.get();
        let context = db::Reception { ip: &ip, now: now(), https, config: config.as_deref(),
            key, admin_list_reported, required: st.require_station_key };
        db::receive(&mut conn, &report, context).map(|result| (report, result))
    })
    .await;
    match res {
        Ok(Ok((_, db::Outcome::Malformed))) =>
            refuse(StatusCode::BAD_REQUEST, peer, &format!("{hostname}: neplatný formát klíče stanice")),
        Ok(Ok((_, db::Outcome::Required))) =>
            refuse(StatusCode::FORBIDDEN, peer, &format!("{hostname}: chybí povinný klíč stanice")),
        Ok(Ok((_, db::Outcome::Refused))) => refuse(StatusCode::FORBIDDEN, peer,
            &format!("{hostname}: klíč stanice nesouhlasí s vazbou (zrušit vazbu lze v detailu stanice)")),
        Ok(Ok((r, db::Outcome::Accepted(true)))) => {
            println!(
                "report {} ({}): {} nástrojů, {} nálezů, {} událostí",
                r.hostname, peer, r.installs.len(), r.findings.len(), r.activity.len()
            );
            StatusCode::OK
        }
        Ok(Ok((r, db::Outcome::Accepted(false)))) => {
            // The agent resent a batch whose first delivery arrived; confirm it so the agent drops it.
            println!("report {} ({}): opakovaná dávka {}, události už jsou uložené", r.hostname, peer, r.report_id);
            StatusCode::OK
        }
        Ok(Err(e)) => refuse(StatusCode::INTERNAL_SERVER_ERROR, peer, &format!("{hostname}: chyba databáze: {e}")),
        Err(e) => refuse(StatusCode::INTERNAL_SERVER_ERROR, peer, &format!("{hostname}: interní chyba: {e}")),
    }
}

fn same_origin(headers: &HeaderMap, https: bool) -> bool {
    if headers.get_all("sec-fetch-site").iter().any(|v| v != "same-origin" && v != "none") {
        return false;
    }
    // Older clients may omit both headers. Reject opaque or malformed origins.
    headers.get_all(header::ORIGIN).iter().all(|value| {
        let Some(origin) = value.to_str().ok().and_then(|v| v.parse::<axum::http::Uri>().ok()) else {
            return false;
        };
        origin.scheme_str() == Some(if https { "https" } else { "http" })
            && origin.path() == "/" && origin.query().is_none()
            && origin.authority().is_some_and(|a| headers.get(header::HOST).is_some_and(|h| h == a.as_str()))
    })
}

// Queue readers asynchronously so waiting pages cannot exhaust the blocking pool.
// A single deferred transaction keeps the whole page on one WAL snapshot.
async fn read_dashboard(st: &Shared, render: impl FnOnce(&Connection) -> Response + Send + 'static) -> Response {
    let viewer = auth::VIEWER.try_with(Clone::clone).ok();
    // Task-locals do not cross into the blocking pool: carry them over.
    let prefs = web::Prefs::current();
    let mut reader = st.reader.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || {
        let Ok(tx) = reader.transaction() else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
        web::PREFS.sync_scope(prefs, || match viewer {
            Some(user) => auth::VIEWER.sync_scope(user, || render(&tx)),
            None => render(&tx),
        })
    }).await.unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn page(st: &Shared, render: impl FnOnce(&Connection) -> String + Send + 'static) -> Response {
    read_dashboard(st, move |c| Html(render(c)).into_response()).await
}

async fn p_overview(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    let (available, sha) = st.offered_agent().await;
    page(&st, move |c| {
        let mut v = View::new(c, &q, "/", now());
        v.available_sha256 = sha;
        v.available_agent = available;
        web::overview(c, &v)
    }).await
}
async fn p_coverage(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    read_dashboard(&st, move |c| match coverage::page(c, now(), q.get("ou").map(String::as_str).unwrap_or("")) {
        Ok(html) => Html(html).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Pokrytí nelze načíst.").into_response(),
    })
    .await
}

async fn p_coverage_import(State(st): State<Shared>, Extension(actor): Extension<Actor>, headers: HeaderMap, body: Bytes) -> Response {
    let kind = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let computers = match coverage::file(kind, &body).and_then(coverage::parse) {
        Ok(list) => list,
        Err(message) => {
            let b = format!(r#"<h1>Import se nezdařil</h1><p>{}</p><a href="/coverage">Zpět na pokrytí</a>"#, web::esc(message));
            return (StatusCode::BAD_REQUEST, Html(web::layout("Chyba importu", "/coverage", &b))).into_response();
        }
    };
    auth::admin_write(&st, actor, move |tx, actor| {
        coverage::replace(tx, computers)?;
        actor.log(tx, "coverage.import", "AD")?;
        Ok(Redirect::to("/coverage").into_response())
    }).await
}

async fn p_hosts(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    let (available, sha) = st.offered_agent().await;
    let state = st.clone();
    page(&st, move |c| {
        let mut v = View::new(c, &q, "/hosts", now());
        if auth::show_controls() {
            v.tls_install = state.tls_pin.as_ref().map(|pin| (state.settings.install_url(c), pin.clone()));
        }
        v.available_agent = available;
        v.available_sha256 = sha;
        web::hosts(c, &v)
    }).await
}
async fn p_host(State(st): State<Shared>, Extension(actor): Extension<Actor>, Path(h): Path<String>, Query(q): Query<filters::Query>) -> Response {
    let can_unbind = actor.admin && !st.auth.disabled;
    let target = h.clone();
    let response = read_dashboard(&st, move |c| {
        let mut view = View::new(c, &q, "/host", now());
        view.can_unbind = can_unbind;
        view.host = h;
        match web::host(c, &view) {
            Some(html) => Html(html).into_response(),
            None => (StatusCode::NOT_FOUND, Html(web::layout("Nenalezeno", "/hosts", "<h1>Stanice nenalezena</h1>"))).into_response(),
        }
    }).await;
    auth::viewed(&st, actor, "host.view", target, response).await
}
async fn p_unbind(State(st): State<Shared>, Extension(actor): Extension<Actor>, Path(h): Path<String>, Form(form): Form<filters::Query>) -> Response {
    if !valid_hostname(&h) || form.get("confirm").map(|s| s.trim()) != Some(h.as_str()) {
        return (StatusCode::BAD_REQUEST, "Název stanice nesouhlasí. Vazba zůstala zachována.").into_response();
    }
    auth::admin_write(&st, actor, move |tx, actor| {
        let expected = form.get("fingerprint").map(String::as_str).unwrap_or("");
        if !db::unbind(tx, &h, expected)? {
            return Ok((StatusCode::CONFLICT, "Vazba již neodpovídá. Obnovte detail stanice.").into_response());
        }
        actor.log(tx, "host.unbind", &h)?;
        Ok(Redirect::to(&format!("/host/{h}")).into_response())
    }).await
}

async fn p_host_confirm(State(st): State<Shared>, Path(h): Path<String>) -> Response {
    read_dashboard(&st, move |c| {
        if db::host_exists(c, &h) {
            Html(web::confirm_delete(&h, false)).into_response()
        } else {
            (StatusCode::NOT_FOUND, Html(web::layout("Nenalezeno", "/hosts", "<h1>Stanice nenalezena</h1>"))).into_response()
        }
    }).await
}
async fn p_host_delete(State(st): State<Shared>, Extension(actor): Extension<Actor>, Path(h): Path<String>, Form(form): Form<filters::Query>) -> Response {
    if !valid_hostname(&h) || form.get("confirm").map(|s| s.trim()) != Some(h.as_str()) {
        return (StatusCode::BAD_REQUEST, Html(web::confirm_delete(&h, true))).into_response();
    }
    auth::admin_write(&st, actor, move |tx, actor| {
        if db::host_exists(tx, &h) {
            db::delete_host_data(tx, &h)?;
            actor.log(tx, "host.delete", &h)?;
        }
        Ok(Redirect::to("/hosts").into_response())
    }).await
}
async fn p_users(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    page(&st, move |c| web::users(c, &View::new(c, &q, "/users", now()))).await
}
async fn p_user(State(st): State<Shared>, Extension(actor): Extension<Actor>, Query(q): Query<filters::Query>) -> Response {
    if q.get("name").is_none_or(|name| name.is_empty()) {
        return Redirect::to("/users").into_response();
    }
    let target = q["name"].clone();
    // Do not copy arbitrary query text into the audit log.
    let response = read_dashboard(&st, move |c| {
        let known = c.query_row("SELECT EXISTS(
            SELECT 1 FROM user_ous WHERE user=?1 UNION ALL SELECT 1 FROM installs WHERE user=?1
            UNION ALL SELECT 1 FROM activity WHERE user=?1 UNION ALL SELECT 1 FROM usage WHERE user=?1
            UNION ALL SELECT 1 FROM mcp WHERE user=?1 UNION ALL SELECT 1 FROM findings WHERE user=?1
            UNION ALL SELECT 1 FROM web_use_daily WHERE user=?1
            UNION ALL SELECT 1 FROM hosts,json_each(sessions) WHERE value->>'user'=?1
            UNION ALL SELECT 1 FROM hosts,json_each(profiles) WHERE value=?1)",
            [&q["name"]], |r| r.get::<_, bool>(0));
        match known {
            Ok(true) => Html(web::user(c, &View::new(c, &q, "/user", now()))).into_response(),
            Ok(false) => (StatusCode::NOT_FOUND, "Uživatel nenalezen.").into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }).await;
    auth::viewed(&st, actor, "user.view", target, response).await
}
async fn p_tools(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    page(&st, move |c| web::tools(c, &View::new(c, &q, "/tools", now()))).await
}
async fn p_tool(State(st): State<Shared>, Path(id): Path<String>, Query(q): Query<filters::Query>) -> Response {
    page(&st, move |c| {
        let mut view = View::new(c, &q, "/tool", now());
        view.id = id;
        web::tool(c, &view)
    }).await
}
async fn p_finding(State(st): State<Shared>, Path(id): Path<i64>) -> Response {
    read_dashboard(&st, move |c| match risks::detail(c, id) {
        Ok(Some(html)) => Html(html).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }).await
}

async fn p_change_finding(State(st): State<Shared>, Extension(actor): Extension<Actor>, Path(id): Path<i64>, Form(form): Form<filters::Query>) -> Response {
    auth::admin_write(&st, actor, move |tx, actor| {
        let field = |key| form.get(key).map(String::as_str).unwrap_or("");
        if !db::change_finding(tx, id, field("state"), field("note"), now())? {
            return Ok((StatusCode::BAD_REQUEST, "Stav nelze uložit. Přijaté riziko vyžaduje poznámku do 2 000 znaků.").into_response());
        }
        actor.log(tx, &format!("finding.{}", field("state")), &id.to_string())?;
        Ok(Redirect::to(&format!("/finding/{id}")).into_response())
    }).await
}

async fn p_findings(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    page(&st, move |c| web::findings(c, &View::new(c, &q, "/findings", now()))).await
}
async fn p_activity(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    page(&st, move |c| web::activity(c, &View::new(c, &q, "/activity", now()))).await
}
async fn p_mcp(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    page(&st, move |c| web::mcp(c, &View::new(c, &q, "/mcp", now()))).await
}
async fn p_web(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    page(&st, move |c| web::web(c, &View::new(c, &q, "/web", now()))).await
}
async fn p_export(State(st): State<Shared>, Extension(actor): Extension<Actor>, Path(file): Path<String>,
    Query(query): Query<filters::Query>) -> Response {
    let offered = if query.contains_key("agent") { st.offered_agent().await } else { (None, None) };
    let mut response = read_dashboard(&st, move |c| {
        export::download(c, file.strip_suffix(".csv").unwrap_or(&file), &query, offered)
    }).await;
    let Some(export::AuditTarget(target)) = response.extensions_mut().remove() else {
        return response;
    };
    auth::viewed(&st, actor, "export", target, response).await
}

async fn p_download(State(st): State<Shared>, Path(file): Path<String>) -> Response {
    let Some((name, mime)) = DOWNLOADS.iter().find(|(n, _)| *n == file) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // About 1 MB, read rarely by an administrator: a blocking read is fine.
    match std::fs::read(st.agent_dir.join(name)) {
        Ok(bytes) => (
            [(header::CONTENT_TYPE, mime.to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Soubor na serveru není. Sestavte agenta: bash build.sh update").into_response(),
    }
}

async fn health(State(st): State<Shared>) -> Response {
    Json(serde_json::json!({ "ok": true, "version": proto::version(), "agent": st.available_agent() })).into_response()
}

fn connections(path: &str) -> rusqlite::Result<(Database, Database)> {
    let writer = db::open(path)?;
    // An anonymous in-memory database exists only on its original connection.
    let reader = match writer.path() {
        Some(file) if !file.is_empty() => {
            let c = Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            db::register_order(&c)?;
            Some(Arc::new(Mutex::new(c)))
        }
        _ => None,
    };
    let writer = Arc::new(Mutex::new(writer));
    Ok((writer.clone(), reader.unwrap_or(writer)))
}

fn maintain(c: &mut Connection, at: i64, retention_days: i64) {
    if let Err(e) = history::refresh(c, at, retention_days) {
        eprintln!("Výpočet historie selhal: {e}");
    }
    if let Err(e) = db::cleanup(c, at, retention_days) {
        eprintln!("cleanup: {e}");
    }
}

#[tokio::main]
async fn main() {
    let db_path = env("AO_DB", "/var/lib/ai-observatory/ao.db");
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !args.is_empty() {
        let target = match args.as_slice() {
            [cmd, path] if cmd == "backup" && !path.is_empty() => Some(std::path::Path::new(path)),
            [cmd] if cmd == "backup-before-update" => None,
            _ => {
                eprintln!("Použití: ao-server [backup <cíl>]");
                std::process::exit(2);
            }
        };
        let db = std::path::Path::new(&db_path);
        if matches!(db.try_exists(), Ok(false)) {
            if target.is_none() {
                println!("Databáze {db_path} zatím neexistuje, záloha se přeskakuje.");
                return;
            }
            eprintln!("Zálohování selhalo: Databáze {db_path} neexistuje.");
            std::process::exit(1);
        }
        match backup::create(db, target) {
            Ok(path) => println!("Záloha databáze: {}", path.display()),
            Err(e) => {
                eprintln!("Zálohování selhalo: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let listen = env("AO_LISTEN", "0.0.0.0:8080");
    let token = env("AO_TOKEN", "");
    let agent_dir = std::path::PathBuf::from(env("AO_AGENT_DIR", "/usr/local/share/ai-observatory"));

    if token.len() < 16 {
        eprintln!("AO_TOKEN musí mít alespoň 16 znaků.");
        std::process::exit(2);
    }
    let http = env("AO_LISTEN_HTTP", "");
    let identity = tls::load(&env("AO_TLS_CERT", ""), &env("AO_TLS_KEY", ""), &http)
        .unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2) });
    let tls_pin = identity.as_ref().map(|id| id.pin.clone());
    let listener = bind(&listen).await;
    let legacy = if http.is_empty() { None } else { Some(bind(&http).await) };
    let (db, reader) = match connections(&db_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Nelze otevřít databázi {db_path}: {e}");
            std::process::exit(1);
        }
    };
    // server.env first, then values saved on /settings. A bad value from the
    // environment stops the server as before, a bad stored value only turns
    // its feature off so the administrator can still sign in and fix it.
    let settings = settings::Live::new(&listen, identity.is_some());
    let stored = settings::load(&*db.lock().await).unwrap_or_else(|e| {
        eprintln!("Nastavení z databáze nelze načíst, platí server.env a výchozí hodnoty: {e}");
        Default::default()
    });
    let boot = settings.boot(&stored).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2) });
    let auth = auth::Config::from_env(&mut *db.lock().await, boot.directory, boot.idle)
        .unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2) });
    if auth.http_login && identity.is_none() {
        eprintln!("POZOR: AO_ALLOW_HTTP_LOGIN=1, přihlášení do nástěnky jde po síti nešifrovaně. Jen pro vývoj a ladění.");
    } else if auth.http_login {
        eprintln!("AO_ALLOW_HTTP_LOGIN nemá účinek, nástěnka běží na HTTPS.");
    }
    {
        let mut c = db.lock().await;
        let tx = c.transaction().expect("admin transaction");
        admin::refresh(&tx, now(), boot.notifications.as_ref()).expect("admin policy");
        tx.commit().expect("admin commit");
    }
    maintain(&mut *db.lock().await, now(), settings.retention());
    let notifications = notify::Live::new(boot.notifications);
    let require_station_key = match env("AO_REQUIRE_STATION_KEY", "0").as_str() {
        "0" => false, "1" => true,
        _ => { eprintln!("AO_REQUIRE_STATION_KEY musí být 0 nebo 1."); std::process::exit(2) }
    };
    let state: Shared = Arc::new(AppState { require_station_key, tls_pin, db, reader, token, auth, settings, agent_dir, notifications });

    // Re-evaluate dated exceptions on the first tick of each local day.
    // Record timeouts even without dashboard traffic or notification channels.
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut day = db::day_of(now());
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                every.tick().await;
                let mut c = st.db.clone().lock_owned().await;
                let config = st.notifications.get();
                let at = now();
                let today = db::day_of(at);
                let changed = today != day;
                match tokio::task::spawn_blocking(move || {
                    let tx = c.transaction()?;
                    if changed {
                        admin::refresh(&tx, at, config.as_deref())?;
                    } else {
                        admin::expire(&tx, at)?;
                    }
                    tx.commit()?;
                    availability::check(&mut c, at, config.as_deref())
                }).await {
                    Ok(Ok(())) => day = today,
                    Ok(Err(e)) => eprintln!("Kontrola dostupnosti stanic selhala: {e}"),
                    Err(e) => eprintln!("availability: {e}"),
                }
            }
        });
    }

    // Refresh today's snapshot and enforce retention together every hour.
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
            every.tick().await; // Startup already ran cleanup.
            loop {
                every.tick().await;
                let mut c = st.db.clone().lock_owned().await;
                let days = st.settings.retention();
                if let Err(e) = tokio::task::spawn_blocking(move || maintain(&mut c, now(), days)).await {
                    eprintln!("maintenance: {e}");
                }
            }
        });
    }

    // With an AD service account, end sessions of accounts that lost their
    // group or were disabled, without waiting for the next sign-in.
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(auth::RECHECK);
            every.tick().await;
            loop {
                every.tick().await;
                match auth::recheck(&st).await {
                    Ok(0) => (),
                    Ok(n) => println!("Kontrola členství v AD: změněn přístup {n} účtů."),
                    Err(_) => eprintln!("Kontrola členství v AD selhala."),
                }
            }
        });
    }

    notify::start(state.clone());
    let scheme = if identity.is_some() { "https" } else { "http" };
    println!("AI Observatory server {} naslouchá na {scheme}://{listen} (databáze {db_path})", proto::version());
    if legacy.is_some() {
        eprintln!("Přechodný port http://{http} pro agenty je nešifrovaný.");
    }
    if let Err(e) = serve(state, listener, identity, legacy, shutdown()).await {
        eprintln!("server: {e}");
        std::process::exit(1);
    }
}

async fn bind(address: &str) -> tokio::net::TcpListener {
    tokio::net::TcpListener::bind(address).await.unwrap_or_else(|e| {
        eprintln!("Nelze naslouchat na {address}: {e}");
        std::process::exit(1)
    })
}

async fn shutdown() {
    let ctrl = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
        tokio::select! { _ = ctrl => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    let _ = ctrl.await;
}

fn routes(state: Shared, https: bool, admin: bool) -> Router {
    let api = Router::new()
        // `layer`, not `route_layer`: it also covers the 405 answer for other methods.
        .route("/api/v1/report", post(ingest).layer(middleware::map_response(bare_ack)))
        .route("/health", get(health))
        .layer(axum::Extension(https));
    let app = if admin { api.merge(dashboard(state.clone())) } else { api };
    app.layer(DefaultBodyLimit::max(16 << 20)).with_state(state)
}

async fn serve(state: Shared, listener: tokio::net::TcpListener, identity: Option<tls::Identity>,
    legacy: Option<tokio::net::TcpListener>, stop: impl std::future::Future<Output=()> + Send + 'static)
    -> std::io::Result<()> {
    let app = routes(state.clone(), identity.is_some(), true)
        .into_make_service_with_connect_info::<SocketAddr>();
    let Some(identity) = identity else {
        return axum::serve(listener, app).with_graceful_shutdown(stop).await;
    };
    let socket = tls::Https::new(listener, identity).tap_io(|tls| {
        let _ = tls.get_ref().0.set_nodelay(true);
    });
    let secure = axum::serve(socket, app);
    let Some(http) = legacy else {
        return secure.with_graceful_shutdown(stop).await;
    };
    let api = routes(state, false, false).into_make_service_with_connect_info::<SocketAddr>();
    let (signal, mut rx) = tokio::sync::watch::channel(());
    let https = secure.with_graceful_shutdown(async move { stop.await; drop(signal); });
    let http = axum::serve(http, api).with_graceful_shutdown(async move { let _ = rx.changed().await; });
    tokio::try_join!(async { https.await }, async { http.await })?;
    Ok(())
}

fn dashboard(state: Shared) -> Router<Shared> {
    Router::new()
        .route("/", get(p_overview))
        .route("/notifications", get(notify::dashboard))
        .route("/notifications/test", post(notify::test_message))
        .route("/hosts", get(p_hosts))
        .route("/coverage", get(p_coverage))
        .route("/coverage/import", post(p_coverage_import).layer(DefaultBodyLimit::max(coverage::MAX_UPLOAD)))
        .route("/host/{h}", get(p_host))
        .route("/host/{h}/unbind", post(p_unbind))
        .route("/host/{h}/delete", get(p_host_confirm).post(p_host_delete))
        .route("/users", get(p_users))
        .route("/user", get(p_user))
        .route("/tools", get(p_tools))
        .route("/tool/{id}", get(p_tool))
        .route("/findings", get(p_findings))
        .route("/finding/{id}", get(p_finding).post(p_change_finding))
        .route("/catalog", get(|| async { Html(risks::catalog()) }))
        .route("/activity", get(p_activity))
        .route("/mcp", get(p_mcp))
        .route("/web", get(p_web))
        .route("/export/{file}", get(p_export))
        .route("/download/{file}", get(p_download))
        .route("/settings", get(settings::show).post(settings::submit).layer(DefaultBodyLimit::max(96 * 1024)))
        .merge(auth::routes())
        .route_layer(middleware::from_fn_with_state(state, auth::access))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::*;

    fn sample(findings: bool) -> Report {
        Report {
            protocol: PROTOCOL,
            agent_version: "test".into(),
            hostname: "LAB-PC01".into(),
            domain: "lab.example".into(),
            os: "Windows 11".into(),
            generated_at: now(),
            sessions: vec![Session { user: "LAB\\alice".into(), state: "active".into(), ..Default::default() }],
            profiles: vec!["LAB\\alice".into()],
            installs: vec![Install { tool: "claude-code".into(), name: "Claude Code".into(), category: "cli".into(), user: Some("LAB\\alice".into()), sessions_7d: Some(4), ..Default::default() }],
            findings: if findings {
                vec![Finding { tool: "claude-code".into(), user: Some("LAB\\alice".into()), severity: Severity::High, code: "claude.bypass-permissions".into(), title: "Claude Code: bez potvrzování".into(), detail: "defaultMode=bypassPermissions".into(), source: "settings.json".into(), ..Default::default() }]
            } else {
                vec![]
            },
            mcp_servers: vec![McpServer { client: "claude-desktop".into(), user: Some("LAB\\alice".into()), name: "nmap<script>".into(), transport: "stdio".into(), command: "npx".into(), tags: vec!["network-scan".into()], ..Default::default() }],
            usage: vec![Usage { tool: "claude-code".into(), user: Some("LAB\\alice".into()), seconds: 600 }],
            activity: vec![Activity { ts: now(), user: Some("LAB\\alice".into()), agent: "claude-code".into(), process: "nmap.exe".into(), cmdline: "nmap -sn 10.0.0.0/24".into(), chain: "claude.exe > nmap.exe".into(), tags: vec!["network-scan".into()], severity: Severity::High, count: 1 }],
            web: vec![WebHit { domain: "chatgpt.com".into(), service: "ChatGPT".into(), samples: 3, ..Default::default() }],
            ..Default::default()
        }
    }

    #[test]
    fn admin_filters_preserve_unknowns_and_members_are_a_snapshot() {
        let mut c = test_support::schema(21);
        c.execute_batch("INSERT INTO hosts(hostname,first_seen,last_seen) VALUES ('LEGACY',1,2)").unwrap();
        db::migrate(&mut c).unwrap();
        let mut r = sample(false);
        for (host, flag) in [("YES",Some(true)),("NO",Some(false)),("OLD",None)] {
            r.hostname = host.into();
            r.sessions[0].local_admin = flag;
            r.sessions[0].user = format!("LAB\\{host}");
            r.installs[0].user = Some(r.sessions[0].user.clone());
            r.local_admins = vec!["LAB\\<group>".into(); 201];
            r.activity.clear();
            r.usage.clear();
            r.mcp_servers.clear();
            db::ingest(&mut c,&r,"127.0.0.1",1_800_000_000).unwrap();
        }
        for (filter, expected) in [("yes","YES"),("no","NO"),("unknown","OLD")] {
            let hosts = web::hosts(&c,&filtered(&c,&format!("/hosts?admin={filter}")));
            let users = web::users(&c,&filtered(&c,&format!("/users?admin={filter}")));
            for host in ["YES","NO","OLD"] {
                assert_eq!(hosts.contains(&format!(">{host}</a>")), host==expected, "{filter} {host}");
                assert_eq!(users.contains(&format!(">LAB\\{host}</a>")), host==expected, "{filter} {host}");
            }
            assert!(hosts.contains("LEGACY") == (filter=="unknown"));
            assert!(users.contains(&format!("admin={filter}&amp;table=users")));
        }
        assert!(web::overview(&c,&filtered(&c,"/")).contains("Admini s AI: 1"));
        let mut v=filtered(&c,"/host");
        v.host="OLD".into();
        assert_eq!(web::host(&c,&v).unwrap().matches("LAB\\&lt;group&gt;").count(),200);
        r.local_admins.clear();
        db::ingest(&mut c,&r,"127.0.0.1",1_800_000_001).unwrap();
        assert!(!web::host(&c,&v).unwrap().contains("&lt;group&gt;"));
        r.hostname="YES".into();
        r.sessions.clear();
        db::ingest(&mut c,&r,"127.0.0.1",1_800_000_002).unwrap();
        assert!(web::hosts(&c,&filtered(&c,"/hosts?admin=yes")).contains(">YES</a>"));
        assert!(web::users(&c,&filtered(&c,"/users?admin=yes")).contains(r">LAB\YES</a>"));
    }

    #[test]
    fn stations_sort_before_paging_and_inside_user_lists() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        for n in (1..=30).rev() {
            r.hostname = format!("LAB{n}");
            db::ingest(&mut c,&r,"127.0.0.1",now()).unwrap();
        }
        for page in [web::hosts(&c,&filtered(&c,"/hosts")), web::users(&c,&filtered(&c,"/users")),
            web::findings(&c,&filtered(&c,"/findings?sort=host")), web::export(&c,"hosts").unwrap()] {
            assert!(page.find("LAB2").unwrap() < page.find("LAB10").unwrap());
        }
        let desc = web::hosts(&c,&filtered(&c,"/hosts?sort=host&dir=desc"));
        assert!(desc.find("LAB30").unwrap() < desc.find("LAB9").unwrap());
        assert!(!desc.contains(">LAB2<"));
        assert!(db::host_order("X02A9","X2A10").is_lt());
    }

    #[test]
    fn ou_snapshot_limits_legacy_and_non_domain_reports() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(false);
        r.computer_dn = "Ž".repeat(1025);
        r.computer_ou = "Ř".repeat(513);
        r.user_ous = (0..205).map(|i| UserOu { user: i.to_string(), dn: r.computer_dn.clone(), ou: r.computer_ou.clone() }).collect();
        db::ingest(&mut c, &r, "127.0.0.1", 1).unwrap();
        let sizes = |c: &Connection| c.query_row("SELECT length(computer_dn),length(computer_ou),
            (SELECT count(*) FROM user_ous WHERE length(dn)=1024 AND length(ou)=512) FROM hosts", [],
            |r| Ok((r.get::<_, i64>(0)?,r.get::<_, i64>(1)?,r.get::<_, i64>(2)?))).unwrap();
        assert_eq!(sizes(&c), (1024,512,200));
        for json in [r#"{"hostname":"LAB-PC01"}"#, r#"{"hostname":"LAB-PC01","computer_dn":"","computer_ou":"","user_ous":[]}"#] {
            db::ingest(&mut c, &serde_json::from_str(json).unwrap(), "127.0.0.1", 2).unwrap();
            assert_eq!(sizes(&c), (0,0,0));
            assert_eq!(c.query_row("SELECT count(*) FROM user_ous", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        }
    }

    #[test]
    fn ou_filter_is_literal_and_covers_all_dashboard_sources() {
        let mut c = db::open(":memory:").unwrap();
        for (i, path) in ["Firma/Praha", "Firma/Praha/IT", "Firma/Prahax", "Firma/%_/IT"].iter().enumerate() {
            let mut r = sample(true);
            r.hostname = format!("LAB{i}");
            r.computer_ou = path.to_string();
            db::ingest(&mut c, &r, "127.0.0.1", 100).unwrap();
        }
        let v = filtered(&c, "/hosts?ou=Firma%2FPraha");
        for sql in ["SELECT count(*) FROM hosts", "SELECT count(*) FROM findings", "SELECT count(*) FROM activity",
                    "SELECT count(*) FROM mcp", "SELECT count(*) FROM usage", "SELECT count(*) FROM installs", "SELECT count(*) FROM web"] {
            assert_eq!(v.count(&c, sql), 2, "{sql}");
        }
        let html = web::hosts(&c, &v);
        assert!(html.contains("LAB1") && !html.contains("LAB2") && html.contains("amp;ou=Firma%2FPraha"));
        let v = filtered(&c, "/hosts?ou=Firma%2F%25_");
        assert_eq!(v.count(&c, "SELECT count(*) FROM hosts"), 1);
    }

    #[test]
    fn latest_user_ou_is_global_and_escaped_in_html_and_csv() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(false);
        r.computer_ou = "=IT<&>".into();
        r.computer_dn = "+CN=\"Lab\"".into();
        r.user_ous.push(UserOu { user: "LAB\\alice".into(), dn: r"CN=Novák\, Jan,OU=Účetnictví".into(), ou: "Old".into() });
        db::ingest(&mut c, &r, "127.0.0.1", 1).unwrap();
        r.hostname = "NEW".into();
        r.computer_ou = "Other".into();
        r.user_ous[0].ou = "@Účetnictví<script>".into();
        db::ingest(&mut c, &r, "127.0.0.1", 2).unwrap();
        let v = filtered(&c, "/users?ou=%3DIT%3C%26%3E");
        let html = web::users(&c, &v);
        assert!(html.contains(r"CN=Novák\, Jan") && html.contains("@Účetnictví&lt;script&gt;"));
        assert!(web::hosts(&c, &v).contains("+CN=&quot;Lab&quot;"));
        assert!(web::export(&c,"hosts").unwrap().contains("\"'=IT<&>\";\"'+CN=\"\"Lab\"\"\""));
        assert!(web::export(&c,"users").unwrap().contains("\"'@Účetnictví"));
        db::delete_host(&mut c, "NEW").unwrap();
        assert!(web::users(&c, &v).contains(">Old</span>"));
    }

    #[test]
    fn accepted_decision_survives_tool_changes_absence_and_return() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        db::ingest(&mut c, &r, "127.0.0.1", 1).unwrap();
        let detail = risks::detail(&c, 1).unwrap().unwrap();
        assert!(detail.contains("Proč je to riziko") && detail.contains("Jak to napravit") && detail.contains("<pre>"));
        assert!(!db::change_finding(&c, 1, "accepted", " ", 2).unwrap());
        assert!(!db::change_finding(&c, 1, "bad", "", 2).unwrap());
        assert!(db::change_finding(&c, 1, "accepted", "=test</textarea>", 123456).unwrap());
        r.findings[0].tool = "renamed".into();
        db::ingest(&mut c, &r, "127.0.0.1", 123457).unwrap();
        let detail = risks::detail(&c, 1).unwrap().unwrap();
        assert!(detail.contains("=test&lt;/textarea&gt;") && detail.contains(&web::ts(123456)));
        assert!(web::export(&c,"findings").unwrap().contains("\"'=test"));
        let overview = web::overview(&c, &filtered(&c, "/"));
        assert!(overview.contains("Vysoká rizika na 1 stanici") && overview.contains("Přijatá 1") && overview.contains("Nová 0"));
        let accepted = web::findings(&c, &filtered(&c, "/findings?state=accepted"));
        assert!(accepted.contains("/finding/1") && accepted.contains("Přijatý"));
        assert!(!db::change_finding(&c, 1, "resolved", "ok", 123458).unwrap());
        db::ingest(&mut c, &sample(false), "127.0.0.1", 123459).unwrap();
        let missing = web::findings(&c, &View::new(&c, &filters::Query::from([("state".into(),"accepted".into())]), "/findings", 123460));
        assert!(missing.contains("/finding/1") && missing.contains("Už není hlášen"));
        assert!(!web::findings(&c, &View::new(&c, &filters::Query::from([("state".into(),"resolved".into())]), "/findings", 123460)).contains("/finding/1"));
        db::ingest(&mut c, &r, "127.0.0.1", 123460).unwrap();
        assert!(risks::detail(&c, 1).unwrap().unwrap().contains("<strong>Přijatý</strong>"));
        assert!(db::change_finding(&c, 1, "new", "", 123461).unwrap());
        assert!(risks::detail(&c, 1).unwrap().unwrap().contains("<strong>Nový</strong>"));
        assert!(web::overview(&c, &filtered(&c, "/")).contains("Vysoká rizika na 1 stanici"));
        db::delete_host(&mut c, &r.hostname).unwrap();
        assert!(risks::detail(&c, 1).unwrap().is_none());
    }

    #[test]
    fn disappearance_resolves_once_even_in_the_same_second_and_return_reopens() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        db::ingest(&mut c, &r, "127.0.0.1", 123000).unwrap();
        assert!(!risks::detail(&c, 1).unwrap().unwrap().contains("Označit jako vyřešený"));
        r.findings[0].tool = "renamed".into();
        db::ingest(&mut c, &r, "127.0.0.1", 123456).unwrap();
        assert!(risks::detail(&c, 1).unwrap().unwrap().contains("<strong>Nový</strong>"));
        for at in [123456,123600] {
            db::ingest(&mut c, &sample(false), "127.0.0.1", at).unwrap();
        }
        let html = web::findings(&c, &View::new(&c, &filters::Query::from([("state".into(),"resolved".into())]), "/findings", 123600));
        assert_eq!(html.matches("/finding/1").count(), 1);
        assert!(html.contains(&format!("zmizelo {}", web::ts(123456))));
        assert!(!db::change_finding(&c, 1, "accepted", "late", 123601).unwrap());
        db::ingest(&mut c, &r, "127.0.0.1", 123700).unwrap();
        assert!(risks::detail(&c, 1).unwrap().unwrap().contains("<strong>Nový</strong>"));
        assert!(web::overview(&c, &filtered(&c, "/")).contains("Vysoká rizika na 1 stanici"));
    }

    #[test]
    fn editor_host_only_counts_through_ai_extensions() {
        let mut c = db::open(":memory:").unwrap();
        let t = 1_800_000_000;
        let mut r: Report = serde_json::from_str(r#"{"hostname":"LAB01",
            "installs":[{"tool":"vscode","name":"Visual Studio Code","category":"host","user":"editor"}],
            "usage":[{"tool":"vscode","user":"editor","seconds":60}]}"#).unwrap();
        db::ingest(&mut c, &r, "127.0.0.1", t).unwrap();
        let html = web::overview(&c, &filtered(&c, "/"));
        assert!(html.contains("Stanice s AI (0") && !html.contains("Visual Studio Code"));
        r.hostname = "LAB02".into();
        r.installs.push(Install { name: "GitHub Copilot".into(), tool: "ext-copilot".into(),
            category: "ide-extension".into(), user: Some("developer".into()), ..Default::default() });
        db::ingest(&mut c, &r, "127.0.0.1", t).unwrap();
        maintain(&mut c, t, 180);
        let all = history::trend(&c,t,"","").unwrap();
        assert_eq!((all.stations, all.users), (vec![1],vec![1]));
        assert_eq!(history::trend(&c,t,"vscode","").unwrap().stations, [0]);
        let overview = web::overview(&c, &filtered(&c, "/"));
        assert!(overview.contains("Stanice s AI (50"));
        for html in [overview, web::tools(&c, &filtered(&c, "/tools"))] {
            assert!(html.contains("GitHub Copilot") && !html.contains("Visual Studio Code"));
        }
        let hosts = web::hosts(&c, &filtered(&c, "/hosts?sort=count&dir=desc"));
        assert!(hosts.find("/host/LAB02").unwrap() < hosts.find("/host/LAB01").unwrap());
        assert!(hosts.contains(r#"<td class="num">1</td>"#) && hosts.contains(r#"<td class="num">0</td>"#));
        assert!(!hosts.contains("GitHub Copilot") && !hosts.contains("Visual Studio Code"));
    }

    #[test]
    fn station_table_counts_distinct_tools_and_keeps_names_in_detail() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        let mut duplicate = r.installs[0].clone();
        duplicate.user = Some("LAB\\bob".into());
        r.installs.push(duplicate);
        r.installs.push(Install { tool: "demo".into(), name: "Demo App".into(), category: "cli".into(), ..Default::default() });
        db::ingest(&mut c, &r, "127.0.0.1", 1_800_000_000).unwrap();
        let html = web::hosts(&c, &filtered(&c, "/hosts"));
        let table = html.split_once(r#"id="hosts">"#).unwrap().1;
        assert!(table.contains("sort=count") && table.contains(r#"<td class="num">2</td>"#));
        assert!(!table.contains("sort=tools") && !table.contains("Demo App") && !table.contains("Claude Code"));
        let mut detail = filtered(&c, "/host");
        detail.host = r.hostname;
        let html = web::host(&c, &detail).unwrap();
        assert!(html.contains("Demo App") && html.contains("Claude Code"));
        assert!(html.contains("nmap&lt;script&gt;") && !html.contains("nmap<script>"), "MCP name must be escaped");
    }

    #[test]
    fn policy_columns_preserve_legacy_records_and_clear_on_unmitigated_reports() {
        let mut c = crate::test_support::schema(5);
        c.execute_batch("INSERT INTO findings(hostname,tool,code,detail,severity,title,first_seen,last_seen)
            VALUES ('OLD','one','x','A',3,'X',10,20)").unwrap();
        db::migrate(&mut c).unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM findings WHERE mitigated_by='' AND raw_severity IS NULL",
            [], |r| r.get::<_,i64>(0)).unwrap(), 1);
        let t = 1_800_000_000;
        let legacy: Report = serde_json::from_str(r#"{"hostname":"LAB","findings":[{"code":"codex.yolo","severity":"high"}]}"#).unwrap();
        db::ingest(&mut c,&legacy,"127.0.0.1",t).unwrap();
        let mut r = legacy.clone();
        let f = &mut r.findings[0];
        f.severity = Severity::Info;
        f.raw_severity = Some(Severity::High);
        f.mitigated_by = "=Policy<&>".into();
        db::ingest(&mut c,&r,"127.0.0.1",t+1).unwrap();
        maintain(&mut c,t+1,180);
        let detail = risks::detail(&c,1).unwrap().unwrap();
        assert!(!detail.contains("Přijmout riziko") && !db::change_finding(&c,1,"accepted","test",t+1).unwrap());
        for html in [detail, web::findings(&c,&filtered(&c,"/findings?state=mitigated")), web::findings(&c,&filtered(&c,"/findings"))] {
            assert!(html.contains("Zmírněno politikou") && html.contains("=Policy&lt;&amp;&gt;"));
            assert!(html.contains("Původní závažnost") && html.contains("vysoké"));
        }
        let overview = web::overview(&c,&filtered(&c,"/"));
        assert!(overview.contains("Vysoká rizika na 1 stanici") && overview.contains("Zmírněná 1") && overview.contains("Nová 0"));
        assert_eq!(c.query_row("SELECT sum(info+low+medium+high) FROM daily_summary", [], |r| r.get::<_,i64>(0)).unwrap(), 0);
        assert!(web::export(&c,"findings").unwrap().contains("\"'=Policy"));
        db::ingest(&mut c,&legacy,"127.0.0.1",t+2).unwrap();
        let detail = risks::detail(&c,1).unwrap().unwrap();
        assert!(!detail.contains("Zmírněno politikou") && detail.contains("Přijmout riziko"));
        assert!(web::overview(&c,&filtered(&c,"/")).contains("Vysoká rizika na 1 stanici"));
        assert_eq!(c.query_row("SELECT count(*) FROM findings WHERE hostname='LAB' AND mitigated_by='' AND raw_severity IS NULL",
            [], |r| r.get::<_,i64>(0)).unwrap(), 1);
    }

    #[test]
    fn controls_are_informational_and_unknown_codes_are_safe() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        r.findings[0].code = "claude.managed-policy".into();
        db::ingest(&mut c, &r, "127.0.0.1", 1).unwrap();
        let html = risks::detail(&c, 1).unwrap().unwrap();
        assert!(html.contains("Informace") && !html.contains("Přijmout riziko"));
        assert!(!db::change_finding(&c, 1, "accepted", "test", 2).unwrap());
        assert!(web::overview(&c, &filtered(&c, "/")).contains("Vysoká rizika na 0 stanicích"));
        r.findings[0].code = "<future>".into();
        r.findings[0].title = "<script>".into();
        db::ingest(&mut c, &r, "127.0.0.1", 3).unwrap();
        let html = risks::detail(&c, 2).unwrap().unwrap();
        assert!(html.contains("vysvětlení zatím není") && html.contains("&lt;future&gt;") && !html.contains("<script>"));
        let catalog = risks::catalog();
        assert_eq!(catalog.matches("<table>").count(), 4);
        for &(tag, weight) in score::WEIGHTS {
            let start = format!("<tr><td>{weight}</td><td>");
            let row = catalog.split_once(&start).unwrap().1.split_once("</tr>").unwrap().0;
            assert!(row.contains(&format!("<code>{tag}</code>")), "{tag} = {weight}");
        }
        for a in advice::FINDINGS.iter().chain(advice::COMMAND_TAGS).chain(advice::MCP_TAGS) {
            assert!(catalog.contains(&web::esc(a.title)) && catalog.contains(&web::esc(a.fix)));
        }
    }

    #[test]
    fn state_migration_groups_existing_findings_by_decision_key() {
        let mut c = crate::test_support::schema(3);
        c.execute_batch("INSERT INTO findings(hostname,tool,code,detail,severity,title,first_seen,last_seen)
            VALUES ('LAB','one','x','A',3,'X',10,20),('LAB','two','x','A',3,'X',5,20),('LAB','two','x','B',3,'X',5,20)").unwrap();
        db::migrate(&mut c).unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM finding_states WHERE changed_at=5 AND state='new'", [], |r| r.get::<_,i64>(0)).unwrap(), 2);
    }

    #[test]
    fn resolution_windows_order_and_reopened_duration() {
        let mut c = db::open(":memory:").unwrap();
        let now = 1_800_000_000;
        for (host, age, duration) in [("OLD",31*86400,60),("LONG",2*86400,86400),("RECENT",10,720),("LIVE",0,0)] {
            let mut r = sample(true);
            r.hostname = host.into();
            db::ingest(&mut c, &r, "127.0.0.1", now-age-duration).unwrap();
            if age != 0 {
                r.findings.clear();
                db::ingest(&mut c, &r, "127.0.0.1", now-age).unwrap();
            }
        }
        let list = |url| web::findings(&c, &filtered(&c,url));
        let html = list("/findings");
        assert!(html.find("/host/LIVE").unwrap() < html.find("/host/RECENT").unwrap());
        assert!(html.find("/host/RECENT").unwrap() < html.find("/host/LONG").unwrap());
        assert!(!html.contains("/host/OLD") && html.contains("trvalo 12 min") && html.contains("trvalo 1 den"));
        assert_eq!(html.matches(">krátkodobé<").count(), 1);
        assert!(list("/findings?days=90").contains("/host/OLD"));
        assert!(!list("/findings?state=active").contains("trvalo"));
        assert!(list("/findings?days=1").contains("Vyřešeno"));
        assert!(!list("/findings?days=1").contains("/host/LONG"));
        let mut host = filtered(&c, "/host");
        host.host = "RECENT".into();
        assert!(web::host(&c,&host).unwrap().contains("trvalo 12 min"));
        assert!(web::user(&c,&filtered(&c,"/user?name=LAB%5Calice")).contains("trvalo 12 min"));
        let mut r = sample(true);
        r.hostname = "RECENT".into();
        db::ingest(&mut c,&r,"127.0.0.1",now-5).unwrap();
        r.findings.clear();
        db::ingest(&mut c,&r,"127.0.0.1",now).unwrap();
        let html = web::findings(&c,&filtered(&c,"/findings"));
        assert!(html.contains("trvalo méně než minutu") && !html.contains("trvalo 12 min"));
        let overview = web::overview(&c,&filtered(&c,"/"));
        assert!(overview.contains("Vysoká rizika na 1 stanici"));
        assert!(overview.contains("state=short") && overview.contains("(7 dní)</a> · <strong>2</strong>"));
        assert_eq!(web::findings(&c,&filtered(&c,"/findings?state=short&days=7")).matches("trvalo").count(),2);
        let csv = web::export(&c,"findings").unwrap();
        assert!(csv.contains("\"zmizelo\";\"trvání v sekundách\"") && csv.contains(";\"5\"\r\n"));
        assert_eq!(risks::duration(3*3600), "3 h");
        assert_eq!(risks::duration(2*86400), "2 dny");
    }

    #[test]
    fn version_six_backfills_open_and_closed_periods() {
        let mut c = crate::test_support::schema(6);
        c.execute_batch("INSERT INTO findings(hostname,tool,code,detail,severity,title,first_seen,last_seen,active)
            VALUES ('LAB','t','x','A',3,'X',10,20,0),('LAB','t','y','A',3,'Y',10,50,1);
            INSERT INTO finding_states(hostname,user,code,detail,state,changed_at)
            VALUES ('LAB','','x','A','resolved',30),('LAB','','y','A','new',40)").unwrap();
        assert!(db::migrate(&mut c).unwrap() >= 7);
        let count = |c: &Connection, sql: &str| c.query_row(sql, [], |r| r.get::<_,i64>(0)).unwrap();
        assert_eq!(count(&c,"SELECT COUNT(*) FROM finding_periods WHERE opened_at=10 AND closed_at=30"),1);
        assert_eq!(count(&c,"SELECT COUNT(*) FROM finding_periods WHERE opened_at=40 AND closed_at IS NULL"),1);
    }

    #[test]
    fn browser_dns_keeps_each_pair_without_multiplying_cache_samples() {
        let mut c = db::open(":memory:").unwrap();
        let now = 1_800_000_000;
        let mut r = sample(false);
        r.computer_ou = "Org/IT/QA".into();
        r.report_id = "1234567890abcdef1234567890abcdef".into();
        r.web[0].browsers = ["Firefox".into(), "Edge".into(), "unrecognized.exe".into()].into();
        r.web.push(WebHit { service: "Claude".into(), domain: "claude.ai".into(),
            browsers: ["Brave".into()].into(), samples: 0 });
        for _ in 0..2 {
            db::ingest(&mut c, &r, "127.0.0.1", now).unwrap();
        }
        let top = web::overview(&c, &filtered(&c, "/?ou=Org%2FIT&days=7"));
        for row in ["ChatGPT</td><td>Edge", "ChatGPT</td><td>Firefox", "Claude</td><td>Brave"] {
            assert!(top.contains(row), "missing {row}");
        }
        assert!(top.contains(r#"ChatGPT</td><td class="num">1</td><td class="num">3</td>"#));
        assert!(!top.contains("unrecognized.exe"));
        let mut host = filtered(&c, "/host");
        host.host = r.hostname.clone();
        for page in [web::host(&c,&host).unwrap(), web::web(&c,&filtered(&c,"/web?sort=browser"))] {
            assert!(page.contains(">Firefox</td>") && page.contains(">Edge</td>") && page.contains(">Brave</td>"));
        }
        for query in ["/?ou=Org%2FIT2", "/?tool=Claude", "/?q=elsewhere"] {
            assert!(!web::overview(&c,&filtered(&c,query)).contains(">Firefox</td>"));
        }
        let csv = web::export(&c,"web").unwrap();
        assert!(csv.contains("Edge, Firefox") && csv.lines().count() == 3);
        db::cleanup(&c, now + 10 * 86400, 7).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM web_browsers",[],|row| row.get::<_,i64>(0)).unwrap(),0);
    }

    #[test]
    fn old_web_rows_survive_upgrade_and_have_no_invented_browser() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        for sql in &db::MIGRATIONS[..19] {
            c.execute_batch(sql).unwrap();
        }
        c.execute_batch("PRAGMA user_version=19;
            INSERT INTO web(hostname,day,service,domain,samples) VALUES ('LAB-PC01','2026-01-01','ChatGPT','chatgpt.com',2)").unwrap();
        db::migrate(&mut c).unwrap();
        assert!(web::overview(&c,&filtered(&c,"/")).contains("ChatGPT</td><td>neurčeno"));
        let mut r = sample(false);
        r.web[0].browsers.insert("Chrome".into());
        db::ingest(&mut c, &r, "127.0.0.1", 1_800_000_000).unwrap();
        let top = web::overview(&c,&filtered(&c,"/?days=1"));
        assert!(top.contains("ChatGPT</td><td>Chrome") && !top.contains("ChatGPT</td><td>neurčeno"));
        db::delete_host(&mut c, &r.hostname).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM web_browsers",[],|row| row.get::<_,i64>(0)).unwrap(),0);
    }

    #[test]
    fn browser_summary_excludes_user_policies_but_details_show_them() {
        let mut c = db::open(":memory:").unwrap();
        let now = 1_800_000_000;
        let old = sample(false);
        db::ingest(&mut c,&old,"127.0.0.1",now).unwrap();
        assert_eq!(web::browser_summary(&c,"").unwrap().matches("bez údajů").count(),proto::BROWSER_POLICIES.len());
        let machine: Report = serde_json::from_str(r#"{"hostname":"IT01","computer_ou":"Org/IT/QA",
            "findings":[{"code":"edge.copilot-enabled","tool":"edge-copilot","severity":"info"},
                        {"code":"chrome.gemini-disabled","tool":"chrome-gemini","severity":"info"},
                        {"code":"brave.leo-disabled","tool":"brave-leo","severity":"info"},
                        {"code":"firefox.chatbot-enabled","tool":"firefox-chatbot","severity":"info"}]}"#).unwrap();
        db::ingest(&mut c,&machine,"127.0.0.1",now).unwrap();
        let summary = web::browser_summary(&c,"").unwrap();
        for name in ["Ikona Copilotu v Edge", "Chatbot ve Firefoxu"] {
            assert!(summary.contains(&format!(r#"{name}</td><td class="num">1</td><td class="num">0</td>"#)));
        }
        for name in ["Gemini v Chrome", "Leo v Brave"] {
            assert!(summary.contains(&format!(r#"{name}</td><td class="num">0</td><td class="num">1</td>"#)));
        }

        let outside: Report = serde_json::from_str(r#"{"hostname":"OUTSIDE","computer_ou":"Org/IT2",
            "findings":[{"code":"edge.copilot-enabled","tool":"edge-copilot","severity":"info"},
                        {"code":"chrome.gemini-enabled","tool":"chrome-gemini","severity":"info"},
                        {"code":"chrome.gemini-disabled","tool":"chrome-gemini","user":"Amy","severity":"info",
                         "detail":"GeminiSettings=1 (HKCU)"}]}"#).unwrap();
        db::ingest(&mut c,&outside,"127.0.0.1",now).unwrap();
        assert!(web::browser_summary(&c,"").unwrap().contains(r#"Ikona Copilotu v Edge</td><td class="num">2</td>"#));
        let outside_summary = web::browser_summary(&c,"Org/IT2").unwrap();
        assert!(outside_summary.contains(r#"Gemini v Chrome</td><td class="num">1</td><td class="num">0</td>"#));
        let mut host = filtered(&c,"/host");
        host.host = outside.hostname;
        for html in [web::host(&c,&host).unwrap(), web::user(&c,&filtered(&c,"/user?name=Amy"))] {
            assert!(html.contains("Uživatel (HKCU) · vypnuto politikou") && html.contains("GeminiSettings=1 (HKCU)"));
        }
        let overview = web::overview(&c,&filtered(&c,"/?ou=Org%2FIT"));
        assert!(overview.contains(&web::browser_summary(&c,"Org/IT").unwrap()));
        assert!(!db::change_finding(&c,1,"accepted","test",now).unwrap());
        assert!(!risks::detail(&c,1).unwrap().unwrap().contains("Přijmout riziko"));
    }

    fn filtered(c: &Connection, url: &str) -> View {
        let uri = url.parse::<axum::http::Uri>().unwrap();
        let Query(q) = Query::<filters::Query>::try_from_uri(&uri).unwrap();
        View::new(c, &q, uri.path(), 1_800_000_000)
    }

    #[test]
    #[ignore = "manual timing on 360,000 synthetic commands"]
    fn dashboard_benchmark() {
        let path = std::env::temp_dir().join(format!("ao-bench-{}-{}.db", std::process::id(), now()));
        let c = db::open(path.to_str().unwrap()).unwrap();
        c.execute_batch("
            WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<299)
            INSERT INTO hosts(hostname, first_seen, last_seen)
            SELECT printf('LAB%03d',i),1784448000,1800000000 FROM n;
            WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<359999)
            INSERT INTO activity(hostname,user,ts,agent,process,cmdline,chain,tags,severity,count,score)
            SELECT printf('LAB%03d',i%300),printf('user%d',i%300),1800000000-i*43,
                printf('agent%d',i/300%6),'demo.exe',printf('demo --item %d',i/300%53),
                'agent > demo','',CASE WHEN i/300%10=0 THEN 3 ELSE 0 END,1,CASE WHEN i/300%10=0 THEN 7 ELSE 0 END FROM n;
        ").unwrap();
        for path in ["/", "/hosts", "/users", "/host", "/activity", "/activity?days=7", "/activity?tool=agent2", "/activity?min=0"] {
            let mut times = Vec::new();
            for _ in 0..3 {
                let start = std::time::Instant::now();
                let mut v = filtered(&c, path);
                let html = match path {
                    "/" => web::overview(&c, &v),
                    "/hosts" => web::hosts(&c, &v),
                    "/users" => web::users(&c, &v),
                    "/host" => {
                        v.host = "LAB001".into();
                        web::host(&c, &v).unwrap()
                    }
                    _ => web::activity(&c, &v),
                };
                times.push(start.elapsed());
                assert!(html.contains("<tr>") && !html.contains("Chyba dotazu"));
            }
            times.sort();
            println!("{path} median {:?}", times[1]);
        }
        drop(c);
        std::fs::remove_file(path).unwrap();
    }

    fn fixture() -> Connection {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        r.activity[0].ts = 1_800_000_000;
        r.activity[0].count = 3;
        db::ingest(&mut c, &r, "127.0.0.1", 1_800_000_000).unwrap();
        r.hostname = "LAB-PC02".into();
        r.activity[0].ts -= 2 * 86400;
        r.activity[0].agent = "demo".into();
        r.activity[0].user = Some("Bob".into());
        r.activity[0].cmdline = "other-command".into();
        r.activity[0].severity = Severity::Medium;
        r.installs[0].tool = "demo".into();
        r.findings[0].severity = Severity::Low;
        db::ingest(&mut c, &r, "127.0.0.1", 1_800_000_000 - 2 * 86400).unwrap();
        c
    }

    #[test]
    fn csv_uses_page_filters_before_pagination_and_keeps_complete_bare_downloads() {
        let c = fixture();
        c.execute_batch("UPDATE hosts SET computer_ou='Org/IT/Dev' WHERE hostname='LAB-PC01';
            UPDATE hosts SET computer_ou='Org/HR' WHERE hostname='LAB-PC02';
            UPDATE activity SET severity=0,score=0 WHERE hostname='LAB-PC02';").unwrap();
        for filter in ["min=0&q=NMAP+-sn", "min=0&days=1", "min=0&ou=Org%2FIT", "min=0&tool=claude-code", "min=3"] {
            let v = filtered(&c, &format!("/activity?{filter}&page=7"));
            let csv = export::render(&c,"activity",&v).unwrap();
            assert!(csv.contains("LAB-PC01") && !csv.contains("LAB-PC02"), "{filter}");
        }
        let full = web::export(&c,"activity").unwrap();
        assert!(full.contains("LAB-PC01") && full.contains("LAB-PC02"));
        let v = filtered(&c, "/findings?min=3&state=new");
        let csv = export::render(&c,"findings",&v).unwrap();
        assert!(csv.contains("LAB-PC01") && !csv.contains("LAB-PC02"));
        assert!(db::change_finding(&c, 1, "accepted", "test", 1_800_000_001).unwrap());
        assert_eq!(export::render(&c,"findings",&v).unwrap().lines().count(), 1);
        let html = web::activity(&c, &filtered(&c, "/activity?days=7&tool=demo&q=a%26b&ou=Org%2FIT&min=1&page=2"));
        assert!(html.contains(r#"/export/activity.csv?days=7&amp;tool=demo&amp;min=1&amp;q=a%26b&amp;ou=Org%2FIT""#));
    }

    #[tokio::test]
    async fn csv_links_from_filtered_dashboard_pages_only_download_the_selection() {
        let state = test_support::state(std::path::Path::new("."), ":memory:");
        {
            let mut c = state.db.lock().await;
            let mut r = sample(true);
            for h in ["LAB01","LAB02"] {
                r.hostname = h.into();
                db::ingest(&mut c, &r, "127.0.0.1", now()).unwrap();
            }
            c.execute_batch("INSERT INTO user_ous(hostname,user,last_seen)
                SELECT hostname,user,CASE WHEN hostname='LAB02' THEN 2 ELSE 1 END FROM installs;
                INSERT INTO web_use_daily SELECT hostname,day,'Alice','Chrome',domain,service,1,1,1 FROM web").unwrap();
        }
        let base = test_support::listen(&state).await;
        tokio::task::spawn_blocking(move || {
            let client = test_support::http_client();
            let get = |path: &str| client.get(&format!("{base}{path}")).call();
            for (page, count) in [("hosts",6),("activity",1),("findings",1),("mcp",1),("web",2),("users",1),("tools",2)] {
                let html = get(&format!("/{page}?q=LAB01")).unwrap().into_string().unwrap();
                let mut links = 0;
                for link in html.split("href=\"/export/").skip(1) {
                    let url = link.split('"').next().unwrap().replace("&amp;", "&");
                    assert!(url.contains("q=LAB01"));
                    let csv = get(&format!("/export/{url}")).unwrap().into_string().unwrap();
                    assert!(csv.contains("LAB01") && !csv.contains("LAB02"), "{url} {csv}");
                    links += 1;
                }
                assert_eq!(links, count, "{page}");
            }
            for bad in ["q=%00", "tool=missing", "days=-1", "min=99"] {
                test_support::expect(get(&format!("/export/activity.csv?{bad}")), 400);
            }
            let full = get("/export/activity.csv").unwrap();
            assert!(full.header("Content-Disposition").unwrap().contains("activity-all.csv"));
            assert!(full.into_string().unwrap().contains("LAB02"));
        }).await.unwrap();
    }

    #[test]
    fn periods_cover_events_snapshots_and_calendar_days() {
        let c = fixture();
        for path in ["/activity", "/findings", "/web", "/mcp", "/hosts"] {
            for days in [1, 7] {
                let v = filtered(&c, &format!("{path}?days={days}"));
                let html = match path {
                    "/findings" => web::findings(&c, &v),
                    "/web" => web::web(&c, &v),
                    "/mcp" => web::mcp(&c, &v),
                    "/hosts" => web::hosts(&c, &v),
                    _ => web::activity(&c, &v),
                };
                assert!(html.contains("/host/LAB-PC01"), "{path}");
                assert_eq!(html.contains("/host/LAB-PC02"), days == 7, "{path}");
            }
        }
    }

    #[test]
    fn literal_search_by_host_user_and_command() {
        let c = fixture();
        for q in ["lab-pc01", "LAB%5CalicE", "NMAP+-sn"] {
            let html = web::activity(&c, &filtered(&c, &format!("/activity?q={q}")));
            assert!(html.contains("/host/LAB-PC01"));
            assert!(!html.contains("/host/LAB-PC02"));
        }
        for q in ["%25", "%27+OR+1%3D1", "%3Cscript%3E"] {
            let html = web::activity(&c, &filtered(&c, &format!("/activity?q={q}")));
            assert!(html.contains("Žádné záznamy.") && !html.contains("<script>"));
        }
        assert!(web::mcp(&c, &filtered(&c, "/mcp?q=npx")).contains("nmap&lt;"));
    }

    #[test]
    fn tool_filter_and_user_detail_preserve_context() {
        let c = fixture();
        let html = web::tools(&c, &filtered(&c, "/tools?tool=demo"));
        assert!(html.contains("/tool/demo") && !html.contains("/tool/claude-code"));
        let html = web::user(&c, &filtered(&c, "/user?name=LAB%5Calice&q=PC01"));
        assert!(html.contains("&amp;name=LAB%5Calice") && html.contains("name=\"name\""));
        assert!(!html.contains("Chyba dotazu") && !html.contains("other-command"));
        // An agent seen only in old commands is still offered in the tool panel.
        c.execute_batch("UPDATE activity SET agent='old-agent',ts=1 WHERE agent='demo'").unwrap();
        let v = filtered(&c, "/activity?tool=old-agent");
        assert!(v.panel(&c).contains("value=\"old-agent\" selected"));
        let html = web::activity(&c, &v);
        assert!(html.contains("other-command") && !html.contains("/host/LAB-PC01"));
    }

    #[test]
    fn exact_score_bands_apply_to_the_page_and_csv_independently_of_severity() {
        let c = db::open(":memory:").unwrap();
        c.execute_batch("WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<10)
            INSERT INTO activity(hostname,ts,agent,process,cmdline,chain,tags,severity,count,score)
            SELECT 'LAB',1000-i,'demo','proc',printf('item-%02d',i),'','',0,1,i FROM n").unwrap();
        for (band,range) in [("info",0..=2),("low",3..=4),("medium",5..=6),("high",7..=8),
            ("critical",9..=10),("from-medium",5..=10),("all",0..=10)] {
            let v = filtered(&c,&format!("/activity?band={band}"));
            let html = web::activity(&c,&v);
            let csv = export::render(&c,"activity",&v).unwrap();
            assert!(csv.lines().next().unwrap().ends_with("\"score\""));
            assert!(html.contains(&format!("value=\"{band}\" selected")), "{band}");
            if !matches!(band, "all" | "from-medium") {
                assert!(v.csv_query().contains(&format!("band={band}")));
                assert!(v.csv_scope().contains(&format!("band-{band}")));
            }
            for n in 0..=10 {
                let cmd = format!("item-{n:02}");
                assert_eq!(html.contains(&cmd), range.contains(&n),"{band} {cmd}");
                assert_eq!(csv.contains(&cmd), range.contains(&n),"{band} {cmd}");
            }
        }
        let sorted = web::activity(&c,&filtered(&c,"/activity?sort=score&dir=desc"));
        assert!(sorted.find("item-10").unwrap() < sorted.find("item-05").unwrap());
        assert!(!sorted.contains("item-04"));
        let invalid = filters::Query::from([("band".into(),"bogus".into())]);
        assert!(View::csv_view(&c,&invalid,"/activity",now()).is_none());
    }

    #[test]
    fn overview_ranks_groups_counts_runs_and_marks_only_the_first_company_occurrence() {
        let c = db::open(":memory:").unwrap();
        c.execute_batch("INSERT INTO activity(hostname,user,ts,agent,process,cmdline,chain,tags,severity,count,score) VALUES
            ('LAB1','a',100,'demo','p','common','chain a','',0,2,10),
            ('LAB1','b',120,'demo','p','common','chain b','other',0,3,7),
            ('LAB2','a',110,'demo','p','common','','',0,5,8),
            ('LAB1','a',130,'demo','other','common','','',0,1,7),
            ('LAB1','a',150,'other','p','common','','',0,1,8),
            ('LAB1','a',200,'demo','p','latest','','',0,1,5)").unwrap();
        let html = web::overview(&c,&filtered(&c,"/"));
        assert!(html.contains("Kritické 2 · Vysoké 10") && html.contains("na 2 stanicích"));
        assert_eq!(html.matches("<code>common</code>").count(),4);
        assert!(html.find("10 · kritické").unwrap() < html.find("8 · vysoké").unwrap());
        assert!(html.find("<code>common</code>").unwrap() < html.find("<code>latest</code>").unwrap());
        assert!(html.contains(&format!(">{}</time>",web::ts(120))));
        assert!(html.contains("<code>common</code> ×5"));
        assert_eq!(html.matches(">nový</span>").count(),3);
        let other = web::overview(&c,&filtered(&c,"/?q=LAB2"));
        assert!(!other.contains(">nový</span>"));
        assert!(other.contains("Kritické 0 · Vysoké 5") && other.contains("na 1 stanici"));
    }

    #[test]
    fn severity_defaults_and_grouped_counts() {
        let c = fixture();
        c.execute_batch("UPDATE activity SET severity=0,score=0 WHERE agent='demo';
            INSERT INTO activity(hostname,user,ts,agent,process,cmdline,chain,tags,severity,count,score)
            SELECT hostname,user,ts-60,agent,process,cmdline,chain,tags,severity,2,score FROM activity").unwrap();
        let html = web::activity(&c, &filtered(&c, "/activity"));
        assert!(html.contains("zobrazit i info") && !html.contains("other-command"));
        assert_eq!(html.matches("nmap -sn").count(), 1);
        assert!(html.contains("×5"));
        assert!(web::activity(&c, &filtered(&c, "/activity?min=0")).contains("other-command"));
        assert!(!web::findings(&c, &filtered(&c, "/findings?min=2")).contains("/host/LAB-PC02"));
    }

    #[test]
    fn active_high_risks_count_a_station_once_across_decisions() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        let t = 1_800_000_000;
        for i in 1..5 {
            let mut f = r.findings[0].clone();
            f.detail = i.to_string();
            if i >= 3 {
                f.mitigated_by = "Policy".into();
                f.raw_severity = Some(if i == 3 { Severity::High } else { Severity::Medium });
                f.severity = Severity::Info;
            }
            r.findings.push(f);
        }
        db::ingest(&mut c, &r, "127.0.0.1", t).unwrap();
        assert!(db::change_finding(&c, 1, "accepted", "test", t).unwrap());
        r.hostname = "OLDER".into();
        r.findings.truncate(1);
        db::ingest(&mut c, &r, "127.0.0.1", t-2*86400).unwrap();
        assert_eq!(filtered(&c, "/").high_risks(&c).unwrap(), ([3,1,1],2));
        // Both findings have a LAB domain account, only one hostname matches.
        for url in ["/?days=1", "/?q=LAB-PC01", "/?min=0&q=LAB-PC01"] {
            assert_eq!(filtered(&c, url).high_risks(&c).unwrap(), ([2,1,1],1));
        }
        for (state,n) in [("active",4),("new",2),("accepted_active",1),("mitigated",1)] {
            let v = filtered(&c, &format!("/findings?min=3&days=1&state={state}"));
            assert_eq!(v.count(&c, "SELECT COUNT(*) FROM findings"), n);
        }
    }

    #[test]
    fn overview_prioritizes_findings_and_preserves_filters_in_links() {
        let c = fixture();
        let html = web::overview(&c, &filtered(&c, "/"));
        let (top, graphs) = html.split_once(r#"<section class="graphs""#).unwrap();
        assert!(top.contains(r#"id="overview_dns""#));
        assert!(!graphs.contains("<details") && !graphs.contains("<summary"));
        assert!(top.contains(r#"<details class="overview-filters">"#));
        assert!(top.contains("/finding/") && top.contains("/host/LAB-PC01"));
        assert!(top.contains("nmap -sn") && !top.contains(r#"<div class="chart">"#));
        assert!(graphs.contains("Vývoj adopce AI") && graphs.contains("Počet stanic"));
        let filtered_html = web::overview(&c, &filtered(&c, "/?days=7&min=1&q=LAB&ou=Firma%2FIT"));
        assert!(filtered_html.contains(r#"<details class="overview-filters" open>"#));
        for href in [
            "/findings?days=7&amp;tool=&amp;min=3&amp;q=LAB&amp;ou=Firma%2FIT&amp;state=new",
            "/findings?days=7&amp;tool=&amp;min=0&amp;q=LAB&amp;ou=Firma%2FIT&amp;state=mitigated",
            "/activity?days=7&amp;tool=&amp;min=1&amp;q=LAB&amp;ou=Firma%2FIT",
        ] {
            assert!(filtered_html.contains(href), "{href}");
        }
    }

    #[test]
    fn long_commands_have_an_escaped_expandable_preview() {
        let c = fixture();
        let cmd = format!("{}<test>", "ř".repeat(75));
        c.execute("UPDATE activity SET cmdline=?1", [&cmd]).unwrap();
        let overview = web::overview(&c, &filtered(&c, "/"));
        assert!(overview.contains(&format!("<summary><code>{}…</code>", "ř".repeat(64))));
        assert!(overview.contains(&web::esc(&cmd)) && !overview.contains("<test>"));
        let full = web::activity(&c, &filtered(&c, "/activity"));
        assert!(full.contains(&web::esc(&cmd)) && !full.contains("<summary><code>"));
    }

    #[test]
    fn overview_limits_to_ten_and_activity_paginates_and_preserves_filters() {
        let c = db::open(":memory:").unwrap();
        // Reverse chronological order differs from descending host order.
        c.execute_batch("WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<26)
            INSERT INTO activity(hostname,user,ts,agent,process,cmdline,chain,tags,severity,count,score)
            SELECT printf('LAB-%02d',i),'alice',1000-i,'demo','test','demo','','',2,1,5 FROM n").unwrap();
        let first = web::overview(&c, &filtered(&c, "/"));
        assert_eq!(first.matches("/host/LAB-").count(), 10);
        assert!(first.contains("/host/LAB-00") && !first.contains("/host/LAB-10"));
        assert!(!first.contains("table=activity&amp;page=2#activity"));
        assert_eq!(first.matches(">nový</span>").count(), 0, "the first occurrence is on LAB-26");
        let full = web::activity(&c, &filtered(&c, "/activity"));
        assert_eq!(full.matches("/host/LAB-").count(), 25);

        let url = "/activity?min=2&tool=demo&q=LAB-&sort=host&dir=desc";
        let html = web::activity(&c, &filtered(&c, url));
        assert!(html.find("/host/LAB-26").unwrap() < html.find("/host/LAB-02").unwrap());
        assert!(!html.contains("/host/LAB-01"));
        assert!(html.contains("q=LAB-&amp;table=activity&amp;sort=host&amp;dir=desc&amp;page=2"));
        let next = web::activity(&c, &filtered(&c, &format!("{url}&page=2")));
        assert!(next.contains("/host/LAB-01") && !next.contains("/host/LAB-02"));
        assert_eq!(next.matches("/host/LAB-").count(), 2);
    }

    #[test]
    fn recent_groups_include_older_counts_and_timestamp_ties() {
        let c = db::open(":memory:").unwrap();
        c.execute_batch("
            WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<160)
            INSERT INTO activity(hostname,user,ts,agent,process,cmdline,chain,tags,severity,count,score)
            SELECT printf('LAB%03d',i),'alice',1000,'demo','test','demo','','',2,1,5 FROM n;
            INSERT INTO activity(hostname,user,ts,agent,process,cmdline,chain,tags,severity,count,score)
            VALUES('LAB001','alice',50,'demo','test','demo','','',2,9,5);
        ").unwrap();
        let page = web::activity(&c, &filtered(&c, "/activity"));
        assert!(page.contains("×10") && page.contains("page=2"));
        // An explicit descending time sort runs the full grouping query.
        let full = web::activity(&c, &filtered(&c, "/activity?sort=time&dir=desc"));
        fn rows(html: &str) -> &str {
            html.split_once("</th></tr>").unwrap().1.split_once("</table>").unwrap().0
        }
        assert_eq!(rows(&page), rows(&full));
    }

    #[test]
    fn invalid_values_keep_safe_defaults() {
        let c = fixture();
        let expected = web::activity(&c, &filtered(&c, "/activity"));
        for query in ["min=-1", "min=999", "min=x", "days=-7", "days=2", "tool=missing",
                      "sort=ts%3BDROP+TABLE+activity&dir=no", "page=0", "page=18446744073709551616", "q=%00"] {
            let actual = web::activity(&c, &filtered(&c, &format!("/activity?{query}")));
            assert!(actual == expected, "{query}");
        }
    }

    #[test]
    fn every_dashboard_header_sorts_without_losing_detail_scope() {
        let c = fixture();
        for path in ["/", "/hosts", "/users", "/tools", "/findings", "/activity", "/web", "/mcp", "/host", "/user", "/tool"] {
            let render = |url: &str| {
                let mut v = filtered(&c, url);
                match path {
                    "/" => web::overview(&c, &v),
                    "/hosts" => web::hosts(&c, &v),
                    "/users" => web::users(&c, &v),
                    "/tools" => web::tools(&c, &v),
                    "/findings" => web::findings(&c, &v),
                    "/activity" => web::activity(&c, &v),
                    "/web" => web::web(&c, &v),
                    "/mcp" => web::mcp(&c, &v),
                    "/host" => {
                        v.host = "LAB-PC01".into();
                        web::host(&c, &v).unwrap()
                    }
                    "/user" => web::user(&c, &v),
                    _ => {
                        v.id = "claude-code".into();
                        web::tool(&c, &v)
                    }
                }
            };
            let html = render(&format!("{path}?name=LAB%5Calice"));
            assert!(html.contains("class=\"filters\"") && html.contains("<th><a"), "{path}");
            for link in html.split("<th><a href=\"").skip(1) {
                let query = link.split('#').next().unwrap().replace("&amp;", "&");
                let sorted = render(&format!("{path}{query}"));
                assert!(sorted.contains(" ↑") && !sorted.contains("Chyba dotazu"), "{path}{query}");
                if matches!(path, "/host" | "/user" | "/tool") {
                    assert!(!sorted.contains("other-command"));
                }
            }
        }
    }

    #[test]
    fn report_ids_deduplicate_per_host_until_retention_expires() {
        let mut c = db::open(":memory:").unwrap();
        let t = now();
        let mut r = sample(true);
        r.report_id = "0123456789abcdef0123456789abcdef".into();
        assert!(db::ingest(&mut c, &r, "10.0.0.5", t).unwrap());
        // Same batch again, e.g. the agent stopped before it saw the answer; the finding is gone meanwhile.
        r.findings.clear();
        assert!(!db::ingest(&mut c, &r, "10.0.0.5", t + 60).unwrap());
        let count = |c: &rusqlite::Connection, sql: &str| -> i64 { c.query_row(sql, [], |row| row.get(0)).unwrap() };
        assert_eq!(count(&c, "SELECT SUM(seconds) FROM usage"), 600);
        assert_eq!(count(&c, "SELECT COUNT(*) FROM activity"), 1);
        assert_eq!(count(&c, "SELECT SUM(samples) FROM web"), 3);
        // Station state still follows the latest report.
        assert_eq!(count(&c, "SELECT last_seen FROM hosts"), t + 60);
        assert_eq!(count(&c, "SELECT COUNT(*) FROM findings WHERE active=1"), 0);

        // A new batch, another host with the same id, and old agents without an id all count.
        r.report_id = "fedcba9876543210fedcba9876543210".into();
        assert!(db::ingest(&mut c, &r, "10.0.0.5", t + 120).unwrap());
        let mut other = sample(false);
        other.hostname = "LAB-PC02".into();
        other.report_id = "fedcba9876543210fedcba9876543210".into();
        assert!(db::ingest(&mut c, &other, "10.0.0.6", t + 120).unwrap());
        r.report_id.clear();
        assert!(db::ingest(&mut c, &r, "10.0.0.5", t + 180).unwrap());
        assert!(db::ingest(&mut c, &r, "10.0.0.5", t + 240).unwrap());
        assert_eq!(count(&c, "SELECT SUM(seconds) FROM usage"), 600 * 5);

        // Only the first batch is outside retention. The newer ID belongs to both hosts.
        db::cleanup(&c, t + 180 * 86400 + 90, 180).unwrap();
        assert_eq!(count(&c, "SELECT COUNT(*) FROM reports"), 2);
        let kept: i64 = c.query_row("SELECT COUNT(*) FROM reports WHERE report_id=?1",
            [&other.report_id], |row| row.get(0)).unwrap();
        assert_eq!(kept, 2);
    }

    #[test]
    fn schema_upgrades_existing_database() {
        // A database created by the previous server version has no reports table.
        let path = std::env::temp_dir().join(format!("ao-test-upgrade-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(db::SCHEMA).unwrap();
            c.execute("INSERT INTO hosts(hostname,first_seen,last_seen) VALUES ('LAB-PC01',1,1)", []).unwrap();
            c.execute("DROP TABLE reports", []).unwrap();
            // Databases from before numbered migrations carry user_version 0.
            c.pragma_update(None, "user_version", 0).unwrap();
        }
        let mut c = db::open(path.to_str().unwrap()).unwrap();
        let mut r = sample(false);
        r.report_id = "0123456789abcdef0123456789abcdef".into();
        assert!(db::ingest(&mut c, &r, "10.0.0.5", now()).unwrap());
        drop(c);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn hostname_validation() {
        assert!(valid_hostname("PC-01"));
        assert!(!valid_hostname("../etc"));
        assert!(!valid_hostname(""));
    }
}

#[cfg(test)]
mod migrations {
    use super::*;

    fn temp_db(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("ao-test-mig-{name}-{}.db", std::process::id()));
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", p.display()));
        }
        p
    }

    #[test]
    fn fresh_database_gets_latest_version_and_reopen_keeps_data() {
        let p = temp_db("fresh");
        let path = p.to_str().unwrap();
        let mut c = db::open(path).unwrap();
        let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(v, db::MIGRATIONS.len() as i64);
        assert_eq!(db::migrate(&mut c).unwrap(), v);
        let r = proto::Report { hostname: "PC-KEEP".into(), ..Default::default() };
        db::ingest(&mut c, &r, "10.0.0.9", 1_800_000_000).unwrap();
        drop(c);
        let c = db::open(path).unwrap();
        let mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        assert!(db::host_exists(&c, "PC-KEEP"));
    }

    #[test]
    fn database_from_newer_server_is_refused() {
        let p = temp_db("newer");
        let path = p.to_str().unwrap();
        {
            let c = db::open(path).unwrap();
            c.pragma_update(None, "user_version", 99).unwrap();
        }
        let err = db::open(path).err().expect("newer schema must be refused").to_string();
        assert!(err.contains("99"), "{err}");
    }
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod downloads {
    use super::*;
    use crate::test_support::state;

    #[tokio::test]
    async fn report_commits_while_dashboard_keeps_its_snapshot() {
        let path = std::env::temp_dir().join(format!("ao-snapshot-{}-{}.db", std::process::id(), now()));
        let st = state(std::path::Path::new("."), path.to_str().unwrap());
        let (started, ready) = tokio::sync::oneshot::channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let dashboard = st.clone();
        let task = tokio::spawn(async move {
            read_dashboard(&dashboard, move |c| {
                assert!(!db::host_exists(c, "LAB01"));
                started.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
                assert!(!db::host_exists(c, "LAB01"));
                StatusCode::OK.into_response()
            }).await
        });
        ready.await.unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, format!("Bearer {}", st.token).parse().unwrap());
        let request = ingest(State(st.clone()), ConnectInfo("127.0.0.1:1234".parse().unwrap()), axum::Extension(false), headers,
            Ok(Bytes::from_static(br#"{"hostname":"LAB01"}"#)));
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), request).await.unwrap();
        assert_eq!(response, StatusCode::OK);
        finish.send(()).unwrap();
        assert_eq!(task.await.unwrap().status(), StatusCode::OK);
        assert!(db::host_exists(&*st.reader.lock().await, "LAB01"));
        drop(st);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn only_listed_files_are_served() {
        let dir = std::env::temp_dir().join(format!("ao-test-dl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ao-agent.exe"), b"MZ-test").unwrap();
        std::fs::write(dir.join("ao-agent.version"), "3.0.0+abc\n").unwrap();
        std::fs::write(dir.join("server.env"), "AO_TOKEN=secret").unwrap();
        let st = state(&dir, ":memory:");
        assert_eq!(st.available_agent().as_deref(), Some("3.0.0+abc"));
        let ok = p_download(State(st.clone()), Path("ao-agent.exe".into())).await;
        assert_eq!(ok.status(), StatusCode::OK);
        for bad in ["server.env", "../server.env", "ao-agent.version", "Install-AOAgent.ps1"] {
            let r = p_download(State(st.clone()), Path(bad.into())).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn binary_filter_compares_the_actual_download_across_same_version_replacements() {
        use crate::test_support::{http_client, listen, scripts, AUTH};
        let dir = std::env::temp_dir().join(format!("ao-sha-{}-{}", std::process::id(), now()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("ao-agent.exe");
        std::fs::write(&exe, b"abc").unwrap();
        std::fs::write(dir.join("ao-agent.version"), "new").unwrap();
        let mut st = scripts(":memory:");
        Arc::get_mut(&mut st).unwrap().agent_dir = dir.clone();
        let base = listen(&st).await;
        tokio::task::spawn_blocking(move || {
            let client = http_client();
            let page = |path: &str| client.get(&format!("{base}{path}")).set("Authorization", AUTH)
                .call().unwrap().into_string().unwrap();
            let original = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
            let replacement = vec![b'x'; 70_000];
            let other = proto::station::hex(&proto::station::sha256(&replacement));
            for (host, version, sha) in [("SAME","new",original), ("DIFF","new",&other), ("LEGACY","old","")] {
                let mut report = serde_json::json!({"hostname":host,"agent_version":version});
                if !sha.is_empty() { report["agent_sha256"] = sha.into(); }
                let ack = client.post(&format!("{base}/api/v1/report"))
                    .set("Authorization","Bearer test-token-1234567890")
                    .send_string(&report.to_string()).unwrap().into_string().unwrap();
                assert!(serde_json::from_str::<Ack>(&ack).unwrap().ok);
                assert!(!ack.contains("agent_sha256"));
            }
            let link = r#"href="/hosts?days=30&amp;agent=binary"><strong>1</strong>"#;
            assert!(page("/").contains(link));
            let all = page("/hosts");
            assert!(all.contains(link) && all.contains(&format!("SHA-256 souboru ao-agent.exe <code>{original}</code>")));
            assert!(all.contains("/host/LEGACY") && all.contains("/host/SAME") && all.contains("/host/DIFF"));
            let mismatches = || page("/hosts?days=30&agent=binary");
            let filtered = mismatches();
            assert!(filtered.contains(">Shodná verze</span>") && filtered.contains(">Jiná binárka</span>"));
            assert!(filtered.contains(r#"value="binary" selected"#) && filtered.contains("Jiná binárka než nabízená"));
            assert!(filtered.contains("/host/DIFF") && !filtered.contains("/host/SAME") && !filtered.contains("/host/LEGACY"));
            assert!(page("/host/DIFF").contains(&format!(r#"title="{other}""#)));
            std::fs::write(&exe, replacement).unwrap();
            let changed = mismatches();
            assert!(changed.contains(&other) && changed.contains("/host/SAME") && !changed.contains("/host/DIFF"));
            std::fs::remove_file(exe).unwrap();
            let unavailable = mismatches();
            assert!(unavailable.contains("nelze porovnat") && !unavailable.contains("/host/"));
            assert!(!page("/hosts").contains("agent=binary"));
        }).await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn version_notice_links_to_exact_recent_hosts() {
        let mut c = db::open(":memory:").unwrap();
        let t = 1_800_000_000;
        for (host, version, age) in [
            ("CURRENT", "new", 0), ("OTHER", "<old>", 30 * 86400),
            ("UNKNOWN", "", 0), ("STALE", "old", 30 * 86400 + 1),
        ] {
            let r = Report { hostname: host.into(), agent_version: version.into(), ..Default::default() };
            db::ingest(&mut c, &r, "127.0.0.1", t - age).unwrap();
        }
        let mut v = View::new(&c, &Default::default(), "/", t);
        v.available_agent = Some("new".into());
        let html = web::overview(&c, &v);
        assert!(html.contains(r#"href="/hosts?days=30&amp;agent=other"><strong>2</strong>"#));
        assert!(!html.contains("/download/"));
        let query = filters::Query::from([("agent".into(), "other".into()), ("days".into(), "30".into())]);
        let mut v = View::new(&c, &query, "/hosts", t);
        let unavailable = web::hosts(&c, &v);
        assert!(unavailable.contains("nelze porovnat") && !unavailable.contains("/host/"));
        v.available_agent = Some("new".into());
        let html = web::hosts(&c, &v);
        assert!(html.contains("/host/OTHER") && html.contains("/host/UNKNOWN"));
        assert!(!html.contains("/host/CURRENT") && !html.contains("/host/STALE"));
        assert!(html.contains("&lt;old&gt;") && html.contains("Neuvedena"));
        assert_eq!(html.matches("/download/").count(), 3);
        assert!(html.contains(r#"value="other" selected"#));
        assert!(html.contains("agent=other&amp;table=hosts&amp;sort=version"));
    }

    #[test]
    fn agent_filters_survive_search_sorting_and_pagination() {
        let c = db::open(":memory:").unwrap();
        c.execute_batch("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<26)
            INSERT INTO hosts(hostname,agent_version,first_seen,last_seen)
            SELECT printf('LAB%02d',i),'old',1,1 FROM n;
            INSERT INTO hosts(hostname,agent_version,first_seen,last_seen) VALUES ('LAB00','new',1,1),('OTHER','old',1,1)").unwrap();
        c.execute("UPDATE hosts SET agent_sha256=?1 WHERE agent_version='old'", ["aa".repeat(32)]).unwrap();
        let render = |agent: &str, page: &str| {
            let query = filters::Query::from([
                ("agent".into(), agent.into()), ("q".into(), "LAB".into()), ("sort".into(), "host".into()),
                ("dir".into(), "desc".into()), ("page".into(), page.into()),
            ]);
            let mut v = View::new(&c, &query, "/hosts", 10);
            v.available_agent = Some("new".into());
            v.available_sha256 = Some("bb".repeat(32));
            web::hosts(&c, &v)
        };
        for filter in ["other", "binary"] {
            let first = render(filter, "1");
            assert!(first.contains(&format!("q=LAB&amp;agent={filter}&amp;table=hosts&amp;sort=host&amp;dir=desc&amp;page=2")));
            let next = render(filter, "2");
            assert_eq!(next.matches("/host/").count(), 1);
            assert!(next.contains("/host/LAB01"));
        }
    }

    #[tokio::test]
    async fn delete_requires_matching_confirmation_and_only_removes_target() {
        let st = state(std::path::Path::new("."), ":memory:");
        {
            let mut c = st.db.lock().await;
            for h in ["LAB01", "LAB02"] {
                let r = Report { hostname: h.into(), ..Default::default() };
                db::ingest(&mut c, &r, "127.0.0.1", now()).unwrap();
            }
            let mut v = View::new(&c, &Default::default(), "/host", now());
            v.host = "LAB01".into();
            let html = web::host(&c, &v).unwrap();
            assert!(html.contains(r#"href="/host/LAB01/delete""#) && !html.contains("method=\"post\""));
        }
        let path = || Path("LAB01".to_string());
        assert_eq!(p_host_confirm(State(st.clone()), path()).await.status(), StatusCode::OK);
        let html = web::confirm_delete("LAB01", false);
        assert!(html.contains(r#"href="/host/LAB01">Zrušit"#) && html.contains("nelze vrátit"));
        for name in [None, Some("LAB02"), Some("LAB01")] {
            let form = name.map(|n| ("confirm".into(), n.to_string())).into_iter().collect();
            let result = p_host_delete(State(st.clone()), Extension(Actor::local("127.0.0.1".into())), path(), Form(form)).await;
            let ok = name == Some("LAB01");
            assert_eq!(result.status(), if ok { StatusCode::SEE_OTHER } else { StatusCode::BAD_REQUEST });
            let c = st.db.lock().await;
            assert_eq!(db::host_exists(&c, "LAB01"), !ok);
            assert!(db::host_exists(&c, "LAB02"));
        }
        assert_eq!(p_host_confirm(State(st), path()).await.status(), StatusCode::NOT_FOUND);
    }
}
