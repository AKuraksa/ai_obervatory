//! AI Observatory server: receives agent reports and serves the dashboard.
//!
//! Configuration (environment, e.g. /etc/ai-observatory/server.env):
//!   AO_LISTEN          address to bind, default 0.0.0.0:8080
//!   AO_DB              SQLite file, default /var/lib/ai-observatory/ao.db
//!   AO_TOKEN           shared token the agents send (required)
//!   AO_ADMIN_USER      dashboard login, default admin
//!   AO_ADMIN_PASSWORD  dashboard password (required)
//!   AO_RETENTION_DAYS  history kept for commands, usage and DNS, default 180

pub mod charts;
mod db;
mod web;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use rusqlite::Connection;
use serde::Deserialize;

use proto::{Ack, Report};

struct AppState {
    db: Mutex<Connection>,
    token: String,
    admin_user: String,
    admin_password: String,
    retention_days: i64,
}

type Shared = Arc<AppState>;

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn env(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

fn ack(status: StatusCode, ok: bool, message: &str) -> Response {
    (status, Json(Ack { ok, message: message.into() })).into_response()
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty() && h.len() <= 63 && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

async fn ingest(State(st): State<Shared>, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    if auth.strip_prefix("Bearer ") != Some(st.token.as_str()) {
        return ack(StatusCode::UNAUTHORIZED, false, "neplatný token");
    }
    let report: Report = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return ack(StatusCode::BAD_REQUEST, false, &format!("neplatný JSON: {e}")),
    };
    if !valid_hostname(&report.hostname) {
        return ack(StatusCode::BAD_REQUEST, false, "neplatný hostname");
    }
    let ip = addr.ip().to_string();
    let st2 = st.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut conn = st2.db.lock().map_err(|_| "db lock".to_string())?;
        db::ingest(&mut conn, &report, &ip, now()).map_err(|e| e.to_string()).map(|fresh| (report, fresh))
    })
    .await;
    match res {
        Ok(Ok((r, true))) => {
            println!(
                "report {} ({}): {} nástrojů, {} nálezů, {} událostí",
                r.hostname, addr.ip(), r.installs.len(), r.findings.len(), r.activity.len()
            );
            ack(StatusCode::OK, true, "přijato")
        }
        Ok(Ok((r, false))) => {
            // The agent resent a batch whose first delivery arrived; confirm it so the agent drops it.
            println!("report {} ({}): opakovaná dávka {}, události už jsou uložené", r.hostname, addr.ip(), r.report_id);
            ack(StatusCode::OK, true, "přijato, dávka už byla uložena")
        }
        Ok(Err(e)) => {
            eprintln!("ingest {}: {e}", addr.ip());
            ack(StatusCode::INTERNAL_SERVER_ERROR, false, "chyba databáze")
        }
        Err(e) => {
            eprintln!("ingest task: {e}");
            ack(StatusCode::INTERNAL_SERVER_ERROR, false, "interní chyba")
        }
    }
}

async fn basic_auth(State(st): State<Shared>, req: Request, next: Next) -> Response {
    if st.admin_password.is_empty() {
        return next.run(req).await;
    }
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .is_some_and(|s| s == format!("{}:{}", st.admin_user, st.admin_password));
    if ok {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Basic realm=\"AI Observatory\", charset=\"UTF-8\"")], "Přihlaste se").into_response()
    }
}

fn page<F: FnOnce(&Connection) -> String>(st: &Shared, f: F) -> Response {
    match st.db.lock() {
        Ok(c) => Html(f(&c)).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db lock").into_response(),
    }
}

#[derive(Deserialize)]
struct MinQ {
    min: Option<i64>,
}

#[derive(Deserialize)]
struct NameQ {
    name: Option<String>,
}

async fn p_overview(State(st): State<Shared>) -> Response {
    page(&st, |c| web::overview(c, now()))
}
async fn p_hosts(State(st): State<Shared>) -> Response {
    page(&st, |c| web::hosts(c, now()))
}
async fn p_host(State(st): State<Shared>, Path(h): Path<String>) -> Response {
    let Ok(c) = st.db.lock() else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
    match web::host(&c, &h, now()) {
        Some(html) => Html(html).into_response(),
        None => (StatusCode::NOT_FOUND, Html(web::layout("Nenalezeno", "/hosts", "<h1>Stanice nenalezena</h1>"))).into_response(),
    }
}
async fn p_host_delete(State(st): State<Shared>, Path(h): Path<String>) -> Response {
    if let Ok(mut c) = st.db.lock() {
        if db::host_exists(&c, &h) {
            let _ = db::delete_host(&mut c, &h);
        }
    }
    Redirect::to("/hosts").into_response()
}
async fn p_users(State(st): State<Shared>) -> Response {
    page(&st, web::users)
}
async fn p_user(State(st): State<Shared>, Query(q): Query<NameQ>) -> Response {
    let name = q.name.unwrap_or_default();
    page(&st, |c| web::user(c, &name))
}
async fn p_tools(State(st): State<Shared>) -> Response {
    page(&st, web::tools)
}
async fn p_tool(State(st): State<Shared>, Path(id): Path<String>) -> Response {
    page(&st, |c| web::tool(c, &id))
}
async fn p_findings(State(st): State<Shared>, Query(q): Query<MinQ>) -> Response {
    page(&st, |c| web::findings(c, q.min.unwrap_or(1)))
}
async fn p_activity(State(st): State<Shared>, Query(q): Query<MinQ>) -> Response {
    page(&st, |c| web::activity(c, q.min.unwrap_or(1)))
}
async fn p_mcp(State(st): State<Shared>) -> Response {
    page(&st, web::mcp)
}
async fn p_web(State(st): State<Shared>) -> Response {
    page(&st, web::web)
}
async fn p_export(State(st): State<Shared>, Path(file): Path<String>) -> Response {
    let kind = file.trim_end_matches(".csv").to_string();
    let Ok(c) = st.db.lock() else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
    match web::export(&c, &kind) {
        Some(csv) => (
            [(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"ai-observatory-{kind}.csv\""))],
            csv,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::main]
async fn main() {
    let listen = env("AO_LISTEN", "0.0.0.0:8080");
    let db_path = env("AO_DB", "/var/lib/ai-observatory/ao.db");
    let token = env("AO_TOKEN", "");
    let admin_user = env("AO_ADMIN_USER", "admin");
    let admin_password = env("AO_ADMIN_PASSWORD", "");
    let retention_days: i64 = env("AO_RETENTION_DAYS", "180").parse().unwrap_or(180).clamp(7, 3650);

    if token.len() < 16 {
        eprintln!("AO_TOKEN musí mít alespoň 16 znaků.");
        std::process::exit(2);
    }
    if admin_password.is_empty() && std::env::var("AO_NO_AUTH").as_deref() != Ok("1") {
        eprintln!("Nastavte AO_ADMIN_PASSWORD (nebo AO_NO_AUTH=1 pro test bez přihlášení).");
        std::process::exit(2);
    }
    let conn = match db::open(&db_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Nelze otevřít databázi {db_path}: {e}");
            std::process::exit(1);
        }
    };
    let _ = db::cleanup(&conn, now(), retention_days);
    let state: Shared = Arc::new(AppState { db: Mutex::new(conn), token, admin_user, admin_password, retention_days });

    // Hourly retention cleanup.
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
            loop {
                every.tick().await;
                if let Ok(c) = st.db.lock() {
                    if let Err(e) = db::cleanup(&c, now(), st.retention_days) {
                        eprintln!("cleanup: {e}");
                    }
                }
            }
        });
    }

    let dashboard = Router::new()
        .route("/", get(p_overview))
        .route("/hosts", get(p_hosts))
        .route("/host/{h}", get(p_host))
        .route("/host/{h}/delete", post(p_host_delete))
        .route("/users", get(p_users))
        .route("/user", get(p_user))
        .route("/tools", get(p_tools))
        .route("/tool/{id}", get(p_tool))
        .route("/findings", get(p_findings))
        .route("/activity", get(p_activity))
        .route("/mcp", get(p_mcp))
        .route("/web", get(p_web))
        .route("/export/{file}", get(p_export))
        .route_layer(middleware::from_fn_with_state(state.clone(), basic_auth));

    let app = Router::new()
        .route("/api/v1/report", post(ingest))
        .route("/health", get(|| async { "ok" }))
        .merge(dashboard)
        .layer(DefaultBodyLimit::max(16 << 20))
        .with_state(state);

    let listener = match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Nelze naslouchat na {listen}: {e}");
            std::process::exit(1);
        }
    };
    println!("AI Observatory server {} naslouchá na http://{listen} (databáze {db_path})", env!("CARGO_PKG_VERSION"));
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let shutdown = async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
        tokio::select! { _ = shutdown => {}, _ = term.recv() => {} }
    };
    if let Err(e) = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(shutdown).await {
        eprintln!("server: {e}");
    }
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
            sessions: vec![Session { user: "LAB\\alice".into(), state: "active".into() }],
            profiles: vec!["LAB\\alice".into()],
            installs: vec![Install { tool: "claude-code".into(), name: "Claude Code".into(), category: "cli".into(), user: Some("LAB\\alice".into()), sessions_7d: Some(4), ..Default::default() }],
            findings: if findings {
                vec![Finding { tool: "claude-code".into(), user: Some("LAB\\alice".into()), severity: Severity::High, code: "claude.bypass-permissions".into(), title: "Claude Code: bez potvrzování".into(), detail: "defaultMode=bypassPermissions".into(), source: "settings.json".into() }]
            } else {
                vec![]
            },
            mcp_servers: vec![McpServer { client: "claude-desktop".into(), user: Some("LAB\\alice".into()), name: "nmap<script>".into(), transport: "stdio".into(), command: "npx".into(), tags: vec!["network-scan".into()], ..Default::default() }],
            usage: vec![Usage { tool: "claude-code".into(), user: Some("LAB\\alice".into()), seconds: 600 }],
            activity: vec![Activity { ts: now(), user: Some("LAB\\alice".into()), agent: "claude-code".into(), process: "nmap.exe".into(), cmdline: "nmap -sn 10.0.0.0/24".into(), chain: "claude.exe > nmap.exe".into(), tags: vec!["network-scan".into()], severity: Severity::High, count: 1 }],
            web: vec![WebHit { domain: "chatgpt.com".into(), service: "ChatGPT".into(), samples: 3 }],
            ..Default::default()
        }
    }

    #[test]
    fn ingest_and_render() {
        let mut c = db::open(":memory:").unwrap();
        let t = now();
        db::ingest(&mut c, &sample(true), "10.0.0.5", t).unwrap();
        let overview = web::overview(&c, t);
        assert!(overview.contains("defaultMode=bypassPermissions"));
        assert!(overview.contains("nmap -sn 10.0.0.0/24"));
        let host = web::host(&c, "LAB-PC01", t).unwrap();
        assert!(host.contains("nmap&lt;script&gt;"), "MCP name must be escaped");
        assert!(!host.contains("nmap<script>"));
        assert!(web::users(&c).contains("LAB%5Calice"));
        assert!(web::export(&c, "findings").unwrap().contains("claude.bypass-permissions"));

        // A later report without the finding marks it resolved and adds usage.
        db::ingest(&mut c, &sample(false), "10.0.0.5", t + 900).unwrap();
        let active: i64 = c.query_row("SELECT COUNT(*) FROM findings WHERE active=1", [], |r| r.get(0)).unwrap();
        assert_eq!(active, 0);
        let secs: i64 = c.query_row("SELECT SUM(seconds) FROM usage", [], |r| r.get(0)).unwrap();
        assert_eq!(secs, 1200);
        let acts: i64 = c.query_row("SELECT COUNT(*) FROM activity", [], |r| r.get(0)).unwrap();
        assert_eq!(acts, 2);
    }

    #[test]
    fn resent_batch_is_counted_once() {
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
    }

    #[test]
    fn report_ids_expire_with_retention() {
        let mut c = db::open(":memory:").unwrap();
        let t = now();
        let mut r = sample(false);
        r.report_id = "0123456789abcdef0123456789abcdef".into();
        db::ingest(&mut c, &r, "10.0.0.5", t - 200 * 86400).unwrap();
        r.report_id = "fedcba9876543210fedcba9876543210".into();
        db::ingest(&mut c, &r, "10.0.0.5", t).unwrap();
        db::cleanup(&c, t + 86400, 180).unwrap();
        let ids: i64 = c.query_row("SELECT COUNT(*) FROM reports", [], |row| row.get(0)).unwrap();
        assert_eq!(ids, 1, "only the id older than retention is removed");
    }

    #[test]
    fn schema_upgrades_existing_database() {
        // A database created by the previous server version has no reports table.
        let path = std::env::temp_dir().join(format!("ao-test-upgrade-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let mut c = db::open(path.to_str().unwrap()).unwrap();
            db::ingest(&mut c, &sample(false), "10.0.0.5", now()).unwrap();
            c.execute("DROP TABLE reports", []).unwrap();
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

    #[test]
    fn csv_formula_guard() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample(true);
        r.findings[0].detail = "=HYPERLINK(\"x\")".into();
        db::ingest(&mut c, &r, "1.2.3.4", now()).unwrap();
        assert!(web::export(&c, "findings").unwrap().contains("\"'=HYPERLINK"));
    }
}

#[cfg(test)]
mod compat {
    #[test]
    fn minimal_and_future_reports_parse() {
        // An old agent sends only a few fields; a newer one sends fields we do not know yet.
        let old: proto::Report = serde_json::from_str(r#"{"hostname":"PC-1","installs":[{"tool":"x","name":"X"}]}"#).unwrap();
        assert_eq!(old.installs[0].category, "");
        let newer: proto::Report = serde_json::from_str(r#"{"hostname":"PC-1","future_field":1,"findings":[{"tool":"x","severity":"high","new":true}]}"#).unwrap();
        assert_eq!(newer.findings[0].severity, proto::Severity::High);
    }
}
