//! Authentication and authorization for the dashboard only.
mod accounts;
mod pages;
pub use pages::navigation;
#[cfg(test)]
mod tests;

use crate::{now, same_origin, Shared};
use axum::{
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Form, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ring::{
    digest, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{params, Connection, OptionalExtension, Result, Transaction};
use std::{net::SocketAddr, num::NonZeroU32, time::Duration};
use tokio::sync::Semaphore;

const COOKIE: &str = "__Host-ao";
// Session cookie when AO_ALLOW_HTTP_LOGIN lets the dashboard run without TLS:
// browsers drop Secure and __Host- cookies set over plain HTTP.
const PLAIN_COOKIE: &str = "ao";
const IDLE: i64 = 8 * 3600;
const ITERATIONS: u32 = 600_000;
const ERROR: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
static HASH_SLOTS: Semaphore = Semaphore::const_new(2);

pub struct Config {
    pub disabled: bool,
    basic: bool,
    /// AO_ALLOW_HTTP_LOGIN=1: sign-in without TLS from other hosts (debugging only).
    pub http_login: bool,
    idle: i64,
}

impl Config {
    #[cfg(test)]
    pub fn local() -> Self {
        Self {
            disabled: true,
            basic: false,
            http_login: false,
            idle: IDLE,
        }
    }

    pub fn from_env(c: &mut Connection) -> std::result::Result<Self, &'static str> {
        let disabled = crate::env("AO_NO_AUTH", "0") == "1";
        let http_login = match crate::env("AO_ALLOW_HTTP_LOGIN", "0").as_str() {
            "0" => false,
            "1" => true,
            _ => return Err("AO_ALLOW_HTTP_LOGIN musí být 0 nebo 1."),
        };
        let idle = crate::env("AO_SESSION_IDLE_SECONDS", &IDLE.to_string())
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=31_536_000).contains(n))
            .ok_or("AO_SESSION_IDLE_SECONDS musí být 1 až 31536000.")?;
        if !disabled {
            bootstrap(
                c,
                &crate::env("AO_ADMIN_USER", "admin"),
                &crate::env("AO_ADMIN_PASSWORD", ""),
            )
            .map_err(|_| "Nelze založit první účet. Zkontrolujte AO_ADMIN_USER, AO_ADMIN_PASSWORD a databázi.")?;
        }
        Ok(Self {
            disabled,
            basic: crate::env("AO_BASIC_AUTH", "0") == "1",
            http_login,
            idle,
        })
    }

    #[cfg(test)]
    pub fn scripts(db: &crate::Database) -> Self {
        bootstrap(&mut db.try_lock().unwrap(), "admin", "test").unwrap();
        Self {
            disabled: false,
            basic: true,
            http_login: false,
            idle: IDLE,
        }
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(bytes)
}

struct Password {
    salt: Vec<u8>,
    iterations: NonZeroU32,
    hash: Vec<u8>,
}

impl Password {
    fn new(password: &str) -> Result<Self> {
        let salt = random::<16>()?.to_vec();
        let iterations = NonZeroU32::new(if cfg!(test) { 1000 } else { ITERATIONS }).unwrap();
        let mut hash = vec![0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            password.as_bytes(),
            &mut hash,
        );
        Ok(Self { salt, iterations, hash })
    }

    fn matches(&self, password: &str) -> bool {
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            self.iterations,
            &self.salt,
            password.as_bytes(),
            &self.hash,
        )
        .is_ok()
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.trim() == s && !s.chars().any(|c| c.is_control() || c == ':')
}

fn bootstrap(c: &mut Connection, username: &str, password: &str) -> Result<()> {
    let tx = c.transaction()?;
    if !tx.query_row("SELECT EXISTS(SELECT 1 FROM accounts)", [], |r| r.get::<_, bool>(0))? {
        if !valid_name(username) || password.is_empty() || password.len() > 1024 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let p = Password::new(password)?;
        tx.execute(
            "INSERT INTO accounts(username,role,salt,iterations,password_hash) VALUES(?1,'admin',?2,?3,?4)",
            params![username, p.salt, p.iterations.get(), p.hash],
        )?;
        audit(&tx, "", "", "account.bootstrap", username)?;
    }
    tx.commit()
}

#[derive(Clone)]
pub struct Actor {
    name: String,
    ip: String,
    pub admin: bool,
    forced: bool,
    revision: i64,
    session: Option<Vec<u8>>,
}

// Only for rendering navigation and controls. Access checks use the request extension.
tokio::task_local! { pub static VIEWER: Actor; }

pub fn show_controls() -> bool {
    VIEWER.try_with(|a| a.admin).unwrap_or(cfg!(test))
}

impl Actor {
    pub fn local(ip: String) -> Self {
        Self {
            name: "".into(),
            ip,
            admin: true,
            forced: false,
            revision: 0,
            session: None,
        }
    }

    fn from_row(row: &rusqlite::Row, ip: String) -> Result<Self> {
        Ok(Self {
            name: row.get("username")?,
            ip,
            admin: row.get::<_, String>("role")? == "admin",
            forced: row.get("must_change")?,
            revision: row.get("revision")?,
            session: None,
        })
    }

    fn current(&self, c: &Connection) -> Result<bool> {
        c.query_row("SELECT EXISTS(SELECT 1 FROM accounts WHERE username=?1 AND revision=?2 AND blocked=0
            AND (?3 IS NULL OR EXISTS(SELECT 1 FROM dashboard_sessions WHERE id_hash=?3 AND username=?1 AND expires>?4)))",
            params![self.name,self.revision,self.session,now()],|r| r.get(0))
    }

    pub fn log(&self, c: &Connection, action: &str, target: &str) -> Result<()> {
        audit(c, &self.name, &self.ip, action, target)
    }
}

fn audit(c: &Connection, actor: &str, ip: &str, action: &str, target: &str) -> Result<()> {
    c.execute(
        "INSERT INTO audit_log(at,actor,ip,action,target) VALUES(?1,?2,?3,?4,?5)",
        params![now(), actor, ip, action, target],
    )?;
    Ok(())
}

async fn write<T: Send + 'static>(
    st: &Shared,
    f: impl FnOnce(&Transaction) -> Result<T> + Send + 'static,
) -> std::result::Result<T, StatusCode> {
    let mut db = st.db.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || {
        let tx = db.transaction()?;
        let result = f(&tx)?;
        tx.commit()?;
        Ok::<_, rusqlite::Error>(result)
    })
    .await
    .map_err(|_| ERROR)?
    .map_err(|_| ERROR)
}

// Recheck authorization after waiting for the writer (e.g. during an upload).
// All successful changes and their audit records share the same transaction.
pub async fn admin_write(
    st: &Shared,
    actor: Actor,
    change: impl FnOnce(&Transaction, &Actor) -> Result<Response> + Send + 'static,
) -> Response {
    let disabled = st.auth.disabled;
    write(st, move |tx| {
        if !actor.admin || actor.forced || (!disabled && !actor.current(tx)?) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        change(tx, &actor)
    })
    .await
    .into_response()
}

pub async fn viewed(
    st: &Shared,
    actor: Actor,
    action: &'static str,
    target: String,
    response: Response,
) -> Response {
    if response.status().is_success() && write(st, move |tx| actor.log(tx, action, &target)).await.is_err() {
        return ERROR.into_response();
    }
    response
}

fn hash_id(id: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, id.as_bytes()).as_ref().to_vec()
}

/// The dashboard runs without TLS because the administrator allowed HTTP sign-in.
pub fn plain(st: &Shared) -> bool {
    st.auth.http_login && st.tls_install.is_none()
}

/// Who may reach the signed-in dashboard: anyone over TLS, the server itself,
/// and other hosts over plain HTTP only when AO_ALLOW_HTTP_LOGIN=1.
fn reachable(https: bool, loopback: bool, http_login: bool) -> bool {
    https || loopback || http_login
}

fn cookie(headers: &HeaderMap, plain: bool) -> Option<Vec<u8>> {
    let name = if plain { PLAIN_COOKIE } else { COOKIE };
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|s| s.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .find(|(k, v)| *k == name && v.len() == 43)
        .map(|(_, v)| hash_id(v))
}

fn redirect(path: &str, id: &str, plain: bool) -> Response {
    let expire = if id.is_empty() { "; Max-Age=0" } else { "" };
    let value = if plain {
        format!("{PLAIN_COOKIE}={id}; Path=/; HttpOnly; SameSite=Strict{expire}")
    } else {
        format!("{COOKIE}={id}; Path=/; HttpOnly; Secure; SameSite=Strict{expire}")
    };
    ([(header::SET_COOKIE, value)], Redirect::to(path)).into_response()
}

async fn resume(st: &Shared, ip: String, hash: Vec<u8>) -> std::result::Result<Option<Actor>, StatusCode> {
    let idle = st.auth.idle;
    write(st, move |tx| {
        let at = now();
        let mut actor = tx
            .query_row(
                "SELECT username,role,must_change,revision FROM dashboard_sessions
            JOIN accounts USING(username) WHERE id_hash=?1 AND expires>?2 AND blocked=0",
                params![hash, at],
                |row| Actor::from_row(row, ip),
            )
            .optional()?;
        if let Some(user) = &mut actor {
            tx.execute(
                "UPDATE dashboard_sessions SET expires=?2 WHERE id_hash=?1",
                params![hash, at + idle],
            )?;
            user.session = Some(hash);
        }
        Ok(actor)
    })
    .await
}

#[derive(serde::Deserialize)]
struct Login {
    username: String,
    password: String,
}

fn basic(value: &str) -> Option<Login> {
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    let (username, password) = decoded.split_once(':')?;
    Some(Login {
        username: username.into(),
        password: password.into(),
    })
}

fn credentials(c: &Connection, name: &str, ip: String) -> Result<Option<(Actor, Password, bool)>> {
    c.query_row("SELECT * FROM accounts WHERE username=?1", [name], |r| {
        let p = Password {
            salt: r.get("salt")?,
            hash: r.get("password_hash")?,
            iterations: NonZeroU32::new(r.get("iterations")?).ok_or(rusqlite::Error::InvalidQuery)?,
        };
        Ok((Actor::from_row(r, ip)?, p, r.get("blocked")?))
    })
    .optional()
}

enum Mode {
    Browser(Option<Vec<u8>>),
    Basic,
    Confirm,
}

// Limit CPU use independently of the SQLite writer. A failed attempt remains
// rate-limited across restarts. Never log an unrecognized input as an account.
async fn authenticate(
    st: &Shared,
    ip: String,
    login: Login,
    mode: Mode,
) -> std::result::Result<(Actor, String), StatusCode> {
    let slot = HASH_SLOTS.acquire().await.map_err(|_| ERROR)?;
    let result = write(st, move |tx| {
        let failures: u32 = tx.query_row(
            "SELECT count(*) FROM audit_log WHERE action='login.failed' AND ip=?1 AND at>?2",
            params![ip, now() - 60],
            |r| r.get(0),
        )?;
        if failures >= 5 {
            audit(tx, "", &ip, "login.limited", "")?;
            return Ok(None);
        }
        let account = credentials(tx, &login.username, ip.clone())?;
        Ok(Some((account, ip, login.password, failures)))
    })
    .await?
    .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
    let (account, ip, password, failures) = result;
    let script = matches!(mode, Mode::Basic);
    let (candidate, known, slot) = tokio::task::spawn_blocking(move || match account {
        Some((actor, stored, blocked)) => {
            let allowed = stored.matches(&password) && !blocked && !(script && actor.forced);
            let name = actor.name.clone();
            Ok((allowed.then_some(actor), name, slot))
        }
        None => {
            Password::new(&password)?;
            Ok((None, String::new(), slot))
        }
    })
    .await
    .map_err(|_| ERROR)?
    .map_err(|_: rusqlite::Error| ERROR)?;
    let idle = st.auth.idle;
    let user = write(st, move |tx| {
        if let Some(actor) = candidate {
            if actor.current(tx)? {
                if matches!(mode, Mode::Confirm) {
                    return Ok(Some((actor, String::new())));
                }
                let id = if let Mode::Browser(old) = mode {
                    if let Some(old) = old {
                        tx.execute("DELETE FROM dashboard_sessions WHERE id_hash=?1", [old])?;
                    }
                    let id = URL_SAFE_NO_PAD.encode(random::<32>()?);
                    tx.execute(
                        "INSERT INTO dashboard_sessions(id_hash,username,expires) VALUES(?1,?2,?3)",
                        params![hash_id(&id), actor.name, now() + idle],
                    )?;
                    id
                } else {
                    String::new()
                };
                actor.log(tx, if script { "login.basic" } else { "login" }, "")?;
                return Ok(Some((actor, id)));
            }
        }
        audit(tx, &known, &ip, "login.failed", "")?;
        Ok(None)
    })
    .await?;
    drop(slot);
    if user.is_none() {
        tokio::time::sleep(Duration::from_millis(250 << failures)).await;
    }
    user.ok_or(StatusCode::UNAUTHORIZED)
}

async fn login(
    State(st): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Login>,
) -> Response {
    let plain = plain(&st);
    match authenticate(&st, addr.ip().to_string(), form, Mode::Browser(cookie(&headers, plain))).await {
        Ok((actor, id)) => redirect(if actor.forced { "/password" } else { "/" }, &id, plain),
        Err(StatusCode::UNAUTHORIZED) => {
            (StatusCode::UNAUTHORIZED, pages::login("Neplatné přihlašovací údaje.", plain)).into_response()
        }
        Err(StatusCode::TOO_MANY_REQUESTS) => (
            StatusCode::TOO_MANY_REQUESTS,
            pages::login("Příliš mnoho pokusů. Zkuste to za minutu.", plain),
        )
            .into_response(),
        Err(status) => status.into_response(),
    }
}

async fn logout(State(st): State<Shared>, Extension(actor): Extension<Actor>) -> Response {
    let plain = plain(&st);
    write(&st, move |tx| {
        tx.execute("DELETE FROM dashboard_sessions WHERE id_hash=?1", [&actor.session])?;
        actor.log(tx, "logout", "")?;
        Ok(redirect("/login", "", plain))
    })
    .await
    .into_response()
}

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/login", get(|State(st): State<Shared>| async move { pages::login("", plain(&st)) }).post(login))
        .route("/logout", post(logout))
        .route(
            "/password",
            get(|| async { Html(pages::password("")) }).post(accounts::password),
        )
        .route("/accounts", get(pages::accounts).post(accounts::edit))
        .route("/audit", get(pages::audit))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
}

pub async fn access(
    State(st): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    path: MatchedPath,
    req: Request,
    next: Next,
) -> Response {
    let mut response = authorize(st, addr, path.as_str(), req, next)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    headers.insert("x-frame-options", header::HeaderValue::from_static("DENY"));
    // Same-origin form POSTs need their Origin for the dashboard's CSRF check.
    headers.insert("referrer-policy", header::HeaderValue::from_static("same-origin"));
    response
}

async fn authorize(
    st: Shared,
    addr: SocketAddr,
    path: &str,
    mut req: Request,
    next: Next,
) -> std::result::Result<Response, StatusCode> {
    let post = req.method() == Method::POST;
    let https = st.tls_install.is_some();
    if post && !same_origin(req.headers(), https) {
        return Err(StatusCode::FORBIDDEN);
    }
    let ip = addr.ip().to_string();
    let personal = matches!(path, "/logout" | "/password");
    let management = matches!(path, "/accounts" | "/audit");
    let actor = if st.auth.disabled {
        if !addr.ip().is_loopback()
            || personal
            || management
            || matches!(path, "/login" | "/notifications/test" | "/host/{h}/unbind")
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Actor::local(ip)
    } else {
        if !reachable(https, addr.ip().is_loopback(), st.auth.http_login) {
            return Ok((StatusCode::FORBIDDEN, "Pro přihlášení k nástěnce zapněte HTTPS.").into_response());
        }
        if path == "/login" {
            return Ok(next.run(req).await);
        }
        if let Some(value) = req.headers().get(header::AUTHORIZATION) {
            if !st.auth.basic {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let login = value.to_str().ok().and_then(basic).ok_or(StatusCode::UNAUTHORIZED)?;
            authenticate(&st, ip, login, Mode::Basic).await?.0
        } else {
            let actor = match cookie(req.headers(), plain(&st)) {
                Some(hash) => resume(&st, ip, hash).await?,
                None => None,
            };
            let Some(actor) = actor else {
                if post {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                return Ok(Redirect::to("/login").into_response());
            };
            actor
        }
    };
    if personal && actor.session.is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    if actor.forced && !personal {
        if post {
            return Err(StatusCode::FORBIDDEN);
        }
        return Ok(Redirect::to("/password").into_response());
    }
    if !actor.admin
        && ((post && !personal) || management || matches!(path, "/host/{h}/delete" | "/download/{file}"))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    req.extensions_mut().insert(actor.clone());
    Ok(VIEWER.scope(actor, next.run(req)).await)
}
