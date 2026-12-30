//! Authentication and authorization for the dashboard only.
mod accounts;
mod ldap;
mod pages;
#[cfg(test)]
pub(crate) use ldap::fake;
pub(crate) use ldap::{Directory, Outcome};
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
use std::{
    net::SocketAddr,
    num::NonZeroU32,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};
use tokio::sync::Semaphore;

const COOKIE: &str = "__Host-ao";
// Session cookie when AO_ALLOW_HTTP_LOGIN lets the dashboard run without TLS:
// browsers drop Secure and __Host- cookies set over plain HTTP.
const PLAIN_COOKIE: &str = "ao";
const IDLE: i64 = 8 * 3600;
const ITERATIONS: u32 = 600_000;
const ERROR: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
static HASH_SLOTS: Semaphore = Semaphore::const_new(2);

/// Active directory configuration. The generation changes with every
/// replacement, so a sign-in verified against an older one cannot finish.
#[derive(Default)]
struct Current {
    generation: u64,
    directory: Option<Arc<ldap::Directory>>,
}

type AttemptLocks = std::collections::HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>;

pub struct Config {
    pub disabled: bool,
    basic: bool,
    /// AO_ALLOW_HTTP_LOGIN=1: sign-in without TLS from other hosts (debugging only).
    pub http_login: bool,
    idle: AtomicI64,
    directory: RwLock<Current>,
    attempts: std::sync::Mutex<AttemptLocks>,
}

/// Idle session lifetime from AO_SESSION_IDLE_SECONDS.
pub fn idle_seconds(get: impl Fn(&str, &str) -> String) -> std::result::Result<i64, &'static str> {
    get("AO_SESSION_IDLE_SECONDS", &IDLE.to_string())
        .parse::<i64>()
        .ok()
        .filter(|n| (1..=31_536_000).contains(n))
        .ok_or("AO_SESSION_IDLE_SECONDS musí být 1 až 31536000.")
}

impl Config {
    #[cfg(test)]
    pub fn local() -> Self {
        Self::testing(None, true, false, false)
    }

    #[cfg(test)]
    pub(crate) fn testing(directory: Option<Directory>, disabled: bool, basic: bool, http_login: bool) -> Self {
        Self {
            disabled,
            basic,
            http_login,
            idle: AtomicI64::new(IDLE),
            attempts: Default::default(),
            directory: RwLock::new(Current { generation: 0, directory: directory.map(Arc::new) }),
        }
    }

    /// `directory` and `idle` come from the settings (server.env, then the database).
    pub fn from_env(
        c: &mut Connection,
        directory: Option<Directory>,
        idle: i64,
    ) -> std::result::Result<Self, &'static str> {
        let disabled = crate::env("AO_NO_AUTH", "0") == "1";
        let http_login = match crate::env("AO_ALLOW_HTTP_LOGIN", "0").as_str() {
            "0" => false,
            "1" => true,
            _ => return Err("AO_ALLOW_HTTP_LOGIN musí být 0 nebo 1."),
        };
        if !disabled {
            bootstrap(
                c,
                &crate::env("AO_ADMIN_USER", "admin"),
                &crate::env("AO_ADMIN_PASSWORD", ""),
            )
            .map_err(|_| "Nelze založit první účet. Zkontrolujte AO_ADMIN_USER, AO_ADMIN_PASSWORD a databázi.")?;
        }
        // A changed directory or group configuration must never inherit AD
        // permissions from a previous server instance. Keep local sessions.
        c.execute("DELETE FROM dashboard_sessions WHERE hard_expires IS NOT NULL", [])
            .map_err(|_| "Nelze ukončit staré relace AD.")?;
        Ok(Self {
            directory: RwLock::new(Current { generation: 0, directory: directory.map(Arc::new) }),
            disabled,
            basic: crate::env("AO_BASIC_AUTH", "0") == "1",
            http_login,
            idle: AtomicI64::new(idle),
            attempts: Default::default(),
        })
    }

    #[cfg(test)]
    pub fn scripts(db: &crate::Database) -> Self {
        bootstrap(&mut db.try_lock().unwrap(), "admin", "test").unwrap();
        Self::testing(None, false, true, false)
    }

    // Serialize the check through the audit commit for one IP only. Concurrent
    // probes must not all see the same remaining attempt before the first bind finishes.
    async fn attempt(&self, ip: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut active = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
            active.retain(|_, lock| lock.strong_count() > 0);
            let entry = active.entry(ip.to_owned()).or_default();
            entry.upgrade().unwrap_or_else(|| {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                *entry = Arc::downgrade(&lock);
                lock
            })
        };
        lock.lock_owned().await
    }

    fn current(&self) -> (u64, Option<Arc<Directory>>) {
        let current = self.directory.read().unwrap_or_else(|e| e.into_inner());
        (current.generation, current.directory.clone())
    }

    pub(crate) fn directory(&self) -> Option<Arc<Directory>> {
        self.current().1
    }

    fn generation(&self) -> u64 {
        self.current().0
    }

    fn idle(&self) -> i64 {
        self.idle.load(Ordering::Relaxed)
    }

    pub(crate) fn set_idle(&self, seconds: i64) {
        self.idle.store(seconds, Ordering::Relaxed);
    }

    /// Replace the directory and end every AD session in the same transaction.
    /// Call it while holding the writer, so no sign-in can finish in between.
    pub(crate) fn replace_directory(&self, tx: &Transaction, directory: Option<Directory>) -> Result<()> {
        tx.execute("DELETE FROM dashboard_sessions WHERE hard_expires IS NOT NULL", [])?;
        let mut current = self.directory.write().unwrap_or_else(|e| e.into_inner());
        current.generation += 1;
        current.directory = directory.map(Arc::new);
        Ok(())
    }
}

/// Every 15 minutes with a service account: end the sessions of AD accounts
/// that lost their group or were disabled, and apply role changes.
pub const RECHECK: Duration = Duration::from_secs(15 * 60);

pub async fn recheck(st: &Shared) -> std::result::Result<usize, StatusCode> {
    let (generation, Some(directory)) = st.auth.current() else { return Ok(0) };
    if !directory.has_service() {
        return Ok(0);
    }
    let names = write(st, |tx| {
        let mut q = tx.prepare(
            "SELECT DISTINCT username FROM dashboard_sessions JOIN accounts USING(username)
             WHERE kind='ad' AND blocked=0 AND expires>?1 AND hard_expires>?1 ORDER BY username",
        )?;
        let names = q.query_map([now()], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>>>()?;
        Ok(names)
    })
    .await?;
    let mut changed = 0;
    for name in names {
        let outcome = directory.recheck(&name).await;
        let st2 = st.clone();
        changed += write(st, move |tx| {
            // The directory changed meanwhile: its own replacement ended AD sessions.
            if st2.auth.generation() != generation {
                return Ok(0);
            }
            let known = format!("{name} (AD)");
            Ok(match outcome {
                ldap::Outcome::NoGroup => {
                    tx.execute("UPDATE accounts SET blocked=1 WHERE username=?1 AND kind='ad'", [&name])?;
                    accounts::revoke(tx, &name)?;
                    audit(tx, &known, "", "account.ad.denied", &name)?;
                    1
                }
                ldap::Outcome::Member { admin } => {
                    let role = if admin { "admin" } else { "reader" };
                    if tx.execute(
                        "UPDATE accounts SET role=?2 WHERE username=?1 AND kind='ad' AND role<>?2",
                        params![name, role],
                    )? > 0
                    {
                        accounts::revoke(tx, &name)?;
                        audit(tx, &known, "", &format!("account.ad.{role}"), &name)?;
                        1
                    } else {
                        0
                    }
                }
                ldap::Outcome::Invalid | ldap::Outcome::Unavailable => 0,
            })
        })
        .await?;
    }
    Ok(changed)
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
    if !tx.query_row("SELECT EXISTS(SELECT 1 FROM accounts WHERE kind='local')", [], |r| {
        r.get::<_, bool>(0)
    })? {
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
    ad: bool,
    ip: String,
    pub admin: bool,
    forced: bool,
    revision: i64,
    session: Option<Vec<u8>>,
    /// A stored setting is invalid and its feature is off (navigation badge).
    settings_warning: bool,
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
            ad: false,
            ip,
            admin: true,
            forced: false,
            revision: 0,
            session: None,
            settings_warning: false,
        }
    }

    fn from_row(row: &rusqlite::Row, ip: String) -> Result<Self> {
        Ok(Self {
            name: row.get("username")?,
            ad: row.get::<_, String>("kind")? == "ad",
            ip,
            admin: row.get::<_, String>("role")? == "admin",
            forced: row.get("must_change")?,
            revision: row.get("revision")?,
            session: None,
            settings_warning: false,
        })
    }

    fn current(&self, c: &Connection) -> Result<bool> {
        c.query_row("SELECT EXISTS(SELECT 1 FROM accounts WHERE username=?1 AND revision=?2 AND blocked=0
            AND (?3 IS NULL OR EXISTS(SELECT 1 FROM dashboard_sessions WHERE id_hash=?3 AND username=?1 AND expires>?4
                 AND (hard_expires IS NULL OR hard_expires>?4))))",
            params![self.name,self.revision,self.session,now()],|r| r.get(0))
    }

    pub(crate) fn label(&self) -> String {
        if self.ad {
            format!("{} (AD)", self.name)
        } else {
            self.name.clone()
        }
    }

    pub fn log(&self, c: &Connection, action: &str, target: &str) -> Result<()> {
        audit(c, &self.label(), &self.ip, action, target)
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
    st.auth.http_login && st.tls_pin.is_none()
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
    let idle = st.auth.idle();
    write(st, move |tx| {
        let at = now();
        let mut actor = tx
            .query_row(
                "SELECT username,role,must_change,revision,kind FROM dashboard_sessions
            JOIN accounts USING(username) WHERE id_hash=?1 AND expires>?2 AND blocked=0
                AND (kind='local' OR hard_expires>?2)",
                params![hash, at],
                |row| Actor::from_row(row, ip),
            )
            .optional()?;
        if let Some(user) = &mut actor {
            tx.execute(
                "UPDATE dashboard_sessions SET expires=min(?2,coalesce(hard_expires,?2)) WHERE id_hash=?1",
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
    c.query_row(
        "SELECT * FROM accounts WHERE username=?1 AND kind='local'",
        [name],
        |r| {
            let p = Password {
                salt: r.get("salt")?,
                hash: r.get("password_hash")?,
                iterations: NonZeroU32::new(r.get("iterations")?).ok_or(rusqlite::Error::InvalidQuery)?,
            };
            Ok((Actor::from_row(r, ip)?, p, r.get("blocked")?))
        },
    )
    .optional()
}

enum Mode {
    Browser(Option<Vec<u8>>),
    Basic,
    Confirm,
}

// An exact local account has priority, including when blocked. Never retry
// its password against the directory. Explicit domain forms select AD.
enum Verification {
    Local(Option<Actor>, String),
    Domain(String, ldap::Outcome),
}

// Return the number of previous failures for backoff, or None when limited.
fn check_login_limit(tx: &Transaction, ip: &str) -> Result<Option<u32>> {
    let at = now();
    let failures: u32 = tx.query_row(
        "SELECT count(*) FROM audit_log WHERE action='login.failed' AND ip=?1 AND at>?2",
        params![ip, at - 60],
        |r| r.get(0),
    )?;
    if failures < 5 {
        return Ok(Some(failures));
    }
    tx.execute(
        "INSERT INTO audit_log(at,actor,ip,action,target)
        SELECT ?1,'',?2,'login.limited','' WHERE NOT EXISTS(
            SELECT 1 FROM audit_log WHERE at>?1-60 AND ip=?2 AND action='login.limited')",
        params![at, ip],
    )?;
    Ok(None)
}

// A settings probe never creates an account or changes membership or sessions.
pub(crate) async fn probe_login(
    st: &Shared, actor: &Actor, directory: &Directory, name: &str, password: &str,
) -> std::result::Result<ldap::Probe, StatusCode> {
    let guard = st.auth.attempt(&actor.ip).await;
    let ip = actor.ip.clone();
    let failures = write(st, move |tx| check_login_limit(tx, &ip)).await?
        .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
    let probe = directory.probe(name, password).await;
    let outcome = probe.outcome;
    if !matches!(outcome, Outcome::Member { .. }) {
        let ip = actor.ip.clone();
        let name = name.to_owned();
        write(st, move |tx| {
            let known = known_ad(tx, &name)?;
            if outcome == Outcome::Unavailable {
                audit(tx, &known, &ip, "login.unavailable", "AD")
            } else {
                audit(tx, &known, &ip, "login.failed", "")
            }
        }).await?;
    }
    drop(guard);
    if matches!(outcome, Outcome::Invalid | Outcome::NoGroup) {
        tokio::time::sleep(Duration::from_millis(250 << failures)).await;
    }
    Ok(probe)
}

async fn authenticate(
    st: &Shared,
    ip: String,
    login: Login,
    mode: Mode,
) -> std::result::Result<(Actor, String), StatusCode> {
    let guard = st.auth.attempt(&ip).await;
    let slot = HASH_SLOTS.acquire().await.map_err(|_| ERROR)?;
    let (generation, directory) = st.auth.current();
    let directory_name = directory.as_ref().and_then(|d| d.account(&login.username));
    let attempt = write(st, move |tx| {
        let Some(failures) = check_login_limit(tx, &ip)? else { return Ok(None) };
        let account = credentials(tx, &login.username, ip.clone())?;
        let domain = if let (None, Some(name)) = (&account, directory_name) {
            let conflict = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM accounts WHERE kind='local'
                AND (username=?1 COLLATE NOCASE OR username=?2 COLLATE NOCASE))",
                params![login.username, name],
                |r| r.get::<_, bool>(0),
            )?;
            (!conflict).then_some(name)
        } else {
            None
        };
        Ok(Some((account, domain, ip, login.password, failures)))
    })
    .await?
    .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
    let (account, domain, ip, password, failures) = attempt;
    let script = matches!(mode, Mode::Basic);
    let verification = if let (Some(name), Some(directory)) = (domain, directory.as_ref()) {
        drop(slot);
        let outcome = directory.check(&name, &password).await;
        Verification::Domain(name, outcome)
    } else {
        tokio::task::spawn_blocking(move || -> Result<Verification> {
            let _slot = slot;
            if let Some((actor, stored, blocked)) = account {
                let allowed = stored.matches(&password) && !blocked && !(script && actor.forced);
                let name = actor.name.clone();
                Ok(Verification::Local(allowed.then_some(actor), name))
            } else {
                Password::new(&password)?;
                Ok(Verification::Local(None, String::new()))
            }
        })
        .await
        .map_err(|_| ERROR)?
        .map_err(|_| ERROR)?
    };
    let idle = st.auth.idle();
    let maximum = directory.as_ref().map(|d| d.max_session);
    let state = st.clone();
    let user = write(st, move |tx| {
        // AD settings changed while the controller answered: that answer may
        // come from the old domain or groups. Local accounts are unaffected.
        let verification = match verification {
            Verification::Domain(name, _) if state.auth.generation() != generation => {
                Verification::Domain(name, ldap::Outcome::Unavailable)
            }
            other => other,
        };
        finish_login(tx, verification, &ip, mode, idle, maximum)
    })
    .await?;
    drop(guard);
    if matches!(user, Err(StatusCode::UNAUTHORIZED)) {
        tokio::time::sleep(Duration::from_millis(250 << failures)).await;
    }
    user
}

fn known_ad(tx: &Transaction, name: &str) -> Result<String> {
    Ok(tx.query_row(
        "SELECT username FROM accounts WHERE kind='ad' AND username=?1",
        [name],
        |r| r.get::<_, String>(0),
    ).optional()?.map(|n| format!("{n} (AD)")).unwrap_or_default())
}

// Keep role synchronization, session issuance and audit atomic. Rejections
// also commit, since a confirmed loss of group membership revokes old sessions.
fn finish_login(
    tx: &Transaction,
    verification: Verification,
    ip: &str,
    mode: Mode,
    idle: i64,
    maximum: Option<i64>,
) -> Result<std::result::Result<(Actor, String), StatusCode>> {
    let script = matches!(mode, Mode::Basic);
    let (candidate, known) = match verification {
        Verification::Local(candidate, name) => (candidate, name),
        Verification::Domain(name, outcome) => {
            let known = known_ad(tx, &name)?;
            match outcome {
                ldap::Outcome::Unavailable => {
                    audit(tx, &known, ip, "login.unavailable", "AD")?;
                    return Ok(Err(StatusCode::SERVICE_UNAVAILABLE));
                }
                ldap::Outcome::Invalid => (None, known),
                ldap::Outcome::NoGroup => {
                    if !known.is_empty() {
                        tx.execute("UPDATE accounts SET blocked=1 WHERE username=?1 AND kind='ad'", [&name])?;
                        accounts::revoke(tx, &name)?;
                        audit(tx, &known, ip, "account.ad.denied", &name)?;
                    }
                    (None, known)
                }
                ldap::Outcome::Member { admin } => (domain_account(tx, &name, admin, ip)?, known),
            }
        }
    };
    if let Some(actor) = candidate {
        if actor.current(tx)? {
            if matches!(mode, Mode::Confirm) {
                return Ok(Ok((actor, String::new())));
            }
            let id = if let Mode::Browser(old) = mode {
                if let Some(old) = old {
                    tx.execute("DELETE FROM dashboard_sessions WHERE id_hash=?1", [old])?;
                }
                let id = URL_SAFE_NO_PAD.encode(random::<32>()?);
                let at = now();
                let cap = maximum.filter(|_| actor.ad).map(|seconds| at + seconds);
                let expires = (at + idle).min(cap.unwrap_or(i64::MAX));
                tx.execute(
                    "INSERT INTO dashboard_sessions(id_hash,username,expires,hard_expires) VALUES(?1,?2,?3,?4)",
                    params![hash_id(&id), actor.name, expires, cap],
                )?;
                id
            } else {
                String::new()
            };
            actor.log(tx, if script { "login.basic" } else { "login" }, "")?;
            return Ok(Ok((actor, id)));
        }
    }
    audit(tx, &known, ip, "login.failed", "")?;
    Ok(Err(StatusCode::UNAUTHORIZED))
}

fn domain_account(tx: &Transaction, name: &str, admin: bool, ip: &str) -> Result<Option<Actor>> {
    let role = if admin { "admin" } else { "reader" };
    // Migration 15 requires non-null credential columns. Empty blobs and zero
    // iterations are sentinels, never password verifiers.
    let inserted = tx.execute(
        "INSERT INTO accounts(username,role,kind,salt,iterations,password_hash)
         VALUES(?1,?2,'ad',X'',0,X'') ON CONFLICT(username) DO NOTHING",
        params![name, role],
    )?;
    let changed = tx.execute(
        "UPDATE accounts SET role=?2,blocked=0 WHERE username=?1 AND kind='ad' AND (role<>?2 OR blocked=1)",
        params![name, role],
    )?;
    if changed > 0 {
        accounts::revoke(tx, name)?;
    }
    let actor = tx
        .query_row(
            "SELECT username,kind,role,must_change,revision FROM accounts
        WHERE username=?1 AND kind='ad' AND blocked=0",
            [name],
            |r| Actor::from_row(r, ip.into()),
        )
        .optional()?;
    if let Some(a) = &actor {
        if inserted + changed > 0 {
            a.log(tx, &format!("account.ad.{role}"), name)?;
        }
    }
    Ok(actor)
}

async fn login(
    State(st): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Login>,
) -> Response {
    let directory = st.auth.directory().is_some();
    let plain = plain(&st);
    match authenticate(&st, addr.ip().to_string(), form, Mode::Browser(cookie(&headers, plain))).await {
        Ok((actor, id)) => redirect(if actor.forced { "/password" } else { "/" }, &id, plain),
        Err(StatusCode::UNAUTHORIZED) => (
            StatusCode::UNAUTHORIZED,
            pages::login("Neplatné přihlašovací údaje nebo chybějící oprávnění.", directory, plain),
        )
            .into_response(),
        Err(StatusCode::SERVICE_UNAVAILABLE) => (
            StatusCode::SERVICE_UNAVAILABLE,
            pages::login(
                "Přihlášení k AD není dostupné. Zkuste to později nebo použijte místní účet.",
                directory,
                plain,
            ),
        )
            .into_response(),
        Err(StatusCode::TOO_MANY_REQUESTS) => (
            StatusCode::TOO_MANY_REQUESTS,
            pages::login("Příliš mnoho pokusů. Zkuste to za minutu.", directory, plain),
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
        .route(
            "/login",
            get(|State(st): State<Shared>| async move { pages::login("", st.auth.directory().is_some(), plain(&st)) })
                .post(login),
        )
        .route("/logout", post(logout))
        .route("/theme", get(crate::web::set_theme))
        .route("/rail", get(crate::web::set_rail))
        .route(
            "/password",
            get(|| async { Html(pages::password("")) }).post(accounts::password),
        )
        .route("/accounts", get(pages::accounts).post(accounts::edit))
        .route("/audit", get(pages::audit))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
}

enum Access {
    Login,
    Authenticated(Actor),
    Denied(Response),
}

pub async fn access(
    State(st): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    path: MatchedPath,
    mut req: Request,
    next: Next,
) -> Response {
    let post = req.method() == Method::POST;
    let prefs = crate::web::Prefs::from_headers(req.headers());
    let access = authorize(st, addr, path.as_str(), req.headers(), post)
        .await
        .unwrap_or_else(|status| Access::Denied(status.into_response()));
    let mut response = match access {
        Access::Login => crate::web::PREFS.scope(prefs, next.run(req)).await,
        Access::Authenticated(actor) => {
            req.extensions_mut().insert(actor.clone());
            crate::web::PREFS.scope(prefs, VIEWER.scope(actor, next.run(req))).await
        }
        Access::Denied(response) => {
            // Dropping a POST with unread bytes can reset the connection on
            // Windows before the 401/403 reaches the client. Drain small forms
            // without parsing them or waiting for large or stalled uploads.
            if post && !req.headers().contains_key(header::EXPECT) {
                let drain = axum::body::to_bytes(req.into_body(), 16 * 1024);
                let _ = tokio::time::timeout(Duration::from_millis(500), drain).await;
            }
            response
        }
    };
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
    headers: &HeaderMap,
    post: bool,
) -> std::result::Result<Access, StatusCode> {
    let https = st.tls_pin.is_some();
    if post && !same_origin(headers, https) {
        return Err(StatusCode::FORBIDDEN);
    }
    let ip = addr.ip().to_string();
    let personal = matches!(path, "/logout" | "/password");
    // Settings hold secrets: administrators with a real session only.
    let management = matches!(path, "/accounts" | "/audit" | "/settings" | "/notifications");
    let mut actor = if st.auth.disabled {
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
            return Ok(Access::Denied(
                (StatusCode::FORBIDDEN, "Pro přihlášení k nástěnce zapněte HTTPS.").into_response(),
            ));
        }
        // The theme switch only sets a display cookie, also on the sign-in page.
        if path == "/login" || path == "/theme" {
            return Ok(Access::Login);
        }
        // Browsers keep Basic credentials from the dashboard before WP-15 and
        // send them with every request. Without AO_BASIC_AUTH the header is
        // ignored, so the sign-in form and its cookie still work.
        if let Some(value) = headers.get(header::AUTHORIZATION).filter(|_| st.auth.basic) {
            let login = value.to_str().ok().and_then(basic).ok_or(StatusCode::UNAUTHORIZED)?;
            authenticate(&st, ip, login, Mode::Basic).await?.0
        } else {
            let actor = match cookie(headers, plain(&st)) {
                Some(hash) => resume(&st, ip, hash).await?,
                None => None,
            };
            let Some(actor) = actor else {
                if post {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                return Ok(Access::Denied(Redirect::to("/login").into_response()));
            };
            actor
        }
    };
    if (personal && actor.session.is_none()) || (actor.ad && path == "/password") {
        return Err(StatusCode::FORBIDDEN);
    }
    if actor.forced && !personal {
        if post {
            return Err(StatusCode::FORBIDDEN);
        }
        return Ok(Access::Denied(Redirect::to("/password").into_response()));
    }
    if !actor.admin
        && ((post && !personal) || management || matches!(path, "/host/{h}/delete" | "/download/{file}"))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    actor.settings_warning = actor.admin && st.settings.has_warnings();
    Ok(Access::Authenticated(actor))
}
