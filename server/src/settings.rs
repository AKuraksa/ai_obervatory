//! Server settings on /settings (WP-26): sign-in, notifications, sessions and
//! retention. Server only: nothing here is ever sent to agents, which take
//! their configuration from GPO and the registry alone.
//!
//! Every value is read as server.env, then the `settings` table, then the
//! default. Groups that must not mix sources (Active Directory, each chat
//! channel) come entirely from server.env as soon as it sets any of their keys.
//! Values are checked by the same parsers that read server.env.
mod page;
pub use page::header;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicI64, Ordering},
    RwLock,
};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    Extension, Form,
};
use rusqlite::{params, Connection, Transaction};

use crate::{auth, filters, notify, now, Actor, Shared};

pub type Store = BTreeMap<String, String>;

pub enum Kind {
    Text,
    Area,
    Number,
    Flag,
    Choice(&'static [(&'static str, &'static str)]),
}

pub struct Field {
    pub key: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub default: &'static str,
    pub kind: Kind,
    pub secret: bool,
}

pub struct Group {
    pub id: &'static str,
    pub tab: &'static str,
    pub title: &'static str,
    /// The whole group comes from server.env once it sets any of its keys.
    /// Otherwise each key is locked on its own.
    pub whole: bool,
    /// Notification channel name as `notify` reports it.
    pub channel: Option<&'static str>,
    pub fields: &'static [Field],
}

/// Database only: keeps the AD values while sign-in through AD is off.
const ENABLED: &str = "AO_LDAP_ENABLED";
/// Longest accepted value, enough for a CA chain in PEM.
const LIMIT: usize = 32 * 1024;
const RETENTION: i64 = 180;

const fn field(key: &'static str, label: &'static str, kind: Kind) -> Field {
    Field { key, label, help: "", default: "", kind, secret: false }
}

const fn secret(key: &'static str, label: &'static str, help: &'static str) -> Field {
    Field { key, label, help, default: "", kind: Kind::Text, secret: true }
}

const fn with(f: Field, default: &'static str, help: &'static str) -> Field {
    Field { default, help, ..f }
}

pub static GROUPS: &[Group] = &[
    Group {
        id: "ad",
        tab: "login",
        title: "Active Directory",
        whole: true,
        channel: None,
        fields: &[
            with(field(ENABLED, "Přihlášení účty AD zapnuto", Kind::Flag), "", ""),
            with(field("AO_LDAP_URL", "Server LDAPS", Kind::Text), "",
                "ldaps://dc01.firma.example:636, jen šifrované LDAPS a jméno z certifikátu."),
            with(field("AO_LDAP_DOMAIN", "Doména", Kind::Text), "",
                "Název NetBIOS a přípona UPN oddělené čárkou, například FIRMA,firma.example."),
            with(field("AO_LDAP_BASE_DN", "Základ hledání", Kind::Text), "", "Například DC=firma,DC=example."),
            with(field("AO_LDAP_ADMIN_GROUP", "Skupina správců (DN)", Kind::Text), "", "Členové mají roli správce, včetně vnořených skupin."),
            with(field("AO_LDAP_READER_GROUP", "Skupina čtenářů (DN)", Kind::Text), "", "Členové mají roli čtenáře."),
            with(field("AO_LDAP_CA", "Certifikát CA (PEM)", Kind::Area), "",
                "Vložte certifikát firemní CA včetně řádků BEGIN a END. Vyplňte buď CA, nebo otisk."),
            with(field("AO_LDAP_PIN", "Otisk certifikátu řadiče (SHA-256)", Kind::Text), "",
                "64 hex znaků, místo CA. Při obnově certifikátu řadiče ho musíte změnit."),
            with(field("AO_LDAP_MAX_SESSION", "Nejdelší relace AD (s)", Kind::Number), "28800",
                "Po této době se účet AD musí znovu přihlásit."),
            with(field("AO_LDAP_BIND_DN", "Servisní účet (DN nebo UPN, volitelný)", Kind::Text), "",
                "Jen pro test hledání, náhled členů a kontrolu členství každých 15 min. Stačí běžný účet s právem čtení."),
            secret("AO_LDAP_BIND_PASSWORD", "Heslo servisního účtu", ""),
        ],
    },
    Group {
        id: "telegram",
        tab: "notify",
        title: "Telegram",
        whole: true,
        channel: Some("Telegram"),
        fields: &[
            secret("AO_TELEGRAM_BOT_TOKEN", "Token bota", "Od @BotFather."),
            with(field("AO_TELEGRAM_CHAT_ID", "ID chatu", Kind::Text), "", ""),
        ],
    },
    Group {
        id: "slack",
        tab: "notify",
        title: "Slack",
        whole: true,
        channel: Some("Slack"),
        fields: &[secret("AO_SLACK_WEBHOOK_URL", "Adresa webhooku", "https://hooks.slack.com/…")],
    },
    Group {
        id: "discord",
        tab: "notify",
        title: "Discord",
        whole: true,
        channel: Some("Discord"),
        fields: &[secret("AO_DISCORD_WEBHOOK_URL", "Adresa webhooku", "https://discord.com/api/webhooks/…")],
    },
    Group {
        id: "teams",
        tab: "notify",
        title: "Microsoft Teams",
        whole: true,
        channel: Some("Teams"),
        fields: &[secret("AO_TEAMS_WEBHOOK_URL", "Adresa webhooku (Workflows)", "")],
    },
    Group {
        id: "webhook",
        tab: "notify",
        title: "Vlastní webhook (JSON)",
        whole: true,
        channel: Some("JSON"),
        fields: &[secret("AO_WEBHOOK_URL", "Adresa", "Server pošle POST s JSON bez obsahu nálezů.")],
    },
    Group {
        id: "notify",
        tab: "notify",
        title: "Volby upozornění",
        whole: false,
        channel: None,
        fields: &[
            with(field("AO_WEBHOOK_MIN", "Minimální závažnost nálezu", Kind::Choice(&[
                ("high", "Vysoká"), ("medium", "Střední"), ("low", "Nízká"), ("info", "Informativní")])), "high", ""),
            with(field("AO_NOTIFY_COMMAND_SCORE", "Okamžité upozornění na příkaz od skóre", Kind::Number), "9",
                "0 až 10. Stejný příkaz na stanici nejvýš jednou za hodinu. Hodnota 0 zahrne všechny příkazy."),
            with(field("AO_NOTIFY_DETAIL", "Podrobnosti zpráv", Kind::Choice(&[
                ("hosts", "Počty a stanice"), ("counts", "Rizika a počty bez jmen"), ("users", "Počty, stanice a uživatelé")])),
                "hosts", "Zprávy procházejí cloudem chatovací služby."),
            with(field("AO_NOTIFY_BATCH", "Okno pro slučování (s)", Kind::Number), "60", "0 až 86 399."),
            with(field("AO_NOTIFY_STOP_DELAY", "Prodleva při zastavení agenta (s)", Kind::Number), "600",
                "Upozornění odejde, jen když se stanice do té doby neozve."),
            with(field("AO_NOTIFY_OFFLINE_HOURS", "Nedostupná stanice po (h)", Kind::Number), "0",
                "0 = vypnuto. Vyžaduje minimální závažnost střední nebo nižší."),
            with(field("AO_DAILY_DIGEST", "Denní souhrn (HH:MM)", Kind::Text), "", "Prázdné = vypnuto. Čas serveru."),
            with(field("AO_DASHBOARD_URL", "Adresa nástěnky v odkazech", Kind::Text), "",
                "Například https://ao.firma.example. Bez ní se použije adresa, na které server naslouchá."),
        ],
    },
    Group {
        id: "admin", tab: "admin", title: "Místní správci", whole: false, channel: None,
        fields: &[
            with(field("AO_ADMIN_POLICY", "Firemní politika", Kind::Choice(&[
                ("allow", "Povoleno"), ("default", "Výchozí"), ("deny", "Zakázáno")
            ])), "default", "Povoleno označí správce jako informaci. Výchozí znamená vysoké riziko. Zakázáno navíc ihned upozorní na porušení politiky."),
            with(field("AO_ADMIN_EXCEPTIONS", "Výjimky pro účty a skupiny", Kind::Area), "",
                "Každá výjimka na samostatném řádku, např. FIRMA\\IT | Správa stanic | 2027-12-31. Poznámku a datum lze vynechat. Výjimka platí včetně uvedeného dne podle času serveru a má přednost ve všech režimech."),
        ],
    },
    Group {
        id: "security",
        tab: "security",
        title: "Relace",
        whole: false,
        channel: None,
        fields: &[with(field("AO_SESSION_IDLE_SECONDS", "Odhlášení po nečinnosti (s)", Kind::Number), "28800",
            "1 až 31 536 000. Platí pro další požadavky všech přihlášených.")],
    },
    Group {
        id: "web_upload", tab: "data", title: "Webové AI", whole: false, channel: None,
        fields: &[
            with(field("AO_WEB_UPLOAD_MB", "Velké odeslání za den (MB)", Kind::Number), "20",
                "Součet za účet, stanici a službu přes všechny prohlížeče. 1 MB = 1 000 000 bajtů. Změna upraví zvýraznění i ve starších datech."),
            with(field("AO_NOTIFY_WEB_UPLOAD", "Upozornit na velké odeslání", Kind::Flag), "",
                "Při dosažení prahu odešle server nejvýše jedno upozornění za den pro daný účet, stanici a službu. Kanály nastavte v Upozorněních."),
        ],
    },
    Group {
        id: "data",
        tab: "data",
        title: "Retence",
        whole: false,
        channel: None,
        fields: &[with(field("AO_RETENTION_DAYS", "Uchovávat historii (dny)", Kind::Number), "180",
            "7 až 3 650. Příkazy, používání, weby, události a audit starší než tato doba se smažou při hodinovém úklidu.")],
    },
];

pub fn group(id: &str) -> Option<&'static Group> {
    GROUPS.iter().find(|g| g.id == id)
}

fn group_of(key: &str) -> Option<&'static Group> {
    GROUPS.iter().find(|g| g.fields.iter().any(|f| f.key == key))
}

/// AO_RETENTION_DAYS, in days.
pub fn retention_days(get: impl Fn(&str, &str) -> String) -> Result<i64, &'static str> {
    get("AO_RETENTION_DAYS", &RETENTION.to_string())
        .parse::<i64>()
        .ok()
        .filter(|d| (7..=3650).contains(d))
        .ok_or("AO_RETENTION_DAYS musí být 7 až 3650 dní.")
}

// Read just one non-secret setting inside the caller's database snapshot.
pub fn value(c: &Connection, key: &str, default: &str) -> rusqlite::Result<String> {
    if let Some(value) = std::env::var(key).ok().filter(|v| !v.is_empty()) { return Ok(value); }
    c.query_row("SELECT COALESCE((SELECT value FROM settings WHERE key=?1),?2)", [key,default], |r|r.get(0))
}

pub fn load(c: &Connection) -> rusqlite::Result<Store> {
    let mut st = c.prepare("SELECT key,value FROM settings")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

/// What the server runs with, decided at startup.
pub struct Boot {
    pub directory: Option<auth::Directory>,
    pub idle: i64,
    pub notifications: Option<notify::Config>,
}

type Env = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub struct Live {
    listen: String,
    https: bool,
    env: Env,
    retention: AtomicI64,
    /// Group id → why its stored values are not in use.
    warnings: RwLock<BTreeMap<&'static str, String>>,
}

impl Live {
    pub fn new(listen: &str, https: bool) -> Self {
        Self::with_env(listen, https, Box::new(|key| std::env::var(key).ok().filter(|v| !v.is_empty())))
    }

    fn with_env(listen: &str, https: bool, env: Env) -> Self {
        Self {
            listen: listen.into(),
            https,
            env,
            retention: AtomicI64::new(RETENTION),
            warnings: RwLock::default(),
        }
    }

    #[cfg(test)]
    pub fn testing(env: &[(&str, &str)]) -> Self {
        Self::testing_at("127.0.0.1:8080", false, env)
    }

    #[cfg(test)]
    pub fn testing_at(listen: &str, https: bool, env: &[(&str, &str)]) -> Self {
        let env: Vec<(String, String)> = env.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect();
        Self::with_env(listen, https, Box::new(move |key| {
            env.iter().find(|(k, v)| k == key && !v.is_empty()).map(|(_, v)| v.clone())
        }))
    }

    pub fn retention(&self) -> i64 {
        self.retention.load(Ordering::Relaxed)
    }

    pub fn has_warnings(&self) -> bool {
        !self.warnings.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    fn warnings(&self) -> Vec<(&'static str, String)> {
        let w = self.warnings.read().unwrap_or_else(|e| e.into_inner());
        w.iter().map(|(k, v)| (*k, v.clone())).collect()
    }

    fn warn(&self, group: &'static str, message: Option<String>) {
        let mut w = self.warnings.write().unwrap_or_else(|e| e.into_inner());
        match message {
            Some(m) => w.insert(group, m),
            None => w.remove(group),
        };
    }

    fn env(&self, key: &str) -> Option<String> {
        (self.env)(key)
    }

    /// The whole group is set in server.env and the dashboard cannot change it.
    pub fn locked(&self, group: &Group) -> bool {
        group.whole && group.fields.iter().any(|f| f.key != ENABLED && self.env(f.key).is_some())
    }

    /// This value comes from server.env.
    pub fn from_env(&self, group: &Group, field: &Field) -> bool {
        if group.whole { self.locked(group) } else { self.env(field.key).is_some() }
    }

    /// server.env → `store` → default. `any_state` ignores the AD on/off
    /// switch, for testing values before they are switched on.
    pub fn getter<'a>(&'a self, store: &'a Store, any_state: bool) -> impl Fn(&str, &str) -> String + 'a {
        move |key, default| {
            if let Some(value) = self.env(key) {
                return value;
            }
            let Some(group) = group_of(key) else { return default.into() };
            if self.locked(group) {
                return default.into();
            }
            if key == "AO_LDAP_URL" && !any_state && store.get(ENABLED).map(String::as_str) != Some("1") {
                return String::new();
            }
            store.get(key).filter(|v| !v.is_empty()).cloned().unwrap_or_else(|| default.into())
        }
    }

    // Use the page's snapshot even when no notification channel is enabled.
    // Never load notification secrets just to render the install commands.
    pub fn install_url(&self, c: &Connection) -> String {
        let mut store = Store::new();
        let key = "AO_DASHBOARD_URL";
        if let Ok(url) = c.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| r.get(0)) {
            store.insert(key.into(), url);
        }
        notify::dashboard_url(&self.listen, self.https, self.getter(&store, false))
    }

    fn notifications(&self, store: &Store) -> (Result<Option<notify::Config>, &'static str>, Vec<notify::Issue>) {
        let mut issues = Vec::new();
        let result = notify::Config::build(&self.listen, self.https, self.getter(store, false), &mut issues);
        (result, issues)
    }

    fn note_notifications(&self, result: &Result<Option<notify::Config>, &'static str>, issues: &[notify::Issue]) {
        for g in GROUPS.iter().filter(|g| g.tab == "notify") {
            let message = match g.channel {
                Some(channel) => issues.iter().find(|i| i.channel == channel).map(|i| i.message.clone()),
                None => result.as_ref().err().map(|e| format!("Upozornění vypnuta. {e}")),
            };
            self.warn(g.id, message);
        }
    }

    /// Settings for startup. Invalid values from server.env stop the server as
    /// before. Invalid values from the database only switch their feature off,
    /// so that the administrator can still reach the dashboard to fix them.
    pub fn boot(&self, store: &Store) -> Result<Boot, &'static str> {
        let get = self.getter(store, false);
        if let Err(e) = crate::admin::Policy::parse(&get("AO_ADMIN_POLICY","default"), &get("AO_ADMIN_EXCEPTIONS",""), now()) {
            self.warn("admin", Some(format!("Platí výchozí politika bez výjimek. {e}")));
        }
        let ad = group("ad").unwrap();
        let directory = match auth::Directory::parse(&get) {
            Ok(d) => d,
            Err(e) if self.locked(ad) => return Err(e),
            Err(e) => {
                eprintln!("Přihlášení AD vypnuto, neplatné nastavení v databázi: {e}");
                self.warn("ad", Some(format!("Přihlášení AD je vypnuto. {e}")));
                None
            }
        };
        let idle = match auth::idle_seconds(&get) {
            Ok(i) => i,
            Err(e) if self.env("AO_SESSION_IDLE_SECONDS").is_some() => return Err(e),
            Err(e) => {
                eprintln!("Neplatná nečinnost relace v databázi, platí výchozí: {e}");
                self.warn("security", Some(format!("Platí výchozí hodnota. {e}")));
                auth::idle_seconds(|_, d| d.into()).unwrap_or(28800)
            }
        };
        if let Err(e) = crate::web_usage::threshold(&get("AO_WEB_UPLOAD_MB","20")) {
            self.warn("web_upload", Some(format!("Platí výchozí práh 20 MB. {e}")));
        }
        let retention = retention_days(&get).unwrap_or_else(|e| {
            eprintln!("Neplatná retence, platí {RETENTION} dní: {e}");
            self.warn("data", Some(format!("Platí výchozích {RETENTION} dní. {e}")));
            RETENTION
        });
        self.retention.store(retention, Ordering::Relaxed);
        let (result, issues) = self.notifications(store);
        for issue in &issues {
            eprintln!("{}", issue.message);
        }
        if let Err(e) = &result {
            eprintln!("Upozornění vypnuta. {e}");
        }
        self.note_notifications(&result, &issues);
        Ok(Boot { directory, idle, notifications: result.unwrap_or(None) })
    }
}

fn form_value<'a>(form: &'a [(String, String)], key: &str) -> Option<&'a str> {
    form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// The stored values with this group replaced by the submitted form. Keys
/// set in server.env stay as they are. Secrets are kept unless replaced or
/// explicitly cleared.
fn candidate(live: &Live, store: &Store, group: &Group, form: &[(String, String)]) -> Result<Store, String> {
    let mut next = store.clone();
    if live.locked(group) {
        return Ok(next);
    }
    for f in group.fields {
        if live.from_env(group, f) {
            continue;
        }
        let submitted = form_value(form, f.key).unwrap_or("");
        let value = match f.kind {
            Kind::Flag => if submitted == "1" { "1".to_string() } else { String::new() },
            _ if f.secret => {
                if form_value(form, &format!("{}.clear", f.key)) == Some("1") {
                    String::new()
                } else if submitted.is_empty() {
                    store.get(f.key).cloned().unwrap_or_default()
                } else {
                    submitted.trim().to_string()
                }
            }
            Kind::Area => submitted.replace("\r\n", "\n").trim().to_string(),
            // Keep the default implicit, so a later default change applies.
            Kind::Choice(_) if submitted == f.default && !store.contains_key(f.key) => String::new(),
            _ => submitted.trim().to_string(),
        };
        if value.len() > LIMIT {
            return Err(format!("Hodnota „{}“ je příliš dlouhá.", f.label));
        }
        if value.is_empty() {
            next.remove(f.key);
        } else {
            next.insert(f.key.into(), value);
        }
    }
    Ok(next)
}

/// What a valid group turns into. Applied only after the whole group passed.
enum Apply {
    WebUpload,
    Admin,
    Directory(Option<auth::Directory>),
    Notifications(Option<notify::Config>, Vec<notify::Issue>),
    Idle(i64),
    Retention(i64),
}

/// Check a group with the same parser that reads server.env.
fn validate(live: &Live, group: &Group, next: &Store) -> Result<Apply, String> {
    let get = live.getter(next, false);
    match group.id {
        "ad" => auth::Directory::parse(&get).map(Apply::Directory).map_err(String::from),
        "web_upload" => crate::web_usage::threshold(&get("AO_WEB_UPLOAD_MB","20")).map(|_| Apply::WebUpload).map_err(String::from),
        "admin" => crate::admin::Policy::parse(&get("AO_ADMIN_POLICY","default"), &get("AO_ADMIN_EXCEPTIONS",""), now()).map(|_| Apply::Admin),
        "security" => auth::idle_seconds(&get).map(Apply::Idle).map_err(String::from),
        "data" => retention_days(&get).map(Apply::Retention).map_err(String::from),
        _ => {
            let (result, issues) = live.notifications(next);
            let config = result.map_err(String::from)?;
            if let Some(issue) = group.channel.and_then(|c| issues.iter().find(|i| i.channel == c)) {
                return Err(issue.message.clone());
            }
            Ok(Apply::Notifications(config, issues))
        }
    }
}

fn shorten(value: &str) -> String {
    let flat: String = value.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if flat.chars().count() > 80 {
        format!("„{}…“", flat.chars().take(80).collect::<String>())
    } else {
        format!("„{flat}“")
    }
}

/// Audit text: changed keys, old and new value, secrets only as "změněno".
fn describe(group: &Group, old: &Store, new: &Store) -> Vec<String> {
    group
        .fields
        .iter()
        .filter(|f| old.get(f.key) != new.get(f.key))
        .map(|f| {
            if f.secret {
                return format!("{}: změněno", f.key);
            }
            let show = |s: &Store| s.get(f.key).map(|v| shorten(v)).unwrap_or_else(|| "–".into());
            format!("{}: {} → {}", f.key, show(old), show(new))
        })
        .collect()
}

enum Saved {
    Changed,
    Unchanged,
    Rejected(String, Store),
}

fn save(st: &Shared, tx: &Transaction, actor: &Actor, group: &'static Group, form: &[(String, String)]) -> rusqlite::Result<Saved> {
    let live = &st.settings;
    let store = load(tx)?;
    if live.locked(group) {
        return Ok(Saved::Rejected("Tato skupina je nastavená v server.env, ten má přednost. Změňte ji tam.".into(), store));
    }
    let next = match candidate(live, &store, group, form) {
        Ok(next) => next,
        Err(e) => return Ok(Saved::Rejected(e, store)),
    };
    let apply = match validate(live, group, &next) {
        Ok(apply) => apply,
        Err(e) => return Ok(Saved::Rejected(e, next)),
    };
    let changes = describe(group, &store, &next);
    if changes.is_empty() {
        return Ok(Saved::Unchanged);
    }
    let at = now();
    for f in group.fields {
        match next.get(f.key) {
            None => tx.execute("DELETE FROM settings WHERE key=?1", [f.key])?,
            Some(value) => tx.execute(
                "INSERT INTO settings(key,value,updated_at,updated_by) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(key) DO UPDATE SET value=?2,updated_at=?3,updated_by=?4 WHERE value<>?2",
                params![f.key, value, at, actor.label()],
            )?,
        };
    }
    actor.log(tx, "settings.change", &format!("{}: {}", group.id, changes.join("; ")))?;
    match apply {
        Apply::WebUpload => live.warn("web_upload", None),
        Apply::Admin => {
            crate::admin::refresh(tx, at, st.notifications.get().as_deref())?;
            live.warn("admin", None);
        }
        Apply::Directory(directory) => {
            st.auth.replace_directory(tx, directory)?;
            live.warn("ad", None);
        }
        Apply::Notifications(config, issues) => {
            live.note_notifications(&Ok(None), &issues);
            st.notifications.set(config);
        }
        Apply::Idle(seconds) => {
            st.auth.set_idle(seconds);
            live.warn("security", None);
        }
        Apply::Retention(days) => {
            live.retention.store(days, Ordering::Relaxed);
            live.warn("data", None);
        }
    }
    Ok(Saved::Changed)
}

/// The result of an action, shown above the forms.
pub struct Notice {
    pub ok: bool,
    pub title: String,
    pub lines: Vec<String>,
}

impl Notice {
    fn new(ok: bool, title: impl Into<String>) -> Self {
        Self { ok, title: title.into(), lines: Vec::new() }
    }
}

/// Values submitted for one group but not saved, shown again in its form.
/// Secrets are never shown again.
pub struct Draft {
    pub group: &'static str,
    pub values: Store,
    pub secret_typed: bool,
}

pub async fn show(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    let tab = page::tab(q.get("tab").map_or("", String::as_str));
    let notice = match q.get("saved").map(String::as_str) {
        Some("ad") => Some(Notice::new(true, "Uloženo. Přihlášení účtů AD bylo ukončeno, místní účty zůstaly přihlášené.")),
        Some("none") => Some(Notice::new(true, "Beze změny.")),
        Some(id) if group(id).is_some() => Some(Notice::new(true, "Uloženo a platí bez restartu.")),
        _ => None,
    };
    render(&st, StatusCode::OK, tab, notice, None).await
}

async fn render(st: &Shared, status: StatusCode, tab: &'static str, notice: Option<Notice>, draft: Option<Draft>) -> Response {
    let state = st.clone();
    crate::read_dashboard(st, move |c| match load(c) {
        Ok(store) => (status, Html(page::render(&state, &store, tab, notice.as_ref(), draft.as_ref()))).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    })
    .await
}

async fn stored(st: &Shared) -> Option<Store> {
    let mut reader = st.reader.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || {
        let tx = reader.transaction().ok()?;
        load(&tx).ok()
    })
    .await
    .ok()
    .flatten()
}

/// Record a test in the audit log. Never with a password or a secret.
async fn record(st: &Shared, actor: Actor, action: &'static str, target: String) -> bool {
    auth::admin_write(st, actor, move |tx, actor| {
        actor.log(tx, action, &target)?;
        Ok(StatusCode::OK.into_response())
    })
    .await
    .status()
    .is_success()
}

fn draft(group: &'static Group, values: Store, form: &[(String, String)]) -> Draft {
    let secret_typed = group.fields.iter().any(|f| f.secret && form_value(form, f.key).is_some_and(|v| !v.is_empty()));
    Draft { group: group.id, values, secret_typed }
}

pub async fn submit(State(st): State<Shared>, Extension(actor): Extension<Actor>, Form(form): Form<Vec<(String, String)>>) -> Response {
    let Some(group) = form_value(&form, "group").and_then(group) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let tab = page::tab(group.tab);
    let action = form_value(&form, "action").unwrap_or("save").to_string();
    if action == "save" {
        let state = st.clone();
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let out = slot.clone();
        // A rejected group returns before anything is written.
        let response = auth::admin_write(&st, actor, move |tx, actor| {
            let saved = save(&state, tx, actor, group, &form)?;
            *out.lock().unwrap_or_else(|e| e.into_inner()) = Some((saved, form));
            Ok(StatusCode::OK.into_response())
        })
        .await;
        let outcome = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        return match outcome {
            _ if !response.status().is_success() => response,
            Some((Saved::Changed, _)) => Redirect::to(&format!("/settings?tab={tab}&saved={}", group.id)).into_response(),
            Some((Saved::Unchanged, _)) => Redirect::to(&format!("/settings?tab={tab}&saved=none")).into_response(),
            Some((Saved::Rejected(message, values), form)) => {
                let notice = Notice::new(false, format!("Neuloženo, nic se nezměnilo: {message}"));
                render(&st, StatusCode::BAD_REQUEST, tab, Some(notice), Some(draft(group, values, &form))).await
            }
            None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    let Some(store) = stored(&st).await else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
    let next = match candidate(&st.settings, &store, group, &form) {
        Ok(next) => next,
        Err(e) => return render(&st, StatusCode::BAD_REQUEST, tab, Some(Notice::new(false, e)), None).await,
    };
    let (notice, audit) = match (group.id, action.as_str()) {
        ("ad", "test" | "login" | "preview") => match auth::Directory::parse(st.settings.getter(&next, true)) {
            Ok(Some(directory)) => match ad_action(&st, &actor, &directory, &action, &form).await {
                Ok(result) => result,
                Err(StatusCode::TOO_MANY_REQUESTS) => {
                    let notice = Notice::new(false, "Příliš mnoho pokusů. Zkuste to za minutu.");
                    return render(&st, StatusCode::TOO_MANY_REQUESTS, tab, Some(notice), Some(draft(group, next, &form))).await;
                }
                Err(status) => return status.into_response(),
            },
            Ok(None) => (Notice::new(false, "Vyplňte server LDAPS."), None),
            Err(e) => (Notice::new(false, e), None),
        },
        (_, "test") if group.channel.is_some() => channel_test(&st, group, &next).await,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    if let Some((kind, target)) = audit {
        if !record(&st, actor, kind, target).await {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let draft = draft(group, next, &form);
    render(&st, StatusCode::OK, tab, Some(notice), Some(draft)).await
}

type Audit = Option<(&'static str, String)>;

async fn ad_action(
    st: &Shared, actor: &Actor, directory: &auth::Directory, action: &str, form: &[(String, String)],
) -> Result<(Notice, Audit), StatusCode> {
    Ok(match action {
        "test" => {
            let steps = directory.test().await;
            let ok = !steps.is_empty() && steps.iter().all(|s| s.ok);
            let mut notice = Notice::new(ok, if ok { "Připojení k AD je v pořádku." } else { "Připojení k AD selhalo." });
            for s in &steps {
                notice.lines.push(format!("{} {}: {}", if s.ok { "✓" } else { "✗" }, s.label, s.detail));
            }
            if !directory.has_service() {
                notice.lines.push("Bez servisního účtu se ověří jen spojení, TLS a certifikát.".into());
            }
            (notice, Some(("settings.test.ad", if ok { "v pořádku".into() } else { "selhalo".into() })))
        }
        "login" => {
            let user = form_value(form, "test_user").unwrap_or("").trim();
            let password = form_value(form, "test_password").unwrap_or("");
            let Some(name) = directory.account(user) else {
                return Ok((Notice::new(false, "Zadejte jméno účtu z nastavené domény."), None));
            };
            let probe = auth::probe_login(st, actor, directory, &name, password).await?;
            let (ok, result) = match probe.outcome {
                auth::Outcome::Member { admin: true } => (true, "role správce"),
                auth::Outcome::Member { admin: false } => (true, "role čtenáře"),
                auth::Outcome::NoGroup => (false, "heslo platí, ale účet není v žádné ze skupin"),
                auth::Outcome::Invalid => (false, "neplatné jméno nebo heslo"),
                auth::Outcome::Unavailable => (false, "řadič je nedostupný nebo vrátil chybu"),
            };
            let mut notice = Notice::new(ok, format!("Test přihlášení {name}: {result}."));
            if matches!(probe.outcome, auth::Outcome::Member { .. } | auth::Outcome::NoGroup) {
                let yes = |b| if b { "ano" } else { "ne" };
                notice.lines.push(format!("Skupina správců: {}", yes(probe.admin_group)));
                notice.lines.push(format!("Skupina čtenářů: {}", yes(probe.reader_group)));
            }
            notice.lines.push("Nic se neuložilo a nevznikla žádná relace.".into());
            let target = if matches!(probe.outcome, auth::Outcome::Invalid | auth::Outcome::Unavailable) {
                result.to_owned()
            } else {
                format!("{name}: {result}")
            };
            (notice, Some(("settings.test.login", target)))
        }
        _ => match directory.preview().await {
            Ok(m) => {
                let mut notice = Notice::new(true, "Členové skupin podle AD (jen náhled, nic se neimportuje).");
                let list = |v: &[String]| if v.is_empty() { "nikdo".to_string() } else { v.join(", ") };
                notice.lines.push(format!("Správci ({}): {}", m.admins.len(), list(&m.admins)));
                notice.lines.push(format!("Čtenáři ({}): {}", m.readers.len(), list(&m.readers)));
                if m.truncated {
                    notice.lines.push("Seznam je zkrácený.".into());
                }
                (notice, Some(("settings.preview.ad", format!("{} správců, {} čtenářů", m.admins.len(), m.readers.len()))))
            }
            Err(e) => (Notice::new(false, e), Some(("settings.preview.ad", "selhalo".into()))),
        },
    })
}

async fn channel_test(st: &Shared, group: &'static Group, next: &Store) -> (Notice, Audit) {
    let channel = group.channel.unwrap_or_default();
    let (result, issues) = st.settings.notifications(next);
    let config = match result {
        Err(e) => return (Notice::new(false, e), None),
        Ok(config) => config,
    };
    if let Some(issue) = issues.iter().find(|i| i.channel == channel) {
        return (Notice::new(false, issue.message.clone()), None);
    }
    let Some(config) = config else {
        return (Notice::new(false, format!("{}: kanál není vyplněný.", group.title)), None);
    };
    let sent = tokio::task::spawn_blocking(move || notify::send_test(&config, channel))
        .await
        .unwrap_or_else(|_| Err("interní chyba".into()));
    let target = match &sent {
        Ok(()) => format!("{channel}: doručeno"),
        Err(reason) => format!("{channel}: {reason}"),
    };
    let notice = match sent {
        Ok(()) => Notice::new(true, format!("{}: zkušební zpráva doručena. Nic se neuložilo.", group.title)),
        Err(reason) => Notice::new(false, format!("{}: zkušební zprávu se nepodařilo doručit ({reason}).", group.title)),
    };
    (notice, Some(("settings.test.channel", target)))
}
