//! SQLite storage. One serialized writer and a separate WAL dashboard reader.

use rusqlite::{params, Connection, OptionalExtension};

use proto::{station::{self, Presented, Verdict}, Report};

/// Connection settings, applied on every open (not allowed inside a transaction).
const PRAGMAS: &str = "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;";

/// Version 1 of the schema. Databases created before numbered migrations have
/// user_version 0 and these tables already; `IF NOT EXISTS` makes that safe.
pub const SCHEMA: &str = r#"

CREATE TABLE IF NOT EXISTS hosts (
    hostname      TEXT PRIMARY KEY,
    domain        TEXT NOT NULL DEFAULT '',
    os            TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    sessions      TEXT NOT NULL DEFAULT '[]',
    profiles      TEXT NOT NULL DEFAULT '[]',
    errors        TEXT NOT NULL DEFAULT '[]',
    reports       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS installs (
    hostname    TEXT NOT NULL,
    tool        TEXT NOT NULL,
    name        TEXT NOT NULL,
    category    TEXT NOT NULL,
    user        TEXT NOT NULL DEFAULT '',
    version     TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT '',
    sessions_7d INTEGER,
    last_used   INTEGER,
    first_seen  INTEGER NOT NULL,
    PRIMARY KEY (hostname, tool, user, name)
);

CREATE TABLE IF NOT EXISTS findings (
    hostname   TEXT NOT NULL,
    user       TEXT NOT NULL DEFAULT '',
    tool       TEXT NOT NULL,
    code       TEXT NOT NULL,
    detail     TEXT NOT NULL,
    severity   INTEGER NOT NULL,
    title      TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    active     INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (hostname, user, tool, code, detail)
);

CREATE TABLE IF NOT EXISTS mcp (
    hostname     TEXT NOT NULL,
    user         TEXT NOT NULL DEFAULT '',
    client       TEXT NOT NULL,
    name         TEXT NOT NULL,
    transport    TEXT NOT NULL,
    command      TEXT NOT NULL,
    args         TEXT NOT NULL,
    url          TEXT NOT NULL,
    env_keys     TEXT NOT NULL,
    tags         TEXT NOT NULL,
    auto_approve TEXT NOT NULL,
    source       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_host ON mcp(hostname);

CREATE TABLE IF NOT EXISTS usage (
    hostname TEXT NOT NULL,
    user     TEXT NOT NULL DEFAULT '',
    tool     TEXT NOT NULL,
    day      TEXT NOT NULL,
    seconds  INTEGER NOT NULL,
    PRIMARY KEY (hostname, user, tool, day)
);

CREATE TABLE IF NOT EXISTS activity (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL,
    user     TEXT NOT NULL DEFAULT '',
    ts       INTEGER NOT NULL,
    agent    TEXT NOT NULL,
    process  TEXT NOT NULL,
    cmdline  TEXT NOT NULL,
    chain    TEXT NOT NULL,
    tags     TEXT NOT NULL,
    severity INTEGER NOT NULL,
    count    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_ts ON activity(ts);
CREATE INDEX IF NOT EXISTS activity_host ON activity(hostname, ts);

CREATE TABLE IF NOT EXISTS web (
    hostname TEXT NOT NULL,
    day      TEXT NOT NULL,
    domain   TEXT NOT NULL,
    service  TEXT NOT NULL,
    samples  INTEGER NOT NULL,
    PRIMARY KEY (hostname, day, domain)
);

-- Event batches already counted, so a resent batch is not added twice.
CREATE TABLE IF NOT EXISTS reports (
    hostname    TEXT NOT NULL,
    report_id   TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (hostname, report_id)
);
"#;

/// Ordered schema migrations; entry N brings the database to `user_version` N+1.
/// Never edit an entry that was released, append a new one instead, e.g.
/// `"ALTER TABLE hosts ADD COLUMN ou TEXT NOT NULL DEFAULT '';"`.
pub const MIGRATIONS: &[&str] = &[
    SCHEMA,
    "CREATE TABLE IF NOT EXISTS ad_computers (
        hostname TEXT PRIMARY KEY COLLATE NOCASE,
        distinguished_name TEXT NOT NULL DEFAULT '',
        last_logon_date TEXT NOT NULL DEFAULT '',
        active INTEGER NOT NULL DEFAULT 1
    );",
    "ALTER TABLE hosts ADD COLUMN computer_dn TEXT NOT NULL DEFAULT '';
     ALTER TABLE hosts ADD COLUMN computer_ou TEXT NOT NULL DEFAULT '';
     CREATE TABLE user_ous (
        hostname TEXT NOT NULL, user TEXT NOT NULL, dn TEXT NOT NULL DEFAULT '',
        ou TEXT NOT NULL DEFAULT '', last_seen INTEGER NOT NULL,
        PRIMARY KEY (hostname, user)
     );
     CREATE INDEX user_ous_latest ON user_ous(user, last_seen DESC, hostname);",
    "CREATE TABLE finding_states (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hostname TEXT NOT NULL, user TEXT NOT NULL, code TEXT NOT NULL, detail TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'new' CHECK(state IN ('new','accepted','resolved')),
        note TEXT NOT NULL DEFAULT '', changed_at INTEGER NOT NULL,
        UNIQUE(hostname,user,code,detail)
     );
     INSERT INTO finding_states(hostname,user,code,detail,changed_at)
        SELECT hostname,user,code,detail,MIN(first_seen) FROM findings GROUP BY hostname,user,code,detail;",
    "CREATE TABLE daily_summary (
        day TEXT NOT NULL, tool TEXT NOT NULL, ou TEXT NOT NULL,
        stations INTEGER NOT NULL, users INTEGER NOT NULL,
        info INTEGER NOT NULL, low INTEGER NOT NULL, medium INTEGER NOT NULL, high INTEGER NOT NULL,
        estimated INTEGER NOT NULL,
        PRIMARY KEY(day,tool,ou)
     ) WITHOUT ROWID;",
    "ALTER TABLE findings ADD COLUMN mitigated_by TEXT NOT NULL DEFAULT '';
     ALTER TABLE findings ADD COLUMN raw_severity INTEGER;",
    // Preserve each occurrence even if the same decision key returns later.
    "CREATE TABLE finding_periods (
        id INTEGER PRIMARY KEY, decision INTEGER NOT NULL REFERENCES finding_states(id) ON DELETE CASCADE,
        opened_at INTEGER NOT NULL, closed_at INTEGER, tool TEXT NOT NULL, level INTEGER NOT NULL
     );
     CREATE UNIQUE INDEX current_period ON finding_periods(decision) WHERE closed_at IS NULL;
     CREATE INDEX latest_period ON finding_periods(decision,id DESC);
     CREATE INDEX closed_periods ON finding_periods(closed_at);
     INSERT INTO finding_periods(decision,opened_at,closed_at,tool,level)
        SELECT s.id, CASE WHEN s.state='new' THEN s.changed_at ELSE (
            SELECT MIN(first_seen) FROM findings x WHERE x.hostname=s.hostname AND x.user=s.user
                AND x.code=s.code AND x.detail=s.detail) END,
            CASE WHEN s.state='resolved' THEN s.changed_at WHEN f.active=0 THEN f.last_seen END,
            f.tool, CASE WHEN mitigated_by='' THEN severity ELSE 0 END
        FROM finding_states s JOIN findings f ON f.rowid=(
            SELECT rowid FROM findings x WHERE x.hostname=s.hostname AND x.user=s.user
                AND x.code=s.code AND x.detail=s.detail ORDER BY active DESC,last_seen DESC,tool LIMIT 1
        );",
    "CREATE TABLE webhook_queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT, hostname TEXT NOT NULL, payload TEXT NOT NULL,
        due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
     );
     CREATE INDEX webhook_due ON webhook_queue(due,id);
     CREATE TABLE digest_schedule (id INTEGER PRIMARY KEY CHECK(id=1), last_sent INTEGER NOT NULL);
     ALTER TABLE finding_periods ADD COLUMN initial_level INTEGER NOT NULL DEFAULT 0;
     UPDATE finding_periods SET initial_level=level;
     CREATE INDEX opened_periods ON finding_periods(opened_at);",
    // Legacy payloads may contain identities and have no unambiguous destination.
    "ALTER TABLE webhook_queue ADD COLUMN channel TEXT NOT NULL DEFAULT 'legacy';
     ALTER TABLE webhook_queue ADD COLUMN part INTEGER NOT NULL DEFAULT 0;
     CREATE INDEX channel_due ON webhook_queue(channel,due,id);
     CREATE TABLE notification_status (
        channel TEXT PRIMARY KEY, delivered_at INTEGER, failed_at INTEGER, error TEXT NOT NULL DEFAULT ''
     );",
    "ALTER TABLE webhook_queue ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE webhook_queue ADD COLUMN batch_until INTEGER;
     UPDATE webhook_queue SET created_at=COALESCE(
        CASE WHEN json_valid(payload) THEN json_extract(payload,'$.at') END, due);
     CREATE INDEX channel_fifo ON webhook_queue(channel,id);
     CREATE INDEX channel_window ON webhook_queue(channel,batch_until);
     CREATE INDEX webhook_age ON webhook_queue(created_at);
     ALTER TABLE notification_status ADD COLUMN dropped INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE notification_status ADD COLUMN next_send_ms INTEGER NOT NULL DEFAULT 0;
     CREATE TABLE notification_events (
        job INTEGER NOT NULL REFERENCES webhook_queue(id) ON DELETE CASCADE,
        hostname TEXT NOT NULL, payload TEXT NOT NULL
     );
     CREATE INDEX notification_job ON notification_events(job);
     CREATE INDEX notification_host ON notification_events(hostname);",
    "ALTER TABLE webhook_queue ADD COLUMN permanent_failures INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE hosts ADD COLUMN https INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE hosts ADD COLUMN station_fingerprint TEXT;
     ALTER TABLE hosts ADD COLUMN bound_at INTEGER;
     CREATE TABLE station_refusals (
         id INTEGER PRIMARY KEY,
         hostname TEXT NOT NULL REFERENCES hosts(hostname) ON DELETE CASCADE,
         attempted_at INTEGER NOT NULL,
         ip TEXT NOT NULL,
         short_fingerprint TEXT
     );
     CREATE INDEX station_refusals_host ON station_refusals(hostname,id);
     CREATE INDEX station_refusals_time ON station_refusals(attempted_at);",
    "CREATE TABLE station_key_alerts (
         hostname TEXT NOT NULL REFERENCES hosts(hostname) ON DELETE CASCADE,
         channel TEXT NOT NULL,
         next_at INTEGER NOT NULL,
         pending INTEGER NOT NULL,
         include_host INTEGER NOT NULL,
         job INTEGER UNIQUE REFERENCES webhook_queue(id) ON DELETE SET NULL,
         PRIMARY KEY(hostname,channel)
     );
     CREATE INDEX station_key_due ON station_key_alerts(channel,next_at)
         WHERE pending>0 AND job IS NULL;",
    "CREATE TABLE accounts (
         username TEXT PRIMARY KEY NOT NULL,
         role TEXT NOT NULL CHECK(role IN ('admin','reader')),
         blocked INTEGER NOT NULL DEFAULT 0,
         must_change INTEGER NOT NULL DEFAULT 0,
         revision INTEGER NOT NULL DEFAULT 1,
         salt BLOB NOT NULL, iterations INTEGER NOT NULL, password_hash BLOB NOT NULL
     );
     CREATE TABLE dashboard_sessions (
         id_hash BLOB PRIMARY KEY NOT NULL,
         username TEXT NOT NULL REFERENCES accounts(username),
         expires INTEGER NOT NULL
     );
     CREATE INDEX session_owner ON dashboard_sessions(username);
     CREATE INDEX session_expiry ON dashboard_sessions(expires);
     CREATE TABLE audit_log (
         id INTEGER PRIMARY KEY, at INTEGER NOT NULL,
         actor TEXT NOT NULL, ip TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL
     );
     CREATE INDEX audit_time ON audit_log(at);
     CREATE INDEX login_failures ON audit_log(ip,at) WHERE action='login.failed';",
    "ALTER TABLE accounts ADD COLUMN kind TEXT NOT NULL DEFAULT 'local' CHECK(kind IN ('local','ad'));
     ALTER TABLE dashboard_sessions ADD COLUMN hard_expires INTEGER;",
    "ALTER TABLE hosts ADD COLUMN state TEXT NOT NULL DEFAULT '';
     ALTER TABLE hosts ADD COLUMN interval_s INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE hosts ADD COLUMN boot_time INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE hosts ADD COLUMN state_since INTEGER;
     ALTER TABLE hosts ADD COLUMN missing_recorded INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE hosts ADD COLUMN offline_notified INTEGER NOT NULL DEFAULT 0;
     CREATE VIEW station_clock AS
        SELECT h.*, CASE WHEN state NOT IN ('stop','shutdown')
            THEN last_seen + 2 * COALESCE(NULLIF(interval_s,0),900) + 300 END AS deadline
        FROM hosts h;
     CREATE TABLE station_events (
        id INTEGER PRIMARY KEY,
        hostname TEXT NOT NULL REFERENCES hosts(hostname) ON DELETE CASCADE,
        at INTEGER NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('start','stop','shutdown','resume','missing'))
     );
     CREATE INDEX station_events_host ON station_events(hostname,at,id);
     CREATE INDEX station_events_time ON station_events(at);",
    "CREATE TABLE pending_stops (
        hostname TEXT PRIMARY KEY NOT NULL REFERENCES hosts(hostname) ON DELETE CASCADE,
        due INTEGER NOT NULL,
        include_host INTEGER NOT NULL
     );
     CREATE INDEX pending_stops_due ON pending_stops(due);",
    // Server settings saved from the dashboard (WP-26). server.env still wins.
    // Secrets are stored readable: the database file belongs to the service.
    "CREATE TABLE settings (
        key TEXT PRIMARY KEY NOT NULL,
        value TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL
     );",
    // Keep the original daily cache counters independent of browser cardinality.
    "CREATE TABLE web_browsers (
        hostname TEXT NOT NULL,
        day TEXT NOT NULL,
        domain TEXT NOT NULL,
        browser TEXT NOT NULL,
        PRIMARY KEY(hostname, day, domain, browser),
        FOREIGN KEY(hostname, day, domain) REFERENCES web(hostname, day, domain) ON DELETE CASCADE
     ) WITHOUT ROWID;",
    // Older stations have no binary fingerprint to compare.
    "ALTER TABLE hosts ADD COLUMN agent_sha256 TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE hosts ADD COLUMN local_admins TEXT NOT NULL DEFAULT '[]';
     ALTER TABLE findings ADD COLUMN admin_violation INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE webhook_queue ADD COLUMN urgent INTEGER NOT NULL DEFAULT 0;",
    // Network counters are independent of DNS samples. A single upload can
    // span several browser/domain rows of the same service.
    "CREATE TABLE web_use_daily (
        hostname TEXT NOT NULL REFERENCES hosts(hostname) ON DELETE CASCADE,
        day TEXT NOT NULL, user TEXT NOT NULL, browser TEXT NOT NULL, domain TEXT NOT NULL,
        service TEXT NOT NULL, active_minutes INTEGER NOT NULL, bytes_sent INTEGER NOT NULL,
        bytes_received INTEGER NOT NULL,
        PRIMARY KEY(hostname,day,user,browser,domain)
     ) WITHOUT ROWID;
     CREATE INDEX web_use_service ON web_use_daily(service,day);
     CREATE INDEX web_use_user ON web_use_daily(user,day);
     CREATE INDEX web_use_day ON web_use_daily(day);
     CREATE TABLE web_upload_alerts (
        hostname TEXT NOT NULL REFERENCES hosts(hostname) ON DELETE CASCADE,
        day TEXT NOT NULL, user TEXT NOT NULL, service TEXT NOT NULL,
        PRIMARY KEY(hostname,day,user,service)
     ) WITHOUT ROWID;",
    // Preserve structured evidence independently of the volatile session list.
    // Seed only the new column for active decisions from schema 23.
    "ALTER TABLE findings ADD COLUMN admin_via TEXT NOT NULL DEFAULT '[]';
     UPDATE findings AS f SET admin_via=(
        SELECT json_group_array(member) FROM (
            SELECT path.value AS member
            FROM hosts h,json_each(h.sessions) s,json_each(s.value->'admin_via') path
            WHERE h.hostname=f.hostname AND s.value->>'user'=f.user AND s.value->>'local_admin'=1
            UNION
            SELECT f.user FROM hosts h,json_each(h.local_admins) m
            WHERE h.hostname=f.hostname AND m.value=f.user COLLATE NOCASE
        )
     ) WHERE active=1 AND code='user.local-admin';
     CREATE INDEX admin_expiry ON findings(last_seen) WHERE code='user.local-admin' AND active=1;",
    "ALTER TABLE activity ADD COLUMN score INTEGER NOT NULL DEFAULT 0 CHECK(score BETWEEN 0 AND 10);
     CREATE TABLE command_alerts (
        hostname TEXT NOT NULL, fingerprint BLOB NOT NULL, next_at INTEGER NOT NULL,
        PRIMARY KEY(hostname,fingerprint)
     ) WITHOUT ROWID;
     CREATE INDEX command_expiry ON command_alerts(next_at);",
];

// Optional access paths, independent of the schema version and safe on existing files.
const DASHBOARD_INDEXES: &str = "
CREATE INDEX IF NOT EXISTS activity_agent_ts ON activity(agent, ts);
CREATE INDEX IF NOT EXISTS activity_user_host ON activity(user, hostname, ts);
CREATE INDEX IF NOT EXISTS activity_score ON activity(score,ts,hostname,count);
CREATE INDEX IF NOT EXISTS activity_first ON activity(process,substr(cmdline,1,80),ts);
CREATE INDEX IF NOT EXISTS activity_risk ON activity(severity, ts, count);
CREATE INDEX IF NOT EXISTS usage_tool_day ON usage(tool, day);
CREATE INDEX IF NOT EXISTS usage_user_day ON usage(user, day);
CREATE INDEX IF NOT EXISTS web_service_host ON web(service, hostname, day);
";

// Compare digit runs without parsing integers, even for 63-digit station names.
pub fn host_order(left: &str, right: &str) -> std::cmp::Ordering {
    fn number(s: &[u8]) -> (&[u8], &[u8]) {
        let n = s.iter().take_while(|b| b.is_ascii_digit()).count();
        let zeros = s[..n].iter().take_while(|&&b| b == b'0').count();
        (&s[zeros..n], &s[n..])
    }
    let (mut a, mut b) = (left.as_bytes(), right.as_bytes());
    while let (Some(x), Some(y)) = (a.first(), b.first()) {
        let order = if x.is_ascii_digit() && y.is_ascii_digit() {
            let (m, rest_a) = number(a);
            let (n, rest_b) = number(b);
            (a, b) = (rest_a, rest_b);
            m.len().cmp(&n.len()).then_with(|| m.cmp(n))
        } else {
            (a, b) = (&a[1..], &b[1..]);
            x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase())
        };
        if !order.is_eq() { return order; }
    }
    a.len().cmp(&b.len()).then_with(|| left.cmp(right))
}

pub fn register_order(c: &Connection) -> rusqlite::Result<()> {
    c.create_collation("station", host_order)
}

pub fn open(path: &str) -> rusqlite::Result<Connection> {
    let mut conn = Connection::open(path)?;
    conn.execute_batch(PRAGMAS)?;
    migrate(&mut conn)?;
    conn.execute_batch(DASHBOARD_INDEXES)?;
    Ok(conn)
}

/// Apply pending migrations, each in its own transaction. Returns the schema version.
pub fn migrate(conn: &mut Connection) -> rusqlite::Result<i64> {
    register_order(conn)?;
    let mut version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > MIGRATIONS.len() as i64 {
        // A newer server wrote this database; refuse instead of guessing.
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "databáze má schéma verze {version}, tento server zná jen {}; použijte novější ao-server",
            MIGRATIONS.len()
        )));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(version as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        if i + 1 == 25 {
            crate::score::backfill(&tx)?;
        }
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        tx.commit()?;
        version = (i + 1) as i64;
    }
    Ok(version)
}

pub fn day_of(ts: i64) -> String {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".into())
}

fn json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
pub fn ingest(conn: &mut Connection, r: &Report, ip: &str, now: i64) -> rusqlite::Result<bool> {
    ingest_with_notifications(conn, r, ip, now, false, None)
}

#[cfg(test)]
pub fn ingest_with_notifications(conn: &mut Connection, r: &Report, ip: &str, now: i64,
    https: bool, config: Option<&crate::notify::Config>) -> rusqlite::Result<bool> {
    let context = Reception { ip, now, https, config, admin_list_reported: true, key: Presented::Missing, required: false };
    match receive(conn, r, context)? {
        Outcome::Accepted(fresh) => Ok(fresh),
        _ => panic!("unexpected key refusal in legacy fixture"),
    }
}

pub struct Reception<'a> {
    pub ip: &'a str,
    pub now: i64,
    pub https: bool,
    pub config: Option<&'a crate::notify::Config>,
    pub key: Presented,
    pub required: bool,
    pub admin_list_reported: bool,
}

pub enum Outcome { Accepted(bool), Refused, Required, Malformed }

pub fn receive(conn: &mut Connection, r: &Report, context: Reception<'_>) -> rusqlite::Result<Outcome> {
    let Reception { ip, now, https, config, key, required, admin_list_reported } = context;
    let host = r.hostname.to_ascii_uppercase();
    // Serialize the first binding with the entire snapshot, even across connections.
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let bound: Option<String> = tx.query_row("SELECT station_fingerprint FROM hosts WHERE hostname=?1",
        [&host], |row| row.get(0)).optional()?.flatten();
    let binding = match station::verdict(bound.as_deref(), &key) {
        Verdict::Malformed => return Ok(Outcome::Malformed),
        Verdict::AcceptWithoutKey if required => return Ok(Outcome::Required),
        Verdict::Refuse => {
            let short = match key { Presented::Key(fp) => Some(station::short(&fp)), _ => None };
            tx.execute("INSERT INTO station_refusals(hostname,attempted_at,ip,short_fingerprint)
                VALUES (?1,?2,?3,?4)", params![host,now,ip,short])?;
            if let Some(config) = config {
                config.station_refusal(&tx, &host, now, short.is_none())?;
            }
            tx.commit()?;
            return Ok(Outcome::Refused);
        }
        Verdict::Bind(fp) => Some(fp),
        Verdict::Accept | Verdict::AcceptWithoutKey => None,
    };
    // A duplicate event batch still updates station state.
    let mut alert = crate::notify::Alert::default();
    crate::availability::record(&tx, &host, r, now, ip, https, config)?;

    if let Some(fp) = binding {
        tx.execute("UPDATE hosts SET station_fingerprint=?2,bound_at=?3 WHERE hostname=?1",
            params![host,fp,now])?;
    }
    crate::admin::expire(&tx, now)?;
    // A farewell has no new scan. It can still carry a final batch of events.
    if !proto::state::is_final(&r.state) {
        snapshot(&tx, &host, r, admin_list_reported, now, config, &mut alert)?;
    }
    let fresh = r.report_id.is_empty()
        || tx.execute(
            "INSERT OR IGNORE INTO reports (hostname, report_id, received_at) VALUES (?1, ?2, ?3)",
            params![host, r.report_id, now],
        )? == 1;
    if fresh {
        add_events(&tx, &host, r, now, config)?;
        crate::web_usage::add(&tx, &host, r, now, config, &mut alert)?;
    }
    if let Some(config) = config {
        alert.enqueue(&tx, config, &host, now)?;
    }
    tx.commit()?;
    Ok(Outcome::Accepted(fresh))
}

fn snapshot(tx: &rusqlite::Transaction, host: &str, r: &Report, admin_list_reported: bool, now: i64,
    config: Option<&crate::notify::Config>, alert: &mut crate::notify::Alert) -> rusqlite::Result<()> {
    tx.execute("UPDATE hosts SET domain=?2,os=?3,agent_version=?4,sessions=?5,profiles=?6,errors=?7,
        computer_dn=?8,computer_ou=?9,local_admins=?10 WHERE hostname=?1",
        params![host, r.domain, r.os, r.agent_version, json(&r.sessions), json(&r.profiles), json(&r.errors),
            r.computer_dn.chars().take(1024).collect::<String>(), r.computer_ou.chars().take(512).collect::<String>(),
            json(&r.local_admins.iter().take(proto::MAX_LOCAL_ADMINS).collect::<Vec<_>>())])?;
    tx.execute("DELETE FROM user_ous WHERE hostname=?1", [host])?;
    {
        let mut st = tx.prepare("INSERT OR REPLACE INTO user_ous(hostname,user,dn,ou,last_seen) VALUES (?,?,?,?,?)")?;
        for entry in r.user_ous.iter().take(200) {
            st.execute(params![host, entry.user, entry.dn.chars().take(1024).collect::<String>(),
                entry.ou.chars().take(512).collect::<String>(), now])?;
        }
    }

    // Inventory is a snapshot: keep first_seen for items that stay.
    let mut first: std::collections::HashMap<(String, String, String), i64> = std::collections::HashMap::new();
    {
        let mut st = tx.prepare("SELECT tool, user, name, first_seen FROM installs WHERE hostname=?1")?;
        let rows = st.query_map([&host], |row| Ok(((row.get(0)?, row.get(1)?, row.get(2)?), row.get(3)?)))?;
        for row in rows {
            let (k, v) = row?;
            first.insert(k, v);
        }
    }
    tx.execute("DELETE FROM installs WHERE hostname=?1", [host])?;
    {
        let mut st = tx.prepare(
            "INSERT OR REPLACE INTO installs (hostname, tool, name, category, user, version, source, sessions_7d, last_used, first_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for i in &r.installs {
            let user = i.user.clone().unwrap_or_default();
            let fs = first.get(&(i.tool.clone(), user.clone(), i.name.clone())).copied().unwrap_or(now);
            st.execute(params![host, i.tool, i.name, i.category, user, i.version.clone().unwrap_or_default(), i.source, i.sessions_7d, i.last_used, fs])?;
        }
    }

    let admins = crate::admin::snapshot(tx, host, r, admin_list_reported, now, config, alert)?;
    // Replace the active set atomically, even for reports in the same second.
    tx.execute("UPDATE findings SET active=0 WHERE hostname=?1 AND active=1", [host])?;
    {
        let mut st = tx.prepare(
            "INSERT INTO findings (hostname, user, tool, code, detail, severity, title, source, first_seen, last_seen, active, mitigated_by, raw_severity, admin_violation, admin_via)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, 1, ?10, ?11, ?12, ?13)
             ON CONFLICT(hostname, user, tool, code, detail) DO UPDATE SET severity=?6, title=?7, source=?8, last_seen=?9, active=1,
                mitigated_by=excluded.mitigated_by, raw_severity=excluded.raw_severity, admin_violation=excluded.admin_violation,
                admin_via=excluded.admin_via",
        )?;
        let mut state = tx.prepare(
            "INSERT INTO finding_states(hostname,user,code,detail,changed_at) VALUES (?,?,?,?,?)
             ON CONFLICT(hostname,user,code,detail) DO UPDATE SET state='new',note='',changed_at=excluded.changed_at
             WHERE finding_states.state='resolved'"
        )?;
        let mut period = tx.prepare(
            "INSERT INTO finding_periods(decision,opened_at,tool,level,initial_level)
             SELECT id,?5,?6,?7,?7 FROM finding_states WHERE hostname=?1 AND user=?2 AND code=?3 AND detail=?4
             ON CONFLICT(decision) WHERE closed_at IS NULL DO UPDATE SET tool=excluded.tool,level=excluded.level
             WHERE tool!=excluded.tool OR level!=excluded.level"
        )?;
        let agent = r.findings.iter().filter(|f| f.code != crate::admin::CODE).map(|f| (f, false, now, None));
        let assessed = admins.iter().map(|a| (&a.finding, a.violation, a.seen, Some(&a.via)));
        for (f, violation, seen, via) in agent.chain(assessed) {
            let opened = state.execute(params![host, f.user.as_deref().unwrap_or(""), f.code, f.detail, now])?;
            if opened == 1 && f.code != crate::admin::CODE {
                if let Some(config) = config { alert.record(config, f); }
            }
            period.execute(params![host, f.user.as_deref().unwrap_or(""), f.code, f.detail, now,
                f.tool, if f.is_mitigated() { 0 } else { f.severity.rank() }])?;
            st.execute(params![host, f.user.clone().unwrap_or_default(), f.tool, f.code, f.detail, f.severity.rank(), f.title, f.source, seen,
                f.mitigated_by, f.raw_severity.map(proto::Severity::rank), violation, via.map(json).as_deref().unwrap_or("[]")])?;
        }
    }
    resolve_missing(tx, host, now)?;

    tx.execute("DELETE FROM mcp WHERE hostname=?1", [host])?;
    {
        let mut st = tx.prepare(
            "INSERT INTO mcp (hostname, user, client, name, transport, command, args, url, env_keys, tags, auto_approve, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for m in &r.mcp_servers {
            st.execute(params![
                host,
                m.user.clone().unwrap_or_default(),
                m.client,
                m.name,
                m.transport,
                m.command,
                m.args.join(" "),
                m.url,
                m.env_keys.join(", "),
                m.tags.join(", "),
                m.auto_approve.join(", "),
                m.source
            ])?;
        }
    }

    Ok(())
}

pub(super) fn resolve_missing(tx: &Connection, host: &str, now: i64) -> rusqlite::Result<()> {
    // A decision is shared across tool names. Resolve once the entire key disappears.
    tx.execute("UPDATE finding_periods SET closed_at=MAX(opened_at,?2)
        WHERE closed_at IS NULL AND decision IN (
            SELECT id FROM finding_states s WHERE s.hostname=?1 AND NOT EXISTS (
                SELECT 1 FROM findings f WHERE f.hostname=s.hostname AND f.user=s.user
                AND f.code=s.code AND f.detail=s.detail AND f.active=1
            )
        )", params![host, now])?;
    tx.execute("UPDATE finding_states SET state='resolved',changed_at=?2
        WHERE hostname=?1 AND state='new' AND NOT EXISTS (
            SELECT 1 FROM finding_periods WHERE decision=finding_states.id AND closed_at IS NULL
        )", params![host, now])?;
    Ok(())
}

pub fn unbind(c: &Connection, host: &str, expected: &str) -> rusqlite::Result<bool> {
    // A stale confirmation must not revoke a replacement key.
    Ok(c.execute("UPDATE hosts SET station_fingerprint=NULL,bound_at=NULL
        WHERE hostname=?1 AND substr(station_fingerprint,1,16)=?2", params![host,expected])? == 1)
}

/// Event sections: usage, activity and web are added to what is stored.
fn add_events(tx: &rusqlite::Transaction, host: &str, r: &Report, now: i64,
    config: Option<&crate::notify::Config>) -> rusqlite::Result<()> {
    let today = day_of(now);
    {
        let mut st = tx.prepare(
            "INSERT INTO usage (hostname, user, tool, day, seconds) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(hostname, user, tool, day) DO UPDATE SET seconds = seconds + ?5",
        )?;
        for u in &r.usage {
            st.execute(params![host, u.user.clone().unwrap_or_default(), u.tool, today, u.seconds as i64])?;
        }
    }

    {
        let mut st = tx.prepare(
            "INSERT INTO activity (hostname, user, ts, agent, process, cmdline, chain, tags, severity, count, score)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        for a in &r.activity {
            // Clamp agent clocks that are far off.
            let ts = if (a.ts - now).abs() > 7 * 86400 { now } else { a.ts };
            let tags = a.tags.join(", ");
            let rating = crate::score::rate(&tags, a.severity.rank(), &a.cmdline, &a.chain);
            st.execute(params![host, a.user.as_deref().unwrap_or_default(), ts, a.agent, a.process,
                a.cmdline, a.chain, tags, a.severity.rank(), a.count, rating.score])?;
            if let Some(config) = config {
                config.command(tx, host, now, a, rating)?;
            }
        }
    }

    {
        let mut st = tx.prepare(
            "INSERT INTO web (hostname, day, domain, service, samples) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(hostname, day, domain) DO UPDATE SET samples = samples + ?5",
        )?;
        let mut browser = tx.prepare(
            "INSERT OR IGNORE INTO web_browsers(hostname,day,domain,browser) VALUES (?1,?2,?3,?4)"
        )?;
        for w in &r.web {
            st.execute(params![host, today, w.domain, w.service, w.samples])?;
            for name in &w.browsers {
                if proto::BROWSERS.iter().any(|(_, known)| name == known) {
                    browser.execute(params![host, today, w.domain, name])?;
                }
            }
        }
    }
    Ok(())
}

pub fn cleanup(conn: &Connection, now: i64, retention_days: i64) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    crate::admin::expire(&tx, now)?;
    tx.commit()?;
    let cutoff = now - retention_days * 86400;
    let cutoff_day = day_of(cutoff);
    conn.execute("DELETE FROM audit_log WHERE at < ?1", [cutoff])?;
    conn.execute("DELETE FROM dashboard_sessions WHERE expires <= ?1", [now])?;
    conn.execute("DELETE FROM station_refusals WHERE attempted_at < ?1", [cutoff])?;
    conn.execute("DELETE FROM station_events WHERE at < ?1", [cutoff])?;
    conn.execute("DELETE FROM command_alerts WHERE next_at<=?1", [now])?;
    conn.execute("DELETE FROM activity WHERE ts < ?1", [cutoff])?;
    conn.execute("DELETE FROM usage WHERE day < ?1", [&cutoff_day])?;
    conn.execute("DELETE FROM daily_summary WHERE day < ?1", [&cutoff_day])?;
    conn.execute("DELETE FROM web WHERE day < ?1", [&cutoff_day])?;
    conn.execute("DELETE FROM web_use_daily WHERE day < ?1", [&cutoff_day])?;
    conn.execute("DELETE FROM web_upload_alerts WHERE day < ?1", [&cutoff_day])?;
    conn.execute("DELETE FROM finding_periods WHERE closed_at < ?1", [cutoff])?;
    conn.execute("DELETE FROM findings AS f WHERE active=0 AND last_seen < ?1 AND NOT EXISTS (
        SELECT 1 FROM finding_states s JOIN finding_periods p ON p.decision=s.id
        WHERE s.hostname=f.hostname AND s.user=f.user AND s.code=f.code AND s.detail=f.detail AND p.tool=f.tool
    )", [cutoff])?;
    conn.execute("DELETE FROM finding_states AS s WHERE NOT EXISTS (
        SELECT 1 FROM findings f WHERE f.hostname=s.hostname AND f.user=s.user AND f.code=s.code AND f.detail=s.detail
    )", [])?;
    // Ids are only needed while an agent may still resend; keep them as long as the data.
    conn.execute("DELETE FROM reports WHERE received_at < ?1", [cutoff])?;
    crate::notify::expire(conn, now)?;
    conn.execute("DELETE FROM webhook_queue WHERE channel='legacy' AND due < ?1", [cutoff])?;
    Ok(())
}

pub fn host_exists(conn: &Connection, host: &str) -> bool {
    conn.query_row("SELECT 1 FROM hosts WHERE hostname=?1", [host], |_| Ok(())).optional().ok().flatten().is_some()
}

#[cfg(test)]
pub fn delete_host(conn: &mut Connection, host: &str) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    delete_host_data(&tx, host)?;
    tx.commit()
}

pub fn delete_host_data(tx: &rusqlite::Transaction, host: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM notification_events WHERE hostname=?1", [host])?;
    tx.execute("DELETE FROM webhook_queue WHERE batch_until IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM notification_events WHERE job=webhook_queue.id
    )", [])?;
    for table in ["installs", "findings", "mcp", "usage", "activity", "web", "web_use_daily", "web_upload_alerts", "command_alerts", "user_ous", "finding_states", "webhook_queue", "hosts"] {
        tx.execute(&format!("DELETE FROM {table} WHERE hostname=?1"), [host])?;
    }
    Ok(())
}

pub fn change_finding(c: &Connection, id: i64, state: &str, note: &str, now: i64) -> rusqlite::Result<bool> {
    let note = note.trim();
    if !matches!(state, "new" | "accepted") || (state == "accepted" && note.is_empty())
        || note.chars().count() > 2000 {
        return Ok(false);
    }
    let code = c.query_row("SELECT code FROM finding_states s JOIN findings f USING(hostname,user,code,detail)
        WHERE s.id=?1 AND f.active=1 AND f.mitigated_by=''", [id], |r| r.get::<_, String>(0)).optional()?;
    if code.is_none_or(|key| informational(&key)) {
        return Ok(false);
    }
    Ok(c.execute("UPDATE finding_states SET state=?2,note=?3,changed_at=?4 WHERE id=?1",
        params![id,state,note,now])? == 1)
}

pub fn browser_policy(code: &str) -> Option<bool> {
    proto::BROWSER_POLICIES.iter().find_map(|&(_, on, off)| {
        (code == on || code == off).then_some(code == on)
    })
}

pub fn informational(code: &str) -> bool {
    browser_policy(code).is_some() || proto::advice::finding(code).is_some_and(|a| a.control)
}

// Exclude both positive controls and browser availability from risk statistics.
pub fn controls() -> &'static str {
    static KEYS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| json(&proto::advice::FINDINGS.iter().filter(|a| informational(a.key)).map(|a| a.key).collect::<Vec<_>>()))
}
