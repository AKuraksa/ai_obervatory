//! Shared GET filters and server-side table navigation.
use std::collections::HashMap;
use std::fmt::Write as _;

use rusqlite::{params_from_iter, Connection, Row, ToSql};

use crate::web::{enc, esc};
use crate::availability::STATES;

pub type Query = HashMap<String, String>;

// Command bands are independent of the four finding severity levels.
// Preserve existing ?min= links as lower bounds, ?band= selects one band.
const BANDS: &[(&str, &str, &str)] = &[
    ("info", "Informativní · 0–2", " AND score BETWEEN 0 AND 2"),
    ("low", "Nízké · 3–4", " AND score BETWEEN 3 AND 4"),
    ("medium", "Střední · 5–6", " AND score BETWEEN 5 AND 6"),
    ("high", "Vysoké · 7–8", " AND score BETWEEN 7 AND 8"),
    ("critical", "Kritické · 9–10", " AND score BETWEEN 9 AND 10"),
];

const PERIODS: [(i64, &str); 5] = [
    (0, "Celé období"), (1, "24 hodin"), (7, "7 dní"), (30, "30 dní"), (90, "90 dní"),
];
pub const PAGE_SIZE: i64 = 25;

// Reuse the same filtered relations for summaries, counts, charts and details.
// Inventory and MCP are snapshots as of the station's last report.
// Daily aggregates only have a local calendar date.
const FILTERS: &str = "
WITH
ou_hosts AS (
    SELECT hostname FROM main.hosts WHERE computer_ou=?12 OR instr(computer_ou, ?12 || '/')=1
),
installs AS (
    SELECT i.* FROM main.installs i LEFT JOIN main.hosts h USING(hostname)
    WHERE (?12='' OR i.hostname IN ou_hosts) AND (?1=0 OR h.last_seen>=?1) AND (?3='' OR tool=?3)
      AND (?5='' OR instr(lower(i.hostname),lower(?5)) OR instr(lower(user),lower(?5)))
),
finding_rows AS (
    SELECT f.*,s.id AS finding_id,p.opened_at,p.closed_at,p.level,
           code IN (SELECT value FROM json_each(?14)) AS control,
           CASE WHEN p.closed_at IS NOT NULL AND (?13 NOT IN ('accepted','resolved') OR s.state!='accepted') THEN 'resolved'
                WHEN active=1 AND mitigated_by!='' AND (code!='user.local-admin' OR s.state!='accepted')
                     THEN 'mitigated' ELSE s.state END AS state
    FROM main.findings f JOIN finding_states s USING(hostname,user,code,detail)
    JOIN finding_periods p ON p.decision=s.id AND (?13='short' OR p.id=(
        SELECT MAX(id) FROM finding_periods WHERE decision=s.id
    ))
    WHERE (?12='' OR hostname IN ou_hosts) AND (?3='' OR f.tool=?3)
      AND (?5='' OR instr(lower(hostname),lower(?5)) OR instr(lower(user),lower(?5)))
      AND ((p.closed_at IS NULL AND active=1) OR (p.closed_at IS NOT NULL AND f.tool=p.tool))
),
findings AS (
    SELECT * FROM finding_rows
    WHERE (?13='all' OR state=?13 OR (?13='violation' AND active=1 AND admin_violation=1) OR (?13='active' AND closed_at IS NULL)
        OR (?13='open' AND state IN ('new','mitigated'))
        OR (?13='accepted_active' AND state='accepted' AND closed_at IS NULL)
        OR (?13='short' AND closed_at-opened_at<86400 AND level>0 AND NOT control))
      AND CASE WHEN closed_at IS NULL THEN last_seen>=?1
               ELSE closed_at>=CASE WHEN ?1=0 THEN ?9-30*86400 ELSE ?1 END END
      AND (CASE WHEN control THEN 0 WHEN ?13='short' THEN level
                WHEN mitigated_by!='' THEN COALESCE(raw_severity,severity) ELSE severity END)>=?4
),
mcp AS (
    SELECT m.*, m.rowid AS seq FROM main.mcp m JOIN main.hosts h USING(hostname)
    WHERE (?12='' OR m.hostname IN ou_hosts) AND h.last_seen>=?1 AND (?3='' OR client=?3)
      AND (?5='' OR instr(lower(m.hostname),lower(?5)) OR instr(lower(user),lower(?5))
        OR instr(lower(command||' '||args),lower(?5)))
),
usage AS (
    SELECT * FROM main.usage WHERE (?12='' OR hostname IN ou_hosts) AND day>=?2 AND (?3='' OR tool=?3)
      AND (?5='' OR instr(lower(hostname),lower(?5)) OR instr(lower(user),lower(?5)))
),
web AS (
    SELECT * FROM main.web WHERE (?12='' OR hostname IN ou_hosts) AND day>=?2 AND (?3='' OR service=?3) AND (?5='' OR instr(lower(hostname),lower(?5)))
),
web_traffic AS (
    SELECT * FROM main.web_use_daily WHERE day>=?2 AND (?12='' OR hostname IN ou_hosts)
      AND (?3='' OR service=?3) AND (?6='' OR hostname=?6) AND (?7='' OR user=?7)
      AND (?5='' OR instr(lower(hostname),lower(?5)) OR instr(lower(user),lower(?5)))
),
browser_dns AS (
    SELECT hostname, day, domain, service, COALESCE(browser,'neurčeno') AS browser
    FROM web LEFT JOIN main.web_browsers USING(hostname,day,domain)
),
admin_ai AS (
    SELECT f.user,f.mitigated_by FROM main.findings f
    WHERE f.active=1 AND f.code='user.local-admin' AND f.user!='' AND f.last_seen>=?1
      AND EXISTS (SELECT 1 FROM installs i WHERE i.hostname=f.hostname AND i.user=f.user COLLATE NOCASE
                  AND i.category NOT IN ('model','host'))
),
session_rights AS (
    SELECT h.hostname,j.value->>'user' AS user,NULLIF(j.value->>'local_admin',1) AS is_admin
    FROM main.hosts h,json_each(h.sessions) j
    WHERE (?12='' OR h.hostname IN ou_hosts) AND h.last_seen>=?1
    UNION ALL
    SELECT hostname,user,1 FROM main.findings
    WHERE active=1 AND code='user.local-admin' AND (?12='' OR hostname IN ou_hosts) AND last_seen>=?1
),
matches AS (
    SELECT hostname,user,'' AS tool FROM session_rights WHERE ?3='' AND ?4=0
        AND (?5='' OR instr(lower(hostname),lower(?5)) OR instr(lower(user),lower(?5)))
    UNION ALL SELECT hostname,user,tool FROM findings UNION ALL SELECT hostname,user,agent FROM matching_commands
    UNION ALL SELECT hostname,user,tool FROM installs WHERE ?4=0 OR ?10=1
    UNION ALL SELECT hostname,user,tool FROM usage WHERE ?4=0 OR ?10=1
    UNION ALL SELECT hostname,user,client FROM mcp WHERE ?4=0 OR ?10=1
    UNION ALL SELECT DISTINCT hostname,user,service FROM web_traffic WHERE ?4=0 OR ?10=1
    UNION ALL SELECT hostname,'',service FROM web WHERE ?4=0 OR ?10=1
),
matching_users AS (
    SELECT m.user, GROUP_CONCAT(DISTINCT m.hostname ORDER BY m.hostname COLLATE station) AS hosts,
           MAX(s.is_admin) AS admin FROM matches m LEFT JOIN session_rights s
           ON m.hostname=s.hostname AND m.user=s.user COLLATE NOCASE
    WHERE m.user!='' GROUP BY m.user HAVING ?17=-2 OR COALESCE(admin,-1)=?17
),
station_status AS (
    SELECT *, CASE WHEN deadline IS NULL THEN state WHEN deadline<=?9 THEN 'missing' ELSE 'online' END AS status,
        CASE WHEN deadline<=?9 THEN deadline ELSE COALESCE(state_since,last_seen) END AS since
    FROM main.station_clock
),
hosts AS (
    SELECT *, (SELECT MAX(is_admin) FROM session_rights s WHERE s.hostname=station_status.hostname) AS admin
    FROM station_status WHERE (?15='' OR status=?15) AND (?17=-2 OR COALESCE(admin,-1)=?17)
    AND (?12='' OR hostname IN ou_hosts) AND last_seen>=?1 AND (?11 IS NULL OR agent_version!=?11)
    AND (?16 IS NULL OR (agent_sha256!='' AND agent_sha256!=?16)) AND (
        (?3='' AND (?4=0 OR ?10=1) AND (?5='' OR instr(lower(hostname),lower(?5))
          OR EXISTS (SELECT 1 FROM json_each(sessions) WHERE instr(lower(value->>'user'),lower(?5)))
          OR EXISTS (SELECT 1 FROM json_each(profiles) WHERE instr(lower(value),lower(?5)))))
        OR hostname IN (SELECT hostname FROM matches)
    )
),
";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AgentFilter {
    All,
    OtherVersion,
    OtherBinary,
}

pub struct View {
    pub now: i64,
    pub host: String,
    pub account: String,
    pub id: String,
    pub can_unbind: bool,
    pub tls_install: Option<(String, String)>,
    pub available_agent: Option<String>,
    pub available_sha256: Option<String>,
    pub agent_filter: AgentFilter,
    days: i64,
    since: i64,
    day: String,
    pub ou: String,
    pub tool: String,
    state: String,
    admin: i64,
    status: String,
    controls: &'static str,
    min: i64,
    band: Option<usize>,
    text: String,
    table: String,
    sort: String,
    desc: bool,
    page: i64,
    path: String,
    pub overview: bool,
}

impl View {
    pub fn new(c: &Connection, query: &Query, path: &str, now: i64) -> Self {
        let get = |key| query.get(key).map(String::as_str).unwrap_or("").trim();
        let number = |key| get(key).parse::<i64>().ok();
        let default_min = match path { "/findings" if get("state") == "mitigated" => 0, "/activity" | "/" => 2, "/findings" => 1, _ => 0 };
        let minimum = if path == "/activity" {
            match get("band") {
                "all" => Some(0), "from-low" => Some(1), "from-medium" => Some(2), "from-high" => Some(3),
                _ => None,
            }
        } else { None };
        let days = number("days").filter(|d| PERIODS.iter().any(|(n,_)| n == d)).unwrap_or(0);
        let since = if days == 0 { 0 } else { now - days * 86400 };
        let day = if days == 0 { String::new() } else {
            chrono::DateTime::from_timestamp(now, 0).unwrap().with_timezone(&chrono::Local)
                .date_naive().checked_sub_days(chrono::Days::new(days as u64 - 1)).unwrap().to_string()
        };
        let tool = get("tool");
        let known = !tool.is_empty() && c.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM ({TOOLS}) WHERE tool=?1)"), [tool], |r| r.get::<_, bool>(0)
        ).unwrap_or(false);
        let text = get("q");
        Self {
            can_unbind: false,
            tls_install: None,
            available_agent: None,
            available_sha256: None,
            agent_filter: match (path, get("agent")) {
                ("/hosts", "other") => AgentFilter::OtherVersion,
                ("/hosts", "binary") => AgentFilter::OtherBinary,
                _ => AgentFilter::All,
            },
            now, days, since, day, overview: path == "/", path: path.into(), host: String::new(), id: String::new(),
            account: if path == "/user" { query.get("name").cloned().unwrap_or_default() } else { String::new() },
            ou: query.get("ou").map(|s| s.chars().take(512).collect()).unwrap_or_default(),
            tool: if known { tool.into() } else { String::new() },
            controls: crate::db::controls(),
            admin: match (path,get("admin")) {
                ("/users"|"/hosts","yes") => 1,
                ("/users"|"/hosts","no") => 0,
                ("/users"|"/hosts","unknown") => -1,
                _ => -2,
            },
            status: if path == "/hosts" && STATES.iter().any(|(key,_)| *key == get("state")) {
                get("state").into()
            } else { String::new() },
            state: match (path, get("state")) {
                ("/findings" | "/host" | "/user", state @ ("violation" | "new" | "mitigated" | "accepted" | "accepted_active" | "resolved" | "active" | "short" | "open")) => state,
                ("/findings" | "/host" | "/user", _) => "all",
                ("/", _) => "open",
                _ => "active",
            }.into(),
            band: if path == "/activity" { BANDS.iter().position(|b| b.0 == get("band")) } else { None },
            min: if matches!(path, "/web"|"/mcp") { 0 } else {
                minimum.or_else(|| number("min")).filter(|m| (0..=3).contains(m)).unwrap_or(default_min)
            },
            text: if text.len() <= 512 && !text.contains(['\0','\u{fffd}']) { text.into() } else { String::new() },
            sort: get("sort").into(), desc: get("dir") == "desc", table: get("table").into(),
            page: number("page").filter(|p| (1..=1_000_000).contains(p)).unwrap_or(1),
        }
    }

    // ?1–?5 are common filters, ?6–?8 constrain details, ?9–?10 are for KPIs.
    // ?11 and ?16 exclude the offered version or binary, respectively.
    // ?17 selects all (-2), unknown (-1), non-admin (0) or admin (1).
    pub fn bind(&self) -> [&dyn ToSql; 17] {
        let version: &dyn ToSql = if self.agent_filter == AgentFilter::OtherVersion { &self.available_agent } else { &rusqlite::types::Null };
        let sha: &dyn ToSql = if self.agent_filter == AgentFilter::OtherBinary { &self.available_sha256 } else { &rusqlite::types::Null };
        [&self.since, &self.day, &self.tool, &self.min, &self.text, &self.host, &self.account, &self.id,
            &self.now, &self.overview, version, &self.ou, &self.state, &self.controls, &self.status, sha, &self.admin]
    }

    // Omit inactive predicates so SQLite can seek directly by host, user or agent.
    // Only fixed SQL fragments go into the statement. All values stay bound.
    pub fn filters(&self) -> String {
        let mut sql = String::from(FILTERS);
        sql.push_str("activity AS NOT MATERIALIZED (SELECT * FROM main.activity WHERE ts>=?1");
        if !self.ou.is_empty() { sql.push_str(" AND hostname IN ou_hosts"); }
        sql.push_str(match self.band {
            Some(i) => BANDS[i].2,
            None => match self.min {
                1 => " AND score>=3",
                2 => " AND score>=5",
                3 => " AND score>=7",
                _ => "",
            },
        });
        if !self.tool.is_empty() { sql.push_str(" AND agent=?3"); }
        if !self.host.is_empty() { sql.push_str(" AND hostname=?6"); }
        if !self.account.is_empty() { sql.push_str(" AND user=?7"); }
        if !self.id.is_empty() { sql.push_str(" AND agent=?8"); }
        if !self.text.is_empty() {
            sql.push_str(" AND (instr(lower(hostname),lower(?5)) OR instr(lower(user),lower(?5))
                OR instr(lower(cmdline),lower(?5)) OR instr(lower(process),lower(?5)) OR instr(lower(chain),lower(?5)))");
        }
        // The user list needs each station/account pair only once. Avoid sorting
        // the entire event history together with the other sources.
        sql.push_str("), matching_commands AS (");
        sql.push_str(if self.path == "/users" {
            "SELECT DISTINCT user,hostname,'' AS agent FROM activity WHERE user!='')"
        } else {
            "SELECT hostname,user,agent FROM activity)"
        });
        sql
    }

    pub fn short_risks(&self, c: &Connection) -> (i64, String) {
        let q = Query::from([
            ("state".into(), "short".into()), ("days".into(), "7".into()), ("min".into(), "1".into()),
            ("ou".into(), self.ou.clone()), ("q".into(), self.text.clone()), ("tool".into(), self.tool.clone()),
        ]);
        let view = Self::new(c, &q, "/findings", self.now);
        (view.count(c, "SELECT COUNT(*) FROM findings"), view.base(1))
    }

    pub fn first_activity_page(&self) -> bool {
        let active = self.table.is_empty() || self.table == "activity";
        (!active || (self.page == 1 && self.sort.is_empty()))
            && self.host.is_empty() && self.account.is_empty() && self.id.is_empty()
            && self.ou.is_empty() && self.tool.is_empty() && self.text.is_empty() && self.days == 0
    }

    pub fn count(&self, c: &Connection, sql: &'static str) -> i64 {
        c.query_row(&format!("{} {sql}", self.filters()), self.bind(), |r| r.get(0)).unwrap_or(0)
    }

    pub fn high_risks(&self, c: &Connection) -> rusqlite::Result<([i64; 3], i64)> {
        c.query_row(&format!("{} SELECT COUNT(*) FILTER(WHERE state='new'),
            COUNT(*) FILTER(WHERE state='accepted'), COUNT(*) FILTER(WHERE state='mitigated'),
            COUNT(DISTINCT hostname) FROM finding_rows
            WHERE closed_at IS NULL AND active=1 AND control=0 AND last_seen>=?1
              AND CASE WHEN mitigated_by!='' THEN COALESCE(raw_severity,severity) ELSE severity END=3",
            self.filters()), self.bind(), |r| Ok(([r.get(0)?, r.get(1)?, r.get(2)?], r.get(3)?)))
    }

    pub fn station_counts(&self, c: &Connection) -> rusqlite::Result<[i64; 4]> {
        c.query_row(&format!("{} SELECT COUNT(*) FILTER(WHERE status='online'),
            COUNT(*) FILTER(WHERE status='shutdown'), COUNT(*) FILTER(WHERE status='stop'),
            COUNT(*) FILTER(WHERE status='missing') FROM hosts", self.filters()),
            self.bind(), |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))
    }

    pub fn station_status(&self, c: &Connection) -> rusqlite::Result<(String,i64,i64,bool)> {
        c.query_row(&format!("{} SELECT status,since,boot_time,missing_recorded
            FROM station_status WHERE hostname=?6", self.filters()), self.bind(),
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
    }

    pub fn base(&self, min: i64) -> String {
        let mut s = format!("?days={}&amp;tool={}&amp;min={min}&amp;q={}", self.days, enc(&self.tool), enc(&self.text));
        if min == self.min {
            if let Some(i) = self.band { let _ = write!(s, "&amp;band={}", BANDS[i].0); }
        }
        if !self.ou.is_empty() { let _ = write!(s, "&amp;ou={}", enc(&self.ou)); }
        if matches!(self.path.as_str(), "/findings" | "/host" | "/user") { let _ = write!(s, "&amp;state={}", self.state); }
        if !self.status.is_empty() { let _ = write!(s, "&amp;state={}", self.status); }
        if self.admin != -2 {
            s.push_str(match self.admin {1=>"&amp;admin=yes",0=>"&amp;admin=no",_=>"&amp;admin=unknown"});
        }
        match self.agent_filter {
            AgentFilter::OtherVersion => s.push_str("&amp;agent=other"),
            AgentFilter::OtherBinary => s.push_str("&amp;agent=binary"),
            AgentFilter::All => {}
        }
        if self.path == "/user" {
            let _ = write!(s, "&amp;name={}", enc(&self.account));
        }
        s
    }

    pub fn current_filters(&self) -> String {
        self.base(self.min)
    }

    pub fn full_export(&self) -> bool {
        self.path == "/export"
    }

    pub fn station_export(&self) -> bool {
        self.path == "/hosts"
    }

    pub fn csv_query(&self) -> String {
        if self.days == 0 && self.min == 0 && self.band.is_none() && self.ou.is_empty() && self.tool.is_empty()
            && self.text.is_empty() && self.status.is_empty() && self.admin == -2
            && self.agent_filter == AgentFilter::All && self.path != "/findings" {
            return String::new();
        }
        let mut query = self.current_filters();
        if self.station_export() { query.push_str("&amp;from=hosts"); }
        query
    }

    pub fn csv_view(c: &Connection, q: &Query, path: &str, now: i64) -> Option<Self> {
        let v = Self::new(c, q, path, now);
        // A stale bookmark or malformed search must not silently expand the export.
        let get = |key| q.get(key).map(String::as_str).unwrap_or("").trim();
        if get("tool") != v.tool || get("q") != v.text || q.get("ou").is_some_and(|ou| *ou != v.ou)
            || (!get("band").is_empty() && v.band.is_none() && !(path == "/activity" && matches!(get("band"), "all" | "from-low" | "from-medium" | "from-high")))
            || (!get("days").is_empty() && get("days").parse().ok() != Some(v.days))
            || (!get("min").is_empty() && get("min").parse().ok() != Some(v.min))
            || (!get("state").is_empty() && get("state") != v.status && get("state") != v.state)
            || (!get("admin").is_empty() && v.admin == -2)
            || (!get("agent").is_empty() && v.agent_filter == AgentFilter::All) {
            return None;
        }
        Some(v)
    }

    // Keep free-form searches (possibly command fragments) out of filenames and audit records.
    pub fn csv_scope(&self) -> String {
        if self.full_export() { return "all".into(); }
        let mut scope = format!("days-{}_min-{}", self.days, self.min);
        if let Some(i) = self.band { scope = format!("days-{}_band-{}", self.days, BANDS[i].0); }
        if self.station_export() { scope.push_str("_hosts"); }
        for (key, value) in [("ou", &self.ou), ("tool", &self.tool), ("q", &self.text)] {
            if value.is_empty() { continue; }
            let _ = write!(scope, "_{key}-");
            if key != "q" {
                for ch in value.chars().take(24) {
                    scope.push(if ch.is_ascii_alphanumeric() { ch } else { '-' });
                }
            }
            if key == "q" || value.len() > 24 || value.bytes().any(|b| !b.is_ascii_alphanumeric() && b != b'-') {
                if key != "q" { scope.push('-'); }
                let hash = ring::digest::digest(&ring::digest::SHA256, value.as_bytes());
                for byte in &hash.as_ref()[..6] { let _ = write!(scope, "{byte:02x}"); }
            }
        }
        if self.path == "/findings" { let _ = write!(scope, "_state-{}", self.state); }
        if !self.status.is_empty() { let _ = write!(scope, "_state-{}", self.status); }
        if self.admin != -2 { let _ = write!(scope, "_admin-{}", self.admin); }
        match self.agent_filter {
            AgentFilter::OtherVersion => scope.push_str("_agent-other"),
            AgentFilter::OtherBinary => scope.push_str("_agent-binary"),
            AgentFilter::All => {}
        }
        scope
    }

    pub fn page_size(&self) -> i64 {
        if self.overview { 5 } else { PAGE_SIZE }
    }

    pub fn panel(&self, c: &Connection) -> String {
        let mut s = String::from(r#"<form class="filters" method="get">"#);
        let reset = if self.path == "/user" {
            let _ = write!(s, r#"<input type="hidden" name="name" value="{}">"#, esc(&self.account));
            format!("?name={}", enc(&self.account))
        } else { "?".into() };
        s.push_str(r#"<label>Období<select name="days">"#);
        for (n, label) in PERIODS {
            option(&mut s, &n.to_string(), label, self.days == n);
        }
        s.push_str(r#"</select></label><label>Nástroj / služba<select name="tool">"#);
        option(&mut s, "", "Všechny", self.tool.is_empty());
        if let Ok(mut st) = c.prepare(&format!("SELECT tool FROM ({TOOLS}) WHERE tool!='' ORDER BY tool COLLATE NOCASE")) {
            for id in st.query_map([], |r| r.get::<_, String>(0)).into_iter().flatten().flatten() {
                option(&mut s, &id, &id, id == self.tool);
            }
        }
        s.push_str("</select></label>");
        s.push_str(&ou_select(c, &self.ou, false));
        if matches!(self.path.as_str(), "/hosts"|"/users") {
            s.push_str(r#"<label>Admin<select name="admin">"#);
            for (id,key,label) in [(-2,"","Vše"),(1,"yes","Ano"),(0,"no","Ne"),(-1,"unknown","Nezjištěno")] {
                option(&mut s,key,label,self.admin==id);
            }
            s.push_str("</select></label>");
        }
        if self.path == "/activity" {
            s.push_str(r#"<label>Pásmo skóre<select name="band">"#);
            for (i,(key,label)) in [(0,("all","Všechna · 0–10")),(1,("from-low","Od nízkého · 3–10")),
                (2,("from-medium","Od středního · 5–10")),(3,("from-high","Od vysokého · 7–10"))] {
                option(&mut s, key, label, self.band.is_none() && self.min == i);
            }
            for (i, &(key, label, _)) in BANDS.iter().enumerate() {
                option(&mut s, key, label, self.band == Some(i));
            }
            s.push_str("</select></label>");
        } else if !matches!(self.path.as_str(), "/web"|"/mcp") {
            s.push_str(r#"<label>Závažnost<select name="min">"#);
            for (n, label) in [(0,"Vše včetně info"),(1,"Od nízké"),(2,"Od střední"),(3,"Vysoká a vyšší")] {
                option(&mut s, &n.to_string(), label, self.min == n);
            }
            s.push_str("</select></label>");
        }
        if matches!(self.path.as_str(), "/findings" | "/host" | "/user") {
            s.push_str(r#"<label>Stav nálezu<select name="state">"#);
            for (key, name) in [("all","Vše včetně vyřešených"),("active","Jen aktivní"),("open","Nové a zmírněné"),("new","Nové"),("violation","Porušení politiky admin práv"),("mitigated","Zmírněné politikou"),("accepted","Přijaté"),("accepted_active","Přijaté a stále hlášené"),("resolved","Vyřešené"),("short","Krátkodobé")] {
                option(&mut s, key, name, self.state == key);
            }
            s.push_str("</select></label>");
        }
        if self.path == "/hosts" {
            s.push_str(r#"<label>Stav stanice<select name="state">"#);
            option(&mut s, "", "Všechny", self.status.is_empty());
            for (key, name) in STATES {
                option(&mut s, key, name, self.status == key);
            }
            s.push_str("</select></label>");
        }
        if self.path == "/hosts" && self.available_agent.is_some() {
            s.push_str(r#"<label class="agent-filter">Agent<select name="agent">"#);
            option(&mut s, "", "Všechny", self.agent_filter == AgentFilter::All);
            option(&mut s, "other", "Jiná verze agenta", self.agent_filter == AgentFilter::OtherVersion);
            if self.available_sha256.is_some() {
                option(&mut s, "binary", "Jiná binárka než nabízená", self.agent_filter == AgentFilter::OtherBinary);
            }
            s.push_str("</select></label>");
        }
        let _ = write!(s, r#"<label class="search">Hledat<input type="search" name="q" value="{}" placeholder="Stanice, uživatel, příkaz"></label><button>Filtrovat</button><a href="{reset}">Zrušit filtry</a>"#, esc(&self.text));
        if self.path == "/activity" {
            let (min, label) = if self.min == 0 && self.band.is_none() { (2, "jen od středního") } else { (0, "zobrazit i info") };
            let _ = write!(s, r#"<a href="{}">{label}</a>"#, self.base(min));
        }
        s.push_str("</form>");
        s.push_str(r#"<details class="help"><summary>Jak fungují filtry?</summary>U vyřešených nálezů rozhoduje čas zmizení. Bez omezení období ukazujeme zmizení za 30 dní. U inventáře a MCP rozhoduje čas posledního hlášení, u doby běhu a DNS kalendářní dny. Oddělení vybírá stanice včetně podřízených OU. Závažnost filtruje nálezy a odpovídající pásma skóre příkazů. Vysoká zahrnuje i kritické příkazy.</details>"#);
        if self.overview {
            let custom = self.days != 0 || !self.tool.is_empty() || !self.ou.is_empty() || !self.text.is_empty() || self.min != 2;
            let (open, title) = if custom {
                (" open", "Upravit filtry")
            } else {
                ("", "Filtry · celé období · rizika a příkazy od střední závažnosti")
            };
            return format!(r#"<details class="overview-filters"{open}><summary>{title}</summary>{s}</details>"#);
        }
        s
    }

    // Only static expressions from the column definitions can enter ORDER BY.
    pub fn table(
        &self, c: &Connection, id: &'static str, sql: &str,
        columns: &[(&'static str, &'static str, &'static str)], default: &'static str,
        empty: &str, mut render: impl FnMut(&Row, &mut String) -> rusqlite::Result<()>,
    ) -> String {
        let active = self.table.is_empty() || self.table == id;
        let page = if active { self.page } else { 1 };
        let base = format!("{}&amp;table={id}", self.base(self.min));
        let mut head = String::new();
        let mut order = default.to_string();
        let mut link = base.clone();
        for &(key, label, expr) in columns {
            let selected = active && self.sort == key;
            let arrow = if selected {
                let dir = if self.desc { "desc" } else { "asc" };
                order = format!("{expr} {dir}, {default}");
                let _ = write!(link, "&amp;sort={key}&amp;dir={dir}");
                if self.desc { " ↓" } else { " ↑" }
            } else { "" };
            let next = if selected && !self.desc { "desc" } else { "asc" };
            let _ = write!(head, r#"<th><a href="{base}&amp;sort={key}&amp;dir={next}#{id}">{label}{arrow}</a></th>"#);
        }
        let mut read = || -> rusqlite::Result<_> {
            let mut st = c.prepare(&format!("{} {sql} ORDER BY {order} LIMIT ? OFFSET ?", self.filters()))?;
            let limit = self.page_size() + 1;
            let offset = (page - 1) * self.page_size();
            let paging: [&dyn ToSql; 2] = [&limit, &offset];
            let mut rows = st.query(params_from_iter(self.bind().into_iter().chain(paging)))?;
            let mut body = String::new();
            for _ in 0..self.page_size() {
                let Some(row) = rows.next()? else { break };
                render(row, &mut body)?;
            }
            Ok((body, rows.next()?.is_some()))
        };
        let Ok((body, more)) = read() else { return crate::web::empty("Chyba dotazu.") };
        let mut out = format!(r#"<div class="results" id="{id}">"#);
        if body.is_empty() {
            out.push_str(&crate::web::empty(empty));
        } else {
            let _ = write!(out, "<table><tr>{head}</tr>{body}</table>");
        }
        if more || page > 1 {
            out.push_str("<nav class=\"pager\">");
            if page > 1 {
                let _ = write!(out, r#"<a href="{link}&amp;page=1#{id}">První</a><a href="{link}&amp;page={}#{id}">Předchozí</a>"#, page-1);
            }
            let _ = write!(out, "Strana {page}");
            if more {
                let _ = write!(out, r#"<a href="{link}&amp;page={}#{id}">Další</a>"#, page+1);
            }
            out.push_str("</nav>");
        }
        out.push_str("</div>");
        out
    }
}

// Seek to the next distinct key instead of reading every event for each filter panel.
const TOOLS: &str = "WITH RECURSIVE agents(name) AS (
    SELECT MIN(agent) FROM activity
    UNION ALL SELECT (SELECT MIN(agent) FROM activity WHERE agent>name) FROM agents WHERE name IS NOT NULL
)
SELECT tool FROM installs UNION SELECT tool FROM findings
    UNION SELECT name FROM agents WHERE name IS NOT NULL UNION SELECT client FROM mcp
    UNION SELECT DISTINCT tool FROM daily_summary
    UNION SELECT DISTINCT tool FROM usage UNION SELECT DISTINCT service FROM web UNION SELECT DISTINCT service FROM web_use_daily";

fn option(out: &mut String, value: &str, label: &str, selected: bool) {
    let attr = if selected { " selected" } else { "" };
    let _ = write!(out, r#"<option value="{}"{attr}>{}</option>"#, esc(value), esc(label));
}

pub fn ou_select(c: &Connection, selected: &str, include_ad: bool) -> String {
    let mut paths = std::collections::BTreeSet::new();
    let mut add_path = |path: String| {
        for (end, _) in path.match_indices('/') {
            if end > 0 { paths.insert(path[..end].to_owned()); }
        }
        paths.insert(path);
    };
    if let Ok(mut st) = c.prepare("SELECT DISTINCT computer_ou FROM hosts WHERE computer_ou!=''") {
        for path in st.query_map([], |r| r.get::<_, String>(0)).into_iter().flatten().flatten() {
            add_path(path);
        }
    }
    if let Ok(mut st) = c.prepare("SELECT DISTINCT ou FROM daily_summary WHERE ou!=''") {
        for path in st.query_map([], |r| r.get::<_, String>(0)).into_iter().flatten().flatten() {
            add_path(path);
        }
    }
    if include_ad {
        if let Ok(mut st) = c.prepare("SELECT DISTINCT distinguished_name FROM ad_computers WHERE active=1 AND distinguished_name!=''") {
            for dn in st.query_map([], |r| r.get::<_, String>(0)).into_iter().flatten().flatten() {
                let path = proto::ou_path(&dn);
                if !path.is_empty() { add_path(path); }
            }
        }
    }
    if !selected.is_empty() { paths.insert(selected.into()); }
    let mut s = String::from(r#"<label>Oddělení/OU stanice<select name="ou">"#);
    option(&mut s, "", "Všechna", selected.is_empty());
    for path in paths { option(&mut s, &path, &path, path == selected); }
    s.push_str("</select></label>");
    s
}
