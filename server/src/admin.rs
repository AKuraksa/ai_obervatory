//! Server-owned local administrator findings. The membership path belongs to
//! the evidence, never to the decision key.
use crate::{
    db,
    notify::{Alert, Config},
};
use proto::{Finding, Session, Severity};
use rusqlite::{params, Connection, Result};
use std::collections::{BTreeMap, BTreeSet};

pub const CODE: &str = "user.local-admin";
pub const VIOLATION: &str = "Místní správce · porušení firemní politiky";

#[derive(Default)]
pub struct Policy {
    allowed: bool,
    forbidden: bool,
    exceptions: BTreeMap<String, String>,
}

impl Policy {
    pub fn parse(mode: &str, list: &str, at: i64) -> std::result::Result<Self, String> {
        if !matches!(mode, "allow" | "default" | "deny") {
            return Err("Neplatná politika práv správce.".into());
        }
        let mut policy = Self {
            allowed: mode == "allow",
            forbidden: mode == "deny",
            ..Self::default()
        };
        let today = db::day_of(at);
        for (i, line) in list.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let mut fields = line.split('|').map(str::trim);
            let name = fields.next().unwrap();
            let note = fields.next().unwrap_or("");
            let until = fields.next().unwrap_or("");
            let valid = name.split_once('\\').is_some_and(|(domain, user)| {
                !domain.trim().is_empty() && !user.trim().is_empty() && !user.contains('\\')
            });
            if !valid
                || fields.next().is_some()
                || line.chars().any(char::is_control)
                || (!until.is_empty()
                    && !until
                        .parse::<chrono::NaiveDate>()
                        .is_ok_and(|date| date.to_string() == until && until.len() == 10))
            {
                return Err(format!("Zkontrolujte výjimku na řádku {}. Použijte DOMÉNA\\jméno | poznámka | RRRR-MM-DD.", i+1));
            }
            if !until.is_empty() && until < today.as_str() {
                continue;
            }
            let mut text = format!("výjimka: {name}");
            if !note.is_empty() {
                text.push_str(&format!(" · {note}"));
            }
            if !until.is_empty() {
                text.push_str(&format!(" · do {until}"));
            }
            policy.exceptions.insert(name.to_lowercase(), text);
        }
        Ok(policy)
    }

    fn load(c: &Connection, at: i64) -> Result<Self> {
        let mode = crate::settings::value(c, "AO_ADMIN_POLICY", "default")?;
        let list = crate::settings::value(c, "AO_ADMIN_EXCEPTIONS", "")?;
        Ok(Self::parse(&mode, &list, at).unwrap_or_default())
    }

    fn findings(&self, sessions: &[Session]) -> Vec<(Finding, bool)> {
        let mut members = BTreeMap::<&str, BTreeSet<&str>>::new();
        for s in sessions
            .iter()
            .filter(|s| s.local_admin == Some(true) && !s.user.is_empty())
        {
            members
                .entry(&s.user)
                .or_default()
                .extend(s.admin_via.iter().map(String::as_str));
        }
        members
            .into_iter()
            .map(|(user, via)| {
                let exception = std::iter::once(user)
                    .chain(via.iter().copied())
                    .find_map(|s| self.exceptions.get(&s.to_lowercase()));
                let title = match (exception, self.forbidden) {
                    (Some(_), _) => "Místní správce · výjimka",
                    (_, true) => VIOLATION,
                    _ => "Místní správce",
                };
                let mut source = "Místní skupina Administrators".to_string();
                if !via.is_empty() {
                    source.push_str(&format!(
                        " přes {}",
                        via.into_iter().collect::<Vec<_>>().join(", ")
                    ));
                }
                let violation = self.forbidden && exception.is_none();
                let finding = Finding {
                    tool: "windows".into(),
                    user: Some(user.into()),
                    code: CODE.into(),
                    title: title.into(),
                    source,
                    severity: if self.allowed || exception.is_some() {
                        Severity::Info
                    } else {
                        Severity::High
                    },
                    mitigated_by: exception.cloned().unwrap_or_default(),
                    raw_severity: exception.map(|_| Severity::High),
                    ..Default::default()
                };
                (finding, violation)
            })
            .collect()
    }
}

// Notify on a transition, including default-high to forbidden-high, once per account.
fn transition(
    c: &Connection,
    config: Option<&Config>,
    host: &str,
    (f, violation): (&Finding, bool),
    old: Option<(i64, bool)>,
    at: i64,
    alert: &mut Alert,
) -> Result<()> {
    let Some(config) = config else { return Ok(()) };
    if violation && !old.is_some_and(|(_, v)| v) {
        let mut urgent = Alert::default();
        urgent.record(config, f);
        urgent.immediate(c, config, host, at)?;
    } else if f.severity == Severity::High && old.is_none_or(|(level, _)| level < 3) {
        alert.record(config, f);
    }
    Ok(())
}

pub fn snapshot(
    c: &Connection,
    host: &str,
    sessions: &[Session],
    at: i64,
    config: Option<&Config>,
    alert: &mut Alert,
) -> Result<Vec<(Finding, bool)>> {
    if !sessions.iter().any(|s| s.local_admin == Some(true)) {
        return Ok(Vec::new());
    }
    let findings = Policy::load(c, at)?.findings(sessions);
    let mut stmt = c.prepare(
        "SELECT user,severity,admin_violation FROM findings
        WHERE hostname=?1 AND code='user.local-admin' AND active=1",
    )?;
    let old = stmt
        .query_map([host], |r| {
            Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?)))
        })?
        .collect::<Result<BTreeMap<_, _>>>()?;
    for (f, violation) in &findings {
        transition(
            c,
            config,
            host,
            (f, *violation),
            old.get(f.user.as_deref().unwrap()).copied(),
            at,
            alert,
        )?;
    }
    Ok(findings)
}

/// Reclassify only active server findings. Preserve observation times, the
/// initial period severity, and every user decision (including resolved).
pub fn refresh(c: &Connection, at: i64, config: Option<&Config>) -> Result<()> {
    let policy = Policy::load(c, at)?;
    let mut hosts = c.prepare(
        "SELECT hostname,sessions FROM hosts WHERE hostname IN
        (SELECT hostname FROM findings WHERE code='user.local-admin' AND active=1)",
    )?;
    for row in hosts.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (host, json) = row?;
        let sessions: Vec<Session> = serde_json::from_str(&json).unwrap_or_default();
        let mut alert = Alert::default();
        for (f, forbidden) in policy.findings(&sessions) {
            let (id,level,violation)=c.query_row("SELECT s.id,f.severity,f.admin_violation FROM findings f
                JOIN finding_states s USING(hostname,user,code,detail)
                WHERE f.hostname=?1 AND f.user=?2 AND f.code='user.local-admin' AND f.active=1 AND f.detail=''",
                params![host,f.user],|r|Ok((r.get::<_,i64>(0)?,r.get(1)?,r.get(2)?)))?;
            transition(
                c,
                config,
                &host,
                (&f, forbidden),
                Some((level, violation)),
                at,
                &mut alert,
            )?;
            c.execute("UPDATE findings SET severity=?3,title=?4,mitigated_by=?5,raw_severity=?6,admin_violation=?7
                WHERE hostname=?1 AND user=?2 AND code='user.local-admin' AND detail='' AND active=1",
                params![host,f.user,f.severity.rank(),f.title,f.mitigated_by,f.raw_severity.map(Severity::rank),forbidden])?;
            c.execute(
                "UPDATE finding_periods SET level=?2 WHERE decision=?1 AND closed_at IS NULL",
                params![id, f.severity.rank()],
            )?;
        }
        if let Some(config) = config {
            alert.enqueue(c, config, &host, at)?;
        }
    }
    Ok(())
}
