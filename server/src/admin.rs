//! Server-owned local administrator findings. The membership path belongs to
//! the evidence, never to the decision key.
use crate::{
    db,
    notify::{Alert, Config},
};
use proto::{Finding, Severity};
use rusqlite::{params, Connection, OptionalExtension, Result};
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

    fn classify(&self, user: &str, via: &BTreeSet<String>) -> (Finding, bool) {
        let exception = std::iter::once(user)
            .chain(via.iter().map(String::as_str))
            .find_map(|s| self.exceptions.get(&s.to_lowercase()));
        let title = match (exception, self.forbidden) {
            (Some(_), _) => "Místní správce · výjimka",
            (_, true) => VIOLATION,
            _ => "Místní správce",
        };
        let mut source = "Místní skupina Administrators".to_string();
        if !via.is_empty() {
            source.push_str(" přes ");
            source.push_str(
                &via.iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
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
    }
}

const LIFETIME: i64 = 30 * 86400;

// Report defaults a missing list to []. An older agent cannot confirm removal.
// Inspect only the field's presence when the default would be ambiguous.
pub fn inventory_reported(report: &proto::Report, body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Inventory {
        local_admins: Option<serde::de::IgnoredAny>,
    }
    !report.local_admins.is_empty()
        || serde_json::from_slice::<Inventory>(body)
            .is_ok_and(|fields| fields.local_admins.is_some())
}

pub struct Assessment {
    pub finding: Finding,
    pub violation: bool,
    pub seen: i64,
    pub via: BTreeSet<String>,
}

struct Grant {
    user: String,
    via: BTreeSet<String>,
    seen: i64,
    previous: Option<(i64, bool)>,
}

// The last positive observation survives logout. Only the original account
// spelling is persisted, so a change in casing does not split a decision.
fn active(c: &Connection, host: &str) -> Result<BTreeMap<String, Grant>> {
    let mut stmt = c.prepare(
        "SELECT user,admin_via,last_seen,severity,admin_violation FROM findings
         WHERE hostname=?1 AND code='user.local-admin' AND active=1 AND tool='windows' AND detail=''",
    )?;
    let rows = stmt.query_map([host], |row| {
        let user: String = row.get(0)?;
        Ok((
            user.to_lowercase(),
            Grant {
                user,
                via: serde_json::from_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                seen: row.get(2)?,
                previous: Some((row.get(3)?, row.get(4)?)),
            },
        ))
    })?;
    rows.collect()
}

/// A name the agent could not resolve within its time budget (it then sends
/// the SID). The same member may be a name in one report and a SID in the
/// next, typically in the first scan after boot before a domain controller
/// answers, so such entries cannot prove that a membership was removed.
fn unresolved(name: &str) -> bool {
    name.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("S-1-"))
}

// Notify on a transition, including default-high to forbidden-high, once per account.
// `urgent` is for a violation observed in a report. A reassessment after a
// settings change goes into the normal batch, so switching the policy to
// "deny" does not send one immediate message per station.
#[allow(clippy::too_many_arguments)]
fn transition(
    c: &Connection,
    config: Option<&Config>,
    host: &str,
    (f, violation): (&Finding, bool),
    old: Option<(i64, bool)>,
    at: i64,
    alert: &mut Alert,
    urgent: bool,
) -> Result<()> {
    let Some(config) = config else { return Ok(()) };
    if violation && !old.is_some_and(|(_, v)| v) {
        if urgent {
            let mut now = Alert::default();
            now.record(config, f);
            now.immediate(c, config, host, at)?;
        } else {
            alert.record(config, f);
        }
    } else if f.severity == Severity::High && old.is_none_or(|(level, _)| level < 3) {
        alert.record(config, f);
    }
    Ok(())
}

pub fn snapshot(
    c: &Connection,
    host: &str,
    report: &proto::Report,
    inventory_reported: bool,
    at: i64,
    config: Option<&Config>,
    alert: &mut Alert,
) -> Result<Vec<Assessment>> {
    let mut grants = active(c, host)?;
    let mut positive = BTreeMap::<String, (&str, BTreeSet<String>)>::new();
    for s in &report.sessions {
        if s.user.is_empty() {
            continue;
        }
        let key = s.user.to_lowercase();
        match s.local_admin {
            Some(true) => {
                positive
                    .entry(key)
                    .or_insert_with(|| (&s.user, BTreeSet::new()))
                    .1
                    .extend(s.admin_via.iter().cloned());
            }
            Some(false) => (),
            None => {
                if let Some(grant) = grants.get_mut(&key) {
                    grant.seen = at;
                }
            }
        }
    }
    // A user can have multiple concurrent sessions with different tokens.
    for s in &report.sessions {
        if s.local_admin == Some(false) && !positive.contains_key(&s.user.to_lowercase()) {
            grants.remove(&s.user.to_lowercase());
        }
    }
    if grants.is_empty() && positive.is_empty() {
        return Ok(Vec::new());
    }

    // A list with unresolved SIDs cannot be compared with stored names.
    let complete = inventory_reported
        && report.local_admins.len() <= proto::MAX_LOCAL_ADMINS
        && !report.errors.iter().any(|e| e.contains("Administrators"))
        && !report.local_admins.iter().any(|m| unresolved(m));
    let members: BTreeSet<_> = report
        .local_admins
        .iter()
        .map(|name| name.to_lowercase())
        .collect();
    for (key, (user, via)) in positive {
        // Old tokens may still contain the admin SID after the last known
        // membership was removed. Do not reopen them on the next scan.
        if complete
            && via.is_empty()
            && !members.contains(&key)
            && !grants.contains_key(&key)
            && c.query_row(
                "SELECT EXISTS(SELECT 1 FROM findings WHERE hostname=?1 AND user=?2 COLLATE NOCASE
                AND code='user.local-admin' AND admin_via!='[]')",
                params![host, user],
                |r| r.get::<_, bool>(0),
            )?
        {
            continue;
        }
        let grant = grants.entry(key).or_insert_with(|| Grant {
            user: user.into(),
            via: BTreeSet::new(),
            seen: at,
            previous: None,
        });
        grant.seen = at;
        // An unsuccessful lookup is not proof of losing a group exception, and
        // SIDs instead of known names would miss an exception given to a group.
        if !via.is_empty() && (grant.via.is_empty() || !via.iter().any(|n| unresolved(n))) {
            grant.via = via;
        }
    }
    let policy = Policy::load(c, at)?;
    let mut out = Vec::new();
    for (key, mut grant) in grants {
        if members.contains(&key) {
            grant.via.insert(grant.user.clone());
        }
        if complete && !grant.via.is_empty() && !grant.via.iter().any(|n| unresolved(n)) {
            grant
                .via
                .retain(|name| members.contains(&name.to_lowercase()));
            if grant.via.is_empty() {
                continue;
            }
        }
        let (finding, violation) = policy.classify(&grant.user, &grant.via);
        transition(
            c,
            config,
            host,
            (&finding, violation),
            grant.previous,
            at,
            alert,
            true,
        )?;
        out.push(Assessment {
            finding,
            violation,
            seen: grant.seen,
            via: grant.via,
        });
    }
    Ok(out)
}

/// A station can be switched off for the entire interval. Close periods even
/// without a new report and before alerting on any change of policy.
pub fn expire(c: &Connection, at: i64) -> Result<()> {
    let mut stmt = c.prepare(
        "UPDATE findings SET active=0 WHERE active=1
        AND code='user.local-admin' AND last_seen<=?1 RETURNING hostname",
    )?;
    let hosts = stmt
        .query_map([at.saturating_sub(LIFETIME)], |r| r.get::<_, String>(0))?
        .collect::<Result<BTreeSet<_>>>()?;
    for host in hosts {
        db::resolve_missing(c, &host, at)?;
    }
    Ok(())
}

/// Use the stored paths, not the current session list. A missing decision
/// does not invalidate the other decisions or roll back the settings form.
pub fn refresh(c: &Connection, at: i64, config: Option<&Config>) -> Result<()> {
    expire(c, at)?;
    let policy = Policy::load(c, at)?;
    let mut hosts = c.prepare(
        "SELECT DISTINCT hostname FROM findings WHERE code='user.local-admin' AND active=1",
    )?;
    let hosts = hosts
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>>>()?;
    let mut decision = c.prepare(
        "SELECT id FROM finding_states WHERE hostname=?1 AND user=?2
        AND code='user.local-admin' AND detail=''",
    )?;
    for host in hosts {
        let mut alert = Alert::default();
        for grant in active(c, &host)?.into_values() {
            let Some(id) = decision
                .query_row(params![host, grant.user], |r| r.get::<_, i64>(0))
                .optional()?
            else {
                continue;
            };
            let (f, forbidden) = policy.classify(&grant.user, &grant.via);
            transition(
                c,
                config,
                &host,
                (&f, forbidden),
                grant.previous,
                at,
                &mut alert,
                false,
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

#[cfg(test)]
mod tests {
    use super::*;
    use proto::Report;
    const START: i64 = 1_800_000_000;

    fn count(c: &Connection, sql: &str) -> i64 {
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn admin_expires_after_thirty_days_even_when_offline() {
        let mut c = db::open(":memory:").unwrap();
        let mut report: Report = serde_json::from_str(
            r#"{"hostname":"PC","local_admins":["LAB\\Eva"],
            "sessions":[{"user":"LAB\\Eva","local_admin":true}],
            "findings":[{"code":"agent.elevated","severity":"high"}]}"#,
        )
        .unwrap();
        db::ingest(&mut c, &report, "127.0.0.1", START).unwrap();
        report.sessions.clear();
        report.findings.clear();
        db::ingest(&mut c, &report, "127.0.0.1", START + LIFETIME - 1).unwrap();
        assert_eq!(
            count(
                &c,
                "SELECT active FROM findings WHERE code='agent.elevated'"
            ),
            0
        );
        assert_eq!(
            count(
                &c,
                "SELECT active FROM findings WHERE code='user.local-admin'"
            ),
            1
        );
        assert_eq!(
            count(
                &c,
                "SELECT last_seen FROM findings WHERE code='user.local-admin'"
            ),
            START
        );
        db::cleanup(&c, START + LIFETIME, 90).unwrap();
        assert_eq!(count(&c, "SELECT SUM(active) FROM findings"), 0);
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM finding_periods WHERE closed_at IS NULL"
            ),
            0
        );
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM finding_states WHERE state='resolved'"
            ),
            2
        );
    }

    #[test]
    fn admin_revocation_uses_complete_lists_and_ignores_stale_tokens() {
        let mut c = db::open(":memory:").unwrap();
        let mut report: Report = serde_json::from_str(
            r#"{"hostname":"PC","local_admins":["lab\\eva","LAB\\IT"],
            "sessions":[{"user":"LAB\\Eva","local_admin":true},
                {"user":"LAB\\Jan","local_admin":true,"admin_via":["LAB\\IT"]}]}"#,
        )
        .unwrap();
        db::ingest(&mut c, &report, "127.0.0.1", START).unwrap();
        let active = "SELECT SUM(active) FROM findings";
        let sessions = std::mem::take(&mut report.sessions);
        report.local_admins.clear();
        for error in [
            "členy místní skupiny Administrators nejde přečíst",
            "seznam členů skupiny Administrators zkrácen",
        ] {
            report.errors = vec![error.into()];
            db::ingest(&mut c, &report, "127.0.0.1", START + 1).unwrap();
            assert_eq!(count(&c, active), 2);
        }
        report.errors.clear();
        report.local_admins.push(r"lab\IT".into());
        db::ingest(&mut c, &report, "127.0.0.1", START + 2).unwrap();
        assert_eq!(count(&c, active), 1);
        assert_eq!(
            count(&c, r"SELECT active FROM findings WHERE user='LAB\Eva'"),
            0
        );
        report.sessions = sessions;
        report.sessions[1].local_admin = None;
        report.sessions[1].admin_via.clear();
        db::ingest(&mut c, &report, "127.0.0.1", START + 3).unwrap();
        assert_eq!(count(&c, active), 1);
        report.sessions.clear();
        report.local_admins.clear();
        db::ingest(&mut c, &report, "127.0.0.1", START + 4).unwrap();
        assert_eq!(count(&c, active), 0);
    }

    #[test]
    fn admin_migration_keeps_group_exceptions_after_logout() {
        let mut c = crate::test_support::schema(23);
        c.execute_batch(
            r#"INSERT INTO hosts(hostname,first_seen,last_seen,sessions) VALUES ('PC',1,1,
            '[{"user":"LAB\\Eva","local_admin":true,"admin_via":["LAB\\IT"]}]');
            INSERT INTO findings(hostname,user,tool,code,detail,severity,title,first_seen,last_seen)
            VALUES ('PC','LAB\Eva','windows','user.local-admin','',3,'test',1,1);
            INSERT INTO finding_states(hostname,user,code,detail,state,note,changed_at)
            VALUES ('PC','LAB\Eva','user.local-admin','','accepted','test',1);
            INSERT INTO finding_periods(decision,opened_at,tool,level) VALUES (1,1,'windows',3);
            INSERT INTO settings VALUES ('AO_ADMIN_EXCEPTIONS','lab\it',1,'admin');"#,
        )
        .unwrap();
        db::migrate(&mut c).unwrap();
        let logout: Report =
            serde_json::from_str(r#"{"hostname":"PC","local_admins":["LAB\\IT"]}"#).unwrap();
        db::ingest(&mut c, &logout, "127.0.0.1", 2).unwrap();
        refresh(&c, 3, None).unwrap();
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM findings WHERE active=1 AND severity=0 AND mitigated_by!=''"
            ),
            1
        );
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM finding_states WHERE state='accepted' AND note='test'"
            ),
            1
        );
        assert_eq!(count(&c,"SELECT COUNT(*) FROM finding_periods WHERE opened_at=1 AND closed_at IS NULL AND level=0"),1);
    }
}
