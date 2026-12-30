//! CSV downloads share the dashboard's bound filters, without pagination.
use crate::filters::{AgentFilter, Query, View};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;

#[derive(Clone)]
pub struct AuditTarget(pub String);

pub fn download(
    c: &Connection,
    kind: &str,
    query: &Query,
    offered: (Option<String>, Option<String>),
) -> Response {
    let path = match kind {
        "hosts" => "/hosts",
        "users" => "/users",
        "findings" => "/findings",
        "activity" => "/activity",
        "web" | "web_use" => "/web",
        "mcp" => "/mcp",
        "installs" | "usage" => "/tools",
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let from_hosts = query.get("from").is_some_and(|s| s == "hosts");
    let full = !["days", "tool", "q", "ou", "min", "band", "state", "admin", "agent"]
        .iter()
        .any(|key| query.get(*key).is_some_and(|value| !value.is_empty()));
    let path = if full {
        "/export"
    } else if from_hosts {
        "/hosts"
    } else {
        path
    };
    let Some(mut view) = View::csv_view(c, query, path, crate::now()) else {
        return (
            StatusCode::BAD_REQUEST,
            "Neplatný filtr exportu. Obnovte stránku.",
        )
            .into_response();
    };
    (view.available_agent, view.available_sha256) = offered;
    if (view.agent_filter == AgentFilter::OtherVersion && view.available_agent.is_none())
        || (view.agent_filter == AgentFilter::OtherBinary && view.available_sha256.is_none())
    {
        return (StatusCode::CONFLICT, "Agent k porovnání není dostupný.").into_response();
    }
    let Ok(csv) = render(c, kind, &view) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Export se nezdařil.").into_response();
    };
    let scope = view.csv_scope();
    let mut response = (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"ai-observatory-{kind}-{scope}.csv\""),
            ),
        ],
        csv,
    )
        .into_response();
    response
        .extensions_mut()
        .insert(AuditTarget(format!("{kind}.csv [{scope}]")));
    response
}

fn csv_cell(s: &str) -> String {
    // Leading =,+,-,@ would be evaluated as formulas by Excel.
    let s = if s.trim_start().starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub fn render(c: &Connection, kind: &str, v: &View) -> rusqlite::Result<String> {
    let sql = match kind {
        "hosts" => "SELECT hostname, domain, os, agent_version, ip, datetime(first_seen,'unixepoch','localtime'), datetime(last_seen,'unixepoch','localtime'), sessions, computer_ou, computer_dn, local_admins FROM hosts ORDER BY hostname COLLATE station",
        "users" if v.full_export() => "SELECT user, ou AS user_ou, dn AS user_dn, hostname, datetime(last_seen,'unixepoch','localtime') FROM user_ous o WHERE rowid=(SELECT rowid FROM user_ous WHERE user=o.user ORDER BY last_seen DESC, hostname LIMIT 1) ORDER BY user",
        "users" if v.station_export() => "SELECT user, ou AS user_ou, dn AS user_dn, hostname, datetime(last_seen,'unixepoch','localtime')
            FROM (SELECT o.*, ROW_NUMBER() OVER (PARTITION BY o.user ORDER BY o.last_seen DESC,o.hostname) AS seq
                FROM user_ous o JOIN hosts USING(hostname)
                WHERE (o.hostname,o.user) IN (SELECT hostname,user FROM matches))
            WHERE seq=1 ORDER BY user",
        "users" => "SELECT user, ou AS user_ou, dn AS user_dn, hostname, datetime(last_seen,'unixepoch','localtime')
            FROM (SELECT o.*, ROW_NUMBER() OVER (PARTITION BY o.user ORDER BY o.last_seen DESC,o.hostname) AS seq
                FROM user_ous o JOIN matching_users u USING(user)
                WHERE (o.hostname,o.user) IN (SELECT hostname,user FROM matches))
            WHERE seq=1 ORDER BY user",
        "installs" => "SELECT hostname, user, tool, name, category, version, source, sessions_7d, datetime(last_used,'unixepoch','localtime') FROM installs WHERE ?4=0 OR tool IN (SELECT tool FROM matches) ORDER BY hostname COLLATE station, user, name",
        "findings" => "SELECT hostname, user, f.tool, severity, code, title, detail, source, datetime(first_seen,'unixepoch','localtime'), datetime(last_seen,'unixepoch','localtime'), active,export_state AS state,note,datetime(changed_at,'unixepoch','localtime') AS changed_at,mitigated_by,raw_severity,
            datetime(f.closed_at,'unixepoch','localtime') AS zmizelo,f.closed_at-f.opened_at AS 'trvání v sekundách'
            FROM export_findings f ORDER BY severity DESC, hostname COLLATE station",
        "activity" => "SELECT datetime(ts,'unixepoch','localtime'), hostname, user, agent, process, cmdline, chain, tags, severity, count, score FROM activity ORDER BY ts DESC",
        "usage" => "SELECT day, hostname, user, tool, seconds FROM usage WHERE ?4=0 OR tool IN (SELECT tool FROM matches) ORDER BY day DESC, hostname COLLATE station",
        "mcp" => "SELECT hostname, user, client, name, transport, command, args, url, tags, auto_approve, source FROM mcp ORDER BY hostname COLLATE station",
        "web_use" => "SELECT day, hostname, service, browser, domain, user, active_minutes, bytes_sent, bytes_received
            FROM web_traffic ORDER BY day DESC,hostname COLLATE station,user,service,browser,domain",
        "web" => "SELECT day, hostname, service, domain, samples,
            (SELECT group_concat(browser, ', ' ORDER BY browser) FROM web_browsers b
             WHERE b.hostname=w.hostname AND b.day=w.day AND b.domain=w.domain) AS browsers
            FROM web w ORDER BY day DESC, hostname COLLATE station",
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let mut query = v.filters();
    if kind == "findings" {
        // A bare URL includes old closures beyond the page's default 30 days.
        query.push_str(if v.full_export() {
            ", export_findings AS (SELECT f.*, s.state AS export_state,s.note,s.changed_at
                FROM finding_rows f JOIN finding_states s ON s.id=f.finding_id)"
        } else {
            ", export_findings AS (SELECT f.*, f.state AS export_state,s.note,s.changed_at
                FROM findings f JOIN finding_states s ON s.id=f.finding_id)"
        });
    }
    if v.station_export() && !matches!(kind, "hosts" | "users") {
        query.push_str(&format!(
            " SELECT * FROM ({sql}) WHERE hostname IN (SELECT hostname FROM hosts)"
        ));
    } else {
        query.push(' ');
        query.push_str(sql);
    }
    let mut st = c.prepare(&query)?;
    let cols: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
    let n = cols.len();
    let mut out = String::from("\u{feff}");
    out.push_str(&cols.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(";"));
    out.push_str("\r\n");
    let mut rows = st.query(v.bind())?;
    while let Some(row) = rows.next()? {
        let mut cells = Vec::with_capacity(n);
        for i in 0..n {
            let v: rusqlite::types::Value = row.get(i)?;
            let s = match v {
                rusqlite::types::Value::Null => String::new(),
                rusqlite::types::Value::Integer(i) => i.to_string(),
                rusqlite::types::Value::Real(f) => f.to_string(),
                rusqlite::types::Value::Text(t) => t,
                rusqlite::types::Value::Blob(_) => String::new(),
            };
            cells.push(csv_cell(&s));
        }
        out.push_str(&cells.join(";"));
        out.push_str("\r\n");
    }
    Ok(out)
}
