//! Server-rendered Czech dashboard. No JavaScript, no external assets.

use std::fmt::Write as _;

use chrono::TimeZone;
use rusqlite::{types::ToSql, Connection};

use proto::{tool_name, Severity};
use crate::charts::{bar_chart, Orientation};

pub const CSS: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#667085;--line:#e4e7ec;--accent:#2f5bea;
--high:#c4320a;--high-bg:#fef3f2;--med:#b54708;--med-bg:#fffaeb;--low:#175cd3;--low-bg:#eff8ff;--ok:#067647;--ok-bg:#ecfdf3}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#111827;color:#fff;padding:10px 24px;display:flex;align-items:center;gap:8px 28px;min-height:52px;flex-wrap:wrap}
header nav a{white-space:nowrap;line-height:2}
header b{font-size:15px;letter-spacing:.2px}header nav a{color:#cbd5e1;text-decoration:none;margin-right:18px;font-size:13.5px}
header nav a.on,header nav a:hover{color:#fff}
main{padding:22px 24px;max-width:1500px;margin:0 auto}
h1{font-size:20px;margin:0 0 16px}h2{font-size:15px;margin:26px 0 10px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:8px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.kpi .v{font-size:26px;font-weight:650}.kpi .l{color:var(--muted);font-size:12.5px}
.kpi.high .v{color:var(--high)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f9fafb;font-weight:600;font-size:12.5px;color:var(--muted);white-space:nowrap}
tr:last-child td{border-bottom:none}td.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
code,.mono{font:12.5px/1.4 ui-monospace,Consolas,monospace;word-break:break-all}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.b{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.b.high{background:var(--high-bg);color:var(--high)}.b.medium{background:var(--med-bg);color:var(--med)}
.b.low{background:var(--low-bg);color:var(--low)}.b.info{background:#f2f4f7;color:var(--muted)}
.tag{display:inline-block;background:#f2f4f7;border-radius:4px;padding:0 6px;margin:1px 2px 1px 0;font-size:12px}
.muted{color:var(--muted)}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.grid2>div{min-width:0;overflow-x:auto}
.chart{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow-x:auto;margin-bottom:12px}
.chart svg{display:block;width:100%;min-width:480px;max-width:760px;margin:auto;font-variant-numeric:tabular-nums}
@media(max-width:1000px){.grid2{grid-template-columns:1fr}}
.filters a{margin-right:12px}.empty{padding:14px;color:var(--muted);background:var(--card);border:1px dashed var(--line);border-radius:10px}
footer{max-width:1500px;margin:0 auto;padding:6px 24px 24px;color:var(--muted);font-size:12px}
.banner{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin-bottom:16px}
form.inline{display:inline}button{font:inherit;border:1px solid var(--line);background:#fff;border-radius:6px;padding:3px 10px;cursor:pointer}
"#;

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '&' => o.push_str("&amp;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Percent-encode a path segment or query value.
pub fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            let _ = write!(o, "%{b:02X}");
        }
    }
    o
}

pub fn ts(t: i64) -> String {
    if t <= 0 {
        return "–".into();
    }
    chrono::Local.timestamp_opt(t, 0).single().map(|d| d.format("%d.%m.%Y %H:%M").to_string()).unwrap_or_default()
}

pub fn ago(t: i64, now: i64) -> String {
    let d = (now - t).max(0);
    match d {
        0..=59 => "právě teď".into(),
        60..=3599 => format!("před {} min", d / 60),
        3600..=86399 => format!("před {} h", d / 3600),
        _ => format!("před {} dny", d / 86400),
    }
}

pub fn dur(secs: i64) -> String {
    let m = secs / 60;
    if m < 60 {
        format!("{m} min")
    } else {
        format!("{} h {} min", m / 60, m % 60)
    }
}

fn sev(rank: i64) -> String {
    let s = Severity::from_rank(rank);
    let label = match s {
        Severity::High => "vysoké",
        Severity::Medium => "střední",
        Severity::Low => "nízké",
        Severity::Info => "info",
    };
    format!("<span class=\"b {}\">{label}</span>", s.as_str())
}

fn tags(s: &str) -> String {
    s.split(", ").filter(|t| !t.is_empty()).map(|t| format!("<span class=\"tag\">{}</span>", esc(t))).collect()
}

fn host_link(h: &str) -> String {
    format!("<a href=\"/host/{}\">{}</a>", enc(h), esc(h))
}

fn user_link(u: &str) -> String {
    if u.is_empty() {
        "<span class=\"muted\">celá stanice</span>".into()
    } else {
        format!("<a href=\"/user?name={}\">{}</a>", enc(u), esc(u))
    }
}

fn tool_link(id: &str, name: &str) -> String {
    format!("<a href=\"/tool/{}\">{}</a>", enc(id), esc(name))
}

pub fn layout(title: &str, active: &str, body: &str) -> String {
    let nav = [("/", "Přehled"), ("/hosts", "Stanice"), ("/coverage", "Pokrytí"), ("/users", "Uživatelé"), ("/tools", "Nástroje"), ("/findings", "Rizika"), ("/activity", "Příkazy agentů"), ("/mcp", "MCP servery"), ("/web", "Webové AI")];
    let mut n = String::new();
    for (href, label) in nav {
        let on = if href == active { " class=\"on\"" } else { "" };
        let _ = write!(n, "<a href=\"{href}\"{on}>{label}</a>");
    }
    format!(
        "<!doctype html><html lang=\"cs\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{} · AI Observatory</title><style>{CSS}</style></head><body><header><b>AI Observatory</b><nav>{n}</nav></header><main>{body}</main>\
         <footer>server {}</footer></body></html>",
        esc(title),
        esc(&proto::version())
    )
}

type P<'a> = &'a [&'a dyn ToSql];

fn empty(msg: &str) -> String {
    format!("<div class=\"empty\">{}</div>", esc(msg))
}

// ---------------------------------------------------------------- reusable tables

pub fn findings_table(c: &Connection, filter: &str, p: P, min_sev: i64, limit: u32) -> String {
    let sql = format!(
        "SELECT hostname, user, tool, severity, title, detail, source, first_seen, last_seen FROM findings
         WHERE active=1 AND severity>={min_sev} AND {filter} ORDER BY severity DESC, last_seen DESC LIMIT {limit}"
    );
    let Ok(mut st) = c.prepare(&sql) else { return empty("chyba dotazu") };
    let rows = st.query_map(p, |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, String>(4)?,
            r.get::<_, String>(5)?, r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?))
    });
    let mut body = String::new();
    for (h, u, tool, s, title, detail, source, first, _last) in rows.into_iter().flatten().flatten() {
        let _ = write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}<div class=\"mono muted\">{}</div></td><td class=\"mono muted\">{}</td><td class=\"num\">{}</td></tr>",
            sev(s), host_link(&h), user_link(&u), esc(tool_name(&tool)), esc(&title), esc(&detail), esc(&source), ts(first)
        );
    }
    if body.is_empty() {
        return empty("Žádné nálezy.");
    }
    format!("<table><tr><th>Riziko</th><th>Stanice</th><th>Uživatel</th><th>Nástroj</th><th>Nález</th><th>Soubor</th><th>Poprvé</th></tr>{body}</table>")
}

pub fn activity_table(c: &Connection, filter: &str, p: P, min_sev: i64, limit: u32) -> String {
    let sql = format!(
        "SELECT ts, hostname, user, agent, chain, cmdline, tags, severity, count FROM activity
         WHERE severity>={min_sev} AND {filter} ORDER BY ts DESC LIMIT {limit}"
    );
    let Ok(mut st) = c.prepare(&sql) else { return empty("chyba dotazu") };
    let rows = st.query_map(p, |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?,
            r.get::<_, String>(5)?, r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?))
    });
    let mut body = String::new();
    for (t, h, u, agent, chain, cmd, tg, s, n) in rows.into_iter().flatten().flatten() {
        let times = if n > 1 { format!(" <span class=\"muted\">×{n}</span>") } else { String::new() };
        let _ = write!(
            body,
            "<tr><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><div class=\"muted\">{}</div><code>{}</code>{times}</td><td>{}</td></tr>",
            ts(t), sev(s), host_link(&h), user_link(&u), esc(tool_name(&agent)), esc(&chain), esc(&cmd), tags(&tg)
        );
    }
    if body.is_empty() {
        return empty("Žádné záznamy.");
    }
    format!("<table><tr><th>Čas</th><th>Riziko</th><th>Stanice</th><th>Uživatel</th><th>AI agent</th><th>Proces a příkaz</th><th>Štítky</th></tr>{body}</table>")
}

pub fn installs_table(c: &Connection, filter: &str, p: P, show_host: bool) -> String {
    let sql = format!(
        "SELECT hostname, user, tool, name, category, version, source, sessions_7d, last_used, first_seen FROM installs
         WHERE {filter} ORDER BY category='model', name, hostname"
    );
    let Ok(mut st) = c.prepare(&sql) else { return empty("chyba dotazu") };
    let rows = st.query_map(p, |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?,
            r.get::<_, String>(5)?, r.get::<_, String>(6)?, r.get::<_, Option<i64>>(7)?, r.get::<_, Option<i64>>(8)?, r.get::<_, i64>(9)?))
    });
    let mut body = String::new();
    for (h, u, tool, name, cat, ver, src, s7, last, first) in rows.into_iter().flatten().flatten() {
        let host_col = if show_host { format!("<td>{}</td>", host_link(&h)) } else { String::new() };
        let sessions = match (s7, last) {
            (Some(n), Some(l)) => format!("{n} <span class=\"muted\">(naposledy {})</span>", ts(l)),
            (Some(n), None) => n.to_string(),
            _ => "<span class=\"muted\">–</span>".into(),
        };
        let _ = write!(
            body,
            "<tr>{host_col}<td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono muted\">{}</td><td class=\"num\">{}</td></tr>",
            user_link(&u), tool_link(&tool, &name), esc(&cat), esc(&ver), sessions, esc(&src), ts(first)
        );
    }
    if body.is_empty() {
        return empty("Žádné AI nástroje.");
    }
    let host_th = if show_host { "<th>Stanice</th>" } else { "" };
    format!("<table><tr>{host_th}<th>Uživatel</th><th>Nástroj</th><th>Typ</th><th>Verze</th><th>Relace za 7 dní</th><th>Nalezeno v</th><th>Poprvé</th></tr>{body}</table>")
}

pub fn mcp_table(c: &Connection, filter: &str, p: P, show_host: bool) -> String {
    let sql = format!(
        "SELECT hostname, user, client, name, transport, command, args, url, env_keys, tags, auto_approve, source FROM mcp
         WHERE {filter} ORDER BY hostname, client, name"
    );
    let Ok(mut st) = c.prepare(&sql) else { return empty("chyba dotazu") };
    let rows = st.query_map(p, |r| {
        let mut v: Vec<String> = Vec::with_capacity(12);
        for i in 0..12 {
            v.push(r.get(i)?);
        }
        Ok(v)
    });
    let mut body = String::new();
    for v in rows.into_iter().flatten().flatten() {
        let host_col = if show_host { format!("<td>{}</td>", host_link(&v[0])) } else { String::new() };
        let target = if v[7].is_empty() { format!("{} {}", v[5], v[6]) } else { v[7].clone() };
        let auto = if v[10].is_empty() { String::new() } else { format!("<div><span class=\"b high\">auto-schválení</span> <code>{}</code></div>", esc(&v[10])) };
        let env = if v[8].is_empty() { String::new() } else { format!("<div class=\"muted\">env: {}</div>", esc(&v[8])) };
        let _ = write!(
            body,
            "<tr>{host_col}<td>{}</td><td>{}</td><td><b>{}</b></td><td><code>{}</code>{env}{auto}</td><td>{}</td><td class=\"mono muted\">{}</td></tr>",
            user_link(&v[1]), esc(tool_name(&v[2])), esc(&v[3]), esc(&target), tags(&v[9]), esc(&v[11])
        );
    }
    if body.is_empty() {
        return empty("Žádné MCP servery.");
    }
    let host_th = if show_host { "<th>Stanice</th>" } else { "" };
    format!("<table><tr>{host_th}<th>Uživatel</th><th>Klient</th><th>Server</th><th>Spouští</th><th>Schopnosti</th><th>Soubor</th></tr>{body}</table>")
}

pub fn usage_table(c: &Connection, filter: &str, p: P, days: i64) -> String {
    let since = (chrono::Local::now() - chrono::Duration::days(days)).format("%Y-%m-%d").to_string();
    let sql = format!(
        "SELECT tool, user, SUM(seconds), COUNT(DISTINCT day), MAX(day) FROM usage WHERE day>='{since}' AND {filter}
         GROUP BY tool, user ORDER BY SUM(seconds) DESC"
    );
    let Ok(mut st) = c.prepare(&sql) else { return empty("chyba dotazu") };
    let rows = st.query_map(p, |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, String>(4)?)));
    let mut body = String::new();
    for (tool, u, secs, d, last) in rows.into_iter().flatten().flatten() {
        let _ = write!(body, "<tr><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{d}</td><td class=\"num\">{}</td></tr>", tool_link(&tool, tool_name(&tool)), user_link(&u), dur(secs), esc(&last));
    }
    if body.is_empty() {
        return empty("Žádná zaznamenaná doba běhu.");
    }
    format!("<table><tr><th>Nástroj</th><th>Uživatel</th><th>Doba běhu ({days} dní)</th><th>Dní</th><th>Naposledy</th></tr>{body}</table>")
}

// ---------------------------------------------------------------- pages

fn count(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap_or(0)
}

pub fn overview(c: &Connection, now: i64) -> String {
    let day = now - 86400;
    let week = (chrono::Local::now() - chrono::Duration::days(7)).format("%Y-%m-%d").to_string();
    let hosts = count(c, "SELECT COUNT(*) FROM hosts");
    let online = count(c, &format!("SELECT COUNT(*) FROM hosts WHERE last_seen>={day}"));
    let ai_hosts = count(c, "SELECT COUNT(DISTINCT hostname) FROM installs WHERE category!='model'");
    let ai_users = count(c, "SELECT COUNT(DISTINCT user) FROM installs WHERE user!='' AND category!='model'");
    let high = count(c, "SELECT COUNT(*) FROM findings WHERE active=1 AND severity=3");
    let high_hosts = count(c, "SELECT COUNT(DISTINCT hostname) FROM findings WHERE active=1 AND severity=3");
    let cmds = count(c, &format!("SELECT COUNT(*) FROM activity WHERE severity>=3 AND ts>={}", now - 7 * 86400));

    let mut b = String::from("<h1>Přehled používání AI ve firmě</h1><div class=\"kpis\">");
    let pct = if hosts > 0 { ai_hosts * 100 / hosts } else { 0 };
    for (v, l, cls) in [
        (format!("{online} / {hosts}"), "stanic hlásí (24 h / celkem)".to_string(), ""),
        (format!("{ai_hosts}"), format!("stanic s AI nástrojem ({pct} %)"), ""),
        (format!("{ai_users}"), "uživatelů s AI nástrojem".to_string(), ""),
        (format!("{high}"), format!("vysokých rizik na {high_hosts} stanicích"), "high"),
        (format!("{cmds}"), "rizikových příkazů agentů (7 dní)".to_string(), "high"),
    ] {
        let _ = write!(b, "<div class=\"kpi {cls}\"><div class=\"v\">{v}</div><div class=\"l\">{}</div></div>", esc(&l));
    }
    b.push_str("</div>");

    // Tools by reach and time.
    b.push_str("<div class=\"grid2\"><div><h2>Nejrozšířenější nástroje</h2>");
    let sql = format!(
        "SELECT i.tool, MIN(i.name), i.category, COUNT(DISTINCT i.hostname), COUNT(DISTINCT NULLIF(i.user,'')),
                (SELECT COALESCE(SUM(seconds),0) FROM usage u WHERE u.tool=i.tool AND u.day>='{week}')
         FROM installs i WHERE i.category!='model' GROUP BY i.tool ORDER BY 4 DESC, 5 DESC, i.tool LIMIT 25"
    );
    let mut reach = Vec::new();
    let mut t = String::new();
    if let Ok(mut st) = c.prepare(&sql) {
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?)));
        for (id, name, cat, h, u, secs) in rows.into_iter().flatten().flatten() {
            let _ = write!(t, "<tr><td>{}</td><td class=\"muted\">{}</td><td class=\"num\">{h}</td><td class=\"num\">{u}</td><td class=\"num\">{}</td></tr>", tool_link(&id, &name), esc(&cat), dur(secs));
            reach.push((name, h as u64));
        }
    }
    if t.is_empty() {
        b.push_str(&empty("Zatím žádná data. Nainstalujte agenta na stanice."));
    } else {
        let chart = bar_chart("Nejrozšířenější nástroje", "Nástroj", "Počet stanic", &reach, Orientation::Horizontal);
        let _ = write!(b, "<div class=\"chart\">{chart}</div><table><tr><th>Nástroj</th><th>Typ</th><th>Stanic</th><th>Uživatelů</th><th>Běh 7 dní</th></tr>{t}</table>");
    }
    b.push_str("</div><div><h2>Webové AI služby (DNS, 7 dní)</h2>");
    let sql = format!("SELECT service, COUNT(DISTINCT hostname), SUM(samples) FROM web WHERE day>='{week}' GROUP BY service ORDER BY 2 DESC, 3 DESC LIMIT 25");
    let mut t = String::new();
    if let Ok(mut st) = c.prepare(&sql) {
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)));
        for (svc, h, s) in rows.into_iter().flatten().flatten() {
            let _ = write!(t, "<tr><td>{}</td><td class=\"num\">{h}</td><td class=\"num\">{s}</td></tr>", esc(&svc));
        }
    }
    if t.is_empty() {
        b.push_str(&empty("Zatím žádná data."));
    } else {
        let _ = write!(b, "<table><tr><th>Služba</th><th>Stanic</th><th>Vzorků</th></tr>{t}</table>");
    }
    b.push_str("</div></div>");

    b.push_str("<h2>Vysoká a střední rizika</h2>");
    b.push_str(&findings_table(c, "1=1", &[], 2, 50));
    b.push_str("<h2>Rizikové příkazy spuštěné AI agenty</h2>");
    b.push_str(&activity_table(c, "1=1", &[], 2, 30));
    layout("Přehled", "/", &b)
}

/// Download box for the agent build the server offers, with the number of
/// recently seen stations that run a different build.
pub fn agent_banner(c: &Connection, available: Option<&str>, now: i64) -> String {
    let Some(v) = available else {
        return "<div class=\"banner muted\">Agent ke stažení na serveru není (sestavte ho přes <code>bash build.sh update</code>).</div>".into();
    };
    let other: i64 = c
        .query_row("SELECT COUNT(*) FROM hosts WHERE agent_version != ?1 AND last_seen >= ?2", rusqlite::params![v, now - 30 * 86400], |r| r.get(0))
        .unwrap_or(0);
    let note = if other > 0 { format!(" · <span class=\"b medium\">{other} stanic má jinou verzi</span>") } else { " · všechny stanice mají tuto verzi".into() };
    format!(
        "<div class=\"banner\">Agent ke stažení: <b>{}</b> · <a href=\"/download/ao-agent.exe\">ao-agent.exe</a> · <a href=\"/download/Install-AOAgent.ps1\">Install-AOAgent.ps1</a> · <a href=\"/download/Uninstall-AOAgent.ps1\">Uninstall-AOAgent.ps1</a>{note}</div>",
        esc(v)
    )
}

/// Put a banner at the top of a rendered page.
pub fn with_banner(page: String, banner: &str) -> String {
    page.replacen("<main>", &format!("<main>{banner}"), 1)
}

pub fn hosts(c: &Connection, now: i64, available: Option<&str>) -> String {
    let sql = "SELECT h.hostname, h.domain, h.os, h.agent_version, h.ip, h.last_seen, h.sessions,
                (SELECT COUNT(DISTINCT tool) FROM installs i WHERE i.hostname=h.hostname AND i.category!='model'),
                (SELECT GROUP_CONCAT(DISTINCT name) FROM (SELECT name FROM installs i WHERE i.hostname=h.hostname AND i.category NOT IN ('model','ide-extension') LIMIT 6)),
                (SELECT COUNT(*) FROM findings f WHERE f.hostname=h.hostname AND f.active=1 AND f.severity=3),
                (SELECT COUNT(*) FROM findings f WHERE f.hostname=h.hostname AND f.active=1 AND f.severity=2)
               FROM hosts h ORDER BY 10 DESC, 11 DESC, 8 DESC, h.hostname";
    let mut body = String::new();
    if let Ok(mut st) = c.prepare(sql) {
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?, r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, Option<String>>(8)?, r.get::<_, i64>(9)?, r.get::<_, i64>(10)?))
        });
        for (h, dom, os, ver, ip, last, sess, ntools, names, high, med) in rows.into_iter().flatten().flatten() {
            let users: Vec<proto::Session> = serde_json::from_str(&sess).unwrap_or_default();
            let users = users.iter().map(|s| user_link(&s.user)).collect::<Vec<_>>().join(", ");
            let risk = format!("{}{}", if high > 0 { format!("<span class=\"b high\">{high} vys.</span> ") } else { String::new() }, if med > 0 { format!("<span class=\"b medium\">{med} stř.</span>") } else { String::new() });
            let stale = if now - last > 86400 { " class=\"muted\"" } else { "" };
            let _ = write!(
                body,
                "<tr><td><b>{}</b><div class=\"muted\">{}</div></td><td>{users}</td><td class=\"num\">{ntools}</td><td>{}</td><td>{risk}</td><td{stale}>{}</td><td class=\"muted\">{}<br>{} · agent {}{}</td></tr>",
                host_link(&h), esc(&dom), esc(&names.unwrap_or_default().replace(',', ", ")), ago(last, now), esc(&os), esc(&ip), esc(&ver),
                if available.is_some_and(|a| a != ver) { " <span class=\"b medium\">jiná verze</span>" } else { "" }
            );
        }
    }
    let table = if body.is_empty() {
        empty("Zatím se nepřihlásila žádná stanice.")
    } else {
        format!("<table><tr><th>Stanice</th><th>Přihlášení uživatelé</th><th>AI nástrojů</th><th>Nástroje</th><th>Rizika</th><th>Naposledy</th><th>Systém</th></tr>{body}</table>")
    };
    layout("Stanice", "/hosts", &format!("<h1>Stanice</h1><p class=\"muted\">Export: <a href=\"/export/hosts.csv\">stanice</a> · <a href=\"/export/installs.csv\">inventář</a> · <a href=\"/export/findings.csv\">rizika</a> · <a href=\"/export/activity.csv\">příkazy</a> · <a href=\"/export/usage.csv\">doba běhu</a></p>{table}"))
}

pub fn host(c: &Connection, h: &str, now: i64) -> Option<String> {
    let row = c.query_row(
        "SELECT domain, os, agent_version, ip, first_seen, last_seen, sessions, profiles, errors, reports FROM hosts WHERE hostname=?1",
        [h],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?, r.get::<_, String>(6)?, r.get::<_, String>(7)?, r.get::<_, String>(8)?, r.get::<_, i64>(9)?)),
    ).ok()?;
    let (dom, os, ver, ip, first, last, sess, profs, errs, reports) = row;
    let sessions: Vec<proto::Session> = serde_json::from_str(&sess).unwrap_or_default();
    let profiles: Vec<String> = serde_json::from_str(&profs).unwrap_or_default();
    let errors: Vec<String> = serde_json::from_str(&errs).unwrap_or_default();
    let p: P = &[&h];
    let mut b = format!("<h1>{}</h1>", esc(h));
    let _ = write!(
        b,
        "<table><tr><th>Doména</th><td>{}</td><th>Systém</th><td>{}</td><th>IP</th><td>{}</td></tr>\
         <tr><th>Přihlášeni</th><td>{}</td><th>Profily</th><td>{}</td><th>Agent</th><td>{} · {} hlášení</td></tr>\
         <tr><th>Poprvé</th><td>{}</td><th>Naposledy</th><td>{} ({})</td><th></th><td><form class=\"inline\" method=\"post\" action=\"/host/{}/delete\"><button title=\"Smaže data stanice ze serveru\">Smazat stanici</button></form></td></tr></table>",
        esc(&dom), esc(&os), esc(&ip),
        sessions.iter().map(|s| format!("{} <span class=\"muted\">({})</span>", user_link(&s.user), esc(&s.state))).collect::<Vec<_>>().join(", "),
        profiles.iter().map(|u| user_link(u)).collect::<Vec<_>>().join(", "),
        esc(&ver), reports, ts(first), ts(last), ago(last, now), enc(h)
    );
    if !errors.is_empty() {
        let _ = write!(b, "<h2>Upozornění agenta</h2><ul>{}</ul>", errors.iter().map(|e| format!("<li class=\"mono\">{}</li>", esc(e))).collect::<String>());
    }
    b.push_str("<h2>Rizikové nastavení</h2>");
    b.push_str(&findings_table(c, "hostname=?1", p, 0, 500));
    b.push_str("<h2>Nainstalované AI nástroje</h2>");
    b.push_str(&installs_table(c, "hostname=?1", p, false));
    b.push_str("<h2>MCP servery (nástroje připojené k AI)</h2>");
    b.push_str(&mcp_table(c, "hostname=?1", p, false));
    b.push_str("<div class=\"grid2\"><div><h2>Doba běhu AI aplikací (30 dní)</h2>");
    b.push_str(&usage_table(c, "hostname=?1", p, 30));
    b.push_str("</div><div><h2>Webové AI (DNS, 30 dní)</h2>");
    let since = (chrono::Local::now() - chrono::Duration::days(30)).format("%Y-%m-%d").to_string();
    let mut t = String::new();
    if let Ok(mut st) = c.prepare(&format!("SELECT service, domain, COUNT(DISTINCT day), MAX(day) FROM web WHERE hostname=?1 AND day>='{since}' GROUP BY service, domain ORDER BY 3 DESC")) {
        let rows = st.query_map([h], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?)));
        for (svc, d, days, lastday) in rows.into_iter().flatten().flatten() {
            let _ = write!(t, "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"num\">{days}</td><td class=\"num\">{}</td></tr>", esc(&svc), esc(&d), esc(&lastday));
        }
    }
    b.push_str(&if t.is_empty() { empty("Žádné záznamy.") } else { format!("<table><tr><th>Služba</th><th>Doména</th><th>Dní</th><th>Naposledy</th></tr>{t}</table>") });
    b.push_str("</div></div><h2>Příkazy spuštěné AI agenty</h2>");
    b.push_str(&activity_table(c, "hostname=?1", p, 0, 300));
    Some(layout(h, "/hosts", &b))
}

pub fn users(c: &Connection) -> String {
    let week = (chrono::Local::now() - chrono::Duration::days(7)).format("%Y-%m-%d").to_string();
    let sql = format!(
        "WITH u AS (SELECT user FROM installs WHERE user!='' UNION SELECT user FROM findings WHERE user!='' AND active=1 UNION SELECT user FROM usage WHERE user!='')
         SELECT u.user,
           (SELECT GROUP_CONCAT(DISTINCT hostname) FROM installs i WHERE i.user=u.user),
           (SELECT COUNT(DISTINCT tool) FROM installs i WHERE i.user=u.user AND category!='model'),
           (SELECT GROUP_CONCAT(DISTINCT name) FROM (SELECT name FROM installs i WHERE i.user=u.user AND category NOT IN ('model') LIMIT 8)),
           (SELECT COUNT(*) FROM findings f WHERE f.user=u.user AND active=1 AND severity=3),
           (SELECT COUNT(*) FROM findings f WHERE f.user=u.user AND active=1 AND severity=2),
           (SELECT COALESCE(SUM(seconds),0) FROM usage s WHERE s.user=u.user AND day>='{week}')
         FROM u ORDER BY 5 DESC, 7 DESC, 3 DESC"
    );
    let mut body = String::new();
    if let Ok(mut st) = c.prepare(&sql) {
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?)));
        for (u, hosts, n, names, high, med, secs) in rows.into_iter().flatten().flatten() {
            let hosts = hosts.unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(host_link).collect::<Vec<_>>().join(", ");
            let risk = format!("{}{}", if high > 0 { format!("<span class=\"b high\">{high} vys.</span> ") } else { String::new() }, if med > 0 { format!("<span class=\"b medium\">{med} stř.</span>") } else { String::new() });
            let _ = write!(body, "<tr><td>{}</td><td>{hosts}</td><td class=\"num\">{n}</td><td>{}</td><td>{risk}</td><td class=\"num\">{}</td></tr>", user_link(&u), esc(&names.unwrap_or_default().replace(',', ", ")), dur(secs));
        }
    }
    let table = if body.is_empty() { empty("Zatím žádná data.") } else { format!("<table><tr><th>Uživatel</th><th>Stanice</th><th>AI nástrojů</th><th>Nástroje</th><th>Rizika</th><th>Běh 7 dní</th></tr>{body}</table>") };
    layout("Uživatelé", "/users", &format!("<h1>Uživatelé</h1>{table}"))
}

pub fn user(c: &Connection, u: &str) -> String {
    let p: P = &[&u];
    let mut b = format!("<h1>{}</h1>", esc(u));
    b.push_str("<h2>Rizikové nastavení</h2>");
    b.push_str(&findings_table(c, "user=?1", p, 0, 500));
    b.push_str("<h2>AI nástroje</h2>");
    b.push_str(&installs_table(c, "user=?1", p, true));
    b.push_str("<h2>MCP servery</h2>");
    b.push_str(&mcp_table(c, "user=?1", p, true));
    b.push_str("<h2>Doba běhu (30 dní)</h2>");
    b.push_str(&usage_table(c, "user=?1", p, 30));
    b.push_str("<h2>Příkazy spuštěné AI agenty</h2>");
    b.push_str(&activity_table(c, "user=?1", p, 0, 300));
    layout(u, "/users", &b)
}

pub fn tools(c: &Connection) -> String {
    let month = (chrono::Local::now() - chrono::Duration::days(30)).format("%Y-%m-%d").to_string();
    let sql = format!(
        "SELECT i.tool, MIN(i.name), i.category, COUNT(DISTINCT i.hostname), COUNT(DISTINCT NULLIF(i.user,'')), GROUP_CONCAT(DISTINCT NULLIF(i.version,'')),
            (SELECT COALESCE(SUM(seconds),0) FROM usage u WHERE u.tool=i.tool AND u.day>='{month}'),
            (SELECT COUNT(*) FROM findings f WHERE f.tool=i.tool AND f.active=1 AND f.severity>=2)
         FROM installs i GROUP BY i.tool ORDER BY i.category='model', 4 DESC"
    );
    let mut body = String::new();
    if let Ok(mut st) = c.prepare(&sql) {
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?, r.get::<_, Option<String>>(5)?, r.get::<_, i64>(6)?, r.get::<_, i64>(7)?)));
        for (id, name, cat, h, u, vers, secs, risks) in rows.into_iter().flatten().flatten() {
            let vers: String = vers.unwrap_or_default().split(',').take(5).collect::<Vec<_>>().join(", ");
            let risk = if risks > 0 { format!("<span class=\"b high\">{risks}</span>") } else { String::new() };
            let _ = write!(body, "<tr><td>{}</td><td class=\"muted\">{}</td><td class=\"num\">{h}</td><td class=\"num\">{u}</td><td class=\"num\">{}</td><td>{risk}</td><td class=\"muted\">{}</td></tr>", tool_link(&id, &name), esc(&cat), dur(secs), esc(&vers));
        }
    }
    let table = if body.is_empty() { empty("Zatím žádná data.") } else { format!("<table><tr><th>Nástroj</th><th>Typ</th><th>Stanic</th><th>Uživatelů</th><th>Běh 30 dní</th><th>Rizika</th><th>Verze</th></tr>{body}</table>") };
    layout("Nástroje", "/tools", &format!("<h1>AI nástroje</h1>{table}"))
}

pub fn tool(c: &Connection, id: &str) -> String {
    let p: P = &[&id];
    let name: String = c.query_row("SELECT MIN(name) FROM installs WHERE tool=?1", [id], |r| r.get::<_, Option<String>>(0)).ok().flatten().unwrap_or_else(|| tool_name(id).to_string());
    let mut b = format!("<h1>{}</h1><h2>Kde je nainstalován</h2>", esc(&name));
    b.push_str(&installs_table(c, "tool=?1", p, true));
    b.push_str("<h2>Rizikové nastavení</h2>");
    b.push_str(&findings_table(c, "tool=?1", p, 0, 500));
    b.push_str("<h2>Doba běhu podle uživatelů (30 dní)</h2>");
    b.push_str(&usage_table(c, "tool=?1", p, 30));
    b.push_str("<h2>Příkazy spuštěné tímto nástrojem</h2>");
    b.push_str(&activity_table(c, "agent=?1", p, 0, 300));
    layout(&name, "/tools", &b)
}

fn sev_filters(base: &str, min: i64) -> String {
    let mut s = String::from("<p class=\"filters\">");
    for (v, l) in [(3, "jen vysoká"), (2, "střední a vyšší"), (1, "nízká a vyšší"), (0, "vše")] {
        if v == min {
            let _ = write!(s, "<b>{l}</b> ");
        } else {
            let _ = write!(s, "<a href=\"{base}?min={v}\">{l}</a>");
        }
    }
    s.push_str("</p>");
    s
}

pub fn findings(c: &Connection, min: i64) -> String {
    let b = format!("<h1>Rizikové nastavení AI nástrojů</h1>{}{}", sev_filters("/findings", min), findings_table(c, "1=1", &[], min, 2000));
    layout("Rizika", "/findings", &b)
}

pub fn activity(c: &Connection, min: i64) -> String {
    let b = format!(
        "<h1>Příkazy spuštěné AI agenty</h1><p class=\"muted\">Procesy, které spustil AI agent (Claude Code, Codex, Cursor, MCP servery…). U editorů jako VS Code a Cursor se zaznamenávají jen rizikové příkazy, protože jejich terminál používá i sám uživatel.</p>{}{}",
        sev_filters("/activity", min),
        activity_table(c, "1=1", &[], min, 1000)
    );
    layout("Příkazy agentů", "/activity", &b)
}

pub fn mcp(c: &Connection) -> String {
    let b = format!("<h1>MCP servery</h1><p class=\"muted\">Nástroje, které uživatelé připojili k AI asistentům. Štítky odhadují schopnosti podle názvu a příkazu.</p>{}", mcp_table(c, "1=1", &[], true));
    layout("MCP servery", "/mcp", &b)
}

pub fn web(c: &Connection) -> String {
    let since = (chrono::Local::now() - chrono::Duration::days(30)).format("%Y-%m-%d").to_string();
    let mut t = String::new();
    if let Ok(mut st) = c.prepare(&format!("SELECT service, hostname, COUNT(DISTINCT day), MAX(day) FROM web WHERE day>='{since}' GROUP BY service, hostname ORDER BY service, 3 DESC")) {
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?)));
        for (svc, h, days, last) in rows.into_iter().flatten().flatten() {
            let _ = write!(t, "<tr><td>{}</td><td>{}</td><td class=\"num\">{days}</td><td class=\"num\">{}</td></tr>", esc(&svc), host_link(&h), esc(&last));
        }
    }
    let table = if t.is_empty() { empty("Zatím žádná data.") } else { format!("<table><tr><th>Služba</th><th>Stanice</th><th>Dní s výskytem</th><th>Naposledy</th></tr>{t}</table>") };
    let b = format!("<h1>Webové AI služby</h1><p class=\"muted\">Podle DNS cache stanice (vzorek každých 5 minut). Ukazuje, že se stanice k službě připojila, ne kdo a k čemu ji použil.</p>{table}");
    layout("Webové AI", "/web", &b)
}

// ---------------------------------------------------------------- CSV

fn csv_cell(s: &str) -> String {
    // Leading =,+,-,@ would be evaluated as formulas by Excel.
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub fn export(c: &Connection, kind: &str) -> Option<String> {
    let sql = match kind {
        "hosts" => "SELECT hostname, domain, os, agent_version, ip, datetime(first_seen,'unixepoch','localtime'), datetime(last_seen,'unixepoch','localtime'), sessions FROM hosts ORDER BY hostname",
        "installs" => "SELECT hostname, user, tool, name, category, version, source, sessions_7d, datetime(last_used,'unixepoch','localtime') FROM installs ORDER BY hostname, user, name",
        "findings" => "SELECT hostname, user, tool, severity, code, title, detail, source, datetime(first_seen,'unixepoch','localtime'), datetime(last_seen,'unixepoch','localtime'), active FROM findings ORDER BY severity DESC, hostname",
        "activity" => "SELECT datetime(ts,'unixepoch','localtime'), hostname, user, agent, process, cmdline, chain, tags, severity, count FROM activity ORDER BY ts DESC LIMIT 100000",
        "usage" => "SELECT day, hostname, user, tool, seconds FROM usage ORDER BY day DESC, hostname",
        "mcp" => "SELECT hostname, user, client, name, transport, command, args, url, tags, auto_approve, source FROM mcp ORDER BY hostname",
        "web" => "SELECT day, hostname, service, domain, samples FROM web ORDER BY day DESC, hostname",
        _ => return None,
    };
    let mut st = c.prepare(sql).ok()?;
    let cols: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
    let n = cols.len();
    let mut out = String::from("\u{feff}");
    out.push_str(&cols.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(";"));
    out.push_str("\r\n");
    let mut rows = st.query([]).ok()?;
    while let Ok(Some(row)) = rows.next() {
        let mut cells = Vec::with_capacity(n);
        for i in 0..n {
            let v: rusqlite::types::Value = row.get(i).unwrap_or(rusqlite::types::Value::Null);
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
    Some(out)
}
