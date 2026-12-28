//! Server-rendered Czech dashboard. No JavaScript, no external assets.

use std::fmt::Write as _;

use chrono::TimeZone;
use rusqlite::Connection;
use crate::filters::View;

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
.filters,.pager{display:flex;align-items:end;gap:14px;flex-wrap:wrap;margin:12px 0 18px}
.filters label{display:grid;gap:4px;color:var(--muted);font-size:13px}
.filters select,.filters input,.filters button{font:14px system-ui;padding:7px 10px;border:1px solid var(--line);border-radius:6px;max-width:250px}
.filters button{background:var(--accent);color:white}.filters a{line-height:34px}
.results{overflow:auto}.results th a{color:var(--ink)}.pager{align-items:center}
.empty{padding:14px;color:var(--muted);background:var(--card);border:1px dashed var(--line);border-radius:10px}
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

pub(crate) fn empty(msg: &str) -> String {
    format!("<div class=\"empty\">{}</div>", esc(msg))
}

fn findings_table(c: &Connection, v: &View) -> String {
    let columns = &[
        ("severity", "Riziko", "4"),
        ("host", "Stanice", "1"),
        ("user", "Uživatel", "2"),
        ("tool", "Nástroj", "3"),
        ("title", "Nález", "5"),
        ("source", "Soubor", "7"),
        ("first", "Poprvé", "8"),
    ];
    let sql = "SELECT hostname,user,tool,severity,title,detail,source,first_seen,last_seen FROM findings
        WHERE (?6='' OR hostname=?6) AND (?7='' OR user=?7) AND (?8='' OR tool=?8)";
    v.table(c, "findings", sql, columns, "4 DESC,last_seen DESC,1,2,3,code,6", "Žádné nálezy.", |r, body| {
        let (h, u, tool, s, title, detail, source, first, _last) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
            r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?
        );
        let _ = write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}<div class=\"mono muted\">{}</div></td><td class=\"mono muted\">{}</td><td class=\"num\">{}</td></tr>",
            sev(s), host_link(&h), user_link(&u), esc(tool_name(&tool)), esc(&title), esc(&detail), esc(&source), ts(first)
        );
        Ok(())
    })
}

fn activity_table(c: &Connection, v: &View) -> String {
    let columns = &[
        ("time", "Poslední výskyt", "1"),
        ("severity", "Riziko", "8"),
        ("host", "Stanice", "2"),
        ("user", "Uživatel", "3"),
        ("tool", "AI agent", "4"),
        ("command", "Proces a příkaz", "6"),
        ("tags", "Štítky", "7"),
        ("count", "Počet", "9"),
    ];
    let group = "GROUP BY hostname,user,agent,process,chain,cmdline,tags,severity";
    let mut sql = String::from("SELECT MAX(ts),hostname,user,agent,chain,cmdline,tags,severity,SUM(count) FROM activity");
    if v.first_activity_page() {
        // The 26th group in a recent sample gives a lower bound including
        // pagination lookahead. Include ties and fall back to all stations if
        // the sample is too small. Count the full history on those stations.
        let _ = write!(sql, " WHERE hostname IN (
            SELECT hostname FROM activity WHERE ts >= COALESCE((
                SELECT MAX(ts) FROM (SELECT * FROM activity ORDER BY ts DESC LIMIT 128)
                {group} ORDER BY 1 DESC LIMIT 1 OFFSET {}
            ), ?1))", crate::filters::PAGE_SIZE);
    }
    let _ = write!(sql, " {group}");
    v.table(c, "activity", &sql, columns, "1 DESC,MAX(id) DESC", "Žádné záznamy.", |r, body| {
        let (t, h, u, agent, chain, cmd, tg, s, n) = (
            r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
            r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?
        );

        let _ = write!(
            body,
            "<tr><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><div class=\"muted\">{}</div><code>{}</code></td><td>{}</td><td class=\"num\">×{n}</td></tr>",
            ts(t), sev(s), host_link(&h), user_link(&u), esc(tool_name(&agent)), esc(&chain), esc(&cmd), tags(&tg)
        );
        Ok(())
    })
}

fn installs_table(c: &Connection, v: &View, show_host: bool) -> String {
    let columns = &[
        ("host", "Stanice", "1"),
        ("user", "Uživatel", "2"),
        ("name", "Nástroj", "4"),
        ("category", "Typ", "5"),
        ("version", "Verze", "6"),
        ("sessions", "Relace za 7 dní", "8"),
        ("source", "Nalezeno v", "7"),
        ("first", "Poprvé", "10"),
    ];
    let sql = "SELECT hostname,user,tool,name,category,version,source,sessions_7d,last_used,first_seen FROM installs
        WHERE (?6='' OR hostname=?6) AND (?7='' OR user=?7) AND (?8='' OR tool=?8)";
    v.table(c, "installs", sql, if show_host { columns } else { &columns[1..] }, "category='model',4,1,2,3", "Žádné AI nástroje.", |r, body| {
        let (h, u, tool, name, cat, ver, src, s7, last, first) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
            r.get::<_, String>(6)?, r.get::<_, Option<i64>>(7)?, r.get::<_, Option<i64>>(8)?,
            r.get::<_, i64>(9)?
        );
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
        Ok(())
    })
}

fn mcp_table(c: &Connection, v: &View, show_host: bool) -> String {
    let columns = &[
        ("host", "Stanice", "1"),
        ("user", "Uživatel", "2"),
        ("tool", "Klient", "3"),
        ("name", "Server", "4"),
        ("command", "Spouští", "command||args||url"),
        ("tags", "Schopnosti", "10"),
        ("source", "Soubor", "12"),
    ];
    let sql = "SELECT hostname,user,client,name,transport,command,args,url,env_keys,tags,auto_approve,source
        FROM mcp WHERE (?6='' OR hostname=?6) AND (?7='' OR user=?7)";
    v.table(c, "mcp", sql, if show_host { columns } else { &columns[1..] }, "1,3,4,seq", "Žádné MCP servery.", |r, body| {
        let v = (0..12).map(|i| r.get::<_,String>(i)).collect::<rusqlite::Result<Vec<_>>>()?;
        let host_col = if show_host { format!("<td>{}</td>", host_link(&v[0])) } else { String::new() };
        let target = if v[7].is_empty() { format!("{} {}", v[5], v[6]) } else { v[7].clone() };
        let auto = if v[10].is_empty() { String::new() } else { format!("<div><span class=\"b high\">auto-schválení</span> <code>{}</code></div>", esc(&v[10])) };
        let env = if v[8].is_empty() { String::new() } else { format!("<div class=\"muted\">env: {}</div>", esc(&v[8])) };
        let _ = write!(
            body,
            "<tr>{host_col}<td>{}</td><td>{}</td><td><b>{}</b></td><td><code>{}</code>{env}{auto}</td><td>{}</td><td class=\"mono muted\">{}</td></tr>",
            user_link(&v[1]), esc(tool_name(&v[2])), esc(&v[3]), esc(&target), tags(&v[9]), esc(&v[11])
        );
        Ok(())
    })
}

fn usage_table(c: &Connection, v: &View) -> String {
    let columns = &[
        ("tool", "Nástroj", "1"),
        ("user", "Uživatel", "2"),
        ("seconds", "Doba běhu", "3"),
        ("days", "Dní", "4"),
        ("last", "Naposledy", "5"),
    ];
    let sql = "SELECT tool,user,SUM(seconds),COUNT(DISTINCT day),MAX(day) FROM usage
        WHERE (?6='' OR hostname=?6) AND (?7='' OR user=?7) AND (?8='' OR tool=?8) GROUP BY tool,user";
    v.table(c, "usage", sql, columns, "3 DESC,1,2", "Žádná zaznamenaná doba běhu.", |r, body| {
        let (tool, u, secs, d, last) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?, r.get::<_, String>(4)?
        );
        let _ = write!(body, "<tr><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{d}</td><td class=\"num\">{}</td></tr>", tool_link(&tool, tool_name(&tool)), user_link(&u), dur(secs), esc(&last));
        Ok(())
    })
}

pub fn overview(c: &Connection, v: &View) -> String {
    let hosts = v.count(c, "SELECT COUNT(*) FROM hosts");
    let online = v.count(c, "SELECT COUNT(*) FROM hosts WHERE last_seen>=?9-86400");
    let ai_hosts = v.count(c, "SELECT COUNT(DISTINCT hostname) FROM installs WHERE category!='model'");
    let ai_users = v.count(c, "SELECT COUNT(DISTINCT user) FROM installs WHERE user!='' AND category!='model'");
    let high = v.count(c, "SELECT COUNT(*) FROM findings WHERE severity=3");
    let high_hosts = v.count(c, "SELECT COUNT(DISTINCT hostname) FROM findings WHERE severity=3");
    let cmds = v.count(c, "SELECT COALESCE(SUM(count),0) FROM activity WHERE severity=3");

    let mut b = String::from("<h1>Přehled používání AI ve firmě</h1>");
    b.push_str(&v.panel(c));
    b.push_str("<div class=\"kpis\">");
    let pct = if hosts > 0 { ai_hosts * 100 / hosts } else { 0 };
    for (v, l, cls) in [
        (format!("{online} / {hosts}"), "stanic hlásí (24 h / celkem)".to_string(), ""),
        (format!("{ai_hosts}"), format!("stanic s AI nástrojem ({pct} %)"), ""),
        (format!("{ai_users}"), "uživatelů s AI nástrojem".to_string(), ""),
        (format!("{high}"), format!("vysokých rizik na {high_hosts} stanicích"), "high"),
        (format!("{cmds}"), "příkazů s vysokým rizikem".to_string(), "high"),
    ] {
        let _ = write!(b, "<div class=\"kpi {cls}\"><div class=\"v\">{v}</div><div class=\"l\">{}</div></div>", esc(&l));
    }
    b.push_str("</div>");

    // Tools by reach and time.
    b.push_str("<div class=\"grid2\"><div><h2>Nejrozšířenější nástroje</h2>");
    let mut reach = Vec::new();
    let columns = &[
        ("name", "Nástroj", "2"),
        ("category", "Typ", "3"),
        ("hosts", "Stanic", "4"),
        ("users", "Uživatelů", "5"),
        ("seconds", "Běh", "6"),
    ];
    let sql = "SELECT i.tool, MIN(i.name), i.category, COUNT(DISTINCT i.hostname), COUNT(DISTINCT NULLIF(i.user,'')),
                (SELECT COALESCE(SUM(seconds),0) FROM usage u WHERE u.tool=i.tool)
         FROM installs i WHERE i.category!='model' GROUP BY i.tool";
    let tools = v.table(c, "overview", sql, columns, "4 DESC,5 DESC,1", "Zatím žádná data. Nainstalujte agenta na stanice.", |r, body| {
        let (id, name, cat, h, u, secs) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?
        );
        let _ = write!(body, "<tr><td>{}</td><td class=\"muted\">{}</td><td class=\"num\">{h}</td><td class=\"num\">{u}</td><td class=\"num\">{}</td></tr>", tool_link(&id, &name), esc(&cat), dur(secs));
        reach.push((name, h as u64));
        Ok(())
    });
    if !reach.is_empty() {
        let chart = bar_chart("Nejrozšířenější nástroje", "Nástroj", "Počet stanic", &reach, Orientation::Horizontal);
        let _ = write!(b, "<div class=\"chart\">{chart}</div>");
    }
    b.push_str(&tools);
    b.push_str("</div><div><h2>Webové AI služby (DNS)</h2>");
    let columns = &[
        ("service", "Služba", "1"),
        ("hosts", "Stanic", "2"),
        ("samples", "Vzorků", "3"),
    ];
    let sql = "SELECT service, COUNT(DISTINCT hostname), SUM(samples) FROM web GROUP BY service";
    let dns = v.table(c, "overview_dns", sql, columns, "2 DESC,3 DESC,1", "Zatím žádná data.", |r, body| {
        let (svc, h, s) = (
            r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?
        );
        let _ = write!(body, "<tr><td>{}</td><td class=\"num\">{h}</td><td class=\"num\">{s}</td></tr>", esc(&svc));
        Ok(())
    });
    b.push_str(&dns);
    b.push_str("</div></div><h2>Rizikové nastavení</h2>");
    b.push_str(&findings_table(c, v));
    b.push_str("<h2>Příkazy spuštěné AI agenty</h2>");
    b.push_str(&activity_table(c, v));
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

pub fn hosts(c: &Connection, v: &View, available: Option<&str>) -> String {
    let panel = v.panel(c);
    let now = v.now;
    let columns = &[
        ("host", "Stanice", "1"),
        ("user", "Přihlášení uživatelé", "7"),
        ("count", "AI nástrojů", "8"),
        ("tools", "Nástroje", "9"),
        ("risk", "Rizika", "10"),
        ("last", "Naposledy", "6"),
        ("os", "Systém", "3"),
    ];
    let sql = "SELECT h.hostname, h.domain, h.os, h.agent_version, h.ip, h.last_seen, h.sessions,
                (SELECT COUNT(DISTINCT tool) FROM installs i WHERE i.hostname=h.hostname AND i.category!='model'),
                (SELECT GROUP_CONCAT(DISTINCT name) FROM (SELECT name FROM installs i WHERE i.hostname=h.hostname AND i.category NOT IN ('model','ide-extension') LIMIT 6)),
                (SELECT COUNT(*) FROM findings f WHERE f.hostname=h.hostname AND f.active=1 AND f.severity=3),
                (SELECT COUNT(*) FROM findings f WHERE f.hostname=h.hostname AND f.active=1 AND f.severity=2)
               FROM hosts h";
    let table = v.table(c, "hosts", sql, columns, "10 DESC,11 DESC,8 DESC,1", "Žádné odpovídající záznamy.", |r, body| {
        let (h, dom, os, ver, ip, last, sess, ntools, names, high, med) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?,
            r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, Option<String>>(8)?,
            r.get::<_, i64>(9)?, r.get::<_, i64>(10)?
        );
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
        Ok(())
    });
    layout("Stanice", "/hosts", &format!("<h1>Stanice</h1>{panel}<p class=\"muted\">Export všech dat: <a href=\"/export/hosts.csv\">stanice</a> · <a href=\"/export/installs.csv\">inventář</a> · <a href=\"/export/findings.csv\">rizika</a> · <a href=\"/export/activity.csv\">příkazy</a> · <a href=\"/export/usage.csv\">doba běhu</a></p>{table}"))
}

pub fn users(c: &Connection, v: &View) -> String {
    let panel = v.panel(c);
    let columns = &[
        ("user", "Uživatel", "1"),
        ("host", "Stanice", "2"),
        ("count", "AI nástrojů", "3"),
        ("tools", "Nástroje", "4"),
        ("risk", "Rizika", "5"),
        ("seconds", "Běh", "7"),
    ];
    let sql = "SELECT u.user, u.hosts,
           (SELECT COUNT(DISTINCT tool) FROM installs i WHERE i.user=u.user AND category!='model'),
           (SELECT GROUP_CONCAT(DISTINCT name) FROM (SELECT name FROM installs i WHERE i.user=u.user AND category NOT IN ('model') LIMIT 8)),
           (SELECT COUNT(*) FROM findings f WHERE f.user=u.user AND active=1 AND severity=3),
           (SELECT COUNT(*) FROM findings f WHERE f.user=u.user AND active=1 AND severity=2),
           (SELECT COALESCE(SUM(seconds),0) FROM usage s WHERE s.user=u.user)
         FROM (SELECT user, GROUP_CONCAT(DISTINCT hostname) AS hosts FROM matches WHERE user!='' GROUP BY user) u";
    let table = v.table(c, "users", sql, columns, "5 DESC,7 DESC,3 DESC,1", "Žádné odpovídající záznamy.", |r, body| {
        let (u, hosts, n, names, high, med, secs) = (
            r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, Option<String>>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?
        );
        let hosts = hosts.unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(host_link).collect::<Vec<_>>().join(", ");
        let risk = format!("{}{}", if high > 0 { format!("<span class=\"b high\">{high} vys.</span> ") } else { String::new() }, if med > 0 { format!("<span class=\"b medium\">{med} stř.</span>") } else { String::new() });
        let _ = write!(body, "<tr><td>{}</td><td>{hosts}</td><td class=\"num\">{n}</td><td>{}</td><td>{risk}</td><td class=\"num\">{}</td></tr>", user_link(&u), esc(&names.unwrap_or_default().replace(',', ", ")), dur(secs));
        Ok(())
    });
    layout("Uživatelé", "/users", &format!("<h1>Uživatelé</h1>{panel}{table}"))
}

pub fn tools(c: &Connection, v: &View) -> String {
    let panel = v.panel(c);
    let columns = &[
        ("name", "Nástroj", "2"),
        ("category", "Typ", "3"),
        ("hosts", "Stanic", "4"),
        ("users", "Uživatelů", "5"),
        ("seconds", "Běh", "7"),
        ("risk", "Rizika", "8"),
        ("version", "Verze", "6"),
    ];
    let sql = "SELECT i.tool, MIN(i.name), i.category, COUNT(DISTINCT i.hostname), COUNT(DISTINCT NULLIF(i.user,'')), GROUP_CONCAT(DISTINCT NULLIF(i.version,'')),
            (SELECT COALESCE(SUM(seconds),0) FROM usage u WHERE u.tool=i.tool),
            (SELECT COUNT(*) FROM findings f WHERE f.tool=i.tool AND f.active=1 AND f.severity>=2)
         FROM installs i WHERE (?4=0 OR i.tool IN (SELECT tool FROM matches)) GROUP BY i.tool";
    let table = v.table(c, "tools", sql, columns, "i.category='model',4 DESC,1", "Žádné odpovídající záznamy.", |r, body| {
        let (id, name, cat, h, u, vers, secs, risks) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?, r.get::<_, i64>(4)?, r.get::<_, Option<String>>(5)?,
            r.get::<_, i64>(6)?, r.get::<_, i64>(7)?
        );
        let vers: String = vers.unwrap_or_default().split(',').take(5).collect::<Vec<_>>().join(", ");
        let risk = if risks > 0 { format!("<span class=\"b high\">{risks}</span>") } else { String::new() };
        let _ = write!(body, "<tr><td>{}</td><td class=\"muted\">{}</td><td class=\"num\">{h}</td><td class=\"num\">{u}</td><td class=\"num\">{}</td><td>{risk}</td><td class=\"muted\">{}</td></tr>", tool_link(&id, &name), esc(&cat), dur(secs), esc(&vers));
        Ok(())
    });
    layout("Nástroje", "/tools", &format!("<h1>AI nástroje</h1>{panel}{table}"))
}

pub fn web(c: &Connection, v: &View) -> String {
    let panel = v.panel(c);
    let columns = &[
        ("service", "Služba", "1"),
        ("host", "Stanice", "2"),
        ("days", "Dní s výskytem", "3"),
        ("last", "Naposledy", "4"),
    ];
    let sql = "SELECT service, hostname, COUNT(DISTINCT day), MAX(day) FROM web GROUP BY service, hostname";
    let table = v.table(c, "web", sql, columns, "1,3 DESC,2", "Žádné odpovídající záznamy.", |r, body| {
        let (svc, h, days, last) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?
        );
        let _ = write!(body, "<tr><td>{}</td><td>{}</td><td class=\"num\">{days}</td><td class=\"num\">{}</td></tr>", esc(&svc), host_link(&h), esc(&last));
        Ok(())
    });
    let b = format!("<h1>Webové AI služby</h1>{panel}<p class=\"muted\">Podle DNS cache stanice (vzorek každých 5 minut). Ukazuje, že se stanice k službě připojila, ne kdo a k čemu ji použil.</p>{table}");
    layout("Webové AI", "/web", &b)
}

pub fn host(c: &Connection, v: &View) -> Option<String> {
    let h = v.host.as_str();
    let now = v.now;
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
    let mut b = format!("<h1>{}</h1>", esc(h));
    b.push_str(&v.panel(c));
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
    b.push_str(&findings_table(c, v));
    b.push_str("<h2>Nainstalované AI nástroje</h2>");
    b.push_str(&installs_table(c, v, false));
    b.push_str("<h2>MCP servery (nástroje připojené k AI)</h2>");
    b.push_str(&mcp_table(c, v, false));
    b.push_str("<div class=\"grid2\"><div><h2>Doba běhu AI aplikací</h2>");
    b.push_str(&usage_table(c, v));
    b.push_str("</div><div><h2>Webové AI (DNS, 30 dní)</h2>");
    let columns = &[
        ("service", "Služba", "1"),
        ("domain", "Doména", "2"),
        ("days", "Dní", "3"),
        ("last", "Naposledy", "4"),
    ];
    let sql = "SELECT service, domain, COUNT(DISTINCT day), MAX(day) FROM web WHERE hostname=?6 GROUP BY service, domain";
    let dns = v.table(c, "host", sql, columns, "3 DESC,1,2", "Žádné záznamy.", |r, body| {
        let (svc, d, days, lastday) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?
        );
        let _ = write!(body, "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"num\">{days}</td><td class=\"num\">{}</td></tr>", esc(&svc), esc(&d), esc(&lastday));
        Ok(())
    });
    b.push_str(&dns);
    b.push_str("</div></div><h2>Příkazy spuštěné AI agenty</h2>");
    b.push_str(&activity_table(c, v));
    Some(layout(h, "/hosts", &b))
}

pub fn user(c: &Connection, v: &View) -> String {
    let u = v.account.as_str();
    let mut b = format!("<h1>{}</h1>", esc(u));
    b.push_str(&v.panel(c));
    b.push_str("<h2>Rizikové nastavení</h2>");
    b.push_str(&findings_table(c, v));
    b.push_str("<h2>AI nástroje</h2>");
    b.push_str(&installs_table(c, v, true));
    b.push_str("<h2>MCP servery</h2>");
    b.push_str(&mcp_table(c, v, true));
    b.push_str("<h2>Doba běhu</h2>");
    b.push_str(&usage_table(c, v));
    b.push_str("<h2>Příkazy spuštěné AI agenty</h2>");
    b.push_str(&activity_table(c, v));
    layout(u, "/users", &b)
}

pub fn tool(c: &Connection, v: &View) -> String {
    let id = v.id.as_str();
    let name: String = c.query_row("SELECT MIN(name) FROM installs WHERE tool=?1", [id], |r| r.get::<_, Option<String>>(0)).ok().flatten().unwrap_or_else(|| tool_name(id).to_string());
    let mut b = format!("<h1>{}</h1>", esc(&name));
    b.push_str(&v.panel(c));
    b.push_str("<h2>Kde je nainstalován</h2>");
    b.push_str(&installs_table(c, v, true));
    b.push_str("<h2>Rizikové nastavení</h2>");
    b.push_str(&findings_table(c, v));
    b.push_str("<h2>Doba běhu podle uživatelů</h2>");
    b.push_str(&usage_table(c, v));
    b.push_str("<h2>Příkazy spuštěné tímto nástrojem</h2>");
    b.push_str(&activity_table(c, v));
    layout(&name, "/tools", &b)
}

pub fn findings(c: &Connection, v: &View) -> String {
    let b = format!("<h1>Rizikové nastavení AI nástrojů</h1>{}{}", v.panel(c), findings_table(c, v));
    layout("Rizika", "/findings", &b)
}

pub fn activity(c: &Connection, v: &View) -> String {
    let b = format!(
        "<h1>Příkazy spuštěné AI agenty</h1><p class=\"muted\">Procesy, které spustil AI agent (Claude Code, Codex, Cursor, MCP servery…). U editorů jako VS Code a Cursor se zaznamenávají jen rizikové příkazy, protože jejich terminál používá i sám uživatel.</p>{}{}",
        v.panel(c),
        activity_table(c, v)
    );
    layout("Příkazy agentů", "/activity", &b)
}

pub fn mcp(c: &Connection, v: &View) -> String {
    let b = format!("<h1>MCP servery</h1><p class=\"muted\">Nástroje, které uživatelé připojili k AI asistentům. Štítky odhadují schopnosti podle názvu a příkazu.</p>{}{}", v.panel(c), mcp_table(c, v, true));
    layout("MCP servery", "/mcp", &b)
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
