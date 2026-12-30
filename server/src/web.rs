//! Server-rendered Czech dashboard. No JavaScript, no external assets.

use std::fmt::Write as _;

use chrono::TimeZone;
use rusqlite::Connection;
use crate::filters::{AgentFilter, View};

use proto::{tool_name, Severity};
use crate::charts::{bar_chart, Orientation};

pub const CSS: &str = include_str!("dashboard.css");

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
        86400..=172799 => "před 1 dnem".into(),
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

pub(crate) fn sev(rank: i64) -> String {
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

pub(crate) fn host_link(h: &str) -> String {
    format!("<a href=\"/host/{}\">{}</a>", enc(h), esc(h))
}

pub(crate) fn user_link(u: &str) -> String {
    if u.is_empty() {
        "<span class=\"muted\">celá stanice</span>".into()
    } else {
        format!("<a href=\"/user?name={}\">{}</a>", enc(u), esc(u))
    }
}

fn tool_link(id: &str, name: &str) -> String {
    format!("<a href=\"/tool/{}\">{}</a>", enc(id), esc(name))
}

/// Colour theme chosen by the viewer. `Auto` follows the system setting.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Theme {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Name of the theme cookie. It holds only `light` or `dark`.
pub const THEME_COOKIE: &str = "ao_theme";
/// Name of the side rail cookie. It holds only `collapsed`.
pub const RAIL_COOKIE: &str = "ao_rail";

/// Display preferences of one browser, kept in cookies. Nothing else is stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Prefs {
    pub theme: Theme,
    /// The side rail shows icons only.
    pub collapsed: bool,
}

tokio::task_local! {
    /// Set per request by `auth::access`, read while rendering.
    pub static PREFS: Prefs;
}

fn cookie<'a>(headers: &'a axum::http::HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(move |pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
}

impl Prefs {
    pub fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        Self {
            theme: Theme::from_headers(headers),
            collapsed: cookie(headers, RAIL_COOKIE).any(|v| v == "collapsed"),
        }
    }

    pub fn current() -> Self {
        PREFS.try_with(|p| *p).unwrap_or_default()
    }
}

impl Theme {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }

    pub fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        cookie(headers, THEME_COOKIE).find_map(Self::parse).unwrap_or(Self::Auto)
    }

    pub fn current() -> Self {
        Prefs::current().theme
    }

    /// Attributes for `<html>`: an explicit choice overrides the system setting.
    pub fn html_attrs(self) -> &'static str {
        match self {
            Self::Auto => "",
            Self::Light => r#" data-theme="light""#,
            Self::Dark => r#" data-theme="dark""#,
        }
    }

    fn color_scheme(self) -> &'static str {
        match self {
            Self::Auto => "light dark",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

/// `<head>` shared by the dashboard and the sign-in pages.
pub(crate) fn head(title: &str) -> String {
    let prefs = Prefs::current();
    let theme = prefs.theme;
    format!(
        r#"<!doctype html><html lang="cs"{}{}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <meta name="color-scheme" content="{}"><title>{} · AI Observatory</title><style>{CSS}</style></head>"#,
        theme.html_attrs(),
        if prefs.collapsed { r#" data-rail="collapsed""# } else { "" },
        theme.color_scheme(),
        esc(title)
    )
}

/// Three icon links that store the preference in a cookie, no JavaScript.
/// The name stays available as the accessible name and as a tooltip.
pub(crate) fn theme_switch() -> String {
    const MONITOR: &str = "M3 4h18v12H3zM8 20h8M12 16v4";
    const SUN: &str = "M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4";
    const MOON: &str = "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z";
    let current = Theme::current();
    let mut html = String::from(r#"<span class="theme-label" id="theme-label">Vzhled</span><div class="theme" role="group" aria-labelledby="theme-label">"#);
    for (theme, key, label, icon) in [
        (Theme::Auto, "auto", "Podle systému", MONITOR),
        (Theme::Light, "light", "Světlý", SUN),
        (Theme::Dark, "dark", "Tmavý", MOON),
    ] {
        let on = if theme == current { r#" aria-current="true""# } else { "" };
        let _ = write!(
            html,
            r#"<a href="/theme?set={key}" rel="nofollow"{on} title="{label}" aria-label="{label}"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="{icon}"/></svg></a>"#
        );
    }
    html.push_str("</div>");
    html
}

/// Only a local path from the Referer, so the redirect never leaves the server.
fn back_path(headers: &axum::http::HeaderMap) -> String {
    let referer = headers
        .get(axum::http::header::REFERER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let path = referer
        .split_once("://")
        .map(|(_, rest)| rest.find('/').map_or("/", |i| &rest[i..]))
        .unwrap_or("/");
    let path = path.split('#').next().unwrap_or("/");
    let safe = path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.starts_with("/theme")
        && !path.starts_with("/rail")
        && !path.starts_with("/logout");
    if safe { path.to_string() } else { "/".into() }
}

/// `GET /theme?set=auto|light|dark`: a display preference, no data changes.
pub async fn set_theme(
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let cookie = match q.get("set").and_then(|v| Theme::parse(v)) {
        Some(Theme::Auto) => format!("{THEME_COOKIE}=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly"),
        Some(Theme::Light) => format!("{THEME_COOKIE}=light; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly"),
        Some(Theme::Dark) => format!("{THEME_COOKIE}=dark; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly"),
        None => return axum::http::StatusCode::BAD_REQUEST.into_response(),
    };
    (
        [(axum::http::header::SET_COOKIE, cookie)],
        axum::response::Redirect::to(&back_path(&headers)),
    )
        .into_response()
}

/// `GET /rail?set=collapsed|expanded`: show the side rail as icons only, or in full.
pub async fn set_rail(
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let cookie = match q.get("set").map(String::as_str) {
        Some("collapsed") => format!("{RAIL_COOKIE}=collapsed; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly"),
        Some("expanded") => format!("{RAIL_COOKIE}=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly"),
        _ => return axum::http::StatusCode::BAD_REQUEST.into_response(),
    };
    (
        [(axum::http::header::SET_COOKIE, cookie)],
        axum::response::Redirect::to(&back_path(&headers)),
    )
        .into_response()
}

/// One item of the side rail. With the rail collapsed only the icon shows: the
/// label stays for screen readers and appears as a tooltip.
pub(crate) fn nav_link(href: &str, label: &str, icon: &str, active: &str, badge: &str) -> String {
    let on = if href == active { r#" aria-current="page""# } else { "" };
    let tip = if Prefs::current().collapsed { format!(r#" title="{label}""#) } else { String::new() };
    format!(r#"<a href="{href}"{on}{tip}><svg aria-hidden="true" viewBox="0 0 24 24"><path d="{icon}"/></svg><span class="t">{label}</span>{badge}</a>"#)
}

fn rail_toggle() -> &'static str {
    if Prefs::current().collapsed {
        r#"<a class="rail-toggle" href="/rail?set=expanded" rel="nofollow" title="Rozbalit panel" aria-label="Rozbalit postranní panel"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="M3 4h18v16H3zM9 4v16M13 10l2 2-2 2"/></svg></a>"#
    } else {
        r#"<a class="rail-toggle" href="/rail?set=collapsed" rel="nofollow" title="Sbalit panel na ikony" aria-label="Sbalit postranní panel na ikony"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="M3 4h18v16H3zM9 4v16M16 10l-2 2 2 2"/></svg></a>"#
    }
}

pub fn layout(title: &str, active: &str, body: &str) -> String {
    let groups: [(&str, &[(&str, &str, &str)]); 3] = [
        ("Monitoring", &[
            ("/", "Přehled", "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"),
            ("/hosts", "Stanice", "M3 4h18v13H3zM12 17v4M8 21h8"),
            ("/coverage", "Pokrytí", "M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M8 12l3 3 5-6"),
            ("/web", "Webové AI", "M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20"),
        ]),
        ("Inventář", &[
            ("/users", "Uživatelé", "M5 8a4 4 0 1 0 8 0 4 4 0 1 0-8 0M2 21a7 6 0 0 1 14 0M17 5a4 4 0 0 1 0 7M18 15q4 1 4 6"),
            ("/tools", "Nástroje", "M12 2l10 5-10 5L2 7zM2 12l10 5 10-5M2 17l10 5 10-5"),
            ("/mcp", "MCP servery", "M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1"),
        ]),
        ("Rizika", &[
            ("/findings", "Rizika", "M12 2l9 4v6q-1 6-9 10-8-4-9-10V6zM12 8v4m0 4h.01"),
            ("/activity", "Příkazy agentů", "M2 4h20v16H2zM6 9l3 3-3 3M12 15h5"),
            ("/catalog", "Katalog rizik", "M4 3h16v18H4zM8 3v18M11 8h6M11 12h6"),
        ]),
    ];
    let mut n = String::new();
    for (group, items) in groups {
        let _ = write!(n, r#"<div class="nav-group"><span class="nav-label">{group}</span>"#);
        for (href, label, icon) in items {
            n.push_str(&nav_link(href, label, icon, active, ""));
        }
        n.push_str("</div>");
    }
    let (admin, identity) = crate::auth::navigation(active);
    if !admin.is_empty() {
        let _ = write!(n, r#"<div class="nav-group"><span class="nav-label">Správa</span>{admin}</div>"#);
    }
    format!(r##"{}<body>
        <a class="skip" href="#content">Přejít na obsah</a>
        <header><a class="brand" href="/"><svg viewBox="0 0 36 36" aria-hidden="true">
        <circle cx="18" cy="18" r="13"/><ellipse cx="18" cy="18" rx="18" ry="6" transform="rotate(-36 18 18)"/>
        <circle cx="18" cy="18" r="3" fill="currentColor"/></svg><span class="t">AI Observatory</span></a>
        <nav aria-label="Hlavní navigace">{n}</nav></header>
        <div class="topbar">{}{identity}{}</div>
        <main id="content">{body}</main><footer>AI Observatory · server {}</footer></body></html>"##,
        head(title), rail_toggle(), theme_switch(), esc(&proto::version()))
}

pub(crate) fn empty(msg: &str) -> String {
    format!("<div class=\"empty\">{}</div>", esc(msg))
}

fn findings_table(c: &Connection, v: &View) -> String {
    let columns = &[
        ("severity", "Riziko", "4"),
        ("state", "Stav", "11"),
        ("host", "Stanice", "1 COLLATE station"),
        ("user", "Uživatel", "2"),
        ("tool", "Nástroj", "3"),
        ("title", "Nález", "5"),
        ("source", "Soubor", "7"),
        ("first", "Poprvé", "8"),
    ];
    let sql = "SELECT hostname,user,tool,CASE WHEN control THEN 0 WHEN closed_at IS NOT NULL THEN level WHEN mitigated_by!='' THEN 0 ELSE severity END,
        title,detail,source,first_seen,last_seen,finding_id,state,control,closed_at,mitigated_by,raw_severity,opened_at,code FROM findings
        WHERE (?6='' OR hostname=?6) AND (?7='' OR user=?7) AND (?8='' OR tool=?8)";
    let compact = [("severity", "Riziko", "4"), ("title", "Nález", "5"), ("host", "Stanice", "1 COLLATE station")];
    let headers = if v.overview { &compact[..] } else { &columns[..] };
    v.table(c, "findings", sql, headers, "closed_at IS NOT NULL,closed_at DESC,4 DESC,last_seen DESC,1 COLLATE station,2,3,code,6", "Žádné nálezy.", |r, body| {
        let id: i64 = r.get(9)?;
        let decision: String = r.get(10)?;
        let mut state = crate::risks::status(&decision, r.get(11)?).to_string();
        let closed: Option<i64> = r.get(12)?;
        let class = if let Some(end) = closed {
            let seconds = end - r.get::<_, i64>(15)?;
            if decision == "accepted" { state.push_str("<div>Už není hlášen</div>"); }
            let _ = write!(state, "<div>zmizelo {}</div><div>trvalo {}</div>",
                ts(end), crate::risks::duration(seconds));
            if seconds < 86400 && r.get::<_, i64>(3)? > 0 {
                state.push_str(r#"<span class="tag">krátkodobé</span>"#);
            }
            r#" class="resolved""#
        } else { "" };
        let code: String = r.get(16)?;
        if let Some(enabled) = crate::db::browser_policy(&code) {
            let scope = if r.get::<_, String>(1)?.is_empty() { "Počítač" } else { "Uživatel (HKCU)" };
            let setting = if enabled { "bez zákazu" } else { "vypnuto politikou" };
            let _ = write!(state, "<div>{scope} · {setting}</div>");
        }
        let policy: String = r.get(13)?;
        if !policy.is_empty() {
            state.push_str(&crate::risks::policy(&policy, r.get(14)?));
        }
        let (h, u, tool, s, title, detail, source, first, _last) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
            r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?
        );
        if v.overview {
            let status = if policy.is_empty() { sev(s) } else { r#"<span class="b ok">zmírněno</span>"#.into() };
            let _ = write!(body, r#"<tr><td>{status}</td><td><a href="/finding/{id}" title="{}">{}</a>
                <small>{}</small></td><td>{}<small>{}</small></td></tr>"#,
                esc(&detail), esc(&title), esc(tool_name(&tool)), host_link(&h), user_link(&u));
            return Ok(());
        }
        let _ = write!(
            body,
            "<tr{class}><td>{}</td><td>{state}</td><td>{}</td><td>{}</td><td>{}</td><td><a href=\"/finding/{id}\">{}</a><div class=\"mono muted\">{}</div></td><td class=\"mono muted\">{}</td><td class=\"num\">{}</td></tr>",
            sev(s), host_link(&h), user_link(&u), esc(tool_name(&tool)), esc(&title), esc(&detail), esc(&source), ts(first)
        );
        Ok(())
    })
}

fn activity_table(c: &Connection, v: &View) -> String {
    let columns = &[
        ("time", "Poslední výskyt", "1"),
        ("severity", "Riziko", "8"),
        ("host", "Stanice", "2 COLLATE station"),
        ("user", "Uživatel", "3"),
        ("tool", "AI agent", "4"),
        ("command", "Proces a příkaz", "6"),
        ("tags", "Štítky", "7"),
        ("count", "Počet", "9"),
    ];
    let group = "GROUP BY hostname,user,agent,process,chain,cmdline,tags,severity";
    let mut sql = String::from("SELECT MAX(ts),hostname,user,agent,chain,cmdline,tags,severity,SUM(count) FROM activity");
    if v.first_activity_page() {
        // The first group beyond a full page gives a lower bound including
        // pagination lookahead. Include ties and fall back to all stations if
        // the sample is too small. Count the full history on those stations.
        let _ = write!(sql, " WHERE hostname IN (
            SELECT hostname FROM activity WHERE ts >= COALESCE((
                SELECT MAX(ts) FROM (SELECT * FROM activity ORDER BY ts DESC LIMIT 128)
                {group} ORDER BY 1 DESC LIMIT 1 OFFSET {}
            ), ?1))", v.page_size());
    }
    let _ = write!(sql, " {group}");
    let compact = [("severity", "Riziko", "8"), ("command", "Příkaz", "6"), ("host", "Stanice", "2 COLLATE station")];
    let headers = if v.overview { &compact[..] } else { &columns[..] };
    v.table(c, "activity", &sql, headers, "1 DESC,MAX(id) DESC", "Žádné záznamy.", |r, body| {
        let (t, h, u, agent, chain, cmd, tg, s, n) = (
            r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
            r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?
        );

        if v.overview {
            let command = if cmd.is_empty() { &chain } else { &cmd };
            let preview = match command.char_indices().nth(64) {
                Some((cut, _)) => format!("<details><summary><code>{}…</code></summary><code>{}</code></details>",
                    esc(&command[..cut]), esc(command)),
                None => format!("<code>{}</code>", esc(command)),
            };
            let _ = write!(body, r#"<tr><td>{}</td><td>{preview} ×{n}
                <small>{} · <time title="{}">{}</time></small></td><td>{}<small>{}</small></td></tr>"#,
                sev(s), esc(tool_name(&agent)), ts(t), ago(t, v.now), host_link(&h), user_link(&u));
            return Ok(());
        }
        let _ = write!(
            body,
            "<tr><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><div class=\"muted\">{}</div><code>{}</code></td><td>{}</td><td class=\"num\">×{n}</td></tr>",
            ts(t), sev(s), host_link(&h), user_link(&u), esc(tool_name(&agent)), esc(&chain), esc(&cmd), tags(&tg)
        );
        Ok(())
    })
}

fn category_label(category: &str) -> String {
    match category {
        "browser-extension" => r#"<span title="browser-extension">AI rozšíření prohlížeče</span>"#.into(),
        "web-app" => r#"<span title="web-app">Webová aplikace</span>"#.into(),
        other => esc(other),
    }
}

fn installs_table(c: &Connection, v: &View, show_host: bool) -> String {
    let columns = &[
        ("host", "Stanice", "1 COLLATE station"),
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
    v.table(c, "installs", sql, if show_host { columns } else { &columns[1..] }, "category='model',4,1 COLLATE station,2,3", "Žádné AI nástroje.", |r, body| {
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
            user_link(&u), tool_link(&tool, &name), category_label(&cat), esc(&ver), sessions, esc(&src), ts(first)
        );
        Ok(())
    })
}

fn mcp_table(c: &Connection, v: &View, show_host: bool) -> String {
    let columns = &[
        ("host", "Stanice", "1 COLLATE station"),
        ("user", "Uživatel", "2"),
        ("tool", "Klient", "3"),
        ("name", "Server", "4"),
        ("command", "Spouští", "command||args||url"),
        ("tags", "Schopnosti", "10"),
        ("source", "Soubor", "12"),
    ];
    let sql = "SELECT hostname,user,client,name,transport,command,args,url,env_keys,tags,auto_approve,source
        FROM mcp WHERE (?6='' OR hostname=?6) AND (?7='' OR user=?7)";
    v.table(c, "mcp", sql, if show_host { columns } else { &columns[1..] }, "1 COLLATE station,3,4,seq", "Žádné MCP servery.", |r, body| {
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

const DNS_NOTE: &str = r#"<p class="muted">DNS dotaz může vzniknout i na pozadí. „Neurčeno“ znamená, že pro danou stanici, doménu a den neznáme prohlížeč. Dotaz nedokládá použití AI.</p>"#;

fn browser_overview(c: &Connection, v: &View, filters: &str) -> String {
    let columns = &[
        ("service", "Služba", "1"), ("browser", "Prohlížeč", "2"),
        ("hosts", "Stanic", "3"), ("last", "Naposledy", "4"),
    ];
    let sql = "SELECT service, browser, COUNT(DISTINCT hostname), MAX(day)
        FROM browser_dns GROUP BY service, browser";
    let table = v.table(c, "browser_dns", sql, columns, "3 DESC,1,2", "Žádné dotazy na známé AI služby.", |r, body| {
        let service: String = r.get(0)?;
        let browser: String = r.get(1)?;
        let hosts: i64 = r.get(2)?;
        let last: String = r.get(3)?;
        let _ = write!(body, r#"<tr><td>{}</td><td>{}</td><td class="num">{hosts}</td><td>{}</td></tr>"#,
            esc(&service), esc(&browser), esc(&last));
        Ok(())
    });
    let policies = browser_summary(c, &v.ou).unwrap_or_else(|_| empty("Politiky prohlížečů se nepodařilo načíst."));
    format!(r#"<section class="browsers"><h2>AI v prohlížečích</h2><div class="grid2"><div>
        <div class="heading"><h3>Webové služby podle DNS</h3><a href="/web{filters}">Podle stanic →</a></div>
        {table}{DNS_NOTE}</div><div>{policies}</div></div></section>"#)
}

pub fn browser_summary(c: &Connection, ou: &str) -> rusqlite::Result<String> {
    let mut html = String::from("<h3>Politiky vestavěných funkcí AI</h3>");
    if !ou.is_empty() {
        let _ = write!(html, "<p>Politiky stanic v OU <b>{}</b> a podřízených odděleních</p>", esc(ou));
    }
    let mut st = c.prepare("SELECT COUNT(DISTINCT hostname) FILTER(WHERE code=?1),
            COUNT(DISTINCT hostname) FILTER(WHERE code=?2)
        FROM findings JOIN hosts USING(hostname)
        WHERE active=1 AND user='' AND code IN (?1,?2)
            AND (?3='' OR computer_ou=?3 OR instr(computer_ou, ?3 || '/')=1)")?;
    html.push_str(r#"<div class="results"><table><thead><tr><th>Funkce</th><th class="num">Bez zákazu</th><th class="num">Vypnuto</th></tr></thead><tbody>"#);
    for &(name, enabled, disabled) in proto::BROWSER_POLICIES {
        let (on, off): (i64, i64) = st.query_row([enabled,disabled,ou], |r| Ok((r.get(0)?,r.get(1)?)))?;
        if on + off == 0 {
            let _ = write!(html, r#"<tr><td>{name}</td><td colspan="2" class="muted">bez údajů</td></tr>"#);
        } else {
            let _ = write!(html, r#"<tr><td>{name}</td><td class="num">{on}</td><td class="num">{off}</td></tr>"#);
        }
    }
    html.push_str(r#"</tbody></table></div><p class="muted">Počty stanic podle poslední politiky počítače. „Bez zákazu“ zahrnuje i nenastavenou politiku. Vypnutí funkce neblokuje web služby.</p>"#);
    Ok(html)
}

pub fn overview(c: &Connection, v: &View) -> String {
    let [online, shutdown, stopped, missing] = v.station_counts(c).unwrap_or_default();
    let hosts = online + shutdown + stopped + missing;
    let ai_hosts = v.count(c, "SELECT COUNT(DISTINCT hostname) FROM installs WHERE category NOT IN ('model','host')");
    let ai_users = v.count(c, "SELECT COUNT(DISTINCT user) FROM installs WHERE user!='' AND category NOT IN ('model','host')");
    let high = v.count(c, "SELECT COUNT(*) FROM findings WHERE state='new' AND control=0 AND severity=3");
    let high_hosts = v.count(c, "SELECT COUNT(DISTINCT hostname) FROM findings WHERE state='new' AND control=0 AND severity=3");
    let mitigated = v.count(c, "SELECT COUNT(*) FROM finding_rows WHERE state='mitigated' AND control=0 AND last_seen>=?1");
    let cmds = v.count(c, "SELECT COALESCE(SUM(count),0) FROM activity WHERE severity=3");

    let mut b = format!(r#"<div class="overview"><div class="heading"><h1>Přehled</h1>{}</div>"#, agent_notice(c, v));
    b.push_str(&v.panel(c));
    b.push_str(r#"<div class="totals">"#);
    let violations = v.count(c, "SELECT COUNT(*) FROM finding_rows WHERE active=1 AND last_seen>=?1
        AND admin_violation=1");
    if violations > 0 {
        let _ = write!(b, r#"<a class="high" href="/findings{}&amp;state=violation"><div class="v">{violations}</div><div class="l">Admin práva · porušení firemní politiky</div></a>"#, v.base(3));
    }
    let admins = v.count(c, "SELECT COUNT(DISTINCT user) FROM admin_ai");
    let outside = v.count(c, "SELECT COUNT(DISTINCT user) FROM admin_ai WHERE mitigated_by=''");
    let pct = if hosts > 0 { ai_hosts * 100 / hosts } else { 0 };
    let high_filters = v.base(3);
    let all = v.base(0);
    let filters = v.current_filters();
    let high_label = if high_hosts == 1 { "Vysoká rizika na 1 stanici".into() } else { format!("Vysoká rizika na {high_hosts} stanicích") };
    for (value, label, url, alert) in [
        (high, high_label, format!("/findings{high_filters}&amp;state=new"), high > 0),
        (cmds, "Vysoce rizikové příkazy".into(), format!("/activity{high_filters}"), cmds > 0),
        (mitigated, "Rizika zmírněná politikou".into(), format!("/findings{all}&amp;state=mitigated"), false),
    ] {
        let cls = if alert { "high" } else { "" };
        let _ = write!(b, r#"<a class="{cls}" href="{url}"><div class="v">{value}</div><div class="l">{label}</div></a>"#);
    }
    let _ = write!(b, r#"<div class="availability"><a class="v" href="/hosts{all}&amp;state=online">Online {online} / {hosts}</a>
        <div class="l"><a href="/hosts{all}&amp;state=shutdown">Vypnuto {shutdown}</a> ·
        <a href="/hosts{all}&amp;state=stop">Agent zastaven {stopped}</a> ·
        <a href="/hosts{all}&amp;state=missing">Nedostupná {missing}</a></div></div>
        <div><div class="v">{ai_hosts}</div><div class="l">Stanice s AI ({pct} %)</div></div>
        <div><div class="v">{ai_users}</div><div class="l">Uživatelé s AI</div></div>
        <a href="/users{all}&amp;admin=yes"><div class="v">Admini s AI: {admins}</div><div class="l">mimo výjimky {outside}</div></a></div>"#);

    let _ = write!(b, r#"<div class="grid2 attention"><div><div class="heading"><h2>Riziková nastavení</h2>
        <a href="/findings{filters}">Všechna rizika →</a></div>"#);
    b.push_str(&findings_table(c, v));
    let _ = write!(b, r#"</div><div><div class="heading"><h2>Poslední příkazy</h2>
        <a href="/activity{filters}">Všechny příkazy →</a></div>"#);
    b.push_str(&activity_table(c, v));
    b.push_str("</div></div>");
    let (short, link) = v.short_risks(c);
    let _ = write!(b, r#"<p><a href="/findings{link}">Rizika zapnutá a zase zrušená (7 dní)</a> · <strong>{short}</strong></p>"#);
    b.push_str(&browser_overview(c, v, &filters));

    // Tools by reach and time.
    b.push_str("<div class=\"grid2\"><div><h2>AI nástroje</h2>");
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
         FROM installs i WHERE i.category NOT IN ('model','host') GROUP BY i.tool";
    let tools = v.table(c, "overview", sql, columns, "4 DESC,5 DESC,1", "Zatím žádná data. Nainstalujte agenta na stanice.", |r, body| {
        let (id, name, cat, h, u, secs) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?
        );
        let _ = write!(body, "<tr><td>{}</td><td class=\"muted\">{}</td><td class=\"num\">{h}</td><td class=\"num\">{u}</td><td class=\"num\">{}</td></tr>", tool_link(&id, &name), category_label(&cat), dur(secs));
        reach.push((name, h as u64));
        Ok(())
    });
    b.push_str(&tools);
    b.push_str("</div><div><h2>Webové AI služby celkem (DNS)</h2>");
    let columns = &[
        ("service", "Služba", "1"),
        ("hosts", "Stanic", "2"),
        ("samples", "Vzorků", "3"),
    ];
    let sql = "SELECT service, COUNT(DISTINCT hostname), SUM(samples) FROM web GROUP BY service";
    let mut services = Vec::new();
    let dns = v.table(c, "overview_dns", sql, columns, "2 DESC,3 DESC,1", "Zatím žádná data.", |r, body| {
        let (svc, h, s) = (
            r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?
        );
        let _ = write!(body, "<tr><td>{}</td><td class=\"num\">{h}</td><td class=\"num\">{s}</td></tr>", esc(&svc));
        services.push((svc, h as u64));
        Ok(())
    });
    b.push_str(&dns);
    b.push_str(r#"<p class="muted">Každou stanici počítáme u služby jednou i při více prohlížečích. Vzorky počítají jen výskyty v mezipaměti DNS.</p>"#);
    b.push_str(r#"</div></div><section class="graphs" aria-label="Grafy a vývoj za 90 dní">"#);
    if !reach.is_empty() || !services.is_empty() {
        b.push_str(r#"<p class="muted">Sloupce porovnávají položky na aktuální stránce tabulek.</p>"#);
    }
    b.push_str(r#"<div class="grid2">"#);
    for (title, label, series) in [
        ("Nejrozšířenější nástroje", "Nástroj", &reach),
        ("Webové AI služby", "Služba", &services),
    ] {
        if !series.is_empty() {
            let chart = bar_chart(title, label, "Počet stanic", series, Orientation::Horizontal);
            let _ = write!(b, r#"<div><h2>{title}</h2><div class="chart">{chart}</div></div>"#);
        }
    }
    b.push_str("</div>");
    b.push_str(&crate::charts::adoption(c, v.now, &v.tool, &v.ou));
    b.push_str("</section></div>");
    layout("Přehled", "/", &b)
}

/// Global counts. Links start with clean filters and the same 30-day window.
fn agent_notice(c: &Connection, v: &View) -> String {
    let Some(version) = &v.available_agent else { return String::new() };
    let Ok((versions, binaries)) = c.query_row(
        "SELECT COUNT(*) FILTER(WHERE agent_version!=?1),
                COUNT(*) FILTER(WHERE agent_sha256!='' AND agent_sha256!=?2)
         FROM hosts WHERE last_seen>=?3",
        rusqlite::params![version, v.available_sha256, v.now - 30 * 86400],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    ) else { return empty("Počty stanic s odlišným agentem se nepodařilo načíst.") };
    let mut links = String::new();
    for (count, filter, label) in [(versions, "other", "Jiná verze agenta"), (binaries, "binary", "Jiná binárka než nabízená")] {
        if count > 0 {
            let _ = write!(links, r#"<a class="notice" href="/hosts?days=30&amp;agent={filter}"><strong>{count}</strong> {label} <span>· posledních 30 dní</span> →</a>"#);
        }
    }
    links
}

fn transport(https: bool) -> &'static str {
    if https { "HTTPS" } else { r#"<span class="b medium">HTTP · nešifrováno</span>"# }
}

fn downloads(v: &View) -> String {
    let mut setup = String::new();
    if let Some(sha) = &v.available_sha256 {
        let _ = write!(setup, r#"<p>SHA-256 souboru ao-agent.exe <code>{}</code></p>"#, esc(sha));
    }
    if let Some((url, pin)) = &v.tls_install {
        // Only interpolate a plain DNS name or IP and optional port in shell examples.
        let address = url.strip_prefix("https://").map(|s| s.trim_end_matches('/'))
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b)))
            .unwrap_or("SERVER:8080");
        let _ = write!(setup, r#"<p>Otisk certifikátu SHA-256 <code>{pin}</code></p>
            <p>Porovnejte otisk s výpisem instalátoru serveru. Skript si token vyžádá. Při přímé instalaci nahraďte TOKEN hodnotou AO_TOKEN.</p>
            <pre>.\Install-AOAgent.ps1 -Server https://{address} -Pin {pin}</pre>
            <pre>.\ao-agent.exe install --server https://{address} --token TOKEN --pin {pin}</pre>"#);
    }
    let Some(version) = &v.available_agent else {
        return format!(r#"<p class="muted">Agent ke stažení není k dispozici. Na serveru spusťte <code>bash build.sh update</code>.</p>{setup}"#);
    };
    format!(r#"<details class="downloads"><summary>Stáhnout agenta <code>{}</code></summary>
        <div class="actions"><a class="btn" href="/download/ao-agent.exe">↓ ao-agent.exe</a>
        <a href="/download/Install-AOAgent.ps1">Instalace pro GPO (.ps1)</a>
        <a href="/download/Uninstall-AOAgent.ps1">Odinstalace pro GPO (.ps1)</a></div>{setup}</details>"#, esc(version))
}

fn department(ou: &str, dn: &str) -> String {
    format!(r#"<span title="{}">{}</span>"#, esc(dn), if ou.is_empty() { "–".into() } else { esc(ou) })
}

fn status_badge(status: &str, since: i64) -> String {
    let class = match status {
        "online" => "ok", "stop" => "high", "missing" => "medium", _ => "low",
    };
    let label = crate::availability::STATES.iter().find(|(key,_)| *key == status)
        .map_or("Neznámý", |(_,label)| *label);
    format!(r#"<span class="b {class}">{label}</span> <span class="muted">od {}</span>"#, ts(since))
}

fn admin_label(value: Option<bool>) -> &'static str {
    match value { Some(true) => "Ano", Some(false) => "Ne", None => "Nezjištěno" }
}

pub fn hosts(c: &Connection, v: &View) -> String {
    let available = v.available_agent.as_deref();
    let panel = v.panel(c);
    let mut b = format!(r#"<div class="heading"><h1>Stanice</h1>{}</div>{}{panel}"#,
        agent_notice(c, v), if crate::auth::show_controls() { downloads(v) } else { String::new() });
    if (v.agent_filter == AgentFilter::OtherVersion && available.is_none())
        || (v.agent_filter == AgentFilter::OtherBinary && v.available_sha256.is_none()) {
        b.push_str(&empty("Bez dostupné verze nebo otisku nelze porovnat agenty. Zrušte filtry pro zobrazení všech stanic."));
        return layout("Stanice", "/hosts", &b);
    }
    let now = v.now;
    let columns = &[
        ("host", "Stanice", "1 COLLATE station"),
        ("state", "Stav", "16"),
        ("ou", "Oddělení/OU", "11"),
        ("version", "Verze agenta", "4"),
        ("last", "Poslední hlášení", "6"),
        ("user", "Přihlášení", "7"),
        ("admin", "Admin", "19"),
        ("risk", "Rizika", "9"),
        ("count", "AI nástrojů", "8"),
        ("os", "Systém", "3"),
    ];
    let sql = "SELECT h.hostname, h.domain, h.os, h.agent_version, h.ip, h.last_seen, h.sessions,
                (SELECT COUNT(DISTINCT tool) FROM installs i WHERE i.hostname=h.hostname AND i.category NOT IN ('model','host')),
                (SELECT COUNT(*) FROM findings f WHERE f.hostname=h.hostname AND f.active=1 AND f.state='new' AND f.control=0 AND f.severity=3),
                (SELECT COUNT(*) FROM findings f WHERE f.hostname=h.hostname AND f.active=1 AND f.state='new' AND f.control=0 AND f.severity=2),
                h.computer_ou,h.computer_dn,h.https,h.station_fingerprint IS NOT NULL,
                (SELECT COUNT(*) FROM station_refusals s WHERE s.hostname=h.hostname),h.status,h.since,h.agent_sha256,h.admin
               FROM hosts h";
    let table = v.table(c, "hosts", sql, columns, "9 DESC,10 DESC,8 DESC,1 COLLATE station", "Žádné odpovídající záznamy.", |r, body| {
        let (h, dom, os, ver, ip, last, sess, ntools, high, med) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?,
            r.get::<_, String>(6)?, r.get::<_, i64>(7)?,
            r.get::<_, i64>(8)?, r.get::<_, i64>(9)?
        );
        let channel = transport(r.get(12)?);
        let mut key = String::new();
        if !r.get::<_,bool>(13)? { key.push_str(r#"<div><span class="b medium">bez klíče</span></div>"#); }
        let refused: i64 = r.get(14)?;
        let status = status_badge(&r.get::<_,String>(15)?, r.get(16)?);
        if refused > 0 { let _ = write!(key, r#"<div class="b high">Odmítnutá hlášení · {refused}</div>"#); }
        let users: Vec<proto::Session> = serde_json::from_str(&sess).unwrap_or_default();
        let users = users.iter().map(|s| user_link(&s.user)).collect::<Vec<_>>().join(", ");
        let risk = format!("{}{}", if high > 0 { format!("<span class=\"b high\">{high} vys.</span> ") } else { String::new() }, if med > 0 { format!("<span class=\"b medium\">{med} stř.</span>") } else { String::new() });
        let badge = match available {
            _ if ver.is_empty() => r#"<span class="b medium">Neuvedena</span>"#,
            Some(a) if a != ver => r#"<span class="b medium">Jiná verze</span>"#,
            Some(_) => r#"<span class="b ok">Shodná verze</span>"#,
            None => "",
        };
        let admin = admin_label(r.get(18)?);
        let sha: String = r.get(17)?;
        let binary = if !sha.is_empty() && v.available_sha256.as_ref().is_some_and(|offered| offered != &sha) {
            r#"<span class="b medium">Jiná binárka</span>"#
        } else { "" };
        let _ = write!(body, r#"<tr><td><b>{}</b><div class="muted">{}</div></td><td>{status}</td>
            <td>{}</td><td>{badge} {binary}<div class="mono">{}</div></td><td>{}<div class="muted">{}</div>{channel}{key}</td>
            <td>{users}</td><td>{admin}</td><td>{risk}</td><td class="num">{ntools}</td>
            <td>{}<div class="muted">{}</div></td></tr>"#,
            host_link(&h), esc(&dom), department(&r.get::<_, String>(10)?, &r.get::<_, String>(11)?), esc(&ver), ago(last, now), ts(last),
            esc(&os), esc(&ip));
        Ok(())
    });
    let export = r#"<details class="exports"><summary>Export všech dat do CSV</summary><div class="actions">
        <a href="/export/hosts.csv">Stanice</a><a href="/export/users.csv">OU uživatelů</a><a href="/export/installs.csv">Inventář</a>
        <a href="/export/findings.csv">Rizika</a><a href="/export/activity.csv">Příkazy</a>
        <a href="/export/usage.csv">Doba běhu</a></div></details>"#;
    let title = match v.agent_filter {
        AgentFilter::All => "Seznam stanic",
        AgentFilter::OtherVersion => "Stanice s jinou nebo neuvedenou verzí",
        AgentFilter::OtherBinary => "Stanice s odlišnou binárkou agenta",
    };
    let _ = write!(b, r#"<div class="heading"><h2>{title}</h2>{export}</div>{table}"#);
    layout("Stanice", "/hosts", &b)
}

pub fn users(c: &Connection, v: &View) -> String {
    let panel = v.panel(c);
    let columns = &[
        ("user", "Uživatel", "1"),
        ("ou", "Oddělení/OU", "8"),
        ("host", "Stanice", "2 COLLATE station"),
        ("admin", "Admin", "10"),
        ("count", "AI nástrojů", "3"),
        ("tools", "Nástroje", "4"),
        ("risk", "Rizika", "5"),
        ("seconds", "Běh", "7"),
    ];
    let sql = "SELECT u.user, u.hosts,
           (SELECT COUNT(DISTINCT tool) FROM installs i WHERE i.user=u.user AND category NOT IN ('model','host')),
           (SELECT GROUP_CONCAT(DISTINCT name) FROM (SELECT name FROM installs i WHERE i.user=u.user AND category NOT IN ('model','host') LIMIT 8)),
           (SELECT COUNT(*) FROM findings f WHERE f.user=u.user AND active=1 AND state='new' AND control=0 AND severity=3),
           (SELECT COUNT(*) FROM findings f WHERE f.user=u.user AND active=1 AND state='new' AND control=0 AND severity=2),
           (SELECT COALESCE(SUM(seconds),0) FROM usage s WHERE s.user=u.user),
           COALESCE(o.ou,''),COALESCE(o.dn,''),u.admin
         FROM (SELECT m.user, GROUP_CONCAT(DISTINCT m.hostname ORDER BY m.hostname COLLATE station) AS hosts,
                   MAX(s.is_admin) AS admin FROM matches m LEFT JOIN session_rights s
                   ON m.hostname=s.hostname AND m.user=s.user COLLATE NOCASE
               WHERE m.user!='' GROUP BY m.user HAVING ?17=-2 OR COALESCE(admin,-1)=?17) u
         LEFT JOIN user_ous o ON o.rowid=(SELECT rowid FROM user_ous WHERE user=u.user ORDER BY last_seen DESC, hostname LIMIT 1)";
    let table = v.table(c, "users", sql, columns, "5 DESC,7 DESC,3 DESC,1", "Žádné odpovídající záznamy.", |r, body| {
        let (u, hosts, n, names, high, med, secs) = (
            r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, Option<String>>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?
        );
        let hosts = hosts.unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(host_link).collect::<Vec<_>>().join(", ");
        let risk = format!("{}{}", if high > 0 { format!("<span class=\"b high\">{high} vys.</span> ") } else { String::new() }, if med > 0 { format!("<span class=\"b medium\">{med} stř.</span>") } else { String::new() });
        let _ = write!(body, "<tr><td>{}</td><td>{}</td><td>{hosts}</td><td>{}</td><td class=\"num\">{n}</td><td>{}</td><td>{risk}</td><td class=\"num\">{}</td></tr>", user_link(&u), department(&r.get::<_, String>(7)?, &r.get::<_, String>(8)?), admin_label(r.get(9)?), esc(&names.unwrap_or_default().replace(',', ", ")), dur(secs));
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
            (SELECT COUNT(*) FROM findings f WHERE f.tool=i.tool AND f.active=1 AND f.state='new' AND f.control=0 AND f.severity>=2)
         FROM installs i WHERE i.category!='host' AND (?4=0 OR i.tool IN (SELECT tool FROM matches)) GROUP BY i.tool";
    let table = v.table(c, "tools", sql, columns, "i.category='model',4 DESC,1", "Žádné odpovídající záznamy.", |r, body| {
        let (id, name, cat, h, u, vers, secs, risks) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?, r.get::<_, i64>(4)?, r.get::<_, Option<String>>(5)?,
            r.get::<_, i64>(6)?, r.get::<_, i64>(7)?
        );
        let vers: String = vers.unwrap_or_default().split(',').take(5).collect::<Vec<_>>().join(", ");
        let risk = if risks > 0 { format!("<span class=\"b high\">{risks}</span>") } else { String::new() };
        let _ = write!(body, "<tr><td>{}</td><td class=\"muted\">{}</td><td class=\"num\">{h}</td><td class=\"num\">{u}</td><td class=\"num\">{}</td><td>{risk}</td><td class=\"muted\">{}</td></tr>", tool_link(&id, &name), category_label(&cat), dur(secs), esc(&vers));
        Ok(())
    });
    layout("Nástroje", "/tools", &format!("<h1>AI nástroje</h1>{panel}{table}"))
}

pub fn web(c: &Connection, v: &View) -> String {
    let panel = v.panel(c);
    let columns = &[
        ("service", "Služba", "1"),
        ("host", "Stanice", "2 COLLATE station"),
        ("days", "Dní s výskytem", "3"),
        ("last", "Naposledy", "4"),
        ("browser", "Prohlížeč", "5"),
    ];
    let sql = "SELECT service, hostname, COUNT(DISTINCT day), MAX(day), browser FROM browser_dns GROUP BY service, hostname, browser";
    let table = v.table(c, "web", sql, columns, "1,3 DESC,2 COLLATE station,5", "Žádné odpovídající záznamy.", |r, body| {
        let (svc, h, days, last) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?
        );
        let _ = write!(body, "<tr><td>{}</td><td>{}</td><td class=\"num\">{days}</td><td class=\"num\">{}</td><td>{}</td></tr>", esc(&svc), host_link(&h), esc(&last), esc(&r.get::<_, String>(4)?));
        Ok(())
    });
    let traffic = crate::web_usage::tables(c,v,true);
    let b = format!(r#"<div class="heading"><h1>Webové AI služby</h1><div class="actions">
        <a href="/export/web_use.csv">Provoz CSV</a><a href="/export/web.csv">DNS CSV</a></div></div>
        {panel}{traffic}<h2>Dotazy DNS podle stanice</h2>{DNS_NOTE}{table}"#);
    layout("Webové AI", "/web", &b)
}

fn station_key(c: &Connection, v: &View) -> rusqlite::Result<String> {
    let h = &v.host;
    let (fp, bound): (Option<String>,Option<i64>) = c.query_row(
        "SELECT station_fingerprint,bound_at FROM hosts WHERE hostname=?1", [h],
        |r| Ok((r.get(0)?, r.get(1)?)))?;
    let mut html = String::from(r#"<section class="banner"><h2>Klíč stanice</h2>"#);
    if let Some(fp) = fp {
        let short = proto::station::short(&fp);
        let _ = write!(html, "<p>Otisk <code>{}</code> · svázáno {}</p>", esc(&short), ts(bound.unwrap_or_default()));
        if v.can_unbind {
            let _ = write!(html, r#"<details><summary>Zrušit vazbu klíče…</summary>
                <p>Po zrušení vazby rozhodne první hlášení s klíčem. Nejdřív ověřte, že jde o vaši stanici.</p>
                <form method="post" action="/host/{}/unbind">
                <input type="hidden" name="fingerprint" value="{}">
                <label>Pro potvrzení napište přesně <strong>{}</strong>
                <input required name="confirm" autocomplete="off" maxlength="63"></label>
                <button class="danger" type="submit">Zrušit vazbu klíče</button></form></details>"#,
                enc(h), esc(&short.replace(' ', "")), esc(h));
        }
    } else {
        html.push_str(r#"<p><span class="b medium">bez klíče</span> První hlášení s klíčem vytvoří vazbu.</p>"#);
    }
    let total: i64 = c.query_row("SELECT COUNT(*) FROM station_refusals WHERE hostname=?1", [h], |r| r.get(0))?;
    if total > 0 {
        let _ = write!(html, r#"<h3>Odmítnutá hlášení · {total}</h3><p>Posledních až 5 pokusů</p><ul>"#);
        let mut st = c.prepare("SELECT attempted_at,ip,short_fingerprint FROM station_refusals
            WHERE hostname=?1 ORDER BY id DESC LIMIT 5")?;
        let mut rows = st.query([h])?;
        while let Some(row) = rows.next()? {
            let reason = match row.get::<_,Option<String>>(2)? {
                Some(short) => format!("pokus o hlášení s cizím klíčem · otisk <code>{}</code>",esc(&short)),
                None => "pokus o hlášení bez klíče u svázané stanice".into(),
            };
            let _ = write!(html, "<li>{} · {} · {reason}</li>", ts(row.get(0)?), esc(&row.get::<_,String>(1)?));
        }
        html.push_str("</ul>");
    }
    html.push_str("</section>");
    Ok(html)
}

fn station_history(c: &Connection, v: &View, pending: Option<i64>) -> rusqlite::Result<String> {
    // Include a timeout immediately, even before the next background check.
    let mut st = c.prepare("SELECT at,state FROM (
        SELECT at,state,id FROM station_events WHERE hostname=?1 AND at BETWEEN ?2 AND ?3
        UNION ALL SELECT ?4,'missing',NULL WHERE ?4 BETWEEN ?2 AND ?3
        ) ORDER BY at DESC,id DESC")?;
    let mut rows = st.query(rusqlite::params![v.host,v.now-7*86400,v.now,pending])?;
    let mut body = String::new();
    while let Some(row) = rows.next()? {
        let text = match row.get::<_,String>(1)?.as_str() {
            "start" => "Spuštění agenta nebo první hlášení",
            "shutdown" => "Vypnutí počítače",
            "stop" => "Agent zastaven",
            "resume" => "Obnovení hlášení",
            "missing" => "Stanice nedostupná",
            _ => continue,
        };
        let _ = write!(body, "<tr><td>{}</td><td>{text}</td></tr>", ts(row.get(0)?));
    }
    if body.is_empty() { return Ok(empty("Za posledních 7 dní se stav nezměnil.")); }
    Ok(format!(r#"<div class="results station-history"><table><tr><th>Čas</th><th>Událost</th></tr>{body}</table></div>"#))
}

pub fn host(c: &Connection, v: &View) -> Option<String> {
    let h = v.host.as_str();
    let now = v.now;
    let row = c.query_row(
        "SELECT domain, os, agent_version, ip, first_seen, last_seen, sessions, profiles, errors, reports, computer_ou, computer_dn, https, agent_sha256 FROM hosts WHERE hostname=?1",
        [h],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?, r.get::<_, String>(6)?, r.get::<_, String>(7)?, r.get::<_, String>(8)?, r.get::<_, i64>(9)?,
                r.get::<_, String>(10)?, r.get::<_, String>(11)?, r.get::<_, bool>(12)?, r.get::<_, String>(13)?)),
    ).ok()?;
    let (dom, os, ver, ip, first, last, sess, profs, errs, reports, ou, dn, https, sha) = row;
    let fingerprint = if sha.is_empty() {
        String::new()
    } else {
        format!(r#"<div>SHA-256: <code title="{}">{}…</code></div>"#, esc(&sha), esc(&proto::station::short(&sha)))
    };
    let (status, since, boot_time, recorded) = v.station_status(c).ok()?;
    let badge = status_badge(&status, since);
    let boot = ts(boot_time);
    let channel = transport(https);
    let sessions: Vec<proto::Session> = serde_json::from_str(&sess).unwrap_or_default();
    let profiles: Vec<String> = serde_json::from_str(&profs).unwrap_or_default();
    let errors: Vec<String> = serde_json::from_str(&errs).unwrap_or_default();
    let mut b = format!(r#"<a href="/hosts">← Stanice</a><h1>{}</h1>"#, esc(h));
    let _ = write!(b, r#"<dl class="facts">
         <div><dt>Stav stanice</dt><dd>{badge}</dd></div><div><dt>Poslední spuštění Windows</dt><dd>{boot}</dd></div>
         <div><dt>Oddělení/OU</dt><dd>{}</dd></div><div><dt>Doména</dt><dd>{}</dd></div><div><dt>Systém</dt><dd>{}</dd></div><div><dt>IP</dt><dd>{}</dd></div>
         <div><dt>Přihlášeni</dt><dd>{}</dd></div><div><dt>Profily</dt><dd>{}</dd></div>
         <div><dt>Verze agenta</dt><dd>{}{fingerprint}</dd></div><div><dt>První hlášení</dt><dd>{}</dd></div>
         <div><dt>Poslední hlášení</dt><dd>{} ({}) · {channel}</dd></div><div><dt>Počet hlášení</dt><dd>{reports}</dd></div></dl>"#,
        department(&ou, &dn), esc(&dom), esc(&os), esc(&ip),
        sessions.iter().map(|s| format!("{} <span class=\"muted\">({}, admin: {})</span>", user_link(&s.user), esc(&s.state), admin_label(s.local_admin))).collect::<Vec<_>>().join(", "),
        profiles.iter().map(|u| user_link(u)).collect::<Vec<_>>().join(", "),
        esc(&ver), ts(first), ts(last), ago(last, now)
    );
    let members: String = c.query_row("SELECT local_admins FROM hosts WHERE hostname=?1", [h], |r|r.get(0)).ok()?;
    let members: Vec<String> = serde_json::from_str(&members).unwrap_or_default();
    b.push_str("<h2>Členové místní skupiny Administrators</h2>");
    if members.is_empty() { b.push_str("<p>Žádní hlášení členové.</p>"); }
    else {
        b.push_str("<ul>");
        for name in members { let _ = write!(b, "<li>{}</li>", esc(&name)); }
        b.push_str("</ul>");
    }
    b.push_str("<h2>Zapnutí a vypnutí stanice (7 dní)</h2>");
    let pending = (status == "missing" && !recorded).then_some(since);
    b.push_str(&station_history(c, v, pending).unwrap_or_else(|_| empty("Historii nelze načíst.")));
    b.push_str(&station_key(c,v).unwrap_or_else(|_| empty("Stav klíče nelze načíst.")));
    b.push_str(&v.panel(c));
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
    b.push_str("</div><div><h2>Webové AI (DNS)</h2>");
    let columns = &[
        ("service", "Služba", "1"),
        ("domain", "Doména", "2"),
        ("days", "Dní", "3"),
        ("last", "Naposledy", "4"),
        ("browser", "Prohlížeč", "5"),
    ];
    let sql = "SELECT service, domain, COUNT(DISTINCT day), MAX(day), browser FROM browser_dns WHERE hostname=?6 GROUP BY service, domain, browser";
    let dns = v.table(c, "host", sql, columns, "3 DESC,1,2,5", "Žádné záznamy.", |r, body| {
        let (svc, d, days, lastday) = (
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?
        );
        let _ = write!(body, "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"num\">{days}</td><td class=\"num\">{}</td><td>{}</td></tr>", esc(&svc), esc(&d), esc(&lastday), esc(&r.get::<_, String>(4)?));
        Ok(())
    });
    b.push_str(&dns);
    b.push_str("</div></div>");
    b.push_str(&crate::web_usage::tables(c,v,false));
    b.push_str("<h2>Příkazy spuštěné AI agenty</h2>");
    b.push_str(&activity_table(c, v));
    if crate::auth::show_controls() {
        let _ = write!(b, r#"<section class="manage"><div><h2>Správa dat stanice</h2>
        Smazání historie na serveru je nevratné.</div>
        <a class="btn outline" href="/host/{}/delete">Smazat data stanice…</a></section>"#, enc(h));
    }
    Some(layout(h, "/hosts", &b))
}

pub fn confirm_delete(host: &str, mismatch: bool) -> String {
    let error = if mismatch {
        r#"<p role="alert">Název nesouhlasí. Žádná data se nesmazala.</p>"#
    } else { "" };
    let h = esc(host);
    let path = enc(host);
    let body = format!(r#"<section class="confirm"><h1>Smazat data stanice {h}?</h1>
        <p>Ze serveru trvale odstraníte záznam stanice, vazbu klíče, odmítnuté pokusy, inventář, rizika, MCP servery, příkazy, dobu běhu a záznamy DNS. <strong>Tuto akci nelze vrátit.</strong></p>
        <p>Agent zůstane nainstalovaný. Při dalším hlášení se stanice znovu objeví bez původní historie. Seznam z AD zůstane zachovaný.</p>
        <form method="post" action="/host/{path}/delete">{error}
        <label>Pro potvrzení napište přesně <strong>{h}</strong>
        <input name="confirm" required autocomplete="off" spellcheck="false" maxlength="63"></label>
        <div class="actions"><a class="btn outline" href="/host/{path}">Zrušit</a>
        <button class="danger" type="submit">Trvale smazat data stanice</button></div></form></section>"#);
    layout("Potvrzení smazání", "/hosts", &body)
}

pub fn user(c: &Connection, v: &View) -> String {
    let u = v.account.as_str();
    let mut b = format!("<h1>{}</h1>", esc(u));
    if let Ok((ou,dn)) = c.query_row("SELECT ou,dn FROM user_ous WHERE user=?1 ORDER BY last_seen DESC, hostname LIMIT 1",
        [u], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
        let _ = write!(b, "<p>Oddělení/OU · {}</p>", department(&ou, &dn));
    }
    b.push_str(&v.panel(c));
    b.push_str("<h2>Rizikové nastavení</h2>");
    b.push_str(&findings_table(c, v));
    b.push_str("<h2>AI nástroje</h2>");
    b.push_str(&installs_table(c, v, true));
    b.push_str("<h2>MCP servery</h2>");
    b.push_str(&mcp_table(c, v, true));
    b.push_str("<h2>Doba běhu</h2>");
    b.push_str(&usage_table(c, v));
    b.push_str(&crate::web_usage::tables(c,v,false));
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
    let b = format!("<h1>Rizikové nastavení AI nástrojů</h1><p>Otevřete nález pro doporučení a změnu stavu. Žádoucí nastavení jsou vidět při volbě Vše včetně info.</p>{}{}", v.panel(c), findings_table(c, v));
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
    let s = if s.trim_start().starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub fn export(c: &Connection, kind: &str) -> Option<String> {
    let sql = match kind {
        "hosts" => "SELECT hostname, domain, os, agent_version, ip, datetime(first_seen,'unixepoch','localtime'), datetime(last_seen,'unixepoch','localtime'), sessions, computer_ou, computer_dn, local_admins FROM hosts ORDER BY hostname COLLATE station",
        "users" => "SELECT user, ou AS user_ou, dn AS user_dn, hostname, datetime(last_seen,'unixepoch','localtime') FROM user_ous o WHERE rowid=(SELECT rowid FROM user_ous WHERE user=o.user ORDER BY last_seen DESC, hostname LIMIT 1) ORDER BY user",
        "installs" => "SELECT hostname, user, tool, name, category, version, source, sessions_7d, datetime(last_used,'unixepoch','localtime') FROM installs ORDER BY hostname COLLATE station, user, name",
        "findings" => "SELECT hostname, user, f.tool, severity, code, title, detail, source, datetime(first_seen,'unixepoch','localtime'), datetime(last_seen,'unixepoch','localtime'), active,state,note,datetime(changed_at,'unixepoch','localtime') AS changed_at,mitigated_by,raw_severity,
            datetime(p.closed_at,'unixepoch','localtime') AS zmizelo,p.closed_at-p.opened_at AS 'trvání v sekundách'
            FROM findings f JOIN finding_states s USING(hostname,user,code,detail)
            JOIN finding_periods p ON p.id=(SELECT MAX(id) FROM finding_periods WHERE decision=s.id)
            WHERE f.active=1 OR p.tool=f.tool ORDER BY severity DESC, hostname COLLATE station",
        "activity" => "SELECT datetime(ts,'unixepoch','localtime'), hostname, user, agent, process, cmdline, chain, tags, severity, count FROM activity ORDER BY ts DESC LIMIT 100000",
        "usage" => "SELECT day, hostname, user, tool, seconds FROM usage ORDER BY day DESC, hostname COLLATE station",
        "mcp" => "SELECT hostname, user, client, name, transport, command, args, url, tags, auto_approve, source FROM mcp ORDER BY hostname COLLATE station",
        "web_use" => "SELECT day, hostname, service, browser, domain, user, active_minutes, bytes_sent, bytes_received
            FROM web_use_daily ORDER BY day DESC,hostname COLLATE station,user,service,browser,domain",
        "web" => "SELECT day, hostname, service, domain, samples,
            (SELECT group_concat(browser, ', ' ORDER BY browser) FROM web_browsers b
             WHERE b.hostname=w.hostname AND b.day=w.day AND b.domain=w.domain) AS browsers
            FROM web w ORDER BY day DESC, hostname COLLATE station",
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

#[cfg(test)]
mod theme_tests {
    use super::*;
    use axum::http::{header, HeaderMap, HeaderValue};

    fn headers(name: header::HeaderName, value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn theme_cookie_is_read_among_other_cookies_and_ignores_unknown_values() {
        let read = |v: &str| Theme::from_headers(&headers(header::COOKIE, v));
        assert_eq!(read("__Host-ao=abc; ao_theme=dark"), Theme::Dark);
        assert_eq!(read("ao_theme=light"), Theme::Light);
        assert_eq!(read("ao_theme=purple"), Theme::Auto);
        assert_eq!(read("xao_theme=dark; ao_themes=dark"), Theme::Auto);
        assert_eq!(Theme::from_headers(&HeaderMap::new()), Theme::Auto);
    }

    #[test]
    fn layout_marks_the_chosen_theme_and_follows_the_system_otherwise() {
        let auto = layout("T", "/", "");
        assert!(auto.starts_with(r#"<!doctype html><html lang="cs"><head>"#) && auto.contains(r#"content="light dark""#));
        assert!(auto.contains(r#"href="/theme?set=auto" rel="nofollow" aria-current="true""#));
        let dark = futures_lite(PREFS.scope(Prefs { theme: Theme::Dark, collapsed: false }, async { layout("T", "/hosts", "") }));
        assert!(dark.starts_with(r#"<!doctype html><html lang="cs" data-theme="dark">"#));
        assert!(dark.contains(r#"href="/theme?set=dark" rel="nofollow" aria-current="true""#));
        assert!(dark.contains(r#"<a href="/hosts" aria-current="page">"#));
        // Icons only, but every choice keeps a name for screen readers and a tooltip.
        for label in ["Podle systému", "Světlý", "Tmavý"] {
            assert!(dark.contains(&format!(r#"title="{label}" aria-label="{label}"><svg aria-hidden="true""#)));
        }
        assert!(!dark.contains("<script"));
    }

    fn futures_lite<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
    }

    #[test]
    fn theme_redirect_stays_on_this_server() {
        let back = |v: &str| back_path(&headers(header::REFERER, v));
        assert_eq!(back("https://ao.example/hosts?days=30&ou=IT#x"), "/hosts?days=30&ou=IT");
        assert_eq!(back("http://127.0.0.1:8080"), "/");
        for bad in ["https://evil.example//evil.example/", "https://a/\\evil", "/hosts", "javascript:x",
            "https://a/theme?set=dark", "https://a/logout"] {
            assert_eq!(back(bad), "/", "{bad}");
        }
        assert_eq!(back_path(&HeaderMap::new()), "/");
    }

    #[test]
    fn theme_switch_sets_or_clears_the_cookie_and_rejects_other_values() {
        let run = |set: &str| {
            let q = axum::extract::Query([("set".to_string(), set.to_string())].into_iter().collect());
            futures_lite(set_theme(q, headers(header::REFERER, "https://ao.example/findings?page=2")))
        };
        let dark = run("dark");
        assert_eq!(dark.status(), 303);
        assert_eq!(dark.headers()[header::LOCATION], "/findings?page=2");
        let cookie = dark.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.starts_with("ao_theme=dark;") && cookie.contains("Max-Age=31536000"));
        let auto = run("auto");
        assert!(auto.headers()[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
        assert_eq!(run("<x>").status(), 400);
    }

    #[test]
    fn rail_collapses_to_icons_with_labels_for_screen_readers() {
        let read = |v: &str| Prefs::from_headers(&headers(header::COOKIE, v));
        assert_eq!(read("ao_theme=dark; ao_rail=collapsed"), Prefs { theme: Theme::Dark, collapsed: true });
        assert!(!read("ao_rail=yes").collapsed && !read("xao_rail=collapsed").collapsed);

        let open = layout("T", "/hosts", "");
        assert!(open.contains(r#"href="/rail?set=collapsed""#) && open.starts_with(r#"<!doctype html><html lang="cs"><head>"#));
        assert!(open.contains(r#"<a href="/hosts" aria-current="page"><svg"#) && !open.contains(r#"title="Stanice""#));

        let closed = futures_lite(PREFS.scope(Prefs { theme: Theme::Auto, collapsed: true }, async { layout("T", "/hosts", "") }));
        assert!(closed.starts_with(r#"<!doctype html><html lang="cs" data-rail="collapsed">"#));
        assert!(closed.contains(r#"href="/rail?set=expanded""#));
        // The label stays in the link (screen readers) and becomes a tooltip.
        assert!(closed.contains(r#"<a href="/hosts" aria-current="page" title="Stanice"><svg"#));
        assert!(closed.contains(r#"<span class="t">Stanice</span>"#));
    }

    #[test]
    fn rail_switch_sets_or_clears_the_cookie() {
        let run = |set: &str| {
            let q = axum::extract::Query([("set".to_string(), set.to_string())].into_iter().collect());
            futures_lite(set_rail(q, headers(header::REFERER, "https://ao.example/tools?sort=hosts")))
        };
        let closed = run("collapsed");
        assert_eq!(closed.status(), 303);
        assert_eq!(closed.headers()[header::LOCATION], "/tools?sort=hosts");
        assert!(closed.headers()[header::SET_COOKIE].to_str().unwrap().starts_with("ao_rail=collapsed;"));
        assert!(run("expanded").headers()[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
        assert_eq!(run("x").status(), 400);
        assert_eq!(back_path(&headers(header::REFERER, "https://a/rail?set=collapsed")), "/");
    }
    // WCAG 2.2 relative luminance and contrast ratio.
    fn luminance(hex: &str) -> f64 {
        let v = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap();
        let ch = |s: u32| {
            let c = ((v >> s) & 0xff) as f64 / 255.0;
            if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * ch(16) + 0.7152 * ch(8) + 0.0722 * ch(0)
    }

    fn contrast(a: &str, b: &str) -> f64 {
        let (x, y) = (luminance(a), luminance(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    // Colour tokens declared in the block that starts at `selector`.
    fn tokens(selector: &str) -> std::collections::HashMap<String, String> {
        let start = CSS.find(selector).unwrap_or_else(|| panic!("{selector}"));
        let block = &CSS[start..];
        let block = &block[block.find('{').unwrap() + 1..block.find('}').unwrap()];
        let mut plain = String::new();
        for (i, part) in block.split("/*").enumerate() {
            plain.push_str(if i == 0 { part } else { part.split_once("*/").map_or("", |p| p.1) });
        }
        plain
            .split(';')
            .filter_map(|d| d.trim().split_once(':'))
            .filter(|(k, v)| k.starts_with("--") && v.trim().starts_with('#'))
            .map(|(k, v)| (k[2..].to_string(), v.trim().to_string()))
            .collect()
    }

    #[test]
    fn colour_tokens_meet_wcag_aa_in_light_dark_and_print() {
        // Text and its background (1.4.3, 4.5:1).
        let text = [
            ("ink", "page"), ("ink", "surface"), ("ink-2", "surface"), ("ink-2", "sunken"),
            ("muted", "surface"), ("muted", "page"), ("muted", "sunken"), ("muted", "hover"),
            ("accent-text", "surface"), ("accent-text", "page"), ("accent-text", "accent-soft"),
            ("accent-ink", "accent"), ("accent-ink", "accent-hover"),
            ("rail-ink", "rail-bg"), ("rail-on-ink", "rail-on"), ("muted", "rail-bg"),
            ("high-ink", "high-bg"), ("med-ink", "med-bg"), ("low-ink", "low-bg"), ("ok-ink", "ok-bg"),
            ("tag-ink", "tag-bg"), ("warn-ink", "warn-bg"), ("code-ink", "code-bg"),
            ("red", "surface"), ("surface", "red"), ("chart-ink", "surface"),
            ("q-ink", "q0"), ("q-ink", "q1"), ("q-ink", "q2"), ("q-ink-strong", "q3"), ("q-ink-strong", "q4"),
        ];
        // Control borders, focus ring and the first chart series (1.4.11, 3:1).
        let ui = [("line-strong", "surface"), ("focus", "surface"), ("focus", "page"), ("red", "surface"), ("c1", "surface")];
        for selector in [":root {", ":root[data-theme=dark] {", ":root,:root[data-theme] {"] {
            let t = tokens(selector);
            for (pairs, min) in [(&text[..], 4.5), (&ui[..], 3.0)] {
                for (fg, bg) in pairs {
                    if selector.starts_with(":root,") && !(t.contains_key(*fg) && t.contains_key(*bg)) {
                        continue; // Print only overrides what it needs.
                    }
                    let ratio = contrast(&t[*fg], &t[*bg]);
                    assert!(ratio >= min, "{selector} {fg} on {bg}: {ratio:.2}");
                }
            }
        }
    }

    #[test]
    fn dark_theme_is_declared_for_the_system_setting_and_the_explicit_choice() {
        let system = &CSS[CSS.find("@media (prefers-color-scheme:dark)").unwrap()..];
        let system = &system[system.find('{').unwrap()..];
        assert_eq!(tokens(":root:where(:not([data-theme=light])) {"), tokens(":root[data-theme=dark] {"));
        assert!(system.contains(":root:where(:not([data-theme=light]))"));
        let keys = |s: &str| tokens(s).into_keys().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(keys(":root {"), keys(":root[data-theme=dark] {"));
        assert!(keys(":root {").len() > 40);
    }
}
