//! Server-owned finding decisions and static remediation guidance.
use std::fmt::Write as _;
use proto::advice::{self, Advice};
use rusqlite::{Connection, OptionalExtension};

use crate::web::{esc, layout, sev, ts};

pub fn status(state: &str, control: bool) -> &'static str {
    if state == "resolved" { return "Vyřešeno"; }
    if control { return "Informace"; }
    match state {
        "mitigated" => "Zmírněno politikou",
        "accepted" => "Přijatý",
        _ => "Nový",
    }
}

pub fn duration(seconds: i64) -> String {
    match seconds {
        ..60 => "méně než minutu".into(),
        60..3600 => format!("{} min", seconds / 60),
        3600..86400 => format!("{} h", seconds / 3600),
        _ => {
            let days = seconds / 86400;
            let unit = match days { 1 => "den", 2..=4 => "dny", _ => "dní" };
            format!("{days} {unit}")
        }
    }
}

pub fn policy(source: &str, original: Option<i64>) -> String {
    let severity = original.map(sev).unwrap_or_else(|| "neuvedena".into());
    format!(r#"<div>Původní závažnost {severity}</div><div class="mono">{}</div>"#, esc(source))
}

fn explain(a: &Advice) -> String {
    let (why, fix) = if crate::db::browser_policy(a.key).is_some() { ("Co nastavení znamená", "Možnosti politiky") }
        else if a.control { ("Proč je to žádoucí", "Jak stav zachovat") }
        else { ("Proč je to riziko", "Jak to napravit") };
    let mut html = format!("<h2>{why}</h2><p>{}</p><h2>{fix}</h2><p>{}</p>", esc(a.why), esc(a.fix));
    if !a.example.is_empty() {
        let _ = write!(html, "<pre>{}</pre>", esc(a.example));
    }
    html
}

pub fn catalog() -> String {
    let mut b = String::from(r#"<h1>Katalog rizik</h1><p>Rozbalte název pro vysvětlení a doporučený postup. Stejný štítek může mít u příkazu a MCP jiný význam.</p>"#);
    for (heading, entries) in [("Nálezy", advice::FINDINGS), ("Štítky příkazů", advice::COMMAND_TAGS), ("Štítky MCP", advice::MCP_TAGS)] {
        if heading == "Štítky příkazů" {
            b.push_str(r#"<h2 id="score">Skóre příkazu · 0–10</h2>
                <p>Rozhoduje nejvyšší váha. Neznámý štítek přebírá 0, 2, 4 nebo 7 bodů podle závažnosti řádku.
                Za <code>elevated</code> a <code>in-dangerous-mode</code> přičteme po bodu.
                Za jednu nebo více nebezpečných kombinací přičteme 2 body. Výsledek je nejvýš 10.</p>
                <p>Kombinace tvoří <code>download</code> s <code>encoded-exec</code>, <code>agent-encoded</code>
                nebo <code>credentials</code> a <code>remote-exec</code> s <code>network-scan</code> nebo <code>ad-recon</code>.</p>
                <div class="results"><table><tr><th>Váha</th><th>Štítky příkazů</th></tr>"#);
            for weight in 0..=10 {
                let labels = crate::score::WEIGHTS.iter().filter(|(_, w)| *w == weight)
                    .map(|(key, _)| format!("<code>{key}</code>")).collect::<Vec<_>>().join(", ");
                let _ = write!(b, "<tr><td>{weight}</td><td>{labels}</td></tr>");
            }
            b.push_str("</table></div>");
        }
        let _ = write!(b, r#"<h2>{heading}</h2><div class="results"><table><tr><th>Kód</th><th>Název a doporučení</th></tr>"#);
        for a in entries {
            let label = if crate::db::informational(a.key) { " · informace" } else { "" };
            let _ = write!(b, r#"<tr><td><code>{}</code></td><td><details><summary>{}{label}</summary>{}</details></td></tr>"#,
                esc(a.key), esc(a.title), explain(a));
        }
        b.push_str("</table></div>");
    }
    layout("Katalog rizik", "/catalog", &b)
}

pub fn detail(c: &Connection, id: i64) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT hostname,user,code,detail,tool,severity,title,source,last_seen,state,note,changed_at,active,mitigated_by,raw_severity
        FROM finding_states s JOIN findings f USING(hostname,user,code,detail)
        WHERE s.id=?1 ORDER BY active DESC,last_seen DESC,tool LIMIT 1", [id], |r| {
        let field = |key: &str| r.get::<_, String>(key);
        let code = field("code")?;
        let advice = advice::finding(&code);
        let control = crate::db::informational(&code);
        let state = field("state")?;
        let active = r.get::<_, bool>("active")?;
        let source = field("mitigated_by")?;
        let accepted_admin = code == crate::admin::CODE && state == "accepted";
        let display = if active && !source.is_empty() && !accepted_admin { "mitigated" } else { &state };
        let title = field("title")?;
        let origin = if code == crate::admin::CODE { "Vyhodnocení serveru" } else { "Nález agenta" };
        let heading = advice.map_or(title.as_str(), |a| a.title);
        let mut b = format!(r#"<article class="advice"><a href="/findings">← Rizika</a>
            <h1>{}</h1><p>{} · {} · <code>{}</code></p>
            <dl class="facts"><div><dt>Stanice</dt><dd>{}</dd></div><div><dt>Uživatel</dt><dd>{}</dd></div>
            <div><dt>Nástroj</dt><dd>{}</dd></div><div><dt>{origin}</dt><dd>{}</dd></div>
            <div><dt>Zdroj</dt><dd>{}</dd></div><div><dt>Naposledy hlášeno</dt><dd>{}</dd></div></dl>
            <p class="mono">{}</p>"#, esc(heading), sev(if control || !source.is_empty() { 0 } else { r.get("severity")? }),
            status(display, control), esc(&code), esc(&field("hostname")?), esc(&field("user")?),
            esc(&field("tool")?), esc(&title), esc(&field("source")?), ts(r.get("last_seen")?), esc(&field("detail")?));
        if !source.is_empty() {
            let _ = write!(b, r#"<div class="banner">{}</div>"#, policy(&source, r.get("raw_severity")?));
        }
        if accepted_admin && !source.is_empty() {
            let _ = write!(b, r#"<p class="note">{}</p>"#, esc(&field("note")?));
        }
        if !active { b.push_str("<p>Poslední hlášení už nález neobsahuje.</p>"); }
        if let Some(a) = advice { b.push_str(&explain(a)); }
        else { b.push_str("<p>vysvětlení zatím není</p>"); }
        if !control && active && source.is_empty() && crate::auth::show_controls() {
            let note = field("note")?;
            let _ = write!(b, r#"<h2>Stav nálezu</h2><div class="banner"><strong>{}</strong> · {}<p class="note">{}</p>
                <form method="post" action="/finding/{id}"><label>Poznámka (povinná při přijetí rizika)
                <textarea name="note" maxlength="2000" rows="3">{}</textarea></label>
                <div class="actions"><button name="state" value="accepted">Přijmout riziko</button>
                <button class="outline" name="state" value="new">Vrátit mezi nové</button></div></form>
                <p class="muted">Když nový nález v hlášení chybí, server ho označí jako vyřešený. Při návratu se znovu otevře. Přijetí zůstává v platnosti.</p></div>"#,
                status(&state, false), ts(r.get("changed_at")?), esc(&note), esc(&note));
        }
        else if !control && matches!(state.as_str(), "resolved" | "accepted") {
            let _ = write!(b, r#"<p>{} · {}</p><p class="note">{}</p>"#,
                status(&state, false), ts(r.get("changed_at")?), esc(&field("note")?));
        }
        b.push_str("</article>");
        Ok(layout(heading, "/findings", &b))
    }).optional()
}
