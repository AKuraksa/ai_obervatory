//! Server-owned finding decisions and static remediation guidance.
use std::fmt::Write as _;
use proto::advice::{self, Advice};
use rusqlite::{Connection, OptionalExtension};

use crate::web::{esc, layout, sev, ts};

pub fn status(state: &str, control: bool) -> &'static str {
    if control { return "Informace"; }
    match state {
        "accepted" => "Přijatý",
        "resolved" => "Vyřešený",
        _ => "Nový",
    }
}

fn explain(a: &Advice) -> String {
    let (why, fix) = if a.control { ("Proč je to žádoucí", "Jak stav zachovat") }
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
        let _ = write!(b, r#"<h2>{heading}</h2><div class="results"><table><tr><th>Kód</th><th>Název a doporučení</th></tr>"#);
        for a in entries {
            let label = if a.control { " · informace" } else { "" };
            let _ = write!(b, r#"<tr><td><code>{}</code></td><td><details><summary>{}{label}</summary>{}</details></td></tr>"#,
                esc(a.key), esc(a.title), explain(a));
        }
        b.push_str("</table></div>");
    }
    layout("Katalog rizik", "/catalog", &b)
}

pub fn detail(c: &Connection, id: i64) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT hostname,user,code,detail,tool,severity,title,source,last_seen,state,note,changed_at,active
        FROM finding_states s JOIN findings f USING(hostname,user,code,detail)
        WHERE s.id=?1 ORDER BY active DESC,last_seen DESC,tool LIMIT 1", [id], |r| {
        let field = |key: &str| r.get::<_, String>(key);
        let code = field("code")?;
        let advice = advice::finding(&code);
        let control = advice.is_some_and(|a| a.control);
        let state = field("state")?;
        let title = field("title")?;
        let heading = advice.map_or(title.as_str(), |a| a.title);
        let mut b = format!(r#"<article class="advice"><a href="/findings">← Rizika</a>
            <h1>{}</h1><p>{} · {} · <code>{}</code></p>
            <dl class="facts"><div><dt>Stanice</dt><dd>{}</dd></div><div><dt>Uživatel</dt><dd>{}</dd></div>
            <div><dt>Nástroj</dt><dd>{}</dd></div><div><dt>Nález agenta</dt><dd>{}</dd></div>
            <div><dt>Zdroj</dt><dd>{}</dd></div><div><dt>Naposledy hlášeno</dt><dd>{}</dd></div></dl>
            <p class="mono">{}</p>"#, esc(heading), sev(if control { 0 } else { r.get("severity")? }),
            status(&state, control), esc(&code), esc(&field("hostname")?), esc(&field("user")?),
            esc(&field("tool")?), esc(&title), esc(&field("source")?), ts(r.get("last_seen")?), esc(&field("detail")?));
        if !r.get::<_, bool>("active")? { b.push_str("<p>Poslední hlášení už nález neobsahuje.</p>"); }
        if let Some(a) = advice { b.push_str(&explain(a)); }
        else { b.push_str("<p>vysvětlení zatím není</p>"); }
        if !control {
            let note = field("note")?;
            let _ = write!(b, r#"<h2>Stav nálezu</h2><div class="banner"><strong>{}</strong> · {}<p class="note">{}</p>
                <form method="post" action="/finding/{id}"><label>Poznámka (povinná při přijetí rizika)
                <textarea name="note" maxlength="2000" rows="3">{}</textarea></label>
                <div class="actions"><button name="state" value="accepted">Přijmout riziko</button>
                <button class="outline" name="state" value="resolved">Označit jako vyřešený</button>
                <button class="outline" name="state" value="new">Vrátit mezi nové</button></div></form>
                <p class="muted">Pokud agent vyřešený nález znovu ohlásí, vrátí se mezi nové.</p></div>"#,
                status(&state, false), ts(r.get("changed_at")?), esc(&note), esc(&note));
        }
        b.push_str("</article>");
        Ok(layout(heading, "/findings", &b))
    }).optional()
}
