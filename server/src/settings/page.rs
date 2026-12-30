//! HTML for /settings. Secret values never reach the page: a stored secret
//! shows as dots with a field to replace it.
use std::fmt::Write as _;

use super::{Draft, Field, Group, Kind, Notice, Store, GROUPS};
use crate::web::{esc, layout};
use crate::Shared;

const TABS: [(&str, &str); 5] = [
    ("login", "Přihlášení"),
    ("notify", "Upozornění"),
    ("admin", "Admin práva"),
    ("security", "Zabezpečení"),
    ("data", "Data"),
];

/// Settings heading and tabs. Accounts and notification status keep their own
/// addresses (forms post there) but show as tabs of the settings page.
pub fn header(current: &str) -> String {
    let mut html = String::from(r#"<h1>Nastavení</h1><nav class="tabs" aria-label="Záložky nastavení">"#);
    for (id, href, label) in [
        ("login", "/settings?tab=login", "Přihlášení"),
        ("accounts", "/accounts", "Účty"),
        ("notify", "/settings?tab=notify", "Upozornění"),
        ("notifications", "/notifications", "Stav upozornění"),
        ("admin", "/settings?tab=admin", "Admin práva"),
        ("security", "/settings?tab=security", "Zabezpečení"),
        ("data", "/settings?tab=data", "Data"),
    ] {
        let on = if id == current { r#" aria-current="page""# } else { "" };
        let _ = write!(html, r#"<a href="{href}"{on}>{label}</a>"#);
    }
    html.push_str("</nav>");
    html
}

pub fn tab(value: &str) -> &'static str {
    TABS.iter().find(|(id, _)| *id == value).map_or("login", |(id, _)| id)
}

fn input(field: &Field, value: &str, disabled: bool) -> String {
    let off = if disabled { " disabled" } else { "" };
    let name = field.key;
    let placeholder = if field.default.is_empty() { String::new() } else { format!(r#" placeholder="výchozí {}""#, esc(field.default)) };
    match field.kind {
        Kind::Flag => {
            let on = if value == "1" { " checked" } else { "" };
            format!(r#"<input type="checkbox" name="{name}" value="1"{on}{off}>"#)
        }
        Kind::Area => format!(r#"<textarea name="{name}" rows="6" spellcheck="false"{off}>{}</textarea>"#, esc(value)),
        Kind::Number => format!(r#"<input name="{name}" inputmode="numeric" value="{}"{placeholder}{off}>"#, esc(value)),
        Kind::Text => format!(r#"<input name="{name}" value="{}" spellcheck="false" autocomplete="off"{placeholder}{off}>"#, esc(value)),
        Kind::Choice(options) => {
            let current = if value.is_empty() { field.default } else { value };
            let mut html = format!(r#"<select name="{name}"{off}>"#);
            for (id, label) in options {
                let on = if *id == current { " selected" } else { "" };
                let _ = write!(html, r#"<option value="{id}"{on}>{label}</option>"#);
            }
            html.push_str("</select>");
            html
        }
    }
}

// A stored secret is never echoed: dots, plus a hidden field to replace it.
fn secret(field: &Field, stored: bool, locked: bool) -> String {
    let name = field.key;
    if locked {
        return format!(r#"<span class="masked">{}</span>"#, if stored { "••••" } else { "nenastaveno" });
    }
    if !stored {
        return format!(r#"<input type="password" name="{name}" autocomplete="new-password" spellcheck="false">"#);
    }
    format!(
        r#"<span class="masked">•••• uloženo</span><details><summary>Změnit</summary>
        <input type="password" name="{name}" autocomplete="new-password" spellcheck="false" aria-label="Nová hodnota">
        <label class="check"><input type="checkbox" name="{name}.clear" value="1">Odstranit uloženou hodnotu</label></details>"#
    )
}

fn form(st: &Shared, group: &Group, store: &Store, draft: Option<&Draft>, buttons: &str, extra: &str) -> String {
    let live = &st.settings;
    let locked = live.locked(group);
    let values = draft.filter(|d| d.group == group.id).map_or(store, |d| &d.values);
    let mut html = format!(
        r#"<form class="settings" method="post" action="/settings"><input type="hidden" name="group" value="{}"><h2>{}</h2>"#,
        group.id,
        esc(group.title)
    );
    if locked {
        html.push_str(r#"<p class="notice" role="note">Nastaveno v server.env, ten má přednost. Hodnoty z nástěnky se pro tuto skupinu nepoužijí.</p>"#);
    }
    if draft.is_some_and(|d| d.group == group.id && d.secret_typed) {
        html.push_str(r#"<p class="muted">Zadané tajné hodnoty se na stránku nevracejí. Před uložením je zadejte znovu.</p>"#);
    }
    for field in group.fields {
        let from_env = live.from_env(group, field);
        let env_value = match (from_env, field.key == super::ENABLED) {
            // server.env switches AD on by setting its address.
            (true, true) => if live.env("AO_LDAP_URL").is_some() { "1".into() } else { String::new() },
            (true, false) => live.env(field.key).unwrap_or_default(),
            _ => String::new(),
        };
        let control = if field.secret {
            let stored = if from_env { !env_value.is_empty() } else { store.get(field.key).is_some_and(|v| !v.is_empty()) };
            secret(field, stored, from_env)
        } else if from_env {
            input(field, &env_value, true)
        } else {
            input(field, values.get(field.key).map_or("", String::as_str), false)
        };
        let source = if from_env {
            format!(r#"<small class="locked">nastaveno v server.env ({})</small>"#, field.key)
        } else if field.key == super::ENABLED {
            String::new()
        } else {
            format!(r#"<small class="muted">server.env: {}</small>"#, field.key)
        };
        let help = if field.help.is_empty() { String::new() } else { format!(r#"<small class="muted">{}</small>"#, esc(field.help)) };
        let class = if matches!(field.kind, Kind::Flag) { r#" class="check""# } else { "" };
        let _ = write!(html, r#"<label{class}>{}{control}{help}{source}</label>"#, esc(field.label));
    }
    html.push_str(extra);
    let save = if locked { "" } else { r#"<button name="action" value="save">Uložit</button>"# };
    let _ = write!(html, r#"<div class="actions">{save}{buttons}</div></form>"#);
    html
}

fn login(st: &Shared, store: &Store, draft: Option<&Draft>) -> String {
    let ad = super::group("ad").unwrap();
    let state = match st.auth.directory() {
        Some(d) if d.has_service() => "zapnuto, se servisním účtem",
        Some(_) => "zapnuto",
        None => "vypnuto",
    };
    let mut html = format!(
        r#"<section class="manage"><h2>Místní účty</h2><p>Místní účty a jejich role spravujete na stránce
        <a href="/accounts">Účty</a>. Místní účet funguje i při výpadku AD.</p></section>
        <p>Přihlášení účty AD: <strong>{state}</strong>. Uživatel se přihlašuje vlastním jménem a heslem přímo
        proti řadiči (bind). Uložení změn ukončí přihlášení všech účtů AD, místní účty zůstanou přihlášené.</p>"#
    );
    let extra = r#"<fieldset><legend>Otestovat přihlášení</legend>
        <p class="muted">Ověří jméno a heslo s hodnotami ve formuláři, ukáže skupiny a roli. Nic neuloží, nevytvoří relaci, heslo se nezapisuje do auditu.</p>
        <label>Uživatel<input name="test_user" autocomplete="off" spellcheck="false"></label>
        <label>Heslo<input type="password" name="test_password" autocomplete="new-password"></label></fieldset>"#;
    let buttons = r#"<button class="outline" name="action" value="test">Otestovat připojení</button>
        <button class="outline" name="action" value="login">Otestovat přihlášení</button>
        <button class="outline" name="action" value="preview">Náhled členů skupin</button>"#;
    html.push_str(&form(st, ad, store, draft, buttons, extra));
    html
}

fn notifications(st: &Shared, store: &Store, draft: Option<&Draft>) -> String {
    let mut html = String::from(
        r#"<p>Kanál začne nebo přestane doručovat do několika sekund po uložení. Zprávy čekající ve frontě se při změně nesmažou.
        Stav fronty a doručení je na záložce <a href="/notifications">Stav upozornění</a>.</p>"#,
    );
    let test = r#"<button class="outline" name="action" value="test">Odeslat zkušební zprávu</button>"#;
    for group in GROUPS.iter().filter(|g| g.channel.is_some()) {
        html.push_str(&form(st, group, store, draft, test, ""));
    }
    html.push_str(&form(st, super::group("notify").unwrap(), store, draft, "", ""));
    html
}

pub fn render(st: &Shared, store: &Store, tab: &'static str, notice: Option<&Notice>, draft: Option<&Draft>) -> String {
    let mut html = header(tab);
    html.push_str(r#"<p class="muted">Jen pro server. Agenti z nástěnky nedostávají nic, jejich nastavení přichází jen z GPO a registru. Hodnota v server.env má vždy přednost.</p>"#);
    for (id, message) in st.settings.warnings() {
        let title = super::group(id).map_or(id, |g| g.title);
        let _ = write!(html, r#"<p class="notice" role="alert">{}: {}</p>"#, esc(title), esc(&message));
    }
    if let Some(n) = notice {
        let class = if n.ok { "banner" } else { "notice" };
        let _ = write!(html, r#"<div class="{class}" role="status"><strong>{}</strong>"#, esc(&n.title));
        if !n.lines.is_empty() {
            html.push_str("<ul>");
            for line in &n.lines {
                let _ = write!(html, "<li>{}</li>", esc(line));
            }
            html.push_str("</ul>");
        }
        html.push_str("</div>");
    }
    html.push_str(&match tab {
        "notify" => notifications(st, store, draft),
        "admin" => form(st, super::group("admin").unwrap(), store, draft, "", ""),
        "security" => form(st, super::group("security").unwrap(), store, draft, "", ""),
        "data" => form(st, super::group("data").unwrap(), store, draft, "", "")
            + &form(st, super::group("web_upload").unwrap(), store, draft, "", ""),
        _ => login(st, store, draft),
    });
    layout("Nastavení", "/settings", &html)
}
