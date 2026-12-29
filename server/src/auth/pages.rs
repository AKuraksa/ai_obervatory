use super::*;
use crate::{
    filters, read_dashboard,
    web::{enc, esc, layout, ts},
};
use axum::extract::Query;
use std::fmt::Write as _;

pub(super) const POLICY: &str = "Heslo musí mít alespoň 12 znaků a nejvýše 1 024 bajtů.";

fn panel(title: &str, message: &str, form: &str) -> String {
    let alert = if message.is_empty() {
        String::new()
    } else {
        format!(r#"<p class="notice" role="alert">{}</p>"#, esc(message))
    };
    format!(
        r#"<!doctype html><html lang="cs"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{title} · AI Observatory</title><style>{}</style></head>
        <body class="signin"><main class="banner"><strong>AI Observatory</strong>
        <h1>{title}</h1>{alert}{form}</main></body></html>"#,
        crate::web::CSS
    )
}

pub(super) fn login(message: &str, directory: bool, plain: bool) -> Html<String> {
    let warning = if plain {
        r#"<p class="notice" role="note">Nešifrované přihlášení (AO_ALLOW_HTTP_LOGIN=1). Heslo jde po síti čitelně, používejte jen pro vývoj a ladění.</p>"#
    } else {
        ""
    };
    let hint = if directory {
        r#"<p class="muted">Použijte místní účet nebo účet AD. V AD můžete zadat jméno, DOMÉNA\jméno nebo jméno@doména. Při shodě jmen použijte pro AD doménu.</p>"#
    } else {
        ""
    };
    Html(panel(
        "Přihlášení",
        message,
        &format!(
            r#"{warning}{hint}<form action="/login" method="post">
        <label>Uživatelské jméno<input name="username" autocomplete="username" required autofocus></label>
        <label>Heslo<input name="password" type="password" autocomplete="current-password" required></label>
        <button>Přihlásit se</button></form>"#
        ),
    ))
}

pub(super) fn password(message: &str) -> String {
    let note = if VIEWER.with(|a| a.forced) {
        "Než otevřete nástěnku, nahraďte dočasné heslo vlastním."
    } else {
        r#"<a href="/">Zpět na nástěnku</a>"#
    };
    panel(
        "Změna hesla",
        message,
        &format!(
            r#"<p>{note}</p><p>{POLICY} Po změně se znovu přihlaste.</p>
        <form action="/password" method="post">
        <label>Současné heslo<input type="password" autocomplete="current-password" name="current" required></label>
        <label>Nové heslo<input type="password" autocomplete="new-password" name="password" minlength="12" required></label>
        <label>Nové heslo znovu<input type="password" autocomplete="new-password" name="confirm" required></label>
        <button>Uložit nové heslo</button></form>
        <form action="/logout" method="post"><button class="outline">Odhlásit se</button></form>"#
        ),
    )
}

pub fn navigation(active: &str) -> String {
    VIEWER.try_with(|a| {
        if a.name.is_empty() { return String::from(r#"<div class="identity">Test bez přihlášení</div>"#); }
        let mut html = String::new();
        if a.admin {
            for (path,title,icon) in [("/accounts","Účty","M4 20a7 7 0 0 1 14 0M7 7a4 4 0 1 0 8 0 4 4 0 1 0-8 0M19 6v6m-3-3h6"),
                ("/audit","Audit","M4 4h16v16H4zM8 9h8M8 14h6"),
                ("/settings","Nastavení","M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2")] {
                let on = if active==path { r#" aria-current="page""# } else { "" };
                let badge = if path=="/settings" && a.settings_warning {
                    r#" <strong class="warn" title="Některé uložené nastavení je neplatné">!</strong>"#
                } else { "" };
                let _ = write!(html,r#"<a href="{path}"{on}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="{icon}"/></svg>{title}{badge}</a>"#);
            }
        }
        let role = if a.admin { "správce" } else { "čtenář" };
        let _ = write!(html,r#"<div class="identity"><strong>{}</strong> · {role}</div>"#,esc(&a.label()));
        if a.session.is_some() {
            if !a.ad { html.push_str(r#"<a href="/password">Změnit heslo</a>"#); }
            html.push_str(r#"<form action="/logout" method="post"><button>Odhlásit se</button></form>"#);
        }
        html
    }).unwrap_or_default()
}

fn account_table(c: &Connection) -> Result<String> {
    let mut html = format!(
        r#"<h1>Účty nástěnky</h1>
        <p>Správce může měnit data a spravovat účty. Čtenář může prohlížet data a exportovat CSV.</p>
        <h2>Přidat účet</h2>
        <p>Formulář vytvoří místní účet. Doménové účty se objeví po prvním přihlášení přes AD.</p>
        <form class="filters" action="/accounts" method="post">
        <label>Uživatelské jméno<input name="username" autocomplete="off" required></label>
        <label>Role<select name="role"><option value="reader">Čtenář</option><option value="admin">Správce</option></select></label>
        <label>Dočasné heslo<input name="password" type="password" minlength="12" autocomplete="new-password" required></label>
        <button name="action" value="add">Přidat účet</button></form>
        <p class="muted">{POLICY} Po vytvoření účtu i po resetu si uživatel musí zvolit vlastní heslo. Každá změna účtu ukončí jeho relace.</p>
        <h2>Správa účtů</h2><div class="results"><table><tr><th>Účet</th><th>Role</th><th>Stav</th><th>Akce</th></tr>"#
    );
    let mut st = c.prepare(
        "SELECT username,role='admin',blocked,must_change,kind FROM accounts ORDER BY username COLLATE NOCASE",
    )?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let name = esc(&row.get::<_, String>(0)?);
        let (role, next, label) = if row.get(1)? {
            ("Správce", "reader", "Změnit na čtenáře")
        } else {
            ("Čtenář", "admin", "Změnit na správce")
        };
        let (status, action, toggle) = if row.get(2)? {
            ("Blokovaný", "unblock", "Odblokovat")
        } else {
            ("Aktivní", "block", "Zablokovat")
        };
        let reset = if row.get(3)? { " · čeká na změnu hesla" } else { "" };
        if row.get::<_, String>(4)? == "ad" {
            let access = if row.get(2)? { "Bez skupiny" } else { role };
            let _ = write!(
                html,
                r#"<tr><td><strong>{name} (AD)</strong></td><td>{access}</td>
                <td>Podle posledního ověření</td><td>Spravuje Active Directory</td></tr>"#
            );
            continue;
        }
        let _ = write!(
            html,
            r#"<tr><td><strong>{name}</strong></td><td>{role}</td><td>{status}{reset}</td><td>
            <form class="actions" action="/accounts" method="post">
            <input type="hidden" name="username" value="{name}"><input type="hidden" name="role" value="{next}">
            <button class="outline" name="action" value="role">{label}</button>
            <button class="outline" name="action" value="{action}">{toggle}</button></form>
            <details><summary>Reset hesla</summary><form class="actions" action="/accounts" method="post">
            <input type="hidden" name="username" value="{name}">
            <label>Nové dočasné heslo<input type="password" autocomplete="new-password" required minlength="12" name="password"></label>
            <button value="reset" name="action">Nastavit dočasné heslo</button></form></details></td></tr>"#
        );
    }
    html.push_str("</table></div>");
    Ok(layout("Účty", "/accounts", &html))
}

pub(super) async fn accounts(State(st): State<Shared>) -> Response {
    read_dashboard(&st, |c| account_table(c).map(Html).map_err(|_| ERROR).into_response()).await
}

fn label(action: &str) -> &str {
    match action {
        "login" => "Přihlášení",
        "login.basic" => "Přihlášení skriptu",
        "login.failed" => "Neúspěšné přihlášení",
        "login.limited" => "Omezení pokusů",
        "login.unavailable" => "Ověření AD nedostupné",
        "account.ad.admin" => "Role správce z AD",
        "account.ad.reader" => "Role čtenáře z AD",
        "account.ad.denied" => "Odebrání přístupu podle AD",
        "logout" => "Odhlášení",
        "host.view" => "Detail stanice",
        "user.view" => "Detail uživatele",
        "export" => "Export CSV",
        "host.delete" => "Smazání stanice",
        "host.unbind" => "Zrušení vazby klíče",
        "account.bootstrap" => "První správce",
        "account.add.admin" => "Přidání správce",
        "account.add.reader" => "Přidání čtenáře",
        "account.role.admin" => "Změna role na správce",
        "account.role.reader" => "Změna role na čtenáře",
        "account.block" => "Blokace účtu",
        "account.unblock" => "Odblokování účtu",
        "account.reset" => "Reset hesla",
        "account.password" => "Změna hesla",
        "coverage.import" => "Import z AD",
        "finding.accepted" => "Přijetí rizika",
        "finding.new" => "Vrácení mezi nové",
        "notifications.test" => "Test upozornění",
        "settings.change" => "Změna nastavení",
        "settings.test.ad" => "Test připojení k AD",
        "settings.test.login" => "Test přihlášení AD",
        "settings.preview.ad" => "Náhled členů skupin AD",
        "settings.test.channel" => "Test kanálu upozornění",
        other => other,
    }
}

fn audit_table(c: &Connection, q: filters::Query, days: i64) -> Result<String> {
    let filter = q
        .get("q")
        .map(|s| s.chars().take(128).collect::<String>())
        .unwrap_or_default();
    let before = q.get("before").and_then(|v| v.parse::<i64>().ok()).unwrap_or(i64::MAX);
    let mut html = format!(
        r#"<h1>Audit</h1><p>Události se uchovávají {days} dní. Časy odpovídají místnímu času serveru.</p>
        <form class="filters" method="get" action="/audit">
        <label>Účet, IP, kód akce nebo cíl<input type="search" name="q" value="{}"></label>
        <button>Filtrovat</button><a href="/audit">Zrušit filtr</a></form>
        <div class="results"><table><tr><th>Kdy</th><th>Účet</th><th>IP</th><th>Akce</th><th>Cíl</th></tr>"#,
        esc(&filter)
    );
    let mut st = c.prepare("SELECT id,at,actor,ip,action,target FROM audit_log WHERE id<?1 AND
        (?2='' OR instr(lower(actor),lower(?2)) OR instr(ip,?2) OR instr(action,lower(?2)) OR instr(lower(target),lower(?2)))
        ORDER BY id DESC LIMIT 101")?;
    let mut rows = st.query(params![before, filter])?;
    let mut last = None;
    for _ in 0..100 {
        let Some(row) = rows.next()? else {
            break;
        };
        last = Some(row.get::<_, i64>(0)?);
        let field = |idx: usize| row.get::<_, String>(idx);
        let actor = field(2)?;
        let action = field(4)?;
        let _ = write!(
            html,
            r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}<br><code>{}</code></td><td>{}</td></tr>"#,
            ts(row.get(1)?),
            if actor.is_empty() { "–".into() } else { esc(&actor) },
            esc(&field(3)?),
            esc(label(&action)),
            esc(&action),
            esc(&field(5)?)
        );
    }
    html.push_str("</table></div>");
    if let Some(id) = last {
        if rows.next()?.is_some() {
            let _ = write!(
                html,
                r#"<a class="btn" href="/audit?q={}&amp;before={id}">Starší záznamy</a>"#,
                enc(&filter)
            );
        }
    } else {
        html.push_str(&crate::web::empty("Žádné odpovídající záznamy."));
    }
    Ok(layout("Audit", "/audit", &html))
}

pub(super) async fn audit(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    let days = st.settings.retention();
    read_dashboard(&st, move |c| {
        audit_table(c, q, days).map(Html).map_err(|_| ERROR).into_response()
    })
    .await
}
