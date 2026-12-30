//! Authenticated notification settings and delivery history.
use std::fmt::Write as _;
use axum::{extract::{Query, State}, http::StatusCode, response::{Html, IntoResponse, Redirect, Response}};
use rusqlite::{Connection, Result};

use super::{Config, Detail, Message};
use crate::{filters, web::{esc, layout, ts}, Shared};

pub(super) fn render(c: &Connection, config: Option<&Config>, sent: bool, authenticated: bool) -> Result<String> {
    let mut html = format!("{}<h2>Stav upozornění</h2>", crate::settings::header("notifications"));
    let legacy: i64 = c.query_row("SELECT COUNT(*) FROM webhook_queue WHERE channel='legacy'", [], |r| r.get(0))?;
    if legacy > 0 {
        let _ = write!(html, r#"<p class="notice">Zprávy ze staré fronty bez určeného kanálu ({legacy}) zůstanou do konce retence neodeslané.</p>"#);
    }
    let Some(config) = config else {
        html.push_str(r#"<div class="banner"><h2>Žádný aktivní kanál</h2><p>Nastavte Telegram, Slack, Discord, Teams nebo vlastní webhook v <a href="/settings?tab=notify">Nastavení</a>, nebo v <code>server.env</code> (má přednost).</p></div>"#);
        return Ok(layout("Stav upozornění", "/settings", &html));
    };
    let detail = match config.detail {
        Detail::Counts => "Rizika a počty bez jmen",
        Detail::Hosts => "Počty a stanice",
        Detail::Users => "Počty, stanice a uživatelé",
    };
    let digest = config.digest.map(|t| t.format("%H:%M").to_string()).unwrap_or_else(|| "Vypnuto".into());
    let level = ["Informativní","Nízká","Střední","Vysoká"][config.min as usize];
    let offline = match config.offline_hours {
        0 => "Vypnuto".into(),
        _ if config.offline_delay().is_none() => "Potlačeno minimální závažností".into(),
        hours => format!("Po {hours} h"),
    };
    let _ = write!(html, r#"<dl class="facts">
        <div><dt>Minimální závažnost nálezu</dt><dd>{level}</dd></div>
        <div><dt>Příkazy od skóre</dt><dd>{}</dd></div>
        <div><dt>Podrobnosti zpráv</dt><dd>{detail}</dd></div>
        <div><dt>Okno pro slučování</dt><dd>{} s</dd></div>
        <div><dt>Prodleva při zastavení agenta</dt><dd>{} s</dd></div>
        <div><dt>Nedostupná stanice</dt><dd>{offline}</dd></div>
        <div><dt>Denní souhrn podle času serveru</dt><dd>{digest}</dd></div></dl>
        <h2>Zapnuté kanály</h2>"#, config.command_score, config.batch, config.stop_delay);
    if sent {
        html.push_str(r#"<p class="banner" role="status">Zkušební zpráva byla zařazena do fronty všech zapnutých kanálů. Pro kontrolu doručení obnovte stránku.</p>"#);
    }
    html.push_str(r#"<div class="results"><table><tr><th>Kanál</th><th>Cíl</th><th>Ve frontě</th><th>Zahozeno</th><th>Poslední doručení</th><th>Poslední chyba</th></tr>"#);
    let mut st = c.prepare("SELECT (SELECT COUNT(*) FROM webhook_queue WHERE channel=?1),
        COALESCE(delivered_at,0),COALESCE(failed_at,0),COALESCE(error,''),COALESCE(dropped,0)
        FROM (SELECT ?1 AS channel) LEFT JOIN notification_status USING(channel)")?;
    for dest in &config.destinations {
        let name = dest.channel.name();
        let (pending,ok,failed,reason,dropped): (i64,i64,i64,String,i64) =
            st.query_row([name], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        let error = if failed > 0 { format!("{} · {}", ts(failed), esc(&reason)) } else { "–".into() };
        let _ = write!(html, r#"<tr><td><strong>{name}</strong></td><td><code>{}</code></td>
            <td class="num">{pending}</td><td class="num">{dropped}</td><td>{}</td><td>{error}</td></tr>"#, esc(dest.masked()),ts(ok));
    }
    html.push_str(r#"</table></div><p class="muted">Zprávy pro chatovací služby procházejí jejich cloudem. Adresy i podrobnosti změní správce v <a href="/settings?tab=notify">Nastavení</a>, hodnoty ze <code>server.env</code> mají přednost.</p>"#);
    if authenticated {
        html.push_str(r#"<form class="manage" method="post" action="/notifications/test">
            <span>Test odešle všem zapnutým kanálům zprávu bez údajů o stanicích a uživatelích.</span>
            <button type="submit">Odeslat zkušební zprávu</button></form>"#);
    } else {
        html.push_str("<p>Test může odeslat jen přihlášený správce.</p>");
    }
    Ok(layout("Stav upozornění", "/settings", &html))
}

pub async fn dashboard(State(st): State<Shared>, Query(q): Query<filters::Query>) -> Response {
    let config = st.notifications.get();
    let authenticated = !st.auth.disabled && crate::auth::show_controls();
    crate::read_dashboard(&st, move |c| {
        match render(c,config.as_deref(),q.get("test").is_some_and(|s| s=="queued"),authenticated) {
            Ok(html) => Html(html).into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }).await
}

pub async fn test_message(State(st): State<Shared>, axum::Extension(actor): axum::Extension<crate::Actor>) -> Response {
    let Some(config) = st.notifications.get() else { return StatusCode::CONFLICT.into_response() };
    crate::auth::admin_write(&st, actor, move |tx, actor| {
        let at = crate::now();
        config.queue(tx, "", at, Message::Test { at, text: "Zkušební zpráva z AI Observatory.".into() })?;
        actor.log(tx,"notifications.test","")?;
        Ok(Redirect::to("/notifications?test=queued").into_response())
    }).await
}
