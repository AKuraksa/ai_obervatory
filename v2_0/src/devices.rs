use crate::{
    Result, Settings, connect,
    contract::*,
    dashboard::{icon, layout},
    day,
    protocol::{MASK, fingerprint},
    server,
};
use std::fmt::Write;

pub fn approve(cfg: &Settings, body: &str) -> Result<()> {
    let (kid, tail) = body
        .strip_prefix("kid=")
        .and_then(|s| s.split_once("&label="))
        .ok_or("form")?;
    let label = tail
        .strip_suffix("&match=yes&windows=yes")
        .ok_or("confirm fingerprint")?;
    if !(1..=32).contains(&label.len())
        || !label.as_bytes()[0].is_ascii_alphanumeric()
        || !label
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
    {
        return Err("label".into());
    }
    let issuer = server::issuer()?;
    let mut db = connect("registrar", &cfg.registrar)?;
    let pk: Vec<u8> = db
        .query_one(
            "SELECT pk FROM inventory.pending WHERE kid=$1 AND until_at>now()",
            &[&kid],
        )?
        .get(0);
    if b(&hash(&pk)) != kid {
        return Err("key".into());
    }
    let first = day();
    let last = first + 364;
    let grant = Grant::issue(
        &issuer,
        &server::audience(cfg)?,
        pk,
        2,
        MASK,
        first as u64,
        last as u64,
    );
    let bytes = serde_json::to_vec(&grant)?;
    db.query_one(
        "SELECT inventory.register($1,$2,$3,$4,$5)",
        &[&kid, &label, &first, &last, &bytes],
    )?;
    Ok(())
}

const PC: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M12 17v4M7 21h10"/></svg>"#;
const REFRESH: &str = r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 5v6h-6M4 19v-6h6M4 9a8.3 8.3 0 0 1 16 1M20 15a8.3 8.3 0 0 1-16-1"/></svg>"#;

pub fn page(cfg: &Settings, error: Option<&str>) -> Result<String> {
    let mut db = connect("registrar", &cfg.registrar)?;
    let issuer = server::issuer()?.public();
    let mut records = String::new();
    let mut ids = Vec::new();
    let mut pending = String::new();
    let rows=db.query("SELECT s.kid,label,expires,to_char(date '1970-01-01'+expires,'FMDD. FMMM. YYYY'),credential
       FROM inventory.station s JOIN inventory.approved a USING(kid) ORDER BY label",&[])?;
    for r in rows {
        let kid: String = r.get(0);
        let label: String = r.get(1);
        let expires: i32 = r.get(2);
        let until: String = r.get(3);

        let grant: Grant = serde_json::from_slice(r.get(4))?;
        let fp = fingerprint(&grant.pk);
        let status = if expires >= day() && grant.current(&issuer, day() as u64) {
            r#"<span class="pill active">Schváleno</span>"#
        } else {
            r#"<span class="pill waiting">Neplatné oprávnění</span>"#
        };

        write!(
            records,
            r#"<article class="panel device">
          <div class="device-head"><span class="pc">{PC}</span><div><h2>{label}</h2><p>Stanice Windows</p></div>{status}</div>
          <dl><div><dt>Rozsah oprávnění</dt><dd>{} Windows · 4 aplikace</dd></div>
          <div><dt>Oprávnění platí do (UTC)</dt><dd>{} {until}</dd></div></dl>
          <div class="finger"><b>Otisk veřejného klíče · SHA-256</b><code>{fp}</code></div></article>"#,
            icon("calendar"),
            icon("shield")
        )?;
        ids.push(kid);
    }
    let mut count = 0;
    for row in db.query(
        "SELECT pk FROM inventory.pending WHERE until_at>now() ORDER BY until_at",
        &[],
    )? {
        let pk: Vec<u8> = row.get(0);
        let kid = b(&hash(&pk));
        if ids.contains(&kid) {
            continue;
        }
        count += 1;
        let fp = fingerprint(&pk);
        write!(
            pending,
            r#"<article class="panel device">
          <div class="device-head"><span class="pc">{PC}</span><h2>Nová stanice Windows</h2><span class="pill waiting">Čeká na schválení</span></div>
          <div class="finger"><b>Porovnejte celý otisk SHA-256 s oknem klienta</b><code>{fp}</code></div>
          <form action="/approve" method="post"><input type="hidden" name="kid" value="{kid}">
          <label>Označení zařízení<input type="text" name="label" placeholder="LAB-PC-017" required maxlength="32" pattern="[A-Z0-9][A-Z0-9_\-]{{0,31}}" autocomplete="off"></label>
          <p>Označení přiřadíte jednou. Použijte velká písmena bez diakritiky, číslice, pomlčku nebo podtržítko.</p>
          <label class="confirm"><input type="checkbox" name="match" value="yes" required> Otisk se shoduje s klientem</label>
          <label class="confirm"><input type="checkbox" name="windows" value="yes" required> Povoluji kontroly instalace a běhu ve Windows pro Cursor, Ollama, ChatGPT Desktop a Codex Desktop.</label><button class="primary">Schválit registraci</button></form></article>"#
        )?;
    }
    let notice = error.map_or(String::new(), |e| {
        format!(r#"<p class="error" role="alert">{e}</p>"#)
    });
    if count == 0 {
        pending = format!(
            r#"<div class="panel queue-empty"><span>{}</span><div><h3>Žádné čekající žádosti</h3><p>Předejte jednorázový kód soukromě obsluze klienta. Poté obnovte seznam.</p></div></div>"#,
            icon("shield")
        );
    }
    let mut body = format!(
        r#"<div class="inventory"><div class="heading"><div><h1>Zařízení</h1><p>Registrace a oprávnění stanic Windows</p></div>
    <a class="refresh" href="/devices">{REFRESH} Obnovit seznam</a></div><form action="/invite" method="post"><button class="refresh">Vytvořit jednorázový kód</button></form>{notice}"#
    );
    let requests =
        format!(r#"<h2 class="group">Žádosti o registraci <span>{count}</span></h2>{pending}"#);
    if count > 0 {
        body.push_str(&requests)
    }
    if !records.is_empty() {
        write!(
            body,
            r#"<h2 class="group">Registrovaná zařízení <span>{}</span></h2>{records}"#,
            ids.len()
        )?;
    }
    if count == 0 {
        body.push_str(&requests)
    }
    write!(
        body,
        r#"<aside>{}<div><b>Soukromí stanice</b><p>Označení zůstává pouze v inventáři. Čas hlášení ani kontaktu nezobrazujeme. Aktivitu jednotlivých stanic zde neuvidíte.</p></div></aside></div>"#,
        icon("shield")
    )?;
    Ok(layout(&body, Some(true), true))
}
pub fn invite(cfg: &Settings) -> Result<String> {
    let mut db = connect("registrar", &cfg.registrar)?;
    let code = b(&random());
    db.execute("DELETE FROM inventory.invites WHERE until_at<=now()", &[])?;
    db.execute("DELETE FROM inventory.pending WHERE until_at<=now()", &[])?;
    db.execute(
        "INSERT INTO inventory.invites VALUES($1,now()+interval '10 minutes')",
        &[&hash(code.as_bytes())],
    )?;
    Ok(layout(
        &format!(
            r#"<section class="panel device"><h1>Jednorázový registrační kód</h1><p>Platí 10 minut pro jedinou žádost. Předejte ho soukromě, odděleně od souboru důvěry.</p><div class="finger"><code>{code}</code></div><p>Žádost můžete schválit do 15 minut od jejího podání.</p><a class="primary" href="/devices">Zpět na zařízení</a></section>"#
        ),
        Some(true),
        true,
    ))
}
