//! Company-wide management report. Only aggregates and public catalog advice leave this module.
use std::fmt::Write as _;
use rusqlite::{Connection, Result};
use crate::{charts, coverage, db, web::{esc, layout, ts}};

fn metric(value: i64, label: &str) -> String {
    format!(r#"<div><strong>{value}</strong>{label}</div>"#)
}

fn tools(c: &Connection, b: &mut String) -> Result<()> {
    let mut st = c.prepare("SELECT MIN(name),COUNT(DISTINCT hostname),COUNT(DISTINCT NULLIF(user,''))
        FROM installs WHERE category NOT IN ('model','host') GROUP BY tool ORDER BY 2 DESC,3 DESC,tool LIMIT 5")?;
    let mut rows = st.query([])?;
    let mut top = 0;
    b.push_str("<h2>Nejrozšířenější nástroje</h2><table><tr><th>Nástroj</th><th>Stanice</th><th>Uživatelé</th></tr>");
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let n: i64 = row.get(1)?;
        let users: i64 = row.get(2)?;
        top = top.max(n);
        let short: String = name.chars().take(42).collect();
        let suffix = if name.len() > short.len() { "…" } else { "" };
        let _ = write!(b, r#"<tr><td>{}{suffix}</td><td><span class="meter"><i style="width:{}%"></i></span>{n}</td><td>{users}</td></tr>"#,
            esc(&short), 100*n/top);
    }
    if top == 0 { b.push_str(r#"<tr><td colspan="3">Dosud bez hlášených instalací.</td></tr>"#); }
    b.push_str("</table>");
    Ok(())
}

fn recommendation(text: &str) -> String {
    text.split('`').enumerate().map(|(i,part)| {
        if i%2 == 0 { esc(part) } else { format!("<code>{}</code>", esc(part)) }
    }).collect()
}

fn mitigations(c: &Connection, b: &mut String) -> Result<()> {
    let mut st = c.prepare("SELECT code,COUNT(*) FROM findings WHERE active=1 AND mitigated_by!=''
        AND code NOT IN (SELECT value FROM json_each(?1)) GROUP BY code ORDER BY 2 DESC,code")?;
    let mut rows = st.query([db::controls()])?;
    let mut total = 0;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        let code: String = row.get(0)?;
        let n: i64 = row.get(1)?;
        total += n;
        let title = proto::advice::finding(&code).map(|a| a.title).unwrap_or(&code);
        entries.push(format!("{} <b>× {n}</b>", esc(title)));
    }
    let _ = write!(b, "<h2>Rizika zmírněná firemní politikou</h2><p>Celkem <b>{total}</b></p>");
    if !entries.is_empty() {
        let _ = write!(b, "<p>{}</p>", entries.join(" · "));
    }
    Ok(())
}

fn risks(c: &Connection, now: i64, b: &mut String) -> Result<()> {
    let mut st = c.prepare("SELECT severity,COUNT(*) FROM findings JOIN finding_states USING(hostname,user,code,detail)
        WHERE active=1 AND mitigated_by='' AND state='new' AND code NOT IN (SELECT value FROM json_each(?1)) GROUP BY severity")?;
    let mut counts = [0;4];
    let mut rows = st.query([db::controls()])?;
    while let Some(row) = rows.next()? {
        if let Some(slot) = counts.get_mut(row.get::<_,u8>(0)? as usize) { *slot = row.get::<_,i64>(1)?; }
    }
    b.push_str(r#"<div class="metrics">"#);
    for (i,label) in [(3,"Vysoká"),(2,"Střední"),(1,"Nízká"),(0,"Informativní")] {
        let n = counts[i];
        let unit = match n { 1 => "nález", 2..=4 => "nálezy", _ => "nálezů" };
        let _ = write!(b, "<div>{label}<strong>{n} <small>{unit}</small></strong></div>");
    }
    b.push_str("</div><p>Počítáme jen nové aktivní nálezy. Přijatá, vyřešená a zmírněná rizika ani žádoucí nastavení do počtů nezahrnujeme.</p>");
    let short: i64 = c.query_row("SELECT COUNT(*) FROM finding_periods p JOIN finding_states s ON s.id=p.decision
        WHERE closed_at>=?1 AND closed_at-opened_at<86400 AND level=3 AND code NOT IN (SELECT value FROM json_each(?2))",
        rusqlite::params![now-30*86400, db::controls()], |r| r.get(0))?;
    let _ = write!(b, "<p>Počet krátkodobých vysokých rizik, která za posledních 30 dní zmizela do 24 hodin od otevření, je <b>{short}</b>.</p>");
    mitigations(c, b)?;
    b.push_str("<h2>Co řešit nejdřív</h2><p class=\"muted\">Nejčastější nálezy podle počtu zasažených stanic. Při shodě rozhoduje nejvyšší závažnost.</p>");
    let mut st = c.prepare("SELECT code,COUNT(DISTINCT hostname) FROM findings JOIN finding_states USING(hostname,user,code,detail)
        WHERE active=1 AND mitigated_by='' AND state='new' AND code NOT IN (SELECT value FROM json_each(?1))
        GROUP BY code ORDER BY 2 DESC,MAX(severity) DESC,code LIMIT 3")?;
    let mut rows = st.query([db::controls()])?;
    let mut rank = 0;
    while let Some(row) = rows.next()? {
        rank += 1;
        let code: String = row.get(0)?;
        let count: i64 = row.get(1)?;
        let (title, fix) = match proto::advice::finding(&code) {
            Some(a) => (a.title.to_owned(), a.fix),
            None => (code.chars().take(60).collect(), "V katalogu vysvětlení zatím není. Prověřte nález v sekci Rizika."),
        };
        let _ = write!(b, r#"<article><div class="muted">0{rank} · Počet stanic {count}</div><h3>{}</h3><p>{}</p></article>"#, esc(&title), recommendation(fix));
    }
    if rank == 0 { b.push_str("<p>Žádné nové aktivní nálezy k prověření.</p>"); }
    Ok(())
}

pub fn page(c: &Connection, now: i64, browser_ou: &str) -> Result<String> {
    let date = ts(now);
    let hosts: i64 = c.query_row("SELECT COUNT(*) FROM hosts", [], |r| r.get(0))?;
    let (installed, users) = c.query_row("SELECT COUNT(DISTINCT hostname),COUNT(DISTINCT NULLIF(user,''))
        FROM installs WHERE category NOT IN ('model','host')", [], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?)))?;
    let cov = coverage::summary(c, now)?;
    let mut b = format!(r#"<div class="report"><p class="print-tip">Pro uložení do PDF použijte Ctrl+P, A4 na výšku a vypněte záhlaví a zápatí prohlížeče.</p>
        <section><div class="folio">AI Observatory · Report pro vedení <span>01 / Adopce</span></div>
        <h1>Stav AI ve firmě k datu {date}</h1>
        <div class="metrics">{}{}{}</div>"#,
        metric(hosts, "Známé stanice"), metric(installed, "Stanice s AI"), metric(users, "Uživatelé s AI"));
    if hosts == 0 {
        b.push_str("<p>Server zatím nepřijal žádná hlášení.</p>");
    } else {
        let _ = write!(b, "<p>AI nástroje jsou nainstalované na <b>{} %</b> známých stanic. Počet uživatelů zahrnuje jen instalace přiřazené k účtu. Instalace sama nedokládá používání.</p>", installed*100/hosts);
    }
    b.push_str("<h2>Pokrytí stanic</h2><p>");
    if cov.total > 0 {
        let seen = cov.total - cov.missing as i64;
        let pct = format!("{:.1}", 100.0*seen as f64/cov.total as f64).replace('.', ",");
        let _ = write!(b, "Z posledního seznamu AD se ohlásilo <b>{seen} z {} ({pct} %)</b>. ", cov.total);
    } else { b.push_str("Bez seznamu z AD nelze určit podíl pokrytých stanic. "); }
    let _ = write!(b, "Déle než 24 hodin se neohlásilo <b>{}</b> známých stanic, z toho déle než týden <b>{}</b>.</p>", cov.stale, cov.week);
    tools(c, &mut b)?;
    let _ = write!(b, r#"<form class="filters print-tip" method="get">{}<button>Filtrovat jen prohlížeče</button></form>"#,
        crate::filters::ou_select(c, browser_ou, false));
    b.push_str(&crate::web::browser_summary(c, browser_ou)?);
    b.push_str(&charts::adoption(c, now, "", ""));
    let _ = write!(b, r#"</section><section><div class="folio">AI Observatory · {} <span>02 / Rizika</span></div>
        <h1>Počet nálezů podle závažnosti</h1>"#, date);
    risks(c, now, &mut b)?;
    b.push_str("</section></div>");
    Ok(layout("Report pro vedení", "/report", &b))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_report_has_no_invented_coverage_or_adoption() {
        let c = db::open(":memory:").unwrap();
        let html = page(&c, 1_800_000_000, "").unwrap();
        assert!(html.contains("Bez seznamu z AD") && html.contains("Žádné nové aktivní"));
        assert!(!html.contains("<script") && html.contains("@media print"));
    }

    #[test]
    fn report_shows_aggregates_and_advice_without_personal_details() {
        let mut c = db::open(":memory:").unwrap();
        let now = 1_800_000_000;
        let r = serde_json::from_str(r#"{"hostname":"PRIVATE-PC","installs":[{"name":"<Demo>","tool":"demo","user":"private-user"}],
            "findings":[{"code":"claude.bypass-permissions","detail":"private-detail","severity":"high"}]}"#).unwrap();
        db::ingest(&mut c,&r,"127.0.0.1",now-8*86400).unwrap();
        c.execute_batch("INSERT INTO ad_computers(hostname) VALUES ('private-pc'),('other')").unwrap();
        crate::history::refresh(&mut c,now,180).unwrap();
        let html = page(&c,now,"").unwrap();
        for token in ["&lt;Demo&gt;", "50,0 %", "Claude Code bez potvrzování", "<polyline", "týden <b>1</b>"] {
            assert!(html.contains(token), "{token}");
        }
        assert!(html.contains("<code>bypassPermissions</code>") || html.contains("<code>defaultMode</code>"));
        assert!(!html.to_lowercase().contains("private-"));
        db::change_finding(&c,1,"accepted","private-note",now).unwrap();
        let html = page(&c,now,"").unwrap();
        assert!(!html.contains("Claude Code bez potvrzování") && !html.contains("private-note"));
    }
}
