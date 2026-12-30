//! Station freshness and an optional reference list from Get-ADComputer.
use std::collections::BTreeMap;
use std::fmt::Write as _;

use rusqlite::{params, Connection};

use crate::web::{ago, enc, esc, layout, ts};

pub const MAX_UPLOAD: usize = 2 * 1024 * 1024;
const DAY: i64 = 86400;
const EXPORT: &str = r#"Get-ADComputer -Filter 'Enabled -eq $true -and OperatingSystem -like "Windows 1*"' -Properties LastLogonDate | Select-Object Name, DistinguishedName, LastLogonDate | Export-Csv -Path .\pocitace.csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'"#;

type Input<T> = Result<T, &'static str>;

// The form sends exactly one file. Reject incomplete bodies and extra parts.
// The client filename is never opened, stored or displayed.
pub fn file<'a>(content_type: &str, body: &'a [u8]) -> Input<&'a str> {
    let bad = "Vyberte jeden soubor CSV ve formátu UTF-8.";
    let mut parts = content_type.split(';');
    if !parts.next().unwrap_or("").trim().eq_ignore_ascii_case("multipart/form-data") {
        return Err(bad);
    }
    let boundary = parts.find_map(|part| part.trim().strip_prefix("boundary="))
        .ok_or(bad)?.trim_matches('"');
    if boundary.is_empty() || boundary.len() > 70 || !boundary.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad);
    }
    let body = std::str::from_utf8(body).map_err(|_| bad)?;
    let part = body.strip_prefix(&format!("--{boundary}\r\n")).ok_or(bad)?;
    let (headers, data) = part.split_once("\r\n\r\n").ok_or(bad)?;
    let disposition = headers.split("\r\n").find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case("Content-Disposition").then_some(value.trim())
    }).ok_or(bad)?;
    if !disposition.starts_with("form-data;") || !disposition.split(';').any(|p| p.trim() == "name=\"csv\"") {
        return Err(bad);
    }
    let (csv, end) = data.split_once(&format!("\r\n--{boundary}")).ok_or(bad)?;
    if !matches!(end, "--" | "--\r\n") {
        return Err(bad);
    }
    Ok(csv)
}

#[derive(Debug)]
pub struct Computer {
    dn: String,
    logon: String,
}

type Inventory = BTreeMap<String, Computer>;

// PowerShell quotes fields and represents a literal quote by two quotes.
// Read records, not lines, since quoted fields can contain line breaks.
fn record(input: &mut std::iter::Peekable<std::str::Chars<'_>>, delimiter: char) -> Input<Vec<String>> {
    let bad = "Neplatné uvozovky nebo počet sloupců v CSV.";
    let mut fields = Vec::new();
    loop {
        if fields.len() >= 128 {
            return Err(bad);
        }
        let mut field = String::new();
        if input.next_if_eq(&'"').is_some() {
            loop {
                match input.next().ok_or(bad)? {
                    '"' if input.next_if_eq(&'"').is_none() => break,
                    c => field.push(c),
                }
            }
        } else {
            while let Some(c) = input.next_if(|&c| c != delimiter && c != '\r' && c != '\n') {
                if c == '"' {
                    return Err(bad);
                }
                field.push(c);
            }
        }
        fields.push(field);
        match input.next() {
            Some(c) if c == delimiter => continue,
            Some('\r') => { input.next_if_eq(&'\n'); }
            Some('\n') | None => {}
            _ => return Err(bad),
        }
        return Ok(fields);
    }
}

pub fn parse(csv: &str) -> Input<Inventory> {
    if csv.contains('\0') {
        return Err("Použijte export v UTF-8.");
    }
    let csv = csv.trim_start_matches('\u{feff}').trim_start();
    let csv = if csv.starts_with("#TYPE ") {
        csv.split_once('\n').map_or("", |(_, rest)| rest)
    } else { csv };
    let delimiter = if csv.lines().next().unwrap_or("").contains(';') { ';' } else { ',' };
    let mut input = csv.chars().peekable();
    let header = record(&mut input, delimiter)?;
    let column = |key: &str| header.iter().position(|s| s.trim().eq_ignore_ascii_case(key));
    let name = column("Name").ok_or("V CSV chybí povinný sloupec Name.")?;
    if header.iter().filter(|s| s.trim().eq_ignore_ascii_case("Name")).count() != 1 {
        return Err("Sloupec Name musí být v CSV právě jednou.");
    }
    let dn = column("DistinguishedName");
    let logon = column("LastLogonDate");
    let mut computers = BTreeMap::new();
    while input.peek().is_some() {
        let row = record(&mut input, delimiter)?;
        if row.len() == 1 && row[0].trim().is_empty() {
            continue;
        }
        if row.len() != header.len() {
            return Err("Počet sloupců neodpovídá hlavičce CSV.");
        }
        let host = row[name].trim();
        if !crate::valid_hostname(host) {
            return Err("Sloupec Name obsahuje prázdný nebo neplatný název stanice.");
        }
        let value = |i: Option<usize>| i.map(|n| row[n].trim().to_string()).unwrap_or_default();
        computers.insert(host.to_ascii_uppercase(), Computer { dn: value(dn), logon: value(logon) });
        if computers.len() > 10_000 {
            return Err("Soubor obsahuje více než 10 000 počítačů.");
        }
    }
    if computers.is_empty() {
        return Err("CSV neobsahuje žádné počítače.");
    }
    Ok(computers)
}

// A new snapshot only changes membership in the AD list, never station data.
#[cfg(test)]
fn import(c: &mut Connection, computers: Inventory) -> rusqlite::Result<()> {
    let tx = c.transaction()?;
    replace(&tx, computers)?;
    tx.commit()
}

pub fn replace(tx: &rusqlite::Transaction, computers: Inventory) -> rusqlite::Result<()> {
    tx.execute("UPDATE ad_computers SET active=0 WHERE active=1", [])?;
    {
        let mut insert = tx.prepare(
            "INSERT INTO ad_computers(hostname,distinguished_name,last_logon_date) VALUES (?1,?2,?3)
             ON CONFLICT(hostname) DO UPDATE SET distinguished_name=excluded.distinguished_name,
                 last_logon_date=excluded.last_logon_date, active=1"
        )?;
        for (host, pc) in computers {
            insert.execute(params![host, pc.dn, pc.logon])?;
        }
    }
    Ok(())
}

struct Coverage {
    total: i64,
    fresh: i64,
    missing: Vec<(String, String, String)>,
    stale: Vec<(String, i64, String)>,
}

fn read(c: &Connection, now: i64, ou: &str) -> rusqlite::Result<Coverage> {
    let mut total = 0;
    let mut fresh = 0;
    let mut missing = Vec::new();
    let mut st = c.prepare(
        "SELECT a.hostname, a.distinguished_name, a.last_logon_date, h.computer_ou, h.last_seen FROM ad_computers a
         LEFT JOIN hosts h ON a.hostname=h.hostname COLLATE NOCASE WHERE a.active=1 ORDER BY a.hostname COLLATE station"
    )?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let dn: String = row.get(1)?;
        let reported: Option<String> = row.get(3)?;
        if !ou.is_empty() {
            let path = reported.clone().filter(|x| !x.is_empty()).unwrap_or_else(|| proto::ou_path(&dn));
            if path != ou && !path.starts_with(&format!("{ou}/")) { continue; }
        }
        total += 1;
        if row.get::<_, Option<i64>>(4)?.is_some_and(|last| (now-DAY..=now).contains(&last)) {
            fresh += 1;
        }
        if reported.is_none() { missing.push((row.get(0)?, dn, row.get(2)?)); }
    }
    let mut st = c.prepare(
        "SELECT hostname, last_seen, agent_version FROM hosts WHERE last_seen < ?1
         AND (?2='' OR computer_ou=?2 OR instr(computer_ou, ?2 || '/')=1) ORDER BY last_seen, hostname COLLATE station"
    )?;
    let stale = st.query_map(rusqlite::params![now - DAY, ou], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
    Ok(Coverage { total, fresh, missing, stale })
}

/// Counts for the daily digest.
pub struct Summary {
    pub missing: usize,
    pub stale: usize,
}

pub fn summary(c: &Connection, now: i64) -> rusqlite::Result<Summary> {
    let Coverage { missing, stale, .. } = read(c, now, "")?;
    Ok(Summary { missing: missing.len(), stale: stale.len() })
}

pub fn page(c: &Connection, now: i64, ou: &str) -> rusqlite::Result<String> {
    let Coverage { total, fresh, missing, stale } = read(c, now, ou)?;
    let week = stale.iter().filter(|(_, last, _)| *last < now - 7 * DAY).count();
    let seen = total - missing.len() as i64;
    let pct = |count: i64| if total == 0 { "–".to_string() } else {
        format!("{:.1} %", 100.0 * count as f64 / total as f64).replace('.', ",")
    };
    let mut b = format!(r#"<h1>Pokrytí</h1><form class="filters" method="get">{}<button>Filtrovat</button><a href="/coverage">Zrušit filtry</a></form>
        <p>U počítačů bez známé OU použijeme DN z AD. Import vždy nahrazuje celý seznam.</p><div class="kpis">"#,
        crate::filters::ou_select(c, ou, true));
    for (number, label, class) in [
        (stale.len().to_string(), "Bez hlášení déle než 24 h", ""),
        (week.to_string(), "Z toho déle než 7 dní", if week > 0 { "high" } else { "" }),
        (pct(seen), "Evidované pokrytí z AD", ""),
        (pct(fresh), "Čerstvé pokrytí z AD (24 h)", ""),
    ] {
        let _ = write!(b, r#"<div class="kpi {class}"><div class="v">{number}</div><div class="l">{label}</div></div>"#);
    }
    b.push_str("</div><h2>Stanice bez hlášení déle než 24 h</h2>");
    if stale.is_empty() {
        b.push_str(r#"<div class="empty">Žádná stanice s opožděným hlášením.</div>"#);
    } else {
        b.push_str("<div class=\"results\"><table><tr><th>Stanice</th><th>Bez hlášení</th><th>Poslední hlášení</th><th>Verze agenta</th></tr>");
        for (host, last, version) in stale {
            let badge = if last < now - 7 * DAY {
                r#"<span class="b high">Déle než 7 dní</span>"#
            } else {
                r#"<span class="b medium">Déle než 24 h</span>"#
            };
            let _ = write!(b, r#"<tr><td><a href="/host/{}">{}</a></td><td>{badge}</td><td>{} ({})</td><td>{}</td></tr>"#,
                enc(&host), esc(&host), ts(last), ago(last, now), esc(&version));
        }
        b.push_str("</table></div>");
    }

    b.push_str(r#"<h2>Stanice, kde není vypnuté DNS přes HTTPS (DoH)</h2>
        <p>V těchto prohlížečích mohou chybět údaje o webových AI. Automatický režim ani chybějící politika samy o sobě nepotvrzují použití DoH.</p>"#);
    let mut doh = c.prepare("SELECT DISTINCT hostname,tool,code FROM findings JOIN hosts USING(hostname)
        WHERE active=1 AND code IN ('browser.doh-on','browser.doh-auto','browser.doh-unmanaged')
          AND (?1='' OR computer_ou=?1 OR instr(computer_ou, ?1 || '/')=1)
        ORDER BY hostname COLLATE station,tool,code")?;
    let mut rows = doh.query([ou])?;
    let mut body = String::new();
    while let Some(row) = rows.next()? {
        let mode = match row.get::<_,String>(2)?.as_str() {
            "browser.doh-on" => "Zapnuto",
            "browser.doh-auto" => "Automaticky",
            _ => "Bez politiky",
        };
        let _ = write!(body,"<tr><td>{}</td><td>{}</td><td>{mode}</td></tr>",
            crate::web::host_link(&row.get::<_,String>(0)?), esc(proto::tool_name(&row.get::<_,String>(1)?)));
    }
    if body.is_empty() { b.push_str("<p>Žádné hlášené případy.</p>"); }
    else { let _ = write!(b,r#"<div class="results"><table><tr><th>Stanice</th><th>Prohlížeč</th><th>DoH</th></tr>{body}</table></div>"#); }

    b.push_str("<h2>Počítače z Active Directory</h2>");
    if total == 0 {
        b.push_str("<p>Pro výpočet pokrytí a seznam chybějících počítačů nahrajte export z AD.</p>");
    } else {
        let _ = write!(b, "<p>Z posledního seznamu AD se alespoň jednou ohlásilo <b>{seen} z {total}</b> počítačů, za posledních 24 hodin <b>{fresh} z {total}</b>. Seznam opožděných hlášení zahrnuje i stanice mimo AD.</p><h2>Počítače bez hlášení agenta ({})</h2>", missing.len());
        if missing.is_empty() {
            b.push_str("<p>Všechny počítače ze seznamu už poslaly hlášení.</p>");
        } else {
            b.push_str("<div class=\"results\"><table><tr><th>Stanice</th><th>DistinguishedName</th><th>Poslední přihlášení v AD</th></tr>");
            for (host, dn, logon) in missing {
                let _ = write!(b, r#"<tr><td>{}</td><td class="mono">{}</td><td>{}</td></tr>"#, esc(&host), esc(&dn), esc(&logon));
            }
            b.push_str("</table></div>");
        }
    }
    if !crate::auth::show_controls() { return Ok(layout("Pokrytí", "/coverage", &b)); }
    b.push_str(r#"<h2>Import seznamu z AD</h2><div class="banner">
        <p>V PowerShellu s modulem ActiveDirectory spusťte tento příkaz a vyberte vytvořený soubor.</p><code>"#);
    b.push_str(&esc(EXPORT));
    b.push_str(r#"</code><p>CSV v UTF-8, oddělovač čárka nebo středník. Povinný je pouze sloupec Name.
        Nový import nahradí referenční seznam. Stanice i jejich hlášení zůstanou zachovány.</p>
        <form method="post" action="/coverage/import" enctype="multipart/form-data">
        <label>Soubor CSV (max. 2 MiB) <input type="file" name="csv" accept=".csv,text/csv" required></label>
        <button type="submit">Importovat seznam</button></form></div>"#);
    Ok(layout("Pokrytí", "/coverage", &b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    const NOW: i64 = 1_800_000_000;

    fn report(c: &mut Connection, host: &str, age: i64) {
        let r = proto::Report {
            hostname: host.into(), agent_version: "test<1>".into(), ..Default::default()
        };
        db::ingest(c, &r, "127.0.0.1", NOW - age).unwrap();
    }

    #[test]
    fn powershell_csv_bom_delimiters_and_optional_columns() {
        let list = parse("\u{feff}\"Name\";\"DistinguishedName\";\"LastLogonDate\"\r\n\
            \"Lab-1\";\"CN=Lab-1,OU=Test; \"\"A\"\"\";\"28.12.2026\"\r\n").unwrap();
        assert_eq!(list["LAB-1"].dn, "CN=Lab-1,OU=Test; \"A\"");
        assert_eq!(list["LAB-1"].logon, "28.12.2026");
        let list = parse("DistinguishedName,nAmE\n\"CN=Test,\nOU=Test\",PC-2\n").unwrap();
        assert_eq!(list["PC-2"].dn, "CN=Test,\nOU=Test");
        assert!(list["PC-2"].logon.is_empty());
        assert_eq!(parse("Name\n PC-1 \nPc-1\nPC-2").unwrap().len(), 2);
    }

    #[test]
    fn malformed_or_empty_csv_is_rejected() {
        for csv in ["", "Name\n", "PC\nTest", "Name,name\nA,B", "Name\n\"invalid",
                    "Name\nA\nB,C", "Name,LastLogonDate\n,2026", "Name\nPC/1",
                    "Name\n\"A\"tail", "Name\nBAD\0NAME"] {
            assert!(parse(csv).is_err(), "{csv:?}");
        }
    }

    #[test]
    fn thresholds_are_strict_and_week_is_a_subset() {
        let mut c = db::open(":memory:").unwrap();
        for (host, age) in [("A", DAY), ("B", DAY+1), ("C", 7*DAY), ("D", 7*DAY+1)] {
            report(&mut c, host, age);
        }
        let html = page(&c, NOW, "").unwrap();
        assert!(!html.contains("/host/A"));
        assert!(html.contains("/host/B") && html.contains("/host/C") && html.contains("/host/D"));
        assert_eq!(html.matches("Déle než 7 dní</span>").count(), 1);
        assert_eq!(html.matches("Déle než 24 h</span>").count(), 2);
        assert!(html.contains("test&lt;1&gt;") && html.contains(&ts(NOW-7*DAY)));
        assert!(html.contains(&esc(EXPORT)) && !html.contains("0,0 %"));
    }

    #[test]
    fn coverage_counts_unique_ad_hosts_with_any_report() {
        let mut c = db::open(":memory:").unwrap();
        report(&mut c, "outside", 0);
        report(&mut c, "lab-1", 8*DAY);
        report(&mut c, "Lab-2", 0);
        import(&mut c, parse("Name,DistinguishedName\nLAB-1,\nlab-1,\nlAb-2,\nLAB-3,<test>").unwrap()).unwrap();
        let data = read(&c, NOW, "").unwrap();
        assert_eq!(data.total, 3);
        assert_eq!(data.missing.len(), 1);
        assert_eq!(data.missing[0].0, "LAB-3");
        let html = page(&c, NOW, "").unwrap();
        assert!(html.contains("66,7 %") && html.contains("&lt;test&gt;"));
        report(&mut c, "lab-3", 0);
        assert!(page(&c, NOW, "").unwrap().contains("100,0 %"));
        import(&mut c, parse("Name\nLAB-4").unwrap()).unwrap();
        assert_eq!(read(&c, NOW, "").unwrap().total, 1);
        assert!(page(&c, NOW, "").unwrap().contains("0,0 %"));
        assert!(db::host_exists(&c, "LAB-1") && db::host_exists(&c, "OUTSIDE"));
    }

    #[test]
    fn fresh_coverage_intersects_the_current_ad_list_and_selected_ou() {
        let mut c = db::open(":memory:").unwrap();
        for (host, age) in [("A", DAY), ("B", DAY+1), ("C", 1), ("OUT", 0), ("OLD", 9*DAY)] {
            report(&mut c, host, age);
        }
        import(&mut c, parse("Name\nOUT\nOLD").unwrap()).unwrap();
        import(&mut c, parse("Name;DistinguishedName\nA;CN=A,OU=IT\nB;CN=B,OU=IT\nC;CN=C,OU=HR\nD;CN=D,OU=IT").unwrap()).unwrap();
        let all = read(&c, NOW, "").unwrap();
        assert_eq!((all.total, all.fresh, all.stale.len()), (4, 2, 2));
        let html = page(&c, NOW, "IT").unwrap();
        assert!(html.contains("66,7 %") && html.contains("33,3 %") && html.contains("1 z 3"));
        assert_eq!(page(&c, NOW, "Unknown").unwrap().matches(">–</div>").count(), 2);
    }

    #[test]
    fn failed_import_rolls_back_membership_and_new_rows() {
        let mut c = db::open(":memory:").unwrap();
        import(&mut c, parse("Name\nOLD").unwrap()).unwrap();
        c.execute_batch("CREATE TRIGGER reject_test BEFORE INSERT ON ad_computers
            WHEN NEW.hostname='ZZ' BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
        assert!(import(&mut c, parse("Name\nAA\nZZ").unwrap()).is_err());
        let data = read(&c, NOW, "").unwrap();
        assert_eq!(data.total, 1);
        assert_eq!(data.missing[0].0, "OLD");
    }

    #[test]
    fn migration_keeps_legacy_reports_and_is_idempotent() {
        for version in [0, 1, 2] {
            let mut c = crate::test_support::schema(version);
            c.execute("INSERT INTO hosts(hostname, first_seen, last_seen) VALUES ('LAB',1,?1)", [DAY+1]).unwrap();
            assert_eq!(db::migrate(&mut c).unwrap(), db::MIGRATIONS.len() as i64);
            assert_eq!(c.query_row("SELECT computer_dn||computer_ou FROM hosts", [], |r| r.get::<_, String>(0)).unwrap(), "");
            import(&mut c, parse("Name\nLab").unwrap()).unwrap();
            db::migrate(&mut c).unwrap();
            let data = read(&c, NOW, "").unwrap();
            assert_eq!(data.total, 1);
            assert!(data.missing.is_empty());
            assert_eq!(data.stale[0].0, "LAB");
        }
    }

    #[tokio::test]
    async fn dashboard_requires_login_and_accepts_a_browser_file_upload() {
        use crate::test_support::{expect, listen, scripts, AUTH};

        let base = listen(&scripts(":memory:")).await;
        tokio::task::spawn_blocking(move || {
            let client = crate::test_support::http_client();
            let page = format!("{base}/coverage");
            let get = || expect(client.get(&page).set("Authorization", AUTH).call(), 200).into_string().unwrap();
            let upload = |authorized: bool, csv: &str, status| {
                let mut req = client.post(&format!("{page}/import"))
                    .set("Content-Type", "multipart/form-data; boundary=test");
                if authorized { req = req.set("Authorization", AUTH); }
                let body = format!("--test\r\nContent-Disposition: form-data; name=\"csv\"; filename=\"ad.csv\"\r\n\
                    Content-Type: text/csv\r\n\r\n{csv}\r\n--test--\r\n");
                expect(req.send_string(&body), status);
            };
            expect(client.get(&page).call(), 303);
            upload(false, "Name\nDENIED", 401);
            assert!(!get().contains("DENIED"));
            upload(true, "\u{feff}Name;LastLogonDate\r\nlab-http;2026", 303);
            upload(true, "wrong\nbad", 400);
            assert!(get().contains("LAB-HTTP"));
        }).await.unwrap();
    }
}
