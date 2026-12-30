//! Browser network counters, independent of the DNS cache sample tables.
use crate::{
    db,
    notify::{Alert, Config},
    settings,
};
use rusqlite::{params, Connection, Result, Transaction};
use std::collections::BTreeMap;

pub const UPLOAD: &str = "web.large-upload";
pub const MB: i64 = 1_000_000;

pub fn threshold(value: &str) -> std::result::Result<i64, &'static str> {
    value
        .parse::<i64>()
        .ok()
        .filter(|n| (1..=1_000_000).contains(n))
        .map(|n| n * MB)
        .ok_or("Zadejte celé číslo od 1 do 1 000 000 MB.")
}

pub fn limit(c: &Connection) -> Result<i64> {
    Ok(threshold(&settings::value(c, "AO_WEB_UPLOAD_MB", "20")?).unwrap_or(20 * MB))
}

/// Called only in the transaction accepting a fresh event batch, including
/// the last one before shutdown. Prefer the observation day for late delivery.
pub fn add(
    tx: &Transaction,
    host: &str,
    r: &proto::Report,
    now: i64,
    config: Option<&Config>,
    alert: &mut Alert,
) -> Result<()> {
    if r.web_use.is_empty() {
        return Ok(());
    }
    let end = if r.generated_at > 0 && r.generated_at.abs_diff(now) <= 7 * 86400 {
        r.generated_at
    } else {
        now
    };
    let day = db::day_of(end);
    let mut store = tx.prepare(
        "INSERT INTO web_use_daily
        (hostname,day,user,browser,domain,service,active_minutes,bytes_sent,bytes_received)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
        ON CONFLICT(hostname,day,user,browser,domain) DO UPDATE SET
          active_minutes=CAST(active_minutes+?7 AS INTEGER),
          bytes_sent=CAST(bytes_sent+?8 AS INTEGER),
          bytes_received=CAST(bytes_received+?9 AS INTEGER) RETURNING service",
    )?;
    let mut sent = BTreeMap::<(&str, String), i64>::new();
    for row in r.web_use.iter().take(500) {
        let user = row.user.as_deref().unwrap_or("");
        // A bad counter or URL in a domain field must not reject the rest of the report.
        let (Ok(up), Ok(down)) = (
            i64::try_from(row.bytes_sent),
            i64::try_from(row.bytes_received),
        ) else {
            continue;
        };
        if row.domain.is_empty()
            || row.domain.len() > 253
            || row.domain.contains(['/', '\\', ':', '?', '#', '@'])
            || row.domain.chars().any(char::is_whitespace)
            || [&row.browser, &row.domain, &row.service]
                .iter()
                .any(|s| s.len() > 256 || s.chars().any(char::is_control) || s.contains("://"))
            || user.len() > 512
        {
            continue;
        }
        let service = if row.service.is_empty() {
            row.domain.as_str()
        } else {
            row.service.as_str()
        };
        let stored_service: String = store.query_row(
            params![
                host,
                day,
                user,
                row.browser,
                row.domain,
                service,
                row.active_minutes,
                up,
                down
            ],
            |r| r.get(0),
        )?;
        if up > 0 {
            let delta = sent.entry((user, stored_service)).or_default();
            *delta = delta.saturating_add(up);
        }
    }
    let Some(config) = config else { return Ok(()) };
    if sent.is_empty() || settings::value(tx, "AO_NOTIFY_WEB_UPLOAD", "")? != "1" {
        return Ok(());
    }
    let limit = limit(tx)?;
    let mut total = tx.prepare(
        "SELECT CAST(TOTAL(bytes_sent) AS INTEGER) FROM web_use_daily
        WHERE hostname=?1 AND day=?2 AND user=?3 AND service=?4",
    )?;
    let mut mark = tx.prepare(
        "INSERT OR IGNORE INTO web_upload_alerts(hostname,day,user,service) VALUES (?1,?2,?3,?4)",
    )?;
    for ((user, service), delta) in sent {
        let key = params![host, day, user, service];
        let bytes: i64 = total.query_row(key, |r| r.get(0))?;
        if bytes >= limit && bytes.saturating_sub(delta) < limit && mark.execute(key)? == 1 {
            // Use existing notification detail controls and batching without
            // turning a daily event into a persistent configuration finding.
            alert.record(
                config,
                &proto::Finding {
                    code: UPLOAD.into(),
                    severity: proto::Severity::High,
                    user: (!user.is_empty()).then(|| user.to_owned()),
                    ..Default::default()
                },
            );
        }
    }
    Ok(())
}

use crate::{
    filters::View,
    web::{esc, host_link, user_link},
};
use std::fmt::Write as _;

fn mb(bytes: i64) -> String {
    if bytes > 0 && bytes < MB / 20 {
        return "&lt;0,1".into();
    }
    format!("{:.1}", bytes as f64 / MB as f64).replace('.', ",")
}

fn account(user: &str) -> String {
    if user.is_empty() {
        "Nezjištěný uživatel".into()
    } else {
        user_link(user)
    }
}

fn totals(
    c: &Connection,
    v: &View,
    dimension: &'static str,
    label: &'static str,
    id: &'static str,
) -> String {
    // Only the three fixed column names below enter the SQL.
    let columns = &[
        ("name", label, "1"),
        ("minutes", "Aktivní minuty", "2"),
        ("sent", "Odesláno (MB)", "3"),
        ("received", "Přijato (MB)", "4"),
    ];
    let sql = format!(
        "SELECT {dimension},CAST(TOTAL(active_minutes) AS INTEGER),
        CAST(TOTAL(bytes_sent) AS INTEGER),CAST(TOTAL(bytes_received) AS INTEGER)
        FROM web_traffic GROUP BY {dimension}"
    );
    v.table(c,id,&sql,columns,"3 DESC,1","Žádný hlášený provoz.",|r,b|{
        let key:String=r.get(0)?;
        let name=if dimension=="user" {account(&key)} else if key.is_empty() {"Neurčeno".into()} else {esc(&key)};
        let _=write!(b,r#"<tr><td>{name}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td></tr>"#,
            r.get::<_,i64>(1)?,mb(r.get(2)?),mb(r.get(3)?));
        Ok(())
    })
}

pub fn tables(c: &Connection, v: &View, overview: bool) -> String {
    if v.count(c, "SELECT EXISTS(SELECT 1 FROM web_traffic)") == 0 {
        return if overview {
            r#"<h2>Provoz prohlížečů</h2><p class="empty">Pro tento výběr nemáme měření provozu. Starší agent, nedostupné síťové ETW nebo DNS přes HTTPS mohou měření omezit. Samotné dotazy DNS neudávají minuty ani objem.</p>"#.into()
        } else {
            String::new()
        };
    }
    let limit = limit(c).unwrap_or(20 * MB);
    let mut html = String::new();
    if overview {
        let _ = write!(
            html,
            r#"<p>Aktivní minuty počítají provoz nad {} bajtů za minutu pro danou doménu, uživatele a prohlížeč. Při souběhu se minuty sčítají. Objem zahrnuje i menší přenosy na pozadí.</p>
            <h2>Největší odesílatelé</h2>{}
            <div class="grid2"><div><h2>Podle služby</h2>{}</div><div><h2>Podle prohlížeče</h2>{}</div></div>"#,
            proto::WEB_ACTIVE_BYTES,
            totals(c, v, "user", "Uživatel", "senders"),
            totals(c, v, "service", "Služba", "services"),
            totals(c, v, "browser", "Prohlížeč", "browsers")
        );
    }
    let columns = &[
        ("day", "Den", "1"),
        ("host", "Stanice", "2 COLLATE station"),
        ("user", "Uživatel", "3"),
        ("service", "Služba", "4"),
        ("browser", "Prohlížeče", "5"),
        ("domain", "Domény", "6"),
        ("minutes", "Aktivní minuty", "7"),
        ("sent", "Odesláno (MB)", "8"),
        ("received", "Přijato (MB)", "9"),
    ];
    let sql = "SELECT day,hostname,user,service,GROUP_CONCAT(DISTINCT browser ORDER BY browser),
        GROUP_CONCAT(DISTINCT domain ORDER BY domain),CAST(TOTAL(active_minutes) AS INTEGER),
        CAST(TOTAL(bytes_sent) AS INTEGER),CAST(TOTAL(bytes_received) AS INTEGER)
        FROM web_traffic GROUP BY day,hostname,user,service";
    let daily=v.table(c,"web_daily",sql,columns,"8 DESC,1 DESC,2 COLLATE station,3,4","Žádný hlášený provoz.",|r,b|{
        let sent:i64=r.get(7)?;
        let label=if sent>=limit {r#"<span class="b high">Velké odeslání</span>"#} else {""};
        let _=write!(b,r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class="num">{}</td><td class="num">{} {label}</td><td class="num">{}</td></tr>"#,
            esc(&r.get::<_,String>(0)?),host_link(&r.get::<_,String>(1)?),account(&r.get::<_,String>(2)?),
            esc(&r.get::<_,String>(3)?),esc(&r.get::<_,String>(4)?.replace(',',", ")),esc(&r.get::<_,String>(5)?.replace(',',", ")),
            r.get::<_,i64>(6)?,mb(sent),mb(r.get(8)?));
        Ok(())
    });
    let _ = write!(
        html,
        r#"<h2>Webové AI po dnech</h2><p class="muted">Velké odeslání od {} MB za den na jednu službu pro daný účet a stanici. Objem nevypovídá o obsahu přenosu.</p>{daily}"#,
        limit / MB
    );
    if overview {
        let columns = &[
            ("user", "Uživatel", "1"),
            ("service", "Služba", "2"),
            ("browser", "Prohlížeč", "3"),
            ("minutes", "Aktivní minuty", "4"),
            ("sent", "Odesláno (MB)", "5"),
            ("received", "Přijato (MB)", "6"),
        ];
        let sql = "SELECT user,service,browser,CAST(TOTAL(active_minutes) AS INTEGER),
            CAST(TOTAL(bytes_sent) AS INTEGER),CAST(TOTAL(bytes_received) AS INTEGER)
            FROM web_traffic GROUP BY user,service,browser";
        html.push_str("<h2>Provoz podle uživatele, služby a prohlížeče</h2>");
        html.push_str(&v.table(c, "web_accounts", sql, columns, "5 DESC,1,2,3", "Žádný hlášený provoz.", |r,b| {
            let _ = write!(b, r#"<tr><td>{}</td><td>{}</td><td>{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td></tr>"#,
                account(&r.get::<_,String>(0)?), esc(&r.get::<_,String>(1)?), esc(&r.get::<_,String>(2)?),
                r.get::<_,i64>(3)?, mb(r.get(4)?), mb(r.get(5)?));
            Ok(())
        }));
    }
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{coverage, filters::Query, test_support, web};
    use proto::Report;

    const T: i64 = 1_800_000_000;
    fn sample() -> Report {
        serde_json::from_str(r#"{
            "hostname":"PC1","report_id":"first","computer_ou":"Lab/West",
            "web_use":[
              {"browser":"Chrome","domain":"chatgpt.com","service":"ChatGPT","user":"LAB\\Eva","active_minutes":8,"bytes_sent":11000000,"bytes_received":100000},
              {"browser":"Edge","domain":"other.test","service":"ChatGPT","user":"LAB\\Eva","active_minutes":5,"bytes_sent":9000000,"bytes_received":200000},
              {"browser":"Brave","domain":"service.test","service":"Example","user":null,"active_minutes":2,"bytes_sent":1400000}
            ]
        }"#).unwrap()
    }
    fn count(c: &Connection, sql: &str) -> i64 {
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn migrate_deduplicate_farewell_retain_and_delete() {
        let mut c = test_support::schema(22);
        c.execute_batch("PRAGMA foreign_keys=ON;
            INSERT INTO hosts(hostname,first_seen,last_seen) VALUES ('OLD',1,2);
            INSERT INTO web(hostname,day,domain,service,samples) VALUES ('OLD','2026-01-01','a.test','A',4);").unwrap();
        db::migrate(&mut c).unwrap();
        db::migrate(&mut c).unwrap();
        let old: Report = serde_json::from_str(r#"{"hostname":"OLD"}"#).unwrap();
        db::ingest(&mut c, &old, "127.0.0.1", T).unwrap();
        assert_eq!(count(&c, "SELECT samples FROM web"), 4);
        assert_eq!(count(&c, "SELECT COUNT(*) FROM web_use_daily"), 0);
        let mut report = sample();
        report.generated_at = T;
        assert!(db::ingest(&mut c, &report, "127.0.0.1", T).unwrap());
        assert!(!db::ingest(&mut c, &report, "127.0.0.1", T + 86400).unwrap());
        report.state = proto::state::SHUTDOWN.into();
        report.report_id = "last".into();
        assert!(db::ingest(&mut c, &report, "127.0.0.1", T + 86400).unwrap());
        assert_eq!(count(&c, "SELECT COUNT(*) FROM web_use_daily"), 3);
        assert_eq!(
            count(
                &c,
                "SELECT SUM(bytes_sent) FROM web_use_daily WHERE user!=''"
            ),
            40 * MB
        );
        assert_eq!(
            count(&c, "SELECT SUM(bytes_received) FROM web_use_daily"),
            600000
        );
        assert_eq!(
            count(&c, "SELECT active_minutes FROM web_use_daily WHERE user=''"),
            4
        );
        report.hostname = "PC2".into();
        report.state.clear();
        report.generated_at = T + 86400;
        db::ingest(&mut c, &report, "127.0.0.1", T + 86400).unwrap();
        assert_eq!(count(&c, "SELECT COUNT(*) FROM web_use_daily"), 6);
        db::cleanup(&c, T + 8 * 86400, 7).unwrap();
        assert_eq!(count(&c, "SELECT COUNT(*) FROM web_use_daily"), 3);
        db::delete_host(&mut c, "PC2").unwrap();
        assert_eq!(count(&c, "SELECT COUNT(*) FROM web_use_daily"), 0);
    }

    #[test]
    fn traffic_totals_filters_and_safe_csv() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = sample();
        r.web_use[2].browser = "<Test>".into();
        r.web_use[2].domain = "<host>.test".into();
        r.web_use[2].service = "=demo".into();
        r.web_use.push(proto::WebUse {
            domain: "https://invalid.test/private".into(),
            ..Default::default()
        });
        r.web_use.push(proto::WebUse {
            domain: "bad.test".into(),
            bytes_sent: u64::MAX,
            ..Default::default()
        });
        db::ingest(&mut c, &r, "127.0.0.1", T).unwrap();
        let render = |q: Query| web::web(&c, &View::new(&c, &q, "/web", T));
        let html = render(Query::new());
        assert!(!html.contains("Chyba dotazu.") && html.contains("Největší odesílatelé"));
        assert!(
            html.contains("Nezjištěný uživatel")
                && html.contains("&lt;Test&gt;")
                && html.contains("&lt;host&gt;.test")
        );
        assert!(html.contains("20,0") && html.contains(">13</td>") && html.contains("0,3"));
        assert_eq!(html.matches("class=\"b high\">Velké odeslání").count(), 1);
        assert!(html.contains("Chrome, Edge") && html.contains("/export/web_use.csv"));
        assert!(html.contains(
            r#">ChatGPT</td><td>Chrome</td><td class="num">8</td><td class="num">11,0</td>"#
        ));
        let filtered = render(Query::from([("tool".into(), "=demo".into())]));
        assert!(!filtered.contains("chatgpt.com"));
        let by_name = render(Query::from([
            ("q".into(), "eva".into()),
            ("ou".into(), "Lab".into()),
        ]));
        assert!(by_name.contains("chatgpt.com") && !by_name.contains("&lt;host&gt;"));
        let by_ou = render(Query::from([("ou".into(), "East".into())]));
        assert!(!by_ou.contains("chatgpt.com"));
        let csv = web::export(&c, "web_use").unwrap();
        assert_eq!(csv.lines().count(), 4);
        assert!(
            csv.contains("\"'=demo\"") && csv.contains("\"11000000\"") && !csv.contains("private")
        );
        assert!(csv.contains("\"active_minutes\";\"bytes_sent\";\"bytes_received\""));
        let mut v = View::new(&c, &Query::new(), "/host", T);
        v.host = "PC1".into();
        assert!(web::host(&c, &v).unwrap().contains("chatgpt.com"));
    }

    #[test]
    fn inventory_risk_and_doh_scope_follow_the_latest_scan() {
        let mut c = db::open(":memory:").unwrap();
        let mut r:Report=serde_json::from_str(r#"{"hostname":"PC1","computer_ou":"Lab/West",
            "installs":[{"tool":"bext-grammarly","name":"Grammarly","category":"browser-extension"},
                        {"tool":"webapp-chatgpt","name":"ChatGPT","category":"web-app"}],
            "findings":[{"tool":"bext-grammarly","code":"browser.ai-extension-all-sites","severity":"high","title":"Čte všechny stránky","detail":"<all_urls>"},
                        {"tool":"chrome","code":"browser.doh-on"},{"tool":"edge","code":"browser.doh-auto"},
                        {"tool":"brave","code":"browser.doh-unmanaged"},{"tool":"firefox","code":"browser.doh-off"}]}"#).unwrap();
        db::ingest(&mut c, &r, "127.0.0.1", T).unwrap();
        let tools = web::tools(&c, &View::new(&c, &Query::new(), "/tools", T));
        assert!(tools.contains("AI rozšíření prohlížeče") && tools.contains("Webová aplikace"));
        let risks = web::findings(&c, &View::new(&c, &Query::new(), "/findings", T));
        assert!(risks.contains("Čte všechny stránky") && risks.contains("&lt;all_urls&gt;"));
        let level = "SELECT severity FROM findings WHERE code='browser.ai-extension-all-sites' AND active=1";
        assert_eq!(count(&c, level), 3);
        for policy in ["ExtensionInstallForcelist", "ExtensionInstallBlocklist"] {
            let extension = &mut r.findings[0];
            extension.severity = proto::Severity::Info;
            extension.raw_severity = Some(proto::Severity::High);
            extension.mitigated_by = policy.into();
            db::ingest(&mut c, &r, "127.0.0.1", T).unwrap();
            assert_eq!(count(&c, level), 0);
            let q = Query::from([("state".into(), "mitigated".into())]);
            let mitigated = web::findings(&c, &View::new(&c, &q, "/findings", T));
            assert!(mitigated.contains(policy) && mitigated.contains("Čte všechny stránky"));
        }
        let page = coverage::page(&c, T, "Lab").unwrap();
        assert!(
            page.contains("Google Chrome")
                && page.contains("Microsoft Edge")
                && page.contains("Brave")
        );
        assert!(!page.contains("Firefox"));
        assert!(!coverage::page(&c, T, "Other")
            .unwrap()
            .contains("Google Chrome"));
        r.findings.clear();
        db::ingest(&mut c, &r, "127.0.0.1", T + 1).unwrap();
        assert!(!coverage::page(&c, T + 1, "Lab")
            .unwrap()
            .contains("Google Chrome"));
    }
}
