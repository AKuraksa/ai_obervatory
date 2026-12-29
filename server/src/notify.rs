//! Transactional webhook outbox. Only the delivery thread touches the network.
use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{Local, NaiveTime};
use rusqlite::{params, Connection, OptionalExtension, Result};
use serde_json::{json, Value};

use crate::{coverage, db, env, Database};

#[derive(Clone)]
pub struct Config {
    url: String,
    dashboard: String,
    min: i64,
    teams: bool,
    digest: Option<NaiveTime>,
}

impl Config {
    pub fn from_env(listen: &str) -> std::result::Result<Option<Self>, &'static str> {
        let address = match listen.parse::<std::net::SocketAddr>() {
            Ok(addr) if addr.ip().is_unspecified() => format!("{}:{}", env("AO_DASHBOARD_HOST", "localhost"), addr.port()),
            _ => listen.to_owned(),
        };
        Self::parse(&env("AO_WEBHOOK_URL", ""), &env("AO_WEBHOOK_FORMAT", "teams"),
            &env("AO_WEBHOOK_MIN", "high"), &env("AO_DAILY_DIGEST", ""),
            &env("AO_DASHBOARD_URL", &format!("http://{address}")))
    }

    fn parse(url: &str, format: &str, min: &str, digest: &str, dashboard: &str)
        -> std::result::Result<Option<Self>, &'static str> {
        if url.trim().is_empty() { return Ok(None); }
        let valid = |s: &str| s.parse::<axum::http::Uri>().is_ok_and(|uri|
            matches!(uri.scheme_str(), Some("http" | "https")) &&
            uri.host().is_some_and(|h| !h.is_empty()) &&
            uri.authority().is_some_and(|a| !a.as_str().contains('@')));
        if !valid(url) { return Err("Neplatná adresa AO_WEBHOOK_URL."); }
        if !valid(dashboard) || dashboard.contains(['?', '#']) {
            return Err("Neplatná adresa AO_DASHBOARD_URL.");
        }
        let min = match min {
            "info" => 0, "low" => 1, "medium" => 2, "high" => 3,
            _ => return Err("Neplatná úroveň AO_WEBHOOK_MIN."),
        };
        let teams = match format {
            "teams" => true, "json" => false, _ => return Err("Neplatný AO_WEBHOOK_FORMAT."),
        };
        let digest = match digest {
            "" => None,
            s if s.len()==5 => Some(NaiveTime::parse_from_str(s, "%H:%M")
                .map_err(|_| "AO_DAILY_DIGEST vyžaduje čas HH:MM.")?),
            _ => return Err("AO_DAILY_DIGEST vyžaduje čas HH:MM."),
        };
        Ok(Some(Self { url: url.into(), dashboard: dashboard.trim_end_matches('/').into(), min, teams, digest }))
    }

    fn queue(&self, c: &Connection, host: &str, at: i64, data: Value, title: &str, text: String) -> Result<()> {
        let payload = if self.teams {
            json!({"type":"message","attachments":[{
                "contentType":"application/vnd.microsoft.card.adaptive","contentUrl":null,
                "content":{"type":"AdaptiveCard","version":"1.4",
                    "$schema":"http://adaptivecards.io/schemas/adaptive-card.json",
                    "body":[
                        {"type":"TextBlock","text":title,"weight":"Bolder","wrap":true},
                        {"type":"TextBlock","text":text,"wrap":true}
                    ],
                    "actions":[{"type":"Action.OpenUrl","title":"Otevřít nástěnku","url":data["url"]}]
                }
            }]})
        } else { data };
        c.execute("INSERT INTO webhook_queue(hostname,payload,due) VALUES (?1,?2,?3)",
            params![host,payload.to_string(),at])?;
        Ok(())
    }
}

#[derive(Default)]
pub struct Alert {
    counts: [usize; 4],
    users: BTreeSet<String>,
}

impl Alert {
    pub fn record(&mut self, config: &Config, f: &proto::Finding) {
        let level = f.severity.rank();
        if level < config.min || f.is_mitigated() || db::informational(&f.code) { return; }
        self.counts[level as usize] += 1;
        if let Some(user) = f.user.as_ref().filter(|s| !s.is_empty()) {
            self.users.insert(user.chars().filter(|c| !c.is_control()).take(128).collect());
        }
    }

    pub fn enqueue(self, c: &Connection, config: &Config, host: &str, at: i64) -> Result<()> {
        let total: usize = self.counts.iter().sum();
        if total == 0 { return Ok(()); }
        let [info,low,medium,high] = self.counts;
        let users: Vec<_> = self.users.into_iter().collect();
        let data = json!({"type":"findings","hostname":host,"users":users,"at":at,"total":total,
            "counts":{"high":high,"medium":medium,"low":low,"info":info},
            "url":format!("{}/host/{host}",config.dashboard)});
        let mut text = format!("Stanice {host} · celkem {total}\n\nVysoká {high} · střední {medium} · nízká {low} · info {info}");
        if !users.is_empty() {
            let names = users.iter().take(20).map(|name| name.replace(['[',']','*','<','>'],""))
                .collect::<Vec<_>>().join(", ");
            text.push_str(&format!("\n\nUživatelé {names}"));
            if users.len()>20 { text.push_str(" …"); }
        }
        config.queue(c,host,at,data,"Nové a znovu otevřené nálezy",text)
    }
}

fn digest(c: &mut Connection, config: &Config, at: i64) -> Result<()> {
    let Some(time) = config.digest else { return Ok(()) };
    let local = |ts| chrono::DateTime::from_timestamp(ts,0).unwrap().with_timezone(&Local);
    let now = local(at);
    if now.time() < time { return Ok(()); }
    let tx = c.transaction()?;
    let last: Option<i64> = tx.query_row("SELECT last_sent FROM digest_schedule WHERE id=1",
        [], |r| r.get(0)).optional()?;
    if last.is_some_and(|prev| local(prev).date_naive() >= now.date_naive()) { return Ok(()); }
    // A first run starts at the configured minute, not immediately on installation.
    if last.is_none() && (now.time()-time).num_seconds() >= 60 { return Ok(()); }
    let from = last.unwrap_or(at-86400);
    let (opened, resolved, short): (i64,i64,i64) = tx.query_row(
        "SELECT COUNT(*) FILTER(WHERE opened_at>=?1 AND opened_at<?2 AND initial_level>0),
            COUNT(*) FILTER(WHERE closed_at>=?1 AND closed_at<?2 AND level>0),
            COUNT(*) FILTER(WHERE closed_at>=?1 AND closed_at<?2 AND level>0 AND closed_at-opened_at<86400)
         FROM finding_periods p JOIN finding_states s ON p.decision=s.id
         WHERE (opened_at>=?1 OR closed_at>=?1) AND code NOT IN (SELECT value FROM json_each(?3))",
        params![from,at,db::controls()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let cov = coverage::summary(&tx,at)?;
    let data = json!({"type":"digest","from":from,"at":at,"opened":opened,"resolved":resolved,
        "short_lived":short,"stale_hosts":cov.stale,"missing_hosts":cov.missing,"url":config.dashboard});
    let text = format!("Nové a znovu otevřené {opened} · vyřešené {resolved} · z toho krátkodobé {short}\n\nStanice bez hlášení déle než 24 h · {}\n\nZ AD dosud bez hlášení · {}",cov.stale,cov.missing);
    config.queue(&tx,"",at,data,"Denní souhrn AI Observatory",text)?;
    tx.execute("INSERT OR REPLACE INTO digest_schedule(id,last_sent) VALUES (1,?1)", [at])?;
    tx.commit()
}

// Never log the callback URL (it may contain a token), response body or payload.
fn deliver(db: &Database, config: &Config, client: &ureq::Agent, at: i64) -> Result<bool> {
    let job: Option<(i64,String,i64)> = db.blocking_lock().query_row(
        "SELECT id,payload,attempts FROM webhook_queue WHERE due<=?1 ORDER BY due,id LIMIT 1",
        [at], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((id,payload,attempts)) = job else { return Ok(false) };
    let status = match client.post(&config.url).set("Content-Type","application/json").send_string(&payload) {
        Ok(response) | Err(ureq::Error::Status(_,response)) => response.status(),
        Err(ureq::Error::Transport(_)) => 0,
    };
    let success = (200..300).contains(&status);
    if !success {
        let reason = if status == 0 { "chyba spojení".into() } else { format!("HTTP {status}") };
        eprintln!("Webhook {id}, pokus {}/3 selhal ({reason}).", attempts+1);
    }
    let c = db.blocking_lock();
    if success || attempts>=2 {
        c.execute("DELETE FROM webhook_queue WHERE id=?1", [id])?;
    } else {
        c.execute("UPDATE webhook_queue SET attempts=attempts+1,due=?2 WHERE id=?1",
            params![id,crate::now()+if attempts==0 { 5 } else { 30 }])?;
    }
    Ok(true)
}

fn client(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(timeout).redirects(0).build()
}

pub fn start(db: Database, config: Config) {
    std::thread::spawn(move || {
        let client = client(Duration::from_secs(5));
        let mut next_check = 0;
        loop {
            let at = crate::now();
            if config.digest.is_some() && at >= next_check {
                if let Err(e) = digest(&mut db.blocking_lock(), &config, at) {
                    eprintln!("Denní souhrn selhal ({e}).");
                }
                next_check = at + 10;
            }
            match deliver(&db,&config,&client,at) {
                Ok(true) => continue,
                Ok(false) => (),
                Err(e) => eprintln!("Chyba fronty webhooků ({e})."),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::{State,ConnectInfo}, routing::post, Router, Json, http::{HeaderMap,StatusCode}};
    use std::sync::Arc;
    use tokio::{sync::mpsc, time::timeout};

    const INPUT: &str = r#"{"hostname":"lab","findings":[
        {"code":"x","user":"Amy","severity":"high","detail":"private-value","source":"secret-file"},
        {"code":"y","user":"Amy","severity":"medium","title":"private-title"},
        {"code":"z","severity":"low"},
        {"code":"edge.copilot-enabled","severity":"info"}]}"#;
    const EMPTY: &str = r#"{"hostname":"lab"}"#;

    fn config(url: &str, format: &str, time: &str) -> Config {
        Config::parse(url,format,"medium",time,"http://127.0.0.1:8080/").unwrap().unwrap()
    }

    fn state(config: Option<Config>) -> crate::Shared {
        let (db,reader) = crate::connections(":memory:").unwrap();
        Arc::new(crate::AppState { db,reader,notifications:config, token:"test-token-1234567890".into(),
            admin_user:"admin".into(),admin_password:"test".into(),retention_days:180,agent_dir:Default::default() })
    }

    async fn receive(st: &crate::Shared, input: &'static str) {
        let mut headers = HeaderMap::new();
        headers.insert("Authorization","Bearer test-token-1234567890".parse().unwrap());
        let res = crate::ingest(State(st.clone()),ConnectInfo("127.0.0.1:1234".parse().unwrap()),
            headers,axum::body::Bytes::from_static(input.as_bytes())).await;
        assert_eq!(res.status(),StatusCode::OK);
    }

    async fn queued(st: &crate::Shared) -> i64 {
        st.db.lock().await.query_row("SELECT COUNT(*) FROM webhook_queue", [], |r| r.get(0)).unwrap()
    }

    async fn receiver(stall: bool) -> (String,mpsc::Receiver<Value>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook",listener.local_addr().unwrap());
        let (send,recv) = mpsc::channel(10);
        let app = Router::new().route("/hook",post(move |Json(body): Json<Value>| {
            let tx = send.clone();
            async move {
                tx.send(body).await.unwrap();
                if stall { tokio::time::sleep(Duration::from_secs(10)).await; }
                StatusCode::ACCEPTED
            }
        }));
        tokio::spawn(async move { axum::serve(listener,app).await.unwrap() });
        (url,recv)
    }

    fn dispatch(st: &crate::Shared, seconds: u64) -> tokio::task::JoinHandle<bool> {
        let db = st.db.clone();
        let config = st.notifications.clone().unwrap();
        tokio::task::spawn_blocking(move ||
            deliver(&db,&config,&client(Duration::from_secs(seconds)),crate::now()).unwrap())
    }

    #[tokio::test]
    async fn no_webhook_without_url_and_invalid_settings_are_rejected() {
        let st = state(Config::parse("","teams","high","08:00","").unwrap());
        receive(&st,INPUT).await;
        assert_eq!(queued(&st).await,0);
        let url = "http://127.0.0.1/";
        for (format,min,time) in [("xml","high",""),("teams","bad",""),("json","low","25:30")] {
            assert!(Config::parse(url,format,min,time,url).is_err());
        }
    }

    #[tokio::test]
    async fn one_redacted_post_per_opening_survives_resolution() {
        let (url,mut messages) = receiver(false).await;
        let st = state(Some(config(&url,"json","")));
        receive(&st,INPUT).await;
        receive(&st,INPUT).await;
        receive(&st,EMPTY).await;
        assert_eq!(queued(&st).await,1);
        assert!(dispatch(&st,3).await.unwrap());
        let data = timeout(Duration::from_secs(3),messages.recv()).await.unwrap().unwrap();
        assert_eq!(data["total"],2);
        assert_eq!(data["counts"],json!({"high":1,"medium":1,"low":0,"info":0}));
        assert_eq!(data["hostname"],"LAB");
        assert_eq!(data["users"],json!(["Amy"]));
        assert_eq!(data["url"],"http://127.0.0.1:8080/host/LAB");
        assert!(!data.to_string().contains("private") && !data.to_string().contains("secret"));
        assert!(!dispatch(&st,3).await.unwrap());
        receive(&st,INPUT).await;
        assert!(dispatch(&st,3).await.unwrap());
        assert_eq!(timeout(Duration::from_secs(3),messages.recv()).await.unwrap().unwrap()["total"],2);
        assert_eq!(queued(&st).await,0);
    }

    #[tokio::test]
    async fn stalled_teams_callback_does_not_hold_writer_and_retries_stop() {
        let (url,mut messages) = receiver(true).await;
        let st = state(Some(config(&url,"teams","")));
        receive(&st,INPUT).await;
        let worker = dispatch(&st,2);
        let data = timeout(Duration::from_secs(3),messages.recv()).await.unwrap().unwrap();
        assert_eq!(data["type"],"message");
        let card = &data["attachments"][0];
        assert_eq!(card["contentType"],"application/vnd.microsoft.card.adaptive");
        assert!(card["contentUrl"].is_null());
        assert_eq!(card["content"]["type"],"AdaptiveCard");
        assert!(card["content"]["body"][1]["text"].as_str().unwrap().contains("Amy"));
        assert!(!data.to_string().contains("secret"));
        timeout(Duration::from_secs(1),receive(&st,EMPTY)).await.unwrap();
        assert!(!worker.is_finished());
        assert!(worker.await.unwrap());
        assert!(!dispatch(&st,1).await.unwrap());
        for attempt in 1..=2 {
            let changed = st.db.lock().await.execute("UPDATE webhook_queue SET due=0 WHERE attempts=?1",[attempt]).unwrap();
            assert_eq!(changed,1);
            assert!(dispatch(&st,1).await.unwrap());
        }
        assert_eq!(queued(&st).await,0);
    }

    #[test]
    fn version_seven_upgrade_and_outbox_survive_reopen() {
        let path = std::env::temp_dir().join(format!("ao-webhook-{}-{}.db",std::process::id(),crate::now()));
        let config = config("http://127.0.0.1:8081/hook?sig=secret","json","");
        {
            let mut c = Connection::open(&path).unwrap();
            for sql in &db::MIGRATIONS[..7] { c.execute_batch(sql).unwrap(); }
            c.execute_batch("PRAGMA user_version=7;
                INSERT INTO finding_states(hostname,user,code,detail,changed_at) VALUES ('OLD','','x','',10);
                INSERT INTO finding_periods(decision,opened_at,tool,level) VALUES (1,10,'t',3)").unwrap();
            db::migrate(&mut c).unwrap();
            assert_eq!(c.query_row("SELECT initial_level FROM finding_periods",[],|r| r.get::<_,i64>(0)).unwrap(),3);
            let report = serde_json::from_str(INPUT).unwrap();
            db::ingest_with_notifications(&mut c,&report,"127.0.0.1",100,Some(&config)).unwrap();
        }
        {
            let mut c = db::open(path.to_str().unwrap()).unwrap();
            let body: String = c.query_row("SELECT payload FROM webhook_queue",[],|r| r.get(0)).unwrap();
            assert!(!body.contains("secret") && body.contains("Amy"));
            db::delete_host(&mut c,"LAB").unwrap();
            assert_eq!(c.query_row("SELECT COUNT(*) FROM webhook_queue",[],|r| r.get::<_,i64>(0)).unwrap(),0);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn daily_digest_includes_closed_and_reopened_events_and_coverage_once() {
        use chrono::TimeZone;
        let (url,mut messages) = receiver(false).await;
        let config = config(&url,"json","08:00");
        let st = state(Some(config.clone()));
        let at = Local.with_ymd_and_hms(2020,12,15,8,0,0).single().unwrap().timestamp();
        {
            let mut c = st.db.lock().await;
            for (input,when) in [(r#"{"hostname":"old"}"#,at-90000),(INPUT,at-300),(EMPTY,at-200),(INPUT,at-100)] {
                db::ingest(&mut c,&serde_json::from_str(input).unwrap(),"127.0.0.1",when).unwrap();
            }
            c.execute("INSERT INTO ad_computers(hostname) VALUES ('missing')",[]).unwrap();
            digest(&mut c,&config,at-1).unwrap();
            digest(&mut c,&config,at).unwrap();
            digest(&mut c,&config,at+30).unwrap();
        }
        assert_eq!(queued(&st).await,1);
        assert!(dispatch(&st,3).await.unwrap());
        let data = timeout(Duration::from_secs(3),messages.recv()).await.unwrap().unwrap();
        assert_eq!(data["type"],"digest");
        assert_eq!(data["opened"],6);
        assert_eq!(data["resolved"],3);
        assert_eq!(data["short_lived"],3);
        assert_eq!(data["missing_hosts"],1);
        assert_eq!(data["stale_hosts"],1);
        assert!(!data.to_string().contains("Amy"));
    }
}
