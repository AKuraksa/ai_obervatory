mod station;

#[tokio::test]
async fn command_threshold_one_per_host_per_hour_and_exact_delivery_count() {
    let (url,mut messages) = receiver(false).await;
    let config = configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_BATCH","600")]);
    let st = state(Some(config.clone()));
    let at = crate::now();
    {
        let mut c = st.db.lock().await;
        let mut r: proto::Report = serde_json::from_value(json!({"hostname":"lab","report_id":"first",
            "activity":[
                {"process":"test","cmdline":"private-a","tags":["security-tamper"],"count":12,"user":"private-user"},
                {"process":"test","cmdline":"private-a","tags":["credentials"],"count":1,"agent":"other"},
                {"process":"test","cmdline":"private-b","tags":["ad-recon"],"severity":"high","count":1},
                {"process":"test","cmdline":"private-c","tags":["credentials"],"count":1}
            ]})).unwrap();
        let mut send = |r: &proto::Report, when, cfg: &Config| {
            db::ingest_with_notifications(&mut c,r,"127.0.0.1",when,false,Some(cfg)).unwrap()
        };
        assert!(send(&r,at,&config)); // A and C
        assert!(!send(&r,at+3600,&config)); // retried batch
        r.activity.truncate(1);
        r.report_id.clear();
        r.hostname = "LAB".into();
        assert!(send(&r,at+3599,&config));
        r.hostname = "other".into();
        assert!(send(&r,at+3599,&config)); // different station
        r.hostname = "lab".into();
        assert!(send(&r,at+3600,&config)); // exact boundary
        r.activity[0].cmdline = "private-b".into();
        r.activity[0].tags = vec!["ad-recon".into()];
        let lower = configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_COMMAND_SCORE","8")]);
        assert!(send(&r,at+3601,&lower));
        let jobs = |when| c.query_row("SELECT COUNT(*) FROM webhook_queue WHERE urgent=1 AND due=?1 AND created_at=due",
            [when],|r|r.get::<_,i64>(0)).unwrap();
        assert_eq!([jobs(at),jobs(at+3599),jobs(at+3600),jobs(at+3601)],[2,1,1,1]);
    }
    assert_eq!(queued(&st).await,5);
    for (i,(score,host)) in [(9,"LAB"),(10,"LAB"),(9,"OTHER"),(9,"LAB"),(8,"LAB")].into_iter().enumerate() {
        assert!(dispatch_at(&st,0,3,(at+3610+i as i64*5)*1000).await.unwrap());
        let body = messages.try_recv().unwrap();
        assert_eq!(body["type"],"command");
        assert_eq!(body["score"],score);
        assert_eq!(body["hostname"],host);
        assert!(!body.to_string().contains("private"));
    }
    assert_eq!(queued(&st).await,0);
    assert!(!dispatch_at(&st,0,3,(at+3800)*1000).await.unwrap());
    assert!(messages.try_recv().is_err());
}

#[test]
fn command_digest_limits_and_orders_five_groups_without_private_text() {
    use chrono::TimeZone;
    let config = config("http://127.0.0.1:8081/hook","json","08:00");
    let at = Local.with_ymd_and_hms(2020,12,15,8,0,0).single().unwrap().timestamp();
    let mut c = db::open(":memory:").unwrap();
    let mut r: proto::Report = serde_json::from_value(json!({"hostname":"private-host","activity":[]})).unwrap();
    for (i,tag) in ["network-scan","ad-recon","encoded-exec","remote-exec","credentials","security-tamper",
        "privilege","credentials","credentials"].into_iter().enumerate() {
        let ts = match i { 7 => at, 8 => at-86401, _ => at-100+i as i64 };
        r.activity.push(serde_json::from_value(json!({"ts":ts,"cmdline":format!("private-{i}"),
            "tags":[tag],"count":2,"process":"test","user":"private-user"})).unwrap());
    }
    r.activity.push(serde_json::from_value(json!({"ts":at-1,"cmdline":"private-4","process":"test",
        "tags":["network-scan"],"count":3})).unwrap());
    db::ingest(&mut c,&r,"127.0.0.1",at).unwrap();
    digest(&mut c,&config,at).unwrap();
    let payload: String = c.query_row("SELECT payload FROM webhook_queue",[],|r| r.get(0)).unwrap();
    assert!(!payload.contains("private"));
    let msg: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(msg["high"],11);
    assert_eq!(msg["critical"],4);
    let top = msg["top_commands"].as_array().unwrap();
    assert_eq!(top.iter().map(|x| x["score"].as_i64().unwrap()).collect::<Vec<_>>(),[10,9,8,8,7]);
    assert_eq!(top[0]["label"],"credentials");
    assert_eq!(top[0]["count"],5);
    let slack = configured(&[("AO_SLACK_WEBHOOK_URL","http://127.0.0.1:8081/hook")]);
    let rendered = serde_json::from_str::<Message>(&payload).unwrap().render(&slack,&slack.destinations[0]);
    assert!(rendered[0]["text"].as_str().unwrap().contains("10/10 · credentials · ×5"));
}

use super::*;
use crate::test_support::{listen, serve_local, AUTH};
use super::delivery::{client, deliver};
use super::message::Counts;
use std::time::Duration;
use serde_json::{json, Value};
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
    let key = match format {
        "teams" => "AO_TEAMS_WEBHOOK_URL",
        "json" => "AO_WEBHOOK_URL",
        _ => unreachable!(),
    };
    configured(&[(key,url),("AO_DAILY_DIGEST",time),("AO_NOTIFY_DETAIL","users"),("AO_WEBHOOK_MIN","medium")])
}

fn parse(vars: &[(&str,&str)]) -> std::result::Result<Option<Config>, &'static str> {
    Config::parse("127.0.0.1:8080", false, |key,default|
        vars.iter().find(|(k,_)| *k == key).map(|(_,v)| *v).unwrap_or(default).into())
}

fn configured(vars: &[(&str,&str)]) -> Config {
    parse(vars).unwrap().unwrap()
}

fn state(config: Option<Config>) -> crate::Shared {
    state_at(":memory:", config)
}

fn state_at(path: &str, config: Option<Config>) -> crate::Shared {
    let mut st = crate::test_support::scripts(path);
    Arc::get_mut(&mut st).unwrap().notifications = Live::new(config);
    st
}

async fn receive(st: &crate::Shared, input: &'static str) {
    let mut headers = HeaderMap::new();
    headers.insert("Authorization","Bearer test-token-1234567890".parse().unwrap());
    let res = crate::ingest(State(st.clone()),ConnectInfo("127.0.0.1:1234".parse().unwrap()),
        axum::Extension(false),headers,axum::body::Bytes::from_static(input.as_bytes())).await;
    assert_eq!(res.status(),StatusCode::OK);
}

async fn queued(st: &crate::Shared) -> i64 {
    st.db.lock().await.query_row("SELECT COUNT(*) FROM webhook_queue", [], |r| r.get(0)).unwrap()
}

async fn receiver(stall: bool) -> (String,mpsc::Receiver<Value>) {
    let (send,recv) = mpsc::channel(10);
    let app = Router::new().route("/hook",post(move |Json(body): Json<Value>| {
        let tx = send.clone();
        async move {
            tx.send(body).await.unwrap();
            if stall { tokio::time::sleep(Duration::from_secs(10)).await; }
            StatusCode::ACCEPTED
        }
    }));
    (format!("{}/hook", serve_local(app).await), recv)
}

fn dispatch(st: &crate::Shared, seconds: u64) -> tokio::task::JoinHandle<bool> {
    dispatch_to(st,0,seconds)
}

fn dispatch_to(st: &crate::Shared, index: usize, seconds: u64) -> tokio::task::JoinHandle<bool> {
    dispatch_at(st,index,seconds,(crate::now()+60)*1000)
}

fn dispatch_at(st: &crate::Shared, index: usize, seconds: u64, ms: i64) -> tokio::task::JoinHandle<bool> {
    let db = st.db.clone();
    let config = st.notifications.get().unwrap();
    tokio::task::spawn_blocking(move ||
        deliver(&db,&config,&config.destinations[index],&client(Duration::from_secs(seconds)),|| ms,
            |line| assert!(!line.contains("secret") && !line.contains("http://"))).unwrap())
}

#[tokio::test]
async fn no_webhook_without_url_and_invalid_settings_are_rejected() {
    let st = state(parse(&[("AO_DAILY_DIGEST","08:00")]).unwrap());
    receive(&st,INPUT).await;
    assert_eq!(queued(&st).await,0);
    let url = "http://127.0.0.1/";
    for pair in [("AO_NOTIFY_DETAIL","other"),("AO_WEBHOOK_MIN","bad"),("AO_DAILY_DIGEST","25:30"),
        ("AO_NOTIFY_OFFLINE_HOURS","-1"),("AO_NOTIFY_OFFLINE_HOURS","bad"),
        ("AO_NOTIFY_STOP_DELAY","-1"),("AO_NOTIFY_STOP_DELAY","1.5")] {
        assert!(parse(&[("AO_WEBHOOK_URL",url),pair]).is_err());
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
    let data = messages.try_recv().unwrap();
    assert_eq!(data["total"],2);
    assert_eq!(data["counts"],json!({"high":1,"medium":1,"low":0,"info":0}));
    assert_eq!(data["hostname"],"LAB");
    assert_eq!(data["users"],json!(["Amy"]));
    assert_eq!(data["url"],"http://127.0.0.1:8080/host/LAB");
    assert!(!data.to_string().contains("private") && !data.to_string().contains("secret"));
    assert!(!dispatch(&st,3).await.unwrap());
    receive(&st,INPUT).await;
    assert!(dispatch_at(&st,0,3,(crate::now()+61)*1000).await.unwrap());
    assert_eq!(messages.try_recv().unwrap()["total"],2);
    assert_eq!(queued(&st).await,0);
}

#[tokio::test]
async fn stalled_teams_callback_does_not_hold_writer_or_slack() {
    let (url,mut messages) = receiver(true).await;
    let (other,mut slack) = receiver(false).await;
    let st = state(Some(configured(&[("AO_TEAMS_WEBHOOK_URL",&url),("AO_SLACK_WEBHOOK_URL",&other),
        ("AO_NOTIFY_DETAIL","users"),("AO_WEBHOOK_MIN","medium")])));
    receive(&st,INPUT).await;
    let worker = dispatch_to(&st,1,2);
    let data = timeout(Duration::from_secs(3),messages.recv()).await.unwrap().unwrap();
    assert_eq!(data["type"],"message");
    let card = &data["attachments"][0];
    assert_eq!(card["contentType"],"application/vnd.microsoft.card.adaptive");
    assert!(card["contentUrl"].is_null());
    assert_eq!(card["content"]["type"],"AdaptiveCard");
    assert!(card["content"]["body"][1]["text"].as_str().unwrap().contains("Amy"));
    assert!(!data.to_string().contains("secret"));
    timeout(Duration::from_secs(1),receive(&st,EMPTY)).await.unwrap();
    assert!(timeout(Duration::from_secs(1),dispatch_to(&st,0,1)).await.unwrap().unwrap());
    assert!(slack.recv().await.unwrap()["text"].as_str().unwrap().contains("Amy"));
    assert_eq!(queued(&st).await,1);
    assert!(!worker.is_finished());
    assert!(worker.await.unwrap());
    assert!(!dispatch_to(&st,1,1).await.unwrap());
    assert_eq!(queued(&st).await,1);
    let c = st.db.lock().await;
    assert_eq!(c.query_row("SELECT COUNT(*) FROM notification_status WHERE channel='Teams' AND failed_at IS NOT NULL AND delivered_at IS NULL
        OR channel='Slack' AND failed_at IS NULL AND delivered_at IS NOT NULL",[], |r| r.get::<_,i64>(0)).unwrap(),2);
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
        db::ingest_with_notifications(&mut c,&report,"127.0.0.1",100,false,Some(&config)).unwrap();
    }
    {
        let mut c = db::open(path.to_str().unwrap()).unwrap();
        let body: String = c.query_row("SELECT payload FROM notification_events",[],|r| r.get(0)).unwrap();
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
    assert!(dispatch_at(&st,0,3,at*1000).await.unwrap());
    let data = messages.try_recv().unwrap();
    assert_eq!(data["type"],"digest");
    assert_eq!(data["opened"],6);
    assert_eq!(data["resolved"],3);
    assert_eq!(data["short_lived"],3);
    assert_eq!(data["missing_hosts"],1);
    assert_eq!(data["stale_hosts"],1);
    assert!(!data.to_string().contains("Amy"));
}

#[test]
fn version_eight_keeps_legacy_payloads_separate_from_channel_queues() {
    let mut c = crate::test_support::schema(8);
    c.execute_batch("INSERT INTO webhook_queue(hostname,payload,due,attempts) VALUES('OLD','sensitive',123,2)").unwrap();
    assert_eq!(db::migrate(&mut c).unwrap(),db::MIGRATIONS.len() as i64);
    let config = configured(&[("AO_SLACK_WEBHOOK_URL","http://127.0.0.1/hook"),
        ("AO_DISCORD_WEBHOOK_URL","http://127.0.0.1/other")]);
    let report = serde_json::from_str(INPUT).unwrap();
    db::ingest_with_notifications(&mut c,&report,"127.0.0.1",200,false,Some(&config)).unwrap();
    let count = |sql| c.query_row(sql,[],|r| r.get::<_,i64>(0)).unwrap();
    assert_eq!(count("SELECT COUNT(*) FROM webhook_queue WHERE channel='legacy' AND payload='sensitive' AND attempts=2"),1);
    assert_eq!(count("SELECT COUNT(DISTINCT channel) FROM webhook_queue WHERE attempts=0 AND part=0"),2);
}

fn all_channels(base: &str, detail: &str) -> Config {
    let hook = format!("{base}/hook?key=secret-url");
    let mut config = configured(&[
        ("AO_TELEGRAM_BOT_TOKEN","123:secret-token"),("AO_TELEGRAM_CHAT_ID","-412345678"),
        ("AO_SLACK_WEBHOOK_URL",&hook),("AO_DISCORD_WEBHOOK_URL",&hook),
        ("AO_TEAMS_WEBHOOK_URL",&hook),("AO_WEBHOOK_URL",&hook),
        ("AO_NOTIFY_DETAIL",detail),
    ]);
    // This override exists only in tests. Production always contacts the Telegram API.
    let url = &mut config.destinations[0].url;
    assert_eq!(url,"https://api.telegram.org/bot123:secret-token/sendMessage");
    *url = url.replace("https://api.telegram.org",base);
    config
}

#[test]
fn privacy_applies_to_every_format_and_to_already_queued_links() {
    let default = configured(&[("AO_WEBHOOK_URL","http://127.0.0.1/hook")]);
    assert!(default.detail == Detail::Hosts && default.min == 3);
    for level in ["counts","hosts","users"] {
        let config = all_channels("http://127.0.0.1",level);
        let mut c = db::open(":memory:").unwrap();
        let report = serde_json::from_str(INPUT).unwrap();
        db::ingest_with_notifications(&mut c,&report,"127.0.0.1",200,false,Some(&config)).unwrap();
        let payload = c.query_row("SELECT payload FROM notification_events LIMIT 1",[],|r| r.get(0)).unwrap();
        let body = serde_json::to_string(&Message::batch(200,vec![("LAB".into(),payload)]).unwrap()).unwrap();
        assert_eq!(body.contains("Amy"),level=="users");
        assert_eq!(body.contains("LAB"),level!="counts");
        assert!(!body.contains("secret") && !body.contains("private"));
        for dest in &config.destinations {
            let render = |cfg| serde_json::from_str::<Message>(&body).unwrap().render(cfg,dest)[0].to_string();
            let text = render(&config);
            assert_eq!(text.contains("Amy"),level=="users");
            assert_eq!(text.contains("LAB"),level!="counts");
            assert!(!text.contains("secret") && !text.contains("private"));
            let redacted = render(&all_channels("http://127.0.0.1","counts"));
            assert!(!redacted.contains("LAB") && !redacted.contains("Amy") && redacted.contains("/findings"));
        }
    }
}

#[tokio::test]
async fn five_local_receivers_share_content_and_escape_markup() {
    let (send,mut messages) = mpsc::channel(10);
    let handler = move |Json(body): Json<Value>| {
        let tx = send.clone();
        async move {
            tx.send(body).await.unwrap();
            Json(json!({"ok":true}))
        }
    };
    let app = Router::new().route("/bot123:secret-token/sendMessage",post(handler.clone()))
        .route("/hook",post(handler));
    let st = state(Some(all_channels(&serve_local(app).await,"users")));
    receive(&st,r#"{"hostname":"lab","findings":[{"code":"x","user":"A<&>","severity":"high"}]}"#).await;
    assert_eq!(queued(&st).await,5);
    for i in 0..5 {
        assert!(dispatch_to(&st,i,3).await.unwrap());
        let data = messages.try_recv().unwrap();
        assert!(data.to_string().contains("LAB"));
        match i {
            0 => {
                assert_eq!(data["chat_id"],"-412345678");
                assert_eq!(data["parse_mode"],"HTML");
                let text = data["text"].as_str().unwrap();
                assert!(text.contains("A&lt;&amp;&gt;") && text.contains("<a href="));
            }
            1 => {
                let text = data["text"].as_str().unwrap();
                assert!(text.contains("A&lt;&amp;&gt;") && text.contains("<http://127.0.0.1:8080/host/LAB|Otevřít nástěnku>"));
            }
            2 => assert!(data["content"].as_str().unwrap().contains("Vysoká 1")),
            3 => assert_eq!(data["attachments"][0]["content"]["type"],"AdaptiveCard"),
            _ => assert_eq!(data["users"],json!(["A<&>"])),
        }
    }
    assert_eq!(queued(&st).await,0);
}

#[test]
fn long_messages_split_only_between_complete_escaped_names() {
    let config = all_channels("http://127.0.0.1","users");
    let users: Vec<String> = (0..160).map(|i| format!("name{i:03}{}<&>", "🌱".repeat(90))).collect();
    for (i,key,limit) in [(0,"text",4095),(2,"content",2000)] {
        let msg = Message::Findings { station_count:1,hosts:vec![],remaining_hosts:0,risks:vec![],at:1,hostname:Some("LAB".into()),total:users.len(),
            counts:Counts { high:users.len(),medium:0,low:0,info:0 },users:Some(users.clone()) };
        let parts = msg.render(&config,&config.destinations[i]);
        assert!(parts.len()>1);
        let mut combined = String::new();
        for part in parts {
            let text = part[key].as_str().unwrap();
            assert!(text.encode_utf16().count()<=limit && text.contains("/host/LAB"));
            if i==0 { assert!(text.ends_with("</a>") && text.contains("&lt;&amp;&gt;")); }
            combined.push_str(text);
        }
        for i in 0..users.len() {
            assert_eq!(combined.matches(&format!("name{i:03}")).count(),1);
        }
    }
}

#[tokio::test]
async fn authenticated_test_post_and_error_history_never_expose_credentials() {
    let app = Router::new().fallback(|_: Json<Value>| async { (StatusCode::BAD_REQUEST,"token=secret-in-body") });
    let mut config = all_channels(&serve_local(app).await,"hosts");
    let (url,mut messages) = receiver(false).await;
    config.destinations[4].url = url;

    let st = state(Some(config));
    let base = format!("{}/notifications", listen(&st).await);
    let target = base.clone();
    tokio::task::spawn_blocking(move || {
        let client = client(Duration::from_secs(3));
        let url = &format!("{target}/test");
        assert!(matches!(client.post(url).call(), Err(ureq::Error::Status(401,_))));
        let origin = target.strip_suffix("/notifications").unwrap();
        for path in ["/host/LAB/delete", "/host/LAB/unbind", "/finding/1", "/coverage/import", "/notifications/test"] {
            for (key,value) in [("sec-fetch-site","cross-site"), ("sec-fetch-site","same-site"),
                ("Origin","http://127.0.0.1:1"), ("Origin","null")] {
                let forged = client.post(&format!("{origin}{path}")).set("Authorization",AUTH).set(key,value);
                assert!(matches!(forged.call(), Err(ureq::Error::Status(403,_))), "{path} {value}");
            }
        }
        let page = client.get(&target).set("Authorization",AUTH).call().unwrap().into_string().unwrap();
        assert!(page.contains("Odeslat zkušební zprávu") && page.contains("Počty a stanice"));
        let response = client.post(url).set("Authorization",AUTH).set("Origin",origin).call().unwrap();
        assert_eq!(response.status(),303);
    }).await.unwrap();
    assert_eq!(queued(&st).await,5);
    for i in 0..5 { assert!(dispatch_to(&st,i,3).await.unwrap()); }
    let test = messages.try_recv().unwrap();
    assert_eq!(test["type"],"test");
    assert_eq!(queued(&st).await,4);
    let html = tokio::task::spawn_blocking(move ||
        client(Duration::from_secs(3)).get(&base).set("Authorization",AUTH)
            .call().unwrap().into_string().unwrap()).await.unwrap();
    assert!(html.contains("bot…:***") && html.contains("HTTP 400") && html.contains("Poslední doručení"));
    for secret in ["secret","-412345678","/hook","127.0.0.1","sendMessage"] {
        assert!(!html.contains(secret));
    }
}

#[tokio::test]
async fn web_upload_only_notifies_once_per_service_account_station_and_day() {
    let (url,mut messages)=receiver(false).await;
    let st=state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_BATCH","0"),("AO_NOTIFY_DETAIL","users")])));
    receive(&st,r#"{"hostname":"DISABLED","web_use":[{"domain":"example.test","bytes_sent":21000000}]}"#).await;
    assert_eq!(queued(&st).await,0);
    st.db.lock().await.execute_batch("INSERT INTO settings VALUES ('AO_NOTIFY_WEB_UPLOAD','1',1,'admin')").unwrap();
    receive(&st,r#"{"hostname":"PC","report_id":"a","web_use":[{"browser":"Edge","domain":"a.test","service":"Demo","user":"Eva","bytes_sent":12000000}]}"#).await;
    assert_eq!(queued(&st).await,0);
    for _ in 0..2 {
        receive(&st,r#"{"hostname":"PC","report_id":"b","web_use":[{"browser":"Chrome","domain":"b.test","service":"Demo","user":"Eva","bytes_sent":8000000}]}"#).await;
    }
    receive(&st,r#"{"hostname":"PC","report_id":"c","web_use":[{"browser":"Chrome","domain":"b.test","service":"Demo","user":"Eva","bytes_sent":8000000}]}"#).await;
    assert_eq!(queued(&st).await,1);
    assert!(dispatch(&st,3).await.unwrap());
    let body=messages.recv().await.unwrap();
    assert_eq!(body["risks"][0]["code"],"web.large-upload");
    assert_eq!(body["users"][0],"Eva");
    assert!(!body.to_string().contains("b.test"));
    let c=st.db.lock().await;
    assert_eq!(c.query_row("SELECT SUM(bytes_sent) FROM web_use_daily WHERE hostname='PC'",[],|r|r.get::<_,i64>(0)).unwrap(),28_000_000);
    db::cleanup(&c,crate::now()+9*86400,7).unwrap();
    assert_eq!(c.query_row("SELECT COUNT(*) FROM web_upload_alerts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
}

#[tokio::test]
async fn admin_logout_and_reboot_do_not_open_a_new_period_or_notify_again() {
    const LOGIN: &str = r#"{"hostname":"PC","local_admins":["LAB\\IT"],
        "sessions":[{"user":"LAB\\Eva","local_admin":true,"admin_via":["LAB\\IT"]}],
        "installs":[{"tool":"demo","name":"Demo","user":"LAB\\Eva"}]}"#;
    const LOGOUT: &str = r#"{"hostname":"PC","local_admins":["lab\\it"],
        "installs":[{"tool":"demo","name":"Demo","user":"LAB\\Eva"}]}"#;
    for mode in ["default","deny"] {
        let st=state(Some(configured(&[("AO_WEBHOOK_URL","http://127.0.0.1:8081/test"),("AO_NOTIFY_BATCH","30")])));
        st.db.lock().await.execute("INSERT INTO settings VALUES ('AO_ADMIN_POLICY',?1,1,'admin')",[mode]).unwrap();
        receive(&st,LOGIN).await;
        assert_eq!(queued(&st).await,1);
        receive(&st,LOGOUT).await;
        {
            let c=st.db.lock().await;
            let v=crate::filters::View::new(&c,&Default::default(),"/",crate::now());
            assert!(crate::web::overview(&c,&v).contains("Admini s AI: 1"));
        }
        for report in [r#"{"hostname":"PC","state":"stop"}"#,
            r#"{"hostname":"PC","state":"shutdown"}"#,
            r#"{"hostname":"PC","state":"start","local_admins":["LAB\\IT"]}"#,
            r#"{"hostname":"PC","sessions":[]}"#, LOGIN] {
            receive(&st,report).await;
        }
        let c=st.db.lock().await;
        for sql in [
            "SELECT COUNT(*) FROM findings WHERE code='user.local-admin' AND active=1",
            "SELECT COUNT(*) FROM finding_periods",
            "SELECT COUNT(*) FROM notification_events WHERE hostname='PC'",
        ] {
            assert_eq!(c.query_row(sql,[],|r|r.get::<_,i64>(0)).unwrap(),1,"{mode}: {sql}");
        }
    }
}

#[tokio::test]
async fn admin_group_exception_changes_once_while_logged_out() {
    let st=state(Some(configured(&[("AO_WEBHOOK_URL","http://127.0.0.1:8081/test")])));
    st.db.lock().await.execute_batch(r"INSERT INTO settings VALUES ('AO_ADMIN_POLICY','deny',1,'admin'),
        ('AO_ADMIN_EXCEPTIONS','LAB\IT',1,'admin')").unwrap();
    receive(&st,r#"{"hostname":"PC","local_admins":["LAB\\IT","LAB\\Ops"],
        "sessions":[{"user":"LAB\\Eva","local_admin":true,"admin_via":["LAB\\IT","LAB\\Ops"]}]}"#).await;
    receive(&st,r#"{"hostname":"PC","sessions":[]}"#).await;
    assert_eq!(queued(&st).await,0);
    for _ in 0..2 {
        receive(&st,r#"{"hostname":"PC","local_admins":["lab\\ops"]}"#).await;
    }
    assert_eq!(queued(&st).await,1);
    let config=st.notifications.get();
    let c=st.db.lock().await;
    c.execute(r"UPDATE settings SET value='LAB\Ops' WHERE key='AO_ADMIN_EXCEPTIONS'",[]).unwrap();
    crate::admin::refresh(&c,crate::now(),config.as_deref()).unwrap();
    assert_eq!(c.query_row("SELECT admin_violation FROM findings",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    c.execute("DELETE FROM settings WHERE key='AO_ADMIN_EXCEPTIONS'",[]).unwrap();
    for _ in 0..2 {
        crate::admin::refresh(&c,crate::now(),config.as_deref()).unwrap();
    }
    assert_eq!(c.query_row("SELECT COUNT(*) FROM notification_events",[],|r|r.get::<_,i64>(0)).unwrap(),2);
}

#[tokio::test]
async fn unresolved_sids_neither_revoke_nor_break_a_group_exception() {
    // The first scan after boot may send SIDs where names are not resolved yet.
    let st=state(Some(configured(&[("AO_WEBHOOK_URL","http://127.0.0.1:8081/test")])));
    st.db.lock().await.execute_batch(r"INSERT INTO settings VALUES ('AO_ADMIN_POLICY','deny',1,'admin'),
        ('AO_ADMIN_EXCEPTIONS','LAB\IT',1,'admin')").unwrap();
    for report in [
        r#"{"hostname":"PC","local_admins":["LAB\\IT"],
            "sessions":[{"user":"LAB\\Eva","local_admin":true,"admin_via":["LAB\\IT"]}]}"#,
        r#"{"hostname":"PC","state":"shutdown"}"#,
        r#"{"hostname":"PC","state":"start","local_admins":["S-1-5-21-1-2-3-1105"]}"#,
        r#"{"hostname":"PC","local_admins":["S-1-5-21-1-2-3-1105"],
            "sessions":[{"user":"LAB\\Eva","local_admin":true,"admin_via":["S-1-5-21-1-2-3-1105"]}]}"#,
        r#"{"hostname":"PC","local_admins":["LAB\\IT"],"sessions":[]}"#,
    ] {
        receive(&st,report).await;
        let c=st.db.lock().await;
        assert_eq!(c.query_row("SELECT COUNT(*) FROM findings WHERE code='user.local-admin' AND active=1
            AND admin_violation=0 AND severity=0",[],|r|r.get::<_,i64>(0)).unwrap(),1,"{report}");
    }
    let c=st.db.lock().await;
    assert_eq!(c.query_row("SELECT COUNT(*) FROM finding_periods",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(c.query_row("SELECT COUNT(*) FROM notification_events",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    drop(c);
    // A confirmed removal with resolved names still closes the finding.
    receive(&st,r#"{"hostname":"PC","local_admins":["LAB\\Ops"]}"#).await;
    assert_eq!(st.db.lock().await.query_row("SELECT SUM(active) FROM findings WHERE code='user.local-admin'",
        [],|r|r.get::<_,i64>(0)).unwrap(),0);
}

#[tokio::test]
async fn switching_the_policy_to_deny_batches_instead_of_one_message_per_station() {
    let st=state(Some(configured(&[("AO_WEBHOOK_URL","http://127.0.0.1:8081/test"),("AO_NOTIFY_BATCH","300")])));
    st.db.lock().await.execute("INSERT INTO settings VALUES ('AO_ADMIN_POLICY','allow',1,'admin')",[]).unwrap();
    for report in [
        r#"{"hostname":"PC1","local_admins":["LAB\\Eva"],"sessions":[{"user":"LAB\\Eva","local_admin":true}]}"#,
        r#"{"hostname":"PC2","local_admins":["LAB\\Jan"],"sessions":[{"user":"LAB\\Jan","local_admin":true}]}"#,
        r#"{"hostname":"PC3","local_admins":["LAB\\Ida"],"sessions":[{"user":"LAB\\Ida","local_admin":true}]}"#,
    ] {
        receive(&st,report).await;
    }
    assert_eq!(queued(&st).await,0);
    let config=st.notifications.get();
    let c=st.db.lock().await;
    c.execute("UPDATE settings SET value='deny' WHERE key='AO_ADMIN_POLICY'",[]).unwrap();
    crate::admin::refresh(&c,crate::now(),config.as_deref()).unwrap();
    assert_eq!(c.query_row("SELECT COUNT(*) FROM findings WHERE admin_violation=1",[],|r|r.get::<_,i64>(0)).unwrap(),3);
    // One batched message for all three stations, nothing urgent.
    assert_eq!(c.query_row("SELECT COUNT(*) FROM webhook_queue",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(c.query_row("SELECT COUNT(*) FROM webhook_queue WHERE urgent=1",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert_eq!(c.query_row("SELECT COUNT(*) FROM notification_events",[],|r|r.get::<_,i64>(0)).unwrap(),3);
    // A repeated reassessment adds nothing.
    crate::admin::refresh(&c,crate::now(),config.as_deref()).unwrap();
    assert_eq!(c.query_row("SELECT COUNT(*) FROM notification_events",[],|r|r.get::<_,i64>(0)).unwrap(),3);
}

#[tokio::test]
async fn forbidden_admin_overtakes_open_batch_once() {
    let (url,mut messages)=receiver(false).await;
    let st=state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_BATCH","30")])));
    receive(&st,INPUT).await;
    st.db.lock().await.execute_batch("INSERT INTO settings VALUES ('AO_ADMIN_POLICY','deny',1,'admin')").unwrap();
    for _ in 0..2 {
        receive(&st,r#"{"hostname":"PC","sessions":[{"user":"LAB\\Eva","local_admin":true}]}"#).await;
    }
    assert_eq!(queued(&st).await,2);
    assert!(dispatch_at(&st,0,3,crate::now()*1000).await.unwrap());
    let body=messages.recv().await.unwrap();
    assert_eq!(body["risks"][0]["code"],"user.local-admin");
    assert_eq!(body["risks"][0]["title"],crate::admin::VIOLATION);
    assert_eq!(queued(&st).await,1);
}

#[tokio::test]
async fn retry_resumes_after_last_confirmed_part() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (send,mut messages) = mpsc::channel(10);
    let count = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route("/bot123:secret-token/sendMessage",post(move |Json(body): Json<Value>| {
        let tx = send.clone();
        let n = count.fetch_add(1,Ordering::Relaxed);
        async move {
            tx.send(body).await.unwrap();
            Json(json!({"ok":n != 1}))
        }
    }));
    let st = state(Some(all_channels(&serve_local(app).await,"users")));
    let users = (0..50).map(|i| format!("name{i:03}{}", "x".repeat(90))).collect();
    let alert = Alert { counts: [0,0,0,50], users, include_host:true, ..Default::default() };
    alert.enqueue(&*st.db.lock().await,st.notifications.get().as_deref().unwrap(),"LAB",crate::now()).unwrap();
    let start = (crate::now()+60)*1000;
    assert!(dispatch_at(&st,0,3,start).await.unwrap());
    let first = messages.try_recv().unwrap();
    assert!(!dispatch_at(&st,0,3,start+2999).await.unwrap());
    assert!(dispatch_at(&st,0,3,start+3000).await.unwrap());
    let failed = messages.try_recv().unwrap();
    assert_ne!(first,failed);
    assert!(!dispatch_at(&st,0,3,start+7999).await.unwrap());
    assert!(dispatch_at(&st,0,3,start+8000).await.unwrap());
    assert_eq!(messages.try_recv().unwrap(),failed);
    assert!(messages.try_recv().is_err());
    assert_eq!(queued(&st).await,4);
}

const T0: i64 = 1_800_000_000;

fn report(host: &str) -> proto::Report {
    let mut r: proto::Report = serde_json::from_str(INPUT).unwrap();
    r.hostname = host.to_owned();
    r.findings[0].code = "claude.bypass-permissions".into();
    r.findings[1].code = "codex.network".into();
    r
}

async fn insert(st: &crate::Shared, r: &proto::Report, at: i64) {
    db::ingest_with_notifications(&mut *st.db.lock().await,r,"127.0.0.1",at,false,
        st.notifications.get().as_deref()).unwrap();
}

async fn attempt(st: &crate::Shared, at: i64) -> bool {
    dispatch_at(st,0,3,at*1000).await.unwrap()
}

#[tokio::test]
async fn zero_delay_stop_joins_findings_only_once_and_shutdown_is_silent() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_STOP_DELAY","0")])));
    receive(&st,INPUT).await;
    receive(&st,r#"{"hostname":"OFF","state":"shutdown"}"#).await;
    for _ in 0..2 {
        receive(&st,r#"{"hostname":"lab","state":"stop"}"#).await;
    }
    assert_eq!(queued(&st).await,1);
    assert!(attempt(&st,crate::now()+61).await);
    let body = messages.try_recv().unwrap();
    assert_eq!(body["hostname"],"LAB");
    assert_eq!(body["total"],2);
    assert_eq!(body["counts"]["high"],2);
    assert!(body.to_string().contains("Agent zastaven bez vypnutí počítače"));
    assert_eq!(queued(&st).await,0);
}

#[tokio::test]
async fn quick_restart_cancels_stop_without_hiding_the_transition() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_BATCH","0")])));
    for (i,next) in ["start","resume","","shutdown"].into_iter().enumerate() {
        let mut r = proto::Report { hostname:format!("LAB{i}"),state:"stop".into(),..Default::default() };
        insert(&st,&r,T0).await;
        {
            let c = st.db.lock().await;
            let mut view = crate::filters::View::new(&c,&Default::default(),"/host",T0);
            view.host = r.hostname.clone();
            assert_eq!(view.station_status(&c).unwrap().0,"stop");
            let html = crate::web::host(&c,&view).unwrap();
            assert!(html.contains("Agent zastaven"));
        }
        r.state = next.into();
        insert(&st,&r,T0+60).await;
    }
    assert_eq!(queued(&st).await,0);
    assert!(!attempt(&st,T0+601).await);
    assert!(messages.try_recv().is_err());
    let c = st.db.lock().await;
    assert_eq!(c.query_row("SELECT COUNT(*) FROM station_events WHERE state='stop' AND at=?1",
        [T0],|r| r.get::<_,i64>(0)).unwrap(),4);
    assert_eq!(c.query_row("SELECT COUNT(*) FROM pending_stops",[],|r| r.get::<_,i64>(0)).unwrap(),0);
}

#[tokio::test]
async fn fleet_update_only_alerts_for_the_station_that_stays_stopped() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url)])));
    for (count,signal,at) in [(300,"stop",T0),(299,"start",T0+60)] {
        for i in 1..=count {
            let r = proto::Report {hostname:format!("LAB{i}"),state:signal.into(),..Default::default()};
            insert(&st,&r,at).await;
        }
    }
    assert!(!attempt(&st,T0+599).await);
    assert!(!attempt(&st,T0+600).await);
    assert!(attempt(&st,T0+660).await);
    let body = messages.try_recv().unwrap();
    assert_eq!(body["hostname"],"LAB300");
    assert_eq!(body["total"],1);
    assert_eq!(body["risks"][0]["code"],"station.stop");
    assert_eq!(queued(&st).await,0);
}

#[tokio::test]
async fn pending_stop_survives_restart_and_fires_once_at_the_original_deadline() {
    let (url,mut messages) = receiver(false).await;
    let path = std::env::temp_dir().join(format!("ao-stop-{}-{}.db",std::process::id(),crate::now()));
    let config = configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_BATCH","0")]);
    let stopped = proto::Report {hostname:"LAB".into(),state:"stop".into(),..Default::default()};
    {
        let mut c = Connection::open(&path).unwrap();
        for sql in &db::MIGRATIONS[..17] { c.execute_batch(sql).unwrap(); }
        c.execute_batch("PRAGMA user_version=17;
            INSERT INTO hosts(hostname,first_seen,last_seen,state) VALUES ('OLD',1,2,'stop')").unwrap();
        db::migrate(&mut c).unwrap();
        db::ingest_with_notifications(&mut c,&stopped,"127.0.0.1",T0,false,Some(&config)).unwrap();
    }
    for restart in 0..2 {
        let st = state_at(path.to_str().unwrap(), Some(config.clone()));
        if restart == 0 {
            assert_eq!(queued(&st).await,0);
            assert!(!attempt(&st,T0+599).await);
            assert!(attempt(&st,T0+600).await);
            let body = messages.try_recv().unwrap();
            assert_eq!(body["hostname"],"LAB");
            assert_eq!(body["risks"][0]["code"],"station.stop");
            assert_eq!(body["counts"]["high"],1);
        } else {
            assert!(!attempt(&st,T0+1200).await);
            assert!(messages.try_recv().is_err());
        }
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn custom_stop_delay_does_not_block_findings_or_extend_on_retry() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_STOP_DELAY","120"),
        ("AO_NOTIFY_BATCH","30")])));
    let stop = proto::Report {hostname:"LAB".into(),state:"stop".into(),..Default::default()};
    insert(&st,&stop,T0).await;
    insert(&st,&report("OTHER"),T0+1).await;
    assert!(attempt(&st,T0+31).await);
    assert_eq!(messages.try_recv().unwrap()["hostname"],"OTHER");
    insert(&st,&stop,T0+60).await;
    assert!(!attempt(&st,T0+119).await);
    assert_eq!(queued(&st).await,0);
    // The restart arrives after the grace period but before the next worker poll.
    insert(&st,&proto::Report {hostname:"LAB".into(),state:"start".into(),..Default::default()},T0+121).await;
    assert_eq!(queued(&st).await,1);
    insert(&st,&report("NEXT"),T0+122).await;
    assert!(!attempt(&st,T0+150).await);
    assert!(attempt(&st,T0+151).await);
    let body = messages.try_recv().unwrap();
    assert_eq!(body["total"],2);
    assert_eq!(body["station_count"],2);
    assert!(body.to_string().contains("station.stop"));
    assert!(!attempt(&st,T0+900).await);
}

#[tokio::test]
async fn offline_alert_is_optional_filtered_batched_and_once_per_gap() {
    let (url,mut messages) = receiver(false).await;
    let defaults = configured(&[("AO_WEBHOOK_URL",&url)]);
    let high = configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_OFFLINE_HOURS","1")]);
    let config = configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_OFFLINE_HOURS","1"),
        ("AO_WEBHOOK_MIN","medium"),("AO_NOTIFY_DETAIL","counts")]);
    let st = state(Some(config.clone()));
    let limit = T0+2100+3600;
    let check = |c: &mut Connection,at,cfg| crate::availability::check(c,at,Some(cfg)).unwrap();
    {
        let mut c = st.db.lock().await;
        for host in ["LAB","LAB2"] {
            db::ingest(&mut c,&proto::Report {hostname:host.into(),..Default::default()},"127.0.0.1",T0).unwrap();
        }
        check(&mut c,limit,&config);
        check(&mut c,limit+1,&defaults);
        check(&mut c,limit+2,&high);
    }
    assert_eq!(queued(&st).await,0);
    {
        let mut c = st.db.lock().await;
        check(&mut c,limit+3,&config);
        check(&mut c,limit+4,&config);
    }
    assert_eq!(queued(&st).await,1);
    assert!(!attempt(&st,limit+62).await);
    assert!(attempt(&st,limit+63).await);
    let body = messages.try_recv().unwrap();
    assert_eq!(body["station_count"],2);
    assert_eq!(body["counts"]["medium"],2);
    assert_eq!(body["risks"][0]["code"],"station.missing");
    assert!(!body.to_string().contains("LAB"));
    assert!(body["url"].as_str().unwrap().ends_with("/hosts"));
    {
        let mut c = st.db.lock().await;
        check(&mut c,limit+100,&config);
        db::ingest(&mut c,&serde_json::from_str(EMPTY).unwrap(),"127.0.0.1",limit+101).unwrap();
        check(&mut c,limit+101+5701,&config);
    }
    assert_eq!(queued(&st).await,1);
    assert!(attempt(&st,limit+6000).await);
    assert_eq!(messages.try_recv().unwrap()["total"],1);
}

#[tokio::test]
async fn thirty_stations_share_one_fixed_window_with_distinct_risk_counts() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_SLACK_WEBHOOK_URL",&url),("AO_WEBHOOK_MIN","medium")])));
    for n in 0..30 {
        let mut r = report(&format!("LAB{n}"));
        if n>=7 { r.findings.remove(1); }
        if n==0 {
            let mut other = r.findings[0].clone();
            other.user = Some("Bob".into());
            r.findings.push(other);
        }
        insert(&st,&r,T0+n*2).await;
    }
    assert_eq!(queued(&st).await,1);
    assert!(!attempt(&st,T0+59).await);
    assert!(attempt(&st,T0+60).await);
    assert_eq!(queued(&st).await,0);
    let data = messages.try_recv().unwrap();
    let text = data["text"].as_str().unwrap();
    assert!(text.contains("Počet stanic 30") && text.contains("Celkem 38"));
    assert!(text.contains("Vysoká 31 · střední 7"));
    let first = text.find("Vysoká · Claude Code bez potvrzování · stanic 30").unwrap();
    let second = text.find("Střední · Codex: sandbox má přístup do sítě · stanic 7").unwrap();
    assert!(first < second);
    assert!(text.contains("LAB9 a dalších 20") && !text.contains("LAB10"));
    assert!(!text.contains("Amy") && !text.contains("private") && !text.contains("secret"));
    assert!(!attempt(&st,T0+180).await && messages.try_recv().is_err());
}

#[tokio::test]
async fn counts_preserve_catalog_names_severity_and_unknown_codes_across_restart() {
    let (url,mut messages) = receiver(false).await;
    let config = configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_DETAIL","counts"),("AO_NOTIFY_BATCH","30")]);
    let path = std::env::temp_dir().join(format!("ao-window-{}-{}.db",std::process::id(),crate::now()));
    {
        let mut c = db::open(path.to_str().unwrap()).unwrap();
        db::ingest_with_notifications(&mut c,&report("PRIVATE-HOST"),"127.0.0.1",T0,false,Some(&config)).unwrap();
    }
    {
        let mut cfg = config;
        cfg.batch = 90;
        let st = state_at(path.to_str().unwrap(), Some(cfg));
        insert(&st,&serde_json::from_str(INPUT).unwrap(),T0+29).await;
        assert_eq!(queued(&st).await,1);
        assert!(!attempt(&st,T0+29).await);
        insert(&st,&report("NEXT"),T0+30).await;
        assert_eq!(queued(&st).await,2);
        assert!(attempt(&st,T0+30).await);
        let data = messages.try_recv().unwrap();
        assert_eq!(data["station_count"],2);
        assert_eq!(data["risks"][0]["title"],"Claude Code bez potvrzování");
        assert_eq!(data["risks"][0]["severity"],"high");
        assert_eq!(data["risks"][1]["title"],"x");
        assert_eq!(data["counts"]["high"],2);
        for name in ["LAB","PRIVATE-HOST","Amy","private","secret","hostname","\"hosts\"","users"] {
            assert!(!data.to_string().contains(name),"{name}");
        }
        assert!(!attempt(&st,T0+119).await);
        assert!(attempt(&st,T0+120).await);
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn only_permanent_errors_count_towards_three_and_release_the_channel() {
    let codes = Arc::new(std::sync::Mutex::new([400,408,429,400,403,204].into_iter()));
    let app = Router::new().route("/hook",post(move |_: Json<Value>| {
        let code = codes.lock().unwrap().next().unwrap();
        async move { StatusCode::from_u16(code).unwrap() }
    }));
    let url = format!("{}/hook", serve_local(app).await);
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_BATCH","0")])));
    insert(&st,&report("FIRST"),T0).await;
    insert(&st,&report("SECOND"),T0+1).await;
    for offset in [0,5,35,155] {
        assert!(attempt(&st,T0+offset).await);
        assert_eq!(queued(&st).await,2);
    }
    assert!(attempt(&st,T0+755).await);
    assert_eq!(queued(&st).await,1);
    assert!(attempt(&st,T0+756).await);
    assert_eq!(queued(&st).await,0);
    let c = st.db.lock().await;
    assert_eq!(c.query_row("SELECT dropped FROM notification_status",[],|r| r.get::<_,i64>(0)).unwrap(),1);
    let html = super::page::render(&c,st.notifications.get().as_deref(),false,true).unwrap();
    assert!(html.contains("HTTP 403"));
}

#[tokio::test]
async fn two_minute_outage_preserves_fifo_and_rate_limit() {
    use std::sync::atomic::{AtomicBool,Ordering};
    let online = Arc::new(AtomicBool::new(false));
    let ready = online.clone();
    let (tx,mut rx) = mpsc::channel(10);
    let app = Router::new().route("/hook",post(move |Json(body):Json<Value>| {
        let tx = tx.clone();
        let ok = ready.load(Ordering::SeqCst);
        async move {
            tx.send(body["hostname"].clone()).await.unwrap();
            if ok { StatusCode::NO_CONTENT } else { StatusCode::SERVICE_UNAVAILABLE }
        }
    }));
    let url = format!("{}/hook", serve_local(app).await);
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_BATCH","0")])));
    insert(&st,&report("FIRST"),T0).await;
    insert(&st,&report("SECOND"),T0+1).await;
    for offset in [0,5,35] {
        assert!(attempt(&st,T0+offset).await);
        assert_eq!(rx.try_recv().unwrap(),"FIRST");
        assert!(!attempt(&st,T0+offset+4).await);
    }
    assert_eq!(queued(&st).await,2);
    online.store(true,Ordering::SeqCst);
    assert!(!attempt(&st,T0+120).await);
    assert!(attempt(&st,T0+155).await);
    assert_eq!(rx.try_recv().unwrap(),"FIRST");
    assert!(!dispatch_at(&st,0,3,(T0+155)*1000+999).await.unwrap());
    assert!(attempt(&st,T0+156).await);
    assert_eq!(rx.try_recv().unwrap(),"SECOND");
    assert_eq!(queued(&st).await,0);
}

#[tokio::test]
async fn retry_after_header_and_telegram_parameter_delay_the_whole_channel() {
    let app = Router::new()
        .route("/hook",post(|_: Json<Value>| async { (StatusCode::TOO_MANY_REQUESTS,[("retry-after","41")]) }))
        .route("/bot123:secret-token/sendMessage",post(|_: Json<Value>| async {
            (StatusCode::TOO_MANY_REQUESTS,Json(json!({"ok":false,"parameters":{"retry_after":73}})))
        }));
    let st = state(Some(all_channels(&serve_local(app).await,"hosts")));
    insert(&st,&report("LAB"),T0).await;
    for (index,delay) in [(0,73),(1,41)] {
        let due = T0+60;
        assert!(dispatch_at(&st,index,3,due*1000).await.unwrap());
        let values = st.db.lock().await.query_row("SELECT due, next_send_ms, error FROM webhook_queue
            JOIN notification_status USING(channel) WHERE channel=?1",
            [st.notifications.get().as_deref().unwrap().destinations[index].channel.name()],
            |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?))).unwrap();
        assert_eq!(values,(due+delay,(due+delay)*1000,"HTTP 429".into()),"index {index}");
        assert!(!dispatch_at(&st,index,3,(due+delay)*1000-1).await.unwrap());
        assert!(dispatch_at(&st,index,3,(due+delay)*1000).await.unwrap());
    }
}

#[tokio::test]
async fn expired_messages_are_counted_once_even_when_backoff_has_not_finished() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url)])));
    insert(&st,&report("OLD"),T0).await;
    insert(&st,&report("NEW"),T0+100).await;
    st.db.lock().await.execute("UPDATE webhook_queue SET due=?1 WHERE created_at=?2",[T0+90000,T0]).unwrap();
    assert!(!attempt(&st,T0+86399).await);
    assert!(attempt(&st,T0+86400).await);
    assert!(messages.try_recv().is_err());
    assert_eq!(queued(&st).await,1);
    assert!(attempt(&st,T0+86400).await);
    assert_eq!(messages.try_recv().unwrap()["hostname"],"NEW");
    let c = st.db.lock().await;
    expire(&c,T0+90000).unwrap();
    assert_eq!(c.query_row("SELECT dropped FROM notification_status WHERE channel='JSON'",[],|r| r.get::<_,i64>(0)).unwrap(),1);
    let html = super::page::render(&c,st.notifications.get().as_deref(),false,true).unwrap();
    assert!(html.contains("Zahozeno") && html.contains("class=\"num\">1</td>"));
    assert_eq!(c.query_row("SELECT COUNT(*) FROM notification_events",[],|r| r.get::<_,i64>(0)).unwrap(),0);
}

#[test]
fn version_nine_preserves_existing_retries_and_uses_original_time_for_expiry() {
    let mut c = crate::test_support::schema(9);
    c.execute_batch(r#"INSERT INTO webhook_queue(hostname,payload,due,channel,attempts) VALUES
        ('LAB','{"type":"findings","at":100,"total":1,"counts":{"high":1,"low":0,"medium":0,"info":0}}',135,'JSON',2);
        INSERT INTO notification_status(channel,delivered_at) VALUES ('JSON',90)"#).unwrap();
    db::migrate(&mut c).unwrap();
    expire(&c,100+86399).unwrap();
    let (json,attempts,due): (String,i64,i64) = c.query_row("SELECT payload,attempts,due FROM webhook_queue",[],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert!(serde_json::from_str::<Message>(&json).is_ok());
    assert_eq!((attempts,due),(2,135));
    expire(&c,100+86400).unwrap();
    let status: (i64,i64) = c.query_row("SELECT delivered_at,dropped FROM notification_status WHERE channel='JSON'",[],
        |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(status,(90,1));
}

#[tokio::test]
async fn deleted_host_is_removed_without_losing_other_stations_in_window() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(config(&url,"json","")));
    insert(&st,&report("LAB01"),T0).await;
    insert(&st,&report("LAB02"),T0+1).await;
    db::delete_host(&mut *st.db.lock().await,"LAB01").unwrap();
    assert!(attempt(&st,T0+60).await);
    let data = messages.try_recv().unwrap();
    assert_eq!(data["hostname"],"LAB02");
    assert_eq!(data["station_count"],1);
    assert_eq!(data["total"],2);
    assert_eq!(data["risks"][0]["stations"],1);
    assert_eq!(data["risks"][0]["title"],"Claude Code bez potvrzování");
    assert!(!data.to_string().contains("LAB01"));
}

#[test]
fn station_list_with_long_names_and_link_keeps_each_part_within_limits() {
    let events = (0..10).map(|i| {
        let mut alert = Alert { counts: [0,0,0,1], include_host:true, ..Default::default() };
        alert.risks.insert(("<".repeat(128),proto::Severity::High));
        alert.users.insert("&".repeat(128));
        (format!("{}{}", "X".repeat(62),i),serde_json::to_string(&alert).unwrap())
    }).collect::<Vec<_>>();
    for (index,key,limit,length) in [(0,"text",4095,2999),(2,"content",2000,1399)] {
        let mut config = all_channels("http://127.0.0.1","users");
        config.dashboard = format!("http://127.0.0.1/{}","a".repeat(length-17));
        let parts = Message::batch(T0,events.clone()).unwrap().render(&config,&config.destinations[index]);
        assert!(parts.iter().any(|part| part[key].as_str().unwrap().contains(&config.dashboard)));
        for part in parts {
            let text = part[key].as_str().unwrap();
            assert!(text.contains("Vysoká") && text.encode_utf16().count()<=limit);
        }
    }
}
