use super::*;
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
    Config::parse("127.0.0.1:8080", |key,default|
        vars.iter().find(|(k,_)| *k == key).map(|(_,v)| *v).unwrap_or(default).into())
}

fn configured(vars: &[(&str,&str)]) -> Config {
    parse(vars).unwrap().unwrap()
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
    dispatch_to(st,0,seconds)
}

fn dispatch_to(st: &crate::Shared, index: usize, seconds: u64) -> tokio::task::JoinHandle<bool> {
    let db = st.db.clone();
    let config = st.notifications.clone().unwrap();
    tokio::task::spawn_blocking(move ||
        deliver(&db,&config,&config.destinations[index],&client(Duration::from_secs(seconds)),crate::now(),
            |line| assert!(!line.contains("secret") && !line.contains("http://"))).unwrap())
}

#[tokio::test]
async fn no_webhook_without_url_and_invalid_settings_are_rejected() {
    let st = state(parse(&[("AO_DAILY_DIGEST","08:00")]).unwrap());
    receive(&st,INPUT).await;
    assert_eq!(queued(&st).await,0);
    let url = "http://127.0.0.1/";
    for pair in [("AO_NOTIFY_DETAIL","other"),("AO_WEBHOOK_MIN","bad"),("AO_DAILY_DIGEST","25:30")] {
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
    for attempt in 1..=2 {
        let changed = st.db.lock().await.execute("UPDATE webhook_queue SET due=0 WHERE attempts=?1",[attempt]).unwrap();
        assert_eq!(changed,1);
        assert!(dispatch_to(&st,1,1).await.unwrap());
    }
    assert_eq!(queued(&st).await,0);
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

#[test]
fn version_eight_keeps_legacy_payloads_separate_from_channel_queues() {
    let mut c = Connection::open_in_memory().unwrap();
    for sql in &db::MIGRATIONS[..8] { c.execute_batch(sql).unwrap(); }
    c.execute_batch("PRAGMA user_version=8;
        INSERT INTO webhook_queue(hostname,payload,due,attempts) VALUES('OLD','sensitive',123,2)").unwrap();
    assert_eq!(db::migrate(&mut c).unwrap(),9);
    let config = configured(&[("AO_SLACK_WEBHOOK_URL","http://127.0.0.1/hook"),
        ("AO_DISCORD_WEBHOOK_URL","http://127.0.0.1/other")]);
    let report = serde_json::from_str(INPUT).unwrap();
    db::ingest_with_notifications(&mut c,&report,"127.0.0.1",200,Some(&config)).unwrap();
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
        db::ingest_with_notifications(&mut c,&report,"127.0.0.1",200,Some(&config)).unwrap();
        let body: String = c.query_row("SELECT payload FROM webhook_queue LIMIT 1",[],|r| r.get(0)).unwrap();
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = all_channels(&format!("http://{}",listener.local_addr().unwrap()),"users");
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
    tokio::spawn(async move { axum::serve(listener,app).await.unwrap() });
    let st = state(Some(config));
    receive(&st,r#"{"hostname":"lab","findings":[{"code":"x","user":"A<&>","severity":"high"}]}"#).await;
    assert_eq!(queued(&st).await,5);
    for i in 0..5 {
        assert!(dispatch_to(&st,i,3).await.unwrap());
        let data = timeout(Duration::from_secs(3),messages.recv()).await.unwrap().unwrap();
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
        let msg = Message::Findings { at:1,hostname:Some("LAB".into()),total:users.len(),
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
    let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = all_channels(&format!("http://{}",sink.local_addr().unwrap()),"hosts");
    let (url,mut messages) = receiver(false).await;
    config.destinations[4].url = url;
    let app = Router::new().fallback(|| async { (StatusCode::BAD_REQUEST,"token=secret-in-body") });
    tokio::spawn(async move { axum::serve(sink,app).await.unwrap() });

    let st = state(Some(config));
    let dashboard = crate::dashboard(st.clone()).with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/notifications",listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener,dashboard).await.unwrap() });
    let target = base.clone();
    tokio::task::spawn_blocking(move || {
        let client = client(Duration::from_secs(3));
        let url = &format!("{target}/test");
        assert!(matches!(client.post(url).call(), Err(ureq::Error::Status(401,_))));
        let auth = "Basic YWRtaW46dGVzdA==";
        assert!(matches!(client.post(url).set("Authorization",auth).set("sec-fetch-site","cross-site").call(),
            Err(ureq::Error::Status(403,_))));
        let page = client.get(&target).set("Authorization",auth).call().unwrap().into_string().unwrap();
        assert!(page.contains("Odeslat zkušební zprávu") && page.contains("Počty a stanice"));
        let response = client.post(url).set("Authorization",auth).call().unwrap();
        assert_eq!(response.status(),303);
    }).await.unwrap();
    assert_eq!(queued(&st).await,5);
    for i in 0..5 { assert!(dispatch_to(&st,i,3).await.unwrap()); }
    let test = timeout(Duration::from_secs(3),messages.recv()).await.unwrap().unwrap();
    assert_eq!(test["type"],"test");
    assert_eq!(queued(&st).await,4);
    let html = tokio::task::spawn_blocking(move ||
        client(Duration::from_secs(3)).get(&base).set("Authorization","Basic YWRtaW46dGVzdA==")
            .call().unwrap().into_string().unwrap()).await.unwrap();
    assert!(html.contains("bot…:***") && html.contains("HTTP 400") && html.contains("Poslední doručení"));
    for secret in ["secret","-412345678","/hook","127.0.0.1","sendMessage"] {
        assert!(!html.contains(secret));
    }
}

#[tokio::test]
async fn retry_resumes_after_last_confirmed_part() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = all_channels(&format!("http://{}",listener.local_addr().unwrap()),"users");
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
    tokio::spawn(async move { axum::serve(listener,app).await.unwrap() });
    let st = state(Some(config));
    let users = (0..50).map(|i| format!("name{i:03}{}", "x".repeat(90))).collect();
    let alert = Alert { counts: [0,0,0,50], users };
    alert.enqueue(&*st.db.lock().await,st.notifications.as_ref().unwrap(),"LAB",crate::now()).unwrap();
    assert!(dispatch_to(&st,0,3).await.unwrap());
    let first = messages.try_recv().unwrap();
    let failed = messages.try_recv().unwrap();
    assert_ne!(first,failed);
    assert_eq!(st.db.lock().await.execute(
        "UPDATE webhook_queue SET due=0 WHERE channel='Telegram' AND attempts=1 AND part=1",[]).unwrap(),1);
    assert!(dispatch_to(&st,0,3).await.unwrap());
    assert_eq!(messages.try_recv().unwrap(),failed);
    assert!(messages.try_recv().is_err());
    assert_eq!(queued(&st).await,4);
}
