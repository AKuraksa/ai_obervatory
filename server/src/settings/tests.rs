//! Settings page tests: 127.0.0.1, synthetic LDAPS and webhook receivers,
//! invented names and secrets only.
use super::*;
use crate::auth::fake;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::sync::{atomic::Ordering, Arc};
use std::time::Duration;

struct Client {
    base: String,
    agent: ureq::Agent,
    st: Shared,
}

struct Reply {
    status: u16,
    body: String,
    location: Option<String>,
    cookie: Option<String>,
}

fn admin() -> String {
    format!("Basic {}", STANDARD.encode("admin:test"))
}

impl Client {
    fn send(&self, method: &str, path: &str, auth: Option<&str>, cookie: &str, body: Option<&str>) -> Reply {
        let mut req = self.agent.request(method, &format!("{}{path}", self.base)).set("Cookie", cookie);
        if let Some(a) = auth {
            req = req.set("Authorization", a);
        }
        let result = match body {
            Some(b) => req
                .set("Origin", &self.base)
                .set("Content-Type", "application/x-www-form-urlencoded")
                .send_string(b),
            None => req.call(),
        };
        let resp = match result {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("request failed: {e}"),
        };
        let status = resp.status();
        let location = resp.header("Location").map(String::from);
        let cookie = resp.header("Set-Cookie").map(|c| c.split(';').next().unwrap().to_string());
        Reply { status, location, cookie, body: resp.into_string().unwrap_or_default() }
    }

    fn page(&self, tab: &str) -> String {
        let r = self.send("GET", &format!("/settings?tab={tab}"), Some(&admin()), "", None);
        assert_eq!(r.status, 200);
        r.body
    }

    fn submit(&self, pairs: &[(&str, &str)]) -> Reply {
        self.send("POST", "/settings", Some(&admin()), "", Some(&encode(pairs)))
    }

    fn login(&self, user: &str, password: &str) -> Reply {
        self.send("POST", "/login", None, "", Some(&encode(&[("username", user), ("password", password)])))
    }

    fn sql<T: rusqlite::types::FromSql>(&self, query: &str) -> T {
        self.st.db.blocking_lock().query_row(query, [], |r| r.get(0)).unwrap()
    }

    fn audit(&self) -> String {
        self.sql("SELECT coalesce(group_concat(action || ' ' || target, '\n'),'') FROM audit_log WHERE action<>'login.basic'")
    }

    fn block_on<T>(&self, f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Handle::current().block_on(f)
    }
}

fn encode(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", crate::web::enc(k), crate::web::enc(v))).collect::<Vec<_>>().join("&")
}

fn state(env: &[(&str, &str)]) -> Shared {
    let (db, reader) = crate::connections(":memory:").unwrap();
    let auth = crate::auth::Config::scripts(&db);
    Arc::new(crate::AppState {
        require_station_key: false,
        tls_pin: None,
        notifications: Default::default(),
        db,
        reader,
        token: "t".repeat(16),
        auth,
        settings: Live::testing(env),
        agent_dir: Default::default(),
    })
}

async fn with_state(st: Shared, test: impl FnOnce(Client) + Send + 'static) {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", socket.local_addr().unwrap());
    let app = crate::routes(st.clone(), false, true).into_make_service_with_connect_info::<std::net::SocketAddr>();
    let task = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(15)).build();
    tokio::task::spawn_blocking(move || test(Client { base, agent, st })).await.unwrap();
    task.abort();
}

async fn with_server(env: &[(&str, &str)], test: impl FnOnce(Client) + Send + 'static) {
    with_state(state(env), test).await;
}

fn ad_form<'a>(fake: &'a fake::Fake, service: bool, action: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut form = vec![
        ("group", "ad"),
        ("action", action),
        ("AO_LDAP_ENABLED", "1"),
        ("AO_LDAP_URL", fake.url.as_str()),
        ("AO_LDAP_DOMAIN", "LAB,demo.test"),
        ("AO_LDAP_BASE_DN", fake::BASE),
        ("AO_LDAP_ADMIN_GROUP", fake::ADMINS),
        ("AO_LDAP_READER_GROUP", fake::READERS),
        ("AO_LDAP_PIN", fake.pin.as_str()),
    ];
    if service {
        form.push(("AO_LDAP_BIND_DN", fake::SERVICE));
        form.push(("AO_LDAP_BIND_PASSWORD", fake::SERVICE_PASSWORD));
    }
    form
}

async fn receiver() -> (String, tokio::sync::mpsc::Receiver<serde_json::Value>) {
    use axum::{routing::post, Json, Router};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let (send, recv) = tokio::sync::mpsc::channel(10);
    let app = Router::new().route(
        "/hook",
        post(move |Json(body): Json<serde_json::Value>| {
            let tx = send.clone();
            async move {
                tx.send(body).await.unwrap();
                StatusCode::OK
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, recv)
}

#[tokio::test]
async fn web_upload_settings_apply_to_existing_data_and_do_not_reset_retention() {
    with_server(&[], |client| {
        let report:proto::Report=serde_json::from_str(r#"{"hostname":"WEB","web_use":[
            {"domain":"demo.test","service":"Demo","browser":"Edge","user":"Eva","bytes_sent":15000000}]}"#).unwrap();
        crate::db::ingest(&mut client.st.db.blocking_lock(),&report,"127.0.0.1",now()).unwrap();
        assert!(client.page("data").contains("AO_WEB_UPLOAD_MB"));
        assert_eq!(client.submit(&[("group","data"),("AO_RETENTION_DAYS","30")]).status,303);
        let page=|path|client.send("GET",path,Some(&admin()),"",None);
        assert!(!page("/web").body.contains("class=\"b high\">Velké odeslání"));
        assert_eq!(client.submit(&[("group","web_upload"),("AO_WEB_UPLOAD_MB","0")]).status,400);
        assert_eq!(client.submit(&[("group","web_upload"),("AO_WEB_UPLOAD_MB","15"),("AO_NOTIFY_WEB_UPLOAD","1")]).status,303);
        assert!(page("/web").body.contains("class=\"b high\">Velké odeslání"));
        assert!(page("/user?name=Eva").body.contains("demo.test"));
        assert!(page("/export/web_use.csv").body.contains("15000000"));
        assert!(client.audit().contains("AO_WEB_UPLOAD_MB"));
        assert_eq!(client.st.settings.retention(),30);
    }).await;
}

#[tokio::test]
async fn admin_policy_refreshes_existing_rows_and_preserves_decisions() {
    with_server(&[], |client| {
        assert!(client.page("admin").contains("Admin práva"));
        let mut report: proto::Report = serde_json::from_str(r#"{"hostname":"LAB",
            "local_admins":["FIRMA\\IT","FIRMA\\Správci"],
            "sessions":[{"user":"FIRMA\\Eva","local_admin":true,"admin_via":["FIRMA\\IT","FIRMA\\Správci"]}],
            "findings":[{"code":"user.local-admin","severity":"info"},{"code":"agent.elevated","severity":"high"},
                {"code":"uac.disabled","severity":"high"},{"code":"uac.no-prompt","severity":"high"},
                {"code":"user.domain-admin-logon","severity":"high"}]}"#).unwrap();
        let ingest = |report:&proto::Report| {
            crate::db::ingest(&mut client.st.db.blocking_lock(),report,"127.0.0.1",now()).unwrap();
        };
        ingest(&report);
        let id:i64=client.sql("SELECT id FROM finding_states WHERE code='user.local-admin'");
        let level=||client.sql::<i64>("SELECT severity FROM findings WHERE code='user.local-admin'");
        assert_eq!(level(),3);
        assert!(crate::db::change_finding(&client.st.db.blocking_lock(),id,"accepted","test",now()).unwrap());
        let save=|mode:&str,list:&str|client.submit(&[("group","admin"),("AO_ADMIN_POLICY",mode),("AO_ADMIN_EXCEPTIONS",list)]).status;
        assert_eq!(save("allow",""),303);
        assert_eq!(level(),0);
        assert_eq!(save("deny",r"firma\eVA | test | 2099-12-31"),303);
        assert_eq!(level(),0);
        assert_eq!(save("deny",r"FIRMA\SPRÁVCI | skupina"),303);
        assert!(client.sql::<String>("SELECT mitigated_by FROM findings WHERE code='user.local-admin'").contains("skupina"));
        assert_eq!(save("deny",r"FIRMA\IT | test | 2027-02-29"),400);
        assert_eq!(level(),0);
        assert_eq!(client.sql::<i64>("SELECT COUNT(*) FROM findings WHERE severity=3"),4);
        let sessions=std::mem::take(&mut report.sessions);
        ingest(&report);
        assert_eq!(save("deny",&format!("FIRMA\\IT | dnes | {}",crate::db::day_of(now()))),303);
        assert_eq!(level(),0);
        crate::admin::refresh(&client.st.db.blocking_lock(),now()+86400*2,None).unwrap();
        assert_eq!(level(),3);
        assert!(client.send("GET","/",Some(&admin()),"",None).body.contains("porušení firemní politiky"));
        let filtered = client.send("GET","/findings?state=violation",Some(&admin()),"",None).body;
        assert!(filtered.contains("porušení firemní politiky") && !filtered.contains("Chyba dotazu."));
        assert_eq!(save("default",""),303);
        report.sessions=sessions;
        report.sessions[0].admin_via.clear();
        ingest(&report);
        assert_eq!(client.sql::<i64>("SELECT id FROM finding_states WHERE state='accepted' AND note='test'"),id);
        assert_eq!(client.sql::<i64>("SELECT COUNT(*) FROM findings WHERE code='user.local-admin'"),1);
        assert!(client.audit().contains("settings.change") && client.audit().contains("AO_ADMIN_POLICY"));
        assert!(crate::db::change_finding(&client.st.db.blocking_lock(),id,"new","",now()).unwrap());
        report.sessions[0].local_admin=Some(false);
        ingest(&report);
        assert_eq!(save("allow",""),303);
        assert_eq!(client.sql::<i64>("SELECT id FROM finding_states WHERE state='resolved'"),id);
        // Missing decision rows must not roll back an unrelated settings change.
        report.sessions[0].local_admin=Some(true);
        ingest(&report);
        client.st.db.blocking_lock().execute("DELETE FROM finding_states WHERE id=?1",[id]).unwrap();
        assert_eq!(save("deny",""),303);
    }).await;
}

#[tokio::test]
async fn saved_values_apply_without_restart_and_are_audited() {
    let (url, mut messages) = receiver().await;
    with_server(&[], move |client| {
        let login = client.page("login");
        assert!(login.contains("<h1>Nastavení</h1>"));
        // Accounts and notification status are tabs of the settings page, not menu items.
        assert!(login.contains(r#"<a href="/accounts">Účty</a>"#) && login.contains(r#"<a href="/notifications">Stav upozornění</a>"#));
        assert!(!login.contains(r#"<a href="/accounts"><svg"#) && !login.contains(r#"<a href="/report""#));
        // Retention and idle time.
        let r = client.submit(&[("group", "data"), ("AO_RETENTION_DAYS", "30")]);
        assert_eq!((r.status, r.location.as_deref()), (303, Some("/settings?tab=data&saved=data")));
        assert_eq!(client.st.settings.retention(), 30);
        let r = client.submit(&[("group", "data"), ("AO_RETENTION_DAYS", "30")]);
        assert_eq!(r.location.as_deref(), Some("/settings?tab=data&saved=none"));
        let r = client.submit(&[("group", "security"), ("AO_SESSION_IDLE_SECONDS", "600")]);
        assert_eq!(r.status, 303);
        let cookie = client.login("admin", "test").cookie.unwrap();
        assert_eq!(client.send("GET", "/hosts", None, &cookie, None).status, 200);
        let lifetime: i64 = client.sql("SELECT max(expires) FROM dashboard_sessions");
        assert!(lifetime <= crate::now() + 600, "idle time applies to the next request");
        // A channel: test with unsaved values, then save; the outbox picks it up.
        let webhook = [("group", "webhook"), ("action", "test"), ("AO_WEBHOOK_URL", url.as_str())];
        let r = client.submit(&webhook);
        assert_eq!(r.status, 200);
        assert!(r.body.contains("zkušební zpráva doručena"), "{}", r.body);
        assert!(!r.body.contains(&url), "a webhook address is a secret");
        let test = client.block_on(async { tokio::time::timeout(Duration::from_secs(5), messages.recv()).await });
        assert!(test.unwrap().unwrap().to_string().contains("Zkušební zpráva"));
        assert!(client.st.notifications.get().is_none(), "a test saves nothing");
        let r = client.submit(&[("group", "webhook"), ("AO_WEBHOOK_URL", url.as_str())]);
        assert_eq!(r.status, 303);
        assert!(client.st.notifications.get().is_some());
        let r = client.submit(&[("group", "notify"), ("AO_NOTIFY_COMMAND_SCORE", "7")]);
        assert_eq!(r.status, 303);
        assert_eq!(client.sql::<String>("SELECT value FROM settings WHERE key='AO_NOTIFY_COMMAND_SCORE'"), "7");
        let report = serde_json::from_str(r#"{"hostname":"LAB","activity":[{"tags":["network-scan"],"count":1}]}"#).unwrap();
        {
            let config = client.st.notifications.get().unwrap();
            let mut c = client.st.db.blocking_lock();
            crate::db::ingest_with_notifications(&mut c,&report,"127.0.0.1",now(),false,Some(&config)).unwrap();
            assert_eq!(c.query_row("SELECT COUNT(*) FROM webhook_queue WHERE urgent=1",[],|row| row.get::<_,i64>(0)).unwrap(),1);
            crate::db::delete_host(&mut c,"LAB").unwrap();
            assert_eq!(c.query_row("SELECT COUNT(*) FROM command_alerts",[],|row| row.get::<_,i64>(0)).unwrap(),0);
        }
        crate::notify::start(client.st.clone());
        assert_eq!(client.send("POST", "/notifications/test", Some(&admin()), "", Some("")).status, 303);
        let queued = client.block_on(async { tokio::time::timeout(Duration::from_secs(10), messages.recv()).await });
        assert!(queued.unwrap().is_some(), "delivery starts without a restart");
        let log = client.audit();
        assert!(log.contains("settings.change data: AO_RETENTION_DAYS: – → „30“"), "{log}");
        assert!(log.contains("settings.change webhook: AO_WEBHOOK_URL: změněno"), "{log}");
        assert!(log.contains("settings.test.channel JSON: doručeno"), "{log}");
        assert!(!log.contains(&url));
        assert_eq!(client.sql::<String>("SELECT updated_by FROM settings WHERE key='AO_RETENTION_DAYS'"), "admin");
    })
    .await;
}

#[tokio::test]
async fn server_env_locks_its_group_and_wins() {
    let env = [("AO_LDAP_URL", "ldaps://dc.demo.test"), ("AO_RETENTION_DAYS", "90"), ("AO_NOTIFY_COMMAND_SCORE","8"),
        ("AO_SLACK_WEBHOOK_URL", "https://hooks.slack.com/env-secret"), ("AO_DASHBOARD_URL", "https://127.0.0.1:8443")];
    let st = state(&env);
    {
        let c = st.db.lock().await;
        c.execute_batch("INSERT INTO settings VALUES('AO_LDAP_DOMAIN','LAB,demo.test',1,'x');
            INSERT INTO settings VALUES('AO_RETENTION_DAYS','10',1,'x');
            INSERT INTO settings VALUES('AO_DASHBOARD_URL','https://127.0.0.1:9443',1,'x');
            INSERT INTO settings VALUES('AO_NOTIFY_COMMAND_SCORE','10',1,'x');
            INSERT INTO settings VALUES('AO_WEBHOOK_MIN','low',1,'x');").unwrap();
        assert_eq!(st.settings.install_url(&c), "https://127.0.0.1:8443");
    }
    let store = load(&*st.db.lock().await).unwrap();
    {
        let get = st.settings.getter(&store, false);
        assert_eq!(get("AO_LDAP_URL", ""), "ldaps://dc.demo.test");
        assert_eq!(get("AO_LDAP_DOMAIN", ""), "", "no mixing: AD comes entirely from server.env");
        assert_eq!(get("AO_RETENTION_DAYS", "180"), "90");
        assert_eq!(get("AO_NOTIFY_COMMAND_SCORE", "9"), "8");
        assert_eq!(get("AO_WEBHOOK_MIN", "high"), "low", "options lock key by key");
    }
    with_state(st, |client| {
        let html = client.page("login");
        assert!(html.contains("Nastaveno v server.env") && html.contains("nastaveno v server.env (AO_LDAP_URL)"));
        assert!(html.contains(r#"value="ldaps://dc.demo.test" spellcheck="false" autocomplete="off" disabled"#));
        let r = client.submit(&[("group", "ad"), ("AO_LDAP_URL", "ldaps://other.demo.test")]);
        assert_eq!(r.status, 400);
        assert!(r.body.contains("server.env"));
        let html = client.page("notify");
        assert!(!html.contains("env-secret"), "secrets from server.env stay hidden too");
        let r = client.submit(&[("group", "data"), ("AO_RETENTION_DAYS", "20")]);
        assert_eq!(r.location.as_deref(), Some("/settings?tab=data&saved=none"));
        assert_eq!(client.sql::<String>("SELECT value FROM settings WHERE key='AO_RETENTION_DAYS'"), "10");
        assert!(client.page("data").contains("nastaveno v server.env (AO_RETENTION_DAYS)"));
    })
    .await;
}

#[tokio::test]
async fn invalid_save_is_rejected_and_changes_nothing() {
    let fake = fake::start(&[]).await;
    with_server(&[], move |client| {
        client.submit(&[("group", "data"), ("AO_RETENTION_DAYS", "45")]);
        let before = client.audit();
        for (form, error) in [
            (vec![("group", "data"), ("AO_RETENTION_DAYS", "3")], "7 až 3650"),
            (vec![("group", "security"), ("AO_SESSION_IDLE_SECONDS", "0")], "AO_SESSION_IDLE_SECONDS"),
            (vec![("group", "notify"), ("AO_NOTIFY_COMMAND_SCORE", "11")], "AO_NOTIFY_COMMAND_SCORE"),
            (vec![("group", "notify"), ("AO_NOTIFY_BATCH", "-5")], "AO_NOTIFY_BATCH"),
            (vec![("group", "notify"), ("AO_DAILY_DIGEST", "25:99")], "AO_DAILY_DIGEST"),
            (vec![("group", "slack"), ("AO_SLACK_WEBHOOK_URL", "ftp://secret-sample")], "Slack vypnut"),
            (vec![("group", "telegram"), ("AO_TELEGRAM_BOT_TOKEN", "bad token secret-sample")], "Telegram vypnut"),
        ] {
            let r = client.submit(&form);
            assert_eq!(r.status, 400, "{form:?}");
            assert!(r.body.contains(error) && r.body.contains("nic se nezměnilo"), "{}", r.body);
            assert!(!r.body.contains("secret-sample"));
        }
        let mut ad = ad_form(&fake, false, "save");
        ad[3].1 = "ldap://127.0.0.1:389";
        let r = client.submit(&ad);
        assert_eq!(r.status, 400);
        assert!(r.body.contains("ldaps://") && r.body.contains("ldap://127.0.0.1:389"), "the draft stays in the form");
        assert!(client.st.auth.directory().is_none());
        assert_eq!(client.st.settings.retention(), 45);
        assert!(client.st.notifications.get().is_none());
        assert_eq!(client.sql::<i64>("SELECT count(*) FROM settings"), 1);
        assert_eq!(client.audit(), before);
    })
    .await;
}

#[test]
fn invalid_stored_values_do_not_stop_startup() {
    let live = Live::testing(&[]);
    let store: Store = [
        ("AO_LDAP_ENABLED", "1"),
        ("AO_LDAP_URL", "ldaps://bad host"),
        ("AO_RETENTION_DAYS", "1"),
        ("AO_SESSION_IDLE_SECONDS", "abc"),
        ("AO_SLACK_WEBHOOK_URL", "ftp://stored-secret"),
        ("AO_TEAMS_WEBHOOK_URL", "http://127.0.0.1:9/hook"),
    ]
    .iter()
    .map(|(k, v)| ((*k).into(), (*v).into()))
    .collect();
    let boot = live.boot(&store).unwrap();
    assert!(boot.directory.is_none());
    assert_eq!((boot.idle, live.retention()), (28800, 180));
    let config = boot.notifications.expect("valid channels keep working");
    assert!(crate::notify::send_test(&config, "Slack").is_err(), "only the invalid channel is off");
    let warnings = live.warnings();
    let ids: Vec<_> = warnings.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, ["ad", "data", "security", "slack"]);
    assert!(warnings.iter().all(|(_, m)| !m.contains("stored-secret")), "warnings and the log carry no secrets");
    assert!(live.has_warnings());
    // An invalid option disables notifications, but startup continues.
    let mut options = store.clone();
    options.insert("AO_WEBHOOK_MIN".into(), "bad".into());
    assert!(Live::testing(&[]).boot(&options).unwrap().notifications.is_none());
    // The same mistake in server.env still stops the server, as before.
    let env = Live::testing(&[("AO_LDAP_URL", "ldaps://bad host")]);
    assert!(env.boot(&Store::new()).is_err());
}

#[tokio::test]
async fn stored_warning_shows_in_navigation_and_on_the_page() {
    let st = state(&[]);
    st.settings.boot(&[("AO_RETENTION_DAYS".to_string(), "2".to_string())].into_iter().collect()).unwrap();
    with_state(st, |client| {
        let html = client.send("GET", "/hosts", Some(&admin()), "", None).body;
        assert!(html.contains(r#"<strong class="warn""#));
        assert!(client.page("data").contains("Platí výchozích 180 dní"));
        client.submit(&[("group", "data"), ("AO_RETENTION_DAYS", "60")]);
        assert!(!client.page("data").contains("Platí výchozích"));
        assert!(!client.st.settings.has_warnings());
    })
    .await;
}

#[tokio::test]
async fn secrets_are_write_only() {
    with_server(&[], |client| {
        let token = "123456:secret-token-sample";
        let r = client.submit(&[("group", "telegram"), ("AO_TELEGRAM_BOT_TOKEN", token), ("AO_TELEGRAM_CHAT_ID", "-100")]);
        assert_eq!(r.status, 303);
        let html = client.page("notify");
        assert!(!html.contains("secret-token-sample") && html.contains("•••• uloženo") && html.contains("Změnit"));
        // An empty field keeps the stored secret.
        let r = client.submit(&[("group", "telegram"), ("AO_TELEGRAM_BOT_TOKEN", ""), ("AO_TELEGRAM_CHAT_ID", "-200")]);
        assert_eq!(r.status, 303);
        assert_eq!(client.sql::<String>("SELECT value FROM settings WHERE key='AO_TELEGRAM_BOT_TOKEN'"), token);
        // A rejected form never echoes a typed secret.
        let r = client.submit(&[("group", "telegram"), ("AO_TELEGRAM_BOT_TOKEN", "999:other-secret-sample"), ("AO_TELEGRAM_CHAT_ID", " ")]);
        assert_eq!(r.status, 400);
        assert!(!r.body.contains("other-secret-sample") && r.body.contains("je zadejte znovu"));
        let r = client.submit(&[("group", "telegram"), ("AO_TELEGRAM_BOT_TOKEN.clear", "1"), ("AO_TELEGRAM_CHAT_ID", "")]);
        assert_eq!(r.status, 303);
        assert_eq!(client.sql::<i64>("SELECT count(*) FROM settings WHERE key LIKE 'AO_TELEGRAM%'"), 0);
        assert!(client.st.notifications.get().is_none());
        let log = client.audit();
        assert!(log.contains("AO_TELEGRAM_BOT_TOKEN: změněno") && log.contains("AO_TELEGRAM_CHAT_ID: „-100“ → „-200“"), "{log}");
        assert!(!log.contains("secret-token-sample") && !log.contains("other-secret-sample"));
    })
    .await;
}

#[tokio::test]
async fn readers_and_anonymous_users_are_refused() {
    with_server(&[], |client| {
        client.submit(&[("group", "data"), ("AO_RETENTION_DAYS", "40")]);
        {
            let c = client.st.db.blocking_lock();
            c.execute(
                "INSERT INTO accounts(username,role,salt,iterations,password_hash) SELECT 'viewer','reader',salt,iterations,password_hash FROM accounts WHERE username='admin'",
                [],
            )
            .unwrap();
        }
        let reader = format!("Basic {}", STANDARD.encode("viewer:test"));
        assert_eq!(client.send("GET", "/settings", Some(&reader), "", None).status, 403);
        let r = client.send("POST", "/settings", Some(&reader), "", Some("group=data&AO_RETENTION_DAYS=8"));
        assert_eq!(r.status, 403);
        let html = client.send("GET", "/hosts", Some(&reader), "", None).body;
        assert!(!html.contains(r#"href="/settings""#));
        assert_eq!(client.send("GET", "/settings", None, "", None).status, 303);
        assert_eq!(client.send("POST", "/settings", None, "", Some("group=data&AO_RETENTION_DAYS=8")).status, 401);
        // A form from another site is refused even for an administrator.
        let foreign = client
            .agent
            .post(&format!("{}/settings", client.base))
            .set("Authorization", &admin())
            .set("Origin", "http://evil.example")
            .send_string("group=data&AO_RETENTION_DAYS=8");
        assert!(matches!(foreign, Err(ureq::Error::Status(403, _))));
        assert_eq!(client.st.settings.retention(), 40);
    })
    .await;
}

#[tokio::test]
async fn ad_tests_without_and_with_a_service_account() {
    let fake = fake::start(&[
        ("alice", fake::user("alice-sample-pw", true, true)),
        ("rita", fake::user("rita-sample-pw", false, true)),
    ])
    .await;
    with_server(&[], move |client| {
        let r = client.submit(&ad_form(&fake, false, "test"));
        assert_eq!(r.status, 200);
        assert!(r.body.contains("Připojení k AD je v pořádku") && r.body.contains("✓ TLS a certifikát"), "{}", r.body);
        assert!(r.body.contains("Bez servisního účtu"));
        let r = client.submit(&ad_form(&fake, false, "preview"));
        assert!(r.body.contains("vyžaduje servisní účet"));
        // CA as inline PEM instead of the pin.
        let mut inline = ad_form(&fake, true, "test");
        inline.retain(|(k, _)| *k != "AO_LDAP_PIN");
        inline.push(("AO_LDAP_CA", fake.ca.as_str()));
        let r = client.submit(&inline);
        for line in ["✓ Servisní účet: přihlášen", "✓ Základ hledání: nalezeno", "✓ Skupina správců: nalezeno", "✓ Skupina čtenářů: nalezeno"] {
            assert!(r.body.contains(line), "{line}: {}", r.body);
        }
        let mut wrong = ad_form(&fake, true, "test");
        wrong.retain(|(k, _)| *k != "AO_LDAP_BIND_PASSWORD");
        wrong.push(("AO_LDAP_BIND_PASSWORD", "wrong-service-secret"));
        let r = client.submit(&wrong);
        assert!(r.body.contains("✗ Servisní účet: odmítnut"), "{}", r.body);
        let mut pin = ad_form(&fake, false, "test");
        let other = "ab".repeat(32);
        pin[8].1 = &other;
        assert!(client.submit(&pin).body.contains("✗ TLS a certifikát"));
        let r = client.submit(&ad_form(&fake, true, "preview"));
        assert!(r.body.contains("Správci (1): alice") && r.body.contains("Čtenáři (2): alice, rita"), "{}", r.body);
        // Sign-in test: groups and role, no account, no session, no password in the audit.
        let mut login = ad_form(&fake, false, "login");
        login.extend([("test_user", "LAB\\alice"), ("test_password", "alice-sample-pw")]);
        let r = client.submit(&login);
        assert!(r.body.contains(r"Test přihlášení LAB\alice: role správce") && r.body.contains("Skupina čtenářů: ano"), "{}", r.body);
        login.truncate(login.len() - 2);
        login.extend([("test_user", "rita@demo.test"), ("test_password", "bad-sample-pw")]);
        assert!(client.submit(&login).body.contains("neplatné jméno nebo heslo"));
        assert_eq!(client.sql::<i64>("SELECT count(*) FROM accounts WHERE kind='ad'"), 0);
        assert_eq!(client.sql::<i64>("SELECT count(*) FROM dashboard_sessions"), 0);
        assert_eq!(client.sql::<i64>("SELECT count(*) FROM settings"), 0, "tests save nothing");
        assert!(client.st.auth.directory().is_none());
        let log = client.audit();
        assert!(log.contains(r"settings.test.login LAB\alice: role správce") && log.contains("settings.test.ad v pořádku"), "{log}");
        assert!(log.contains("settings.preview.ad 1 správců, 2 čtenářů"));
        assert!(!log.contains("sample-pw") && !log.contains(fake::SERVICE_PASSWORD));
        assert!(fake.connections.load(Ordering::SeqCst) >= 6);
    })
    .await;
}

#[tokio::test]
async fn settings_and_sign_in_share_the_ip_limit_before_binding() {
    let fake = fake::start(&[("alice", fake::user("pw", true, true))]).await;
    with_server(&[], move |client| {
        // Use the cookie so Basic authentication cannot mask a missing check on /settings.
        let cookie = client.login("admin", "test").cookie.unwrap();
        let mut login = ad_form(&fake, false, "login");
        login.extend([("test_user", "unknown-user"), ("test_password", "bad-sample-pw")]);
        let body = encode(&login);
        let probe = || client.send("POST", "/settings", None, &cookie, Some(&body));
        assert_eq!(client.login("admin", "wrong").status, 401);
        for _ in 0..3 {
            assert!(probe().body.contains("neplatné jméno nebo heslo"));
        }
        // Two simultaneous requests compete for the last attempt.
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(probe);
            let b = probe();
            (a.join().unwrap(), b)
        });
        let (last, denied) = if a.status == 429 { (b, a) } else { (a, b) };
        assert_eq!(last.status, 200);
        assert_eq!(denied.status, 429);
        assert!(denied.body.contains("Příliš mnoho pokusů"));
        assert_eq!(client.login("admin", "test").status, 429);
        assert_eq!(fake.connections.load(Ordering::SeqCst), 4);
        let log = client.audit();
        assert_eq!(log.matches("login.failed").count(), 5);
        assert_eq!(log.matches("settings.test.login").count(), 4);
        assert_eq!(log.matches("login.limited").count(), 1);
        assert!(!log.contains("unknown-user") && !log.contains("bad-sample-pw"));
        client.st.db.blocking_lock().execute("UPDATE audit_log SET at=at-61 WHERE action='login.failed'", []).unwrap();
        assert_eq!(probe().status, 200);
        assert_eq!(fake.connections.load(Ordering::SeqCst), 5);
    }).await;
}

#[tokio::test]
async fn saving_ad_ends_only_ad_sessions_and_lost_membership_revokes() {
    let fake = fake::start(&[
        ("bob", fake::user("bob-sample-pw", true, false)),
        ("carol", fake::user("carol-sample-pw", false, true)),
        ("dave", fake::user("dave-sample-pw", false, true)),
    ])
    .await;
    with_server(&[], move |client| {
        let r = client.submit(&ad_form(&fake, true, "save"));
        assert_eq!((r.status, r.location.as_deref()), (303, Some("/settings?tab=login&saved=ad")));
        assert!(client.st.auth.directory().is_some_and(|d| d.has_service()));
        let local = client.login("admin", "test").cookie.unwrap();
        let bob = client.login("bob", "bob-sample-pw").cookie.unwrap();
        let carol = client.login("carol", "carol-sample-pw").cookie.unwrap();
        let dave = client.login("dave", "dave-sample-pw").cookie.unwrap();
        assert_eq!(client.send("GET", "/settings", None, &bob, None).status, 200);
        assert_eq!(client.send("GET", "/hosts", None, &carol, None).status, 200);
        assert_eq!(client.block_on(crate::auth::recheck(&client.st)).unwrap(), 0);
        {
            let mut d = fake.directory.lock().unwrap();
            d.users.get_mut("bob").unwrap().admin = false; // lost every group
            d.users.get_mut("carol").unwrap().disabled = true;
            d.users.get_mut("dave").unwrap().admin = true; // promoted
        }
        assert_eq!(client.block_on(crate::auth::recheck(&client.st)).unwrap(), 3);
        for cookie in [&bob, &carol, &dave] {
            assert_eq!(client.send("GET", "/hosts", None, cookie, None).status, 303);
        }
        assert_eq!(client.send("GET", "/hosts", None, &local, None).status, 200);
        assert_eq!(client.sql::<String>(r"SELECT role FROM accounts WHERE username='LAB\dave'"), "admin");
        assert!(client.sql::<bool>(r"SELECT blocked FROM accounts WHERE username='LAB\carol'"));
        let log = client.audit();
        assert!(log.contains(r"account.ad.denied LAB\bob") && log.contains(r"account.ad.admin LAB\dave"), "{log}");
        // A changed AD setting ends AD sessions and keeps local ones.
        let dave = client.login("dave", "dave-sample-pw").cookie.unwrap();
        let mut form = ad_form(&fake, true, "save");
        form.push(("AO_LDAP_MAX_SESSION", "3600"));
        assert_eq!(client.submit(&form).status, 303);
        assert_eq!(client.send("GET", "/hosts", None, &dave, None).status, 303);
        assert_eq!(client.send("GET", "/hosts", None, &local, None).status, 200);
        let log = client.audit();
        assert!(log.contains("AO_LDAP_MAX_SESSION: – → „3600“") && log.contains("AO_LDAP_BIND_PASSWORD: změněno"), "{log}");
        // Without a service account nothing is rechecked.
        let mut form = ad_form(&fake, false, "save");
        form.push(("AO_LDAP_BIND_PASSWORD.clear", "1"));
        assert_eq!(client.submit(&form).status, 303);
        assert!(client.st.auth.directory().is_some_and(|d| !d.has_service()));
        client.login("dave", "dave-sample-pw").cookie.unwrap();
        fake.directory.lock().unwrap().users.get_mut("dave").unwrap().admin = false;
        assert_eq!(client.block_on(crate::auth::recheck(&client.st)).unwrap(), 0);
        // Switching AD off keeps the stored values and stops AD sign-in.
        let mut off = ad_form(&fake, false, "save");
        off.retain(|(k, _)| *k != "AO_LDAP_ENABLED");
        assert_eq!(client.submit(&off).status, 303);
        assert!(client.st.auth.directory().is_none());
        assert_eq!(client.sql::<i64>("SELECT count(*) FROM settings WHERE key='AO_LDAP_URL'"), 1);
        assert_eq!(client.login("carol", "carol-sample-pw").status, 401);
    })
    .await;
}

#[test]
fn migration_adds_the_settings_table_to_an_existing_database() {
    let mut c = Connection::open_in_memory().unwrap();
    for sql in &crate::db::MIGRATIONS[..18] {
        c.execute_batch(sql).unwrap();
    }
    c.execute_batch("PRAGMA user_version=18; INSERT INTO hosts(hostname,first_seen,last_seen) VALUES('KEEP',1,2);").unwrap();
    assert_eq!(crate::db::migrate(&mut c).unwrap(), crate::db::MIGRATIONS.len() as i64);
    assert!(load(&c).unwrap().is_empty());
    let hosts: i64 = c.query_row("SELECT count(*) FROM hosts WHERE hostname='KEEP'", [], |r| r.get(0)).unwrap();
    assert_eq!(hosts, 1);
}
