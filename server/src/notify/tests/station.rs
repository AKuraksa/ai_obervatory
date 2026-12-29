use super::*;
use proto::station::{self, HEADER};
use rusqlite::Connection;

async fn listen(st: &crate::Shared) -> String {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}",socket.local_addr().unwrap());
    let app = crate::routes(st.clone(),false,true)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(socket,app).await.unwrap() });
    base
}

const AUTH: &str = "Basic YWRtaW46dGVzdA==";
const TOKEN: &str = "Bearer test-token-1234567890";

fn response(result: std::result::Result<ureq::Response,ureq::Error>, expected: u16) -> String {
    let reply = match result {
        Ok(r) | Err(ureq::Error::Status(_,r)) => r,
        Err(e) => panic!("request failed: {e}"),
    };
    assert_eq!(reply.status(),expected);
    reply.into_string().unwrap()
}

fn stored(c: &Connection) -> (Option<String>,i64,String) {
    c.query_row("SELECT station_fingerprint,reports,os FROM hosts WHERE hostname='LAB'",
        [],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}

#[tokio::test]
async fn station_binding_refusal_alert_and_authenticated_replacement() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url)])));
    let base = listen(&st).await;
    let a = "a5".repeat(32);
    let b = "bf".repeat(32);
    let fp = station::fingerprint(&a).unwrap();
    let other = station::fingerprint(&b).unwrap();
    let confirm = format!("confirm=LAB&fingerprint={}",&fp[..16]);
    let first = base.clone();
    tokio::task::spawn_blocking(move || {
        let client = client(Duration::from_secs(5));
        let post = || client.post(&format!("{first}/api/v1/report")).set("Authorization",TOKEN);
        let page = |path: &str| response(client.get(&format!("{first}{path}")).set("Authorization",AUTH).call(),200);
        let valid = r#"{"hostname":"lab","os":"original"}"#;
        let forged = r#"{"hostname":"LAB","os":"forged","report_id":"forged","findings":[{"code":"x","severity":"high"}]}"#;
        response(client.post(&format!("{first}/api/v1/report")).set(HEADER,"bad").send_string(valid),401);
        response(post().set(HEADER,"bad").send_string(valid),400);
        response(client.get(&format!("{first}/host/LAB")).set("Authorization",AUTH).call(),404);
        response(post().send_string(valid),200);
        for path in ["/hosts","/host/LAB"] { assert!(page(path).contains("bez klíče")); }
        response(post().set(HEADER,&a).send_string(valid),200);
        response(post().set(HEADER,&a.to_ascii_uppercase()).send_string(valid),200);
        let error = response(post().set(HEADER,&b).send_string(forged),403);
        assert_eq!(serde_json::from_str::<Value>(&error).unwrap(), json!({"ok":false,"error":"station key mismatch"}));
        response(post().send_string(forged),403);
        response(post().set(HEADER,"malformed").send_string(forged),400);
        let html = page("/host/LAB");
        assert!(html.contains(&station::short(&station::fingerprint(&a).unwrap())));
        assert!(html.contains(&station::short(&station::fingerprint(&b).unwrap())));
        assert!(html.contains("pokus o hlášení s cizím klíčem") && html.contains("Zrušit vazbu"));
        assert!(!html.contains(&a) && !html.contains(&b) && !html.contains("forged"));
        assert!(page("/hosts").contains("Odmítnutá hlášení · 2"));
        let reset = || client.post(&format!("{first}/host/LAB/unbind")).set("Content-Type","application/x-www-form-urlencoded");
        response(reset().send_string(&confirm),401);
        response(reset().set("Authorization",AUTH).set("Origin","http://127.0.0.1:1").send_string(&confirm),403);
        response(reset().set("Authorization",AUTH).send_string("confirm=WRONG"),400);
    }).await.unwrap();
    {
        let c = st.db.lock().await;
        assert_eq!(stored(&c),(Some(fp.clone()),3,"original".into()));
        let count = |sql| c.query_row(sql,[],|r| r.get::<_,i64>(0)).unwrap();
        assert_eq!(count("SELECT COUNT(*) FROM findings"),0);
        assert_eq!(count("SELECT COUNT(*) FROM reports WHERE report_id='forged'"),0);
        assert_eq!(count("SELECT COUNT(*) FROM station_refusals WHERE ip='127.0.0.1'"),2);
    }
    assert_eq!(queued(&st).await,2);
    assert!(attempt(&st,crate::now()+1).await);
    let alert = messages.try_recv().unwrap();
    assert_eq!(alert["type"],"station_key");
    assert_eq!(alert["hostname"],"LAB");
    assert_eq!(alert["text"],"pokus o hlášení s cizím klíčem");
    assert!(!alert.to_string().contains(&other[..16]));
    tokio::task::spawn_blocking(move || {
        let client = client(Duration::from_secs(5));
        let reset = || client.post(&format!("{base}/host/LAB/unbind")).set("Authorization",AUTH)
            .set("Origin",&base).set("Content-Type","application/x-www-form-urlencoded")
            .send_string(&format!("confirm=LAB&fingerprint={}",&fp[..16]));
        response(reset(),303);
        let html = response(client.get(&format!("{base}/host/LAB")).set("Authorization",AUTH).call(),200);
        assert!(html.contains("bez klíče") && !html.contains("Zrušit vazbu"));
        response(client.post(&format!("{base}/api/v1/report")).set("Authorization",TOKEN)
            .set(HEADER,&"bf".repeat(32)).send_string(EMPTY),200);
        response(reset(),409);
    }).await.unwrap();
    let mut c = st.db.lock().await;
    assert_eq!(stored(&c).0,Some(other));
    db::delete_host(&mut c,"LAB").unwrap();
    for table in ["station_refusals","hosts","webhook_queue"] {
        assert_eq!(c.query_row(&format!("SELECT COUNT(*) FROM {table}"),[],|r| r.get::<_,i64>(0)).unwrap(),0);
    }
}

#[tokio::test]
async fn station_required_rejects_legacy_and_counts_omit_identity() {
    let (url,mut messages) = receiver(false).await;
    let mut st = state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_DETAIL","counts")])));
    Arc::get_mut(&mut st).unwrap().require_station_key = true;
    let base = listen(&st).await;
    tokio::task::spawn_blocking(move || {
        let client = client(Duration::from_secs(5));
        let post = || client.post(&format!("{base}/api/v1/report")).set("Authorization",TOKEN);
        response(post().send_string(EMPTY),403);
        response(post().set(HEADER,&"ff".repeat(32)).send_string(EMPTY),200);
        response(post().send_string(EMPTY),403);
    }).await.unwrap();
    assert_eq!(stored(&*st.db.lock().await).1,1);
    assert_eq!(queued(&st).await,1);
    assert!(attempt(&st,crate::now()+1).await);
    let body = messages.try_recv().unwrap();
    assert!(body.get("hostname").is_none() && !body.to_string().contains("LAB"));
    assert!(body["url"].as_str().unwrap().ends_with("/hosts"));
}

#[test]
fn station_binding_rolls_back_with_snapshot_after_migration() {
    let mut c = Connection::open_in_memory().unwrap();
    for migration in &db::MIGRATIONS[..12] { c.execute_batch(migration).unwrap(); }
    c.execute_batch("PRAGMA user_version=12;
        INSERT INTO hosts(hostname,first_seen,last_seen) VALUES ('LAB',1,1);
        CREATE TRIGGER reject_snapshot BEFORE INSERT ON findings BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    db::migrate(&mut c).unwrap();
    let context = db::Reception { ip:"127.0.0.1", now:T0, https:true, config:None,
        key:station::presented(Some(&"ff".repeat(32))), required:false };
    assert!(db::receive(&mut c,&report("LAB"),context).is_err());
    assert_eq!(stored(&c).0,None);
}
