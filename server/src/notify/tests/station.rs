use super::*;
use proto::station::{self, HEADER};
use rusqlite::Connection;

const TOKEN: &str = "Bearer test-token-1234567890";

fn response(result: std::result::Result<ureq::Response,ureq::Error>, expected: u16) -> String {
    crate::test_support::expect(result, expected).into_string().unwrap()
}

fn stored(c: &Connection) -> (Option<String>,i64,String) {
    c.query_row("SELECT station_fingerprint,reports,os FROM hosts WHERE hostname='LAB'",
        [],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}

#[tokio::test]
async fn rejected_unbind_drains_a_split_form_before_reusing_the_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let st = state(None);
    let base = listen(&st).await;
    let addr = base.strip_prefix("http://").unwrap();
    for (origin, status) in [("", 401), ("Origin: http://127.0.0.1:1\r\n", 403)] {
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = "confirm=LAB&fingerprint=0123456789abcdef";
        let head = format!("POST /host/LAB/unbind HTTP/1.1\r\nHost: {addr}\r\n{origin}\
            Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n", body.len());
        socket.write_all(head.as_bytes()).await.unwrap();
        // Force separate writes like a delayed form upload. An early rejection
        // used to drop the unread body and reset the next write on Windows.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let tail = format!("{body}GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        socket.write_all(tail.as_bytes()).await.unwrap();
        let mut replies = String::new();
        timeout(Duration::from_secs(5), socket.read_to_string(&mut replies)).await.unwrap().unwrap();
        assert!(replies.starts_with(&format!("HTTP/1.1 {status} ")), "{replies}");
        assert!(replies.contains("HTTP/1.1 200 OK"), "{replies}");
    }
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
        assert_eq!(error, r#"{"ok":false}"#);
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
    assert_eq!(queued(&st).await,1);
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
    assert_eq!(c.query_row("SELECT count(*) FROM audit_log WHERE action='host.unbind' AND target='LAB'
        AND actor='admin' AND ip='127.0.0.1'", [], |r| r.get::<_,i64>(0)).unwrap(),1);
    db::delete_host(&mut c,"LAB").unwrap();
    for table in ["station_refusals","station_key_alerts","hosts","webhook_queue"] {
        assert_eq!(c.query_row(&format!("SELECT COUNT(*) FROM {table}"),[],|r| r.get::<_,i64>(0)).unwrap(),0);
    }
}

#[tokio::test]
async fn report_answers_carry_only_ok_and_the_status() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let st = state(None);
    let base = listen(&st).await;
    let url = format!("{base}/api/v1/report");
    let a = "a5".repeat(32);
    let b = "bf".repeat(32);
    let target = url.clone();
    tokio::task::spawn_blocking(move || {
        let client = client(Duration::from_secs(5));
        let post = || client.post(&target).set("Authorization",TOKEN);
        let batch = r#"{"hostname":"LAB","report_id":"0123456789abcdef0123456789abcdef"}"#;
        let cases: Vec<(&str, std::result::Result<ureq::Response,ureq::Error>, u16)> = vec![
            ("accepted", post().set(HEADER,&a).send_string(batch), 200),
            ("same batch again", post().set(HEADER,&a).send_string(batch), 200),
            ("any content type", post().set(HEADER,&a).set("Content-Type","text/plain").send_string(EMPTY), 200),
            ("no token", client.post(&target).set(HEADER,&a).send_string(EMPTY), 401),
            ("wrong token", client.post(&target).set("Authorization","Bearer wrong-token-0000000000").send_string(EMPTY), 401),
            ("another key", post().set(HEADER,&b).send_string(EMPTY), 403),
            ("no key for a bound station", post().send_string(EMPTY), 403),
            ("malformed key", post().set(HEADER,"malformed").send_string(EMPTY), 400),
            ("not JSON", post().set(HEADER,&a).send_string("{\"hostname\":"), 400),
            ("bad hostname", post().set(HEADER,&a).send_string(r#"{"hostname":"LAB 01"}"#), 400),
            ("wrong method", client.get(&target).set("Authorization",TOKEN).call(), 405),
        ];
        for (what, result, status) in cases {
            let resp = crate::test_support::expect(result, status);
            assert_eq!(resp.content_type(), "application/json", "{what}");
            let ok = status == 200;
            assert_eq!(resp.into_string().unwrap(), format!(r#"{{"ok":{ok}}}"#), "{what}");
        }
    }).await.unwrap();

    // Too large: axum's own rejection is plain text without the layer.
    let addr = base.strip_prefix("http://").unwrap();
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!("POST /api/v1/report HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {TOKEN}\r\n\
        Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{", (16 << 20) + 1);
    socket.write_all(head.as_bytes()).await.unwrap();
    // axum refuses only once the limit is read; it may close before the last byte.
    let filler = vec![b' '; 1 << 20];
    for _ in 0..17 {
        if socket.write_all(&filler).await.is_err() { break; }
    }
    // Read until the answer is complete; the server may close without waiting for the rest.
    let mut reply = Vec::new();
    let mut chunk = [0u8; 1024];
    let _ = timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&reply).ends_with('}') {
            match socket.read(&mut chunk).await { Ok(0) | Err(_) => break, Ok(n) => reply.extend_from_slice(&chunk[..n]) }
        }
    }).await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.1 413 "), "{reply}");
    assert!(reply.ends_with("\r\n\r\n{\"ok\":false}"), "{reply}");
    let c = st.db.lock().await;
    assert_eq!(stored(&c).1, 3, "only the accepted reports count");
}

async fn key_report(st: &crate::Shared, host: &str, at: i64, byte: Option<u8>) -> db::Outcome {
    let report = proto::Report { hostname: host.into(), ..Default::default() };
    let wire = byte.map(|b| station::encode_key(&[b;station::KEY_BYTES]));
    let config = st.notifications.get();
    let context = db::Reception { ip:"127.0.0.1", now:at, https:true, config:config.as_deref(),
        key:station::presented(wire.as_deref()), required:false, admin_list_reported:true };
    db::receive(&mut *st.db.lock().await,&report,context).unwrap()
}

#[tokio::test]
async fn ten_refusals_send_one_immediate_alert_then_nine_in_an_hour_even_after_restart() {
    let (url,mut messages) = receiver(false).await;
    let config = configured(&[("AO_WEBHOOK_URL",&url)]);
    let path = std::env::temp_dir().join(format!("ao-key-alert-{}-{}.db",std::process::id(),crate::now()));
    let reopen = || state_at(path.to_str().unwrap(), Some(config.clone()));
    {
        let st = reopen();
        assert!(matches!(key_report(&st,"LAB",T0,Some(1)).await,db::Outcome::Accepted(_)));
        for i in 0..10 {
            let key = if i%2 == 0 { Some(2) } else { None };
            assert!(matches!(key_report(&st,"lab",T0,key).await,db::Outcome::Refused));
        }
        assert_eq!(queued(&st).await,1);
        assert!(attempt(&st,T0).await);
        let first = messages.try_recv().unwrap();
        assert_eq!(first["count"],1);
        assert_eq!(first["hostname"],"LAB");
        assert_eq!(first["text"],"pokus o hlášení s cizím klíčem");
        assert_eq!(queued(&st).await,0);
    }
    {
        let st = reopen();
        assert_eq!(st.db.lock().await.query_row("SELECT COUNT(*) FROM station_refusals WHERE hostname='LAB'",
            [], |r| r.get::<_,i64>(0)).unwrap(),10);
        assert!(!attempt(&st,T0+3599).await && messages.try_recv().is_err());
        assert!(attempt(&st,T0+3600).await);
        let summary = messages.try_recv().unwrap();
        assert_eq!(summary["type"],"station_key");
        assert_eq!(summary["hostname"],"LAB");
        assert_eq!(summary["count"],9);
        assert!(summary["text"].as_str().unwrap().ends_with("· 9"));
        assert!(!attempt(&st,T0+7200).await && messages.try_recv().is_err());
        assert_eq!(queued(&st).await,0);
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn station_intervals_are_independent_and_start_at_delivery() {
    let (url,mut messages) = receiver(false).await;
    let st = state(Some(configured(&[("AO_WEBHOOK_URL",&url),("AO_NOTIFY_DETAIL","counts")])));
    for host in ["LAB1","LAB2"] {
        key_report(&st,host,T0,Some(1)).await;
        key_report(&st,host,T0,Some(2)).await;
        key_report(&st,host,T0,Some(3)).await;
    }
    // A delayed first delivery must not cause back-to-back summaries.
    assert!(attempt(&st,T0+4000).await);
    assert!(attempt(&st,T0+4001).await);
    for _ in 0..2 {
        assert_eq!(messages.try_recv().unwrap()["text"],"pokus o hlášení s cizím klíčem");
    }
    key_report(&st,"LAB1",T0+5000,None).await;
    assert!(!attempt(&st,T0+7599).await);
    for (offset,count) in [(7600,2),(7601,1)] {
        assert!(attempt(&st,T0+offset).await);
        let data = messages.try_recv().unwrap();
        assert_eq!(data["count"],count);
        assert!(!data.to_string().contains("LAB"));
    }
    key_report(&st,"LAB1",T0+7602,Some(2)).await;
    assert!(!attempt(&st,T0+11199).await);
    assert!(attempt(&st,T0+11200).await);
    assert_eq!(messages.try_recv().unwrap()["count"],1);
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
        assert_eq!(response(post().send_string(EMPTY),403), r#"{"ok":false}"#);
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
    let mut c = crate::test_support::schema(12);
    c.execute_batch("INSERT INTO hosts(hostname,first_seen,last_seen) VALUES ('LAB',1,1);
        CREATE TRIGGER reject_snapshot BEFORE INSERT ON findings BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    db::migrate(&mut c).unwrap();
    let context = db::Reception { ip:"127.0.0.1", now:T0, https:true, config:None,
        key:station::presented(Some(&"ff".repeat(32))), required:false, admin_list_reported:true };
    assert!(db::receive(&mut c,&report("LAB"),context).is_err());
    assert_eq!(stored(&c).0,None);
}
