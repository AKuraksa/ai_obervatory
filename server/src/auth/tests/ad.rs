use super::*;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn role_refresh_revokes_sessions_and_ad_has_no_local_credentials() {
    let (directory, calls) = ldap::tests::controller().await;
    with_directory(false, Some(directory), move |client| {
        let local = client.login("root", "first-password", "/");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let admin = client.login("bob", "sample-AD-secret", "/");
        let html = client.get("/accounts", &admin, 200).into_string().unwrap();
        assert!(html.contains(r"LAB\bob (AD)") && !html.contains(r#"value="LAB\bob""#));
        assert!(!html.contains(r#"href="/password""#));
        client.get("/password", &admin, 403);
        client.post("/password", &admin, "", 403);
        client.post("/accounts", &admin, "action=block&username=root", 400);
        client.post(
            "/accounts",
            &admin,
            "action=reset&username=LAB%5Cbob&password=not-allowed-123",
            400,
        );
        client.post("/accounts", &admin, "action=role&username=LAB%5Cbob&role=reader", 400);
        let reader = client.login("lab%5CBOB", "sample-AD-secret", "/");
        client.get("/hosts", &admin, 303);
        client.get("/accounts", &reader, 403);
        client.post("/host/LAB/delete", &reader, "confirm=LAB", 403);
        client.get("/host/LAB", &reader, 200);
        client.post("/login", "", "username=bob%40demo.test&password=sample-AD-secret", 401);
        client.get("/hosts", &reader, 303);
        client.get("/accounts", &local, 200);
        let restored = client.login("bob%40demo.test", "sample-AD-secret", "/");
        client.get("/accounts", &restored, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        let c = client.db.blocking_lock();
        assert!(c
            .query_row(
                "SELECT kind='ad' AND role='admin' AND length(salt)=0 AND iterations=0
            AND length(password_hash)=0 FROM accounts WHERE username=?1",
                [r"LAB\bob"],
                |r| r.get::<_, bool>(0)
            )
            .unwrap());
        let log: String = c
            .query_row(
                "SELECT group_concat(actor || action || target) FROM audit_log",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(log.contains(r"LAB\bob (AD)host.view") && log.contains("account.ad.denied"));
        assert!(!log.contains("sample-AD-secret") && !log.contains("not-allowed-123"));
        assert!(credentials(&c, r"LAB\bob", "".into()).unwrap().is_none());
    })
    .await;
}

#[tokio::test]
async fn absolute_session_limit_and_overlapping_names_are_independent() {
    let (mut directory, calls) = ldap::tests::controller().await;
    directory.max_session = 120;
    with_directory(true, Some(directory), move |client| {
        let local = client.login("root", "first-password", "/");
        client.post("/login", "", "username=root&password=sample-AD-secret", 401);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let start = now();
        let reader = client.login("LAB%5Croot", "sample-AD-secret", "/");
        client.get("/audit", &reader, 403);
        client.get("/hosts", &reader, 200);
        {
            let c = client.db.blocking_lock();
            let cap: i64 = c
                .query_row(
                    "SELECT hard_expires FROM dashboard_sessions WHERE username=?1",
                    [r"LAB\root"],
                    |r| r.get(0),
                )
                .unwrap();
            assert!((start + 120..=now() + 120).contains(&cap));
            c.execute(
                "UPDATE dashboard_sessions SET hard_expires=?1 WHERE username=?2",
                params![now() + 60, r"LAB\root"],
            )
            .unwrap();
        }
        client.get("/hosts", &reader, 200);
        {
            let c = client.db.blocking_lock();
            assert!(c
                .query_row(
                    "SELECT expires=hard_expires FROM dashboard_sessions WHERE username=?1",
                    [r"LAB\root"],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap());
            c.execute(
                "UPDATE dashboard_sessions SET hard_expires=?1 WHERE username=?2",
                params![now(), r"LAB\root"],
            )
            .unwrap();
        }
        client.get("/hosts", &reader, 303);
        client.get("/accounts", &local, 200);
        client.script("root@demo.test", "sample-AD-secret", 200);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    })
    .await;
}

#[tokio::test]
async fn empty_and_throttled_passwords_do_not_reach_the_controller() {
    let (directory, calls) = ldap::tests::controller().await;
    with_directory(false, Some(directory), move |client| {
        client.post("/login", "", "username=alice&password=", 401);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let r = client.post("/login", "", "username=alice&password=wrong-secret", 401);
        assert!(!r.into_string().unwrap().contains("private-diagnostic"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        {
            let c = client.db.blocking_lock();
            for _ in 0..3 {
                audit(&c, "root", "127.0.0.1", "login.failed", "").unwrap();
            }
        }
        for _ in 0..2 {
            client.post("/login", "", "username=alice&password=sample-AD-secret", 429);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let c = client.db.blocking_lock();
        assert_eq!(
            c.query_row("SELECT count(*) FROM audit_log WHERE action='login.limited'", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            c.query_row("SELECT count(*) FROM accounts WHERE kind='ad'", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    })
    .await;
}

#[tokio::test]
async fn offline_directory_does_not_prevent_local_login() {
    with_directory(false, Some(ldap::tests::offline().await), |client| {
        let r = client.post("/login", "", "username=alice&password=sample-AD-secret", 503);
        assert!(r.into_string().unwrap().contains("místní účet"));
        let cookie = client.login("root", "first-password", "/");
        client.get("/accounts", &cookie, 200);
    })
    .await;
}

#[test]
fn version_15_upgrade_preserves_local_password_and_session() {
    let mut c = Connection::open_in_memory().unwrap();
    for sql in &crate::db::MIGRATIONS[..15] {
        c.execute_batch(sql).unwrap();
    }
    c.execute_batch("PRAGMA user_version=15").unwrap();
    let p = Password::new("migration-password").unwrap();
    c.execute(
        "INSERT INTO accounts(username,role,salt,iterations,password_hash) VALUES('local','admin',?1,?2,?3)",
        params![p.salt, p.iterations.get(), p.hash],
    )
    .unwrap();
    c.execute(
        "INSERT INTO dashboard_sessions VALUES(zeroblob(32),'local',?1)",
        [now() + 3600],
    )
    .unwrap();
    crate::db::migrate(&mut c).unwrap();
    let (actor, password, _) = credentials(&c, "local", "".into()).unwrap().unwrap();
    assert!(!actor.ad && actor.admin && password.matches("migration-password"));
    assert!(c
        .query_row(
            "SELECT hard_expires IS NULL FROM dashboard_sessions WHERE username='local'",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap());
}
