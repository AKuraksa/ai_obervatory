mod ad;
use super::*;
use std::sync::Arc;

struct Client {
    base: String,
    agent: ureq::Agent,
    db: crate::Database,
}

fn expect(result: std::result::Result<ureq::Response, ureq::Error>, status: u16) -> ureq::Response {
    let resp = match result {
        Ok(r) | Err(ureq::Error::Status(_, r)) => r,
        Err(e) => panic!("request failed: {e}"),
    };
    assert_eq!(resp.status(), status, "{}", resp.get_url());
    resp
}

impl Client {
    fn get(&self, path: &str, cookie: &str, status: u16) -> ureq::Response {
        expect(
            self.agent
                .get(&format!("{}{path}", self.base))
                .set("Cookie", cookie)
                .call(),
            status,
        )
    }

    fn post(&self, path: &str, cookie: &str, data: &str, status: u16) -> ureq::Response {
        expect(
            self.agent
                .post(&format!("{}{path}", self.base))
                .set("Cookie", cookie)
                .set("Origin", &self.base)
                .set("Content-Type", "application/x-www-form-urlencoded")
                .send_string(data),
            status,
        )
    }

    fn login(&self, name: &str, password: &str, destination: &str) -> String {
        let r = self.post("/login", "", &format!("username={name}&password={password}"), 303);
        assert_eq!(r.header("Location"), Some(destination));
        let cookie = r.header("Set-Cookie").unwrap();
        for part in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(cookie.contains(part));
        }
        let pair = cookie.split(';').next().unwrap();
        assert!(pair.starts_with("__Host-ao="));
        pair.to_owned()
    }

    fn stale_basic(&self, path: &str, cookie: &str, status: u16) -> ureq::Response {
        let encoded = STANDARD.encode("admin:old-shared-password");
        expect(
            self.agent
                .get(&format!("{}{path}", self.base))
                .set("Cookie", cookie)
                .set("Authorization", &format!("Basic {encoded}"))
                .call(),
            status,
        )
    }

    fn script(&self, name: &str, password: &str, status: u16) {
        let encoded = STANDARD.encode(format!("{name}:{password}"));
        let r = expect(
            self.agent
                .get(&format!("{}/hosts", self.base))
                .set("Authorization", &format!("Basic {encoded}"))
                .call(),
            status,
        );
        assert!(r.header("Set-Cookie").is_none());
    }
}

async fn with_server(basic: bool, test: impl FnOnce(Client) + Send + 'static) {
    with_options(basic, None, false, test).await;
}

async fn with_config(basic: bool, http_login: bool, test: impl FnOnce(Client) + Send + 'static) {
    with_options(basic, None, http_login, test).await;
}

async fn with_directory(
    basic: bool,
    directory: Option<ldap::Directory>,
    test: impl FnOnce(Client) + Send + 'static,
) {
    with_options(basic, directory, false, test).await;
}

async fn with_options(
    basic: bool,
    directory: Option<ldap::Directory>,
    http_login: bool,
    test: impl FnOnce(Client) + Send + 'static,
) {
    let mut st = crate::downloads::state(std::path::Path::new("."), ":memory:");
    Arc::get_mut(&mut st).unwrap().auth = Config::testing(directory, false, basic, http_login);
    let db = st.db.clone();
    {
        let mut c = db.lock().await;
        bootstrap(&mut c, "root", "first-password").unwrap();
        let data = r#"{"hostname":"LAB","installs":[{"name":"Demo","tool":"demo","user":"Alice"}]}"#;
        crate::db::ingest(&mut c, &serde_json::from_str(data).unwrap(), "127.0.0.1", now()).unwrap();
    }
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", socket.local_addr().unwrap());
    let app = crate::routes(st, false, true).into_make_service_with_connect_info::<SocketAddr>();
    let task = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(10))
        .build();
    tokio::task::spawn_blocking(move || test(Client { base, agent, db }))
        .await
        .unwrap();
    task.abort();
}

#[tokio::test]
async fn login_cookie_slides_expires_and_cannot_be_replayed_after_logout() {
    with_server(false, |client| {
        let r = client.get("/hosts", "", 303);
        assert_eq!(r.header("Location"), Some("/login"));
        assert!(r.header("WWW-Authenticate").is_none());
        assert!(client
            .get("/login", "", 200)
            .into_string()
            .unwrap()
            .contains("current-password"));
        // Without AO_BASIC_AUTH a Basic header (e.g. remembered by the browser
        // from an older version) is ignored: the request goes to the form.
        client.script("root", "first-password", 303);
        let start = std::time::Instant::now();
        let wrong = client.post("/login", "", "username=root&password=bad-secret", 401);
        assert!(start.elapsed() >= Duration::from_millis(240));
        assert!(wrong.header("Set-Cookie").is_none());
        let cookie = client.login("root", "first-password", "/");
        {
            let c = client.db.blocking_lock();
            let hash: Vec<u8> = c
                .query_row("SELECT id_hash FROM dashboard_sessions", [], |r| r.get(0))
                .unwrap();
            assert_eq!(hash, hash_id(cookie.split_once('=').unwrap().1));
            c.execute("UPDATE dashboard_sessions SET expires=?1", [now() + 120])
                .unwrap();
        }
        let page = client.get("/accounts", &cookie, 200);
        assert_eq!(page.header("Cache-Control"), Some("no-store"));
        assert_eq!(page.header("Referrer-Policy"), Some("same-origin"));
        let html = page.into_string().unwrap();
        assert!(html.contains("Odhlásit se") && html.contains("Přidat účet"));
        {
            let c = client.db.blocking_lock();
            let expires: i64 = c
                .query_row("SELECT expires FROM dashboard_sessions", [], |r| r.get(0))
                .unwrap();
            assert!(expires >= now() + 8 * 3600 - 10);
            c.execute("UPDATE dashboard_sessions SET expires=?1", [now()]).unwrap();
        }
        client.get("/hosts", &cookie, 303);
        client.post("/host/LAB/delete", &cookie, "confirm=LAB", 401);
        let fresh = client.login("root", "first-password", "/");
        assert_ne!(fresh, cookie);
        let logout = client.post("/logout", &fresh, "", 303);
        assert!(logout.header("Set-Cookie").unwrap().contains("Max-Age=0"));
        client.get("/hosts", &fresh, 303);
        let c = client.db.blocking_lock();
        for action in ["login", "login.failed", "logout"] {
            assert!(c
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM audit_log WHERE action=?1 AND actor='root' AND ip='127.0.0.1')",
                    [action],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap());
        }
    })
    .await;
}

#[tokio::test]
async fn forced_password_change_roles_revocation_and_account_guards() {
    with_server(true, |client| {
        let root = client.login("root", "first-password", "/");
        let edit = |data: &str, status| {
            client.post("/accounts", &root, data, status);
        };
        edit("action=block&username=root", 400);
        edit("action=role&username=root&role=reader", 400);
        edit("action=add&username=bob&role=reader&password=temporary-001", 303);
        edit("action=add&username=bob&role=admin&password=temporary-002", 400);
        let initial = client.login("bob", "temporary-001", "/password");
        let page = client.get("/hosts", &initial, 303);
        assert_eq!(page.header("Location"), Some("/password"));
        assert!(client
            .get("/password", &initial, 200)
            .into_string()
            .unwrap()
            .contains("dočasné heslo"));
        client.script("bob", "temporary-001", 401);
        client.post(
            "/password",
            &initial,
            "current=temporary-001&password=temporary-001&confirm=temporary-001",
            400,
        );
        client.post(
            "/password",
            &initial,
            "current=temporary-001&password=personal-001&confirm=personal-001",
            303,
        );
        client.get("/hosts", &initial, 303);
        let reader = client.login("bob", "personal-001", "/");
        for path in ["/accounts", "/audit", "/notifications", "/settings", "/host/LAB/delete", "/download/ao-agent.exe"] {
            client.get(path, &reader, 403);
        }
        // The management report was removed (WP-27).
        client.get("/report", &reader, 404);
        // Display preferences reach pages rendered from the database (blocking pool).
        let styled = client
            .get("/hosts", &format!("{reader}; ao_theme=dark; ao_rail=collapsed"), 200)
            .into_string()
            .unwrap();
        assert!(styled.starts_with(r#"<!doctype html><html lang="cs" data-theme="dark" data-rail="collapsed">"#));
        let r = client.get("/rail?set=collapsed", &reader, 303);
        assert!(r.header("Set-Cookie").unwrap().starts_with("ao_rail=collapsed;"));
        // The theme switch also works on the sign-in page, before signing in.
        let r = client.get("/theme?set=dark", "", 303);
        assert!(r.header("Set-Cookie").unwrap().starts_with("ao_theme=dark;"));
        let login = client.get("/login", "ao_theme=dark", 200).into_string().unwrap();
        assert!(login.starts_with(r#"<!doctype html><html lang="cs" data-theme="dark">"#));
        for path in [
            "/notifications/test",
            "/accounts",
            "/coverage/import",
            "/host/LAB/delete",
            "/host/LAB/unbind",
            "/finding/1",
        ] {
            client.post(path, &reader, "confirm=LAB", 403);
        }
        let html = client.get("/host/LAB", &reader, 200).into_string().unwrap();
        assert!(html.contains("čtenář") && !html.contains("/delete") && !html.contains("/accounts"));
        assert!(!client
            .get("/coverage", &reader, 200)
            .into_string()
            .unwrap()
            .contains("/coverage/import"));
        client.get("/user?name=Alice&token=secret-extra", &reader, 200);
        client.get("/user?name=secret-extra", &reader, 404);
        client.get("/export/hosts.csv", &reader, 200);
        edit("action=role&username=bob&role=admin", 303);
        client.get("/hosts", &reader, 303);
        let promoted = client.login("bob", "personal-001", "/");
        client.get("/accounts", &promoted, 200);
        edit("action=reset&username=bob&password=temporary-002", 303);
        client.get("/accounts", &promoted, 303);
        let reset = client.login("bob", "temporary-002", "/password");
        client.post("/host/LAB/delete", &reset, "confirm=LAB", 403);
        client.post(
            "/password",
            &reset,
            "current=temporary-002&password=personal-002&confirm=personal-002",
            303,
        );
        let other = client.login("bob", "personal-002", "/");
        edit("action=block&username=bob", 303);
        client.get("/accounts", &other, 303);
        client.script("bob", "personal-002", 401);
        edit("action=block&username=root", 400);
        edit("action=unblock&username=bob", 303);
        client.script("bob", "personal-002", 200);
        client.post("/host/LAB/delete", &root, "confirm=LAB", 303);
        let audit = client.get("/audit", &root, 200).into_string().unwrap();
        for expected in [
            "host.view",
            "user.view",
            "Alice",
            "export",
            "hosts.csv",
            "host.delete",
            "account.add.reader",
            "account.password",
            "account.role.admin",
            "account.block",
            "account.unblock",
            "account.reset",
            "login.basic",
            "login.failed",
        ] {
            assert!(audit.contains(expected), "{expected}");
        }
        for secret in [
            "secret-extra",
            "personal-",
            "temporary-",
            "first-password",
            root.split_once('=').unwrap().1,
            reader.split_once('=').unwrap().1,
            &STANDARD.encode("bob:personal-002"),
        ] {
            assert!(!audit.contains(secret));
        }
        let filtered = client.get("/audit?q=host.delete", &root, 200).into_string().unwrap();
        assert!(filtered.contains("host.delete") && !filtered.contains("account.reset"));
        let c = client.db.blocking_lock();
        let recorded: String = c
            .query_row(
                "SELECT group_concat(actor || ip || action || target) FROM audit_log",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for secret in [
            "secret-extra",
            "personal-",
            "temporary-",
            "first-password",
            root.split_once('=').unwrap().1,
        ] {
            assert!(!recorded.contains(secret));
        }
        for (actor, action, target) in [
            ("root", "host.delete", "LAB"),
            ("bob", "user.view", "Alice"),
            ("bob", "export", "hosts.csv"),
        ] {
            assert_eq!(
                c.query_row(
                    "SELECT count(*) FROM audit_log WHERE actor=?1 AND action=?2 AND target=?3 AND ip='127.0.0.1'",
                    [actor, action, target],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                1
            );
        }
    })
    .await;
}

#[tokio::test]
async fn csrf_limits_and_failed_audit_roll_back_changes() {
    with_server(true, |client| {
        let root = client.login("root", "first-password", "/");
        for path in ["/login", "/password", "/accounts", "/logout", "/host/LAB/delete"] {
            expect(
                client
                    .agent
                    .post(&format!("{}{path}", client.base))
                    .set("Cookie", &root)
                    .set("Origin", "http://127.0.0.1:1")
                    .call(),
                403,
            );
        }
        {
            let c = client.db.blocking_lock();
            c.execute_batch(
                "CREATE TRIGGER fail_log BEFORE INSERT ON audit_log WHEN NEW.action='host.delete'
                BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;",
            )
            .unwrap();
        }
        client.post("/host/LAB/delete", &root, "confirm=LAB", 500);
        client.get("/host/LAB", &root, 200);
        {
            let c = client.db.blocking_lock();
            for _ in 0..5 {
                audit(&c, "root", "127.0.0.1", "login.failed", "").unwrap();
            }
        }
        client.post("/login", "", "username=root&password=first-password", 429);
        client.script("root", "first-password", 429);
        client.get("/hosts", &root, 200);
    })
    .await;
}

#[test]
fn upgrade_existing_database_bootstraps_once_and_cleanup_keeps_accounts() {
    let mut c = Connection::open_in_memory().unwrap();
    for migration in &crate::db::MIGRATIONS[..14] {
        c.execute_batch(migration).unwrap();
    }
    c.execute_batch("PRAGMA user_version=14; INSERT INTO hosts(hostname,first_seen,last_seen) VALUES('KEEP',1,2)")
        .unwrap();
    crate::db::migrate(&mut c).unwrap();
    assert!(bootstrap(&mut c, "admin", "").is_err());
    bootstrap(&mut c, "original", "first-password").unwrap();
    bootstrap(&mut c, "other", "different-password").unwrap();
    bootstrap(&mut c, "original", "").unwrap();
    assert!(crate::db::host_exists(&c, "KEEP"));
    let at = now();
    c.execute("UPDATE audit_log SET at=?1", [at - 8 * 86400]).unwrap();
    audit(&c, "original", "127.0.0.1", "login", "").unwrap();
    c.execute(
        "INSERT INTO dashboard_sessions(id_hash,username,expires) VALUES(zeroblob(32),'original',?1)",
        [at],
    )
    .unwrap();
    crate::db::cleanup(&c, at, 7).unwrap();
    let count = |table| {
        c.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(count("audit_log"), 1);
    assert_eq!(count("dashboard_sessions"), 0);
    assert_eq!(count("accounts"), 1);
    let (_, stored, _) = credentials(&c, "original", "127.0.0.1".into()).unwrap().unwrap();
    assert!(stored.matches("first-password") && !stored.matches("different-password"));
    assert_ne!(stored.salt, Password::new("first-password").unwrap().salt);
}

#[test]
fn http_sign_in_from_other_hosts_needs_the_explicit_switch() {
    // (https, loopback, AO_ALLOW_HTTP_LOGIN)
    assert!(reachable(true, false, false));
    assert!(reachable(false, true, false));
    assert!(!reachable(false, false, false));
    assert!(reachable(false, false, true));
}

#[tokio::test]
async fn plain_http_sign_in_uses_a_cookie_browsers_keep_without_tls() {
    with_config(false, true, |client| {
        let page = client.get("/login", "", 200).into_string().unwrap();
        assert!(page.contains("Nešifrované přihlášení"));
        let r = client.post("/login", "", "username=root&password=first-password", 303);
        let cookie = r.header("Set-Cookie").unwrap().to_owned();
        assert!(cookie.starts_with("ao=") && cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("Secure") && !cookie.contains("__Host-"));
        let pair = cookie.split(';').next().unwrap();
        // The session works with the plain cookie and not under the TLS name.
        client.get("/hosts", pair, 200);
        let tls_name = format!("__Host-{pair}");
        assert_eq!(client.get("/hosts", &tls_name, 303).header("Location"), Some("/login"));
        let out = client.post("/logout", pair, "", 303);
        assert!(out.header("Set-Cookie").unwrap().starts_with("ao=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"));
        assert_eq!(client.get("/hosts", pair, 303).header("Location"), Some("/login"));
    })
    .await;
}

#[tokio::test]
async fn without_the_switch_the_login_page_has_no_plain_warning() {
    with_server(false, |client| {
        let page = client.get("/login", "", 200).into_string().unwrap();
        assert!(!page.contains("Nešifrované přihlášení"));
    })
    .await;
}

#[tokio::test]
async fn remembered_basic_credentials_do_not_block_the_sign_in_form() {
    with_server(false, |client| {
        // The browser still sends Basic from the old shared password.
        assert_eq!(client.stale_basic("/", "", 303).header("Location"), Some("/login"));
        let cookie = client.login("root", "first-password", "/");
        assert!(client.stale_basic("/hosts", &cookie, 200).into_string().unwrap().contains("LAB"));
    })
    .await;
}
