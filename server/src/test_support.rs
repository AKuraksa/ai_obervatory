//! Shared fixtures for server tests.
use super::*;

pub fn schema(version: usize) -> Connection {
    let c = Connection::open_in_memory().unwrap();
    // Before numbered migrations the base tables already existed.
    for sql in &db::MIGRATIONS[..version.max(1)] {
        c.execute_batch(sql).unwrap();
    }
    c.pragma_update(None, "user_version", version as i64).unwrap();
    c
}

pub fn state(dir: &std::path::Path, path: &str) -> Shared {
    let (db, reader) = connections(path).unwrap();
    Arc::new(AppState {
        require_station_key: false,
        tls_install: None,
        notifications: Default::default(),
        db, reader,
        token: "t".repeat(16),
        auth: auth::Config::local(),
        settings: settings::Live::testing(&[]),
        agent_dir: dir.to_path_buf(),
    })
}

pub const AUTH: &str = "Basic YWRtaW46dGVzdA=="; // admin:test

pub fn scripts(path: &str) -> Shared {
    let mut st = state(std::path::Path::new("."), path);
    let app = Arc::get_mut(&mut st).unwrap();
    app.auth = auth::Config::scripts(&app.db);
    app.token = "test-token-1234567890".into();
    st
}

pub async fn listen(st: &Shared) -> String {
    serve_local(routes(st.clone(), false, true)).await
}

pub async fn serve_local(router: Router) -> String {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", socket.local_addr().unwrap());
    let app = router.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    base
}

pub fn http_client() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(10))
        .build()
}

pub fn expect(result: std::result::Result<ureq::Response, ureq::Error>, status: u16) -> ureq::Response {
    let resp = match result {
        Ok(r) | Err(ureq::Error::Status(_, r)) => r,
        Err(e) => panic!("request failed: {e}"),
    };
    assert_eq!(resp.status(), status, "{}", resp.get_url());
    resp
}
