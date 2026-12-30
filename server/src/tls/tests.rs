use super::*;
use std::{fs, path::Path, process::Command};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

fn openssl() -> Command {
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("ProgramFiles") {
        // Prefer native Windows builds. MSYS can fail mounting its root in concurrent tests.
        let git = std::path::PathBuf::from(root).join("Git");
        for variant in ["ucrt64", "mingw64", "usr"] {
            let path = git.join(variant).join(r"bin\openssl.exe");
            if path.is_file() {
                return Command::new(path);
            }
        }
    }
    Command::new("openssl")
}

pub(crate) fn generate(dir: &Path) {
    let output = openssl().current_dir(dir).args(["req","-x509","-newkey","ec",
        "-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-days","1","-subj","/CN=localhost",
        "-addext","subjectAltName=IP:127.0.0.1,DNS:localhost",
        "-addext","basicConstraints=critical,CA:FALSE","-keyout","key.pem","-out","cert.pem"])
        .output().expect("OpenSSL is required for the TLS test");
    assert!(output.status.success(), "{}",String::from_utf8_lossy(&output.stderr));
}

#[test]
fn rejects_partial_missing_and_malformed_certificates_at_startup() {
    assert!(load("","","").unwrap().is_none());
    for (cert,key,http) in [("missing","",""),("","key",""),("","","127.0.0.1:8080"),
        ("missing.pem","key",""),("Cargo.toml","key","")] {
        assert!(load(cert,key,http).err().unwrap().contains("AO_TLS_CERT"));
    }
}

#[tokio::test]
async fn trusted_https_and_legacy_http_share_state_but_only_tls_serves_admin_pages() {
    let dir = std::env::temp_dir().join(format!("ao-tls-{}-{}",std::process::id(),crate::now()));
    fs::create_dir(&dir).unwrap();
    generate(&dir);
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let legacy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let secure = format!("https://{addr}");
    let http = format!("http://{}",legacy.local_addr().unwrap());
    let identity = load(cert.to_str().unwrap(),key.to_str().unwrap(),&http).unwrap().unwrap();
    let output = openssl().arg("x509").arg("-in").arg(&cert).args(["-noout","-fingerprint","-sha256"]).output().unwrap();
    let fingerprint = String::from_utf8(output.stdout).unwrap().split_once('=').unwrap().1.trim().replace(':',"").to_ascii_lowercase();
    assert_eq!(identity.pin,fingerprint);
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(&cert).unwrap()).unwrap();
    let client = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    fs::copy(&key,dir.join("old.pem")).unwrap();
    generate(&dir);
    for bad in ["old.pem","cert.pem","missing.key"] {
        assert!(load(cert.to_str().unwrap(),dir.join(bad).to_str().unwrap(),"").err().unwrap().contains("AO_TLS_KEY"));
    }
    fs::write(dir.join("ao-agent.exe"),[]).unwrap();
    fs::write(dir.join("ao-agent.version"),"test").unwrap();
    let mut st = crate::test_support::state(&dir,":memory:");
    let auth = crate::auth::Config::scripts(&st.db);
    Arc::get_mut(&mut st).unwrap().auth = auth;
    Arc::get_mut(&mut st).unwrap().tls_pin = Some(fingerprint.clone());
    Arc::get_mut(&mut st).unwrap().settings = crate::settings::Live::testing_at(&addr.to_string(), true, &[]);
    let (tx,rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(crate::serve(st,socket,Some(identity),Some(legacy),async { let _ = rx.await; }));
    // A client that never starts TLS must not stall others.
    let slow = TcpStream::connect(addr).await.unwrap();
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new().tls_config(Arc::new(client)).timeout(Duration::from_secs(5)).redirects(0).build();
        let send = |base: &str| {
            let mut request = agent.post(&format!("{base}/api/v1/report"))
                .set("Authorization","Bearer tttttttttttttttt").set("X-Forwarded-Proto","https");
            if base.starts_with("https://") {
                request = request.set(proto::station::HEADER,&"5a".repeat(32));
            }
            let response = request.send_string(r#"{"hostname":"LAB"}"#).unwrap();
            assert_eq!(response.status(),200);
        };
        assert!(matches!(agent.get(&format!("{http}/login")).call(),Err(ureq::Error::Status(404,_))));
        let login = agent.post(&format!("{secure}/login")).set("Origin",&secure)
            .send_form(&[("username","admin"),("password","test")]).unwrap();
        assert_eq!(login.status(),303);
        let cookie = login.header("Set-Cookie").unwrap().split(';').next().unwrap();
        let page = |path: &str| agent.get(&format!("{secure}{path}")).set("Cookie",cookie).call().unwrap().into_string().unwrap();
        assert!(page("/health").contains("version"));
        assert!(matches!(agent.get(&format!("{http}/hosts")).call(),Err(ureq::Error::Status(404,_))));
        send(&http);
        assert!(page("/hosts").contains("nešifrováno"));
        assert!(page("/host/LAB").contains("nešifrováno"));
        send(&secure);
        let html = page("/hosts");
        assert!(html.contains(&format!("--server {secure} --token TOKEN --pin {fingerprint}")));
        assert!(html.contains("HTTPS") && !html.contains("nešifrováno"));
        let detail = page("/host/LAB");
        let expected = proto::station::fingerprint(&"5a".repeat(32)).unwrap();
        assert!(detail.contains("HTTPS") && detail.contains(&proto::station::short(&expected)));
        assert!(html.contains(&format!("-Server {secure} -Pin {fingerprint}")));
        for (setting, expected) in [("https://127.0.0.1:9443/", "https://127.0.0.1:9443"), ("", secure.as_str())] {
            let saved = agent.post(&format!("{secure}/settings")).set("Cookie", cookie).set("Origin", &secure)
                .send_form(&[("group", "notify"), ("AO_DASHBOARD_URL", setting)]).unwrap();
            assert_eq!(saved.status(), 303);
            let html = page("/hosts");
            assert!(html.contains(&format!("-Server {expected} -Pin {fingerprint}")));
            assert!(html.contains(&format!("--server {expected} --token TOKEN --pin {fingerprint}")));
        }
        let downgrade = agent.post(&format!("{http}/api/v1/report")).set("Authorization","Bearer tttttttttttttttt")
            .send_string(r#"{"hostname":"LAB"}"#);
        assert!(matches!(downgrade,Err(ureq::Error::Status(403,_))));
        assert!(!page("/hosts").contains("nešifrováno"));
    }).await.unwrap();
    drop(slow);
    tx.send(()).unwrap();
    timeout(Duration::from_secs(5),task).await.unwrap().unwrap().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
