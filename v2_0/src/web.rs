//! Single-request TLS HTTP/1.1 subset. Bounded input, no keepalive or chunking.
use crate::{Result, Settings, contract, dashboard};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Channel = rustls::StreamOwned<rustls::ServerConnection, crate::transport::Timed>;
const SESSION: Duration = Duration::from_secs(8 * 3600);
#[derive(Default)]
struct Auth {
    session: Option<(String, Instant)>,
    attempts: Vec<Instant>,
}

struct Request {
    target: String,
    post: bool,
    cookie: String,
    body: String,
}

fn request(socket: &mut Channel, host: &str, origin: &str) -> Result<Request> {
    let mut buf = BufReader::new(socket.take(16384));
    let mut first = String::new();
    buf.read_line(&mut first)?;
    let fields: Vec<_> = first.trim_end().split(' ').collect();
    let [method, target, "HTTP/1.1"] = fields[..] else {
        return Err("request".into());
    };
    if !matches!(method, "POST" | "GET") || target.len() > 256 {
        return Err("request".into());
    }
    let mut headers = std::collections::HashMap::new();
    loop {
        let mut line = String::new();
        buf.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        let (key, value) = line.split_once(':').ok_or("header")?;
        if headers
            .insert(key.trim().to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
        {
            return Err("duplicate".into());
        }
    }
    let get = |key: &str| headers.get(key).map(String::as_str).unwrap_or("");
    if get("host") != host || headers.contains_key("transfer-encoding") {
        return Err("origin".into());
    }
    let mut body = Vec::new();
    if method == "POST" {
        if get("origin") != origin || get("content-type") != "application/x-www-form-urlencoded" {
            return Err("origin".into());
        }
        let len: usize = get("content-length").parse()?;
        if len > 2048 {
            return Err("size".into());
        }
        body.resize(len, 0);
        buf.read_exact(&mut body)?;
    }
    let cookie = get("cookie")
        .split(';')
        .find_map(|s| s.trim().strip_prefix("__Host-ao4="))
        .unwrap_or("")
        .to_string();
    Ok(Request {
        target: target.to_owned(),
        post: method == "POST",
        cookie,
        body: String::from_utf8(body)?,
    })
}

fn password(body: &str) -> Option<Vec<u8>> {
    let encoded = body.strip_prefix("password=")?;
    let mut value = Vec::new();
    let mut bytes = encoded.bytes();
    while let Some(c) = bytes.next() {
        value.push(match c {
            b'+' => b' ',
            b'%' => {
                ((bytes.next()? as char).to_digit(16)? * 16
                    + (bytes.next()? as char).to_digit(16)?) as u8
            }
            b'&' => return None,
            _ => c,
        });
    }
    Some(value)
}

fn send(s: &mut Channel, status: &str, kind: &str, extra: &str, body: &str) -> Result<()> {
    write!(
        s,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\r\n{extra}\r\n{body}",
        body.len()
    )?;
    Ok(())
}
fn redirect(s: &mut Channel, path: &str, cookie: Option<&str>) -> Result<()> {
    let mut extra = format!("Location: {path}\r\n");
    if let Some(value) = cookie {
        let ttl = if value.is_empty() {
            0
        } else {
            SESSION.as_secs()
        };
        extra.push_str(&format!(
            "Set-Cookie: __Host-ao4={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={ttl}\r\n"
        ));
    }
    send(s, "303 See Other", "text/html", &extra, "")
}

fn handle(s: &mut Channel, cfg: &Settings, state: &Mutex<Auth>) -> Result<()> {
    let host = cfg.endpoint.authority(cfg.endpoint.web);
    let Ok(req) = request(s, &host, &format!("https://{host}")) else {
        return send(s, "400 Bad Request", "text/html", "", "Neplatný požadavek.");
    };
    let mut html = |status, body: &str| send(s, status, "text/html", "", body);

    let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
    if !req.post {
        match path {
            "/style.css" => return send(s, "200 OK", "text/css", "", include_str!("style.css")),
            "/app.js" => return send(s, "200 OK", "text/javascript", "", include_str!("app.js")),
            "/favicon.ico" => return send(s, "204 No Content", "image/x-icon", "", ""),
            _ => (),
        }
    }
    let mut auth = state.lock().map_err(|_| "lock")?;
    let valid = auth
        .session
        .as_ref()
        .is_some_and(|(token, t)| t.elapsed() < SESSION && token == &req.cookie);
    match (req.post, path) {
        (true, "/login") => {
            auth.attempts
                .retain(|t| t.elapsed() < Duration::from_secs(60));
            if auth.attempts.len() >= 5 {
                return html(
                    "429 Too Many Requests",
                    &dashboard::login("Příliš mnoho pokusů. Počkejte jednu minutu."),
                );
            }
            auth.attempts.push(Instant::now());
            if !password(&req.body).is_some_and(|value| {
                pbkdf2::verify(
                    PBKDF2_HMAC_SHA256,
                    NonZeroU32::new(600_000).unwrap(),
                    &cfg.salt,
                    &value,
                    &cfg.digest,
                )
                .is_ok()
            }) {
                return html("401 Unauthorized", &dashboard::login("Nesprávné heslo."));
            }
            let token = contract::b(&contract::random());
            auth.attempts.clear();
            auth.session = Some((token.clone(), Instant::now()));
            redirect(s, "/", Some(&token))
        }
        (false, "/login") if !valid => html("200 OK", &dashboard::login("")),
        _ if !valid => redirect(s, "/login", None),
        (true, "/logout") => {
            auth.session = None;
            redirect(s, "/login", Some(""))
        }
        (false, "/login") => redirect(s, "/", None),
        (false, "/devices") => {
            drop(auth);
            match crate::devices::page(cfg, None) {
                Ok(content) => html("200 OK", &content),
                Err(_) => html("503 Service Unavailable", &dashboard::offline()),
            }
        }
        (true, "/invite") => match crate::devices::invite(cfg) {
            Ok(content) => html("200 OK", &content),
            Err(_) => html("503 Service Unavailable", &dashboard::offline()),
        },
        (false, "/windows") => {
            drop(auth);
            let Some(filter) = dashboard::Filter::parse(query) else {
                return html("400 Bad Request", "Neplatný filtr.");
            };
            match dashboard::windows(cfg, filter) {
                Ok(page) => html("200 OK", &page),
                Err(_) => html("503 Service Unavailable", &dashboard::offline()),
            }
        }
        (true, "/approve") => match crate::devices::approve(cfg, &req.body) {
            Ok(()) => redirect(s, "/devices", None),
            Err(_) => match crate::devices::page(
                cfg,
                Some(
                    "Schválení se nezdařilo. Zkontrolujte aktuální žádost, shodu otisku a jedinečné označení.",
                ),
            ) {
                Ok(content) => html("409 Conflict", &content),
                Err(_) => html("503 Service Unavailable", &dashboard::offline()),
            },
        },
        (false, "/") => {
            drop(auth);
            let Some(filter) = dashboard::Filter::parse(query) else {
                return html("400 Bad Request", "Neplatný filtr.");
            };
            match dashboard::render(cfg, filter) {
                Ok(page) => html("200 OK", &page),
                Err(_) => html("503 Service Unavailable", &dashboard::offline()),
            }
        }
        _ => html("404 Not Found", "Stránka neexistuje."),
    }
}

pub fn serve(cfg: Settings, tls: Arc<rustls::ServerConfig>) -> Result<()> {
    let listener = TcpListener::bind((cfg.endpoint.ip, cfg.endpoint.web))?;
    let shared = Arc::new((cfg, Mutex::new(Auth::default())));
    for socket in listener.incoming().flatten() {
        if Arc::strong_count(&shared) > 16 {
            continue;
        }
        let shared = shared.clone();
        let Ok(conn) = rustls::ServerConnection::new(tls.clone()) else {
            continue;
        };
        std::thread::spawn(move || {
            let mut socket = rustls::StreamOwned::new(conn, crate::transport::Timed::new(socket));
            let _ = handle(&mut socket, &shared.0, &shared.1);
            socket.conn.send_close_notify();
            let _ = socket.flush();
        });
    }
    Ok(())
}
