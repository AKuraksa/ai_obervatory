//! Server-only notifications. The outbox contains data, never credentials or destinations.
mod message;
mod page;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{Local, NaiveTime};
use rusqlite::{params, Connection, OptionalExtension, Result};

use crate::{coverage, db, env, Database};
use message::{Counts, Message};
pub use page::{dashboard, test_message};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Channel {
    Telegram, Slack, Discord, Teams, Json,
}

impl Channel {
    fn name(self) -> &'static str {
        match self {
            Self::Telegram => "Telegram",
            Self::Slack => "Slack",
            Self::Discord => "Discord",
            Self::Teams => "Teams",
            Self::Json => "JSON",
        }
    }
}

#[derive(Clone)]
struct Destination {
    channel: Channel,
    url: String,
    chat: String,
}

impl Destination {
    fn masked(&self) -> &'static str {
        match self.channel {
            Channel::Telegram => "bot…:***",
            Channel::Slack if self.url.starts_with("https://hooks.slack.com/") => "https://hooks.slack.com/…",
            Channel::Discord if self.url.starts_with("https://discord.com/") => "https://discord.com/…",
            _ if self.url.starts_with("https://") => "https://…",
            _ => "http://…",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Detail { Counts, Hosts, Users }

#[derive(Clone)]
pub struct Config {
    destinations: Vec<Destination>,
    dashboard: String,
    min: i64,
    detail: Detail,
    digest: Option<NaiveTime>,
}

fn valid_url(s: &str) -> bool {
    s.parse::<axum::http::Uri>().is_ok_and(|uri|
        matches!(uri.scheme_str(), Some("http" | "https")) &&
        uri.host().is_some_and(|h| !h.is_empty()) &&
        uri.authority().is_some_and(|a| !a.as_str().contains('@')))
}

impl Config {
    pub fn from_env(listen: &str) -> std::result::Result<Option<Self>, &'static str> {
        Self::parse(listen, env)
    }

    fn parse(listen: &str, get: impl Fn(&str, &str) -> String)
        -> std::result::Result<Option<Self>, &'static str> {
        let mut destinations = Vec::new();
        let token = get("AO_TELEGRAM_BOT_TOKEN", "");
        let chat = get("AO_TELEGRAM_CHAT_ID", "");
        if !token.is_empty() || !chat.is_empty() {
            if chat.trim().is_empty() || token.is_empty() ||
                !token.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b)) {
                eprintln!("Telegram vypnut. Zkontrolujte token bota a ID chatu.");
            } else {
                destinations.push(Destination {
                    channel: Channel::Telegram, chat,
                    url: format!("https://api.telegram.org/bot{token}/sendMessage"),
                });
            }
        }
        for (channel, key) in [
            (Channel::Slack, "AO_SLACK_WEBHOOK_URL"),
            (Channel::Discord, "AO_DISCORD_WEBHOOK_URL"),
            (Channel::Teams, "AO_TEAMS_WEBHOOK_URL"),
            (Channel::Json, "AO_WEBHOOK_URL"),
        ] {
            let url = get(key, "");
            if url.trim().is_empty() { continue; }
            if !valid_url(&url) {
                eprintln!("{} vypnut. Neplatná adresa {key}.", channel.name());
                continue;
            }
            destinations.push(Destination { channel, url, chat: String::new() });
        }
        if destinations.is_empty() { return Ok(None); }
        let address = match listen.parse::<std::net::SocketAddr>() {
            Ok(addr) if addr.ip().is_unspecified() =>
                format!("{}:{}", get("AO_DASHBOARD_HOST", "localhost"), addr.port()),
            _ => listen.to_owned(),
        };
        let dashboard = get("AO_DASHBOARD_URL", &format!("http://{address}"));
        if !valid_url(&dashboard) || dashboard.contains(['?', '#', '|', '<', '>', '"']) ||
            (destinations.iter().any(|d| d.channel == Channel::Discord) && dashboard.len() > 1400) ||
            (destinations.iter().any(|d| d.channel == Channel::Telegram) && crate::web::esc(&dashboard).len() > 3000) {
            return Err("Neplatná adresa AO_DASHBOARD_URL.");
        }
        let min = match get("AO_WEBHOOK_MIN", "high").as_str() {
            "info" => 0, "low" => 1, "medium" => 2, "high" => 3,
            _ => return Err("Neplatná úroveň AO_WEBHOOK_MIN."),
        };
        let detail = match get("AO_NOTIFY_DETAIL", "hosts").as_str() {
            "counts" => Detail::Counts, "hosts" => Detail::Hosts, "users" => Detail::Users,
            _ => return Err("Neplatná úroveň AO_NOTIFY_DETAIL."),
        };
        let digest = match get("AO_DAILY_DIGEST", "").as_str() {
            "" => None,
            s if s.len()==5 => Some(NaiveTime::parse_from_str(s, "%H:%M")
                .map_err(|_| "AO_DAILY_DIGEST vyžaduje čas HH:MM.")?),
            _ => return Err("AO_DAILY_DIGEST vyžaduje čas HH:MM."),
        };
        Ok(Some(Self { destinations, dashboard: dashboard.trim_end_matches('/').into(), min, detail, digest }))
    }

    fn queue(&self, c: &Connection, host: &str, at: i64, data: Message) -> Result<()> {
        let payload = serde_json::to_string(&data)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let mut insert = c.prepare("INSERT INTO webhook_queue(hostname,payload,due,channel) VALUES (?1,?2,?3,?4)")?;
        for dest in &self.destinations {
            insert.execute(params![host,payload,at,dest.channel.name()])?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Alert {
    counts: [usize; 4],
    users: BTreeSet<String>,
}

impl Alert {
    pub fn record(&mut self, config: &Config, f: &proto::Finding) {
        let level = f.severity.rank();
        if level < config.min || f.is_mitigated() || db::informational(&f.code) { return; }
        self.counts[level as usize] += 1;
        if config.detail == Detail::Users {
            if let Some(user) = f.user.as_ref().filter(|s| !s.is_empty()) {
                self.users.insert(user.chars().filter(|c| !c.is_control()).take(128).collect());
            }
        }
    }

    pub fn enqueue(self, c: &Connection, config: &Config, host: &str, at: i64) -> Result<()> {
        let total: usize = self.counts.iter().sum();
        if total == 0 { return Ok(()); }
        let [info,low,medium,high] = self.counts;
        config.queue(c,host,at,Message::Findings {
            at, total, counts: Counts { info,low,medium,high },
            hostname: (config.detail != Detail::Counts).then(|| host.to_owned()),
            users: (config.detail == Detail::Users).then(|| self.users.into_iter().collect()),
        })
    }
}

fn digest(c: &mut Connection, config: &Config, at: i64) -> Result<()> {
    let Some(time) = config.digest else { return Ok(()) };
    let local = |ts| chrono::DateTime::from_timestamp(ts,0).unwrap().with_timezone(&Local);
    let now = local(at);
    if now.time() < time { return Ok(()); }
    let tx = c.transaction()?;
    let last: Option<i64> = tx.query_row("SELECT last_sent FROM digest_schedule WHERE id=1",
        [], |r| r.get(0)).optional()?;
    if last.is_some_and(|prev| local(prev).date_naive() >= now.date_naive()) { return Ok(()); }
    // A first run starts at the configured minute, not immediately on installation.
    if last.is_none() && (now.time()-time).num_seconds() >= 60 { return Ok(()); }
    let from = last.unwrap_or(at-86400);
    let (opened, resolved, short): (i64,i64,i64) = tx.query_row(
        "SELECT COUNT(*) FILTER(WHERE opened_at>=?1 AND opened_at<?2 AND initial_level>0),
            COUNT(*) FILTER(WHERE closed_at>=?1 AND closed_at<?2 AND level>0),
            COUNT(*) FILTER(WHERE closed_at>=?1 AND closed_at<?2 AND level>0 AND closed_at-opened_at<86400)
         FROM finding_periods p JOIN finding_states s ON p.decision=s.id
         WHERE (opened_at>=?1 OR closed_at>=?1) AND code NOT IN (SELECT value FROM json_each(?3))",
        params![from,at,db::controls()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let cov = coverage::summary(&tx,at)?;
    config.queue(&tx, "", at, Message::Digest {
        from, at, opened, resolved, short_lived: short, stale_hosts: cov.stale, missing_hosts: cov.missing,
    })?;
    tx.execute("INSERT OR REPLACE INTO digest_schedule(id,last_sent) VALUES (1,?1)", [at])?;
    tx.commit()
}

// Keep credentials, response bodies and transport errors out of logs and the dashboard.
fn post(client: &ureq::Agent, dest: &Destination, body: &serde_json::Value)
    -> std::result::Result<(), String> {
    let response = match client.post(&dest.url).set("Content-Type","application/json")
        .send_string(&body.to_string()) {
        Ok(response) | Err(ureq::Error::Status(_,response)) => response,
        Err(ureq::Error::Transport(_)) => return Err("chyba spojení".into()),
    };
    if !(200..300).contains(&response.status()) {
        return Err(format!("HTTP {}", response.status()));
    }
    if dest.channel == Channel::Telegram {
        use std::io::Read;
        #[derive(serde::Deserialize)]
        struct Answer { ok: bool }
        if !serde_json::from_reader::<_,Answer>(response.into_reader().take(256*1024))
            .is_ok_and(|answer| answer.ok) {
            return Err("Telegram nepotvrdil doručení".into());
        }
    }
    Ok(())
}

fn deliver(db: &Database, config: &Config, dest: &Destination, client: &ureq::Agent,
    at: i64, log: impl Fn(&str)) -> Result<bool> {
    let channel = dest.channel.name();
    let job: Option<(i64,String,i64,u32)> = db.blocking_lock().query_row(
        "SELECT id,payload,attempts,part FROM webhook_queue WHERE channel=?1 AND due<=?2 ORDER BY due,id LIMIT 1",
        params![channel,at], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let Some((id,payload,attempts,part)) = job else { return Ok(false) };

    // No DB lock is held during rendering or network I/O.
    let mut failure = None;
    match serde_json::from_str::<Message>(&payload) {
        Ok(message) => {
            let parts = message.render(config,dest);
            let len = parts.len();
            for (index, body) in parts.iter().enumerate().skip(part as usize) {
                if let Err(reason) = post(client,dest,body) {
                    failure = Some(reason);
                    break;
                }
                // A failed later part must not resend earlier ones.
                if index+1 < len && db.blocking_lock().execute(
                    "UPDATE webhook_queue SET part=?2 WHERE id=?1", params![id,(index+1) as i64])? == 0 {
                    return Ok(true);
                }
            }
        }
        Err(_) => failure = Some("nečitelná zpráva ve frontě".into()),
    }
    let finished = crate::now();
    let mut c = db.blocking_lock();
    let tx = c.transaction()?;
    if let Some(reason) = failure {
        log(&format!("{channel} · zpráva {id} · pokus {}/3 selhal ({reason}).", attempts+1));
        tx.execute("INSERT INTO notification_status(channel,failed_at,error) VALUES (?1,?2,?3)
            ON CONFLICT(channel) DO UPDATE SET failed_at=?2,error=?3", params![channel,finished,reason])?;
        if attempts >= 2 {
            tx.execute("DELETE FROM webhook_queue WHERE id=?1", [id])?;
        } else {
            tx.execute("UPDATE webhook_queue SET attempts=attempts+1,due=?2 WHERE id=?1",
                params![id,finished+if attempts==0 { 5 } else { 30 }])?;
        }
    } else {
        tx.execute("INSERT INTO notification_status(channel,delivered_at) VALUES (?1,?2)
            ON CONFLICT(channel) DO UPDATE SET delivered_at=?2", params![channel,finished])?;
        tx.execute("DELETE FROM webhook_queue WHERE id=?1", [id])?;
    }
    tx.commit()?;
    Ok(true)
}

fn client(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(timeout).redirects(0).build()
}

pub fn start(db: Database, config: Config) {
    let config = std::sync::Arc::new(config);
    for index in 0..config.destinations.len() {
        let db = db.clone();
        let config = config.clone();
        std::thread::spawn(move || {
            let dest = &config.destinations[index];
            let client = client(Duration::from_secs(5));
            loop {
                match deliver(&db,&config,dest,&client,crate::now(),|line| eprintln!("{line}")) {
                    Ok(true) => continue,
                    Ok(false) => (),
                    Err(_) => eprintln!("{} · chyba databáze fronty.", dest.channel.name()),
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    }
    if config.digest.is_some() {
        std::thread::spawn(move || loop {
            if digest(&mut db.blocking_lock(), &config, crate::now()).is_err() {
                eprintln!("Denní souhrn se nepodařilo zařadit do fronty.");
            }
            std::thread::sleep(Duration::from_secs(10));
        });
    }
}
