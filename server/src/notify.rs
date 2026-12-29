//! Server-only notifications. The outbox contains data, never credentials or destinations.
mod delivery;
mod message;
mod page;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use chrono::{Local, NaiveTime};
use rusqlite::{params, Connection, OptionalExtension, Result};

use crate::{coverage, db, env};
use message::{Message, Risks};
pub use delivery::{expire, start};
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
    batch: i64,
    detail: Detail,
    digest: Option<NaiveTime>,
}

fn valid_url(s: &str) -> bool {
    s.parse::<axum::http::Uri>().is_ok_and(|uri|
        matches!(uri.scheme_str(), Some("http" | "https")) &&
        uri.host().is_some_and(|h| !h.is_empty()) &&
        uri.authority().is_some_and(|a| !a.as_str().contains('@')))
}

pub fn dashboard_url(listen: &str, https: bool, get: impl Fn(&str, &str) -> String) -> String {
    let scheme = if https { "https" } else { "http" };
    let address = match listen.parse::<std::net::SocketAddr>() {
        Ok(addr) if addr.ip().is_unspecified() =>
            format!("{}:{}", get("AO_DASHBOARD_HOST", "localhost"), addr.port()),
        _ => listen.to_owned(),
    };
    get("AO_DASHBOARD_URL", &format!("{scheme}://{address}"))
}

impl Config {
    pub fn from_env(listen: &str, https: bool) -> std::result::Result<Option<Self>, &'static str> {
        Self::parse(listen, https, env)
    }

    fn parse(listen: &str, https: bool, get: impl Fn(&str, &str) -> String)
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
        let dashboard = dashboard_url(listen, https, &get);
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
        let batch = get("AO_NOTIFY_BATCH","60").parse::<i64>().ok()
            .filter(|seconds| (0..86400).contains(seconds))
            .ok_or("AO_NOTIFY_BATCH vyžaduje 0 až 86 399 sekund.")?;
        let digest = match get("AO_DAILY_DIGEST", "").as_str() {
            "" => None,
            s if s.len()==5 => Some(NaiveTime::parse_from_str(s, "%H:%M")
                .map_err(|_| "AO_DAILY_DIGEST vyžaduje čas HH:MM.")?),
            _ => return Err("AO_DAILY_DIGEST vyžaduje čas HH:MM."),
        };
        Ok(Some(Self { destinations, dashboard: dashboard.trim_end_matches('/').into(), min, batch, detail, digest }))
    }

    pub fn station_refusal(&self, c: &Connection, host: &str, at: i64, missing: bool) -> Result<()> {
        let hostname = (self.detail != Detail::Counts).then(|| host.to_owned());
        let text = if missing { "pokus o hlášení bez klíče u svázané stanice" }
                   else { "pokus o hlášení s cizím klíčem" };
        self.queue(c, host, at, Message::StationKey { at, hostname, text: text.into() })
    }

    fn queue(&self, c: &Connection, host: &str, at: i64, data: Message) -> Result<()> {
        let payload = serde_json::to_string(&data)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let mut insert = c.prepare("INSERT INTO webhook_queue(hostname,payload,due,channel,created_at) VALUES (?1,?2,?3,?4,?3)")?;
        for dest in &self.destinations {
            insert.execute(params![host,payload,at,dest.channel.name()])?;
        }
        Ok(())
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Alert {
    counts: [usize; 4],
    users: BTreeSet<String>,
    risks: BTreeSet<(String,proto::Severity)>,
    include_host: bool,
}

impl Alert {
    pub fn record(&mut self, config: &Config, f: &proto::Finding) {
        let level = f.severity.rank();
        if level < config.min || f.is_mitigated() || db::informational(&f.code) { return; }
        self.counts[level as usize] += 1;
        self.include_host = config.detail != Detail::Counts;
        let code: String = f.code.chars().filter(|c| !c.is_control()).take(128).collect();
        self.risks.insert((code, f.severity));
        if config.detail == Detail::Users {
            if let Some(user) = f.user.as_ref().filter(|s| !s.is_empty()) {
                self.users.insert(user.chars().filter(|c| !c.is_control()).take(128).collect());
            }
        }
    }

    pub fn enqueue(self, c: &Connection, config: &Config, host: &str, at: i64) -> Result<()> {
        if self.counts == [0;4] { return Ok(()); }
        let payload = serde_json::to_string(&self)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        for dest in &config.destinations {
            let channel = dest.channel.name();
            // The first event fixes the deadline. A retry never reopens a window.
            let open: Option<i64> = c.query_row("SELECT id FROM webhook_queue
                WHERE channel=?1 AND batch_until>?2 AND created_at<=?2 AND attempts=0 AND part=0
                ORDER BY batch_until LIMIT 1", params![channel,at], |r| r.get(0)).optional()?;
            let id = match open {
                Some(id) => id,
                None => {
                    c.execute("INSERT INTO webhook_queue(hostname,payload,channel,created_at,batch_until,due)
                        VALUES ('','',?1,?2,?3,?3)", params![channel,at,at+config.batch])?;
                    c.last_insert_rowid()
                }
            };
            c.execute("INSERT INTO notification_events(job,hostname,payload) VALUES (?1,?2,?3)",
                params![id,host,payload])?;
        }
        Ok(())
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
    let mut risks = Risks::default();
    {
        let mut st = tx.prepare("SELECT code,hostname,MAX(
                CASE WHEN opened_at>=?1 AND opened_at<?2 THEN initial_level ELSE 0 END,
                CASE WHEN closed_at>=?1 AND closed_at<?2 THEN level ELSE 0 END)
            FROM finding_periods p JOIN finding_states s ON p.decision=s.id
            WHERE (opened_at>=?1 OR closed_at>=?1) AND code NOT IN (SELECT value FROM json_each(?3))")?;
        let mut rows = st.query(params![from,at,db::controls()])?;
        while let Some(row) = rows.next()? {
            let rank = row.get(2)?;
            if rank > 0 { risks.add(row.get(0)?,proto::Severity::from_rank(rank),row.get(1)?); }
        }
    }
    config.queue(&tx, "", at, Message::Digest {
        risks: risks.sorted(),
        from, at, opened, resolved, short_lived: short, stale_hosts: cov.stale, missing_hosts: cov.missing,
    })?;
    tx.execute("INSERT OR REPLACE INTO digest_schedule(id,last_sent) VALUES (1,?1)", [at])?;
    tx.commit()
}
