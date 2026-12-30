//! Server-only notifications. The outbox contains data, never credentials or destinations.
mod delivery;
mod message;
mod page;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{Local, NaiveTime};
use rusqlite::{params, Connection, OptionalExtension, Result};

use crate::{coverage, db};
use message::{Message, Risks};
pub use delivery::{expire, start};
pub use page::{dashboard, test_message};

const STATION_INTERVAL: i64 = 3600;
const STOPPED: &str = "station.stop";
const OFFLINE: &str = "station.missing";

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
    command_score: i64,
    batch: i64,
    stop_delay: u32,
    offline_hours: u32,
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

/// The active notification settings. Replaced as a whole when an administrator
/// saves them, the outbox stays untouched.
#[derive(Default)]
pub struct Live(std::sync::RwLock<Option<Arc<Config>>>);

impl Live {
    pub fn new(config: Option<Config>) -> Self {
        Self(std::sync::RwLock::new(config.map(Arc::new)))
    }

    pub fn get(&self) -> Option<Arc<Config>> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set(&self, config: Option<Config>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = config.map(Arc::new);
    }
}

/// A channel that was left out because its own settings are invalid.
pub struct Issue {
    pub channel: &'static str,
    pub message: String,
}

impl Config {
    #[cfg(test)]
    fn parse(listen: &str, https: bool, get: impl Fn(&str, &str) -> String)
        -> std::result::Result<Option<Self>, &'static str> {
        Self::build(listen, https, get, &mut Vec::new())
    }

    /// Invalid channels are skipped and listed in `issues`. Other invalid
    /// values reject the whole configuration.
    pub fn build(listen: &str, https: bool, get: impl Fn(&str, &str) -> String, issues: &mut Vec<Issue>)
        -> std::result::Result<Option<Self>, &'static str> {
        let mut destinations = Vec::new();
        let token = get("AO_TELEGRAM_BOT_TOKEN", "");
        let chat = get("AO_TELEGRAM_CHAT_ID", "");
        if !token.is_empty() || !chat.is_empty() {
            if chat.trim().is_empty() || token.is_empty() ||
                !token.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b)) {
                issues.push(Issue { channel: Channel::Telegram.name(),
                    message: "Telegram vypnut. Zkontrolujte token bota a ID chatu.".into() });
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
                issues.push(Issue { channel: channel.name(),
                    message: format!("{} vypnut. Neplatná adresa {key}.", channel.name()) });
                continue;
            }
            destinations.push(Destination { channel, url, chat: String::new() });
        }
        // Check the shared options even without a channel, so that saving
        // them from the dashboard cannot store a value that breaks later.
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
        let command_score = get("AO_NOTIFY_COMMAND_SCORE", "9").parse::<i64>().ok()
            .filter(|score| (0..=10).contains(score))
            .ok_or("AO_NOTIFY_COMMAND_SCORE vyžaduje celé číslo od 0 do 10.")?;
        let detail = match get("AO_NOTIFY_DETAIL", "hosts").as_str() {
            "counts" => Detail::Counts, "hosts" => Detail::Hosts, "users" => Detail::Users,
            _ => return Err("Neplatná úroveň AO_NOTIFY_DETAIL."),
        };
        let batch = get("AO_NOTIFY_BATCH","60").parse::<i64>().ok()
            .filter(|seconds| (0..86400).contains(seconds))
            .ok_or("AO_NOTIFY_BATCH vyžaduje 0 až 86 399 sekund.")?;
        let stop_delay = get("AO_NOTIFY_STOP_DELAY", "600").parse::<u32>()
            .map_err(|_| "AO_NOTIFY_STOP_DELAY vyžaduje celé nezáporné číslo sekund.")?;
        let offline_hours = get("AO_NOTIFY_OFFLINE_HOURS", "0").parse::<u32>()
            .map_err(|_| "AO_NOTIFY_OFFLINE_HOURS vyžaduje celé nezáporné číslo.")?;
        let digest = match get("AO_DAILY_DIGEST", "").as_str() {
            "" => None,
            s if s.len()==5 => Some(NaiveTime::parse_from_str(s, "%H:%M")
                .map_err(|_| "AO_DAILY_DIGEST vyžaduje čas HH:MM.")?),
            _ => return Err("AO_DAILY_DIGEST vyžaduje čas HH:MM."),
        };
        if destinations.is_empty() { return Ok(None); }
        Ok(Some(Self { destinations, dashboard: dashboard.trim_end_matches('/').into(), min, command_score, batch, stop_delay, offline_hours, detail, digest }))
    }

    pub fn command(&self, tx: &rusqlite::Transaction, host: &str, at: i64,
        a: &proto::Activity, rating: crate::score::Rating) -> Result<()> {
        if rating.score < self.command_score { return Ok(()); }
        // Throttle by server receipt time, even across restarts, agents and users.
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        hash.update(&(a.process.len() as u64).to_le_bytes());
        hash.update(a.process.as_bytes());
        hash.update(a.cmdline.as_bytes());
        let claimed = tx.prepare_cached("INSERT INTO command_alerts(hostname,fingerprint,next_at)
            VALUES (?1,?2,?3) ON CONFLICT(hostname,fingerprint) DO UPDATE SET next_at=excluded.next_at
            WHERE next_at<=?4")?.execute(params![host,hash.finish().as_ref(),at+3600,at])?;
        if claimed == 0 { return Ok(()); }
        let message = Message::Command {
            at, score: rating.score, label: rating.label.into(), count: a.count.into(),
            hostname: (self.detail != Detail::Counts).then(|| host.to_owned()),
            user: a.user.as_ref().filter(|s| self.detail == Detail::Users && !s.is_empty())
                .map(|s| s.chars().filter(|c| !c.is_control()).take(128).collect()),
        };
        for dest in &self.destinations {
            let id = enqueue_message(tx, dest.channel.name(), host, at, &message)?;
            tx.execute("UPDATE webhook_queue SET urgent=1 WHERE id=?1", [id])?;
        }
        Ok(())
    }

    pub fn schedule_stop(&self, tx: &rusqlite::Transaction, host: &str, at: i64) -> Result<()> {
        tx.execute("INSERT INTO pending_stops(hostname,due,include_host) VALUES (?1,?2,?3)",
            params![host,at+i64::from(self.stop_delay),self.detail != Detail::Counts])?;
        if self.stop_delay == 0 { self.flush_stops(tx, at)?; }
        Ok(())
    }

    // The first delivery worker to see a mature stop enqueues it for all
    // channels. Claim and enqueue atomically, outside the per-channel FIFO.
    pub fn flush_stops(&self, tx: &rusqlite::Transaction, at: i64) -> Result<()> {
        let mut due = tx.prepare_cached("SELECT hostname,include_host FROM pending_stops WHERE due<=?1 ORDER BY due")?;
        let hosts = due.query_map([at], |r| Ok((r.get::<_,String>(0)?, r.get::<_,bool>(1)?)))?
            .collect::<Result<Vec<_>>>()?;
        if hosts.is_empty() { return Ok(()); }
        tx.execute("DELETE FROM pending_stops WHERE due<=?1", [at])?;
        for (host, visible) in hosts {
            let mut alert = Alert::default();
            alert.add(self, STOPPED.into(), proto::Severity::High);
            alert.include_host &= visible;
            alert.enqueue(tx, self, &host, at)?;
        }
        Ok(())
    }

    pub fn offline_delay(&self) -> Option<i64> {
        (self.offline_hours > 0 && self.min <= proto::Severity::Medium.rank())
            .then_some(i64::from(self.offline_hours) * 3600)
    }

    pub fn station_refusal(&self, c: &Connection, host: &str, at: i64, missing: bool) -> Result<()> {
        // A delayed summary must not sit at the head of the channel's FIFO.
        let visible = self.detail != Detail::Counts;
        for dest in &self.destinations {
            let channel = dest.channel.name();
            let immediate: bool = c.query_row("INSERT INTO station_key_alerts
                (hostname,channel,next_at,pending,include_host) VALUES (?1,?2,?3,1,?4)
                ON CONFLICT(hostname,channel) DO UPDATE SET
                    pending=pending+1, include_host=?4 AND (pending=0 OR include_host)
                RETURNING pending=1 AND job IS NULL AND next_at<=?3",
                params![host,channel,at,visible], |r| r.get(0))?;
            if immediate {
                let text = if missing { "pokus o hlášení bez klíče u svázané stanice" }
                           else { "pokus o hlášení s cizím klíčem" };
                enqueue_station(c, channel, host, at, Message::StationKey {
                    at, count: 1, hostname: visible.then(|| host.to_owned()), text: text.into(),
                })?;
            }
        }
        Ok(())
    }

    fn queue(&self, c: &Connection, host: &str, at: i64, data: Message) -> Result<()> {
        for dest in &self.destinations {
            enqueue_message(c, dest.channel.name(), host, at, &data)?;
        }
        Ok(())
    }
}

/// Send one test message to `channel` right away, outside the outbox, so the
/// administrator can try values before saving them. Blocking, at most 5 s.
pub fn send_test(config: &Config, channel: &str) -> std::result::Result<(), String> {
    let dest = config.destinations.iter().find(|d| d.channel.name() == channel)
        .ok_or_else(|| String::from("kanál není nastaven"))?;
    let at = crate::now();
    let message = Message::Test { at, text: "Zkušební zpráva z AI Observatory (nastavení).".into() };
    let client = delivery::client(std::time::Duration::from_secs(5));
    for body in message.render(config, dest) {
        delivery::post(&client, dest, &body, at).map_err(|failure| failure.reason)?;
    }
    Ok(())
}

fn enqueue_message(c: &Connection, channel: &str, host: &str, at: i64, message: &Message) -> Result<i64> {
    let payload = serde_json::to_string(message)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    c.query_row("INSERT INTO webhook_queue(hostname,payload,due,channel,created_at)
        VALUES (?1,?2,?3,?4,?3) RETURNING id", params![host,payload,at,channel], |r| r.get(0))
}

// Both callers hold the writer lock and a transaction. The job reference keeps
// retries from creating another message for this station before delivery.
fn enqueue_station(c: &Connection, channel: &str, host: &str, at: i64, message: Message) -> Result<()> {
    let job = enqueue_message(c, channel, host, at, &message)?;
    c.execute("UPDATE station_key_alerts SET job=?3,pending=0,next_at=?4 WHERE hostname=?1 AND channel=?2",
        params![host,channel,job,at+STATION_INTERVAL])?;
    Ok(())
}

fn flush_station_summary(c: &Connection, channel: &str, at: i64, detail: Detail) -> Result<()> {
    let due = c.query_row("SELECT hostname,pending,include_host FROM station_key_alerts
        WHERE channel=?1 AND pending>0 AND job IS NULL AND next_at<=?2 ORDER BY next_at LIMIT 1",
        params![channel,at], |r| Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)? as usize,r.get::<_,bool>(2)?)))
        .optional()?;
    let Some((host,count,visible)) = due else { return Ok(()) };
    let tx = c.unchecked_transaction()?;
    let hostname = (visible && detail != Detail::Counts).then(|| host.clone());
    let text = format!("Další odmítnutá hlášení kvůli klíči stanice od poslední zprávy · {count}");
    enqueue_station(&tx, channel, &host, at, Message::StationKey { at, count, hostname, text })?;
    tx.commit()
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Alert {
    counts: [usize; 4],
    users: BTreeSet<String>,
    risks: BTreeSet<(String,proto::Severity)>,
    include_host: bool,
    #[serde(default)]
    policy_violation: bool,
}

impl Alert {
    pub fn offline(&mut self, config: &Config) {
        self.add(config, OFFLINE.into(), proto::Severity::Medium);
    }

    fn add(&mut self, config: &Config, code: String, severity: proto::Severity) {
        if severity.rank() < config.min { return; }
        self.counts[severity.rank() as usize] += 1;
        self.include_host = config.detail != Detail::Counts;
        self.risks.insert((code, severity));
    }

    pub fn record(&mut self, config: &Config, f: &proto::Finding) {
        let level = f.severity.rank();
        if level < config.min || f.is_mitigated() || db::informational(&f.code) { return; }
        let code: String = f.code.chars().filter(|c| !c.is_control()).take(128).collect();
        self.add(config, code, f.severity);
        if config.detail == Detail::Users {
            if let Some(user) = f.user.as_ref().filter(|s| !s.is_empty()) {
                self.users.insert(user.chars().filter(|c| !c.is_control()).take(128).collect());
            }
        }
    }

    pub fn enqueue(self, c: &Connection, config: &Config, host: &str, at: i64) -> Result<()> {
        self.queue_events(c, config, host, at, false)
    }

    pub fn immediate(mut self, c: &Connection, config: &Config, host: &str, at: i64) -> Result<()> {
        self.policy_violation = true;
        self.queue_events(c, config, host, at, true)
    }

    fn queue_events(self, c: &Connection, config: &Config, host: &str, at: i64, urgent: bool) -> Result<()> {
        if self.counts == [0;4] { return Ok(()); }
        let payload = serde_json::to_string(&self)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        for dest in &config.destinations {
            let channel = dest.channel.name();
            // The first event fixes the deadline. A retry never reopens a window.
            let open: Option<i64> = c.query_row("SELECT id FROM webhook_queue
                WHERE channel=?1 AND batch_until>?2 AND urgent=0 AND ?3=0 AND created_at<=?2 AND attempts=0 AND part=0
                ORDER BY batch_until LIMIT 1", params![channel,at,urgent], |r| r.get(0)).optional()?;
            let id = match open {
                Some(id) => id,
                None => {
                    c.execute("INSERT INTO webhook_queue(hostname,payload,channel,created_at,batch_until,due,urgent)
                        VALUES ('','',?1,?2,?3,?3,?4)", params![channel,at,if urgent {at} else {at+config.batch},urgent])?;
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
    let (critical, high) = tx.query_row("SELECT COALESCE(SUM(count) FILTER(WHERE score>=9),0),
        COALESCE(SUM(count) FILTER(WHERE score<9),0) FROM activity WHERE score>=7 AND ts>=?1 AND ts<?2",
        [from,at], |r| Ok((r.get(0)?,r.get(1)?)))?;
    // The highest-scoring occurrence supplies the label. Never export raw
    // arguments, arbitrary tags or station/user names in a daily digest.
    let top_commands = tx.prepare("WITH ranked AS (
        SELECT score, tags, severity, cmdline, chain, id,
               ROW_NUMBER() OVER (cmd ORDER BY score DESC,ts DESC,id DESC) AS position,
               SUM(count) OVER cmd AS total, MAX(ts) OVER cmd AS latest
        FROM activity WHERE score>=7 AND ts>=?1 AND ts<?2
        WINDOW cmd AS (PARTITION BY hostname,agent,process,cmdline)
    ) SELECT score,tags,severity,cmdline,chain,total,latest FROM ranked WHERE position=1
      ORDER BY score DESC,latest DESC,id DESC LIMIT 5")?
        .query_map([from,at], |r| {
            let text = |i: usize| r.get::<_,String>(i);
            let rating = crate::score::rate(&text(1)?,r.get(2)?,&text(3)?,&text(4)?);
            Ok(message::CommandSummary { score: r.get(0)?, label: rating.label.into(), count: r.get(5)?, last_seen: r.get(6)? })
        })?.collect::<Result<Vec<_>>>()?;
    config.queue(&tx, "", at, Message::Digest {
        critical, high, top_commands,
        risks: risks.sorted(),
        from, at, opened, resolved, short_lived: short, stale_hosts: cov.stale, missing_hosts: cov.missing,
    })?;
    tx.execute("INSERT OR REPLACE INTO digest_schedule(id,last_sent) VALUES (1,?1)", [at])?;
    tx.commit()
}
