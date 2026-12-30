//! One worker per destination, FIFO except for urgent policy alerts. Every call attempts at most one HTTP request,
//! including retries and continuations of a split message.
use std::io::Read;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, Result};

use super::{digest, Channel, Config, Destination, Message};
use crate::Database;

const LIFETIME: i64 = 86400;

pub fn expire(c: &Connection, now: i64) -> Result<()> {
    // Also called by maintenance for channels that have since been disabled.
    let tx = c.unchecked_transaction()?;
    tx.execute("INSERT INTO notification_status(channel,dropped)
        SELECT channel,COUNT(*) FROM webhook_queue WHERE created_at<=?1 AND channel!='legacy'
        GROUP BY channel ON CONFLICT(channel) DO UPDATE SET dropped=dropped+excluded.dropped",
        [now-LIFETIME])?;
    tx.execute("DELETE FROM webhook_queue WHERE created_at<=?1 AND channel!='legacy'",[now-LIFETIME])?;
    tx.commit()
}

fn backoff(attempts: i64) -> i64 {
    match attempts {
        0 => 5, 1 => 30, 2 => 120, 3 => 600, 4 => 1800, _ => 3600,
    }
}

fn retry_after(value: &str, now: i64) -> Option<i64> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u32>() { return Some(seconds.into()); }
    let date = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some((date.timestamp()-now).max(0))
}

pub(super) struct Failure {
    pub(super) reason: String,
    wait: i64,
    permanent: bool,
}

impl Failure {
    fn new(reason: &str) -> Self { Self { reason: reason.into(), wait: 0, permanent: false } }
}

// Never retain callback URLs, response bodies or transport error strings.
pub(super) fn post(client: &ureq::Agent, dest: &Destination, body: &serde_json::Value, at: i64)
    -> std::result::Result<(), Failure> {
    let response = match client.post(&dest.url).set("Content-Type","application/json")
        .send_string(&body.to_string()) {
        Ok(response) | Err(ureq::Error::Status(_,response)) => response,
        Err(ureq::Error::Transport(_)) => return Err(Failure::new("chyba spojení")),
    };
    let status = response.status();
    if status == 429 {
        let header = response.header("Retry-After").and_then(|v| retry_after(v,at)).unwrap_or(0);
        let mut wait = header;
        if dest.channel == Channel::Telegram {
            #[derive(serde::Deserialize)]
            struct Error { parameters: Parameters }
            #[derive(serde::Deserialize)]
            struct Parameters { retry_after: u32 }
            if let Ok(error) = serde_json::from_reader::<_,Error>(response.into_reader().take(16384)) {
                wait = wait.max(error.parameters.retry_after.into());
            }
        }
        return Err(Failure { reason: "HTTP 429".into(), wait, permanent: false });
    }
    if !(200..300).contains(&status) {
        return Err(Failure {
            reason: format!("HTTP {status}"), wait: 0,
            permanent: (400..500).contains(&status) && status != 408,
        });
    }
    if dest.channel == Channel::Telegram {
        #[derive(serde::Deserialize)]
        struct Answer { ok: bool }
        if !serde_json::from_reader::<_,Answer>(response.into_reader().take(256*1024))
            .is_ok_and(|answer| answer.ok) {
            return Err(Failure::new("Telegram nepotvrdil doručení"));
        }
    }
    Ok(())
}

pub(super) fn deliver(db: &Database, config: &Config, dest: &Destination, client: &ureq::Agent,
    clock_ms: impl Fn() -> i64, log: impl Fn(&str)) -> Result<bool> {
    let channel = dest.channel.name();
    let now = clock_ms();
    let at = now / 1000;
    let (id,attempts,part,payload,events,created) = {
        let mut c = db.blocking_lock();
        let tx = c.transaction()?;
        config.flush_stops(&tx, at)?;
        tx.commit()?;
        super::flush_station_summary(&c, channel, at, config.detail)?;
        // Immediate policy alerts can overtake batches, but still respect the channel rate limit.
        let head = c.query_row("SELECT id,attempts,part,created_at,due,batch_until IS NOT NULL,
                COALESCE(next_send_ms,0)
            FROM webhook_queue LEFT JOIN notification_status USING(channel)
            WHERE channel=?1 ORDER BY (urgent=1 AND due<=?2) DESC,id LIMIT 1", params![channel,at], |r| Ok((
                r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,u32>(2)?,r.get::<_,i64>(3)?,
                r.get::<_,i64>(4)?,r.get::<_,bool>(5)?,r.get::<_,i64>(6)?
            ))).optional()?;
        let Some((id,attempts,part,created,due,batch,next)) = head else { return Ok(false) };
        if created <= at-LIFETIME {
            expire(&c,at)?;
            return Ok(true);
        }
        if at < due || now < next { return Ok(false); }
        let mut events = Vec::new();
        let payload = if batch {
            let mut st = c.prepare("SELECT hostname,payload FROM notification_events WHERE job=?1")?;
            events = st.query_map([id], |r| Ok((r.get(0)?,r.get(1)?)))?.collect::<Result<_>>()?;
            None
        } else {
            Some(c.query_row("SELECT payload FROM webhook_queue WHERE id=?1",[id],|r| r.get::<_,String>(0))?)
        };
        (id,attempts,part,payload,events,created)
    };

    let message = match payload {
        Some(json) => serde_json::from_str::<Message>(&json),
        None => Message::batch(created,events),
    };
    let result = match message {
        Ok(msg) => {
            let parts = msg.render(config,dest);
            match parts.get(part as usize) {
                Some(body) => post(client,dest,body,at).map(|_| part as usize+1 < parts.len()),
                // A stricter privacy setting can remove remaining parts after a restart.
                None => Ok(false),
            }
        }
        Err(_) => Err(Failure::new("nečitelná zpráva ve frontě")),
    };
    let finished_ms = clock_ms();
    let finished = finished_ms/1000;
    let spacing = if dest.channel == Channel::Telegram { 3000 } else { 1000 };
    let retry_ms = result.as_ref().err().map_or(0, |e| e.wait*1000);
    let mut c = db.blocking_lock();
    let tx = c.transaction()?;
    tx.execute("INSERT INTO notification_status(channel,next_send_ms) VALUES (?1,?2)
        ON CONFLICT(channel) DO UPDATE SET next_send_ms=?2",
        params![channel,finished_ms+spacing.max(retry_ms)])?;
    match result {
        Err(Failure { reason, wait, permanent }) => {
            log(&format!("{channel} · zpráva {id} · pokus {} selhal ({reason}).", attempts+1));
            tx.execute("UPDATE notification_status SET failed_at=?2,error=?3 WHERE channel=?1",
                params![channel,finished,reason])?;
            let due = (finished_ms+999)/1000 + backoff(attempts).max(wait);
            tx.execute("UPDATE webhook_queue SET attempts=attempts+1,due=?2,
                permanent_failures=permanent_failures+?3 WHERE id=?1",params![id,due,permanent])?;
            if tx.execute("DELETE FROM webhook_queue WHERE id=?1 AND permanent_failures>=3",[id])? == 1 {
                tx.execute("UPDATE notification_status SET dropped=dropped+1 WHERE channel=?1",[channel])?;
            }
        }
        Ok(true) => {
            tx.execute("UPDATE webhook_queue SET part=part+1,attempts=0,permanent_failures=0 WHERE id=?1",[id])?;
        }
        Ok(false) => {
            // Start the full quiet hour at delivery, even after a long outage.
            tx.execute("UPDATE station_key_alerts SET next_at=?2 WHERE job=?1",
                params![id,(finished_ms+999)/1000+super::STATION_INTERVAL])?;
            tx.execute("UPDATE notification_status SET delivered_at=?2 WHERE channel=?1",params![channel,finished])?;
            tx.execute("DELETE FROM webhook_queue WHERE id=?1",[id])?;
        }
    }
    tx.commit()?;
    Ok(true)
}

pub(super) fn client(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(timeout).redirects(0).build()
}

/// One worker per channel type. Each round takes the current settings, so a
/// channel saved on /settings starts or stops within a second, no restart.
pub fn start(st: crate::Shared) {
    for channel in [Channel::Telegram, Channel::Slack, Channel::Discord, Channel::Teams, Channel::Json] {
        let st = st.clone();
        std::thread::spawn(move || {
            let client = client(Duration::from_secs(5));
            loop {
                let config = st.notifications.get();
                let dest = config.as_ref().and_then(|c| c.destinations.iter().find(|d| d.channel == channel));
                if let (Some(config), Some(dest)) = (config.as_deref(), dest) {
                    match deliver(&st.db,config,dest,&client,|| chrono::Utc::now().timestamp_millis(),|line| eprintln!("{line}")) {
                        Ok(true) => continue,
                        Ok(false) => (),
                        Err(_) => eprintln!("{} · chyba databáze fronty.", channel.name()),
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    }
    std::thread::spawn(move || loop {
        if let Some(config) = st.notifications.get().filter(|c| c.digest.is_some()) {
            if digest(&mut st.db.blocking_lock(), &config, crate::now()).is_err() {
                eprintln!("Denní souhrn se nepodařilo zařadit do fronty.");
            }
        }
        std::thread::sleep(Duration::from_secs(10));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_plateaus_at_one_hour_and_accepts_http_dates() {
        assert_eq!((0..8).map(backoff).collect::<Vec<_>>(),[5,30,120,600,1800,3600,3600,3600]);
        assert_eq!(retry_after("Wed, 21 Oct 2015 07:28:00 GMT",1445412450),Some(30));
        assert_eq!(retry_after("invalid",0),None);
    }
}
