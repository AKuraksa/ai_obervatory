//! Station transitions use server receipt times, never the station clock.
use crate::notify::{Alert, Config};
use proto::state::{self, REGULAR, RESUME, SHUTDOWN, START, STOP};
use rusqlite::{params, Connection, OptionalExtension, Result, Transaction};

#[cfg(test)]
mod tests;

pub const STATES: [(&str, &str); 4] = [
    ("online", "Online"),
    ("shutdown", "Vypnuto"),
    ("stop", "Agent zastaven"),
    ("missing", "Nedostupná"),
];

fn event(tx: &Transaction, host: &str, at: i64, state: &str) -> Result<()> {
    tx.execute("INSERT INTO station_events(hostname,at,state) VALUES (?1,?2,?3)",
        params![host, at, state])?;
    Ok(())
}

pub fn record(tx: &Transaction, host: &str, report: &proto::Report, now: i64, ip: &str,
    https: bool, config: Option<&Config>) -> Result<()> {
    let previous = tx.query_row(
        "SELECT state,deadline,missing_recorded,boot_time FROM station_clock WHERE hostname=?1",
        [host], |r| Ok((r.get::<_,String>(0)?, r.get::<_,Option<i64>>(1)?,
            r.get::<_,bool>(2)?, r.get::<_,i64>(3)?))).optional()?;
    let state = match report.state.as_str() {
        s @ (START | RESUME | STOP | SHUTDOWN) => s,
        _ => REGULAR,
    };
    let transition = if let Some((old, deadline, recorded, boot)) = previous {
        // Only accepted reports reach this point. A duplicate stop neither
        // cancels the alert nor extends the original grace period.
        if old == STOP && state != STOP {
            // Honor the deadline even if the worker has not polled since it passed.
            if let Some(config) = config { config.flush_stops(tx, now)?; }
            tx.execute("DELETE FROM pending_stops WHERE hostname=?1", [host])?;
        }
        // A station may return between checks, or just after a server restart.
        let expired = deadline.filter(|&at| at <= now);
        if let Some(at) = expired.filter(|_| !recorded) {
            event(tx, host, at, "missing")?;
        }
        // Each estimate of the Windows boot time can be off by one second.
        let reboot = boot > 0 && report.boot_time > 0 && boot.abs_diff(report.boot_time) > 2;
        match state {
            STOP | SHUTDOWN => (state != old).then_some(state),
            START if reboot || expired.is_some() || old != START => Some(START),
            RESUME if old != RESUME => Some(RESUME),
            _ if expired.is_some() || state::is_final(&old) => Some(RESUME),
            _ => None,
        }
    } else {
        Some(if state == REGULAR { START } else { state })
    };
    // Final reports also identify the running binary, even without a new scan.
    let sha = &report.agent_sha256;
    let fingerprint = if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        sha.to_ascii_lowercase()
    } else {
        String::new()
    };
    tx.execute("INSERT INTO hosts(hostname,first_seen,last_seen,ip,https,reports,state,interval_s,boot_time,state_since,agent_sha256)
        VALUES (?1,?2,?2,?3,?4,1,?5,?6,?7,?2,?9)
        ON CONFLICT(hostname) DO UPDATE SET last_seen=?2,ip=?3,https=?4,reports=reports+1,
            state=?5,interval_s=?6,boot_time=?7,missing_recorded=0,offline_notified=0,
            agent_sha256=excluded.agent_sha256,
            state_since=CASE WHEN ?8 THEN ?2 ELSE COALESCE(state_since,last_seen) END",
        params![host,now,ip,https,state,report.interval_s,report.boot_time,transition.is_some(),fingerprint])?;
    if let Some(kind) = transition {
        event(tx, host, now, kind)?;
    }
    if transition == Some(STOP) {
        if let Some(config) = config { config.schedule_stop(tx, host, now)?; }
    }
    Ok(())
}

/// Persist the exact deadline once per gap, even if the check runs late.
/// Both flags live on the host so event retention cannot reopen a gap.
pub fn check(c: &mut Connection, now: i64, config: Option<&Config>) -> Result<()> {
    let tx = c.transaction()?;
    tx.execute("INSERT INTO station_events(hostname,at,state)
        SELECT hostname,deadline,'missing' FROM station_clock WHERE deadline<=?1 AND NOT missing_recorded", [now])?;
    tx.execute("UPDATE hosts SET missing_recorded=1 WHERE hostname IN (
        SELECT hostname FROM station_clock WHERE deadline<=?1 AND NOT missing_recorded)", [now])?;
    if let Some((config, delay)) = config.and_then(|cfg| cfg.offline_delay().map(|delay| (cfg, delay))) {
        let mut due = tx.prepare("SELECT hostname FROM station_clock
            WHERE deadline<?1 AND NOT offline_notified ORDER BY hostname")?;
        let hosts = due.query_map([now-delay], |r| r.get::<_,String>(0))?.collect::<Result<Vec<_>>>()?;
        for host in hosts {
            let mut alert = Alert::default();
            alert.offline(config);
            alert.enqueue(&tx, config, &host, now)?;
            tx.execute("UPDATE hosts SET offline_notified=1 WHERE hostname=?1", [&host])?;
        }
    }
    tx.commit()
}
