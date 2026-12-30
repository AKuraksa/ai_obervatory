//! Undelivered events kept on disk, so a service restart or reboot loses nothing.
//!
//! The spool holds only what the agent would have sent anyway (usage, activity,
//! web hits), in two batches: `unsent`, a batch that already went out with a
//! report id but whose delivery was not confirmed, and `current`, events
//! gathered since. `unsent` is resent unchanged with the same id, so the server
//! can ignore it if the first attempt did arrive. The file is written when a
//! delivery fails and when the service stops, read on start and removed once
//! everything is delivered. Its size is capped: the least important activity
//! goes first and is counted as dropped.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use proto::{Activity, Usage, WebHit, WebUse};
use serde::{Deserialize, Serialize};

/// Upper bound for the spool file.
pub const MAX_BYTES: usize = 1 << 20;
const FORMAT: u32 = 2;

pub fn default_path() -> PathBuf {
    crate::log::data_dir().join("spool.json")
}

/// One batch of events.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Pending {
    /// Report id, set when the batch is first sent.
    pub id: String,
    /// Unix seconds of the window the batch covers.
    pub since: i64,
    pub until: i64,
    /// Commands left out because of the limits; `dropped_risky` is the part
    /// rated above info. Absent in spools written before it existed.
    pub dropped: u64,
    pub dropped_risky: u64,
    pub usage: Vec<Usage>,
    pub activity: Vec<Activity>,
    pub web: Vec<WebHit>,
    /// Browser traffic with AI services (WP-31). Absent in older spools.
    pub web_use: Vec<WebUse>,
}

impl Pending {
    pub fn is_empty(&self) -> bool {
        self.dropped == 0 && self.usage.is_empty() && self.activity.is_empty() && self.web.is_empty() && self.web_use.is_empty()
    }
}

/// Content of the spool file.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Spool {
    pub format: u32,
    pub unsent: Option<Pending>,
    pub current: Pending,
}

impl Spool {
    pub fn is_empty(&self) -> bool {
        self.unsent.as_ref().is_none_or(Pending::is_empty) && self.current.is_empty()
    }
}

/// 128 random bits as hex. std's `RandomState` is seeded from the OS per
/// instance; a counter and the clock keep ids apart even if it were not.
pub fn new_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(salt);
        h.write_u64(n);
        h.write_u128(t);
        h.write_u32(std::process::id());
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

fn size<T: Serialize>(v: &T) -> usize {
    serde_json::to_vec(v).map(|v| v.len()).unwrap_or(usize::MAX)
}

/// Shrink `p` until it serializes to at most `max` bytes, leaving out the least
/// important activity first (low severity, then the newest).
pub fn trim(p: &mut Pending, max: usize) {
    if size(p) <= max {
        return;
    }
    let mut activity = std::mem::take(&mut p.activity);
    activity.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.ts.cmp(&b.ts)));
    // Reserve room for a larger dropped counter.
    let base = size(p).saturating_add(20);
    let mut used = base;
    let mut kept = Vec::new();
    for a in activity {
        let len = size(&a).saturating_add(1);
        if used.saturating_add(len) <= max {
            used += len;
            kept.push(a);
        } else {
            p.dropped += 1;
            if a.severity > proto::Severity::Info {
                p.dropped_risky += 1;
            }
        }
    }
    if base > max {
        // Never happens with the agent's own limits; keep the file bounded anyway.
        p.dropped += (p.usage.len() + p.web.len() + p.web_use.len()) as u64;
        p.usage.clear();
        p.web.clear();
        p.web_use.clear();
    }
    kept.sort_by_key(|a| a.ts);
    p.activity = kept;
}

/// Serialize within `max` bytes. The unconfirmed batch may use half, the rest is for current events.
pub fn encode(s: &Spool, max: usize) -> Vec<u8> {
    let mut s = s.clone();
    s.format = FORMAT;
    let full = serde_json::to_vec(&s).unwrap_or_default();
    if full.len() <= max {
        return full;
    }
    let overhead = 64;
    let used = match &mut s.unsent {
        Some(u) => {
            trim(u, max / 2 - overhead);
            size(u)
        }
        None => 0,
    };
    trim(&mut s.current, max.saturating_sub(used + overhead));
    serde_json::to_vec(&s).unwrap_or_default()
}

pub fn decode(bytes: &[u8]) -> Result<Spool, String> {
    let s: Spool = serde_json::from_slice(bytes).map_err(|e| format!("poškozený spool: {e}"))?;
    if s.format != FORMAT {
        return Err(format!("neznámý formát spoolu {}", s.format));
    }
    Ok(s)
}

/// Write the spool, or remove the file when there is nothing to keep.
pub fn save(path: &Path, s: &Spool) -> std::io::Result<()> {
    if s.is_empty() {
        return remove(path);
    }
    let bytes = encode(s, MAX_BYTES);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Write a fresh file and rename it, so a crash never leaves half a spool.
    // A leftover temp file is removed first, so we never write into a file someone else created.
    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

pub fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Read the spool. A missing, oversized, foreign or corrupt file yields nothing;
/// the bad file is removed so it does not block later writes.
pub fn load(path: &Path) -> Spool {
    let Ok(meta) = std::fs::metadata(path) else { return Spool::default() };
    let reject = |why: String| {
        crate::log!("spool {} ignorován: {why}", path.display());
        let _ = remove(path);
        Spool::default()
    };
    if !meta.is_file() || meta.len() > 2 * MAX_BYTES as u64 {
        return reject(format!("velikost {} B", meta.len()));
    }
    // Normal users may create files in ProgramData; never trust events they planted.
    if !crate::win::owner_trusted(path) {
        return reject("soubor nevytvořil agent ani správce".into());
    }
    match std::fs::read(path).map_err(|e| e.to_string()).and_then(|b| decode(&b)) {
        Ok(mut s) => {
            // An unconfirmed batch must keep an id, or the server cannot deduplicate it.
            if let Some(u) = &mut s.unsent {
                if u.id.is_empty() {
                    u.id = new_id();
                }
            }
            s
        }
        Err(e) => reject(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::Severity;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ao-test-spool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("spool.json")
    }

    fn act(ts: i64, severity: Severity, cmd: &str) -> Activity {
        Activity {
            ts,
            user: Some("TEST\\alice".into()),
            agent: "claude-code".into(),
            process: "ping.exe".into(),
            cmdline: cmd.into(),
            chain: "claude.exe > ping.exe".into(),
            tags: vec!["network".into()],
            severity,
            count: 1,
        }
    }

    fn batch(cmd: &str) -> Pending {
        Pending {
            id: String::new(),
            since: 1_700_000_000,
            until: 1_700_000_900,
            dropped: 2,
            dropped_risky: 0,
            usage: vec![Usage { tool: "claude-code".into(), user: Some("TEST\\alice".into()), seconds: 120 }],
            activity: vec![act(1_700_000_010, Severity::Medium, cmd)],
            web: vec![WebHit { domain: "claude.ai".into(), service: "Claude".into(), samples: 3, browsers: ["Firefox".into()].into() }],
            web_use: vec![WebUse { browser: "Firefox".into(), domain: "claude.ai".into(), service: "Claude".into(), user: Some("TEST\\alice".into()), active_minutes: 4, bytes_sent: 9_000, bytes_received: 70_000 }],
        }
    }

    fn sample() -> Spool {
        let mut unsent = batch("ping 127.0.0.1");
        unsent.id = "0123456789abcdef0123456789abcdef".into();
        Spool { format: FORMAT, unsent: Some(unsent), current: batch("whoami") }
    }

    #[test]
    fn roundtrip_keeps_both_batches_and_id() {
        let path = tmp("roundtrip");
        // A temp file left by an interrupted save does not block the next one.
        std::fs::write(path.with_extension("json.tmp"), b"garbage").unwrap();
        save(&path, &sample()).unwrap();
        let back = load(&path);
        let u = back.unsent.unwrap();
        assert_eq!(u.id, "0123456789abcdef0123456789abcdef");
        assert_eq!(u.activity[0].cmdline, "ping 127.0.0.1");
        assert_eq!((u.since, u.until, u.dropped), (1_700_000_000, 1_700_000_900, 2));
        assert_eq!(back.current.activity[0].cmdline, "whoami");
        assert_eq!(back.current.usage[0].seconds, 120);
        assert_eq!(back.current.web[0].samples, 3);
        assert!(back.current.web[0].browsers.contains("Firefox"));
        assert_eq!((back.current.web_use[0].active_minutes, back.current.web_use[0].bytes_received), (4, 70_000));
        assert!(!path.with_extension("json.tmp").exists());
        // An unsent batch without an id gets one.
        let mut s = sample();
        s.unsent.as_mut().unwrap().id.clear();
        save(&path, &s).unwrap();
        assert_eq!(load(&path).unsent.unwrap().id.len(), 32);
    }

    #[test]
    fn ids_are_unique_hex() {
        let ids: std::collections::HashSet<String> = (0..1000).map(|_| new_id()).collect();
        assert_eq!(ids.len(), 1000);
        assert!(ids.iter().all(|i| i.len() == 32 && i.chars().all(|c| c.is_ascii_hexdigit())));
    }

    #[test]
    fn missing_empty_corrupt_or_old_file_is_empty() {
        let path = tmp("empty");
        assert!(load(&path).is_empty());
        // An empty state removes the file.
        save(&path, &sample()).unwrap();
        save(&path, &Spool::default()).unwrap();
        assert!(!path.exists());
        // A corrupt file is ignored and removed, an old format is ignored.
        std::fs::write(&path, b"{not json").unwrap();
        assert!(load(&path).is_empty());
        assert!(!path.exists());
        std::fs::write(&path, br#"{"format":1,"dropped":5}"#).unwrap();
        assert!(load(&path).is_empty());
        // A spool from before the risky counter loads with zero.
        std::fs::write(&path, br#"{"format":2,"current":{"since":1,"until":2,"dropped":7}}"#).unwrap();
        let s = load(&path);
        assert_eq!((s.current.dropped, s.current.dropped_risky), (7, 0));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn trim_drops_low_severity_first() {
        let mut p = batch("ping 127.0.0.1");
        p.dropped = 0;
        let long = "x".repeat(500);
        for i in 0..50 {
            p.activity.push(act(2_000 + i, Severity::Info, &format!("info {i} {long}")));
        }
        p.activity.push(act(3_000, Severity::High, &format!("high {long}")));
        let total = p.activity.len() as u64;
        let max = 8 * 1024;
        trim(&mut p, max);
        assert!(size(&p) <= max, "{} > {max}", size(&p));
        assert!(p.activity.iter().any(|a| a.severity == Severity::High));
        assert!(p.activity.iter().any(|a| a.severity == Severity::Medium));
        assert_eq!(p.activity.len() as u64 + p.dropped, total);
        assert!(p.dropped > 0);
        assert_eq!(p.dropped_risky, 0, "only info activity had to go");
        assert!(p.activity.windows(2).all(|w| w[0].ts <= w[1].ts));
        assert_eq!(p.usage.len(), 1);

        // With only risky activity, everything dropped is counted as risky.
        p.activity = (0..50).map(|i| act(2_000 + i, Severity::High, &format!("high {i} {long}"))).collect();
        p.dropped = 0;
        trim(&mut p, max);
        assert!(p.dropped > 0);
        assert_eq!(p.dropped_risky, p.dropped);
    }

    #[test]
    fn worst_case_fits() {
        // Two batches at the collector's own maximum: 2000 activities with 600-character command lines.
        let long = "y".repeat(600);
        let mut s = sample();
        for p in [s.unsent.as_mut().unwrap(), &mut s.current] {
            p.activity = (0..2000).map(|i| act(i, Severity::Medium, &format!("{i} {long}"))).collect();
        }
        let bytes = encode(&s, MAX_BYTES);
        assert!(bytes.len() <= MAX_BYTES);
        let back = decode(&bytes).unwrap();
        let u = back.unsent.unwrap();
        assert_eq!(u.id, "0123456789abcdef0123456789abcdef");
        assert!(u.dropped > 0 && !u.activity.is_empty());
        assert!(back.current.dropped > 0 && !back.current.activity.is_empty());
    }
}
