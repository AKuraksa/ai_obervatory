//! Undelivered events kept on disk, so a service restart or reboot loses nothing.
//!
//! The spool holds only what the agent would have sent anyway (usage, activity,
//! web hits). It is written when a delivery fails and when the service stops,
//! read on start and removed after the next successful delivery. Its size is
//! capped: the least important activity goes first and is counted as dropped.

use std::io::Write;
use std::path::{Path, PathBuf};

use proto::{Activity, Usage, WebHit};
use serde::{Deserialize, Serialize};

/// Upper bound for the spool file.
pub const MAX_BYTES: usize = 1 << 20;
const FORMAT: u32 = 1;

pub fn default_path() -> PathBuf {
    crate::log::data_dir().join("spool.json")
}

/// Events gathered but not yet accepted by the server.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Pending {
    pub format: u32,
    /// Unix seconds when the undelivered window began.
    pub since: i64,
    pub dropped: u64,
    pub usage: Vec<Usage>,
    pub activity: Vec<Activity>,
    pub web: Vec<WebHit>,
}

impl Pending {
    pub fn is_empty(&self) -> bool {
        self.dropped == 0 && self.usage.is_empty() && self.activity.is_empty() && self.web.is_empty()
    }
}

/// Serialize, leaving out the least important activity until the result fits in `max` bytes.
pub fn encode(p: &Pending, max: usize) -> Vec<u8> {
    let mut p = p.clone();
    p.format = FORMAT;
    let full = serde_json::to_vec(&p).unwrap_or_default();
    if full.len() <= max {
        return full;
    }
    // Keep high severity first, then the oldest.
    let mut activity = std::mem::take(&mut p.activity);
    activity.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.ts.cmp(&b.ts)));
    // Reserve room for a larger dropped counter.
    let base = serde_json::to_vec(&p).map(|v| v.len()).unwrap_or(usize::MAX).saturating_add(20);
    let mut used = base;
    let mut kept = Vec::new();
    for a in activity {
        let len = serde_json::to_vec(&a).map(|v| v.len() + 1).unwrap_or(usize::MAX);
        if used.saturating_add(len) <= max {
            used += len;
            kept.push(a);
        } else {
            p.dropped += 1;
        }
    }
    if base > max {
        // Never happens with the agent's own limits; keep the file bounded anyway.
        p.dropped += (p.usage.len() + p.web.len()) as u64;
        p.usage.clear();
        p.web.clear();
    }
    kept.sort_by_key(|a| a.ts);
    p.activity = kept;
    serde_json::to_vec(&p).unwrap_or_default()
}

pub fn decode(bytes: &[u8]) -> Result<Pending, String> {
    let p: Pending = serde_json::from_slice(bytes).map_err(|e| format!("poškozený spool: {e}"))?;
    if p.format != FORMAT {
        return Err(format!("neznámý formát spoolu {}", p.format));
    }
    Ok(p)
}

/// Write the pending events, or remove the file when there is nothing to keep.
pub fn save(path: &Path, p: &Pending) -> std::io::Result<()> {
    if p.is_empty() {
        return remove(path);
    }
    let bytes = encode(p, MAX_BYTES);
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
pub fn load(path: &Path) -> Pending {
    let Ok(meta) = std::fs::metadata(path) else { return Pending::default() };
    let reject = |why: String| {
        crate::log!("spool {} ignorován: {why}", path.display());
        let _ = remove(path);
        Pending::default()
    };
    if !meta.is_file() || meta.len() > 2 * MAX_BYTES as u64 {
        return reject(format!("velikost {} B", meta.len()));
    }
    // Normal users may create files in ProgramData; never trust events they planted.
    if !crate::win::owner_trusted(path) {
        return reject("soubor nevytvořil agent ani správce".into());
    }
    match std::fs::read(path).map_err(|e| e.to_string()).and_then(|b| decode(&b)) {
        Ok(p) => p,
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

    fn sample() -> Pending {
        Pending {
            format: FORMAT,
            since: 1_700_000_000,
            dropped: 2,
            usage: vec![Usage { tool: "claude-code".into(), user: Some("TEST\\alice".into()), seconds: 120 }],
            activity: vec![act(1_700_000_010, Severity::Medium, "ping 127.0.0.1")],
            web: vec![WebHit { domain: "claude.ai".into(), service: "Claude".into(), samples: 3 }],
        }
    }

    #[test]
    fn roundtrip() {
        let path = tmp("roundtrip");
        save(&path, &sample()).unwrap();
        let back = load(&path);
        assert_eq!(back.since, 1_700_000_000);
        assert_eq!(back.dropped, 2);
        assert_eq!(back.usage[0].seconds, 120);
        assert_eq!(back.activity[0].cmdline, "ping 127.0.0.1");
        assert_eq!(back.web[0].samples, 3);
        assert!(!path.with_extension("json.tmp").exists());
    }

    #[test]
    fn empty_state_leaves_no_file() {
        let path = tmp("empty");
        save(&path, &sample()).unwrap();
        save(&path, &Pending::default()).unwrap();
        assert!(!path.exists());
        assert!(load(&path).is_empty());
    }

    #[test]
    fn missing_file_is_empty() {
        assert!(load(&tmp("missing")).is_empty());
    }

    #[test]
    fn corrupt_file_is_ignored_and_removed() {
        let path = tmp("corrupt");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(load(&path).is_empty());
        assert!(!path.exists());
        std::fs::write(&path, br#"{"format":99,"dropped":5}"#).unwrap();
        assert!(load(&path).is_empty());
    }

    #[test]
    fn leftover_temp_file_does_not_block_save() {
        let path = tmp("leftover");
        std::fs::write(path.with_extension("json.tmp"), b"garbage").unwrap();
        save(&path, &sample()).unwrap();
        assert_eq!(load(&path).activity.len(), 1);
    }

    #[test]
    fn size_limit_drops_low_severity_first() {
        let mut p = sample();
        p.dropped = 0;
        let long = "x".repeat(500);
        for i in 0..50 {
            p.activity.push(act(2_000 + i, Severity::Info, &format!("info {i} {long}")));
        }
        p.activity.push(act(3_000, Severity::High, &format!("high {long}")));
        let total = p.activity.len() as u64;
        let max = 8 * 1024;
        let bytes = encode(&p, max);
        assert!(bytes.len() <= max, "{} > {max}", bytes.len());
        let back = decode(&bytes).unwrap();
        assert!(back.activity.iter().any(|a| a.severity == Severity::High));
        assert!(back.activity.iter().any(|a| a.severity == Severity::Medium));
        assert_eq!(back.activity.len() as u64 + back.dropped, total);
        assert!(back.dropped > 0);
        assert!(back.activity.windows(2).all(|w| w[0].ts <= w[1].ts));
        assert_eq!(back.usage.len(), 1);
    }

    #[test]
    fn worst_case_collector_fits() {
        // 2000 activities with 600-character command lines, the collector's own maximum.
        let mut p = sample();
        let long = "y".repeat(600);
        p.activity = (0..2000).map(|i| act(i, Severity::Medium, &format!("{i} {long}"))).collect();
        let bytes = encode(&p, MAX_BYTES);
        assert!(bytes.len() <= MAX_BYTES);
        let back = decode(&bytes).unwrap();
        assert!(back.dropped > 0 && !back.activity.is_empty());
    }
}
