//! Agent health for `ao-agent status`: written by the running agent after
//! every delivery attempt, read by an administrator on the station.
//!
//! The file lives next to the spool (C:\ProgramData\AIObservatory\status.json).
//! It holds no inventory or events, only counters, times and the last error.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

/// How the process watcher sees process starts.
pub static COLLECTOR: AtomicU8 = AtomicU8::new(0);
pub const COLLECTOR_ETW: u8 = 1;
pub const COLLECTOR_SNAPSHOT: u8 = 2;
pub const COLLECTOR_ETW_KERNEL: u8 = 3;

pub fn collector_name(v: u8) -> &'static str {
    match v {
        COLLECTOR_ETW_KERNEL => "ETW jádra (zachytí i velmi krátké příkazy včetně příkazového řádku)",
        COLLECTOR_ETW => "ETW Kernel-Process (zachytí i velmi krátké příkazy, jejich příkazový řádek může chybět)",
        COLLECTOR_SNAPSHOT => "snímkování po 2 s (ETW nedostupné, krátké příkazy mohou chybět)",
        _ => "zatím nespuštěno",
    }
}

/// Whether browser traffic with AI services is measured (WP-31).
pub static WEB_TRAFFIC: AtomicU8 = AtomicU8::new(0);
pub const WEB_ON: u8 = 1;
/// DNS-Client ETW did not start, so no address can be attributed.
pub const WEB_NO_DNS: u8 = 2;
/// The kernel network session did not start (e.g. all system logger
/// sessions taken, at most 8, some by security software).
pub const WEB_NO_NET: u8 = 3;

pub fn web_traffic_name(v: u8) -> &'static str {
    match v {
        WEB_ON => "měří se (síťové ETW jádra)",
        WEB_NO_DNS => "neměří se, události DNS klienta (ETW) nejsou k dispozici; weby AI jen z DNS cache",
        WEB_NO_NET => "neměří se, síťovou relaci ETW nešlo spustit (obsazené relace?); weby AI jen z DNS",
        _ => "zatím nespuštěno (starší verze agenta měření nemá)",
    }
}

pub fn set_web_traffic(v: u8) {
    WEB_TRAFFIC.store(v, Ordering::Relaxed);
}

pub fn web_traffic() -> u8 {
    WEB_TRAFFIC.load(Ordering::Relaxed)
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(default)]
pub struct AgentStatus {
    /// `WEB_*`; 0 in files written by older versions.
    pub web_traffic: u8,
    pub version: String,
    pub pid: u32,
    pub started_at: i64,
    pub collector: u8,
    pub last_attempt: i64,
    pub last_ok: i64,
    pub last_error: String,
    pub failures: u32,
    /// Events waiting in the spool after the last attempt.
    pub pending_events: usize,
    pub server: String,
    /// Folders and registry keys watched for settings changes.
    pub watched: usize,
    /// Last extra report after a settings change.
    pub last_extra: i64,
    /// `Report.state` of the last report the server confirmed (WP-25).
    pub last_state: String,
    pub last_state_at: i64,
    /// Last confirmed report that was not a regular one (start, stop, ...).
    pub last_transition: String,
    pub last_transition_at: i64,
}

impl AgentStatus {
    /// The server confirmed a report with this `Report.state`.
    pub fn note_state(&mut self, state: &str, at: i64) {
        self.last_state = state.into();
        self.last_state_at = at;
        if !state.is_empty() {
            self.last_transition = state.into();
            self.last_transition_at = at;
        }
    }
}

/// Czech description of a `Report.state` value for the console.
pub fn state_label(s: &str) -> &'static str {
    match s {
        proto::state::REGULAR => "běžné hlášení",
        proto::state::START => "start agenta",
        proto::state::STOP => "zastavení služby",
        proto::state::SHUTDOWN => "vypnutí nebo restart Windows",
        proto::state::RESUME => "probuzení nebo skok hodin (např. obnova snapshotu)",
        _ => "neznámý stav",
    }
}

pub fn path_next_to(spool: &Path) -> PathBuf {
    spool.with_file_name("status.json")
}

pub fn save(path: &Path, s: &AgentStatus) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(s).unwrap_or_default())?;
    std::fs::rename(&tmp, path)
}

pub fn load(path: &Path) -> Option<AgentStatus> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn set_collector(v: u8) {
    COLLECTOR.store(v, Ordering::Relaxed);
}

pub fn collector() -> u8 {
    COLLECTOR.load(Ordering::Relaxed)
}

/// "5 míst" with the Czech plural; 0 means the watcher is not running.
pub fn places(n: usize) -> String {
    match n {
        0 => "neběží (spustí se po prvním skenu; starší verze agenta ho nemá)".into(),
        1 => "1 místo".into(),
        2..=4 => format!("{n} místa"),
        _ => format!("{n} míst"),
    }
}

/// "před 3 min" style age for the console.
pub fn age(ts: i64, now: i64) -> String {
    if ts <= 0 {
        return "nikdy".into();
    }
    let d = (now - ts).max(0);
    match d {
        0..=59 => format!("před {d} s"),
        60..=3599 => format!("před {} min", d / 60),
        3600..=86399 => format!("před {} h {} min", d / 3600, d % 3600 / 60),
        _ => format!("před {} dny", d / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_old_file() {
        let dir = std::env::temp_dir().join(format!("ao-test-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = path_next_to(&dir.join("spool.json"));
        assert!(load(&p).is_none());
        let s = AgentStatus { version: "3+x".into(), last_ok: 5, last_error: "boom".into(), failures: 2, ..Default::default() };
        save(&p, &s).unwrap();
        assert_eq!(load(&p).unwrap(), s);
        // A file from another version with unknown or missing fields still loads.
        std::fs::write(&p, r#"{"version":"old","future":1}"#).unwrap();
        assert_eq!(load(&p).unwrap().version, "old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ages() {
        let now = 1_800_000_000;
        assert_eq!(age(0, now), "nikdy");
        assert_eq!(age(now - 30, now), "před 30 s");
        assert_eq!(age(now - 60, now), "před 1 min");
        assert_eq!(age(now - 3 * 60, now), "před 3 min");
        assert_eq!(age(now - 3700, now), "před 1 h 1 min");
        assert_eq!(age(now - 3 * 86400, now), "před 3 dny");
        assert_eq!(places(0), "neběží (spustí se po prvním skenu; starší verze agenta ho nemá)");
        assert_eq!(places(3), "3 místa");
        assert_eq!(places(42), "42 míst");
    }

    #[test]
    fn every_state_has_a_label() {
        for s in proto::state::ALL {
            assert_ne!(state_label(s), "neznámý stav", "{s:?}");
        }
        assert_eq!(state_label("later-version"), "neznámý stav");
    }

    #[test]
    fn web_traffic_states_have_names() {
        for v in [WEB_ON, WEB_NO_DNS, WEB_NO_NET] {
            assert!(!web_traffic_name(v).starts_with("zatím"), "{v}");
        }
        assert!(web_traffic_name(0).starts_with("zatím"));
        let old: AgentStatus = serde_json::from_str(r#"{"version":"old"}"#).unwrap();
        assert_eq!(old.web_traffic, 0);
    }
}
