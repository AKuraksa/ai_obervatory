//! Last confirmed findings of a source that cannot be read right now.
//!
//! The server takes each report as the full picture of the station: a finding
//! missing from it is closed as resolved. When a settings file is locked by
//! the tool that writes it, the profile is not accessible or the file does not
//! parse, the agent cannot tell whether the risk is still there. Such a source
//! is reported as an error line, and its findings from the last successful
//! read go out unchanged (same code, detail and user, so the server keeps the
//! finding open) for at most `HOLD_S`. After that they are dropped and only
//! the error stays.
//!
//! A source that does not exist, or that was read and holds no risk, closes
//! its findings at once. The memory lives in the process only: after a restart
//! of the service nothing is held.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use proto::Finding;

use crate::watch;

/// How long findings of an unreadable source are still sent.
pub const HOLD_S: i64 = 24 * 3600;

/// A source that exists but could not be read or parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// The profile the source belongs to; None for a machine-wide source.
    pub user: Option<String>,
    /// As in `Finding.source`. A folder covers everything below it.
    pub source: String,
    pub error: String,
}

/// A source that is read only because another one lists it (project settings
/// named in `.claude.json`). When `via` cannot be read, neither can `source`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Link {
    pub user: Option<String>,
    pub source: String,
    pub via: String,
}

/// Whether an I/O error means "the source is not there", which is not a failure.
pub fn absent(e: &std::io::Error) -> bool {
    // ERROR_INVALID_NAME, ERROR_BAD_PATHNAME, ERROR_DIRECTORY: a path that cannot
    // exist on this machine, e.g. a project path written by another system.
    matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) || matches!(e.raw_os_error(), Some(123 | 161 | 267))
}

/// Text of a settings file: `Ok(None)` when there is none (missing, or a
/// folder of that name), `Err` with a short reason when it exists but cannot
/// be read: locked, access denied, larger than `max` bytes or not UTF-8.
pub fn read_text(p: &Path, max: u64) -> Result<Option<String>, String> {
    let meta = match watch::metadata(p) {
        Ok(m) => m,
        Err(e) if absent(&e) => return Ok(None),
        Err(e) => return Err(io_reason(&e)),
    };
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > max {
        return Err(format!("soubor má {} B, víc než limit {} B, nečte se", meta.len(), max));
    }
    match watch::read_to_string(p) {
        Ok(s) => Ok(Some(s.trim_start_matches('\u{feff}').to_string())),
        Err(e) if absent(&e) => Ok(None),
        Err(e) => Err(io_reason(&e)),
    }
}

/// A short reason for an error line.
pub fn io_reason(e: &std::io::Error) -> String {
    match (e.kind(), e.raw_os_error()) {
        (std::io::ErrorKind::InvalidData, _) => "nejde přečíst: není v kódování UTF-8".into(),
        (_, Some(32 | 33)) => "nejde přečíst: soubor má otevřený a zamčený jiný program".into(),
        (_, Some(5)) => "nejde přečíst: přístup odepřen".into(),
        _ => format!("nejde přečíst: {e}"),
    }
}

type Key = (Option<String>, String);

#[derive(Default)]
pub struct Memory {
    /// Findings by user and `Finding.source`, with the time of the read that confirmed them.
    held: HashMap<Key, (i64, Vec<Finding>)>,
    /// Sources read through another one, by user and that other source.
    links: HashMap<Key, HashSet<String>>,
}

/// Whether a finding source (possibly several joined by " + ") comes from `failed`.
fn covers(failed: &str, source: &str) -> bool {
    source.split(" + ").any(|part| part == failed || part.strip_prefix(failed).is_some_and(|rest| rest.starts_with('\\')))
}

fn hours(secs: i64) -> String {
    match secs.max(0) / 60 {
        m if m < 60 => format!("{m} min"),
        m => format!("{} h", m / 60),
    }
}

impl Memory {
    /// Merge the last confirmed findings of the unreadable sources into
    /// `findings` and remember the rest. Returns one error line per source.
    pub fn apply(&mut self, findings: &mut Vec<Finding>, unreadable: &[Unreadable], links: &[Link], now: i64) -> Vec<String> {
        // A source listed by an unreadable one is unreadable too.
        let mut failed: Vec<(Key, usize)> = Vec::new();
        for (i, u) in unreadable.iter().enumerate() {
            failed.push(((u.user.clone(), u.source.clone()), i));
            for child in self.links.get(&(u.user.clone(), u.source.clone())).into_iter().flatten() {
                failed.push(((u.user.clone(), child.clone()), i));
            }
        }
        let failed_for = |user: &Option<String>, source: &str| failed.iter().find(|((fu, fs), _)| fu == user && covers(fs, source)).map(|(_, i)| *i);

        // Per unreadable source: how many findings are held and since when, or that they expired.
        let mut held_n = vec![0usize; unreadable.len()];
        let mut oldest = vec![now; unreadable.len()];
        let mut expired = vec![false; unreadable.len()];
        // What a source that was read says now is confirmed now. A finding from an
        // unreadable source (a partial read, or the note that a policy is invalid)
        // is sent but not remembered.
        let mut held: HashMap<Key, (i64, Vec<Finding>)> = HashMap::new();
        for f in findings.iter().filter(|f| failed_for(&f.user, &f.source).is_none()) {
            held.entry((f.user.clone(), f.source.clone())).or_insert_with(|| (now, Vec::new())).1.push(f.clone());
        }
        let mut present: HashSet<(Option<String>, String, String)> = findings.iter().map(|f| (f.user.clone(), f.code.clone(), f.detail.clone())).collect();
        for ((user, source), (at, list)) in self.held.drain() {
            let Some(i) = failed_for(&user, &source) else { continue };
            if now - at >= HOLD_S {
                expired[i] = true;
                continue;
            }
            for f in &list {
                if present.insert((f.user.clone(), f.code.clone(), f.detail.clone())) {
                    findings.push(f.clone());
                }
            }
            held_n[i] += list.len();
            oldest[i] = oldest[i].min(at);
            held.insert((user, source), (at, list));
        }
        self.held = held;

        let mut new_links: HashMap<Key, HashSet<String>> = HashMap::new();
        for l in links {
            new_links.entry((l.user.clone(), l.via.clone())).or_default().insert(l.source.clone());
        }
        for u in unreadable {
            let key = (u.user.clone(), u.source.clone());
            if let Some(old) = self.links.remove(&key) {
                new_links.insert(key, old);
            }
        }
        self.links = new_links;

        unreadable
            .iter()
            .enumerate()
            .map(|(i, u)| {
                let who = u.user.as_deref().map(|u| format!(" ({u})")).unwrap_or_default();
                let tail = if held_n[i] > 0 {
                    format!("; drženy poslední potvrzené nálezy ({}), přečteno před {}", held_n[i], hours(now - oldest[i]))
                } else if expired[i] {
                    "; poslední potvrzené nálezy jsou starší než 24 h a už se neposílají".to_string()
                } else {
                    String::new()
                };
                format!("{}{who}: {}{tail}", u.source, u.error)
            })
            .collect()
    }
}

/// The memory of this process.
pub fn memory() -> &'static Mutex<Memory> {
    static MEMORY: std::sync::OnceLock<Mutex<Memory>> = std::sync::OnceLock::new();
    MEMORY.get_or_init(Mutex::default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::Severity;

    fn finding(user: &str, code: &str, source: &str) -> Finding {
        Finding { tool: "claude-code".into(), user: Some(user.into()), severity: Severity::High, code: code.into(), detail: format!("{code} detail"), source: source.into(), ..Default::default() }
    }

    fn bad(user: &str, source: &str) -> Unreadable {
        Unreadable { user: Some(user.into()), source: source.into(), error: "soubor je zamčený".into() }
    }

    /// `Finding` has no `PartialEq`; the wire form is what the server compares.
    fn json(f: &[Finding]) -> String {
        serde_json::to_string(f).unwrap()
    }

    fn codes(f: &[Finding]) -> Vec<&str> {
        let mut v: Vec<&str> = f.iter().map(|f| f.code.as_str()).collect();
        v.sort();
        v
    }

    const S: &str = "%USERPROFILE%\\.claude\\settings.json";

    #[test]
    fn unreadable_source_keeps_its_findings_for_24_hours() {
        let mut m = Memory::default();
        let mut f = vec![finding("alice", "claude.bypass-permissions", S), finding("alice", "codex.yolo", "%USERPROFILE%\\.codex\\config.toml")];
        assert!(m.apply(&mut f, &[], &[], 1000).is_empty());

        // Locked: the finding goes out unchanged, with an error line. The other source is unaffected.
        let mut f = vec![finding("alice", "codex.yolo", "%USERPROFILE%\\.codex\\config.toml")];
        let errors = m.apply(&mut f, &[bad("alice", S)], &[], 1000 + 3600);
        assert_eq!(codes(&f), vec!["claude.bypass-permissions", "codex.yolo"]);
        let held: Vec<Finding> = f.iter().filter(|x| x.code == "claude.bypass-permissions").cloned().collect();
        assert_eq!(json(&held), json(&[finding("alice", "claude.bypass-permissions", S)]));
        assert_eq!(errors.len(), 1);
        assert!(errors[0].starts_with(&format!("{S} (alice): soubor je zamčený; drženy")), "{}", errors[0]);
        assert!(errors[0].contains("(1), přečteno před 1 h"), "{}", errors[0]);

        // Still failing: the age counts from the last successful read, not from the last report.
        let mut f = vec![];
        m.apply(&mut f, &[bad("alice", S)], &[], 1000 + HOLD_S - 1);
        assert_eq!(codes(&f), vec!["claude.bypass-permissions"]);
        let mut f = vec![];
        let errors = m.apply(&mut f, &[bad("alice", S)], &[], 1000 + HOLD_S);
        assert!(f.is_empty(), "{:?}", codes(&f));
        assert!(errors[0].contains("starší než 24 h"), "{}", errors[0]);
        // Once dropped, they do not come back while the file stays unreadable.
        let mut f = vec![];
        let errors = m.apply(&mut f, &[bad("alice", S)], &[], 1000 + HOLD_S + 60);
        assert!(f.is_empty());
        assert_eq!(errors, vec![format!("{S} (alice): soubor je zamčený")]);
    }

    #[test]
    fn readable_or_missing_source_closes_findings_at_once() {
        let mut m = Memory::default();
        let mut f = vec![finding("alice", "claude.bypass-permissions", S)];
        m.apply(&mut f, &[], &[], 0);
        // Read fine, no risk (or deleted: the scan reports neither a finding nor an error).
        let mut f = vec![];
        assert!(m.apply(&mut f, &[], &[], 10).is_empty());
        assert!(f.is_empty());
        let mut f = vec![];
        m.apply(&mut f, &[bad("alice", S)], &[], 20);
        assert!(f.is_empty(), "a closed finding must not come back on a later error");
    }

    #[test]
    fn repaired_source_reports_what_it_says_now() {
        let mut m = Memory::default();
        let mut f = vec![finding("alice", "claude.bypass-permissions", S)];
        m.apply(&mut f, &[], &[], 0);
        let mut f = vec![];
        m.apply(&mut f, &[bad("alice", S)], &[], 10);
        assert_eq!(codes(&f), vec!["claude.bypass-permissions"]);
        let mut f = vec![finding("alice", "claude.accept-edits", S)];
        assert!(m.apply(&mut f, &[], &[], 20).is_empty());
        assert_eq!(codes(&f), vec!["claude.accept-edits"]);
        // And that is what a later failure holds.
        let mut f = vec![];
        m.apply(&mut f, &[bad("alice", S)], &[], 30);
        assert_eq!(codes(&f), vec!["claude.accept-edits"]);
    }

    #[test]
    fn users_and_sources_are_kept_apart() {
        let mut m = Memory::default();
        let mut f = vec![finding("alice", "claude.bypass-permissions", S), finding("bob", "claude.bypass-permissions", S)];
        m.apply(&mut f, &[], &[], 0);
        // Only alice's copy of the same relative path fails; bob's was read and is clean.
        let mut f = vec![];
        m.apply(&mut f, &[bad("alice", S)], &[], 10);
        assert_eq!(f.iter().map(|f| f.user.as_deref().unwrap()).collect::<Vec<_>>(), vec!["alice"]);
    }

    #[test]
    fn a_failure_never_duplicates_a_finding_still_present() {
        let mut m = Memory::default();
        let mut f = vec![finding("alice", "claude.bypass-permissions", S)];
        m.apply(&mut f, &[], &[], 0);
        let mut f = vec![finding("alice", "claude.bypass-permissions", S)];
        m.apply(&mut f, &[bad("alice", S)], &[], 10);
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn listed_sources_and_joined_or_nested_sources_follow_the_failure() {
        let state = "%USERPROFILE%\\.claude.json";
        let project = "C:\\src\\app\\.claude\\settings.json";
        let link = Link { user: Some("alice".into()), source: project.into(), via: state.into() };
        let mut m = Memory::default();
        let mut f = vec![finding("alice", "mcp.risky-server", state), finding("alice", "claude.allow-any-shell", project)];
        m.apply(&mut f, &[], std::slice::from_ref(&link), 0);
        // `.claude.json` is locked, so the projects it lists are not read either.
        let mut f = vec![];
        m.apply(&mut f, &[bad("alice", state)], &[], 10);
        assert_eq!(codes(&f), vec!["claude.allow-any-shell", "mcp.risky-server"]);
        // The link survives the failure.
        let mut f = vec![];
        m.apply(&mut f, &[bad("alice", state)], &[], 20);
        assert_eq!(f.len(), 2);

        // A machine-wide policy merged from several files, one of them in a folder that cannot be listed.
        let policy = Finding { user: None, source: "C:\\PF\\managed-settings.json + C:\\PF\\managed-settings.d\\10.json".into(), ..finding("x", "claude.managed-policy", "") };
        let mut m = Memory::default();
        let mut f = vec![policy.clone()];
        m.apply(&mut f, &[], &[], 0);
        let mut f = vec![];
        let dir = Unreadable { user: None, source: "C:\\PF\\managed-settings.d".into(), error: "přístup odepřen".into() };
        let errors = m.apply(&mut f, &[dir], &[], 10);
        assert_eq!(json(&f), json(&[policy]));
        assert!(errors[0].starts_with("C:\\PF\\managed-settings.d: přístup odepřen"), "{}", errors[0]);
        assert!(!covers("C:\\PF\\managed-settings.d", "C:\\PF\\managed-settings.dx\\a.json"));
    }

    #[test]
    fn partial_findings_of_a_failed_source_are_sent_but_not_remembered() {
        let mut m = Memory::default();
        let mut f = vec![];
        let src = "C:\\PF\\managed-settings.json";
        let invalid = Finding { user: None, source: src.into(), ..finding("x", "claude.policy-invalid", "") };
        let u = Unreadable { user: None, source: src.into(), error: "neplatný JSON".into() };
        f.push(invalid.clone());
        m.apply(&mut f, std::slice::from_ref(&u), &[], 0);
        assert_eq!(json(&f), json(&[invalid]));
        let mut f = vec![];
        m.apply(&mut f, &[u], &[], 10);
        assert!(f.is_empty());
    }

    #[test]
    fn a_restart_holds_nothing() {
        // The memory is a value in the process; a new service process starts with an empty one.
        let mut fresh = Memory::default();
        let mut f = vec![];
        let errors = fresh.apply(&mut f, &[bad("alice", S)], &[], 0);
        assert!(f.is_empty());
        assert_eq!(errors, vec![format!("{S} (alice): soubor je zamčený")]);
    }

    #[test]
    fn absent_means_not_there() {
        use std::io::{Error, ErrorKind};
        assert!(absent(&Error::from(ErrorKind::NotFound)));
        assert!(absent(&Error::from_raw_os_error(3)), "ERROR_PATH_NOT_FOUND");
        assert!(absent(&Error::from_raw_os_error(123)));
        assert!(!absent(&Error::from_raw_os_error(32)), "ERROR_SHARING_VIOLATION");
        assert!(!absent(&Error::from_raw_os_error(5)), "ERROR_ACCESS_DENIED");
        assert!(!absent(&Error::from(ErrorKind::InvalidData)));
    }
}
