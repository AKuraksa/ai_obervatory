//! SID to "DOMAIN\user" with a time budget and a process-wide cache.
//!
//! LookupAccountSid asks a domain controller about a SID it does not know.
//! For a deleted domain account (profiles of former employees, old GPO
//! state) that takes about 20 seconds per SID, so a station with two such
//! profiles spent 42 s in every first scan after the service started.
//! Lookups now run in parallel; a scan waits at most `BUDGET` and uses the
//! folder name for the rest, which finish in the background and are cached
//! for the next scan. A failed lookup is retried after `RETRY_FAILED`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const BUDGET: Duration = Duration::from_secs(3);
const RETRY_FAILED: Duration = Duration::from_secs(3600);

#[derive(Clone)]
enum Entry {
    Pending,
    Done(Option<String>, Instant),
}

#[derive(Clone, Default)]
pub struct Cache {
    map: Arc<Mutex<HashMap<String, Entry>>>,
}

impl Cache {
    /// Names for `sids`, waiting at most `budget`. Unresolved or unknown SIDs
    /// are missing from the result.
    pub fn resolve<F>(&self, sids: &[String], budget: Duration, lookup: F) -> HashMap<String, String>
    where
        F: Fn(&str) -> Option<String> + Clone + Send + 'static,
    {
        let until = Instant::now() + budget;
        if let Ok(mut map) = self.map.lock() {
            for sid in sids {
                let stale = match map.get(sid) {
                    None => true,
                    Some(Entry::Done(None, at)) => at.elapsed() >= RETRY_FAILED,
                    Some(_) => false,
                };
                if stale {
                    map.insert(sid.clone(), Entry::Pending);
                    let (sid, map, lookup) = (sid.clone(), self.map.clone(), lookup.clone());
                    std::thread::spawn(move || {
                        let name = lookup(&sid);
                        if let Ok(mut m) = map.lock() {
                            m.insert(sid, Entry::Done(name, Instant::now()));
                        }
                    });
                }
            }
        }
        loop {
            {
                let Ok(map) = self.map.lock() else { return HashMap::new() };
                let pending = sids.iter().any(|s| matches!(map.get(s), Some(Entry::Pending)));
                if !pending || Instant::now() >= until {
                    return sids
                        .iter()
                        .filter_map(|s| match map.get(s) {
                            Some(Entry::Done(Some(n), _)) => Some((s.clone(), n.clone())),
                            _ => None,
                        })
                        .collect();
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Names of `sids` through the shared cache and LookupAccountSid.
pub fn accounts(sids: &[String]) -> HashMap<String, String> {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(Cache::default).resolve(sids, BUDGET, crate::win::sid_to_account)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn sids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn slow_lookups_do_not_hold_up_the_scan_and_are_cached_later() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        // The slow lookup hangs until the test lets it go, however busy the machine is.
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let hold = Arc::new(Mutex::new(hold));
        let lookup = move |sid: &str| {
            counter.fetch_add(1, Ordering::SeqCst);
            match sid {
                "S-slow" => {
                    let _ = hold.lock().unwrap().recv();
                    Some("FIRMA\\pomaly".to_string())
                }
                "S-gone" => None,
                s => Some(format!("FIRMA\\{s}")),
            }
        };
        let cache = Cache::default();
        let list = sids(&["S-a", "S-slow", "S-gone"]);

        // The scan waits for the budget, not for the hanging lookup. The budget is
        // long enough for the quick lookup threads on a busy machine.
        let budget = Duration::from_secs(1);
        let started = Instant::now();
        let first = cache.resolve(&list, budget, lookup.clone());
        assert!(started.elapsed() < budget + Duration::from_secs(2), "{:?}", started.elapsed());
        assert_eq!(first.get("S-a").map(String::as_str), Some("FIRMA\\S-a"));
        assert!(!first.contains_key("S-slow") && !first.contains_key("S-gone"));

        // The slow lookup finishes in the background; the next scan gets it from the
        // cache without waiting (a long budget would show if it waited).
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while matches!(cache.map.lock().unwrap().get("S-slow"), Some(Entry::Pending)) {
            assert!(Instant::now() < until, "slow lookup never finished");
            std::thread::sleep(Duration::from_millis(20));
        }
        let long = Duration::from_secs(10);
        let started = Instant::now();
        let second = cache.resolve(&list, long, lookup.clone());
        assert!(started.elapsed() < long / 2, "{:?}", started.elapsed());
        assert_eq!(second.get("S-slow").map(String::as_str), Some("FIRMA\\pomaly"));
        assert!(!second.contains_key("S-gone"));
        // Each SID was looked up once: a failure is not retried within the hour.
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        // No SIDs return at once.
        let started = Instant::now();
        assert!(Cache::default().resolve(&[], long, |_| None).is_empty());
        assert!(started.elapsed() < long / 2, "{:?}", started.elapsed());
    }
}
