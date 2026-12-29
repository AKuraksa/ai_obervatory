//! AI web services seen in the local DNS resolver cache or browser DNS queries.
//!
//! The cache is machine-wide, so hits are attributed to the station, not a user.
//! It also holds names that AI apps resolve for themselves: the Codex app and
//! the Codex editor extension talk to chatgpt.com, which is not web use. When
//! the DNS-Client ETW provider runs (see `etw::start_dns`), the process watcher
//! notes who asked for each catalog domain, and a domain asked for only by AI
//! tools is left out.

use std::collections::{HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use proto::WebHit;

use crate::catalog::DOMAINS;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// How long a query explains a cache entry. Far longer than the TTL of the
/// services' records, so the query that created an entry is still known.
const QUERY_MEMORY: Duration = Duration::from_secs(30 * 60);

/// True while DNS queries are attributed to processes.
static ATTRIBUTED: AtomicBool = AtomicBool::new(false);
static QUERIES: LazyLock<Mutex<Queries>> = LazyLock::new(|| Mutex::new(Queries::default()));

pub fn set_attributed(on: bool) {
    ATTRIBUTED.store(on, Ordering::Relaxed);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Ai,
    Browser(&'static str),
    Unknown,
}

pub fn note_query(domain: &'static str, source: Source) {
    if let Ok(mut q) = QUERIES.lock() {
        q.record(domain, source, Instant::now());
    }
}

pub fn take_browsers(web: &mut HashMap<String, WebHit>) {
    if let Ok(mut q) = QUERIES.lock() {
        q.take_browsers(web);
    }
}

pub fn sample(web: &mut HashMap<String, WebHit>) {
    let Ok(out) = Command::new("ipconfig").arg("/displaydns").creation_flags(CREATE_NO_WINDOW).output() else { return };
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    let queries = QUERIES.lock().ok();
    let queries = queries.as_deref().filter(|_| ATTRIBUTED.load(Ordering::Relaxed));
    for (domain, service) in web_hits(&text, queries, Instant::now()) {
        let hit = web.entry(domain.to_string()).or_insert_with(|| WebHit { domain: domain.into(), service: service.into(), ..Default::default() });
        hit.samples += 1;
    }
}

/// Catalog domains in resolver output, without those only AI tools asked for.
fn web_hits(text: &str, queries: Option<&Queries>, now: Instant) -> Vec<(&'static str, &'static str)> {
    let mut hits = matches(text);
    if let Some(q) = queries {
        hits.retain(|(d, _)| !q.only_ai(d, now));
    }
    hits
}

/// Catalog domain of a lowercase host name: the name itself or a parent domain.
pub fn domain_of(name: &str) -> Option<&'static str> {
    let t = name.trim_matches('.');
    DOMAINS.iter().find(|(d, _)| t == *d || t.strip_suffix(d).is_some_and(|p| p.ends_with('.'))).map(|(d, _)| *d)
}

/// Catalog domains present in resolver output, once each.
pub fn matches(text: &str) -> Vec<(&'static str, &'static str)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || c == ':' || c == '"') {
        let t = tok.trim_matches('.');
        if t.len() < 4 || !t.contains('.') {
            continue;
        }
        for (d, svc) in DOMAINS {
            if (t == *d || t.ends_with(&format!(".{d}"))) && seen.insert(*d) {
                out.push((*d, *svc));
            }
        }
    }
    out
}

/// When each catalog domain was last asked for by an AI tool and by anything else.
#[derive(Default)]
struct Queries {
    seen: HashMap<&'static str, (Option<Instant>, Option<Instant>)>,
    browsers: HashSet<(&'static str, &'static str)>,
}

impl Queries {
    fn record(&mut self, domain: &'static str, source: Source, at: Instant) {
        self.note(domain, source == Source::Ai, at);
        if let Source::Browser(name) = source {
            self.browsers.insert((domain, name));
        }
    }

    // Keep direct observations even if the cache entry has already expired.
    // The 30-minute suppression window must never repeat an old attribution.
    fn take_browsers(&mut self, web: &mut HashMap<String, WebHit>) {
        for (domain, name) in self.browsers.drain() {
            let Some(&(_, service)) = DOMAINS.iter().find(|(d, _)| *d == domain) else { continue };
            let hit = web.entry(domain.into()).or_insert_with(|| WebHit {
                domain: domain.into(), service: service.into(), ..Default::default()
            });
            hit.browsers.insert(name.into());
        }
    }

    fn note(&mut self, domain: &'static str, from_ai: bool, at: Instant) {
        let e = self.seen.entry(domain).or_default();
        if from_ai {
            e.0 = Some(at);
        } else {
            e.1 = Some(at);
        }
    }

    /// Recently asked for by an AI tool and by nothing else. A domain nobody
    /// was seen asking for (an entry from before the agent started) stays web.
    fn only_ai(&self, domain: &str, now: Instant) -> bool {
        let recent = |t: Option<Instant>| t.is_some_and(|t| now.saturating_duration_since(t) < QUERY_MEMORY);
        self.seen.get(domain).is_some_and(|(ai, other)| recent(*ai) && !recent(*other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_catalog_domain_can_be_reported_by_every_known_browser() {
        let mut q = Queries::default();
        let t = Instant::now();
        for &(host, _) in DOMAINS {
            let domain = domain_of(host).unwrap();
            for &(_, name) in proto::BROWSERS {
                q.record(domain, Source::Browser(name), t);
            }
        }
        let mut web = HashMap::new();
        q.take_browsers(&mut web);
        for &(host, service) in DOMAINS {
            assert_eq!(web[host].service, service);
            assert_eq!(web[host].browsers.len(), proto::BROWSERS.len());
        }
    }

    #[test]
    fn browser_queries_are_independent_of_cache_samples_and_do_not_repeat() {
        let mut q = Queries::default();
        let mut web = HashMap::new();
        let t = Instant::now();
        q.record("chatgpt.com", Source::Ai, t);
        q.record("claude.ai", Source::Unknown, t);
        q.take_browsers(&mut web);
        assert!(web.is_empty());
        for name in ["Firefox", "Edge", "Firefox"] {
            q.record("chatgpt.com", Source::Browser(name), t);
        }
        q.record("claude.ai", Source::Browser("Brave"), t);
        q.take_browsers(&mut web);
        assert_eq!(web["chatgpt.com"].browsers, ["Edge".into(), "Firefox".into()].into());
        assert_eq!(web["chatgpt.com"].samples, 0);
        assert_eq!(web["claude.ai"].service, "Claude");
        assert!(!q.only_ai("chatgpt.com", t));
        web.clear();
        q.take_browsers(&mut web);
        assert!(web.is_empty());
    }

    #[test]
    fn finds_domains() {
        let text = "    chatgpt.com\n    ----\n    Record Name . . . . . : ab.chat.openai.com\n    Název záznamu . . : api.anthropic.com\n notchatgpt.com x.example.org";
        let m: Vec<&str> = matches(text).into_iter().map(|(d, _)| d).collect();
        assert_eq!(m, vec!["chatgpt.com", "chat.openai.com", "api.anthropic.com"]);
    }

    #[test]
    fn domain_of_a_single_name() {
        assert_eq!(domain_of("ab.chatgpt.com"), Some("chatgpt.com"));
        assert_eq!(domain_of("chatgpt.com."), Some("chatgpt.com"));
        assert_eq!(domain_of("notchatgpt.com"), None);
        assert_eq!(domain_of("example.org"), None);
    }

    /// Seen in the dev station's cache while the Codex app and the Codex VS Code
    /// extension ran and no browser had ChatGPT open.
    const CODEX_CACHE: &str = "    ab.chatgpt.com\n    ----\n    Record Name . . . . . : ab.chatgpt.com\n    chat.openai.com\n    claude.ai\n";

    #[test]
    fn domains_only_ai_tools_asked_for_are_not_web() {
        let t0 = Instant::now();
        let mut q = Queries::default();
        q.note("chatgpt.com", true, t0);
        q.note("chat.openai.com", true, t0);
        q.note("claude.ai", false, t0);
        let now = t0 + Duration::from_secs(60);
        let hits: Vec<&str> = web_hits(CODEX_CACHE, Some(&q), now).into_iter().map(|(d, _)| d).collect();
        assert_eq!(hits, vec!["claude.ai"]);

        // A browser asking as well makes it web again.
        q.note("chatgpt.com", false, now);
        let hits: Vec<&str> = web_hits(CODEX_CACHE, Some(&q), now).into_iter().map(|(d, _)| d).collect();
        assert_eq!(hits, vec!["chatgpt.com", "claude.ai"]);

        // Without attribution (no ETW) the cache is taken as it is.
        assert_eq!(web_hits(CODEX_CACHE, None, now).len(), 3);
    }

    #[test]
    fn old_queries_are_forgotten() {
        let t0 = Instant::now();
        let mut q = Queries::default();
        q.note("chatgpt.com", false, t0);
        q.note("chatgpt.com", true, t0 + QUERY_MEMORY);
        // The browser query is too old to explain the entry; the AI one is not.
        assert!(q.only_ai("chatgpt.com", t0 + QUERY_MEMORY + Duration::from_secs(1)));
        // An AI query that old explains nothing either.
        assert!(!q.only_ai("chatgpt.com", t0 + QUERY_MEMORY * 2 + Duration::from_secs(1)));
        assert!(!q.only_ai("claude.ai", t0));
    }
}
