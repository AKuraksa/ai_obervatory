//! AI web services seen in the local DNS resolver cache.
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

/// A process asked for a catalog domain; `from_ai` when it belongs to an AI tool.
pub fn note_query(domain: &'static str, from_ai: bool) {
    if let Ok(mut q) = QUERIES.lock() {
        q.note(domain, from_ai, Instant::now());
    }
}

pub fn sample(web: &mut HashMap<String, WebHit>) {
    let Ok(out) = Command::new("ipconfig").arg("/displaydns").creation_flags(CREATE_NO_WINDOW).output() else { return };
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    let queries = QUERIES.lock().ok();
    let queries = queries.as_deref().filter(|_| ATTRIBUTED.load(Ordering::Relaxed));
    for (domain, service) in web_hits(&text, queries, Instant::now()) {
        let hit = web.entry(domain.to_string()).or_insert_with(|| WebHit { domain: domain.to_string(), service: service.to_string(), samples: 0 });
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
}

impl Queries {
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
