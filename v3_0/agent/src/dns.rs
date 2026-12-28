//! AI web services seen in the local DNS resolver cache.
//!
//! The cache is machine-wide, so hits are attributed to the station, not a user.

use std::collections::{HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::process::Command;

use proto::WebHit;

use crate::catalog::DOMAINS;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn sample(web: &mut HashMap<String, WebHit>) {
    let Ok(out) = Command::new("ipconfig").arg("/displaydns").creation_flags(CREATE_NO_WINDOW).output() else { return };
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    for (domain, service) in matches(&text) {
        let hit = web.entry(domain.to_string()).or_insert_with(|| WebHit { domain: domain.to_string(), service: service.to_string(), samples: 0 });
        hit.samples += 1;
    }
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

#[cfg(test)]
mod tests {
    #[test]
    fn finds_domains() {
        let text = "    chatgpt.com\n    ----\n    Record Name . . . . . : ab.chat.openai.com\n    Název záznamu . . : api.anthropic.com\n notchatgpt.com x.example.org";
        let m: Vec<&str> = super::matches(text).into_iter().map(|(d, _)| d).collect();
        assert_eq!(m, vec!["chatgpt.com", "chat.openai.com", "api.anthropic.com"]);
    }
}
