use crate::{contract::Row, protocol::PRODUCTS};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    Missing,
    Unknown,
    Yes,
}
impl Finding {
    pub fn text(self) -> &'static str {
        match self {
            Self::Missing => "nenalezeno",
            Self::Unknown => "nelze ověřit",
            Self::Yes => "ano",
        }
    }
}
use Finding::*;
pub struct Snapshot {
    pub status: [[Finding; 2]; 4],
}
impl Snapshot {
    pub fn new() -> Self {
        Self {
            status: [[Missing; 2]; 4],
        }
    }
    pub fn observe(&mut self, app: usize, metric: usize, v: Finding) {
        let cell = &mut self.status[app][metric];
        if v == Yes || *cell == Missing {
            *cell = v
        }
    }
    pub fn rows(&self) -> Vec<Row> {
        let mut rows = vec![];
        for (i, (s, _)) in PRODUCTS.iter().enumerate() {
            for j in 0..2 {
                if self.status[i][j] == Yes {
                    rows.push([*s, 10 + j as u64, 0, 0, 0, 1])
                }
            }
        }
        rows
    }
    pub fn show(&self) {
        println!(
            "{:<17} | {:<12} | {:<12} | Důvod",
            "Aplikace", "Instalace", "Běh"
        );
        for (i, (_, name)) in PRODUCTS.iter().enumerate() {
            let [a, b] = self.status[i];
            let yes = if i < 2 {
                "ověřený podpis a produkt"
            } else {
                "Store a konkrétní aplikace"
            };
            let reason = match (a, b) {
                (Unknown, Yes) | (Yes, Unknown) => "část důkazů nelze ověřit",
                (Yes, _) | (_, Yes) => yes,
                (Unknown, _) | (_, Unknown) => "nejednoznačné nebo nepřístupné",
                _ => "bez nálezu při této kontrole",
            };
            println!(
                "{name:<17} | {:<12} | {:<12} | {reason}",
                a.text(),
                b.text()
            )
        }
        println!(
            "Nenalezeno platí jen pro tuto kontrolu. Instalace ani běh nedokládají použití AI."
        );
    }
}
pub fn desktop(
    index: usize,
    file: &str,
    publisher: &str,
    product: &str,
    original: &str,
) -> Finding {
    let normalized = |s: &str| s.trim().to_ascii_lowercase();
    let (file, publisher, product, original) = (
        normalized(file),
        normalized(publisher),
        normalized(product),
        normalized(original),
    );
    let good = match index {
        0 => {
            matches!(
                publisher.as_str(),
                "anysphere" | "anysphere, inc." | "anysphere inc." | "anysphere, inc"
            ) && matches!(product.as_str(), "cursor" | "grok build")
                && original == "cursor.exe"
                && file == "cursor.exe"
        }
        1 => {
            matches!(
                publisher.as_str(),
                "ollama" | "ollama inc." | "ollama, inc." | "ollama inc" | "ollama, inc"
            ) && matches!(file.as_str(), "ollama app.exe" | "ollama.exe")
                && (matches!(product.as_str(), "ollama" | "ollama app")
                    || product.is_empty() && original.is_empty())
                && (original.is_empty()
                    || matches!(original.as_str(), "ollama app.exe" | "ollama.exe"))
        }
        _ => false,
    };
    if good { Yes } else { Unknown }
}
pub fn store_app(id: &str, exe: &str, product: &str) -> Option<usize> {
    let exe = exe.to_ascii_lowercase();
    let name = match exe.as_str() {
        "chatgpt.exe" => "chatgpt",
        "codex.exe" => "codex",
        _ => return None,
    };
    let id = id.to_ascii_lowercase();
    let product = product.trim().to_ascii_lowercase();
    let label = match product.as_str() {
        "chatgpt" | "chatgpt desktop" => Some("chatgpt"),
        "codex" | "codex desktop" => Some("codex"),
        _ => None,
    };
    let app = match id.as_str() {
        "chatgpt" | "openai.chatgpt" => Some("chatgpt"),
        "codex" | "openai.codex" => Some("codex"),
        _ => None,
    };
    if label.or(app) != Some(name) || app.is_some_and(|s| s != name) {
        return None;
    }
    Some(if name == "chatgpt" { 2 } else { 3 })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_and_trust_both_required() {
        assert_eq!(
            desktop(
                0,
                "Cursor.exe",
                "Anysphere, Inc.",
                "Grok Build",
                "Cursor.exe"
            ),
            Yes
        );
        assert_eq!(
            desktop(0, "Cursor.exe", "", "Grok Build", "Cursor.exe"),
            Unknown
        );
        assert_eq!(
            desktop(0, "Cursor.exe", "Anysphere, Inc.", "Other", "Cursor.exe"),
            Unknown
        );
        assert_eq!(
            desktop(1, "ollama app.exe", "Ollama, Inc.", "Ollama", ""),
            Yes
        );
        assert_eq!(desktop(1, "ollama.exe", "Ollama Inc.", "", ""), Yes);
    }
    #[test]
    fn app_evidence_separate_from_package() {
        assert_eq!(store_app("App", "ChatGPT.exe", "ChatGPT"), Some(2));
        assert_eq!(store_app("App", "ChatGPT.exe", "Codex"), None);
        assert_eq!(store_app("App", "ChatGPT.exe", ""), None);
        assert_eq!(store_app("Codex", "Codex.exe", ""), Some(3));
        assert_eq!(store_app("Codex", "msedgewebview2.exe", "Codex"), None);
    }
    #[test]
    fn no_artificial_events_and_no_double_count() {
        let mut s = Snapshot::new();
        s.observe(1, 0, Unknown);
        assert!(s.rows().is_empty());
        for _ in 0..5 {
            s.observe(1, 1, Yes)
        }
        s.observe(3, 0, Yes);
        s.observe(3, 1, Unknown);
        assert_eq!(s.rows(), vec![[13, 11, 0, 0, 0, 1], [18, 10, 0, 0, 0, 1]]);
    }
}
