//! Wire format shared by the Windows agent and the Debian server.
//!
//! The agent sends one `Report` per interval. Inventory sections (`installs`,
//! `findings`, `mcp_servers`) describe the current state of the station and
//! replace the previous state on the server. Event sections (`usage`,
//! `activity`, `web`) cover only the period since the last accepted report.
//!
//! Compatibility: every struct is `#[serde(default)]` and unknown fields are
//! ignored, so old agents keep working with a newer server and vice versa.
//! Add fields, never rename or remove them; bump `PROTOCOL` on breaking changes.

use serde::{Deserialize, Serialize};

pub mod advice;
pub mod station;

pub const PROTOCOL: u32 = 1;

/// Build identity set by build.sh / build.ps1 (`<commit>[-dirty].<UTC time of the commit>`),
/// "dev" otherwise. The commit time, not the build time, keeps release builds reproducible.
pub const BUILD: &str = match option_env!("AO_BUILD") {
    Some(b) => b,
    None => "dev",
};

/// Version shown on the dashboard and in `ao-agent status`, e.g. "3.0.0-beta.1+4af634e.20261228T1912".
pub fn version() -> String {
    format!("{}+{}", env!("CARGO_PKG_VERSION"), BUILD)
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn rank(self) -> i64 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
        }
    }

    pub fn from_rank(rank: i64) -> Self {
        match rank {
            3.. => Severity::High,
            2 => Severity::Medium,
            1 => Severity::Low,
            _ => Severity::Info,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Report {
    pub protocol: u32,
    pub agent_version: String,
    pub hostname: String,
    pub domain: String,
    pub os: String,
    /// Unix seconds, agent clock.
    pub generated_at: i64,
    /// Length of the window that `usage`, `activity` and `web` cover.
    pub period_seconds: u64,
    /// Interactive sessions at report time.
    pub sessions: Vec<Session>,
    /// Accounts whose profile folder was scanned.
    pub profiles: Vec<String>,
    pub installs: Vec<Install>,
    pub findings: Vec<Finding>,
    pub mcp_servers: Vec<McpServer>,
    pub usage: Vec<Usage>,
    pub activity: Vec<Activity>,
    pub web: Vec<WebHit>,
    pub errors: Vec<String>,
    /// Random id of the event batch (`usage`, `activity`, `web`). A batch whose
    /// delivery was not confirmed is resent unchanged with the same id, and the
    /// server adds its events only once. Empty from older agents.
    pub report_id: String,
    /// Distinguished name of the computer account as Group Policy last saw it,
    /// e.g. "CN=PC01,OU=IT,OU=Praha,OU=Firma,DC=firma,DC=local". Read from the
    /// local GPO state in the registry, no LDAP. Empty outside a domain, without
    /// applied GPO and from older agents.
    pub computer_dn: String,
    /// Readable OU path of `computer_dn` from the domain root down, without the
    /// object itself and without DC parts, e.g. "Firma/Praha/IT".
    pub computer_ou: String,
    /// OU of every user account with Group Policy state on this station.
    /// Empty outside a domain and from older agents.
    pub user_ous: Vec<UserOu>,
    /// Why this report was sent, see `state`: empty for a regular report,
    /// `"start"`, `"stop"`, `"shutdown"` or `"resume"`. Empty from older agents.
    pub state: String,
    /// Configured report interval in seconds, so the server can tell a late
    /// station from a slow one. 0 from older agents.
    pub interval_s: u32,
    /// When Windows started, Unix seconds UTC (agent clock, about ±1 s).
    /// 0 when unknown and from older agents.
    pub boot_time: i64,
    /// SHA-256 of the `ao-agent.exe` file the agent runs from, 64 lowercase hex
    /// digits as in `SHA256SUMS`. Computed once per run. The station reports it
    /// itself, so it serves inventory (the same binary everywhere), not proof.
    /// Empty when the file could not be read and from older agents.
    pub agent_sha256: String,
    /// Members of the local Administrators group (S-1-5-32-544): accounts and
    /// groups as "DOMAIN\name", the SID when a name cannot be resolved. Sorted,
    /// at most `MAX_LOCAL_ADMINS`. Empty when the group could not be read and
    /// from older agents.
    pub local_admins: Vec<String>,
    /// Traffic of browsers with catalog AI services in this event batch (WP-31),
    /// per (browser, domain, user). Part of the batch with `report_id`, like
    /// `usage`. Empty without kernel network events and from older agents.
    pub web_use: Vec<WebUse>,
}

/// Upper bound of `Report.local_admins` (and of `Session.admin_via`).
pub const MAX_LOCAL_ADMINS: usize = 200;

/// How much a browser talked to an AI web service (WP-31). Metadata only: no
/// URL, path, page title or content; the domain is a catalog domain.
///
/// Bytes are counted for connections to IP addresses the station got from a
/// DNS answer for that domain in the last ~10 minutes (shared CDN addresses
/// are attributed only then). TCP and UDP (QUIC), payload sizes as the kernel
/// reports them.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default)]
pub struct WebUse {
    /// Display name from `BROWSERS`, e.g. "Chrome".
    pub browser: String,
    /// Catalog domain, e.g. "chatgpt.com".
    pub domain: String,
    /// Service name of the domain, e.g. "ChatGPT".
    pub service: String,
    /// Account the browser process runs as, None when unknown.
    pub user: Option<String>,
    /// Minutes in this batch with more than `WEB_ACTIVE_BYTES` of traffic, so
    /// a tab left open in the background (keepalives) does not count.
    pub active_minutes: u32,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// Traffic within one minute (sent plus received) that makes it an active minute.
pub const WEB_ACTIVE_BYTES: u64 = 4096;

/// Values of `Report.state` (WP-25).
///
/// `stop` and `shutdown` reports are sent while the service stops, within a
/// short time limit and without a new scan: their installs, findings and MCP
/// servers repeat the last scan of this run unchanged, so a server that does
/// not know the field keeps the station's state as it was. They may carry the
/// events gathered since the last delivery.
pub mod state {
    /// Regular report every interval, or an extra one after a settings change.
    pub const REGULAR: &str = "";
    /// First report after the agent started (service start, usually boot).
    pub const START: &str = "start";
    /// The service was stopped while Windows keeps running.
    pub const STOP: &str = "stop";
    /// Windows is shutting down or restarting.
    pub const SHUTDOWN: &str = "shutdown";
    /// After sleep or hibernation, or after the system clock jumped (e.g. a
    /// virtual machine restored from a snapshot).
    pub const RESUME: &str = "resume";
    pub const ALL: [&str; 5] = [REGULAR, START, STOP, SHUTDOWN, RESUME];

    /// The agent is no longer running after this report.
    pub fn is_final(s: &str) -> bool {
        s == STOP || s == SHUTDOWN
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default)]
pub struct UserOu {
    /// "DOMAIN\user" as elsewhere in the report; the SID when it cannot be resolved.
    pub user: String,
    /// Distinguished name of the user account, e.g. "CN=Jan Novák,OU=IT,DC=firma,DC=local".
    pub dn: String,
    /// Readable OU path, e.g. "Firma/Praha/IT".
    pub ou: String,
}

/// Readable OU path from a distinguished name: the object's own RDN and the
/// DC parts are dropped, the rest is unescaped (RFC 4514) and joined from the
/// domain root down with "/". "CN=PC01,OU=IT,OU=Praha,DC=firma,DC=local" gives
/// "Praha/IT"; a default container such as "CN=Computers" gives "Computers".
/// Empty or malformed input gives an empty path.
pub fn ou_path(dn: &str) -> String {
    let rdns = split_dn(dn);
    let mut parts: Vec<String> = rdns
        .iter()
        .skip(1)
        .filter_map(|rdn| {
            let (attr, value) = rdn.split_once('=')?;
            let attr = attr.trim();
            if attr.eq_ignore_ascii_case("DC") {
                return None;
            }
            let value = unescape_dn_value(value.trim());
            (!value.is_empty()).then_some(value)
        })
        .collect();
    parts.reverse();
    parts.join("/")
}

/// Split a DN at unescaped commas (or semicolons), keeping escapes for `unescape_dn_value`.
fn split_dn(dn: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = dn.chars();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            ',' | ';' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

/// Undo RFC 4514 escaping: `\,` and friends, `\C3\A1` hex pairs (UTF-8 bytes), quotes.
fn unescape_dn_value(v: &str) -> String {
    let v = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v);
    let mut bytes = Vec::with_capacity(v.len());
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        let Some(a) = chars.next() else { break };
        let hex = a.to_digit(16).and_then(|hi| chars.peek().and_then(|b| b.to_digit(16)).map(|lo| (hi * 16 + lo) as u8));
        match hex {
            Some(b) => {
                chars.next();
                bytes.push(b);
            }
            None => {
                let mut buf = [0u8; 4];
                bytes.extend_from_slice(a.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    String::from_utf8_lossy(&bytes).trim().to_string()
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Session {
    pub user: String,
    /// "active", "disconnected" or other WTS state.
    pub state: String,
    /// Whether the signed-in user has local administrator rights: the
    /// Administrators SID is among the groups of the session's logon token,
    /// also as deny-only in the filtered token under UAC (the user can elevate).
    /// Group changes take effect at the next sign-in, as in Windows itself.
    /// None when it could not be determined and from older agents.
    pub local_admin: Option<bool>,
    /// Members of the local Administrators group through which the user has
    /// the right: the account itself and/or groups it belongs to, as in
    /// `Report.local_admins`. Empty when `local_admin` is not `Some(true)`, or
    /// when the right comes from a membership that is no longer in the group.
    pub admin_via: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Install {
    /// Stable catalog id, e.g. "claude-code".
    pub tool: String,
    /// Human name, e.g. "Claude Code".
    pub name: String,
    /// "app", "cli", "ide-extension", "local-llm", "model".
    pub category: String,
    /// Account owning the profile, None for machine-wide installs.
    pub user: Option<String>,
    pub version: Option<String>,
    /// Where it was found (registry, path).
    pub source: String,
    /// Sessions or conversations touched in the last 7 days, where measurable.
    pub sessions_7d: Option<u32>,
    /// Unix seconds of the newest local session file.
    pub last_used: Option<i64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Finding {
    pub tool: String,
    pub user: Option<String>,
    pub severity: Severity,
    /// Stable machine code, e.g. "claude.bypass-permissions".
    pub code: String,
    /// Short Czech description for the dashboard.
    pub title: String,
    /// The concrete value that triggered the rule.
    pub detail: String,
    /// File the setting comes from.
    pub source: String,
    /// Non-empty when a company policy neutralises the risk: the policy source
    /// and the key that does it, e.g. "HKLM\\SOFTWARE\\Policies\\ClaudeCode:
    /// permissions.disableBypassPermissionsMode=disable". Such a finding is sent
    /// with `severity` Info, so older servers do not count it as a risk; the
    /// severity it would have without the policy is in `raw_severity`.
    pub mitigated_by: String,
    /// Severity without the policy; set only together with `mitigated_by`.
    pub raw_severity: Option<Severity>,
}

impl Finding {
    pub fn is_mitigated(&self) -> bool {
        !self.mitigated_by.is_empty()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct McpServer {
    /// AI client that loads the server, e.g. "claude-desktop".
    pub client: String,
    pub user: Option<String>,
    pub name: String,
    /// "stdio" or "http".
    pub transport: String,
    pub command: String,
    /// Arguments with obvious secrets masked.
    pub args: Vec<String>,
    pub url: String,
    /// Names of environment variables only, never values.
    pub env_keys: Vec<String>,
    /// Capability tags derived from name/command/args ("shell", "network", ...).
    pub tags: Vec<String>,
    /// Tools the client calls without asking.
    pub auto_approve: Vec<String>,
    pub source: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Usage {
    pub tool: String,
    pub user: Option<String>,
    /// Seconds the tool had at least one running process in this period.
    pub seconds: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Activity {
    /// Unix seconds when first seen in this period.
    pub ts: i64,
    pub user: Option<String>,
    /// Catalog id of the AI tool the process descends from.
    pub agent: String,
    /// Executable name of the spawned process.
    pub process: String,
    /// Command line, truncated.
    pub cmdline: String,
    /// Process names from the AI tool down to this process.
    pub chain: String,
    pub tags: Vec<String>,
    pub severity: Severity,
    /// Identical launches merged within the period.
    pub count: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct WebHit {
    pub domain: String,
    pub service: String,
    /// Number of DNS cache samples that contained the domain.
    pub samples: u32,
    /// Browsers observed querying this domain in this batch, independently
    /// of cache samples. Empty for old agents and unattributed cache entries.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub browsers: std::collections::BTreeSet<String>,
}

/// Only these display names may leave the agent as browser metadata.
pub const BROWSERS: &[(&str, &str)] = &[
    ("msedge.exe", "Edge"), ("chrome.exe", "Chrome"), ("firefox.exe", "Firefox"),
    ("brave.exe", "Brave"), ("opera.exe", "Opera"), ("vivaldi.exe", "Vivaldi"),
    ("arc.exe", "Arc"), ("chromium.exe", "Chromium"), ("waterfox.exe", "Waterfox"),
    ("librewolf.exe", "LibreWolf"), ("zen.exe", "Zen"), ("comet.exe", "Comet"),
    ("duckduckgo.exe", "DuckDuckGo"), ("iexplore.exe", "Internet Explorer"),
];

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Ack {
    pub ok: bool,
    /// Sent only by servers before WP-35; a current server answers just `{"ok":...}`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// Machine policy summaries: feature, no blocking policy, disabled by policy.
pub const BROWSER_POLICIES: &[(&str, &str, &str)] = &[
    ("Ikona Copilotu v Edge", "edge.copilot-enabled", "edge.copilot-disabled"),
    ("Gemini v Chrome", "chrome.gemini-enabled", "chrome.gemini-disabled"),
    ("Leo v Brave", "brave.leo-enabled", "brave.leo-disabled"),
    ("Chatbot ve Firefoxu", "firefox.chatbot-enabled", "firefox.chatbot-disabled"),
];

/// Display names for tool ids used in activity and findings.
pub static TOOL_NAMES: &[(&str, &str)] = &[
    ("chatgpt-desktop", "ChatGPT Desktop"),
    ("claude-desktop", "Claude Desktop"),
    ("codex-desktop", "Codex Desktop"),
    ("copilot-windows", "Microsoft Copilot"),
    ("perplexity", "Perplexity"),
    ("gemini-desktop", "Gemini Desktop"),
    ("claude-code", "Claude Code"),
    ("codex-cli", "OpenAI Codex CLI"),
    ("gemini-cli", "Gemini CLI"),
    ("copilot-cli", "GitHub Copilot CLI"),
    ("opencode", "opencode"),
    ("qwen-code", "Qwen Code"),
    ("aider", "Aider"),
    ("goose", "Goose"),
    ("crush", "Crush"),
    ("kiro-cli", "Kiro CLI"),
    ("zed", "Zed"),
    ("warp", "Warp"),
    ("docker-model-runner", "Docker Model Runner"),
    ("edge-copilot", "Copilot v Edge"),
    ("chrome-gemini", "Gemini v Chrome"),
    ("brave-leo", "Leo v Brave"),
    ("firefox-chatbot", "Chatbot ve Firefoxu"),
    ("cursor", "Cursor"),
    ("windsurf", "Windsurf / Devin Desktop"),
    ("kiro", "Kiro"),
    ("antigravity", "Google Antigravity"),
    ("trae", "Trae"),
    ("ollama", "Ollama"),
    ("lm-studio", "LM Studio"),
    ("jan", "Jan"),
    ("gpt4all", "GPT4All"),
    ("anythingllm", "AnythingLLM"),
    ("msty", "Msty"),
    ("vscode", "VS Code"),
    ("ext-cline", "Cline"),
    ("ext-roo", "Roo Code"),
    ("ext-kilo", "Kilo Code"),
    ("ext-codex", "OpenAI Codex (rozšíření)"),
    ("ext-claude-code", "Claude Code (rozšíření)"),
    ("windows", "Windows"),
    // Browsers, for findings about the browser itself (WP-31).
    ("chrome", "Google Chrome"),
    ("edge", "Microsoft Edge"),
    ("brave", "Brave"),
    ("firefox", "Firefox"),
    // AI browser extensions (Install.category "browser-extension").
    ("bext-grammarly", "Grammarly (rozšíření prohlížeče)"),
    ("bext-deepl", "DeepL (rozšíření prohlížeče)"),
    ("bext-languagetool", "LanguageTool (rozšíření prohlížeče)"),
    // AI web sites installed as apps (Install.category "web-app").
    ("webapp-chatgpt", "ChatGPT (webová aplikace)"),
    ("webapp-claude", "Claude (webová aplikace)"),
    ("webapp-gemini", "Gemini (webová aplikace)"),
    ("webapp-copilot", "Microsoft Copilot (webová aplikace)"),
    ("webapp-m365-copilot", "Microsoft 365 Copilot (webová aplikace)"),
    ("webapp-perplexity", "Perplexity (webová aplikace)"),
    ("webapp-notebooklm", "NotebookLM (webová aplikace)"),
    ("webapp-deepseek", "DeepSeek (webová aplikace)"),
    ("webapp-grok", "Grok (webová aplikace)"),
    ("webapp-mistral", "Mistral Le Chat (webová aplikace)"),
];

pub fn tool_name(id: &str) -> &str {
    TOOL_NAMES.iter().find(|(k, _)| *k == id).map(|(_, v)| *v).unwrap_or(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ou_path_from_dn() {
        assert_eq!(ou_path("CN=PC01,OU=IT,OU=Praha,OU=Firma,DC=firma,DC=local"), "Firma/Praha/IT");
        // Lowercase attributes and spaces after commas are accepted.
        assert_eq!(ou_path("cn=PC01, ou=IT, dc=firma, dc=local"), "IT");
        // Escaped and quoted special characters.
        assert_eq!(ou_path(r"CN=Novák\, Jan,OU=Vývoj\, test,OU=Firma,DC=firma,DC=local"), "Firma/Vývoj, test");
        assert_eq!(ou_path(r"CN=X,OU=A\+B \#1,DC=f,DC=l"), "A+B #1");
        assert_eq!(ou_path(r#"CN=X,OU="Praha, Brno",DC=f,DC=l"#), "Praha, Brno");
        // Diacritics, also with UTF-8 bytes escaped as hex pairs.
        assert_eq!(ou_path("CN=Jiří Čermák,OU=Účetnictví,OU=Žďár nad Sázavou,DC=firma,DC=cz"), "Žďár nad Sázavou/Účetnictví");
        assert_eq!(ou_path(r"CN=X,OU=\C3\9A\C4\8Detnictv\C3\AD,DC=firma,DC=cz"), "Účetnictví");
        // Default containers are named, the object itself and the domain are not.
        assert_eq!(ou_path("CN=PC01,CN=Computers,DC=firma,DC=local"), "Computers");
        assert_eq!(ou_path("CN=Jan Novák,CN=Users,DC=firma,DC=local"), "Users");
        for empty in ["CN=PC01,DC=firma,DC=local", "", "   ", "garbage without equals"] {
            assert_eq!(ou_path(empty), "", "{empty:?}");
        }
    }

    #[test]
    fn browser_metadata_is_optional_and_unique() {
        let old: WebHit = serde_json::from_str(r#"{"domain":"example.test","samples":2}"#).unwrap();
        assert!(old.browsers.is_empty());
        assert!(!serde_json::to_string(&old).unwrap().contains("browsers"));
        let new: WebHit = serde_json::from_str(r#"{"browsers":["Firefox","Edge","Edge"]}"#).unwrap();
        assert_eq!(new.browsers.len(), 2);
        assert_eq!(new.samples, 0);
    }

    #[test]
    fn old_and_new_json_load() {
        // A report from before the AD fields.
        let old = r#"{"protocol":1,"agent_version":"3.0.0-alpha.1+dev","hostname":"LAB01","domain":"firma.local",
            "installs":[{"tool":"demo","name":"Demo"}],"report_id":"abc"}"#;
        let r: Report = serde_json::from_str(old).unwrap();
        assert_eq!(r.hostname, "LAB01");
        assert_eq!(r.installs.len(), 1);
        assert!(r.computer_dn.is_empty() && r.computer_ou.is_empty() && r.user_ous.is_empty());
        // A finding from before the mitigation fields, and one with them.
        let f: Finding = serde_json::from_str(r#"{"tool":"claude-code","severity":"high","code":"claude.bypass-permissions"}"#).unwrap();
        assert!(!f.is_mitigated());
        assert_eq!((f.severity, f.raw_severity), (Severity::High, None));
        let m: Finding = serde_json::from_str(r#"{"severity":"info","mitigated_by":"HKLM","raw_severity":"high"}"#).unwrap();
        assert!(m.is_mitigated());
        assert_eq!(m.raw_severity, Some(Severity::High));
        // AD fields round-trip; a user entry with missing fields still loads.
        let r = Report {
            hostname: "LAB01".into(),
            computer_dn: "CN=LAB01,OU=IT,DC=firma,DC=local".into(),
            computer_ou: "IT".into(),
            user_ous: vec![UserOu { user: "FIRMA\\jan".into(), dn: "CN=Jan,OU=IT,DC=firma,DC=local".into(), ou: "IT".into() }],
            ..Default::default()
        };
        let back: Report = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back.computer_ou, "IT");
        assert_eq!(back.user_ous, r.user_ous);
        let partial: Report = serde_json::from_str(r#"{"user_ous":[{"user":"FIRMA\\jan"}]}"#).unwrap();
        assert_eq!(partial.user_ous[0].ou, "");
        // Fields from a newer agent that this version does not know are ignored.
        let newer: Report = serde_json::from_str(
            r#"{"hostname":"PC-1","future_field":1,"findings":[{"tool":"x","severity":"high","new":true}]}"#,
        )
        .unwrap();
        assert_eq!((newer.hostname.as_str(), newer.findings[0].severity), ("PC-1", Severity::High));
        // A report from before WP-25 is a regular report with unknown interval and boot time.
        let r: Report = serde_json::from_str(old).unwrap();
        assert_eq!((r.state.as_str(), r.interval_s, r.boot_time), (state::REGULAR, 0, 0));
    }

    #[test]
    fn ack_is_bare_and_still_reads_an_older_server() {
        for ok in [true, false] {
            let wire = serde_json::to_string(&Ack { ok, message: String::new() }).unwrap();
            assert_eq!(wire, format!(r#"{{"ok":{ok}}}"#));
        }
        // An older server adds a message; it still loads, nothing else is needed.
        let old: Ack = serde_json::from_str(r#"{"ok":false,"message":"neplatný token"}"#).unwrap();
        assert!(!old.ok && old.message == "neplatný token");
        assert!(serde_json::from_str::<Ack>(r#"{"ok":true}"#).unwrap().ok);
    }

    #[test]
    fn agent_sha256_is_optional() {
        // A report from before WP-16b has no binary fingerprint.
        let old: Report = serde_json::from_str(r#"{"protocol":1,"hostname":"LAB01","boot_time":1800000000}"#).unwrap();
        assert_eq!((old.hostname.as_str(), old.agent_sha256.as_str()), ("LAB01", ""));
        // The new field round-trips.
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let r = Report { hostname: "LAB01".into(), agent_sha256: sha.into(), ..Default::default() };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(&format!(r#""agent_sha256":"{sha}""#)), "{json}");
        let back: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(back.agent_sha256, sha);
        // An empty value (file not readable) loads as empty.
        let empty: Report = serde_json::from_str(r#"{"agent_sha256":""}"#).unwrap();
        assert!(empty.agent_sha256.is_empty());
        // A server from before WP-16b ignores the field.
        #[derive(Deserialize, Default)]
        #[serde(default)]
        #[allow(dead_code)]
        struct OlderReport {
            hostname: String,
            boot_time: i64,
        }
        let older: OlderReport = serde_json::from_str(&json).unwrap();
        assert_eq!(older.hostname, "LAB01");
    }

    #[test]
    fn admin_rights_are_optional() {
        // A report from before WP-30: sessions without the admin fields.
        let old: Report = serde_json::from_str(
            r#"{"protocol":1,"hostname":"LAB01","sessions":[{"user":"FIRMA\\jan","state":"active"}]}"#,
        )
        .unwrap();
        assert_eq!(old.sessions[0].local_admin, None);
        assert!(old.sessions[0].admin_via.is_empty() && old.local_admins.is_empty());
        // The new fields round-trip; `null` is "not determined", false is a plain user.
        let r = Report {
            hostname: "LAB01".into(),
            sessions: vec![
                Session { user: "FIRMA\\jan".into(), state: "active".into(), local_admin: Some(true), admin_via: vec!["FIRMA\\IT-Admins".into()] },
                Session { user: "FIRMA\\eva".into(), state: "disconnected".into(), local_admin: Some(false), admin_via: vec![] },
                Session { user: "FIRMA\\host".into(), state: "active".into(), local_admin: None, admin_via: vec![] },
            ],
            local_admins: vec!["FIRMA\\Domain Admins".into(), "FIRMA\\IT-Admins".into(), "LAB01\\Administrator".into(), "S-1-5-21-1-2-3-1105".into()],
            ..Default::default()
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: Report = serde_json::from_str(&json).unwrap();
        let admin: Vec<Option<bool>> = back.sessions.iter().map(|s| s.local_admin).collect();
        assert_eq!(admin, vec![Some(true), Some(false), None]);
        assert_eq!(back.sessions[0].admin_via, vec!["FIRMA\\IT-Admins".to_string()]);
        assert_eq!(back.local_admins, r.local_admins);
        let explicit_null: Session = serde_json::from_str(r#"{"user":"x","local_admin":null}"#).unwrap();
        assert_eq!(explicit_null.local_admin, None);
        // A server from before WP-30 reads the same sessions and ignores the rest.
        #[derive(Deserialize, Default)]
        #[serde(default)]
        #[allow(dead_code)]
        struct OlderSession {
            user: String,
            state: String,
        }
        #[derive(Deserialize, Default)]
        #[serde(default)]
        #[allow(dead_code)]
        struct OlderReport {
            hostname: String,
            sessions: Vec<OlderSession>,
        }
        let older: OlderReport = serde_json::from_str(&json).unwrap();
        assert_eq!((older.sessions.len(), older.sessions[0].user.as_str()), (3, "FIRMA\\jan"));
        // No new severity level: the findings WP-30 adds use the existing ones.
        assert_eq!(Severity::from_rank(Severity::High.rank() + 1), Severity::High);
        assert_eq!(tool_name("windows"), "Windows");
    }

    #[test]
    fn web_use_is_optional_and_round_trips() {
        let old: Report = serde_json::from_str(r#"{"protocol":1,"hostname":"LAB01","web":[{"domain":"claude.ai"}]}"#).unwrap();
        assert!(old.web_use.is_empty());
        let u = WebUse {
            browser: "Chrome".into(),
            domain: "chatgpt.com".into(),
            service: "ChatGPT".into(),
            user: Some("FIRMA\\jan".into()),
            active_minutes: 12,
            bytes_sent: 5_000_000,
            bytes_received: 80_000_000,
        };
        let r = Report { hostname: "LAB01".into(), report_id: "ab".into(), web_use: vec![u.clone()], ..Default::default() };
        let back: Report = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back.web_use, vec![u]);
        let partial: WebUse = serde_json::from_str(r#"{"domain":"claude.ai","bytes_sent":1}"#).unwrap();
        assert_eq!((partial.user, partial.active_minutes, partial.bytes_received), (None, 0, 0));
        // A server from before WP-31 reads the rest of the report.
        #[derive(Deserialize, Default)]
        #[serde(default)]
        #[allow(dead_code)]
        struct OlderReport {
            hostname: String,
            web: Vec<WebHit>,
        }
        let older: OlderReport = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(older.hostname, "LAB01");
        for id in ["chrome", "edge", "brave", "firefox", "bext-grammarly", "webapp-chatgpt"] {
            assert_ne!(tool_name(id), id, "{id}");
        }
    }

    #[test]
    fn station_state_round_trips_and_an_older_server_ignores_it() {
        let r = Report {
            hostname: "LAB01".into(),
            state: state::STOP.into(),
            interval_s: 900,
            boot_time: 1_800_000_000,
            installs: vec![Install { tool: "demo".into(), name: "Demo".into(), ..Default::default() }],
            ..Default::default()
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: Report = serde_json::from_str(&json).unwrap();
        assert_eq!((back.state.as_str(), back.interval_s, back.boot_time), ("stop", 900, 1_800_000_000));

        // The report as the server before WP-25 knew it (fields as of 1819a61, all
        // defaulted, unknown fields ignored): the new fields change nothing for it.
        #[derive(Deserialize, Default)]
        #[serde(default)]
        #[allow(dead_code)]
        struct OlderReport {
            protocol: u32,
            hostname: String,
            generated_at: i64,
            installs: Vec<Install>,
            findings: Vec<Finding>,
            report_id: String,
            computer_ou: String,
        }
        let old: OlderReport = serde_json::from_str(&json).unwrap();
        assert_eq!((old.hostname.as_str(), old.installs.len()), ("LAB01", 1));

        assert!(state::is_final(state::STOP) && state::is_final(state::SHUTDOWN));
        for s in [state::REGULAR, state::START, state::RESUME, "unknown"] {
            assert!(!state::is_final(s), "{s:?}");
        }
        assert_eq!(state::ALL.len(), 5);
    }
}
