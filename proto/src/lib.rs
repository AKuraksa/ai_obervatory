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

pub const PROTOCOL: u32 = 1;

/// Build identity set by build.sh / build.ps1 (`<commit>[-dirty].<UTC time>`), "dev" otherwise.
pub const BUILD: &str = match option_env!("AO_BUILD") {
    Some(b) => b,
    None => "dev",
};

/// Version shown on the dashboard and in `ao-agent status`, e.g. "3.0.0-alpha.1+4af634e.20261228T1912".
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
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Session {
    pub user: String,
    /// "active", "disconnected" or other WTS state.
    pub state: String,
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
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Ack {
    pub ok: bool,
    pub message: String,
}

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
    ("cursor", "Cursor"),
    ("windsurf", "Windsurf"),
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
];

pub fn tool_name(id: &str) -> &str {
    TOOL_NAMES.iter().find(|(k, _)| *k == id).map(|(_, v)| *v).unwrap_or(id)
}
