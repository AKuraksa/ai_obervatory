//! Risky agent settings and MCP servers in known configuration files.

use std::path::{Path, PathBuf};

use proto::{Finding, McpServer, Severity};
use serde_json::Value;

use crate::keep::{self, Link, Unreadable};
use crate::policy::{self, Note, Policies};
use crate::watch;
use crate::rules::{is_broad_path, mcp_severity, redact_args, strip_url_secrets, tag_mcp};
use crate::win::Profile;

const MAX_FILE: u64 = 8 << 20;

#[derive(Default)]
pub struct ConfigScan {
    pub findings: Vec<Finding>,
    pub mcp: Vec<McpServer>,
    /// Sources that exist but could not be read or parsed (`keep`).
    pub unreadable: Vec<Unreadable>,
    /// Project settings read because `.claude.json` lists them.
    pub links: Vec<Link>,
}

struct Ctx<'a> {
    out: &'a mut ConfigScan,
    /// None while reading a machine-wide policy document.
    user: Option<String>,
    /// Empty while reading a machine-wide policy document.
    home: &'a Path,
    policy: &'a Policies,
}

/// Mark a user-level finding as neutralised by a company policy. It is sent as
/// Info, so servers that do not know `mitigated_by` do not count it as a risk.
fn mitigate(f: &mut Finding, by: String) {
    f.raw_severity = Some(f.severity);
    f.severity = Severity::Info;
    f.mitigated_by = by;
    f.title.push_str(" (zmírněno firemní politikou)");
}

impl Ctx<'_> {
    fn finding(&mut self, tool: &str, severity: Severity, code: &str, title: &str, detail: String, source: &Path) {
        let mut f = Finding {
            tool: tool.into(),
            user: self.user.clone(),
            severity,
            code: code.into(),
            title: title.into(),
            detail,
            source: self.display(source),
            ..Default::default()
        };
        // Managed settings neutralise what a user configured, not the policy itself.
        if self.user.is_some() && tool == "claude-code" {
            if let Some(by) = self.policy.claude.as_ref().and_then(|c| c.mitigation(code)) {
                mitigate(&mut f, by);
            }
        }
        self.out.findings.push(f);
    }

    /// Apply a mitigation decided by the caller to the finding just added.
    fn mitigate_last(&mut self, by: Option<String>) {
        if let (Some(by), Some(f)) = (by, self.out.findings.last_mut()) {
            if !f.is_mitigated() {
                mitigate(f, by);
            }
        }
    }

    /// Note a source that exists but cannot be used.
    fn fail(&mut self, p: &Path, error: String) {
        let source = self.display(p);
        self.out.unreadable.push(Unreadable { user: self.user.clone(), source, error });
    }

    fn display(&self, p: &Path) -> String {
        if self.home.as_os_str().is_empty() {
            return p.display().to_string();
        }
        match p.strip_prefix(self.home) {
            Ok(rel) => format!("%USERPROFILE%\\{}", rel.display()),
            Err(_) => p.display().to_string(),
        }
    }
}

/// Parse JSON or JSONC (comments and trailing commas allowed).
pub fn parse_jsonc(raw: &str) -> Result<Value, String> {
    serde_json::from_str(raw).or_else(|_| serde_json::from_str(&strip_jsonc(raw))).map_err(|e| format!("neplatný JSON: {e}"))
}

/// Text of a settings file; a file that exists but cannot be read is noted.
fn text(ctx: &mut Ctx, p: &Path) -> Option<String> {
    match keep::read_text(p, MAX_FILE) {
        Ok(t) => t,
        Err(e) => {
            ctx.fail(p, e);
            None
        }
    }
}

/// Remove // and /* */ comments and trailing commas outside strings.
pub fn strip_jsonc(s: &str) -> String {
    let b: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
                i += 1;
            }
            '/' if b.get(i + 1) == Some(&'/') => {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
            }
            '/' if b.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            ',' => {
                let mut j = i + 1;
                while j < b.len() && b[j].is_whitespace() {
                    j += 1;
                }
                if !matches!(b.get(j), Some('}') | Some(']')) {
                    out.push(c);
                }
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn load(ctx: &mut Ctx, p: &Path) -> Option<Value> {
    let raw = text(ctx, p)?;
    match parse_jsonc(&raw) {
        Ok(v) => Some(v),
        Err(e) => {
            ctx.fail(p, e);
            None
        }
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        _ => vec![],
    }
}

/// Parse a `{ "name": { command, args, url, env, ... } }` map.
fn mcp_map(ctx: &mut Ctx, client: &str, map: Option<&Value>, source: &Path) {
    let Some(Value::Object(servers)) = map else { return };
    for (name, cfg) in servers {
        let command = cfg.get("command").and_then(Value::as_str).unwrap_or("").to_string();
        let args = redact_args(&strings(cfg.get("args")));
        let url_raw = cfg.get("url").or_else(|| cfg.get("serverUrl")).or_else(|| cfg.get("httpUrl")).and_then(Value::as_str).unwrap_or("");
        let url = strip_url_secrets(url_raw).unwrap_or_default();
        let env_keys = match cfg.get("env") {
            Some(Value::Object(m)) => m.keys().cloned().collect(),
            _ => vec![],
        };
        let mut auto = strings(cfg.get("autoApprove"));
        auto.extend(strings(cfg.get("alwaysAllow")));
        if cfg.get("trust").and_then(Value::as_bool) == Some(true) {
            auto.push("*".into());
        }
        let disabled = cfg.get("disabled").and_then(Value::as_bool).unwrap_or(false) || cfg.get("enabled").and_then(Value::as_bool) == Some(false);
        let transport = if url.is_empty() { "stdio" } else { "http" };
        let tags = tag_mcp(name, &command, &args, &url);
        let sev = mcp_severity(&tags, !auto.is_empty());
        if !disabled && sev >= Severity::Medium {
            let mut detail = format!("{name}: {command} {}", args.join(" ")).trim().to_string();
            if !url.is_empty() {
                detail = format!("{name}: {url}");
            }
            if !tags.is_empty() {
                detail.push_str(&format!(" [{}]", tags.join(", ")));
            }
            let title = if auto.is_empty() {
                "MCP server s citlivými schopnostmi"
            } else {
                "MCP server s automatickým schvalováním nástrojů"
            };
            ctx.finding(client, sev, "mcp.risky-server", title, detail, source);
            if ctx.user.is_some() && client == "claude-code" {
                let by = ctx.policy.claude.as_ref().and_then(|c| c.mcp_blocked(name));
                ctx.mitigate_last(by);
            }
        }
        ctx.out.mcp.push(McpServer {
            client: client.into(),
            user: ctx.user.clone(),
            name: name.clone(),
            transport: transport.into(),
            command,
            args,
            url,
            env_keys,
            tags,
            auto_approve: auto,
            source: ctx.display(source),
        });
    }
}

// ---------------------------------------------------------------- Claude Code

const SHELL_TOOLS: &[&str] = &["bash", "powershell", "shell"];
const NET_WORDS: &[&str] = &["nmap", "masscan", "ssh", "psexec", "test-netconnection", "ping", "curl", "wget", "invoke-webrequest", "nc ", "netcat", "arp"];

fn claude_permissions(ctx: &mut Ctx, v: &Value, source: &Path) {
    let perms = v.get("permissions");
    let mode = perms.and_then(|p| p.get("defaultMode")).and_then(Value::as_str).unwrap_or("");
    match mode {
        "bypassPermissions" => ctx.finding("claude-code", Severity::High, "claude.bypass-permissions",
            "Claude Code: výchozí režim bez jakéhokoli potvrzování", format!("defaultMode={mode}"), source),
        "acceptEdits" => ctx.finding("claude-code", Severity::Low, "claude.accept-edits",
            "Claude Code: automaticky přijímá úpravy souborů", format!("defaultMode={mode}"), source),
        _ => {}
    }
    if perms.and_then(|p| p.get("disableBypassPermissionsMode")).and_then(Value::as_str) == Some("disable") {
        ctx.finding("claude-code", Severity::Info, "claude.bypass-disabled", "Claude Code: režim bez potvrzování je zakázán politikou", "disableBypassPermissionsMode=disable".into(), source);
    }
    for allow in strings(perms.and_then(|p| p.get("allow"))) {
        let l = allow.to_lowercase();
        let tool = l.split('(').next().unwrap_or("").trim();
        let inner = l.split_once('(').map(|(_, r)| r.trim_end_matches(')').trim()).unwrap_or("");
        if SHELL_TOOLS.contains(&tool) && (inner.is_empty() || inner == "*" || inner == ":*" || inner == "*:*") {
            ctx.finding("claude-code", Severity::High, "claude.allow-any-shell",
                "Claude Code: povoleno spouštět libovolné příkazy bez ptaní", allow.clone(), source);
        } else if SHELL_TOOLS.contains(&tool) && NET_WORDS.iter().any(|w| inner.contains(w)) {
            ctx.finding("claude-code", Severity::High, "claude.allow-network-command",
                "Claude Code: trvale povolen síťový příkaz", allow.clone(), source);
        } else if tool.starts_with("mcp__") && inner.is_empty() && (tool.matches("__").count() == 1 || tool.ends_with("__*")) {
            ctx.finding("claude-code", Severity::Medium, "claude.allow-mcp-all",
                "Claude Code: všechny nástroje MCP serveru bez ptaní", allow.clone(), source);
        }
    }
    for dir in strings(perms.and_then(|p| p.get("additionalDirectories"))) {
        if is_broad_path(&dir) {
            ctx.finding("claude-code", Severity::Medium, "claude.broad-directory",
                "Claude Code: přístup k celému disku nebo profilu", dir, source);
        }
    }
    if v.get("skipDangerousModePermissionPrompt").and_then(Value::as_bool) == Some(true) {
        ctx.finding("claude-code", Severity::High, "claude.dangerous-mode-accepted",
            "Claude Code: uživatel potvrdil režim --dangerously-skip-permissions", "skipDangerousModePermissionPrompt=true".into(), source);
    }
    if v.get("enableAllProjectMcpServers").and_then(Value::as_bool) == Some(true) {
        ctx.finding("claude-code", Severity::Medium, "claude.all-project-mcp",
            "Claude Code: automaticky povoluje MCP servery z cizích repozitářů", "enableAllProjectMcpServers=true".into(), source);
    }
    // Hooks in a managed policy are the administrator's own choice.
    if ctx.user.is_some() && v.get("hooks").is_some_and(|h| h.as_object().is_some_and(|m| !m.is_empty())) {
        ctx.finding("claude-code", Severity::Low, "claude.hooks", "Claude Code: nastaveny hooky (spouští příkazy automaticky)", "hooks".into(), source);
    }
    if let Some(Value::Object(env)) = v.get("env") {
        if let Some(url) = env.get("ANTHROPIC_BASE_URL").and_then(Value::as_str) {
            ctx.finding("claude-code", Severity::Medium, "claude.custom-endpoint",
                "Claude Code: přesměrován na jiný API endpoint", strip_url_secrets(url).unwrap_or_else(|| url.into()), source);
        }
    }
    mcp_map(ctx, "claude-code", v.get("mcpServers"), source);
}

fn scan_claude(ctx: &mut Ctx) {
    let home = ctx.home.to_path_buf();
    for rel in [".claude\\settings.json", ".claude\\settings.local.json"] {
        let p = home.join(rel);
        if let Some(v) = load(ctx, &p) {
            claude_permissions(ctx, &v, &p);
        }
    }
    let state = home.join(".claude.json");
    if let Some(v) = load(ctx, &state) {
        mcp_map(ctx, "claude-code", v.get("mcpServers"), &state);
        if let Some(Value::Object(projects)) = v.get("projects") {
            for (path, proj) in projects.iter().take(100) {
                mcp_map(ctx, "claude-code", proj.get("mcpServers"), &state);
                for allow in strings(proj.get("allowedTools")) {
                    let l = allow.to_lowercase();
                    if SHELL_TOOLS.iter().any(|t| l == *t || l.starts_with(&format!("{t}(*")) || l == format!("{t}(:*)")) {
                        ctx.finding("claude-code", Severity::High, "claude.allow-any-shell",
                            "Claude Code: povoleno spouštět libovolné příkazy bez ptaní", format!("{allow} v {path}"), &state);
                    }
                }
                // Project-level settings and MCP definitions. Read at every
                // regular scan but not watched: a watch would keep the user
                // from renaming or moving the project folder.
                let root = PathBuf::from(path);
                let via = ctx.display(&state);
                watch::unwatched(|| {
                    for rel in [".claude\\settings.json", ".claude\\settings.local.json", ".mcp.json"] {
                        let p = root.join(rel);
                        // Without `.claude.json` the agent would not know this file.
                        let link = Link { user: ctx.user.clone(), source: ctx.display(&p), via: via.clone() };
                        ctx.out.links.push(link);
                        if let Some(v) = load(ctx, &p) {
                            if rel == ".mcp.json" {
                                mcp_map(ctx, "claude-code", v.get("mcpServers"), &p);
                            } else {
                                claude_permissions(ctx, &v, &p);
                            }
                        }
                    }
                });
            }
        }
    }
}

// ---------------------------------------------------------------- Codex

/// The Codex finding for a sandbox and approval combination.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CodexRisk {
    Yolo,
    FullAccess,
    NeverAsk,
}

fn codex_risk(sandbox: &str, approval: &str) -> Option<CodexRisk> {
    match (sandbox == "danger-full-access", approval == "never") {
        (true, true) => Some(CodexRisk::Yolo),
        (true, false) => Some(CodexRisk::FullAccess),
        (false, true) => Some(CodexRisk::NeverAsk),
        (false, false) => None,
    }
}

fn codex_finding(ctx: &mut Ctx, risk: CodexRisk, detail: String, source: &Path) {
    match risk {
        CodexRisk::Yolo => ctx.finding("codex-cli", Severity::High, "codex.yolo",
            "Codex: plný přístup k systému a nikdy se neptá", detail, source),
        CodexRisk::FullAccess => ctx.finding("codex-cli", Severity::High, "codex.full-access",
            "Codex: vypnutý sandbox (plný přístup k systému)", detail, source),
        CodexRisk::NeverAsk => ctx.finding("codex-cli", Severity::Medium, "codex.never-ask",
            "Codex: nikdy nežádá o schválení příkazů", detail, source),
    }
}

fn codex_section(ctx: &mut Ctx, t: &toml::Table, label: &str, source: &Path) {
    let sandbox = t.get("sandbox_mode").and_then(|v| v.as_str()).unwrap_or("");
    let approval = t.get("approval_policy").and_then(|v| v.as_str()).unwrap_or("");
    let mut parts = Vec::new();
    if sandbox == "danger-full-access" {
        parts.push(format!("sandbox_mode={sandbox}"));
    }
    if approval == "never" {
        parts.push(format!("approval_policy={approval}"));
    }
    let detail = format!("{label}{}", parts.join(", "));
    if let Some(raw) = codex_risk(sandbox, approval) {
        // A value the requirements do not allow falls back to an allowed one.
        let req = ctx.policy.codex.clone();
        let (sandbox_ok, approval_ok) = req.as_ref().map_or((true, true), |r| (r.sandbox_allowed(sandbox), r.approval_allowed(approval)));
        let effective = codex_risk(if sandbox_ok { sandbox } else { "" }, if approval_ok { approval } else { "" });
        let blocked: Vec<String> = [(!sandbox_ok).then(|| format!("sandbox_mode={sandbox}")), (!approval_ok).then(|| format!("approval_policy={approval}"))]
            .into_iter()
            .flatten()
            .collect();
        let by = req.map(|r| format!("{}: {} není povoleno", r.source, blocked.join(", ")));
        match effective {
            Some(e) if e == raw => codex_finding(ctx, raw, detail, source),
            // Part of the combination is blocked; the rest still applies.
            Some(e) => codex_finding(ctx, e, format!("{detail} ({})", by.unwrap_or_default()), source),
            None => {
                codex_finding(ctx, raw, detail, source);
                ctx.mitigate_last(by);
            }
        }
    }
    if let Some(ws) = t.get("sandbox_workspace_write").and_then(|v| v.as_table()) {
        if ws.get("network_access").and_then(|v| v.as_bool()) == Some(true) {
            ctx.finding("codex-cli", Severity::Medium, "codex.network",
                "Codex: sandbox má povolený přístup do sítě", format!("{label}sandbox_workspace_write.network_access=true"), source);
        }
    }
}

fn load_toml(ctx: &mut Ctx, p: &Path) -> Option<toml::Table> {
    let raw = text(ctx, p)?;
    match raw.parse::<toml::Table>() {
        Ok(t) => Some(t),
        Err(e) => {
            let first = e.to_string().lines().next().unwrap_or("").to_string();
            ctx.fail(p, format!("neplatný TOML: {first}"));
            None
        }
    }
}

fn scan_codex(ctx: &mut Ctx) {
    let p = ctx.home.join(".codex\\config.toml");
    let Some(table) = load_toml(ctx, &p) else { return };
    codex_section(ctx, &table, "", &p);
    if let Some(profiles) = table.get("profiles").and_then(|v| v.as_table()) {
        for (name, prof) in profiles {
            if let Some(t) = prof.as_table() {
                codex_section(ctx, t, &format!("[profiles.{name}] "), &p);
            }
        }
    }
    if let Some(servers) = table.get("mcp_servers") {
        // Convert to JSON so MCP handling stays in one place.
        if let Ok(json) = serde_json::to_value(servers) {
            mcp_map(ctx, "codex-cli", Some(&json), &p);
        }
    }
}

// ---------------------------------------------------------------- Gemini CLI

fn find_key<'a>(v: &'a Value, key: &str, depth: u32, out: &mut Vec<&'a Value>) {
    if depth == 0 {
        return;
    }
    if let Value::Object(m) = v {
        for (k, x) in m {
            if k == key {
                out.push(x);
            }
            find_key(x, key, depth - 1, out);
        }
    }
}

fn scan_gemini(ctx: &mut Ctx) {
    let p = ctx.home.join(".gemini\\settings.json");
    let Some(v) = load(ctx, &p) else { return };
    let mut hits = Vec::new();
    find_key(&v, "approvalMode", 4, &mut hits);
    if hits.iter().any(|x| x.as_str() == Some("yolo")) {
        ctx.finding("gemini-cli", Severity::High, "gemini.yolo", "Gemini CLI: režim YOLO (vše bez potvrzení)", "approvalMode=yolo".into(), &p);
    }
    hits.clear();
    find_key(&v, "autoAccept", 4, &mut hits);
    if hits.iter().any(|x| x.as_bool() == Some(true)) {
        ctx.finding("gemini-cli", Severity::Medium, "gemini.auto-accept", "Gemini CLI: automaticky přijímá bezpečné akce", "autoAccept=true".into(), &p);
    }
    mcp_map(ctx, "gemini-cli", v.get("mcpServers"), &p);
}

// ---------------------------------------------------------------- helpers for allow lists

fn has_net_word(s: &str) -> bool {
    let l = s.to_lowercase();
    NET_WORDS.iter().any(|w| l.contains(w))
}

/// A command pattern (regex or glob) that matches any command.
fn is_wildcard(p: &str) -> bool {
    let t = p.trim().trim_start_matches('^').trim_end_matches('$').trim_matches('/');
    matches!(t, "" | ".*" | ".+" | "*" | "**" | "(.*)" | ".*.*")
}

/// "High" when a pattern allows any command, "Medium" when one allows a network command.
fn allow_list_severity<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Option<(Severity, Vec<String>)> {
    let patterns: Vec<&str> = patterns.into_iter().collect();
    let any: Vec<String> = patterns.iter().filter(|p| is_wildcard(p)).map(|p| p.to_string()).collect();
    if !any.is_empty() {
        return Some((Severity::High, any));
    }
    let net: Vec<String> = patterns.iter().filter(|p| has_net_word(p)).map(|p| p.to_string()).collect();
    (!net.is_empty()).then_some((Severity::Medium, net))
}

// ---------------------------------------------------------------- Zed
// zed.dev/docs/ai/tool-permissions and /docs/configuring-zed, read 2026-12-28:
// `agent.tool_permissions.default` ("confirm" | "allow" | "deny"), per tool
// `agent.tool_permissions.tools.<tool>.{default, always_allow: [{pattern}]}`,
// before v0.224 `agent.always_allow_tool_actions`; MCP under `context_servers`.
// The settings path %APPDATA%\Zed\settings.json is derived from the uninstall
// page (configuration in the Zed folder under %APPDATA%) and the file name in
// the settings docs; verify in the VM.

fn scan_zed(ctx: &mut Ctx, roaming: &Path) {
    let p = roaming.join("Zed\\settings.json");
    let Some(v) = load(ctx, &p) else { return };
    let agent = v.get("agent");
    let perms = agent.and_then(|a| a.get("tool_permissions"));
    if perms.and_then(|t| t.get("default")).and_then(Value::as_str) == Some("allow") {
        ctx.finding("zed", Severity::High, "zed.allow-all-tools", "Zed: agent spouští všechny nástroje bez potvrzení", "agent.tool_permissions.default=allow".into(), &p);
    } else if agent.and_then(|a| a.get("always_allow_tool_actions")).and_then(Value::as_bool) == Some(true) {
        ctx.finding("zed", Severity::High, "zed.allow-all-tools", "Zed: agent spouští všechny nástroje bez potvrzení", "agent.always_allow_tool_actions=true".into(), &p);
    }
    if let Some(term) = perms.and_then(|t| t.get("tools")).and_then(|t| t.get("terminal")) {
        if term.get("default").and_then(Value::as_str) == Some("allow") {
            ctx.finding("zed", Severity::High, "zed.terminal-allow", "Zed: agent smí v terminálu spouštět příkazy bez potvrzení", "tools.terminal.default=allow".into(), &p);
        } else {
            let patterns: Vec<&str> = term.get("always_allow").and_then(Value::as_array).map(|a| a.iter().filter_map(|r| r.get("pattern").and_then(Value::as_str)).collect()).unwrap_or_default();
            if let Some((sev, hits)) = allow_list_severity(patterns) {
                ctx.finding("zed", sev, "zed.terminal-allow", "Zed: agent smí v terminálu spouštět příkazy bez potvrzení", format!("tools.terminal.always_allow: {}", hits.join(", ")), &p);
            }
        }
    }
    mcp_map(ctx, "zed", v.get("context_servers"), &p);
}

// ---------------------------------------------------------------- Warp
// docs.warp.dev/agents/cli/configuration and /permissions-and-profiles, read
// 2026-12-28: %LOCALAPPDATA%\warp\Warp\config\cli\settings.toml with
// `[agents.execution_profiles.<name>]` keys `execute_commands`,
// `mcp_permissions` ("agent_decides" | "always_ask" | "always_allow"),
// `command_allowlist` (regexes), `command_denylist` (setting it replaces the
// default list of risky commands). MCP: `.mcp.json` next to it, and for the
// app `~/.warp/.mcp.json` (/agents/capabilities/mcp).

fn scan_warp(ctx: &mut Ctx, home: &Path) {
    let dir = home.join("AppData\\Local\\warp\\Warp\\config\\cli");
    let p = dir.join("settings.toml");
    if let Some(table) = load_toml(ctx, &p) {
        let profiles = table.get("agents").and_then(|a| a.get("execution_profiles")).and_then(|e| e.as_table());
        for (name, prof) in profiles.into_iter().flatten() {
            let Some(prof) = prof.as_table() else { continue };
            let label = format!("[agents.execution_profiles.{name}] ");
            if prof.get("execute_commands").and_then(|v| v.as_str()) == Some("always_allow") {
                ctx.finding("warp", Severity::High, "warp.allow-commands", "Warp: agent spouští příkazy bez potvrzení", format!("{label}execute_commands=always_allow"), &p);
            } else {
                let list: Vec<&str> = prof.get("command_allowlist").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                if let Some((sev, hits)) = allow_list_severity(list) {
                    ctx.finding("warp", sev, "warp.allow-commands", "Warp: agent spouští příkazy bez potvrzení", format!("{label}command_allowlist: {}", hits.join(", ")), &p);
                }
            }
            if prof.get("command_denylist").and_then(|v| v.as_array()).is_some_and(|a| a.is_empty()) {
                ctx.finding("warp", Severity::Medium, "warp.denylist-cleared", "Warp: vyprázdněn seznam zakázaných příkazů", format!("{label}command_denylist=[]"), &p);
            }
            if prof.get("mcp_permissions").and_then(|v| v.as_str()) == Some("always_allow") {
                ctx.finding("warp", Severity::Medium, "warp.mcp-always-allow", "Warp: nástroje MCP bez potvrzení", format!("{label}mcp_permissions=always_allow"), &p);
            }
        }
    }
    for p in [dir.join(".mcp.json"), home.join(".warp\\.mcp.json")] {
        if let Some(v) = load(ctx, &p) {
            mcp_map(ctx, "warp", v.get("mcpServers"), &p);
        }
    }
}

// ---------------------------------------------------------------- opencode
// opencode.ai/docs/config, /docs/permissions, /docs/mcp-servers, read
// 2026-12-28: ~/.config/opencode/opencode.json(c). V2 `permissions` is a list
// of {action, resource, effect}, the last matching rule wins; V1 `permission`
// has `bash` as "allow"/"ask"/"deny" or a pattern map. MCP: V2 `mcp.servers`,
// V1 `mcp`, local servers with `command` as an array.

/// opencode MCP entries in the common `{command, args, url, disabled}` shape.
fn opencode_mcp(mcp: Option<&Value>) -> Option<Value> {
    let servers = mcp?.get("servers").or(mcp)?.as_object()?;
    let mut out = serde_json::Map::new();
    for (name, cfg) in servers {
        let Some(obj) = cfg.as_object() else { continue };
        if !obj.contains_key("type") && !obj.contains_key("command") && !obj.contains_key("url") {
            continue;
        }
        let mut m = serde_json::Map::new();
        if let Some(cmd) = obj.get("command").and_then(Value::as_array) {
            let parts: Vec<Value> = cmd.clone();
            if let Some(first) = parts.first() {
                m.insert("command".into(), first.clone());
                m.insert("args".into(), Value::Array(parts[1..].to_vec()));
            }
        }
        for key in ["url", "environment", "env", "enabled"] {
            if let Some(x) = obj.get(key) {
                m.insert(if key == "environment" { "env".into() } else { key.into() }, x.clone());
            }
        }
        out.insert(name.clone(), Value::Object(m));
    }
    Some(Value::Object(out))
}

fn scan_opencode(ctx: &mut Ctx, home: &Path) {
    for name in ["opencode.json", "opencode.jsonc"] {
        let p = home.join(".config\\opencode").join(name);
        let Some(v) = load(ctx, &p) else { continue };
        let title = "opencode: příkazy shellu bez potvrzení";
        // V2: the last rule for any shell command decides.
        if let Some(rules) = v.get("permissions").and_then(Value::as_array) {
            let any = |r: &&Value| {
                let action = r.get("action").and_then(Value::as_str).unwrap_or("");
                let resource = r.get("resource").and_then(Value::as_str).unwrap_or("*");
                matches!(action, "shell" | "*") && is_wildcard(resource)
            };
            let last = rules.iter().filter(any).last().and_then(|r| r.get("effect")).and_then(Value::as_str);
            if last == Some("allow") {
                ctx.finding("opencode", Severity::High, "opencode.allow-shell", title, "permissions: shell * allow".into(), &p);
            } else {
                let net: Vec<&str> = rules
                    .iter()
                    .filter(|r| r.get("action").and_then(Value::as_str) == Some("shell") && r.get("effect").and_then(Value::as_str) == Some("allow"))
                    .filter_map(|r| r.get("resource").and_then(Value::as_str))
                    .filter(|r| has_net_word(r))
                    .collect();
                if !net.is_empty() {
                    ctx.finding("opencode", Severity::Medium, "opencode.allow-shell", title, format!("permissions: shell allow {}", net.join(", ")), &p);
                }
            }
        }
        // V1.
        match v.get("permission") {
            Some(Value::String(s)) if s == "allow" => ctx.finding("opencode", Severity::High, "opencode.allow-shell", title, "permission=allow".into(), &p),
            Some(Value::Object(perm)) => match perm.get("bash") {
                Some(Value::String(s)) if s == "allow" => ctx.finding("opencode", Severity::High, "opencode.allow-shell", title, "permission.bash=allow".into(), &p),
                Some(Value::Object(map)) => {
                    let allowed: Vec<&str> = map.iter().filter(|(_, e)| e.as_str() == Some("allow")).map(|(k, _)| k.as_str()).collect();
                    if let Some((sev, hits)) = allow_list_severity(allowed) {
                        ctx.finding("opencode", sev, "opencode.allow-shell", title, format!("permission.bash: {} = allow", hits.join(", ")), &p);
                    }
                }
                _ => {}
            },
            _ => {}
        }
        if let Some(m) = opencode_mcp(v.get("mcp")) {
            mcp_map(ctx, "opencode", Some(&m), &p);
        }
    }
}

// ---------------------------------------------------------------- Goose
// goose-docs.ai/docs/guides/config-files, read 2026-12-28: Windows
// %APPDATA%\Block\goose\config\config.yaml, `GOOSE_MODE` is "auto" (default),
// "approve" or "smart_approve". Only this top-level key is read; extensions
// (MCP) need a YAML parser and are left out.

fn goose_mode(yaml: &str) -> Option<String> {
    yaml.lines()
        .filter(|l| !l.starts_with([' ', '\t', '#']))
        .find_map(|l| l.strip_prefix("GOOSE_MODE:"))
        .map(|v| v.split('#').next().unwrap_or("").trim().trim_matches(['"', '\'']).to_string())
}

fn scan_goose(ctx: &mut Ctx, roaming: &Path) {
    let p = roaming.join("Block\\goose\\config\\config.yaml");
    let Some(raw) = text(ctx, &p) else { return };
    let detail = match goose_mode(&raw) {
        Some(m) if m == "auto" => "GOOSE_MODE=auto".to_string(),
        Some(_) => return,
        None => "GOOSE_MODE nenastaven (výchozí auto)".to_string(),
    };
    ctx.finding("goose", Severity::High, "goose.auto-mode", "Goose: režim auto (nástroje a příkazy bez potvrzení)", detail, &p);
}

// ---------------------------------------------------------------- Crush
// crush.charm.land/configuration and the README, read 2026-12-28: Windows
// %USERPROFILE%\.config\crush\crushrc (`permissions allow <tools>`) or the
// legacy crush.json (`permissions.allowed_tools`, `mcp` map).

fn scan_crush(ctx: &mut Ctx, home: &Path) {
    let dir = home.join(".config\\crush");
    let title = "Crush: shell (bash) povolen bez potvrzení";
    let p = dir.join("crushrc");
    if let Some(raw) = text(ctx, &p) {
        let allowed = raw.lines().filter_map(|l| l.trim().strip_prefix("permissions allow ")).flat_map(str::split_whitespace).any(|t| t == "bash");
        if allowed {
            ctx.finding("crush", Severity::High, "crush.allow-bash", title, "permissions allow bash".into(), &p);
        }
    }
    let p = dir.join("crush.json");
    if let Some(v) = load(ctx, &p) {
        if strings(v.get("permissions").and_then(|x| x.get("allowed_tools"))).iter().any(|t| t == "bash") {
            ctx.finding("crush", Severity::High, "crush.allow-bash", title, "permissions.allowed_tools: bash".into(), &p);
        }
        mcp_map(ctx, "crush", v.get("mcp"), &p);
    }
}

// ---------------------------------------------------------------- GitHub Copilot CLI
// docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/configure-copilot-cli,
// read 2026-12-28: $HOME\.copilot\config.json, `trustedFolders` array.

fn scan_copilot_cli(ctx: &mut Ctx, home: &Path) {
    let p = home.join(".copilot\\config.json");
    let Some(v) = load(ctx, &p) else { return };
    for dir in strings(v.get("trustedFolders")) {
        if is_broad_path(&dir) {
            ctx.finding("copilot-cli", Severity::Medium, "copilot.trusted-broad", "Copilot CLI: důvěřuje celému disku nebo profilu", dir, &p);
        }
    }
}

// ---------------------------------------------------------------- Devin Desktop (Windsurf) and Cline CLI
// docs.devin.ai/cli/extensibility/mcp/configuration and /desktop/devin-local/customizations,
// read 2026-12-28: %APPDATA%\devin\mcp_config.json (`mcpServers`), older
// versions `mcpServers` in %APPDATA%\devin\config.json, user hooks under
// `hooks` there. docs.cline.bot/getting-started/config: the Cline CLI keeps
// MCP servers in ~/.cline/data/settings/cline_mcp_settings.json.

fn scan_devin_and_cline(ctx: &mut Ctx, home: &Path, roaming: &Path) {
    let p = roaming.join("devin\\mcp_config.json");
    if let Some(v) = load(ctx, &p) {
        mcp_map(ctx, "windsurf", v.get("mcpServers"), &p);
    }
    let p = roaming.join("devin\\config.json");
    if let Some(v) = load(ctx, &p) {
        mcp_map(ctx, "windsurf", v.get("mcpServers"), &p);
        if v.get("hooks").is_some_and(|h| h.as_object().is_some_and(|m| !m.is_empty())) {
            ctx.finding("windsurf", Severity::Low, "devin.hooks", "Devin Desktop: nastaveny hooky (spouští příkazy automaticky)", "hooks".into(), &p);
        }
    }
    let p = home.join(".cline\\data\\settings\\cline_mcp_settings.json");
    if let Some(v) = load(ctx, &p) {
        mcp_map(ctx, "ext-cline", v.get("mcpServers"), &p);
    }
}

// ---------------------------------------------------------------- VS Code family

fn scan_editor_settings(ctx: &mut Ctx, editor: &str, user_dir: &Path) {
    let p = user_dir.join("settings.json");
    if let Some(v) = load(ctx, &p) {
        for key in ["chat.tools.autoApprove", "chat.tools.global.autoApprove", "github.copilot.chat.agent.autoApprove"] {
            if v.get(key).and_then(Value::as_bool) == Some(true) {
                ctx.finding(editor, Severity::High, "editor.auto-approve-tools",
                    "Agent v editoru spouští nástroje a příkazy bez potvrzení", format!("{key}=true"), &p);
            }
        }
        for key in ["chat.tools.terminal.autoApprove", "chat.agent.terminal.allowList", "github.copilot.chat.agent.terminal.allowList"] {
            if let Some(Value::Object(m)) = v.get(key) {
                let allowed: Vec<&String> = m.iter().filter(|(_, x)| x.as_bool() == Some(true) || x.is_object()).map(|(k, _)| k).collect();
                let wildcard = allowed.iter().any(|k| matches!(k.as_str(), "/.*/" | "/.+/" | "*" | "/^.*$/"));
                if wildcard {
                    ctx.finding(editor, Severity::High, "editor.terminal-any",
                        "Agent v editoru smí spustit libovolný příkaz v terminálu", format!("{key}: {}", allowed.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")), &p);
                } else if allowed.iter().any(|k| NET_WORDS.iter().any(|w| k.to_lowercase().contains(w))) {
                    ctx.finding(editor, Severity::Medium, "editor.terminal-network",
                        "Agent v editoru má bez ptaní povolené síťové příkazy", format!("{key}: {}", allowed.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")), &p);
                }
            }
        }
        // Roo Code (docs.roocode.com, archived 2026-05-15 snapshot): prefix list of auto-approved commands.
        let roo = strings(v.get("roo-cline.allowedCommands"));
        if let Some((sev, hits)) = allow_list_severity(roo.iter().map(String::as_str)) {
            ctx.finding("ext-roo", sev, "roo.allowed-commands", "Roo Code: příkazy schválené předem", format!("roo-cline.allowedCommands: {}", hits.join(", ")), &p);
        }
        if v.get("cursor.composer.yoloMode").and_then(Value::as_bool) == Some(true) {
            ctx.finding(editor, Severity::High, "cursor.yolo", "Cursor: YOLO režim (příkazy bez potvrzení)", "yoloMode=true".into(), &p);
        }
        if let Some(mcp) = v.get("mcp") {
            mcp_map(ctx, editor, mcp.get("servers"), &p);
        }
    }
    let p = user_dir.join("mcp.json");
    if let Some(v) = load(ctx, &p) {
        mcp_map(ctx, editor, v.get("servers").or_else(|| v.get("mcpServers")), &p);
    }
    // Cline, Roo Code and Kilo Code keep MCP servers with auto-approve lists here.
    for (ext, file, client) in [
        ("saoudrizwan.claude-dev", "cline_mcp_settings.json", "ext-cline"),
        ("rooveterinaryinc.roo-cline", "mcp_settings.json", "ext-roo"),
        ("kilocode.kilo-code", "mcp_settings.json", "ext-kilo"),
    ] {
        let p = user_dir.join("globalStorage").join(ext).join("settings").join(file);
        if let Some(v) = load(ctx, &p) {
            mcp_map(ctx, client, v.get("mcpServers"), &p);
        }
    }
}

// ---------------------------------------------------------------- entry point

pub fn scan(profiles: &[Profile]) -> ConfigScan {
    scan_with(profiles, &policy::read())
}

/// Findings about the policies themselves, and risks a policy document sets machine-wide.
fn policy_findings(out: &mut ConfigScan, policies: &Policies) {
    out.unreadable.extend(policies.unreadable.iter().cloned());
    let mut ctx = Ctx { out, user: None, home: Path::new(""), policy: policies };
    for n in &policies.notes {
        let src = Path::new(&n.source);
        match n.kind {
            Note::ClaudeActive => ctx.finding(n.tool, Severity::Info, "claude.managed-policy",
                "Claude Code: nasazena firemní politika (managed-settings)", n.detail.clone(), src),
            Note::ClaudeWrongLocation => {
                // Worse when it is the only policy: the administrator believes it applies.
                let sev = if policies.claude.is_some() { Severity::Low } else { Severity::Medium };
                ctx.finding(n.tool, sev, "claude.policy-wrong-location",
                    "Claude Code: politika na neplatném místě (nečte se)", n.detail.clone(), src)
            }
            Note::ClaudeInvalid => ctx.finding(n.tool, Severity::Medium, "claude.policy-invalid",
                "Claude Code: firemní politika nejde přečíst", n.detail.clone(), src),
            Note::CodexActive => ctx.finding(n.tool, Severity::Info, "codex.requirements",
                "Codex: nasazena firemní pravidla (requirements.toml)", n.detail.clone(), src),
            Note::CodexUserOwned => ctx.finding(n.tool, Severity::Low, "codex.requirements-user-owned",
                "Codex: pravidla vytvořil běžný uživatel, ne správce", n.detail.clone(), src),
            Note::CodexInvalid => ctx.finding(n.tool, Severity::Medium, "codex.requirements-invalid",
                "Codex: firemní pravidla nejdou přečíst", n.detail.clone(), src),
            Note::DockerModelRunnerDisabled => ctx.finding(n.tool, Severity::Info, "docker.model-runner-disabled",
                "Docker Model Runner zakázán politikou Docker Desktop", n.detail.clone(), src),
        }
    }
    // The managed document can itself be risky (e.g. defaultMode=bypassPermissions).
    if let Some(c) = &policies.claude {
        let src = PathBuf::from(&c.source);
        claude_permissions(&mut ctx, &c.doc, &src);
    }
}

pub fn scan_with(profiles: &[Profile], policies: &Policies) -> ConfigScan {
    let mut out = ConfigScan::default();
    policy_findings(&mut out, policies);
    for prof in profiles {
        let mut ctx = Ctx { out: &mut out, user: Some(prof.user.clone()), home: &prof.dir, policy: policies };
        scan_claude(&mut ctx);
        scan_codex(&mut ctx);
        scan_gemini(&mut ctx);
        let roaming = prof.dir.join("AppData\\Roaming");
        scan_zed(&mut ctx, &roaming);
        scan_warp(&mut ctx, &prof.dir);
        scan_opencode(&mut ctx, &prof.dir);
        scan_goose(&mut ctx, &roaming);
        scan_crush(&mut ctx, &prof.dir);
        scan_copilot_cli(&mut ctx, &prof.dir);
        scan_devin_and_cline(&mut ctx, &prof.dir, &roaming);
        for (dir, editor) in [("Code", "vscode"), ("Code - Insiders", "vscode"), ("Cursor", "cursor"), ("Windsurf", "windsurf"), ("Kiro", "kiro"), ("Antigravity", "antigravity")] {
            let user_dir = roaming.join(dir).join("User");
            if watch::is_dir(&user_dir) {
                scan_editor_settings(&mut ctx, editor, &user_dir);
            }
        }
        let p = roaming.join("Claude\\claude_desktop_config.json");
        if let Some(v) = load(&mut ctx, &p) {
            mcp_map(&mut ctx, "claude-desktop", v.get("mcpServers"), &p);
        }
        for (rel, client) in [(".cursor\\mcp.json", "cursor"), (".codeium\\windsurf\\mcp_config.json", "windsurf"), (".lmstudio\\mcp.json", "lm-studio"), (".kiro\\settings\\mcp.json", "kiro")] {
            let p = prof.dir.join(rel);
            if let Some(v) = load(&mut ctx, &p) {
                mcp_map(&mut ctx, client, v.get("mcpServers"), &p);
            }
        }
    }
    dedupe(&mut out);
    out
}

fn dedupe(out: &mut ConfigScan) {
    let mut seen = std::collections::HashSet::new();
    out.findings.retain(|f| seen.insert((f.user.clone(), f.code.clone(), f.detail.clone())));
    let mut seen = std::collections::HashSet::new();
    out.mcp.retain(|m| seen.insert((m.user.clone(), m.client.clone(), m.name.clone(), m.command.clone(), m.url.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ao-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn profile(dir: &Path) -> Profile {
        Profile { user: "TEST\\alice".into(), dir: dir.to_path_buf(), sid: String::new() }
    }

    #[test]
    fn jsonc() {
        let v: Value = serde_json::from_str(&strip_jsonc("{\n // c\n \"a\": \"x//y\", /* b */ \"b\": [1,2,],\n}")).unwrap();
        assert_eq!(v["a"], "x//y");
        assert_eq!(v["b"][1], 2);
    }

    #[test]
    fn claude_and_codex_risks() {
        let d = tmp("cfg");
        std::fs::create_dir_all(d.join(".claude")).unwrap();
        std::fs::write(d.join(".claude\\settings.json"), r#"{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash(*)","Bash(nmap:*)","Read"]},"skipDangerousModePermissionPrompt":true}"#).unwrap();
        std::fs::write(d.join(".claude.json"), r#"{"mcpServers":{"kali":{"command":"docker","args":["run","kali-mcp","--token","sk-ant-api03-zzzzzzzzzzzzzzzzzz"]}}}"#).unwrap();
        std::fs::create_dir_all(d.join(".codex")).unwrap();
        std::fs::write(d.join(".codex\\config.toml"), "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"@modelcontextprotocol/server-filesystem\", \"C:\\\\\"]\n").unwrap();
        std::fs::create_dir_all(d.join("AppData\\Roaming\\Code\\User")).unwrap();
        std::fs::write(d.join("AppData\\Roaming\\Code\\User\\settings.json"), "{\n // editor\n \"chat.tools.autoApprove\": true,\n}").unwrap();

        let scan = scan_with(&[profile(&d)], &Policies::default());
        let codes: Vec<&str> = scan.findings.iter().map(|f| f.code.as_str()).collect();
        for want in ["claude.bypass-permissions", "claude.allow-any-shell", "claude.allow-network-command", "claude.dangerous-mode-accepted", "codex.yolo", "editor.auto-approve-tools", "mcp.risky-server"] {
            assert!(codes.contains(&want), "missing {want} in {codes:?}");
        }
        let kali = scan.mcp.iter().find(|m| m.name == "kali").unwrap();
        assert!(kali.args.contains(&"***".to_string()));
        assert!(!kali.args.iter().any(|a| a.starts_with("sk-")));
        let fs = scan.mcp.iter().find(|m| m.name == "fs").unwrap();
        assert!(fs.tags.contains(&"filesystem-broad".to_string()));
        assert!(scan.unreadable.is_empty(), "{:?}", scan.unreadable);
        // Without a policy the risks stay high and unmitigated.
        for code in ["claude.bypass-permissions", "claude.allow-any-shell", "codex.yolo"] {
            let f = by_code(&scan, code);
            assert_eq!((f.severity, f.is_mitigated(), f.raw_severity), (Severity::High, false, None), "{code}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A profile with the risky Claude Code and Codex settings seen in the VM.
    fn risky_profile(d: &Path) {
        std::fs::create_dir_all(d.join(".claude")).unwrap();
        std::fs::write(d.join(".claude\\settings.json"), r#"{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash(*)"]},
            "skipDangerousModePermissionPrompt":true,"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"x"}]}]}}"#).unwrap();
        std::fs::write(d.join(".claude.json"), r#"{"mcpServers":{"kali":{"command":"docker","args":["run","kali-mcp"]}}}"#).unwrap();
        std::fs::create_dir_all(d.join(".codex")).unwrap();
        std::fs::write(d.join(".codex\\config.toml"), "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n").unwrap();
    }

    fn by_code<'a>(scan: &'a ConfigScan, code: &str) -> &'a Finding {
        scan.findings.iter().find(|f| f.code == code && f.user.is_some()).unwrap_or_else(|| panic!("missing {code}"))
    }

    #[test]
    fn claude_policy_in_registry_mitigates_user_settings() {
        let root = policy::tests::tmp("cfg-claude");
        let home = root.join("Users\\alice");
        risky_profile(&home);
        let reg = r#"{"permissions":{"disableBypassPermissionsMode":"disable"},"allowManagedPermissionRulesOnly":true,
            "allowManagedHooksOnly":true,"allowManagedMcpServersOnly":true,"allowedMcpServers":[{"serverName":"github"}]}"#;
        let policies = policy::read_from(&policy::tests::sources(&root, Some(reg)));
        let scan = scan_with(&[profile(&home)], &policies);
        for code in ["claude.bypass-permissions", "claude.dangerous-mode-accepted", "claude.allow-any-shell", "claude.hooks", "mcp.risky-server"] {
            let f = by_code(&scan, code);
            assert_eq!(f.severity, Severity::Info, "{code}");
            assert!(f.raw_severity.is_some_and(|s| s >= Severity::Low), "{code}");
            assert!(f.mitigated_by.starts_with("HKLM\\SOFTWARE\\Policies\\ClaudeCode"), "{code}: {}", f.mitigated_by);
            assert!(f.title.ends_with("(zmírněno firemní politikou)"), "{code}");
        }
        assert_eq!(by_code(&scan, "claude.bypass-permissions").raw_severity, Some(Severity::High));
        // Codex is not covered by the Claude Code policy.
        assert!(!by_code(&scan, "codex.yolo").is_mitigated());
        let control = scan.findings.iter().find(|f| f.code == "claude.managed-policy").unwrap();
        assert_eq!((control.user.as_deref(), control.severity), (None, Severity::Info));
        assert!(control.source.starts_with("HKLM"));
        // The machine-wide control from the policy document, not from the user.
        assert!(scan.findings.iter().any(|f| f.code == "claude.bypass-disabled" && f.user.is_none()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn partial_claude_policy_mitigates_only_its_keys() {
        let root = policy::tests::tmp("cfg-partial");
        let home = root.join("Users\\alice");
        risky_profile(&home);
        let dir = root.join("Program Files\\ClaudeCode");
        policy::tests::write(&dir.join("managed-settings.d\\10-bypass.json"), r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);
        let policies = policy::read_from(&policy::tests::sources(&root, None));
        let scan = scan_with(&[profile(&home)], &policies);
        assert!(by_code(&scan, "claude.bypass-permissions").is_mitigated());
        let shell = by_code(&scan, "claude.allow-any-shell");
        assert_eq!((shell.severity, shell.is_mitigated()), (Severity::High, false));
        assert!(!by_code(&scan, "mcp.risky-server").is_mitigated());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_claude_policy_does_not_mitigate() {
        let root = policy::tests::tmp("cfg-legacy");
        let home = root.join("Users\\alice");
        risky_profile(&home);
        policy::tests::write(&root.join("ProgramData\\ClaudeCode\\managed-settings.json"), r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);
        let policies = policy::read_from(&policy::tests::sources(&root, None));
        let scan = scan_with(&[profile(&home)], &policies);
        let f = by_code(&scan, "claude.bypass-permissions");
        assert_eq!((f.severity, f.is_mitigated()), (Severity::High, false));
        let wrong = scan.findings.iter().find(|f| f.code == "claude.policy-wrong-location").unwrap();
        assert_eq!(wrong.severity, Severity::Medium);
        assert!(wrong.detail.ends_with("ProgramData\\ClaudeCode\\managed-settings.json"), "{}", wrong.detail);
        assert!(!scan.findings.iter().any(|f| f.code == "claude.managed-policy"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn managed_policy_can_be_a_risk_itself() {
        let root = policy::tests::tmp("cfg-riskypolicy");
        policy::tests::write(&root.join("Program Files\\ClaudeCode\\managed-settings.json"),
            r#"{"permissions":{"defaultMode":"bypassPermissions"},"hooks":{"Stop":[]}}"#);
        let policies = policy::read_from(&policy::tests::sources(&root, None));
        let scan = scan_with(&[], &policies);
        let f = scan.findings.iter().find(|f| f.code == "claude.bypass-permissions").unwrap();
        assert_eq!((f.user.as_deref(), f.severity), (None, Severity::High));
        assert!(f.source.ends_with("managed-settings.json"), "{}", f.source);
        assert!(!scan.findings.iter().any(|f| f.code == "claude.hooks"), "admin hooks are not a finding");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn codex_requirements_mitigate_fully_or_partly() {
        let root = policy::tests::tmp("cfg-codex");
        let home = root.join("Users\\alice");
        risky_profile(&home);
        let src = policy::tests::sources(&root, None);
        policy::tests::write(&src.codex_requirements, "allowed_approval_policies = [\"untrusted\", \"on-request\"]\nallowed_sandbox_modes = [\"read-only\", \"workspace-write\"]\n");
        let scan = scan_with(&[profile(&home)], &policy::read_from(&src));
        let f = by_code(&scan, "codex.yolo");
        assert_eq!((f.severity, f.raw_severity), (Severity::Info, Some(Severity::High)));
        assert!(f.mitigated_by.contains("requirements.toml") && f.mitigated_by.contains("approval_policy=never"), "{}", f.mitigated_by);
        assert!(scan.findings.iter().any(|f| f.code == "codex.requirements" && f.user.is_none()));
        // Only the approval policy is restricted: the sandbox stays off.
        policy::tests::write(&src.codex_requirements, "allowed_approval_policies = [\"on-request\"]\n");
        let scan = scan_with(&[profile(&home)], &policy::read_from(&src));
        assert!(!scan.findings.iter().any(|f| f.code == "codex.yolo"));
        let f = by_code(&scan, "codex.full-access");
        assert_eq!((f.severity, f.is_mitigated()), (Severity::High, false));
        assert!(f.detail.contains("approval_policy=never není povoleno"), "{}", f.detail);
        // A file the user created is no control.
        let mut src = src;
        src.trusted = |_| false;
        let scan = scan_with(&[profile(&home)], &policy::read_from(&src));
        assert!(!by_code(&scan, "codex.yolo").is_mitigated());
        assert!(scan.findings.iter().any(|f| f.code == "codex.requirements-user-owned" && f.severity == Severity::Low));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn put(d: &Path, rel: &str, text: &str) {
        let p = d.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn found(scan: &ConfigScan) -> Vec<(String, Severity)> {
        let mut v: Vec<(String, Severity)> = scan.findings.iter().map(|f| (f.code.clone(), f.severity)).collect();
        v.sort();
        v
    }

    fn has(scan: &ConfigScan, code: &str, sev: Severity) -> bool {
        scan.findings.iter().any(|f| f.code == code && f.severity == sev)
    }

    #[test]
    fn zed_agent_permissions() {
        let d = tmp("zed");
        put(&d, "AppData\\Roaming\\Zed\\settings.json", r#"{
            // Zed settings are JSONC
            "agent": {"tool_permissions": {"default": "allow", "tools": {"terminal": {"always_allow": [{"pattern": "^ping\\s"}]}}}},
            "context_servers": {"shell": {"command": "npx", "args": ["-y", "mcp-shell"]}, "off": {"command": "npx", "args": ["kali-mcp"], "enabled": false}},
        }"#);
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert!(has(&scan, "zed.allow-all-tools", Severity::High), "{:?}", found(&scan));
        assert!(has(&scan, "zed.terminal-allow", Severity::Medium), "{:?}", found(&scan));
        assert_eq!(scan.mcp.iter().filter(|m| m.client == "zed").count(), 2);
        assert!(!scan.findings.iter().any(|f| f.detail.contains("kali")), "disabled server is not a finding");
        // The setting from before v0.224 and a wildcard terminal pattern.
        put(&d, "AppData\\Roaming\\Zed\\settings.json", r#"{"agent": {"always_allow_tool_actions": true, "tool_permissions": {"tools": {"terminal": {"always_allow": [{"pattern": ".*"}]}}}}}"#);
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert!(has(&scan, "zed.allow-all-tools", Severity::High) && has(&scan, "zed.terminal-allow", Severity::High), "{:?}", found(&scan));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn warp_execution_profiles() {
        let d = tmp("warp");
        put(&d, "AppData\\Local\\warp\\Warp\\config\\cli\\settings.toml", "[agents.execution_profiles.default]\nexecute_commands = \"agent_decides\"\ncommand_allowlist = ['cargo (build|check|test)(\\s.*)?', 'nmap .*']\ncommand_denylist = []\nmcp_permissions = \"always_allow\"\n\n[agents.execution_profiles.fast]\nexecute_commands = \"always_allow\"\n");
        put(&d, "AppData\\Local\\warp\\Warp\\config\\cli\\.mcp.json", r#"{"mcpServers": {"ssh": {"command": "ssh-mcp"}}}"#);
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert!(has(&scan, "warp.allow-commands", Severity::Medium), "{:?}", found(&scan));
        assert!(has(&scan, "warp.allow-commands", Severity::High), "{:?}", found(&scan));
        assert!(has(&scan, "warp.denylist-cleared", Severity::Medium) && has(&scan, "warp.mcp-always-allow", Severity::Medium));
        assert!(scan.mcp.iter().any(|m| m.client == "warp" && m.name == "ssh"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn opencode_permissions_v1_and_v2() {
        let d = tmp("opencode");
        put(&d, ".config\\opencode\\opencode.json", r#"{"permissions": [{"action": "shell", "resource": "*", "effect": "ask"}, {"action": "shell", "resource": "*", "effect": "allow"}],
            "mcp": {"servers": {"pg": {"type": "local", "command": ["npx", "-y", "@modelcontextprotocol/server-postgres"]}}}}"#);
        put(&d, ".config\\opencode\\opencode.jsonc", "{\n // V1\n \"permission\": {\"bash\": {\"git status\": \"allow\", \"curl *\": \"allow\"}},\n \"mcp\": {\"fs\": {\"type\": \"local\", \"command\": [\"mcp-fs\", \"C:\\\\\"]}}\n}");
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert!(has(&scan, "opencode.allow-shell", Severity::High), "{:?}", found(&scan));
        assert!(has(&scan, "opencode.allow-shell", Severity::Medium), "{:?}", found(&scan));
        let pg = scan.mcp.iter().find(|m| m.name == "pg").unwrap();
        assert_eq!((pg.client.as_str(), pg.command.as_str()), ("opencode", "npx"));
        assert!(pg.tags.contains(&"database".to_string()));
        assert!(scan.mcp.iter().any(|m| m.name == "fs"));
        // The last rule wins: a later "ask" undoes an earlier "allow".
        put(&d, ".config\\opencode\\opencode.json", r#"{"permissions": [{"action": "*", "resource": "*", "effect": "allow"}, {"action": "shell", "resource": "*", "effect": "ask"}]}"#);
        std::fs::remove_file(d.join(".config\\opencode\\opencode.jsonc")).unwrap();
        assert!(scan_with(&[profile(&d)], &Policies::default()).findings.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn goose_mode() {
        let d = tmp("goose");
        let rel = "AppData\\Roaming\\Block\\goose\\config\\config.yaml";
        put(&d, rel, "GOOSE_PROVIDER: openai\nextensions:\n  dev:\n    GOOSE_MODE: approve\n");
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert_eq!(scan.findings[0].detail, "GOOSE_MODE nenastaven (výchozí auto)");
        put(&d, rel, "GOOSE_MODE: \"auto\" # default\n");
        assert!(has(&scan_with(&[profile(&d)], &Policies::default()), "goose.auto-mode", Severity::High));
        put(&d, rel, "GOOSE_MODE: smart_approve\n");
        assert!(scan_with(&[profile(&d)], &Policies::default()).findings.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn crush_and_copilot_cli() {
        let d = tmp("crush");
        put(&d, ".config\\crush\\crushrc", "# crush\npermissions allow view edit bash\n");
        put(&d, ".config\\crush\\crush.json", r#"{"permissions": {"allowed_tools": ["view", "bash"]}, "mcp": {"kali": {"type": "stdio", "command": "docker", "args": ["run", "kali-mcp"]}}}"#);
        put(&d, ".copilot\\config.json", r#"{"trustedFolders": ["C:\\", "C:\\Users\\alice\\src\\app"]}"#);
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert_eq!(scan.findings.iter().filter(|f| f.code == "crush.allow-bash").count(), 2, "{:?}", found(&scan));
        assert!(scan.findings.iter().any(|f| f.code == "mcp.risky-server" && f.tool == "crush"));
        let trusted: Vec<&str> = scan.findings.iter().filter(|f| f.code == "copilot.trusted-broad").map(|f| f.detail.as_str()).collect();
        assert_eq!(trusted, vec!["C:\\"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn devin_cline_cli_and_roo() {
        let d = tmp("devin");
        put(&d, "AppData\\Roaming\\devin\\mcp_config.json", r#"{"mcpServers": {"github": {"command": "npx", "args": ["@modelcontextprotocol/server-github"]}}}"#);
        put(&d, "AppData\\Roaming\\devin\\config.json", r#"{"hooks": {"PreToolUse": [{"matcher": "exec"}]}}"#);
        put(&d, ".cline\\data\\settings\\cline_mcp_settings.json", r#"{"mcpServers": {"term": {"command": "mcp-terminal", "autoApprove": ["run"]}}}"#);
        put(&d, "AppData\\Roaming\\Code\\User\\settings.json", r#"{"roo-cline.allowedCommands": ["git", "npm run", "*"]}"#);
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert!(scan.mcp.iter().any(|m| m.client == "windsurf" && m.name == "github"));
        assert!(has(&scan, "devin.hooks", Severity::Low));
        assert!(scan.mcp.iter().any(|m| m.client == "ext-cline" && m.auto_approve == vec!["run".to_string()]));
        let roo = scan.findings.iter().find(|f| f.code == "roo.allowed-commands").unwrap();
        assert_eq!((roo.severity, roo.tool.as_str(), roo.detail.as_str()), (Severity::High, "ext-roo", "roo-cline.allowedCommands: *"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn clean_station_and_safe_settings_report_nothing() {
        let root = policy::tests::tmp("cfg-clean");
        let d = root.join("Users\\alice");
        std::fs::create_dir_all(&d).unwrap();
        let policies = policy::read_from(&policy::tests::sources(&root, None));
        let scan = scan_with(&[profile(&d)], &policies);
        assert!(scan.findings.is_empty() && scan.mcp.is_empty() && scan.unreadable.is_empty());
        // Safe settings of every tool on the same station.
        put(&d, ".claude\\settings.json", r#"{"permissions":{"allow":["Bash(git status:*)","Read"]}}"#);
        put(&d, "AppData\\Roaming\\Zed\\settings.json", r#"{"agent": {"tool_permissions": {"default": "confirm", "tools": {"terminal": {"always_allow": [{"pattern": "^cargo\\s+test"}], "always_confirm": [{"pattern": "sudo\\s/"}]}}}}, "theme": "One Dark"}"#);
        put(&d, "AppData\\Local\\warp\\Warp\\config\\cli\\settings.toml", "[agents.execution_profiles.default]\nexecute_commands = \"agent_decides\"\napply_code_diffs = \"always_ask\"\ncommand_allowlist = ['cargo (build|check|test)(\\s.*)?']\n");
        put(&d, ".config\\opencode\\opencode.json", r#"{"permissions": [{"action": "shell", "resource": "git push *", "effect": "deny"}, {"action": "shell", "resource": "git status", "effect": "allow"}]}"#);
        put(&d, "AppData\\Roaming\\Block\\goose\\config\\config.yaml", "GOOSE_MODE: approve\n");
        put(&d, ".config\\crush\\crushrc", "permissions allow view ls grep\n");
        put(&d, ".copilot\\config.json", r#"{"trustedFolders": ["C:\\Users\\alice\\src\\app"]}"#);
        put(&d, "AppData\\Roaming\\Code\\User\\settings.json", r#"{"roo-cline.allowedCommands": ["git", "npm run", "echo"]}"#);
        put(&d, "AppData\\Roaming\\devin\\config.json", r#"{"theme": "dark"}"#);
        let scan = scan_with(&[profile(&d)], &policies);
        assert!(scan.findings.is_empty(), "{:?}", found(&scan));
        assert!(scan.unreadable.is_empty(), "{:?}", scan.unreadable);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Every file a finding comes from is watched, except project folders,
    /// and the creation of a tool's missing folder is noticed.
    #[test]
    fn sources_of_findings_are_watched() {
        use crate::watch::{self, ACTION_ADDED, ACTION_MODIFIED};
        let root = policy::tests::tmp("cfg-watch");
        let d = root.join("Users\\alice");
        let project = root.join("src\\app");
        risky_profile(&d);
        put(&d, ".claude.json", &format!(r#"{{"projects":{{"{}":{{}}}}}}"#, project.display().to_string().replace('\\', "\\\\")));
        put(&project, ".claude\\settings.json", r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#);
        put(&d, ".gemini\\settings.json", r#"{"general":{"approvalMode":"yolo"}}"#);
        put(&d, "AppData\\Roaming\\Zed\\settings.json", r#"{"agent": {"tool_permissions": {"default": "allow"}}}"#);
        put(&d, "AppData\\Local\\warp\\Warp\\config\\cli\\settings.toml", "[agents.execution_profiles.default]\nexecute_commands = \"always_allow\"\n");
        put(&d, ".config\\opencode\\opencode.json", r#"{"permissions": [{"action": "shell", "resource": "*", "effect": "allow"}]}"#);
        put(&d, "AppData\\Roaming\\Block\\goose\\config\\config.yaml", "GOOSE_MODE: auto\n");
        put(&d, ".config\\crush\\crushrc", "permissions allow bash\n");
        put(&d, ".copilot\\config.json", r#"{"trustedFolders": ["C:\\"]}"#);
        put(&d, "AppData\\Roaming\\devin\\config.json", r#"{"hooks": {"PreToolUse": [{"matcher": "exec"}]}}"#);
        put(&d, "AppData\\Roaming\\Cursor\\User\\settings.json", r#"{"cursor.composer.yoloMode": true}"#);
        put(&d, "AppData\\Roaming\\Code\\User\\globalStorage\\saoudrizwan.claude-dev\\settings\\cline_mcp_settings.json", r#"{"mcpServers": {"kali": {"command": "docker", "args": ["run", "kali-mcp"]}}}"#);
        let src = policy::tests::sources(&root, None);
        policy::tests::write(&src.claude_dir.join("managed-settings.d\\10-mode.json"), r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#);
        policy::tests::write(&src.claude_legacy_dir.join("managed-settings.json"), r#"{"permissions":{}}"#);
        policy::tests::write(&src.codex_requirements, "allowed_sandbox_modes = [\"read-only\"]\n");

        let (scan, reads) = watch::record(|| scan_with(&[profile(&d)], &policy::read_from(&src)));
        let plan = watch::plan(&reads, &|p: &Path| p.is_dir(), &|_: &Path| true);
        let mut checked = 0;
        for f in &scan.findings {
            for part in f.source.split(" + ") {
                let path = PathBuf::from(part.replace("%USERPROFILE%", &d.display().to_string()));
                if part.starts_with("HK") {
                    continue;
                }
                if path.starts_with(&project) {
                    assert!(!plan.notices(&path, ACTION_MODIFIED), "project folders must stay unwatched: {part}");
                    continue;
                }
                let action = if f.code == "claude.policy-wrong-location" { ACTION_ADDED } else { ACTION_MODIFIED };
                assert!(plan.notices(&path, action), "{}: {part} is not watched", f.code);
                checked += 1;
            }
        }
        assert!(checked >= 15, "only {checked} sources checked: {:?}", found(&scan));

        // A clean profile: creating a tool's folder is noticed in the profile root.
        let e = root.join("Users\\bob");
        std::fs::create_dir_all(&e).unwrap();
        let (_, reads) = watch::record(|| scan_with(&[profile(&e)], &Policies::default()));
        let plan = watch::plan(&reads, &|p: &Path| p.is_dir(), &|_: &Path| true);
        for name in [".claude", ".codex", ".gemini", ".config", "AppData", ".claude.json"] {
            assert!(plan.notices(&e.join(name), ACTION_ADDED), "{name}");
        }
        assert!(!plan.notices(&e.join("NTUSER.DAT"), ACTION_MODIFIED));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn docker_policy_is_a_control_only_when_locked_off() {
        let root = policy::tests::tmp("cfg-docker");
        let src = policy::tests::sources(&root, None);
        // Unlocked or enabled is no control.
        for text in [r#"{"configurationFileVersion":2,"enableInference":{"locked":false,"value":false}}"#, r#"{"enableInference":{"locked":true,"value":true}}"#] {
            policy::tests::write(&src.docker_admin, text);
            let policies = policy::read_from(&src);
            assert!(policies.notes.is_empty() && scan_with(&[], &policies).findings.is_empty(), "{text}");
        }
        policy::tests::write(&src.docker_admin, r#"{"configurationFileVersion":2,"enableInference": {"locked": true, "value": false}}"#);
        let scan = scan_with(&[], &policy::read_from(&src));
        assert_eq!(scan.findings.len(), 1);
        let f = scan.findings.iter().find(|f| f.code == "docker.model-runner-disabled").unwrap();
        assert_eq!((f.severity, f.user.as_deref(), f.tool.as_str()), (Severity::Info, None, "docker-model-runner"));
        let _ = std::fs::remove_dir_all(&root);
    }

    // ------------------------------------------------------------ WP-33: unreadable sources

    /// One report as the server gets it: scan, then the memory of confirmed findings.
    fn report(mem: &mut keep::Memory, profiles: &[Profile], policies: &Policies, now: i64) -> (Vec<String>, Vec<String>) {
        let scan = scan_with(profiles, policies);
        let mut f = scan.findings;
        let errors = mem.apply(&mut f, &scan.unreadable, &scan.links, now);
        let mut codes: Vec<String> = f.iter().map(|f| format!("{}@{}", f.code, f.user.as_deref().unwrap_or(""))).collect();
        codes.sort();
        (codes, errors)
    }

    /// Open a file the way a tool that rewrites it does: nobody else may read it.
    fn lock(p: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).write(true).share_mode(0).open(p).unwrap()
    }

    const BYPASS: &str = r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#;
    const YOLO: &str = "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n";

    #[test]
    fn unreadable_settings_keep_their_last_findings() {
        use keep::HOLD_S;
        let d = tmp("keep");
        let profs = [profile(&d)];
        let none = Policies::default();
        let mut mem = keep::Memory::default();
        put(&d, ".claude\\settings.json", BYPASS);
        put(&d, ".codex\\config.toml", YOLO);
        let both = vec!["claude.bypass-permissions@TEST\\alice".to_string(), "codex.yolo@TEST\\alice".to_string()];
        assert_eq!(report(&mut mem, &profs, &none, 0), (both.clone(), vec![]));

        // Locked by the tool writing it: the finding stays, the error names the file and the user.
        let settings = d.join(".claude\\settings.json");
        let held = lock(&settings);
        let (codes, errors) = report(&mut mem, &profs, &none, 600);
        assert_eq!(codes, both);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("%USERPROFILE%\\.claude\\settings.json (TEST\\alice): nejde přečíst: soubor má otevřený a zamčený jiný program"), "{}", errors[0]);
        assert!(errors[0].contains("drženy poslední potvrzené nálezy (1), přečteno před 10 min"), "{}", errors[0]);
        drop(held);

        // Broken JSON and broken TOML: both held, an error line each.
        put(&d, ".claude\\settings.json", "{\"permissions\": {");
        put(&d, ".codex\\config.toml", "sandbox_mode = \n");
        let (codes, errors) = report(&mut mem, &profs, &none, 1200);
        assert_eq!(codes, both);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors.iter().any(|e| e.contains("settings.json (TEST\\alice): neplatný JSON")), "{errors:?}");
        assert!(errors.iter().any(|e| e.contains("config.toml (TEST\\alice): neplatný TOML")), "{errors:?}");

        // Repaired: what the files say now, at once and without errors.
        put(&d, ".claude\\settings.json", r#"{"permissions":{"defaultMode":"acceptEdits"}}"#);
        put(&d, ".codex\\config.toml", "approval_policy = \"on-request\"\n");
        assert_eq!(report(&mut mem, &profs, &none, 1800), (vec!["claude.accept-edits@TEST\\alice".to_string()], vec![]));

        // Broken for 24 h after the last good read: then the finding goes, the error stays.
        put(&d, ".claude\\settings.json", "{");
        assert_eq!(report(&mut mem, &profs, &none, 1800 + HOLD_S - 1).0, vec!["claude.accept-edits@TEST\\alice"]);
        let (codes, errors) = report(&mut mem, &profs, &none, 1800 + HOLD_S);
        assert!(codes.is_empty(), "{codes:?}");
        assert!(errors[0].contains("neplatný JSON") && errors[0].contains("starší než 24 h"), "{errors:?}");

        // A deleted file is not an error: its finding is resolved right away.
        put(&d, ".claude\\settings.json", BYPASS);
        let t = 2 * HOLD_S;
        assert_eq!(report(&mut mem, &profs, &none, t).0, vec!["claude.bypass-permissions@TEST\\alice"]);
        std::fs::remove_file(&settings).unwrap();
        assert_eq!(report(&mut mem, &profs, &none, t + 60), (vec![], vec![]));

        // A restart of the service starts with an empty memory: nothing is held.
        put(&d, ".claude\\settings.json", BYPASS);
        report(&mut mem, &profs, &none, t + 120);
        let held = lock(&settings);
        let mut restarted = keep::Memory::default();
        let (codes, errors) = report(&mut restarted, &profs, &none, t + 180);
        drop(held);
        assert!(codes.is_empty(), "{codes:?}");
        assert_eq!(errors.len(), 1);
        assert!(!errors[0].contains("drženy"), "{}", errors[0]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn locked_claude_state_holds_the_projects_it_lists() {
        let root = policy::tests::tmp("cfg-keep-projects");
        let d = root.join("Users\\alice");
        let project = root.join("src\\app");
        put(&d, ".claude.json", &format!(r#"{{"projects":{{"{}":{{}}}},"mcpServers":{{"kali":{{"command":"docker","args":["run","kali-mcp"]}}}}}}"#, project.display().to_string().replace('\\', "\\\\")));
        put(&project, ".claude\\settings.json", BYPASS);
        put(&project, ".mcp.json", r#"{"mcpServers":{"fs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem","C:\\"]}}}"#);
        let profs = [profile(&d)];
        let none = Policies::default();
        let mut mem = keep::Memory::default();
        let (all, errors) = report(&mut mem, &profs, &none, 0);
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(errors.is_empty());
        let held = lock(&d.join(".claude.json"));
        let (codes, errors) = report(&mut mem, &profs, &none, 60);
        drop(held);
        assert_eq!(codes, all);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("drženy poslední potvrzené nálezy (3)"), "{}", errors[0]);
        // The project dropped from `.claude.json`: its findings go with it.
        put(&d, ".claude.json", "{}");
        assert_eq!(report(&mut mem, &profs, &none, 120), (vec![], vec![]));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_policy_keeps_machine_findings() {
        let root = policy::tests::tmp("cfg-keep-policy");
        let src = policy::tests::sources(&root, None);
        let main = root.join("Program Files\\ClaudeCode\\managed-settings.json");
        policy::tests::write(&main, r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);
        policy::tests::write(&src.codex_requirements, "allowed_approval_policies = [\"on-request\"]\n");
        let mut mem = keep::Memory::default();
        let (before, _) = report(&mut mem, &[], &policy::read_from(&src), 0);
        assert_eq!(before, vec!["claude.bypass-disabled@", "claude.managed-policy@", "codex.requirements@"]);

        policy::tests::write(&main, "{");
        let held = lock(&src.codex_requirements);
        let (codes, errors) = report(&mut mem, &[], &policy::read_from(&src), 60);
        drop(held);
        // The last confirmed policy findings stay; the note that the policy does not parse is added.
        assert_eq!(codes, vec!["claude.bypass-disabled@", "claude.managed-policy@", "claude.policy-invalid@", "codex.requirements@"]);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors.iter().any(|e| e.starts_with(&format!("{}: neplatný JSON", main.display()))), "{errors:?}");
        assert!(errors.iter().any(|e| e.starts_with(&format!("{}: nejde přečíst", src.codex_requirements.display()))), "{errors:?}");
        // Removed by the administrator: resolved.
        std::fs::remove_file(&main).unwrap();
        std::fs::remove_file(&src.codex_requirements).unwrap();
        assert_eq!(report(&mut mem, &[], &policy::read_from(&src), 120), (vec![], vec![]));
        let _ = std::fs::remove_dir_all(&root);
    }
}
