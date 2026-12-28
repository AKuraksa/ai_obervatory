//! Risky agent settings and MCP servers in known configuration files.

use std::path::{Path, PathBuf};

use proto::{Finding, McpServer, Severity};
use serde_json::Value;

use crate::policy::{self, Note, Policies};
use crate::rules::{is_broad_path, mcp_severity, redact_args, strip_url_secrets, tag_mcp};
use crate::win::Profile;

const MAX_FILE: u64 = 8 << 20;

#[derive(Default)]
pub struct ConfigScan {
    pub findings: Vec<Finding>,
    pub mcp: Vec<McpServer>,
    pub errors: Vec<String>,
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

/// Read a JSON or JSONC file (comments and trailing commas allowed).
pub fn read_jsonc(p: &Path) -> Option<Result<Value, String>> {
    let meta = std::fs::metadata(p).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    let raw = std::fs::read_to_string(p).ok()?;
    let raw = raw.trim_start_matches('\u{feff}');
    Some(serde_json::from_str(raw).or_else(|_| serde_json::from_str(&strip_jsonc(raw))).map_err(|e| e.to_string()))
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
    match read_jsonc(p)? {
        Ok(v) => Some(v),
        Err(e) => {
            let shown = ctx.display(p);
            ctx.out.errors.push(format!("{shown}: {e}"));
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
        let disabled = cfg.get("disabled").and_then(Value::as_bool).unwrap_or(false);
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
                // Project-level settings and MCP definitions.
                let root = PathBuf::from(path);
                for rel in [".claude\\settings.json", ".claude\\settings.local.json"] {
                    let p = root.join(rel);
                    if let Some(v) = load(ctx, &p) {
                        claude_permissions(ctx, &v, &p);
                    }
                }
                let mcp = root.join(".mcp.json");
                if let Some(v) = load(ctx, &mcp) {
                    mcp_map(ctx, "claude-code", v.get("mcpServers"), &mcp);
                }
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

fn scan_codex(ctx: &mut Ctx) {
    let p = ctx.home.join(".codex\\config.toml");
    let Ok(meta) = std::fs::metadata(&p) else { return };
    if meta.len() > MAX_FILE {
        return;
    }
    let Ok(raw) = std::fs::read_to_string(&p) else { return };
    let table: toml::Table = match raw.parse() {
        Ok(t) => t,
        Err(e) => {
            let shown = ctx.display(&p);
            ctx.out.errors.push(format!("{shown}: {e}"));
            return;
        }
    };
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
        for (dir, editor) in [("Code", "vscode"), ("Code - Insiders", "vscode"), ("Cursor", "cursor"), ("Windsurf", "windsurf"), ("Kiro", "kiro"), ("Antigravity", "antigravity")] {
            let user_dir = roaming.join(dir).join("User");
            if user_dir.is_dir() {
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
        assert!(scan.errors.is_empty(), "{:?}", scan.errors);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn quiet_profile() {
        let d = tmp("quiet");
        std::fs::create_dir_all(d.join(".claude")).unwrap();
        std::fs::write(d.join(".claude\\settings.json"), r#"{"permissions":{"allow":["Bash(git status:*)","Read"]}}"#).unwrap();
        let scan = scan_with(&[profile(&d)], &Policies::default());
        assert!(scan.findings.is_empty(), "{:?}", scan.findings.iter().map(|f| &f.code).collect::<Vec<_>>());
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
    fn clean_station_without_policies_reports_nothing() {
        let root = policy::tests::tmp("cfg-clean");
        let home = root.join("Users\\alice");
        std::fs::create_dir_all(&home).unwrap();
        let policies = policy::read_from(&policy::tests::sources(&root, None));
        let scan = scan_with(&[profile(&home)], &policies);
        assert!(scan.findings.is_empty() && scan.mcp.is_empty() && scan.errors.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn without_policy_risks_stay_high() {
        let d = tmp("nopolicy");
        risky_profile(&d);
        let scan = scan_with(&[profile(&d)], &Policies::default());
        for code in ["claude.bypass-permissions", "claude.allow-any-shell", "codex.yolo"] {
            let f = by_code(&scan, code);
            assert_eq!((f.severity, f.is_mitigated(), f.raw_severity), (Severity::High, false, None), "{code}");
        }
        let _ = std::fs::remove_dir_all(&d);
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
}
