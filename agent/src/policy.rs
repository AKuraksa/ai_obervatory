//! Company policies of AI tools that an administrator deploys machine-wide:
//! Claude Code managed settings and Codex requirements. Only the keys that
//! change the risk of a user's own settings are interpreted; the rest of the
//! policy is not reported.
//!
//! Sources, checked in the vendors' documentation on 2026-12-28:
//! - Claude Code (code.claude.com/docs/en/managed-settings, /settings):
//!   `HKLM\SOFTWARE\Policies\ClaudeCode`, value `Settings` (REG_SZ or
//!   REG_EXPAND_SZ holding the JSON), then `C:\Program Files\ClaudeCode\managed-settings.json`
//!   merged with `managed-settings.d\*.json` in alphabetical order. The
//!   highest-ranked source that has at least one key wins and the others are
//!   ignored ("first-wins"), unless `managedSourcesBehavior` is "merge".
//!   "Claude Code doesn't read the legacy Windows path
//!   `C:\ProgramData\ClaudeCode\managed-settings.json`."
//!   The HKCU policy key is user-writable and is not treated as a control.
//!   Server-managed (remote) settings cannot be seen from the station.
//! - Codex (learn.chatgpt.com/docs/enterprise/managed-configuration):
//!   `%ProgramData%\OpenAI\Codex\requirements.toml` with
//!   `allowed_approval_policies` and `allowed_sandbox_modes` (arrays of
//!   strings). A user value outside the lists falls back to an allowed one.
//! - Docker Desktop (docs.docker.com/enterprise/security/hardened-desktop/settings-management/configure-json-file,
//!   read 2026-12-28): `C:\ProgramData\DockerDesktop\admin-settings.json`,
//!   `"enableInference": {"locked": true, "value": false}` turns Docker Model
//!   Runner off for good. Where the user's own Model Runner switch is stored
//!   is not documented, so only the policy is read.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::keep::{self, Unreadable};
use crate::watch;

pub const CLAUDE_REGISTRY: &str = "HKLM\\SOFTWARE\\Policies\\ClaudeCode";
const MAX_FILE: u64 = 1 << 20;
const MAX_DROPINS: usize = 100;

/// Where the policies live; tests point these at a temporary folder.
pub struct Sources {
    /// Content of the `Settings` value under `CLAUDE_REGISTRY`, if present.
    pub claude_registry: Option<String>,
    /// Why the key or value exists but could not be read.
    pub claude_registry_error: Option<String>,
    /// `C:\Program Files\ClaudeCode`.
    pub claude_dir: PathBuf,
    /// `C:\ProgramData\ClaudeCode`, no longer read by Claude Code.
    pub claude_legacy_dir: PathBuf,
    /// `C:\ProgramData\OpenAI\Codex\requirements.toml`.
    pub codex_requirements: PathBuf,
    /// `C:\ProgramData\DockerDesktop\admin-settings.json`.
    pub docker_admin: PathBuf,
    /// Whether a file's owner is SYSTEM or Administrators (`win::owner_trusted`).
    pub trusted: fn(&Path) -> bool,
}

impl Sources {
    pub fn system() -> Self {
        let program_data = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        let (claude_registry, claude_registry_error) = match read_claude_registry() {
            Ok(v) => (v, None),
            Err(e) => (None, Some(e)),
        };
        Sources {
            claude_registry,
            claude_registry_error,
            claude_dir: PathBuf::from("C:\\Program Files\\ClaudeCode"),
            claude_legacy_dir: Path::new(&program_data).join("ClaudeCode"),
            codex_requirements: Path::new(&program_data).join("OpenAI\\Codex\\requirements.toml"),
            docker_admin: Path::new(&program_data).join("DockerDesktop\\admin-settings.json"),
            trusted: crate::win::owner_trusted,
        }
    }
}

fn read_claude_registry() -> Result<Option<String>, String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = match watch::reg_open(&hklm, "HKLM", "SOFTWARE\\Policies\\ClaudeCode", KEY_READ | KEY_WOW64_64KEY) {
        Ok(k) => k,
        Err(e) if keep::absent(&e) => return Ok(None),
        Err(e) => return Err(keep::io_reason(&e)),
    };
    match key.get_value::<String, _>("Settings") {
        Ok(v) => Ok(Some(v)),
        Err(e) if keep::absent(&e) => Ok(None),
        Err(e) => Err(keep::io_reason(&e)),
    }
}

/// The source name of the registry policy in findings.
fn registry_source() -> String {
    format!("{CLAUDE_REGISTRY} (Settings)")
}

/// The Claude Code managed settings that are in effect.
#[derive(Debug, Clone, Default)]
pub struct ClaudePolicy {
    /// Where the effective settings come from, for findings.
    pub source: String,
    /// The merged settings document.
    pub doc: Value,
    /// Sources that exist but are ignored because a higher one wins.
    pub shadowed: Vec<String>,
}

impl ClaudePolicy {
    fn perm(&self, key: &str) -> Option<&Value> {
        self.doc.get("permissions").and_then(|p| p.get(key))
    }

    fn flag(&self, key: &str) -> bool {
        self.doc.get(key).and_then(Value::as_bool) == Some(true)
    }

    pub fn bypass_disabled(&self) -> bool {
        self.perm("disableBypassPermissionsMode").and_then(Value::as_str) == Some("disable")
    }

    pub fn default_mode(&self) -> Option<&str> {
        self.perm("defaultMode").and_then(Value::as_str)
    }

    /// The risk-relevant keys that are set, e.g. "allowManagedHooksOnly=true".
    pub fn summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        for key in ["disableBypassPermissionsMode", "defaultMode"] {
            if let Some(v) = self.perm(key).and_then(Value::as_str) {
                out.push(format!("permissions.{key}={v}"));
            }
        }
        for key in ["allowManagedPermissionRulesOnly", "allowManagedHooksOnly", "allowManagedMcpServersOnly"] {
            if let Some(v) = self.doc.get(key).and_then(Value::as_bool) {
                out.push(format!("{key}={v}"));
            }
        }
        out
    }

    fn by(&self, key: &str) -> String {
        format!("{}: {key}", self.source)
    }

    /// The policy key that neutralises a user-level finding, if any.
    pub fn mitigation(&self, code: &str) -> Option<String> {
        let mode = self.default_mode().filter(|m| *m != "bypassPermissions");
        match code {
            "claude.bypass-permissions" | "claude.dangerous-mode-accepted" if self.bypass_disabled() => {
                Some(self.by("permissions.disableBypassPermissionsMode=disable"))
            }
            // A managed key cannot be overridden by the user's settings.
            "claude.bypass-permissions" => mode.map(|m| self.by(&format!("permissions.defaultMode={m}"))),
            "claude.accept-edits" => mode.filter(|m| *m != "acceptEdits").map(|m| self.by(&format!("permissions.defaultMode={m}"))),
            "claude.allow-any-shell" | "claude.allow-network-command" | "claude.allow-mcp-all" if self.flag("allowManagedPermissionRulesOnly") => {
                Some(self.by("allowManagedPermissionRulesOnly=true"))
            }
            "claude.hooks" if self.flag("allowManagedHooksOnly") => Some(self.by("allowManagedHooksOnly=true")),
            "claude.all-project-mcp" if self.flag("allowManagedMcpServersOnly") && self.doc.get("allowedMcpServers").is_some_and(Value::is_array) => {
                Some(self.by("allowManagedMcpServersOnly=true"))
            }
            _ => None,
        }
    }

    /// Whether the managed MCP lists keep a server with this name from loading.
    pub fn mcp_blocked(&self, name: &str) -> Option<String> {
        let names = |key: &str| -> Option<Vec<Option<String>>> {
            let list = self.doc.get(key)?.as_array()?;
            // None marks an entry matched by command or URL, which a name alone cannot decide.
            Some(list.iter().map(|e| e.get("serverName").and_then(Value::as_str).map(str::to_string)).collect())
        };
        if names("deniedMcpServers").is_some_and(|d| d.iter().any(|n| n.as_deref() == Some(name))) {
            return Some(self.by(&format!("deniedMcpServers: {name}")));
        }
        if self.flag("allowManagedMcpServersOnly") {
            if let Some(allowed) = names("allowedMcpServers") {
                if allowed.iter().all(|n| n.as_deref().is_some_and(|n| n != name)) {
                    return Some(self.by("allowManagedMcpServersOnly=true"));
                }
            }
        }
        None
    }
}

/// Codex requirements from `requirements.toml`.
#[derive(Debug, Clone, Default)]
pub struct CodexRequirements {
    pub source: String,
    /// None when the key is missing: no restriction.
    pub approvals: Option<Vec<String>>,
    pub sandboxes: Option<Vec<String>>,
}

impl CodexRequirements {
    pub fn approval_allowed(&self, v: &str) -> bool {
        self.approvals.as_ref().is_none_or(|l| l.iter().any(|x| x == v))
    }

    pub fn sandbox_allowed(&self, v: &str) -> bool {
        self.sandboxes.as_ref().is_none_or(|l| l.iter().any(|x| x == v))
    }

    pub fn summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(l) = &self.approvals {
            out.push(format!("allowed_approval_policies=[{}]", l.join(", ")));
        }
        if let Some(l) = &self.sandboxes {
            out.push(format!("allowed_sandbox_modes=[{}]", l.join(", ")));
        }
        out
    }
}

/// A machine-wide finding about a policy itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyNote {
    pub tool: &'static str,
    pub kind: Note,
    pub detail: String,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// Claude Code policy in effect.
    ClaudeActive,
    /// Claude Code policy at a path Claude Code no longer reads.
    ClaudeWrongLocation,
    /// Claude Code policy that does not parse; Claude Code cannot apply it.
    ClaudeInvalid,
    /// Codex requirements deployed by an administrator.
    CodexActive,
    /// Codex requirements owned by an ordinary user, who can change them.
    CodexUserOwned,
    /// Codex requirements that do not parse.
    CodexInvalid,
    /// Docker Desktop admin settings lock Model Runner off.
    DockerModelRunnerDisabled,
}

#[derive(Debug, Default)]
pub struct Policies {
    pub claude: Option<ClaudePolicy>,
    /// Only requirements an administrator deployed; a user-owned file is noted, not used.
    pub codex: Option<CodexRequirements>,
    pub notes: Vec<PolicyNote>,
    /// Policy sources that exist but could not be read or parsed (`keep`).
    pub unreadable: Vec<Unreadable>,
}

pub fn read() -> Policies {
    read_from(&Sources::system())
}

fn fail(failed: &mut Vec<Unreadable>, source: String, error: String) {
    failed.push(Unreadable { user: None, source, error });
}

fn read_file(p: &Path, failed: &mut Vec<Unreadable>) -> Option<String> {
    match keep::read_text(p, MAX_FILE) {
        Ok(t) => t,
        Err(e) => {
            fail(failed, p.display().to_string(), e);
            None
        }
    }
}

/// Later values win, arrays are combined without duplicates, objects merge key by key.
fn merge(into: &mut Value, from: Value) {
    match (into, from) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                match a.get_mut(&k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        a.insert(k, v);
                    }
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for v in b {
                if !a.contains(&v) {
                    a.push(v);
                }
            }
        }
        (slot, v) => *slot = v,
    }
}

fn has_keys(v: &Value) -> bool {
    v.as_object().is_some_and(|m| !m.is_empty())
}

fn parse_claude(text: &str, source: &str, notes: &mut Vec<PolicyNote>, failed: &mut Vec<Unreadable>) -> Option<Value> {
    let error = match serde_json::from_str::<Value>(text) {
        Ok(v) if v.is_object() => return Some(v),
        Ok(_) => "není objekt JSON".to_string(),
        Err(e) => e.to_string(),
    };
    notes.push(PolicyNote { tool: "claude-code", kind: Note::ClaudeInvalid, detail: format!("{source}: {error}"), source: source.into() });
    fail(failed, source.into(), format!("neplatný JSON: {error}"));
    None
}

/// `managed-settings.json` followed by `managed-settings.d\*.json` (alphabetical, no hidden files).
fn claude_files(dir: &Path, notes: &mut Vec<PolicyNote>, failed: &mut Vec<Unreadable>) -> Option<(String, Value)> {
    let mut files = Vec::new();
    let main = dir.join("managed-settings.json");
    if watch::is_file(&main) {
        files.push(main);
    }
    let dropin_dir = dir.join("managed-settings.d");
    let listed = watch::read_dir(&dropin_dir);
    if let Err(e) = &listed {
        if !keep::absent(e) {
            fail(failed, dropin_dir.display().to_string(), keep::io_reason(e));
        }
    }
    if let Ok(rd) = listed {
        let mut dropins: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                !name.starts_with('.') && name.to_lowercase().ends_with(".json") && watch::is_file(p)
            })
            .collect();
        dropins.sort();
        files.extend(dropins.into_iter().take(MAX_DROPINS));
    }
    let mut doc = Value::Object(Map::new());
    let mut used = Vec::new();
    for f in &files {
        let shown = f.display().to_string();
        let Some(text) = read_file(f, failed) else { continue };
        if let Some(v) = parse_claude(&text, &shown, notes, failed) {
            merge(&mut doc, v);
            used.push(shown);
        }
    }
    has_keys(&doc).then(|| (used.join(" + "), doc))
}

fn claude_policy(src: &Sources, notes: &mut Vec<PolicyNote>, failed: &mut Vec<Unreadable>) -> Option<ClaudePolicy> {
    if let Some(e) = &src.claude_registry_error {
        fail(failed, registry_source(), e.clone());
    }
    let registry = src.claude_registry.as_deref().filter(|s| !s.trim().is_empty()).and_then(|text| {
        let source = registry_source();
        parse_claude(text, &source, notes, failed).filter(has_keys).map(|v| (source, v))
    });
    let files = claude_files(&src.claude_dir, notes, failed);
    let merge_all = [registry.as_ref(), files.as_ref()]
        .iter()
        .flatten()
        .any(|(_, v)| v.get("managedSourcesBehavior").and_then(Value::as_str) == Some("merge"));
    match (registry, files) {
        (None, None) => None,
        (Some((source, doc)), None) | (None, Some((source, doc))) => Some(ClaudePolicy { source, doc, shadowed: vec![] }),
        (Some((rs, rv)), Some((fs, fv))) if merge_all => {
            let mut doc = fv;
            merge(&mut doc, rv);
            Some(ClaudePolicy { source: format!("{rs} + {fs}"), doc, shadowed: vec![] })
        }
        (Some((source, doc)), Some((fs, _))) => Some(ClaudePolicy { source, doc, shadowed: vec![fs] }),
    }
}

fn strings(v: Option<&toml::Value>) -> Option<Vec<String>> {
    v?.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
}

pub fn read_from(src: &Sources) -> Policies {
    let mut notes = Vec::new();
    let mut failed = Vec::new();
    let claude = claude_policy(src, &mut notes, &mut failed);
    if let Some(c) = &claude {
        let mut detail = match c.summary() {
            s if s.is_empty() => "bez klíčů, které omezují rizika".to_string(),
            s => s.join(", "),
        };
        if !c.shadowed.is_empty() {
            detail.push_str(&format!("; ignorováno, protože platí vyšší zdroj: {}", c.shadowed.join(", ")));
        }
        notes.push(PolicyNote { tool: "claude-code", kind: Note::ClaudeActive, detail, source: c.source.clone() });
    }

    // The legacy location: a file or drop-in folder an administrator may still rely on.
    for name in ["managed-settings.json", "managed-settings.d"] {
        let p = src.claude_legacy_dir.join(name);
        if watch::exists(&p) {
            let shown = p.display().to_string();
            notes.push(PolicyNote { tool: "claude-code", kind: Note::ClaudeWrongLocation, detail: shown.clone(), source: shown });
        }
    }

    let mut codex = None;
    let p = &src.codex_requirements;
    if let Some(text) = read_file(p, &mut failed) {
        let shown = p.display().to_string();
        match text.parse::<toml::Table>() {
            Ok(t) => {
                let req = CodexRequirements {
                    source: shown.clone(),
                    approvals: strings(t.get("allowed_approval_policies")),
                    sandboxes: strings(t.get("allowed_sandbox_modes")),
                };
                let detail = match req.summary() {
                    s if s.is_empty() => "bez omezení schvalování a sandboxu".to_string(),
                    s => s.join(", "),
                };
                if (src.trusted)(p) {
                    notes.push(PolicyNote { tool: "codex-cli", kind: Note::CodexActive, detail, source: shown });
                    codex = Some(req);
                } else {
                    notes.push(PolicyNote { tool: "codex-cli", kind: Note::CodexUserOwned, detail, source: shown });
                }
            }
            Err(e) => {
                let first = e.to_string().lines().next().unwrap_or("").to_string();
                notes.push(PolicyNote { tool: "codex-cli", kind: Note::CodexInvalid, detail: format!("{shown}: {first}"), source: shown.clone() });
                fail(&mut failed, shown, format!("neplatný TOML: {first}"));
            }
        }
    }
    if let Some(text) = read_file(&src.docker_admin, &mut failed) {
        let parsed = serde_json::from_str::<Value>(&text);
        if let Err(e) = &parsed {
            fail(&mut failed, src.docker_admin.display().to_string(), format!("neplatný JSON: {e}"));
        }
        if let Ok(v) = parsed {
            let inference = v.get("enableInference");
            let locked = inference.and_then(|i| i.get("locked")).and_then(Value::as_bool) == Some(true);
            let off = inference.and_then(|i| i.get("value")).and_then(Value::as_bool) == Some(false);
            if locked && off {
                let shown = src.docker_admin.display().to_string();
                notes.push(PolicyNote { tool: "docker-model-runner", kind: Note::DockerModelRunnerDisabled, detail: "enableInference: locked=true, value=false".into(), source: shown });
            }
        }
    }
    Policies { claude, codex, notes, unreadable: failed }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ao-test-policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn yes(_: &Path) -> bool {
        true
    }

    fn no(_: &Path) -> bool {
        false
    }

    pub fn sources(root: &Path, registry: Option<&str>) -> Sources {
        Sources {
            claude_registry: registry.map(str::to_string),
            claude_registry_error: None,
            claude_dir: root.join("Program Files\\ClaudeCode"),
            claude_legacy_dir: root.join("ProgramData\\ClaudeCode"),
            codex_requirements: root.join("ProgramData\\OpenAI\\Codex\\requirements.toml"),
            docker_admin: root.join("ProgramData\\DockerDesktop\\admin-settings.json"),
            trusted: yes,
        }
    }

    pub fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn kinds(p: &Policies) -> Vec<Note> {
        p.notes.iter().map(|n| n.kind).collect()
    }

    #[test]
    fn clean_legacy_and_invalid_are_no_policy() {
        let d = tmp("clean");
        let p = read_from(&sources(&d, None));
        assert!(p.claude.is_none() && p.codex.is_none() && p.notes.is_empty(), "{:?}", p.notes);
        // An empty registry value or an empty object is not a policy either.
        write(&d.join("Program Files\\ClaudeCode\\managed-settings.json"), "{}");
        let p = read_from(&sources(&d, Some("  ")));
        assert!(p.claude.is_none() && p.notes.is_empty(), "{:?}", p.notes);
        // Neither the legacy file nor broken JSON is in effect, but both are noted.
        write(&d.join("ProgramData\\ClaudeCode\\managed-settings.json"), r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);
        let p = read_from(&sources(&d, Some("{not json")));
        assert!(p.claude.is_none());
        assert_eq!(kinds(&p), vec![Note::ClaudeInvalid, Note::ClaudeWrongLocation]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn file_and_dropins_merge_in_order() {
        let d = tmp("dropins");
        let dir = d.join("Program Files\\ClaudeCode");
        write(&dir.join("managed-settings.json"), r#"{"permissions":{"defaultMode":"acceptEdits","deny":["Bash(nmap:*)"]}}"#);
        write(&dir.join("managed-settings.d\\20-security.json"), "\u{feff}{\"permissions\":{\"disableBypassPermissionsMode\":\"disable\",\"deny\":[\"Bash(arp:*)\"]},\"allowManagedHooksOnly\":true}");
        write(&dir.join("managed-settings.d\\10-mode.json"), r#"{"permissions":{"defaultMode":"default"}}"#);
        write(&dir.join("managed-settings.d\\30-later.json"), r#"{"permissions":{"defaultMode":"plan"}}"#);
        write(&dir.join("managed-settings.d\\.hidden.json"), r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#);
        write(&dir.join("managed-settings.d\\notes.txt"), "not json");
        let p = read_from(&sources(&d, None));
        let c = p.claude.clone().unwrap();
        assert!(c.bypass_disabled());
        assert_eq!(c.default_mode(), Some("plan"));
        assert_eq!(c.doc["permissions"]["deny"].as_array().unwrap().len(), 2);
        assert!(c.source.contains("managed-settings.json") && c.source.contains("30-later.json") && !c.source.contains(".hidden"));
        assert_eq!(kinds(&p), vec![Note::ClaudeActive]);
        assert!(p.notes[0].detail.contains("permissions.disableBypassPermissionsMode=disable"), "{}", p.notes[0].detail);
        assert!(p.notes[0].detail.contains("allowManagedHooksOnly=true"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn registry_wins_over_file() {
        let d = tmp("registry");
        write(&d.join("Program Files\\ClaudeCode\\managed-settings.json"), r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);
        let p = read_from(&sources(&d, Some(r#"{"allowManagedPermissionRulesOnly":true}"#)));
        let c = p.claude.unwrap();
        assert_eq!(c.source, "HKLM\\SOFTWARE\\Policies\\ClaudeCode (Settings)");
        assert!(!c.bypass_disabled(), "the file is ignored under first-wins");
        assert!(c.mitigation("claude.allow-any-shell").is_some());
        assert!(p.notes[0].detail.contains("ignorováno"), "{}", p.notes[0].detail);
        // With "merge" both sources apply and the registry wins on conflicts.
        let p = read_from(&sources(&d, Some(r#"{"managedSourcesBehavior":"merge","allowManagedPermissionRulesOnly":true}"#)));
        let c = p.claude.unwrap();
        assert!(c.bypass_disabled() && c.mitigation("claude.allow-any-shell").is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mitigations_follow_the_keys() {
        let c = |json: &str| ClaudePolicy { source: "P".into(), doc: serde_json::from_str(json).unwrap(), shadowed: vec![] };
        let p = c(r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);
        assert_eq!(p.mitigation("claude.bypass-permissions").unwrap(), "P: permissions.disableBypassPermissionsMode=disable");
        assert!(p.mitigation("claude.dangerous-mode-accepted").is_some());
        assert!(p.mitigation("claude.allow-any-shell").is_none() && p.mitigation("claude.hooks").is_none());
        // "disable" is the only value that disables the mode.
        assert!(c(r#"{"permissions":{"disableBypassPermissionsMode":true}}"#).mitigation("claude.bypass-permissions").is_none());
        let p = c(r#"{"permissions":{"defaultMode":"default"}}"#);
        assert!(p.mitigation("claude.bypass-permissions").is_some() && p.mitigation("claude.accept-edits").is_some());
        assert!(p.mitigation("claude.dangerous-mode-accepted").is_none(), "the CLI flag still works");
        assert!(c(r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#).mitigation("claude.bypass-permissions").is_none());
        assert!(c(r#"{"allowManagedHooksOnly":true}"#).mitigation("claude.hooks").is_some());
        assert!(c(r#"{"allowManagedHooksOnly":false}"#).mitigation("claude.hooks").is_none());
        // MCP: without a managed allowlist the flag restricts nothing.
        assert!(c(r#"{"allowManagedMcpServersOnly":true}"#).mcp_blocked("kali").is_none());
        let p = c(r#"{"allowManagedMcpServersOnly":true,"allowedMcpServers":[{"serverName":"github"}],"deniedMcpServers":[{"serverName":"x"}]}"#);
        assert!(p.mcp_blocked("kali").is_some() && p.mcp_blocked("github").is_none() && p.mitigation("claude.all-project-mcp").is_some());
        assert!(c(r#"{"deniedMcpServers":[{"serverName":"kali"}]}"#).mcp_blocked("kali").is_some());
        // An entry matched by command cannot be decided by name.
        assert!(c(r#"{"allowManagedMcpServersOnly":true,"allowedMcpServers":[{"serverCommand":["docker"]}]}"#).mcp_blocked("kali").is_none());
    }

    #[test]
    fn codex_requirements() {
        let d = tmp("codex");
        let mut src = sources(&d, None);
        write(&src.codex_requirements, "allowed_approval_policies = [\"untrusted\", \"on-request\"]\nallowed_sandbox_modes = [\"read-only\", \"workspace-write\"]\n");
        let p = read_from(&src);
        let r = p.codex.as_ref().unwrap();
        assert!(r.approval_allowed("on-request") && !r.approval_allowed("never"));
        assert!(r.sandbox_allowed("read-only") && !r.sandbox_allowed("danger-full-access"));
        assert_eq!(kinds(&p), vec![Note::CodexActive]);
        // A file an ordinary user created is reported but not trusted.
        src.trusted = no;
        let p = read_from(&src);
        assert!(p.codex.is_none());
        assert_eq!(kinds(&p), vec![Note::CodexUserOwned]);
        // Missing keys restrict nothing; broken TOML is noted.
        write(&src.codex_requirements, "[other]\nx = 1\n");
        src.trusted = yes;
        let r = read_from(&src).codex.unwrap();
        assert!(r.approval_allowed("never") && r.sandbox_allowed("danger-full-access"));
        write(&src.codex_requirements, "allowed_sandbox_modes = [");
        assert_eq!(kinds(&read_from(&src)), vec![Note::CodexInvalid]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
