//! State of browser policies that control built-in AI: Copilot in Microsoft
//! Edge and Gemini in Google Chrome. Only policy values are read; no history,
//! pages, extensions or other content.
//!
//! Sources, read 2026-12-29:
//! - Edge (learn.microsoft.com/deployedge/microsoft-edge-browser-policies/<name>,
//!   pages updated 2026-11): registry `SOFTWARE\Policies\Microsoft\Edge`, all
//!   values below are REG_DWORD. `Microsoft365CopilotChatIconEnabled` (0 = no
//!   Copilot in the toolbar; since Edge 141 the only policy for it),
//!   `HubsSidebarEnabled` (0 = no sidebar), `CopilotPageContext` and
//!   `EdgeEntraCopilotPageContext` (0 = Copilot cannot read the page),
//!   `ComposeInlineEnabled` (0 = no writing assistance),
//!   `GenAILocalFoundationalModelSettings` (1 = no local model).
//!   `EdgeCopilotEnabled` exists but is "Not supported" on Windows.
//! - Chrome (chromeenterprise.google/static/json/policy_templates_en-US.json):
//!   `GeminiSettings` (0 allowed, 1 disabled, Chrome 137+),
//!   `GeminiActOnWebSettings` (Gemini acting on web pages, 0 enabled, 1 disabled, 143+),
//!   `AIModeSettings` (1 disabled), `HelpMeWriteSettings` (2 disabled),
//!   `GenAILocalFoundationalModelSettings` (1 disabled), `GenAiDefaultSettings`
//!   (default for the others, 2 disabled; flagged cloud_only, so a registry
//!   value may not apply). Registry `SOFTWARE\Policies\Google\Chrome`.
//!
//! Chromium applies machine policy (HKLM) before user policy (HKCU): a value set
//! for the computer wins over the same value set for the user. Values under
//! `...\Recommended` can be changed by the user and are not read.

use std::collections::BTreeMap;
use std::path::Path;

use proto::{Finding, Severity};

use crate::watch;
use crate::win::Profile;

pub const EDGE_KEY: &str = "SOFTWARE\\Policies\\Microsoft\\Edge";
pub const CHROME_KEY: &str = "SOFTWARE\\Policies\\Google\\Chrome";

pub const EDGE_POLICIES: &[&str] = &[
    "Microsoft365CopilotChatIconEnabled",
    "HubsSidebarEnabled",
    "CopilotPageContext",
    "EdgeEntraCopilotPageContext",
    "ComposeInlineEnabled",
    "GenAILocalFoundationalModelSettings",
];

pub const CHROME_POLICIES: &[&str] = &[
    "GeminiSettings",
    "GeminiActOnWebSettings",
    "AIModeSettings",
    "HelpMeWriteSettings",
    "GenAILocalFoundationalModelSettings",
    "GenAiDefaultSettings",
];

const EDGE_EXE: &[&str] = &[
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
];
const CHROME_EXE: &[&str] = &[
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
];
const CHROME_USER_EXE: &str = "AppData\\Local\\Google\\Chrome\\Application\\chrome.exe";

/// Policy values of one scope (machine or one user), by policy name.
pub type Values = BTreeMap<&'static str, u32>;

/// Effective value: machine first, then user. Returns the value and "HKLM"/"HKCU".
fn effective(machine: &Values, user: Option<&Values>, name: &str) -> Option<(u32, &'static str)> {
    machine.get(name).map(|v| (*v, "HKLM")).or_else(|| user.and_then(|u| u.get(name)).map(|v| (*v, "HKCU")))
}

fn describe(names: &[&str], machine: &Values, user: Option<&Values>) -> String {
    let set: Vec<String> = names.iter().filter_map(|n| effective(machine, user, n).map(|(v, s)| format!("{n}={v} ({s})"))).collect();
    if set.is_empty() {
        "žádná politika AI nenastavena".into()
    } else {
        set.join(", ")
    }
}

struct Sink {
    out: Vec<Finding>,
    user: Option<String>,
    source: String,
}

impl Sink {
    fn finding(&mut self, tool: &str, severity: Severity, code: &str, title: &str, detail: String) {
        self.out.push(Finding {
            tool: tool.into(),
            user: self.user.clone(),
            severity,
            code: code.into(),
            title: title.into(),
            detail,
            source: self.source.clone(),
            ..Default::default()
        });
    }
}

fn source(key: &str, user: bool) -> String {
    if user {
        format!("HKCU\\{key}")
    } else {
        format!("HKLM\\{key}")
    }
}

/// Edge findings for the machine scope, or for a user who has own policy values.
fn edge(machine: &Values, user: Option<(&str, &Values)>) -> Vec<Finding> {
    let uv = user.map(|(_, v)| v);
    let mut s = Sink { out: vec![], user: user.map(|(u, _)| u.to_string()), source: source(EDGE_KEY, user.is_some()) };
    let detail = describe(EDGE_POLICIES, machine, uv);
    match effective(machine, uv, "Microsoft365CopilotChatIconEnabled") {
        Some((0, scope)) => s.finding("edge-copilot", Severity::Info, "edge.copilot-disabled",
            if scope == "HKLM" { "Copilot v Edge vypnut politikou počítače" } else { "Copilot v Edge vypnut politikou uživatele" }, detail),
        Some((_, _)) => s.finding("edge-copilot", Severity::Info, "edge.copilot-enabled", "Copilot v Edge povolen politikou", detail),
        None => s.finding("edge-copilot", Severity::Info, "edge.copilot-enabled", "Copilot v Edge povolen, politika nenastavena", detail),
    }
    s.out
}

/// Chrome findings, same scopes as `edge`.
fn chrome(machine: &Values, user: Option<(&str, &Values)>) -> Vec<Finding> {
    let uv = user.map(|(_, v)| v);
    let mut s = Sink { out: vec![], user: user.map(|(u, _)| u.to_string()), source: source(CHROME_KEY, user.is_some()) };
    let detail = describe(CHROME_POLICIES, machine, uv);
    match effective(machine, uv, "GeminiSettings") {
        Some((1, scope)) => s.finding("chrome-gemini", Severity::Info, "chrome.gemini-disabled",
            if scope == "HKLM" { "Gemini v Chrome vypnut politikou počítače" } else { "Gemini v Chrome vypnut politikou uživatele" }, detail),
        Some((_, _)) => s.finding("chrome-gemini", Severity::Info, "chrome.gemini-enabled", "Gemini v Chrome povolen politikou", detail),
        None => s.finding("chrome-gemini", Severity::Info, "chrome.gemini-enabled", "Gemini v Chrome povolen, politika nenastavena", detail),
    }
    s.out
}

/// Findings for one browser: the machine state when the browser is installed
/// or has machine policy, plus one finding per user who has own policy values.
pub fn evaluate(chrome_browser: bool, installed: bool, machine: &Values, users: &[(String, Values)]) -> Vec<Finding> {
    let eval = if chrome_browser { chrome } else { edge };
    let mut out = Vec::new();
    if installed || !machine.is_empty() || users.iter().any(|(_, v)| !v.is_empty()) {
        out.extend(eval(machine, None));
    }
    for (user, values) in users.iter().filter(|(_, v)| !v.is_empty()) {
        out.extend(eval(machine, Some((user.as_str(), values))));
    }
    out
}

fn read_values(root: &winreg::RegKey, label: &str, path: &str, names: &[&'static str]) -> Values {
    let mut out = Values::new();
    if let Ok(key) = watch::reg_open(root, label, path, winreg::enums::KEY_READ) {
        for name in names {
            if let Ok(v) = key.get_value::<u32, _>(name) {
                out.insert(name, v);
            }
        }
    }
    out
}

pub fn scan(profiles: &[Profile]) -> Vec<Finding> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let hku = winreg::RegKey::predef(HKEY_USERS);
    let mut out = Vec::new();
    for (is_chrome, key, names, exes) in [(false, EDGE_KEY, EDGE_POLICIES, EDGE_EXE), (true, CHROME_KEY, CHROME_POLICIES, CHROME_EXE)] {
        let machine = read_values(&hklm, "HKLM", key, names);
        // User policy is readable while the user's hive is loaded (signed in).
        let users: Vec<(String, Values)> = profiles
            .iter()
            .filter(|p| !p.sid.is_empty())
            .map(|p| (p.user.clone(), read_values(&hku, "HKU", &format!("{}\\{key}", p.sid), names)))
            .collect();
        // Whether the browser is installed is inventory, not a setting: left to the regular scan.
        let installed = exes.iter().any(|p| Path::new(p).is_file()) || (is_chrome && profiles.iter().any(|p| p.dir.join(CHROME_USER_EXE).is_file())); // watch: not a setting
        out.extend(evaluate(is_chrome, installed, &machine, &users));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(pairs: &[(&'static str, u32)]) -> Values {
        pairs.iter().copied().collect()
    }

    fn codes(f: &[Finding]) -> Vec<(&str, Option<&str>)> {
        f.iter().map(|f| (f.code.as_str(), f.user.as_deref())).collect()
    }

    #[test]
    fn without_policy_nothing_or_information_only() {
        // A clean station without browsers reports nothing.
        assert!(evaluate(false, false, &Values::new(), &[]).is_empty());
        assert!(evaluate(true, false, &Values::new(), &[("FIRMA\\jan".into(), Values::new())]).is_empty());
        let edge = evaluate(false, true, &Values::new(), &[("FIRMA\\jan".into(), Values::new())]);
        assert_eq!(codes(&edge), vec![("edge.copilot-enabled", None)]);
        assert_eq!(edge[0].title, "Copilot v Edge povolen, politika nenastavena");
        assert_eq!(edge[0].detail, "žádná politika AI nenastavena");
        assert_eq!(edge[0].severity, Severity::Info);
        let chrome = evaluate(true, true, &Values::new(), &[]);
        assert_eq!(codes(&chrome), vec![("chrome.gemini-enabled", None)]);
    }

    #[test]
    fn machine_policy_disables_copilot_and_gemini() {
        let m = vals(&[("Microsoft365CopilotChatIconEnabled", 0), ("CopilotPageContext", 0)]);
        let f = evaluate(false, true, &m, &[]);
        assert_eq!(codes(&f), vec![("edge.copilot-disabled", None)]);
        assert_eq!(f[0].title, "Copilot v Edge vypnut politikou počítače");
        assert_eq!(f[0].detail, "Microsoft365CopilotChatIconEnabled=0 (HKLM), CopilotPageContext=0 (HKLM)");
        assert_eq!(f[0].source, "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge");
        let f = evaluate(true, true, &vals(&[("GeminiSettings", 1), ("GeminiActOnWebSettings", 1)]), &[]);
        assert_eq!(codes(&f), vec![("chrome.gemini-disabled", None)]);
        // Explicitly allowed is not "not configured".
        let f = evaluate(true, true, &vals(&[("GeminiSettings", 0)]), &[]);
        assert_eq!(f[0].title, "Gemini v Chrome povolen politikou");
        // A policy is shown even without the browser installed.
        let f = evaluate(false, false, &vals(&[("HubsSidebarEnabled", 0)]), &[]);
        assert_eq!(codes(&f), vec![("edge.copilot-enabled", None)]);
        assert!(f[0].detail.contains("HubsSidebarEnabled=0"));
    }

    #[test]
    fn user_policy_is_reported_per_user_and_machine_wins() {
        let users = vec![
            ("FIRMA\\jan".to_string(), vals(&[("GeminiSettings", 1)])),
            ("FIRMA\\eva".to_string(), Values::new()),
        ];
        let f = evaluate(true, true, &Values::new(), &users);
        assert_eq!(codes(&f), vec![("chrome.gemini-enabled", None), ("chrome.gemini-disabled", Some("FIRMA\\jan"))]);
        assert_eq!(f[1].title, "Gemini v Chrome vypnut politikou uživatele");
        assert_eq!(f[1].source, "HKCU\\SOFTWARE\\Policies\\Google\\Chrome");
        assert_eq!(f[1].detail, "GeminiSettings=1 (HKCU)");
        // The computer allows Gemini explicitly: the user's value does not apply.
        let f = evaluate(true, true, &vals(&[("GeminiSettings", 0)]), &users);
        assert_eq!(codes(&f), vec![("chrome.gemini-enabled", None), ("chrome.gemini-enabled", Some("FIRMA\\jan"))]);
        assert!(f[1].detail.contains("GeminiSettings=0 (HKLM)"), "{}", f[1].detail);
    }
}
