//! Browser policies for Edge, Chrome, Brave and Firefox.
//! Only policy values are read; no history,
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

use crate::keep::{self, Unreadable};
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
            if scope == "HKLM" { "Ikona Copilotu v Edge skrytá politikou počítače" } else { "Ikona Copilotu v Edge skrytá politikou uživatele" }, detail),
        Some((_, _)) => s.finding("edge-copilot", Severity::Info, "edge.copilot-enabled", "Ikona Copilotu v Edge povolená politikou", detail),
        None => s.finding("edge-copilot", Severity::Info, "edge.copilot-enabled", "Ikona Copilotu v Edge bez nastavené politiky", detail),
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

// https://github.com/brave/brave-core/blob/master/components/policy/resources/templates/policy_definitions/BraveSoftware/BraveAIChatEnabled.yaml
// https://mozilla.github.io/policy-templates/#aicontrols and #generativeai
const BRAVE_KEY: &str = r"SOFTWARE\Policies\BraveSoftware\Brave";
const FIREFOX_KEY: &str = r"SOFTWARE\Policies\Mozilla\Firefox";
const BRAVE_EXE: &[&str] = &[
    r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
];
const FIREFOX_EXE: &[&str] = &[
    r"C:\Program Files\Mozilla Firefox\firefox.exe",
    r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
];

fn brave(machine: &Values, user: Option<(&str, &Values)>) -> Vec<Finding> {
    let uv = user.map(|(_, v)| v);
    let mut s = Sink { out: vec![], user: user.map(|(u, _)| u.to_string()), source: source(BRAVE_KEY, user.is_some()) };
    let detail = describe(&["BraveAIChatEnabled"], machine, uv);
    match effective(machine, uv, "BraveAIChatEnabled") {
        Some((0, _)) => s.finding("brave-leo", Severity::Info, "brave.leo-disabled", "Leo v Brave vypnut politikou", detail),
        Some(_) => s.finding("brave-leo", Severity::Info, "brave.leo-enabled", "Leo v Brave povolen politikou", detail),
        None => s.finding("brave-leo", Severity::Info, "brave.leo-enabled", "Leo v Brave bez nastavené politiky", detail),
    }
    s.out
}

// Firefox's WindowsGPOParser replaces each top-level policy as a unit.
// Policies.sys.mjs ignores GenerativeAI whenever AIControls is active.
fn firefox(machine: &Values, user: Option<(&str, &Values)>) -> Vec<Finding> {
    let mut s = Sink { out: vec![], user: user.map(|(u, _)| u.to_string()), source: source(FIREFOX_KEY, user.is_some()) };
    let mut detail = String::from("žádná politika chatu nenastavena");
    let mut setting = None;
    for group in ["AIControls", "GenerativeAI"] {
        let Some((scope, policy)) = std::iter::once(("HKLM", machine))
            .chain(user.map(|(_, values)| ("HKCU", values)))
            .find(|(_, values)| values.contains_key(group)) else { continue };
        s.source = format!("{scope}\\{FIREFOX_KEY}\\{group}");
        let locked = if group == "AIControls" {
            let item = if policy.contains_key("AIControls\\SidebarChatbot") {
                "AIControls\\SidebarChatbot"
            } else {
                "AIControls\\Default"
            };
            setting = policy.get(item).copied();
            if let Some(value) = setting {
                let state = if value == 0 { "blocked" } else { "available" };
                detail = format!("{item}\\Value={state} ({scope})");
                s.source = format!("{scope}\\{FIREFOX_KEY}\\{item}");
            }
            policy.get("SidebarChatbotLocked").filter(|_| item == "AIControls\\SidebarChatbot")
                .or_else(|| policy.get("DefaultLocked"))
        } else {
            // Enabled supplies the default only when Chatbot is absent.
            let name = if policy.contains_key("Chatbot") { "Chatbot" } else { "Enabled" };
            setting = policy.get(name).copied();
            if let Some(value) = setting {
                detail = format!("{group}\\{name}={value} ({scope})");
            }
            policy.get("Locked")
        };
        if let (Some(_), Some(v)) = (setting, locked) {
            detail.push_str(&format!(", Locked={v} ({scope})"));
        }
        break;
    }
    match setting {
        Some(0) => s.finding("firefox-chatbot", Severity::Info, "firefox.chatbot-disabled", "Chatbot ve Firefoxu vypnut politikou", detail),
        Some(_) => s.finding("firefox-chatbot", Severity::Info, "firefox.chatbot-enabled", "Chatbot ve Firefoxu povolen politikou", detail),
        None => s.finding("firefox-chatbot", Severity::Info, "firefox.chatbot-enabled", "Chatbot ve Firefoxu bez nastavené politiky", detail),
    }
    s.out
}

/// Whether a browser ("Chrome", "Edge", "Brave", "Firefox") is installed for
/// the machine or in one of the profiles.
pub fn installed(browser: &str, profiles: &[Profile]) -> bool {
    let (exes, user_exe): (&[&str], &str) = match browser {
        "Edge" => (EDGE_EXE, r"AppData\Local\Microsoft\Edge\Application\msedge.exe"),
        "Chrome" => (CHROME_EXE, CHROME_USER_EXE),
        "Brave" => (BRAVE_EXE, r"AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"),
        "Firefox" => (FIREFOX_EXE, r"AppData\Local\Mozilla Firefox\firefox.exe"),
        _ => return false,
    };
    exes.iter().any(|p| Path::new(p).is_file()) || profiles.iter().any(|p| p.dir.join(user_exe).is_file()) // watch: not a setting
}

type Evaluate = fn(&Values, Option<(&str, &Values)>) -> Vec<Finding>;

/// Findings for one browser: the machine state when the browser is installed
/// or has machine policy, plus one finding per user who has own policy values.
fn evaluate(eval: Evaluate, installed: bool, machine: &Values, users: &[(String, Values)]) -> Vec<Finding> {
    let mut out = Vec::new();
    if installed || !machine.is_empty() || users.iter().any(|(_, v)| !v.is_empty()) {
        out.extend(eval(machine, None));
    }
    for (user, values) in users.iter().filter(|(_, v)| !v.is_empty()) {
        out.extend(eval(machine, Some((user.as_str(), values))));
    }
    out
}

/// Open a policy key: `Ok(None)` when it does not exist, `Err` when it exists but cannot be read.
fn open(root: &winreg::RegKey, label: &str, path: &str) -> Result<Option<winreg::RegKey>, String> {
    match watch::reg_open(root, label, path, winreg::enums::KEY_READ) {
        Ok(k) => Ok(Some(k)),
        Err(e) if keep::absent(&e) => Ok(None),
        Err(e) => Err(keep::io_reason(&e)),
    }
}

fn read_values(root: &winreg::RegKey, label: &str, path: &str, names: &[&'static str]) -> Result<Values, String> {
    let mut out = Values::new();
    if let Some(key) = open(root, label, path)? {
        for name in names {
            if let Ok(v) = key.get_value::<u32, _>(name) {
                out.insert(name, v);
            }
        }
    }
    Ok(out)
}

fn firefox_value(value: &str) -> Option<u32> {
    match value {
        "available" => Some(1),
        "blocked" => Some(0),
        _ => None,
    }
}

fn read_firefox(root: &winreg::RegKey, label: &str, path: &str) -> Result<Values, String> {
    let mut values = Values::new();
    // A policy for another feature can still shadow a user or legacy policy.
    // Inspect key counts without collecting unrelated settings.
    for group in ["AIControls", "GenerativeAI"] {
        let Some(key) = open(root, label, &format!("{path}\\{group}"))? else { continue };
        if key.query_info().is_ok_and(|info| info.sub_keys > 0 || info.values > 0) {
            values.insert(group, 1);
        }
        if group == "GenerativeAI" {
            for name in ["Enabled", "Chatbot", "Locked"] {
                if let Ok(value @ 0..=1) = key.get_value::<u32, _>(name) {
                    values.insert(name, value);
                }
            }
        }
    }
    for (name, locked) in [("AIControls\\SidebarChatbot", "SidebarChatbotLocked"), ("AIControls\\Default", "DefaultLocked")] {
        if let Some(key) = open(root, label, &format!("{path}\\{name}"))? {
            if let Some(v) = key.get_value::<String, _>("Value").ok().and_then(|v| firefox_value(&v)) {
                values.insert(name, v);
            }
            if let Ok(v @ 0..=1) = key.get_value::<u32, _>("Locked") {
                values.insert(locked, v);
            }
        }
    }
    Ok(values)
}

/// Policy findings, and the policy keys that exist but could not be read. A
/// browser whose machine key cannot be read reports nothing for anyone (its
/// last confirmed findings are held, see `keep`), a user key only for that user.
pub fn scan(profiles: &[Profile]) -> (Vec<Finding>, Vec<Unreadable>) {
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let hku = winreg::RegKey::predef(HKEY_USERS);
    let mut out = Vec::new();
    let mut failed = Vec::new();
    for (eval, key, names, exes, user_exe) in [
        (edge as Evaluate, EDGE_KEY, EDGE_POLICIES, EDGE_EXE, r"AppData\Local\Microsoft\Edge\Application\msedge.exe"),
        (chrome, CHROME_KEY, CHROME_POLICIES, CHROME_EXE, CHROME_USER_EXE),
        (brave, BRAVE_KEY, &["BraveAIChatEnabled"], BRAVE_EXE, r"AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"),
        (firefox, FIREFOX_KEY, &[], FIREFOX_EXE, r"AppData\Local\Mozilla Firefox\firefox.exe"),
    ] {
        let read = |root: &winreg::RegKey, label: &str, path: &str| {
            if key == FIREFOX_KEY { read_firefox(root, label, path) } else { read_values(root, label, path, names) }
        };
        let machine = match read(&hklm, "HKLM", key) {
            Ok(v) => v,
            Err(error) => {
                failed.push(Unreadable { user: None, source: source(key, false), error: error.clone() });
                // Every user's finding depends on the machine values too.
                for p in profiles {
                    failed.push(Unreadable { user: Some(p.user.clone()), source: source(key, true), error: error.clone() });
                }
                continue;
            }
        };
        let mut users = Vec::new();
        for p in profiles.iter().filter(|p| !p.sid.is_empty()) {
            match read(&hku, "HKU", &format!("{}\\{key}", p.sid)) {
                Ok(v) => users.push((p.user.clone(), v)),
                Err(error) => failed.push(Unreadable { user: Some(p.user.clone()), source: source(key, true), error }),
            }
        }
        let installed = exes.iter().any(|p| Path::new(p).is_file()) || profiles.iter().any(|p| p.dir.join(user_exe).is_file()); // watch: not a setting
        out.extend(evaluate(eval, installed, &machine, &users));
    }
    (out, failed)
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
    fn new_browsers_require_installation_or_policy() {
        for eval in [brave as Evaluate, firefox] {
            assert!(evaluate(eval, false, &Values::new(), &[]).is_empty());
            let f = evaluate(eval, true, &Values::new(), &[]);
            assert_eq!(f.len(), 1);
            assert!(f[0].code.ends_with("-enabled") && f[0].title.contains("bez nastavené politiky"));
        }
        let users = [("Amy".into(), vals(&[("BraveAIChatEnabled", 1)]))];
        let f = evaluate(brave, false, &vals(&[("BraveAIChatEnabled", 0)]), &users);
        assert_eq!(codes(&f), vec![("brave.leo-disabled", None), ("brave.leo-disabled", Some("Amy"))]);
        assert!(f[1].detail.contains("BraveAIChatEnabled=0 (HKLM)"));
    }

    #[test]
    fn firefox_machine_policy_replaces_the_whole_user_policy() {
        assert_eq!(firefox_value("unexpected"), None);
        let m = vals(&[("AIControls", 1), ("AIControls\\Default", firefox_value("blocked").unwrap())]);
        let u = vals(&[("AIControls", 1), ("AIControls\\SidebarChatbot", firefox_value("available").unwrap()), ("SidebarChatbotLocked", 1)]);
        let f = firefox(&m, Some(("Amy", &u)));
        assert_eq!(f[0].code, "firefox.chatbot-disabled");
        assert_eq!(f[0].detail, "AIControls\\Default\\Value=blocked (HKLM)");
        assert!(f[0].source.starts_with("HKLM\\"));
        assert_eq!(f[0].user.as_deref(), Some("Amy"));
        let f = firefox(&Values::new(), Some(("Amy", &u)));
        assert!(f[0].detail.contains("Value=available (HKCU), Locked=1 (HKCU)"));
        let m = vals(&[("GenerativeAI", 1), ("Enabled", 0)]);
        let u = vals(&[("GenerativeAI", 1), ("Chatbot", 1)]);
        assert_eq!(firefox(&m, Some(("Amy", &u)))[0].code, "firefox.chatbot-disabled");
    }

    #[test]
    fn firefox_specific_settings_override_defaults_in_the_same_policy() {
        let mut m = vals(&[("AIControls", 1), ("AIControls\\Default", 0), ("DefaultLocked", 1),
            ("AIControls\\SidebarChatbot", 1)]);
        let f = firefox(&m, None);
        assert_eq!(f[0].code, "firefox.chatbot-enabled");
        assert!(f[0].detail.contains("Value=available (HKLM), Locked=1 (HKLM)"));
        m.insert("SidebarChatbotLocked", 0);
        assert!(firefox(&m, None)[0].detail.contains("Locked=0 (HKLM)"));
        for (default, chatbot, expected) in [(0, 1, "firefox.chatbot-enabled"), (1, 0, "firefox.chatbot-disabled")] {
            let legacy = vals(&[("GenerativeAI", 1), ("Enabled", default), ("Chatbot", chatbot)]);
            assert_eq!(firefox(&legacy, None)[0].code, expected);
        }
    }

    #[test]
    fn firefox_modern_policy_suppresses_legacy_even_without_chat_settings() {
        let m = vals(&[("GenerativeAI", 1), ("Chatbot", 0)]);
        let u = vals(&[("AIControls", 1)]);
        let f = firefox(&m, Some(("Amy", &u)));
        assert_eq!(f[0].code, "firefox.chatbot-enabled");
        assert_eq!(f[0].detail, "žádná politika chatu nenastavena");
    }

    #[test]
    fn without_policy_nothing_or_information_only() {
        // A clean station without browsers reports nothing.
        assert!(evaluate(edge, false, &Values::new(), &[]).is_empty());
        assert!(evaluate(chrome, false, &Values::new(), &[("FIRMA\\jan".into(), Values::new())]).is_empty());
        let edge = evaluate(edge, true, &Values::new(), &[("FIRMA\\jan".into(), Values::new())]);
        assert_eq!(codes(&edge), vec![("edge.copilot-enabled", None)]);
        assert_eq!(edge[0].title, "Ikona Copilotu v Edge bez nastavené politiky");
        assert_eq!(edge[0].detail, "žádná politika AI nenastavena");
        assert_eq!(edge[0].severity, Severity::Info);
        let chrome = evaluate(chrome, true, &Values::new(), &[]);
        assert_eq!(codes(&chrome), vec![("chrome.gemini-enabled", None)]);
    }

    #[test]
    fn machine_policy_disables_copilot_and_gemini() {
        let m = vals(&[("Microsoft365CopilotChatIconEnabled", 0), ("CopilotPageContext", 0)]);
        let f = evaluate(edge, true, &m, &[]);
        assert_eq!(codes(&f), vec![("edge.copilot-disabled", None)]);
        assert_eq!(f[0].title, "Ikona Copilotu v Edge skrytá politikou počítače");
        assert_eq!(f[0].detail, "Microsoft365CopilotChatIconEnabled=0 (HKLM), CopilotPageContext=0 (HKLM)");
        assert_eq!(f[0].source, "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge");
        let f = evaluate(chrome, true, &vals(&[("GeminiSettings", 1), ("GeminiActOnWebSettings", 1)]), &[]);
        assert_eq!(codes(&f), vec![("chrome.gemini-disabled", None)]);
        // Explicitly allowed is not "not configured".
        let f = evaluate(chrome, true, &vals(&[("GeminiSettings", 0)]), &[]);
        assert_eq!(f[0].title, "Gemini v Chrome povolen politikou");
        // A policy is shown even without the browser installed.
        let f = evaluate(edge, false, &vals(&[("HubsSidebarEnabled", 0)]), &[]);
        assert_eq!(codes(&f), vec![("edge.copilot-enabled", None)]);
        assert!(f[0].detail.contains("HubsSidebarEnabled=0"));
    }

    #[test]
    fn user_policy_is_reported_per_user_and_machine_wins() {
        let users = vec![
            ("FIRMA\\jan".to_string(), vals(&[("GeminiSettings", 1)])),
            ("FIRMA\\eva".to_string(), Values::new()),
        ];
        let f = evaluate(chrome, true, &Values::new(), &users);
        assert_eq!(codes(&f), vec![("chrome.gemini-enabled", None), ("chrome.gemini-disabled", Some("FIRMA\\jan"))]);
        assert_eq!(f[1].title, "Gemini v Chrome vypnut politikou uživatele");
        assert_eq!(f[1].source, "HKCU\\SOFTWARE\\Policies\\Google\\Chrome");
        assert_eq!(f[1].detail, "GeminiSettings=1 (HKCU)");
        // The computer allows Gemini explicitly: the user's value does not apply.
        let f = evaluate(chrome, true, &vals(&[("GeminiSettings", 0)]), &users);
        assert_eq!(codes(&f), vec![("chrome.gemini-enabled", None), ("chrome.gemini-enabled", Some("FIRMA\\jan"))]);
        assert!(f[1].detail.contains("GeminiSettings=0 (HKLM)"), "{}", f[1].detail);
    }
}
