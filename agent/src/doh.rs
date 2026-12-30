//! DNS over HTTPS in browsers, from policy (WP-31).
//!
//! A browser that resolves names over HTTPS bypasses the Windows resolver, so
//! neither the DNS cache nor the DNS-Client events see its AI web use, and its
//! traffic cannot be attributed (`webuse`). The findings say so.
//!
//! Sources, read 2026-12-30:
//! - Edge: learn.microsoft.com/deployedge/microsoft-edge-browser-policies/dnsoverhttpsmode,
//!   REG_SZ `DnsOverHttpsMode` in `SOFTWARE\Policies\Microsoft\Edge`: "off",
//!   "automatic" (DoH when the system resolver's provider supports it,
//!   otherwise plain DNS) or "secure" (DoH only).
//! - Chrome and Brave: the same Chromium policy under their policy keys
//!   (`SOFTWARE\Policies\Google\Chrome`, `SOFTWARE\Policies\BraveSoftware\Brave`).
//!   Not checked against Google's or Brave's own pages.
//! - Firefox: mozilla.github.io/policy-templates/#dnsoverhttps,
//!   `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, REG_DWORD `Enabled`
//!   and `Locked`.
//!
//! Machine policy wins over user policy, as for the other browser policies.

use proto::{Finding, Severity};

use crate::watch;
use crate::webext::CHROMIUM;
use crate::win::Profile;

const FIREFOX_DOH: &str = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS";

/// The DoH setting of one scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    /// Chromium `DnsOverHttpsMode`, lowercase.
    Mode(String),
    /// Firefox `Enabled` and `Locked`.
    Firefox { enabled: u32, locked: Option<u32> },
}

impl Setting {
    fn detail(&self, scope: &str) -> String {
        match self {
            Setting::Mode(m) => format!("DnsOverHttpsMode={m} ({scope})"),
            Setting::Firefox { enabled, locked: Some(l) } => format!("DNSOverHTTPS\\Enabled={enabled}, Locked={l} ({scope})"),
            Setting::Firefox { enabled, locked: None } => format!("DNSOverHTTPS\\Enabled={enabled} ({scope})"),
        }
    }
}

/// The finding for one browser in one scope. `setting` is the effective
/// value with its scope ("HKLM" or "HKCU"), None without policy.
pub fn finding(browser: &str, tool: &str, setting: Option<(&Setting, &str)>, user: Option<&str>, source: String) -> Finding {
    let base = |severity, title: String, detail: String| Finding { tool: tool.into(), user: user.map(str::to_string), severity, title, detail, source: source.clone(), ..Default::default() };
    let Some((s, scope)) = setting else {
        return Finding {
            code: "browser.doh-unmanaged".into(),
            ..base(Severity::Info, format!("DNS přes HTTPS v {browser} neřízeno politikou: data o webových AI mohou chybět"), "politika DNS přes HTTPS nenastavena".into())
        };
    };
    let detail = s.detail(scope);
    match s {
        Setting::Mode(m) if m == "secure" => Finding { code: "browser.doh-on".into(), ..base(Severity::Medium, format!("{browser} používá DNS přes HTTPS: data o webových AI mohou chybět"), detail) },
        Setting::Firefox { enabled, .. } if *enabled != 0 => Finding { code: "browser.doh-on".into(), ..base(Severity::Medium, format!("{browser} používá DNS přes HTTPS: data o webových AI mohou chybět"), detail) },
        Setting::Mode(m) if m == "automatic" => Finding { code: "browser.doh-auto".into(), ..base(Severity::Info, format!("{browser} může použít DNS přes HTTPS: data o webových AI mohou chybět"), detail) },
        Setting::Mode(m) if m == "off" => Finding { code: "browser.doh-off".into(), ..base(Severity::Info, format!("DNS přes HTTPS v {browser} vypnuto politikou"), detail) },
        Setting::Firefox { .. } => Finding { code: "browser.doh-off".into(), ..base(Severity::Info, format!("DNS přes HTTPS v {browser} vypnuto politikou"), detail) },
        Setting::Mode(_) => Finding {
            code: "browser.doh-unmanaged".into(),
            ..base(Severity::Info, format!("DNS přes HTTPS v {browser} s neznámou hodnotou politiky: data o webových AI mohou chybět"), detail)
        },
    }
}

/// Findings for one browser: the machine state when the browser is installed
/// or has machine policy, and one per user whose own policy applies.
pub fn evaluate(browser: &str, tool: &str, key: &str, installed: bool, machine: Option<Setting>, users: &[(String, Option<Setting>)]) -> Vec<Finding> {
    let mut out = Vec::new();
    if installed || machine.is_some() || users.iter().any(|(_, s)| s.is_some()) {
        out.push(finding(browser, tool, machine.as_ref().map(|s| (s, "HKLM")), None, format!("HKLM\\{key}")));
    }
    if machine.is_none() {
        for (user, s) in users {
            if let Some(s) = s {
                out.push(finding(browser, tool, Some((s, "HKCU")), Some(user), format!("HKCU\\{key}")));
            }
        }
    }
    out
}

fn read_mode(root: &winreg::RegKey, label: &str, key: &str) -> Option<Setting> {
    let k = watch::reg_open(root, label, key, winreg::enums::KEY_READ).ok()?;
    let v: String = k.get_value("DnsOverHttpsMode").ok()?;
    let v = v.trim().to_ascii_lowercase();
    (!v.is_empty()).then(|| Setting::Mode(v.chars().take(20).collect()))
}

fn read_firefox(root: &winreg::RegKey, label: &str, key: &str) -> Option<Setting> {
    let k = watch::reg_open(root, label, key, winreg::enums::KEY_READ).ok()?;
    let enabled: u32 = k.get_value("Enabled").ok()?;
    Some(Setting::Firefox { enabled, locked: k.get_value("Locked").ok() })
}

pub fn scan(profiles: &[Profile]) -> Vec<Finding> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let hku = winreg::RegKey::predef(HKEY_USERS);
    let mut out = Vec::new();
    let with_sid: Vec<&Profile> = profiles.iter().filter(|p| !p.sid.is_empty()).collect();
    for c in CHROMIUM {
        let users: Vec<_> = with_sid.iter().map(|p| (p.user.clone(), read_mode(&hku, "HKU", &format!("{}\\{}", p.sid, c.policy_key)))).collect();
        let installed = crate::browser::installed(c.browser, profiles);
        out.extend(evaluate(c.browser, c.tool, c.policy_key, installed, read_mode(&hklm, "HKLM", c.policy_key), &users));
    }
    let users: Vec<_> = with_sid.iter().map(|p| (p.user.clone(), read_firefox(&hku, "HKU", &format!("{}\\{FIREFOX_DOH}", p.sid)))).collect();
    out.extend(evaluate("Firefox", "firefox", FIREFOX_DOH, crate::browser::installed("Firefox", profiles), read_firefox(&hklm, "HKLM", FIREFOX_DOH), &users));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(m: &str) -> Option<Setting> {
        Some(Setting::Mode(m.into()))
    }

    #[test]
    fn doh_modes_give_the_right_finding() {
        let codes = |f: Vec<Finding>| f.into_iter().map(|f| (f.code, f.severity, f.user)).collect::<Vec<_>>();
        assert!(evaluate("Chrome", "chrome", "K", false, None, &[]).is_empty());
        let f = evaluate("Chrome", "chrome", "K", true, None, &[]);
        assert_eq!(codes(f.clone()), vec![("browser.doh-unmanaged".into(), Severity::Info, None)]);
        assert!(f[0].title.contains("data o webových AI mohou chybět"));
        assert_eq!(codes(evaluate("Edge", "edge", "K", false, mode("secure"), &[])), vec![("browser.doh-on".into(), Severity::Medium, None)]);
        assert_eq!(codes(evaluate("Edge", "edge", "K", true, mode("automatic"), &[]))[0].0, "browser.doh-auto");
        let f = evaluate("Edge", "edge", "SOFTWARE\\Policies\\Microsoft\\Edge", true, mode("off"), &[]);
        assert_eq!((f[0].code.as_str(), f[0].detail.as_str(), f[0].source.as_str()), ("browser.doh-off", "DnsOverHttpsMode=off (HKLM)", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge"));
        assert!(!f[0].title.contains("mohou chybět"));
        assert_eq!(codes(evaluate("Brave", "brave", "K", true, mode("weird"), &[]))[0].0, "browser.doh-unmanaged");
    }

    #[test]
    fn firefox_and_user_policy() {
        let on = Some(Setting::Firefox { enabled: 1, locked: Some(1) });
        let f = evaluate("Firefox", "firefox", "K", true, on.clone(), &[]);
        assert_eq!((f[0].code.as_str(), f[0].severity), ("browser.doh-on", Severity::Medium));
        assert_eq!(f[0].detail, "DNSOverHTTPS\\Enabled=1, Locked=1 (HKLM)");
        let off = Some(Setting::Firefox { enabled: 0, locked: None });
        // A user's own policy applies only without machine policy.
        let users = vec![("FIRMA\\jan".to_string(), on.clone()), ("FIRMA\\eva".to_string(), None)];
        let f = evaluate("Firefox", "firefox", "K", true, None, &users);
        assert_eq!(f.len(), 2);
        assert_eq!((f[1].code.as_str(), f[1].user.as_deref(), f[1].source.as_str()), ("browser.doh-on", Some("FIRMA\\jan"), "HKCU\\K"));
        let f = evaluate("Firefox", "firefox", "K", true, off, &users);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].code, "browser.doh-off");
    }
}
