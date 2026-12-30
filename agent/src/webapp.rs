//! AI web sites installed as apps (PWA) from Chrome, Edge or Brave (WP-31).
//!
//! Chromium registers an installed web app as a per-user uninstall entry
//! (HKCU\...\Uninstall\<hash>) whose UninstallString runs the browser with
//! `--uninstall-app-id=<app id>` (chrome/browser/web_applications/os_integration,
//! web_app_uninstallation_via_os_settings_registration_win.cc). DisplayName is
//! the app's name; the entry has no start URL, so the AI service is
//! recognised by that name (`catalog::WEB_APPS`). Entries of other web apps
//! are skipped, nothing of them leaves the station.

use proto::Install;

use crate::catalog::WEB_APPS;

/// The app id of a browser-installed web app, None for an ordinary program.
pub fn app_id(uninstall: &str) -> Option<&str> {
    let (_, rest) = uninstall.split_once("--uninstall-app-id=")?;
    let id = rest.trim_start_matches('"').split(|c: char| c.is_whitespace() || c == '"').next()?;
    (!id.is_empty()).then_some(id)
}

/// Browser display name from the executable at the start of UninstallString.
pub fn browser(uninstall: &str) -> &'static str {
    let s = uninstall.trim_start();
    let exe = match s.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(""),
        None => s.split(" --").next().unwrap_or(""),
    };
    let name = exe.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    let name = if name == "msedge_proxy.exe" { "msedge.exe".to_string() } else { name };
    proto::BROWSERS.iter().find(|(e, _)| *e == name).map_or("prohlížeč", |(_, b)| *b)
}

fn profile(uninstall: &str) -> Option<&str> {
    let (_, rest) = uninstall.split_once("--profile-directory=")?;
    if let Some(quoted) = rest.strip_prefix('"') {
        return quoted.split('"').next();
    }
    rest.split_whitespace().next()
}

/// Catalog tool of a web app's display name.
pub fn tool(display: &str) -> Option<&'static str> {
    let d = display.trim().to_lowercase();
    WEB_APPS.iter().find(|(_, names)| names.iter().any(|n| {
        d.starts_with(n) && d[n.len()..].chars().next().is_none_or(|c| !c.is_alphanumeric())
    })).map(|(t, _)| *t)
}

/// The install for an AI web app, None for any other web app.
pub fn install(display: &str, uninstall: &str, user: Option<String>) -> Option<Install> {
    app_id(uninstall)?;
    let tool = tool(display)?;
    let browser = browser(uninstall);
    let service = proto::tool_name(tool).trim_end_matches(" (webová aplikace)");
    let profile = profile(uninstall).map(|p| format!(", profil {p}")).unwrap_or_default();
    Some(Install {
        tool: tool.into(),
        // The browser in the name keeps two installs of one user apart on the server.
        name: format!("{service} (webová aplikace, {browser})"),
        category: "web-app".into(),
        user,
        version: None,
        source: format!("HKCU uninstall: {display} ({browser}{profile})"),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default --uninstall-app-id=cadlkienfkclaiaibeoongdcgmdikeeg"#;
    const EDGE: &str = r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --profile-directory="Profile 1" --uninstall-app-id=jlhgpbbfbcmfcdkkmfjbgbkmdlpagbjo"#;

    #[test]
    fn web_apps_are_told_from_programs() {
        assert_eq!(app_id(CHROME), Some("cadlkienfkclaiaibeoongdcgmdikeeg"));
        assert_eq!(app_id(r#""C:\Program Files\ChatGPT\Uninstall ChatGPT.exe" /currentuser"#), None);
        assert_eq!(app_id("msiexec /x {GUID}"), None);
        assert_eq!(browser(CHROME), "Chrome");
        assert_eq!(browser(EDGE), "Edge");
        assert_eq!(browser(r"C:\x\brave.exe --uninstall-app-id=a"), "Brave");
        assert_eq!(browser(r"C:\x\other.exe --uninstall-app-id=a"), "prohlížeč");
        assert_eq!(profile(EDGE), Some("Profile 1"));
        assert_eq!(profile(CHROME), Some("Default"));
    }

    #[test]
    fn only_ai_web_apps_become_installs() {
        let i = install("ChatGPT", CHROME, Some("FIRMA\\jan".into())).unwrap();
        assert_eq!((i.tool.as_str(), i.category.as_str(), i.user.as_deref()), ("webapp-chatgpt", "web-app", Some("FIRMA\\jan")));
        assert_eq!(i.name, "ChatGPT (webová aplikace, Chrome)");
        assert_eq!(i.source, "HKCU uninstall: ChatGPT (Chrome, profil Default)");
        assert_eq!(install("Microsoft 365 Copilot", EDGE, None).unwrap().tool, "webapp-m365-copilot");
        assert_eq!(install("Copilot", EDGE, None).unwrap().tool, "webapp-copilot");
        assert_eq!(install("Claude", EDGE, None).unwrap().tool, "webapp-claude");
        for other in ["YouTube", "Outlook", "Claudette Bakery", "ChatGPTfan"] {
            assert!(install(other, CHROME, None).is_none(), "{other}");
        }
        // A program called ChatGPT is not a web app.
        assert!(install("ChatGPT", r#""C:\Users\a\AppData\Local\ChatGPT\Uninstall.exe""#, None).is_none());
    }

    #[test]
    fn every_web_app_has_a_name() {
        for (tool, _) in WEB_APPS {
            assert_ne!(proto::tool_name(tool), *tool);
        }
    }
}
