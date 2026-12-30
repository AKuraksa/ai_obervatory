//! AI browser extensions (WP-31): only catalog matches leave the station.
//!
//! - Chrome, Edge, Brave: only the folder names under
//!   `User Data\<profile>\Extensions\<id>` are listed. The manifest.json of a
//!   catalog extension is read for its version and whether it may read all
//!   sites (`<all_urls>` or a `*` host in `permissions`, `host_permissions` or
//!   `content_scripts[].matches`); nothing else of it is kept.
//! - Firefox: the add-on ids in `<profile>\extensions.json`; for a catalog
//!   add-on also its version and granted permissions (`userPermissions`).
//! - Policies `ExtensionInstallForcelist`, `ExtensionInstallBlocklist` and
//!   `ExtensionInstallAllowlist` of Chrome, Edge and Brave (a subkey of the
//!   browser's policy key with values "1", "2", ...; Forcelist entries are
//!   "<id>;<update url>"). The machine list wins over the user's, as for the
//!   other Chromium policies (`browser.rs`). An extension blocked by policy
//!   is disabled by the browser, so its finding is reported as mitigated.
//!
//! Extension ids that are not in the catalog are dropped where they are read.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proto::{Finding, Install, Severity};

use crate::catalog::{BrowserExtension, BROWSER_EXTENSIONS};
use crate::watch;
use crate::win::Profile;

/// Profiles and extension folders read per browser and user at most.
const MAX_PROFILES: usize = 50;
const MAX_EXTENSIONS: usize = 1000;
/// Larger manifest or extensions.json files are not read.
const MAX_FILE: u64 = 8 << 20;

/// A Chromium browser: name, user data folder under the profile, policy key.
pub struct Chromium {
    pub browser: &'static str,
    pub tool: &'static str,
    pub user_data: &'static str,
    pub policy_key: &'static str,
}

pub static CHROMIUM: &[Chromium] = &[
    Chromium { browser: "Chrome", tool: "chrome", user_data: r"AppData\Local\Google\Chrome\User Data", policy_key: r"SOFTWARE\Policies\Google\Chrome" },
    Chromium { browser: "Edge", tool: "edge", user_data: r"AppData\Local\Microsoft\Edge\User Data", policy_key: r"SOFTWARE\Policies\Microsoft\Edge" },
    Chromium { browser: "Brave", tool: "brave", user_data: r"AppData\Local\BraveSoftware\Brave-Browser\User Data", policy_key: r"SOFTWARE\Policies\BraveSoftware\Brave" },
];
const FIREFOX_PROFILES: &str = r"AppData\Roaming\Mozilla\Firefox\Profiles";

fn chromium_match(id: &str) -> Option<&'static BrowserExtension> {
    let id = id.to_ascii_lowercase();
    BROWSER_EXTENSIONS.iter().find(|e| e.chromium.contains(&id.as_str()))
}

fn firefox_match(id: &str) -> Option<&'static BrowserExtension> {
    BROWSER_EXTENSIONS.iter().find(|e| e.firefox.iter().any(|f| f.eq_ignore_ascii_case(id)))
}

/// A match pattern that covers every site.
pub fn all_sites_pattern(p: &str) -> bool {
    let p = p.trim();
    p == "<all_urls>" || p.split_once("://").is_some_and(|(_, rest)| rest.split('/').next() == Some("*"))
}

/// What a manifest says: version and the all-sites pattern, if any.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub version: Option<String>,
    pub all_sites: Option<String>,
}

pub fn parse_manifest(text: &str) -> Manifest {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}')) else { return Manifest::default() };
    let version = v.get("version").and_then(|x| x.as_str()).map(|s| s.chars().take(40).collect());
    let strings = |x: Option<&serde_json::Value>| -> Vec<String> {
        x.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    let mut patterns = strings(v.get("permissions"));
    patterns.extend(strings(v.get("host_permissions")));
    if let Some(scripts) = v.get("content_scripts").and_then(|x| x.as_array()) {
        for s in scripts {
            patterns.extend(strings(s.get("matches")));
        }
    }
    let all_sites = patterns.into_iter().find(|p| all_sites_pattern(p));
    Manifest { version, all_sites }
}

/// Catalog add-ons in a Firefox `extensions.json`. Every entry is checked by
/// its id only; version and granted permissions (`userPermissions`, which
/// Firefox fills from the manifest's `permissions` and host permissions) are
/// read only for catalog matches.
pub fn firefox_catalog(text: &str) -> Vec<(&'static BrowserExtension, String, Manifest)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}')) else { return vec![] };
    let Some(addons) = v.get("addons").and_then(|a| a.as_array()) else { return vec![] };
    let mut out = Vec::new();
    for a in addons.iter().take(MAX_EXTENSIONS) {
        let Some(id) = a.get("id").and_then(|x| x.as_str()) else { continue };
        let Some(ext) = firefox_match(id) else { continue };
        let version = a.get("version").and_then(|x| x.as_str()).map(|s| s.chars().take(40).collect());
        let perms = a.get("userPermissions");
        let strings = |key: &str| -> Vec<String> {
            perms.and_then(|p| p.get(key)).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
        };
        let mut patterns = strings("origins");
        patterns.extend(strings("permissions"));
        let all_sites = patterns.into_iter().find(|p| all_sites_pattern(p));
        out.push((ext, id.to_string(), Manifest { version, all_sites }));
    }
    out
}

/// Extension install policy of one browser in one scope.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Lists {
    pub force: BTreeSet<String>,
    pub block: BTreeSet<String>,
    pub allow: BTreeSet<String>,
    /// Where the lists come from, for the finding.
    pub source: String,
}

impl Lists {
    fn is_empty(&self) -> bool {
        self.force.is_empty() && self.block.is_empty() && self.allow.is_empty()
    }

    /// The blocklist entry that disables the extension, if any.
    pub fn blocked_by(&self, id: &str) -> Option<&str> {
        if self.force.contains(id) || self.allow.contains(id) {
            return None;
        }
        self.block.get(id).or_else(|| self.block.get("*")).map(String::as_str)
    }
}

/// The lists that apply: the machine's when it has any, otherwise the user's.
pub fn effective<'a>(machine: &'a Lists, user: &'a Lists) -> &'a Lists {
    if machine.is_empty() { user } else { machine }
}

fn list_entry(value: &str) -> String {
    value.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn read_lists(root: &winreg::RegKey, label: &str, key: &str) -> Lists {
    let mut out = Lists { source: format!("{label}\\{key}"), ..Default::default() };
    for (name, set) in [("ExtensionInstallForcelist", &mut out.force), ("ExtensionInstallBlocklist", &mut out.block), ("ExtensionInstallAllowlist", &mut out.allow)] {
        let Ok(k) = watch::reg_open(root, label, &format!("{key}\\{name}"), winreg::enums::KEY_READ) else { continue };
        for (name, _) in k.enum_values().flatten().take(MAX_EXTENSIONS) {
            let Ok(text) = k.get_value::<String, _>(&name) else { continue };
            let entry = list_entry(&text);
            if !entry.is_empty() {
                set.insert(entry);
            }
        }
    }
    out
}

/// One catalog extension found in a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub ext: &'static str,
    pub browser: &'static str,
    pub id: String,
    pub profile: String,
    pub version: Option<String>,
    pub all_sites: Option<String>,
    pub path: PathBuf,
}

fn subdirs(dir: &Path, limit: usize) -> Vec<(String, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    rd.flatten().take(limit).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())).collect()
}

fn read_small(p: &Path) -> Option<String> {
    let meta = std::fs::metadata(p).ok()?;
    if meta.len() > MAX_FILE {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

/// Catalog extensions in one Chromium user data folder.
pub fn chromium_found(browser: &'static str, user_data: &Path) -> Vec<Found> {
    let mut out = Vec::new();
    let profiles = subdirs(user_data, 500).into_iter().map(|(p, d)| (p, d.join("Extensions"))).filter(|(_, e)| e.is_dir());
    for (profile, ext_dir) in profiles.take(MAX_PROFILES) {
        for (id, id_dir) in subdirs(&ext_dir, MAX_EXTENSIONS) {
            let Some(ext) = chromium_match(&id) else { continue };
            // The newest version folder (Chromium keeps one, briefly two during an update).
            let Some((_, version_dir)) = subdirs(&id_dir, 20).into_iter().max_by_key(|(_, p)| std::fs::metadata(p).and_then(|m| m.modified()).ok()) else { continue };
            let manifest_path = version_dir.join("manifest.json");
            let m = read_small(&manifest_path).map(|t| parse_manifest(&t)).unwrap_or_default();
            out.push(Found { ext: ext.tool, browser, id: id.to_ascii_lowercase(), profile: profile.clone(), version: m.version, all_sites: m.all_sites, path: manifest_path });
        }
    }
    out
}

/// Catalog add-ons in the Firefox profiles folder.
pub fn firefox_found(profiles: &Path) -> Vec<Found> {
    let mut out = Vec::new();
    for (profile, dir) in subdirs(profiles, MAX_PROFILES) {
        let path = dir.join("extensions.json");
        let Some(text) = read_small(&path) else { continue };
        for (ext, id, m) in firefox_catalog(&text) {
            if !out.iter().any(|f: &Found| f.ext == ext.tool && f.profile == profile) {
                out.push(Found { ext: ext.tool, browser: "Firefox", id, profile: profile.clone(), version: m.version, all_sites: m.all_sites, path: path.clone() });
            }
        }
    }
    out
}

fn ext_name(tool: &str) -> &'static str {
    BROWSER_EXTENSIONS.iter().find(|e| e.tool == tool).map_or("", |e| e.name)
}

/// Installs and findings for what was found in one user's profiles.
pub fn report(found: &[Found], user: Option<&str>, lists: &dyn Fn(&'static str) -> Lists) -> (Vec<Install>, Vec<Finding>) {
    let mut installs: Vec<Install> = Vec::new();
    let mut findings = Vec::new();
    for f in found {
        let name = ext_name(f.ext);
        let policy = if f.browser == "Firefox" { Lists::default() } else { lists(f.browser) };
        let forced = policy.force.contains(&f.id);
        let blocked = policy.blocked_by(&f.id).map(str::to_string);
        let mut source = format!("{}, profil {}: {}", f.browser, f.profile, f.path.display());
        if forced {
            source.push_str(&format!("; vynuceno politikou {}\\ExtensionInstallForcelist", policy.source));
        }
        if let Some(b) = &blocked {
            source.push_str(&format!("; blokováno politikou ({b})"));
        }
        // One install per extension, browser and user; profiles are listed in the source.
        let install_name = format!("{name} (rozšíření {})", f.browser);
        if let Some(i) = installs.iter_mut().find(|i| i.tool == f.ext && i.name == install_name) {
            i.source.push_str(&format!(" | {source}"));
        } else {
            installs.push(Install {
                tool: f.ext.into(),
                name: install_name,
                category: "browser-extension".into(),
                user: user.map(str::to_string),
                version: f.version.clone(),
                source,
                ..Default::default()
            });
        }
        if let Some(pattern) = &f.all_sites {
            let version = f.version.as_deref().map(|v| format!(" {v}")).unwrap_or_default();
            let mut finding = Finding {
                tool: f.ext.into(),
                user: user.map(str::to_string),
                // Like local admin rights: the extension reads mail and intranet pages.
                severity: Severity::High,
                code: "browser.ai-extension-all-sites".into(),
                title: format!("AI rozšíření {name} čte všechny stránky {}", if f.browser == "Firefox" { "ve Firefoxu".to_string() } else { format!("v {}", f.browser) }),
                detail: format!("{name}{version}, profil {}, oprávnění {pattern}", f.profile),
                source: f.path.display().to_string(),
                ..Default::default()
            };
            // Forced by IT means approved (owner's decision 2026-12-30); blocked
            // means the browser disables it. Either way only information.
            let mitigated = if forced {
                Some(format!("vynuceno politikou {}\\ExtensionInstallForcelist (schváleno IT)", policy.source))
            } else {
                blocked.as_ref().map(|b| format!("{}\\ExtensionInstallBlocklist: {b}", policy.source))
            };
            if let Some(m) = mitigated {
                finding.raw_severity = Some(finding.severity);
                finding.severity = Severity::Info;
                finding.mitigated_by = m;
            }
            findings.push(finding);
        }
    }
    (installs, findings)
}

pub fn scan(profiles: &[Profile]) -> (Vec<Install>, Vec<Finding>) {
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let hku = winreg::RegKey::predef(HKEY_USERS);
    let machine: Vec<(&'static str, Lists)> = CHROMIUM.iter().map(|c| (c.browser, read_lists(&hklm, "HKLM", c.policy_key))).collect();
    let (mut installs, mut findings) = (Vec::new(), Vec::new());
    for p in profiles {
        let mut found = Vec::new();
        for c in CHROMIUM {
            found.extend(chromium_found(c.browser, &p.dir.join(c.user_data)));
        }
        found.extend(firefox_found(&p.dir.join(FIREFOX_PROFILES)));
        if found.is_empty() {
            continue;
        }
        let lists = |browser: &'static str| -> Lists {
            let m = machine.iter().find(|(b, _)| *b == browser).map(|(_, l)| l.clone()).unwrap_or_default();
            let u = match CHROMIUM.iter().find(|c| c.browser == browser) {
                Some(c) if !p.sid.is_empty() => read_lists(&hku, "HKU", &format!("{}\\{}", p.sid, c.policy_key)),
                _ => Lists::default(),
            };
            effective(&m, &u).clone()
        };
        let (i, f) = report(&found, Some(&p.user), &lists);
        installs.extend(i);
        findings.extend(f);
    }
    (installs, findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRAMMARLY_EDGE: &str = "cnlefmmeadmemmdciolhbnfeacpdfbkd";

    #[test]
    fn all_sites_patterns() {
        for p in ["<all_urls>", "*://*/*", "https://*/*", "http://*/", "file://*/*"] {
            assert!(all_sites_pattern(p), "{p}");
        }
        for p in ["https://*.grammarly.com/*", "https://mail.google.com/*", "tabs", "storage", "*://*.example.com/*"] {
            assert!(!all_sites_pattern(p), "{p}");
        }
    }

    #[test]
    fn manifest_gives_only_version_and_all_sites() {
        let m = parse_manifest(r#"{"name":"__MSG_name__","version":"14.1240.0","permissions":["storage","tabs"],
            "content_scripts":[{"matches":["https://*.grammarly.com/*"]},{"matches":["<all_urls>"],"js":["a.js"]}]}"#);
        assert_eq!(m, Manifest { version: Some("14.1240.0".into()), all_sites: Some("<all_urls>".into()) });
        let m = parse_manifest(r#"{"version":"1.0","host_permissions":["*://*/*"]}"#);
        assert_eq!(m.all_sites.as_deref(), Some("*://*/*"));
        let m = parse_manifest(r#"{"version":"2","permissions":["activeTab"],"optional_host_permissions":["<all_urls>"]}"#);
        assert_eq!(m.all_sites, None);
        assert_eq!(parse_manifest("not json"), Manifest::default());
        assert_eq!(parse_manifest("\u{feff}{\"version\":\"3\"}").version.as_deref(), Some("3"));
    }

    #[test]
    fn firefox_db_gives_catalog_addons_with_their_permissions() {
        let db = r#"{"schemaVersion":36,"addons":[
            {"id":"firefox-extension@deepl.com","version":"1.2","path":"C:\\x","userPermissions":{"permissions":["storage"],"origins":["<all_urls>"]}},
            {"id":"languagetool-webextension@languagetool.org","version":"8","userPermissions":{"permissions":["<all_urls>"],"origins":[]}},
            {"id":"87677a2c52b84ad3a151a4a72f5bd3c4@jetpack","userPermissions":{"origins":["https://*.grammarly.com/*"]}},
            {"id":"other@example.org","userPermissions":{"origins":["<all_urls>"]}},{"version":"9"}]}"#;
        let got: Vec<(&str, Option<String>, Option<String>)> = firefox_catalog(db).into_iter().map(|(e, _, m)| (e.tool, m.version, m.all_sites)).collect();
        assert_eq!(got, vec![
            ("bext-deepl", Some("1.2".into()), Some("<all_urls>".into())),
            ("bext-languagetool", Some("8".into()), Some("<all_urls>".into())),
            ("bext-grammarly", None, None),
        ]);
        assert!(firefox_catalog("{").is_empty());
        assert!(firefox_catalog(r#"{"addons":{}}"#).is_empty());
        assert_eq!(firefox_match("FIREFOX-EXTENSION@DEEPL.COM").map(|e| e.tool), Some("bext-deepl"));
        assert!(firefox_match("other@example.org").is_none());
    }

    #[test]
    fn catalog_ids_are_well_formed_and_named() {
        for e in BROWSER_EXTENSIONS {
            assert_ne!(proto::tool_name(e.tool), e.tool);
            for id in e.chromium {
                assert!(id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)), "{id}");
            }
            for id in e.firefox {
                assert!(id.contains('@') || id.starts_with('{'), "{id}");
            }
        }
        let n: usize = BROWSER_EXTENSIONS.iter().map(|e| e.chromium.len() + e.firefox.len()).sum();
        assert_eq!(n, 4, "only store-checked ids");
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ao-test-webext-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn profiles_on_disk_yield_only_catalog_extensions() {
        let ud = tmp("chromium");
        let ext = ud.join("Profile 2").join("Extensions");
        std::fs::create_dir_all(ext.join(GRAMMARLY_EDGE).join("14.1_0")).unwrap();
        std::fs::write(ext.join(GRAMMARLY_EDGE).join("14.1_0").join("manifest.json"), r#"{"version":"14.1","content_scripts":[{"matches":["<all_urls>"]}]}"#).unwrap();
        std::fs::create_dir_all(ext.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").join("1.0_0")).unwrap();
        std::fs::create_dir_all(ud.join("Default").join("Extensions")).unwrap();
        let found = chromium_found("Edge", &ud);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].ext, found[0].profile.as_str(), found[0].version.as_deref()), ("bext-grammarly", "Profile 2", Some("14.1")));

        let ff = tmp("firefox");
        std::fs::create_dir_all(ff.join("abc.default-release")).unwrap();
        std::fs::write(ff.join("abc.default-release").join("extensions.json"),
            r#"{"addons":[{"id":"languagetool-webextension@languagetool.org"},{"id":"ublock0@raymondhill.net"},{"id":"languagetool-webextension@languagetool.org"}]}"#).unwrap();
        let found = firefox_found(&ff);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].ext, found[0].version.as_deref(), found[0].all_sites.as_deref()), ("bext-languagetool", None, None));
        assert!(chromium_found("Chrome", &ff.join("missing")).is_empty());
    }

    fn found(browser: &'static str, profile: &str, all_sites: Option<&str>) -> Found {
        Found { ext: "bext-grammarly", browser, id: GRAMMARLY_EDGE.into(), profile: profile.into(), version: Some("14.1".into()), all_sites: all_sites.map(str::to_string), path: PathBuf::from("C:\\p\\manifest.json") }
    }

    #[test]
    fn all_sites_access_is_high_unless_blocked_or_forced() {
        let none = |_: &'static str| Lists::default();
        let (i, f) = report(&[found("Edge", "Default", Some("<all_urls>")), found("Edge", "Profile 1", None), found("Firefox", "x", None)], Some("FIRMA\\jan"), &none);
        assert_eq!(i.len(), 2, "one install per browser");
        assert_eq!((i[0].name.as_str(), i[0].category.as_str()), ("Grammarly (rozšíření Edge)", "browser-extension"));
        assert!(i[0].source.contains("profil Default") && i[0].source.contains("profil Profile 1"));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].code.as_str(), f[0].severity, f[0].user.as_deref()), ("browser.ai-extension-all-sites", Severity::High, Some("FIRMA\\jan")));
        assert_eq!(f[0].detail, "Grammarly 14.1, profil Default, oprávnění <all_urls>");

        let block_all = |_: &'static str| Lists { block: ["*".to_string()].into(), source: "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge".into(), ..Default::default() };
        let (_, f) = report(&[found("Edge", "Default", Some("<all_urls>"))], None, &block_all);
        assert_eq!((f[0].severity, f[0].raw_severity), (Severity::Info, Some(Severity::High)));
        assert_eq!(f[0].mitigated_by, "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallBlocklist: *");

        // Allowed despite "*": not blocked, a risk. Forced by IT: approved, information only.
        let allowed = |_: &'static str| Lists { block: ["*".to_string()].into(), allow: [GRAMMARLY_EDGE.to_string()].into(), ..Default::default() };
        assert_eq!(report(&[found("Edge", "Default", Some("<all_urls>"))], None, &allowed).1[0].severity, Severity::High);
        let forced = |_: &'static str| Lists { block: ["*".to_string()].into(), force: [GRAMMARLY_EDGE.to_string()].into(), source: "HKLM\\K".into(), ..Default::default() };
        let (i, f) = report(&[found("Edge", "Default", Some("<all_urls>"))], None, &forced);
        assert_eq!((f[0].severity, f[0].raw_severity), (Severity::Info, Some(Severity::High)));
        assert_eq!(f[0].mitigated_by, "vynuceno politikou HKLM\\K\\ExtensionInstallForcelist (schváleno IT)");
        assert!(i[0].source.contains("vynuceno politikou HKLM\\K\\ExtensionInstallForcelist"));
        // Firefox: the permission comes from extensions.json, no Chromium policy applies.
        let (_, f) = report(&[found("Firefox", "abc.default", Some("<all_urls>"))], None, &forced);
        assert_eq!((f[0].severity, f[0].title.as_str()), (Severity::High, "AI rozšíření Grammarly čte všechny stránky ve Firefoxu"));
    }

    #[test]
    fn policy_lists_machine_first() {
        assert_eq!(list_entry("CNLEFMMEADMEMMDCIOLHBNFEACPDFBKD;https://edge.microsoft.com/extensionwebstorebase/v1/crx"), GRAMMARLY_EDGE);
        let m = Lists::default();
        let u = Lists { block: ["*".into()].into(), ..Default::default() };
        assert_eq!(effective(&m, &u), &u);
        let m2 = Lists { allow: ["x".into()].into(), ..Default::default() };
        assert_eq!(effective(&m2, &u), &m2);
        assert_eq!(u.blocked_by("abc"), Some("*"));
        assert_eq!(Lists { block: ["abc".into()].into(), ..Default::default() }.blocked_by("abc"), Some("abc"));
    }
}
