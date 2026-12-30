//! What AI software is installed, per machine and per profile.

use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use proto::{Finding, Install, Severity};
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
use winreg::RegKey;

use crate::catalog::{EXTENSION_DIRS, TOOLS};
use crate::webapp;
use crate::win::Profile;

const UNINSTALL: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

fn prefix_match(display: &str, pattern: &str) -> bool {
    let d = display.to_lowercase();
    d.starts_with(pattern) && d[pattern.len()..].chars().next().map_or(true, |c| !c.is_ascii_alphanumeric())
}

struct Entry {
    name: String,
    version: Option<String>,
    /// UninstallString, kept only to tell apps installed from a browser (PWA).
    uninstall: String,
}

fn uninstall_entries(root: &RegKey, path: &str, flags: u32) -> Vec<Entry> {
    let Ok(key) = root.open_subkey_with_flags(path, KEY_READ | flags) else { return vec![] };
    key.enum_keys()
        .flatten()
        .filter_map(|sub| {
            let k = key.open_subkey(&sub).ok()?;
            let name: String = k.get_value("DisplayName").ok()?;
            let version: Option<String> = k.get_value("DisplayVersion").ok();
            let uninstall: String = k.get_value("UninstallString").unwrap_or_default();
            Some(Entry { name, version, uninstall })
        })
        .collect()
}

fn push_unique(out: &mut Vec<Install>, seen: &mut HashSet<(String, Option<String>)>, item: Install) {
    if seen.insert((item.tool.clone(), item.user.clone())) {
        out.push(item);
    } else if let Some(existing) = out.iter_mut().find(|i| i.tool == item.tool && i.user == item.user) {
        if existing.version.is_none() {
            existing.version = item.version;
        }
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn mtime(p: &Path) -> Option<i64> {
    let m = std::fs::metadata(p).ok()?.modified().ok()?;
    m.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs() as i64)
}

/// Count files with the given extension modified in the last 7 days, bounded depth.
fn recent_files(dir: &Path, ext: &str, depth: u32, cutoff: i64, count: &mut u32, newest: &mut i64, budget: &mut u32) {
    if *budget == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() && depth > 0 {
            recent_files(&p, ext, depth - 1, cutoff, count, newest, budget);
        } else if ft.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case(ext)) {
            if let Some(t) = mtime(&p) {
                *newest = (*newest).max(t);
                if t >= cutoff {
                    *count += 1;
                }
            }
        }
    }
}

/// Local session logs give a usage signal without reading their content.
fn session_stats(tool: &str, home: &Path) -> (Option<u32>, Option<i64>) {
    let (dir, depth) = match tool {
        "claude-code" => (home.join(".claude").join("projects"), 1),
        "codex-cli" => (home.join(".codex").join("sessions"), 3),
        "gemini-cli" => (home.join(".gemini").join("tmp"), 2),
        _ => return (None, None),
    };
    if !dir.is_dir() {
        return (None, None);
    }
    let cutoff = now() - 7 * 86400;
    let (mut count, mut newest, mut budget) = (0u32, 0i64, 20_000u32);
    let ext = if tool == "gemini-cli" { "json" } else { "jsonl" };
    recent_files(&dir, ext, depth, cutoff, &mut count, &mut newest, &mut budget);
    (Some(count), (newest > 0).then_some(newest))
}

pub fn scan(profiles: &[Profile], findings: &mut Vec<Finding>) -> Vec<Install> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // Machine-wide uninstall entries.
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut machine = uninstall_entries(&hklm, UNINSTALL, KEY_WOW64_64KEY);
    machine.extend(uninstall_entries(&hklm, UNINSTALL, KEY_WOW64_32KEY));
    for e in machine.iter().filter(|e| webapp::app_id(&e.uninstall).is_none()) {
        for t in TOOLS.iter().filter(|t| t.uninstall.iter().any(|p| prefix_match(&e.name, p))) {
            push_unique(&mut out, &mut seen, Install {
                tool: t.id.into(),
                name: t.name.into(),
                category: t.category.into(),
                user: None,
                version: e.version.clone(),
                source: format!("HKLM uninstall: {}", e.name),
                ..Default::default()
            });
        }
    }

    // MSIX/AppX packages, visible to SYSTEM and administrators.
    if let Ok(rd) = std::fs::read_dir("C:\\Program Files\\WindowsApps") {
        for e in rd.flatten() {
            let folder = e.file_name().to_string_lossy().to_lowercase();
            for t in TOOLS.iter().filter(|t| t.appx.iter().any(|p| folder.starts_with(p))) {
                let version = folder.split('_').nth(1).map(str::to_string);
                push_unique(&mut out, &mut seen, Install {
                    tool: t.id.into(),
                    name: t.name.into(),
                    category: t.category.into(),
                    user: None,
                    version,
                    source: format!("AppX: {folder}"),
                    ..Default::default()
                });
            }
        }
    }

    let hku = RegKey::predef(HKEY_USERS);
    for prof in profiles {
        let user = Some(prof.user.clone());
        // Per-user uninstall entries, available while the hive is loaded.
        if !prof.sid.is_empty() {
            for e in uninstall_entries(&hku, &format!("{}\\{UNINSTALL}", prof.sid), 0) {
                // A web site installed as an app is not the desktop app of the same name.
                if webapp::app_id(&e.uninstall).is_some() {
                    out.extend(webapp::install(&e.name, &e.uninstall, user.clone()));
                    continue;
                }
                for t in TOOLS.iter().filter(|t| t.uninstall.iter().any(|p| prefix_match(&e.name, p))) {
                    push_unique(&mut out, &mut seen, Install {
                        tool: t.id.into(),
                        name: t.name.into(),
                        category: t.category.into(),
                        user: user.clone(),
                        version: e.version.clone(),
                        source: format!("HKCU uninstall: {}", e.name),
                        ..Default::default()
                    });
                }
            }
        }
        // MSIX packages registered for this user (readable without admin rights).
        if !prof.sid.is_empty() {
            let repo = format!("{}\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages", prof.sid);
            if let Ok(k) = hku.open_subkey(&repo) {
                for pkg in k.enum_keys().flatten() {
                    let lower = pkg.to_lowercase();
                    for t in TOOLS.iter().filter(|t| t.appx.iter().any(|p| lower.starts_with(p))) {
                        push_unique(&mut out, &mut seen, Install {
                            tool: t.id.into(),
                            name: t.name.into(),
                            category: t.category.into(),
                            user: user.clone(),
                            version: lower.split('_').nth(1).map(str::to_string),
                            source: format!("AppX: {pkg}"),
                            ..Default::default()
                        });
                    }
                }
            }
        }
        // Known install folders.
        for t in TOOLS {
            for rel in t.profile_paths {
                let p = prof.dir.join(rel);
                if p.exists() {
                    push_unique(&mut out, &mut seen, Install {
                        tool: t.id.into(),
                        name: t.name.into(),
                        category: t.category.into(),
                        user: user.clone(),
                        version: None,
                        source: format!("%USERPROFILE%\\{rel}"),
                        ..Default::default()
                    });
                }
            }
        }
        // Config folders also prove a CLI was used, even if installed elsewhere.
        for (rel, id) in [(".claude", "claude-code"), (".codex", "codex-cli"), (".gemini", "gemini-cli"), (".ollama", "ollama"), (".lmstudio", "lm-studio")] {
            if prof.dir.join(rel).is_dir() {
                if let Some(t) = crate::catalog::tool(id) {
                    push_unique(&mut out, &mut seen, Install {
                        tool: t.id.into(),
                        name: t.name.into(),
                        category: t.category.into(),
                        user: user.clone(),
                        version: None,
                        source: format!("%USERPROFILE%\\{rel}"),
                        ..Default::default()
                    });
                }
            }
        }
        // Editor extensions.
        for (rel, editor) in EXTENSION_DIRS {
            let Ok(rd) = std::fs::read_dir(prof.dir.join(rel)) else { continue };
            for e in rd.flatten() {
                let folder = e.file_name().to_string_lossy().to_lowercase();
                if let Some((id, name, version)) = crate::catalog::extension_id(&folder) {
                    let version = version.to_string();
                    let item = Install {
                        tool: id.to_string(),
                        name: format!("{name} ({editor})"),
                        category: "ide-extension".into(),
                        user: user.clone(),
                        version: Some(version),
                        source: format!("%USERPROFILE%\\{rel}\\{folder}"),
                        ..Default::default()
                    };
                    let key = (format!("{id}@{editor}"), user.clone());
                    if seen.insert(key) {
                        out.push(item);
                    }
                }
            }
        }
        // Downloaded Ollama models.
        let manifests = prof.dir.join(".ollama\\models\\manifests");
        if let Ok(registries) = std::fs::read_dir(&manifests) {
            let mut models = Vec::new();
            for reg in registries.flatten() {
                let Ok(namespaces) = std::fs::read_dir(reg.path()) else { continue };
                for ns in namespaces.flatten() {
                    let Ok(names) = std::fs::read_dir(ns.path()) else { continue };
                    for model in names.flatten() {
                        let Ok(tags) = std::fs::read_dir(model.path()) else { continue };
                        for tag in tags.flatten() {
                            models.push(format!("{}:{}", model.file_name().to_string_lossy(), tag.file_name().to_string_lossy()));
                        }
                    }
                }
            }
            for m in models.into_iter().take(50) {
                out.push(Install {
                    tool: format!("model:{m}"),
                    name: format!("Model {m}"),
                    category: "model".into(),
                    user: user.clone(),
                    version: None,
                    source: "%USERPROFILE%\\.ollama\\models".into(),
                    ..Default::default()
                });
            }
        }
        // Usage intensity for agent CLIs.
        for item in out.iter_mut().filter(|i| i.user == user) {
            let (n, last) = session_stats(&item.tool, &prof.dir);
            if n.is_some() {
                item.sessions_7d = n;
                item.last_used = last;
            }
        }
        // Ollama exposed to the LAN through a per-user variable.
        if !prof.sid.is_empty() {
            if let Ok(env) = hku.open_subkey(format!("{}\\Environment", prof.sid)) {
                if let Ok(host) = env.get_value::<String, _>("OLLAMA_HOST") {
                    ollama_host_finding(&host, user.clone(), "HKCU\\Environment", findings);
                }
            }
        }
    }

    if let Ok(env) = hklm.open_subkey("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment") {
        if let Ok(host) = env.get_value::<String, _>("OLLAMA_HOST") {
            ollama_host_finding(&host, None, "HKLM Environment", findings);
        }
    }
    for t in TOOLS {
        for p in t.machine_paths {
            if Path::new(p).exists() {
                push_unique(&mut out, &mut seen, Install {
                    tool: t.id.into(),
                    name: t.name.into(),
                    category: t.category.into(),
                    user: None,
                    version: None,
                    source: p.to_string(),
                    ..Default::default()
                });
            }
        }
    }
    out
}

fn ollama_host_finding(host: &str, user: Option<String>, source: &str, findings: &mut Vec<Finding>) {
    let h = host.to_lowercase();
    if h.starts_with("0.0.0.0") || h.starts_with("http://0.0.0.0") || h.starts_with("[::]") || h.starts_with(':') {
        findings.push(Finding {
            tool: "ollama".into(),
            user,
            severity: Severity::Medium,
            code: "ollama.lan-exposed".into(),
            title: "Ollama naslouchá na celé síti (bez autentizace)".into(),
            detail: format!("OLLAMA_HOST={host}"),
            source: source.into(),
            ..Default::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::prefix_match;

    #[test]
    fn display_name_prefix() {
        assert!(prefix_match("Claude", "claude"));
        assert!(prefix_match("Cursor (User)", "cursor"));
        assert!(prefix_match("Ollama version 0.12", "ollama"));
        assert!(!prefix_match("Janus Toolkit", "jan"));
    }
}
