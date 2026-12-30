//! Local administrator rights (WP-30).
//!
//! Facts only: which signed-in user has local administrator rights and through
//! which member of the Administrators group, who the members are, which AI
//! process runs elevated, and UAC settings that let a program elevate without
//! a prompt. How serious an administrator is depends on the company's policy
//! and its exceptions; the server applies them, the agent receives nothing.
//!
//! Sources, read 2026-12-30 (learn.microsoft.com):
//! - `WTSQueryUserToken` needs the LocalSystem account and SE_TCB_NAME, i.e.
//!   the service; it returns the primary token of the user's logon session.
//! - Under UAC an administrator's logon token is the filtered one: the
//!   Administrators SID stays among the groups with `SE_GROUP_USE_FOR_DENY_ONLY`.
//!   Such a user can elevate, so deny-only counts as administrator here.
//! - Group membership is put into the token at logon: a change to the local
//!   group takes effect at the next sign-in, the same as for Windows itself.
//! - `NetLocalGroupGetMembers` level 0 gives member SIDs only, without asking a
//!   domain controller; names come from `sidnames` (time budget, cache).
//! - `TokenElevation.TokenIsElevated` of a process token: the process has the
//!   full administrator token (elevated through UAC, or UAC off).
//! - UAC values in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
//!   (REG_DWORD): `EnableLUA` 0 = UAC off ("Run all administrators in Admin
//!   Approval Mode" disabled, default 1); `ConsentPromptBehaviorAdmin` 0 =
//!   "Elevate without prompting" (default 5).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

use proto::{Finding, Session, Severity, MAX_LOCAL_ADMINS};

use crate::win;

/// Well-known SID of the local Administrators group (BUILTIN\Administrators).
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
/// Tag of a command an AI agent ran elevated (`Activity.tags`).
pub const ELEVATED_TAG: &str = "elevated";
pub const UAC_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

// ---------------------------------------------------------------- facts

/// What a logon token says: the user's SID and the SIDs of its groups, with
/// any attributes (enabled, deny-only, mandatory).
#[derive(Debug, Clone, Default)]
pub struct TokenFacts {
    pub user: String,
    pub groups: Vec<String>,
}

/// Rights of one user: administrator or not, and the member SIDs that give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rights {
    pub local_admin: bool,
    pub via: Vec<String>,
}

/// Administrator when the Administrators SID is among the token's groups, also
/// as deny-only (filtered token under UAC). `via` is the part of `members`
/// that is the user or one of the token's groups, in the order of `members`.
pub fn rights(token: &TokenFacts, members: &[String]) -> Rights {
    let local_admin = token.groups.iter().any(|g| g.eq_ignore_ascii_case(ADMINISTRATORS));
    if !local_admin {
        return Rights { local_admin, via: Vec::new() };
    }
    let mine: BTreeSet<String> = std::iter::once(&token.user).chain(&token.groups).map(|s| s.to_ascii_uppercase()).collect();
    let via = members.iter().filter(|m| mine.contains(&m.to_ascii_uppercase())).take(MAX_LOCAL_ADMINS).cloned().collect();
    Rights { local_admin, via }
}

/// Names for SIDs, sorted, with the SID itself where no name is known; at most
/// `MAX_LOCAL_ADMINS`. Returns the list and whether it was cut.
pub fn named(sids: &[String], names: &HashMap<String, String>) -> (Vec<String>, bool) {
    let mut out: Vec<String> = sids.iter().map(|s| names.get(s).cloned().unwrap_or_else(|| s.clone())).collect();
    out.sort_by_key(|n| n.to_lowercase());
    out.dedup();
    let cut = out.len() > MAX_LOCAL_ADMINS;
    out.truncate(MAX_LOCAL_ADMINS);
    (out, cut)
}

/// UAC findings from the two registry values (None = not set, the default).
pub fn uac_findings(enable_lua: Option<u32>, consent_admin: Option<u32>) -> Vec<Finding> {
    let base = Finding { tool: "windows".into(), user: None, severity: Severity::High, source: format!("HKLM\\{UAC_KEY}"), ..Default::default() };
    if enable_lua == Some(0) {
        // Without UAC the prompt setting does nothing; one finding says it all.
        return vec![Finding {
            code: "uac.disabled".into(),
            title: "UAC je vypnuté, programy správců běží rovnou s plnými právy".into(),
            detail: "EnableLUA=0".into(),
            ..base
        }];
    }
    if consent_admin == Some(0) {
        return vec![Finding {
            code: "uac.no-prompt".into(),
            title: "UAC povyšuje správce bez dotazu".into(),
            detail: "ConsentPromptBehaviorAdmin=0".into(),
            ..base
        }];
    }
    Vec::new()
}

// ---------------------------------------------------------------- domain admins on a station

/// Relative ids of the forest's most privileged groups: Domain Admins,
/// Schema Admins, Enterprise Admins.
const PRIVILEGED_RIDS: [(u32, &str); 3] = [(512, "Domain Admins"), (518, "Schema Admins"), (519, "Enterprise Admins")];

/// Group SIDs of a token that are Domain, Schema or Enterprise Admins of any
/// domain: `S-1-5-21-a-b-c-<rid>` (a domain SID has three sub-authorities;
/// local accounts have no such groups). No LDAP: the RID says it.
pub fn privileged_domain_groups(groups: &[String]) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for g in groups {
        let Some(rest) = g.to_ascii_uppercase().strip_prefix("S-1-5-21-").map(str::to_string) else { continue };
        let parts: Vec<&str> = rest.split('-').collect();
        if parts.len() != 4 || !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let Ok(rid) = parts[3].parse::<u32>() else { continue };
        if let Some(&(_, label)) = PRIVILEGED_RIDS.iter().find(|(r, _)| *r == rid) {
            out.push((g.clone(), label));
        }
    }
    out
}

/// Finding for a session whose token holds a privileged domain group.
/// `groups` are (SID, well-known label); `names` resolve SIDs to "DOMAIN\group";
/// `ai_tools` are display names of AI tools running in the session.
pub fn domain_admin_finding(
    user: &str,
    state: &str,
    groups: &[(String, &'static str)],
    names: &HashMap<String, String>,
    ai_tools: &[String],
    on_domain_controller: bool,
) -> Option<Finding> {
    if groups.is_empty() || on_domain_controller {
        return None;
    }
    let mut listed: Vec<String> = groups.iter().map(|(sid, label)| names.get(sid).cloned().unwrap_or_else(|| format!("{label} ({sid})"))).collect();
    listed.sort();
    listed.dedup();
    let session = match state {
        "active" => "aktivní relace",
        "disconnected" => "odpojená relace",
        _ => "relace",
    };
    let mut detail = format!("{}; {session}", listed.join(", "));
    if !ai_tools.is_empty() {
        detail.push_str(&format!("; v relaci běží AI: {}", ai_tools.join(", ")));
    }
    Some(Finding {
        tool: "windows".into(),
        user: Some(user.into()),
        severity: Severity::High,
        code: "user.domain-admin-logon".into(),
        title: "Na stanici je přihlášený správce domény".into(),
        detail,
        source: "token přihlášení relace".into(),
        ..Default::default()
    })
}

/// AI tools running in each user session, noted by the process watcher every tick.
static RUNNING: Mutex<BTreeMap<u32, BTreeSet<&'static str>>> = Mutex::new(BTreeMap::new());

pub fn note_running(by_session: BTreeMap<u32, BTreeSet<&'static str>>) {
    if let Ok(mut r) = RUNNING.lock() {
        *r = by_session;
    }
}

fn running_in(session: u32) -> Vec<String> {
    RUNNING
        .lock()
        .ok()
        .and_then(|r| r.get(&session).map(|t| t.iter().map(|id| proto::tool_name(id).to_string()).collect()))
        .unwrap_or_default()
}

// ---------------------------------------------------------------- elevated AI processes

/// AI tools seen running elevated, per (tool, user). The process watcher
/// updates it every tick; a scan takes it. An entry stays until the scan after
/// its last process ended, so an elevated session between two reports is
/// still reported once.
#[derive(Default)]
pub struct ElevatedLog {
    seen: BTreeMap<(String, Option<String>), Seen>,
}

struct Seen {
    alive: bool,
    process: String,
}

impl ElevatedLog {
    /// The elevated AI processes running now: (tool, user) to process name.
    pub fn note(&mut self, now: BTreeMap<(String, Option<String>), String>) {
        for s in self.seen.values_mut() {
            s.alive = false;
        }
        for (key, process) in now {
            self.seen.insert(key, Seen { alive: true, process });
        }
    }

    /// Everything seen since the last take; entries no longer running are dropped.
    pub fn take(&mut self) -> Vec<(String, Option<String>, String)> {
        let out = self.seen.iter().map(|((t, u), s)| (t.clone(), u.clone(), s.process.clone())).collect();
        self.seen.retain(|_, s| s.alive);
        out
    }
}

static ELEVATED: Mutex<Option<ElevatedLog>> = Mutex::new(None);

pub fn note_elevated(now: BTreeMap<(String, Option<String>), String>) {
    if let Ok(mut log) = ELEVATED.lock() {
        log.get_or_insert_with(ElevatedLog::default).note(now);
    }
}

fn take_elevated() -> Vec<(String, Option<String>, String)> {
    ELEVATED.lock().ok().and_then(|mut l| l.as_mut().map(ElevatedLog::take)).unwrap_or_default()
}

pub fn elevated_findings(seen: Vec<(String, Option<String>, String)>) -> Vec<Finding> {
    seen.into_iter()
        .map(|(tool, user, process)| Finding {
            title: format!("{} běží s právy správce", proto::tool_name(&tool)),
            tool,
            user,
            severity: Severity::High,
            code: "agent.elevated".into(),
            detail: format!("proces {process} běží povýšeně"),
            source: "token procesu (TokenElevation)".into(),
            ..Default::default()
        })
        .collect()
}

// ---------------------------------------------------------------- scan

pub struct Scan {
    pub sessions: Vec<Session>,
    pub local_admins: Vec<String>,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
}

/// Sessions with their rights, the members of Administrators, UAC and the
/// elevated AI processes the watcher saw since the last scan.
pub fn scan(sessions_in: &[win::SessionInfo]) -> Scan {
    let mut errors = Vec::new();
    let members = match sys::admin_members() {
        Ok(m) => Some(m),
        Err(e) => {
            errors.push(format!("členy místní skupiny Administrators nejde přečíst: {e}"));
            None
        }
    };
    let tokens: Vec<Option<TokenFacts>> = sessions_in.iter().map(sys::session_token).collect();
    let rights: Vec<Option<Rights>> =
        tokens.iter().map(|t| t.as_ref().map(|t| rights(t, members.as_deref().unwrap_or_default()))).collect();
    let privileged: Vec<Vec<(String, &'static str)>> =
        tokens.iter().map(|t| t.as_ref().map(|t| privileged_domain_groups(&t.groups)).unwrap_or_default()).collect();
    let mut sids: Vec<String> = members.clone().unwrap_or_default();
    sids.extend(rights.iter().flatten().flat_map(|r| r.via.iter().cloned()));
    sids.extend(privileged.iter().flatten().map(|(sid, _)| sid.clone()));
    sids.sort();
    sids.dedup();
    let names = crate::sidnames::accounts(&sids);
    let local_admins = match &members {
        Some(m) => {
            let (list, cut) = named(m, &names);
            if cut {
                errors.push(format!("seznam členů skupiny Administrators zkrácen na {MAX_LOCAL_ADMINS} z {}", m.len()));
            }
            list
        }
        None => Vec::new(),
    };
    let sessions = sessions_in
        .iter()
        .zip(rights)
        .map(|(s, r)| Session {
            user: s.user.clone(),
            state: s.state.clone(),
            local_admin: r.as_ref().map(|r| r.local_admin),
            admin_via: r.map(|r| named(&r.via, &names).0).unwrap_or_default(),
        })
        .collect();
    let (lua, consent) = sys::uac_values();
    let mut findings = uac_findings(lua, consent);
    let dc = sys::is_domain_controller();
    for (s, groups) in sessions_in.iter().zip(&privileged) {
        findings.extend(domain_admin_finding(&s.user, &s.state, groups, &names, &running_in(s.id), dc));
    }
    findings.extend(elevated_findings(take_elevated()));
    Scan { sessions, local_admins, findings, errors }
}

pub use sys::process_elevated;

mod sys {
    //! Token, group and registry reads.

    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH,
    };
    use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
    use windows_sys::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, TokenElevation, TokenGroups, TokenUser, PSID, SID_NAME_USE, TOKEN_ELEVATION,
        TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::{TokenFacts, ADMINISTRATORS, UAC_KEY};
    use crate::win;

    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn sid_string(sid: PSID) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut s: *mut u16 = std::ptr::null_mut();
        unsafe {
            if ConvertSidToStringSidW(sid, &mut s) == 0 || s.is_null() {
                return None;
            }
            let mut len = 0;
            while *s.add(len) != 0 {
                len += 1;
            }
            let out = OsString::from_wide(std::slice::from_raw_parts(s, len)).to_string_lossy().into_owned();
            LocalFree(s as _);
            Some(out)
        }
    }

    /// Variable-size token information in 8-byte aligned storage.
    fn token_info(token: HANDLE, class: i32) -> Option<Vec<u64>> {
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut needed) };
        if needed == 0 || needed > 1 << 20 {
            return None;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed) };
        (ok != 0).then_some(buf)
    }

    pub fn token_facts(token: HANDLE) -> Option<TokenFacts> {
        let user = token_info(token, TokenUser)?;
        let user = sid_string(unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid })?;
        let groups = token_info(token, TokenGroups)?;
        let groups = unsafe {
            let g = &*(groups.as_ptr() as *const TOKEN_GROUPS);
            std::slice::from_raw_parts(g.Groups.as_ptr(), g.GroupCount as usize).iter().filter_map(|a| sid_string(a.Sid)).collect()
        };
        Some(TokenFacts { user, groups })
    }

    fn own_token() -> Option<Owned> {
        let mut t: HANDLE = std::ptr::null_mut();
        (unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) } != 0).then_some(Owned(t))
    }

    /// The logon token of a session. Only the service (LocalSystem) may ask for
    /// it; run from a console, the agent uses its own token for its own session
    /// when it runs as that session's user, otherwise the rights stay unknown.
    pub fn session_token(s: &win::SessionInfo) -> Option<TokenFacts> {
        let mut t: HANDLE = std::ptr::null_mut();
        if unsafe { WTSQueryUserToken(s.id, &mut t) } != 0 {
            let t = Owned(t);
            return token_facts(t.0);
        }
        if win::process_session(unsafe { GetCurrentProcessId() }) != Some(s.id) {
            return None;
        }
        let facts = token_facts(own_token()?.0)?;
        let me = win::sid_to_account(&facts.user)?;
        me.eq_ignore_ascii_case(&s.user).then_some(facts)
    }

    /// Whether a process runs with the full administrator token; None when it
    /// cannot be opened (ended, protected, or no rights without the service).
    pub fn process_elevated(pid: u32) -> Option<bool> {
        unsafe {
            let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if p.is_null() {
                return None;
            }
            let p = Owned(p);
            let mut t: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(p.0, TOKEN_QUERY, &mut t) == 0 {
                return None;
            }
            let t = Owned(t);
            let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(t.0, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len);
            (ok != 0).then_some(e.TokenIsElevated != 0)
        }
    }

    /// Local name of the Administrators group ("Administrators", "Administrátoři", ...).
    fn admin_group_name() -> Result<Vec<u16>, String> {
        let w: Vec<u16> = std::ffi::OsStr::new(ADMINISTRATORS).encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            let mut psid: PSID = std::ptr::null_mut();
            if ConvertStringSidToSidW(w.as_ptr(), &mut psid) == 0 {
                return Err("SID skupiny nejde převést".into());
            }
            let mut name = vec![0u16; 256];
            let mut name_len = name.len() as u32;
            let mut dom = vec![0u16; 256];
            let mut dom_len = dom.len() as u32;
            let mut use_: SID_NAME_USE = 0;
            let ok = LookupAccountSidW(std::ptr::null(), psid, name.as_mut_ptr(), &mut name_len, dom.as_mut_ptr(), &mut dom_len, &mut use_);
            LocalFree(psid as _);
            if ok == 0 {
                return Err(format!("název skupiny nejde zjistit ({})", std::io::Error::last_os_error()));
            }
            name.truncate(name_len as usize);
            name.push(0);
            Ok(name)
        }
    }

    /// SIDs of the members of the local Administrators group.
    pub fn admin_members() -> Result<Vec<String>, String> {
        const ERROR_MORE_DATA: u32 = 234;
        let group = admin_group_name()?;
        let mut out = Vec::new();
        let mut resume: usize = 0;
        loop {
            let mut buf: *mut u8 = std::ptr::null_mut();
            let (mut read, mut total) = (0u32, 0u32);
            let rc = unsafe {
                NetLocalGroupGetMembers(std::ptr::null(), group.as_ptr(), 0, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume)
            };
            if rc != 0 && rc != ERROR_MORE_DATA {
                if !buf.is_null() {
                    unsafe { NetApiBufferFree(buf as _) };
                }
                return Err(format!("NetLocalGroupGetMembers vrátil {rc}"));
            }
            if !buf.is_null() {
                let items = unsafe { std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_0, read as usize) };
                out.extend(items.iter().filter_map(|m| sid_string(m.lgrmi0_sid)));
                unsafe { NetApiBufferFree(buf as _) };
            }
            // A guard against a call that keeps saying "more" without progress.
            if rc != ERROR_MORE_DATA || read == 0 || out.len() > 100_000 {
                return Ok(out);
            }
        }
    }

    /// `wProductType == VER_NT_DOMAIN_CONTROLLER` (2). GetVersionExW may report an
    /// older version number to programs without a manifest, the product type is exact.
    pub fn is_domain_controller() -> bool {
        use windows_sys::Win32::System::SystemInformation::{GetVersionExW, OSVERSIONINFOEXW};
        let mut v: OSVERSIONINFOEXW = unsafe { std::mem::zeroed() };
        v.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOEXW>() as u32;
        let ok = unsafe { GetVersionExW((&mut v as *mut OSVERSIONINFOEXW).cast()) };
        ok != 0 && v.wProductType == 2
    }

    pub fn uac_values() -> (Option<u32>, Option<u32>) {
        let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
        match crate::watch::reg_open(&hklm, "HKLM", UAC_KEY, winreg::enums::KEY_READ) {
            Ok(k) => (k.get_value("EnableLUA").ok(), k.get_value("ConsentPromptBehaviorAdmin").ok()),
            Err(_) => (None, None),
        }
    }

    #[cfg(test)]
    pub fn own_facts() -> Option<TokenFacts> {
        token_facts(own_token()?.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-1000-2000-3000-1105";
    const IT_ADMINS: &str = "S-1-5-21-1000-2000-3000-3101";
    const DOMAIN_ADMINS: &str = "S-1-5-21-1000-2000-3000-512";
    const LOCAL_ADMIN: &str = "S-1-5-21-7-8-9-500";

    fn token(user: &str, groups: &[&str]) -> TokenFacts {
        TokenFacts { user: user.into(), groups: groups.iter().map(|g| g.to_string()).collect() }
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn administrators_in_the_token_decide_and_members_say_through_whom() {
        let members = list(&[LOCAL_ADMIN, DOMAIN_ADMINS, IT_ADMINS]);
        // A plain user: Everyone, Users, Authenticated Users, a domain group.
        let plain = token(USER, &["S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-21-1000-2000-3000-513"]);
        assert_eq!(rights(&plain, &members), Rights { local_admin: false, via: vec![] });
        // Through a domain group; under UAC the filtered token carries Administrators
        // (and Domain Admins) as deny-only, which is still the group SID in the list.
        let via_group = token(USER, &["S-1-1-0", ADMINISTRATORS, "S-1-5-32-545", IT_ADMINS]);
        assert_eq!(rights(&via_group, &members), Rights { local_admin: true, via: list(&[IT_ADMINS]) });
        // The account itself and a group at once; SIDs compare without case.
        let both = token(&USER.to_lowercase(), &["s-1-5-32-544", DOMAIN_ADMINS]);
        let mut with_user = members.clone();
        with_user.push(USER.into());
        assert_eq!(rights(&both, &with_user).via, list(&[DOMAIN_ADMINS, USER]));
        // Membership added after sign-in: not in the token yet, so not an admin yet.
        assert_eq!(rights(&token(USER, &["S-1-1-0"]), &with_user), Rights { local_admin: false, via: vec![] });
        // Removed after sign-in, or the members could not be read: admin, but nobody to name.
        assert_eq!(rights(&via_group, &[]), Rights { local_admin: true, via: vec![] });
    }

    #[test]
    fn names_fall_back_to_the_sid_and_the_list_is_bounded() {
        let names: HashMap<String, String> =
            [(IT_ADMINS.to_string(), "FIRMA\\IT-Admins".to_string()), (LOCAL_ADMIN.to_string(), "LAB01\\Administrator".to_string())].into();
        let (out, cut) = named(&list(&[LOCAL_ADMIN, "S-1-5-21-1000-2000-3000-9999", IT_ADMINS]), &names);
        assert_eq!(out, list(&["FIRMA\\IT-Admins", "LAB01\\Administrator", "S-1-5-21-1000-2000-3000-9999"]));
        assert!(!cut);
        let many: Vec<String> = (0..MAX_LOCAL_ADMINS + 50).map(|i| format!("S-1-5-21-1-2-3-{}", 2000 + i)).collect();
        let (out, cut) = named(&many, &HashMap::new());
        assert_eq!((out.len(), cut), (MAX_LOCAL_ADMINS, true));
        let members: Vec<String> = many.clone();
        let t = TokenFacts { user: USER.into(), groups: std::iter::once(ADMINISTRATORS.to_string()).chain(many).collect() };
        assert_eq!(rights(&t, &members).via.len(), MAX_LOCAL_ADMINS);
    }

    #[test]
    fn domain_admin_groups_in_the_token_are_reported_except_on_a_domain_controller() {
        let other = "S-1-5-21-4000-5000-6000";
        let groups = list(&[
            "S-1-1-0",
            ADMINISTRATORS,
            "S-1-5-21-1000-2000-3000-513", // Domain Users
            "S-1-5-21-1000-2000-3000-3101", // an ordinary domain group
            DOMAIN_ADMINS,
            "S-1-5-21-1000-2000-3000-518",
            &format!("{other}-519"), // Enterprise Admins of the forest root domain
            "S-1-5-21-1000-2000-3000-5120", // RID only ends in 512
            "S-1-5-21-1000-2000-512", // too few sub-authorities: not a domain group
            "S-1-5-32-512",
        ]);
        let found = privileged_domain_groups(&groups);
        let labels: Vec<&str> = found.iter().map(|(_, l)| *l).collect();
        assert_eq!(labels, vec!["Domain Admins", "Schema Admins", "Enterprise Admins"]);
        assert_eq!(found[2].0, format!("{other}-519"));
        // Ordinary groups and local accounts give nothing.
        let plain = list(&["S-1-1-0", "S-1-5-32-545", "S-1-5-21-1000-2000-3000-513", IT_ADMINS, LOCAL_ADMIN]);
        assert!(privileged_domain_groups(&plain).is_empty());
        assert!(domain_admin_finding("FIRMA\\eva", "active", &[], &HashMap::new(), &[], false).is_none());

        let names: HashMap<String, String> = [(DOMAIN_ADMINS.to_string(), "FIRMA\\Domain Admins".to_string())].into();
        let f = domain_admin_finding("FIRMA\\admin", "disconnected", &found, &names, &["Claude Code".into()], false).unwrap();
        assert_eq!((f.code.as_str(), f.severity, f.user.as_deref()), ("user.domain-admin-logon", Severity::High, Some("FIRMA\\admin")));
        assert_eq!(
            f.detail,
            format!("Enterprise Admins ({other}-519), FIRMA\\Domain Admins, Schema Admins (S-1-5-21-1000-2000-3000-518); odpojená relace; v relaci běží AI: Claude Code")
        );
        let active = domain_admin_finding("FIRMA\\admin", "active", &found[..1], &names, &[], false).unwrap();
        assert_eq!(active.detail, "FIRMA\\Domain Admins; aktivní relace");
        // A domain controller is where these accounts belong.
        assert!(domain_admin_finding("FIRMA\\admin", "active", &found, &names, &[], true).is_none());
        // The dev and test stations are not domain controllers.
        assert!(!sys::is_domain_controller());
    }

    #[test]
    fn running_ai_tools_are_known_per_session() {
        note_running([(7, ["claude-code", "codex-cli"].into_iter().collect())].into());
        assert_eq!(running_in(7), vec!["Claude Code".to_string(), "OpenAI Codex CLI".to_string()]);
        assert!(running_in(8).is_empty());
        note_running(BTreeMap::new());
        assert!(running_in(7).is_empty());
    }

    #[test]
    fn uac_findings_only_without_the_prompt() {
        // Defaults (values missing) and usual settings: nothing.
        for (lua, consent) in [(None, None), (Some(1), Some(5)), (Some(1), Some(2)), (None, Some(1)), (Some(1), None)] {
            assert!(uac_findings(lua, consent).is_empty(), "{lua:?} {consent:?}");
        }
        let off = uac_findings(Some(0), Some(0));
        assert_eq!(off.len(), 1);
        assert_eq!((off[0].code.as_str(), off[0].severity, off[0].user.as_deref()), ("uac.disabled", Severity::High, None));
        assert_eq!(off[0].detail, "EnableLUA=0");
        assert!(off[0].source.ends_with(r"CurrentVersion\Policies\System"));
        let silent = uac_findings(Some(1), Some(0));
        assert_eq!((silent[0].code.as_str(), silent[0].detail.as_str()), ("uac.no-prompt", "ConsentPromptBehaviorAdmin=0"));
        assert_eq!(silent[0].tool, "windows");
    }

    #[test]
    fn an_elevated_session_between_two_scans_is_reported_once() {
        let key = |t: &str, u: &str| (t.to_string(), Some(u.to_string()));
        let mut log = ElevatedLog::default();
        assert!(log.take().is_empty());
        log.note([(key("claude-code", "FIRMA\\jan"), "claude.exe".to_string())].into());
        log.note(BTreeMap::new()); // ended before the scan
        let seen = log.take();
        assert_eq!(seen, vec![("claude-code".to_string(), Some("FIRMA\\jan".to_string()), "claude.exe".to_string())]);
        assert!(log.take().is_empty(), "an ended process is reported by one scan only");
        // Still running: every scan reports it.
        log.note([(key("codex-cli", "FIRMA\\eva"), "codex.exe".to_string())].into());
        assert_eq!(log.take().len(), 1);
        assert_eq!(log.take().len(), 1);
        let f = elevated_findings(log.take());
        assert_eq!((f[0].code.as_str(), f[0].severity, f[0].user.as_deref()), ("agent.elevated", Severity::High, Some("FIRMA\\eva")));
        assert_eq!((f[0].tool.as_str(), f[0].title.as_str()), ("codex-cli", "OpenAI Codex CLI běží s právy správce"));
        assert_eq!(f[0].detail, "proces codex.exe běží povýšeně");
    }

    #[test]
    fn real_token_and_group_are_readable() {
        // Our own token: a user SID and the usual groups (Everyone at least).
        let me = sys::own_facts().expect("own token");
        assert!(me.user.starts_with("S-1-5-"), "{}", me.user);
        assert!(me.groups.iter().any(|g| g == "S-1-1-0"), "{:?}", me.groups);
        // The answer for our own process matches whether the token has Administrators enabled.
        assert!(process_elevated(std::process::id()).is_some());
        assert_eq!(process_elevated(u32::MAX - 3), None);
        // The built-in Administrator account (RID 500) cannot leave the group.
        let members = sys::admin_members().expect("members of Administrators");
        assert!(members.iter().any(|m| m.starts_with("S-1-5-21-") && m.ends_with("-500")), "{members:?}");
        // Own session from a console: rights are known; other sessions are not.
        let own = win::process_session(std::process::id()).unwrap();
        let user = win::sid_to_account(&me.user).unwrap();
        let s = win::SessionInfo { id: own, user: user.clone(), state: "active".into() };
        let facts = sys::session_token(&s).expect("own session");
        assert_eq!(facts.user, me.user);
        let other = win::SessionInfo { id: own, user: "NIKDO\\jiny".into(), state: "active".into() };
        if !win::is_elevated_or_system() {
            assert!(sys::session_token(&other).is_none());
        }
        let scan = scan(&[s]);
        assert!(scan.sessions[0].local_admin.is_some());
        assert!(!scan.local_admins.is_empty() && scan.local_admins.len() <= MAX_LOCAL_ADMINS);
    }
}
