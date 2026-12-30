//! Thin wrappers over the Windows APIs the agent needs.

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSDisconnected, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSQuerySessionInformationW, WTSUserName, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsDomain, ComputerNameNetBIOS, GetComputerNameExW, GetTickCount64};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, QueryFullProcessImageNameW, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        OsString::from_wide(std::slice::from_raw_parts(p, len)).to_string_lossy().into_owned()
    }
}

fn computer_name(kind: i32) -> String {
    let mut buf = vec![0u16; 256];
    let mut len = buf.len() as u32;
    let ok = unsafe { GetComputerNameExW(kind, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return String::new();
    }
    OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned()
}

/// When Windows started, Unix seconds (wall clock minus uptime). Uptime counts
/// sleep and hibernation, and Fast Startup resumes rather than boots, so this is
/// the last real boot. The value is kept steady between calls; it moves only
/// when the wall clock moved by more than a minute (clock set, snapshot restored).
pub fn boot_time() -> i64 {
    static BOOT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    if now == 0 {
        return 0;
    }
    let uptime = (unsafe { GetTickCount64() } / 1000) as i64;
    let v = steady_boot(BOOT.load(std::sync::atomic::Ordering::Relaxed), now - uptime);
    BOOT.store(v, std::sync::atomic::Ordering::Relaxed);
    v
}

/// The cached boot time unless a fresh estimate differs by more than a minute;
/// the estimate itself wobbles by a second between calls.
pub fn steady_boot(cached: i64, fresh: i64) -> i64 {
    if cached > 0 && (fresh - cached).abs() <= 60 {
        cached
    } else {
        fresh
    }
}

pub fn hostname() -> String {
    let n = computer_name(ComputerNameNetBIOS);
    if n.is_empty() {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    } else {
        n
    }
}

pub fn dns_domain() -> String {
    computer_name(ComputerNameDnsDomain)
}

pub fn os_version() -> String {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let Ok(key) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
    else {
        return "Windows".into();
    };
    let product: String = key.get_value("ProductName").unwrap_or_else(|_| "Windows".into());
    let display: String = key.get_value("DisplayVersion").unwrap_or_default();
    let build: String = key.get_value("CurrentBuild").unwrap_or_default();
    let product = if build.parse::<u32>().unwrap_or(0) >= 22000 { product.replace("Windows 10", "Windows 11") } else { product };
    format!("{product} {display} (build {build})").trim().to_string()
}

pub fn lower_priority() {
    unsafe {
        SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    }
}

// ---------------------------------------------------------------- sessions

fn session_string(session: u32, class: i32) -> String {
    let mut buf: *mut u16 = std::ptr::null_mut();
    let mut bytes = 0u32;
    let ok = unsafe { WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, class, &mut buf, &mut bytes) };
    if ok == 0 || buf.is_null() {
        return String::new();
    }
    let s = from_wide_ptr(buf);
    unsafe { WTSFreeMemory(buf as _) };
    s
}

/// "DOMAIN\user" for a session, or None when nobody is signed in.
pub fn session_user(session: u32) -> Option<String> {
    let user = session_string(session, WTSUserName);
    if user.is_empty() {
        return None;
    }
    let domain = session_string(session, WTSDomainName);
    Some(if domain.is_empty() { user } else { format!("{domain}\\{user}") })
}

pub struct SessionInfo {
    /// WTS session id.
    pub id: u32,
    pub user: String,
    pub state: String,
}

pub fn sessions() -> Vec<SessionInfo> {
    let mut out = Vec::new();
    let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    let ok = unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) };
    if ok == 0 || info.is_null() {
        return out;
    }
    let list = unsafe { std::slice::from_raw_parts(info, count as usize) };
    for s in list {
        if let Some(user) = session_user(s.SessionId) {
            #[allow(non_upper_case_globals)]
            let state = match s.State {
                WTSActive => "active",
                WTSDisconnected => "disconnected",
                _ => "other",
            };
            out.push(SessionInfo { id: s.SessionId, user, state: state.into() });
        }
    }
    unsafe { WTSFreeMemory(info as _) };
    out
}

pub fn process_session(pid: u32) -> Option<u32> {
    let mut sid = 0u32;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    (ok != 0).then_some(sid)
}

// ---------------------------------------------------------------- processes

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    /// Lowercase executable name.
    pub name: String,
}

pub fn processes() -> HashMap<u32, Proc> {
    let mut map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..len]).to_string_lossy().to_lowercase();
                map.insert(entry.th32ProcessID, Proc { pid: entry.th32ProcessID, ppid: entry.th32ParentProcessID, name });
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn open(pid: u32) -> Option<Handle> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    (!h.is_null()).then_some(Handle(h))
}

pub fn image_path(pid: u32) -> Option<String> {
    let h = open(pid)?;
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    (ok != 0).then(|| OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned())
}

/// Command line of another process (ProcessCommandLineInformation, Windows 8.1+).
pub fn command_line(pid: u32) -> Option<String> {
    const PROCESS_COMMAND_LINE_INFORMATION: i32 = 60;
    let h = open(pid)?;
    let mut needed = 0u32;
    unsafe { NtQueryInformationProcess(h.0, PROCESS_COMMAND_LINE_INFORMATION, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 1 << 20 {
        return None;
    }
    // u64 storage keeps the embedded UNICODE_STRING pointer aligned.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    let status = unsafe {
        NtQueryInformationProcess(h.0, PROCESS_COMMAND_LINE_INFORMATION, buf.as_mut_ptr() as _, needed, &mut needed)
    };
    if status < 0 {
        return None;
    }
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }
    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    if us.buffer.is_null() || us.length == 0 {
        return Some(String::new());
    }
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, us.length as usize / 2) };
    Some(OsString::from_wide(slice).to_string_lossy().into_owned())
}

// ---------------------------------------------------------------- profiles

pub struct Profile {
    /// "DOMAIN\user" when resolvable, otherwise the folder name.
    pub user: String,
    pub dir: PathBuf,
    pub sid: String,
}

/// "DOMAIN\user" for a SID string, or None when it cannot be resolved.
pub fn sid_to_account(sid: &str) -> Option<String> {
    unsafe {
        let mut psid: PSID = std::ptr::null_mut();
        let w = wide(sid);
        if ConvertStringSidToSidW(w.as_ptr(), &mut psid) == 0 {
            return None;
        }
        let mut name = vec![0u16; 256];
        let mut name_len = name.len() as u32;
        let mut dom = vec![0u16; 256];
        let mut dom_len = dom.len() as u32;
        let mut use_: SID_NAME_USE = 0;
        let ok = LookupAccountSidW(
            std::ptr::null(),
            psid,
            name.as_mut_ptr(),
            &mut name_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut use_,
        );
        LocalFree(psid as _);
        if ok == 0 {
            return None;
        }
        let n = OsString::from_wide(&name[..name_len as usize]).to_string_lossy().into_owned();
        let d = OsString::from_wide(&dom[..dom_len as usize]).to_string_lossy().into_owned();
        Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
    }
}

/// Local user profiles from the ProfileList key, excluding service accounts.
/// Falls back to the current user's profile when the key is unreadable.
pub fn profiles() -> Vec<Profile> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let mut out = Vec::new();
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(list) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList") {
        let mut found = Vec::new();
        for sid in list.enum_keys().flatten() {
            if !sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-") {
                continue;
            }
            let Ok(k) = list.open_subkey(&sid) else { continue };
            let Ok(path): Result<String, _> = k.get_value("ProfileImagePath") else { continue };
            let dir = PathBuf::from(expand_env(&path));
            if !dir.is_dir() {
                continue;
            }
            found.push((sid, dir));
        }
        // Deleted domain accounts make a lookup take ~20 s; see sidnames.
        let sids: Vec<String> = found.iter().map(|(s, _)| s.clone()).collect();
        let names = crate::sidnames::accounts(&sids);
        for (sid, dir) in found {
            let folder = dir.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            let user = names.get(&sid).cloned().unwrap_or(folder);
            out.push(Profile { user, dir, sid });
        }
    }
    if out.is_empty() {
        if let Ok(home) = std::env::var("USERPROFILE") {
            let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
                (Ok(d), Ok(u)) => format!("{d}\\{u}"),
                (_, Ok(u)) => u,
                _ => "?".into(),
            };
            out.push(Profile { user, dir: PathBuf::from(home), sid: String::new() });
        }
    }
    out
}

/// Expand %VAR% references using the agent's own environment.
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var = &after[..end];
            out.push_str(&std::env::var(var).unwrap_or_else(|_| format!("%{var}%")));
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

pub fn is_elevated_or_system() -> bool {
    // ProfileList is readable for everyone, but other profiles' folders are not.
    std::env::var("USERNAME").map(|u| u.ends_with('$')).unwrap_or(false)
        || std::fs::read_dir("C:\\Windows\\System32\\config\\systemprofile").is_ok()
}

/// True when `path` is owned by SYSTEM, the Administrators group or the account
/// this process runs as. Ordinary users cannot assign any of these as owner of a
/// file they create, so a trusted owner means the agent (or an admin) wrote it.
pub fn owner_trusted(path: &std::path::Path) -> bool {
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    let name: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 || owner.is_null() {
            return false;
        }
        let mut trusted = IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
        if !trusted {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 {
                // TOKEN_USER plus the SID it points to; 256 bytes is plenty.
                let mut buf = [0u64; 32];
                let mut len = 0u32;
                if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf) as u32, &mut len) != 0 {
                    let user = &*(buf.as_ptr() as *const TOKEN_USER);
                    trusted = EqualSid(owner, user.User.Sid) != 0;
                }
                CloseHandle(token);
            }
        }
        LocalFree(sd as _);
        trusted
    }
}

#[cfg(test)]
mod boot_tests {
    #[test]
    fn boot_time_is_in_the_past_and_steady() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let b = super::boot_time();
        assert!(b > 1_500_000_000 && b <= now, "{b}");
        assert_eq!(super::boot_time(), b);
        // One-second wobble is ignored, a jump of the clock is not.
        assert_eq!(super::steady_boot(1000, 1001), 1000);
        assert_eq!(super::steady_boot(1000, 940), 1000);
        assert_eq!(super::steady_boot(1000, 1061), 1061);
        assert_eq!(super::steady_boot(0, 1001), 1001);
    }
}

#[cfg(test)]
mod owner_tests {
    #[test]
    fn own_file_is_trusted_system_file_is_not() {
        let p = std::env::temp_dir().join(format!("ao-test-owner-{}", std::process::id()));
        std::fs::write(&p, b"x").unwrap();
        assert!(super::owner_trusted(&p));
        let _ = std::fs::remove_file(&p);
        // Owned by TrustedInstaller on every Windows 10/11 installation.
        assert!(!super::owner_trusted(std::path::Path::new("C:\\Windows\\System32\\notepad.exe")));
        assert!(!super::owner_trusted(std::path::Path::new("C:\\definitely\\missing\\file")));
    }
}
