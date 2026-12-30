//! Change notifications for the settings the scan reads.
//!
//! The list of watched places has one source: the scan itself. `configs`,
//! `policy` and `browser` read files and registry keys only through the
//! helpers below, which note every path while a scan runs under `record`.
//! `plan` turns those notes into directories and keys to watch, so a tool
//! added to the catalog is watched as soon as its settings are read. A test
//! (`scanners_read_only_through_watch_helpers`) keeps the scanners from
//! reading around the helpers.
//!
//! Watching uses Windows notifications only (`ReadDirectoryChangesW` on an I/O
//! completion port, `RegNotifyChangeKeyValue`), nothing reads the disk
//! periodically. Directories are watched one level deep. A missing directory
//! is watched through its nearest existing parent, for the creation of the
//! missing part. Only changes to the names the scan reads count; the rest of
//! a busy folder (the profile root, `AppData\Roaming`) is ignored.
//!
//! Not watched, on purpose:
//! - project folders listed in `.claude.json`: an open directory handle stops
//!   the user from renaming or moving a folder above it. The regular scan
//!   still reads them (`unwatched`).
//! - user registry hives (`HKU\<SID>`): an open key keeps the hive from
//!   unloading at sign-out. The regular scan still reads them.
//! - network and removable drives.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Something the scan read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Read {
    /// A file whose content matters.
    File(PathBuf),
    /// A path whose presence matters (file or folder).
    Exists(PathBuf),
    /// A folder whose entries matter.
    List(PathBuf),
    /// A registry key, "HKLM\..." or "HKU\...".
    Key(String),
}

thread_local! {
    static RECORD: RefCell<Option<Vec<Read>>> = const { RefCell::new(None) };
    static PAUSED: RefCell<u32> = const { RefCell::new(0) };
}

fn note(r: Read) {
    if PAUSED.with(|p| *p.borrow()) > 0 {
        return;
    }
    RECORD.with(|rec| {
        if let Some(v) = rec.borrow_mut().as_mut() {
            v.push(r);
        }
    });
}

/// Run `f` and return what it read through the helpers on this thread.
pub fn record<T>(f: impl FnOnce() -> T) -> (T, Vec<Read>) {
    let outer = RECORD.with(|rec| rec.borrow_mut().replace(Vec::new()));
    let out = f();
    let reads = RECORD.with(|rec| std::mem::replace(&mut *rec.borrow_mut(), outer)).unwrap_or_default();
    (out, reads)
}

/// Run `f` without noting its reads (see the module comment for why).
pub fn unwatched<T>(f: impl FnOnce() -> T) -> T {
    PAUSED.with(|p| *p.borrow_mut() += 1);
    let out = f();
    PAUSED.with(|p| *p.borrow_mut() -= 1);
    out
}

// ---------------------------------------------------------------- reading helpers

pub fn metadata(p: &Path) -> std::io::Result<std::fs::Metadata> {
    note(Read::File(p.to_path_buf()));
    std::fs::metadata(p)
}

pub fn read_to_string(p: &Path) -> std::io::Result<String> {
    note(Read::File(p.to_path_buf()));
    std::fs::read_to_string(p)
}

pub fn is_file(p: &Path) -> bool {
    note(Read::Exists(p.to_path_buf()));
    p.is_file()
}

pub fn is_dir(p: &Path) -> bool {
    note(Read::Exists(p.to_path_buf()));
    p.is_dir()
}

pub fn exists(p: &Path) -> bool {
    note(Read::Exists(p.to_path_buf()));
    p.exists()
}

pub fn read_dir(p: &Path) -> std::io::Result<std::fs::ReadDir> {
    note(Read::List(p.to_path_buf()));
    std::fs::read_dir(p)
}

/// Open a registry key for reading. `label` is "HKLM" or "HKU", for the plan.
pub fn reg_open(root: &winreg::RegKey, label: &str, path: &str, flags: u32) -> std::io::Result<winreg::RegKey> {
    note(Read::Key(format!("{label}\\{path}")));
    root.open_subkey_with_flags(path, flags)
}

// ---------------------------------------------------------------- plan

/// Upper bounds, so a profile with thousands of entries cannot exhaust handles.
const MAX_DIRS: usize = 1000;
const MAX_KEYS: usize = 64;

/// One watched directory and the names in it that matter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dir {
    pub path: PathBuf,
    /// Lower-case names whose every change matters.
    pub content: BTreeSet<String>,
    /// Lower-case names whose creation, removal or renaming matters.
    pub presence: BTreeSet<String>,
    /// Every entry matters (a folder the scan lists).
    pub any: bool,
}

/// `FILE_ACTION_*` values of a change notification.
#[cfg(test)]
pub const ACTION_ADDED: u32 = 1;
pub const ACTION_MODIFIED: u32 = 3;

impl Dir {
    /// Whether a notification about `name` in this directory concerns the scan.
    pub fn matches(&self, action: u32, name: &str) -> bool {
        let name = name.to_lowercase();
        if self.any || self.content.contains(&name) {
            return true;
        }
        action != ACTION_MODIFIED && self.presence.contains(&name)
    }

    /// Only name changes for a folder watched for presence: content writes to
    /// the profile root or `AppData\Roaming` would wake the agent for nothing.
    pub fn needs_writes(&self) -> bool {
        self.any || !self.content.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// By normalised lower-case path.
    pub dirs: BTreeMap<String, Dir>,
    /// Registry keys under HKLM as "SOFTWARE\...", watched at the nearest existing key.
    pub keys: BTreeSet<String>,
}

fn norm(p: &Path) -> PathBuf {
    let s = p.to_string_lossy().replace('/', "\\");
    let t = s.trim_end_matches('\\');
    // Keep "C:\" a root, not "C:".
    PathBuf::from(if t.ends_with(':') { s.as_str() } else { t })
}

fn leaf(p: &Path) -> Option<String> {
    p.file_name().map(|n| n.to_string_lossy().to_lowercase())
}

impl Plan {
    /// Number of watched places (directories and keys) the plan asks for.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.dirs.len() + self.keys.len()
    }

    /// Whether a change of `file` (content) would be noticed.
    #[cfg(test)]
    pub fn notices(&self, file: &Path, action: u32) -> bool {
        let file = norm(file);
        let (Some(parent), Some(name)) = (file.parent(), file.file_name()) else { return false };
        let key = parent.to_string_lossy().to_lowercase();
        self.dirs.get(&key).is_some_and(|d| d.matches(action, &name.to_string_lossy()))
    }

    fn add(&mut self, dir: &Path, name: Option<(String, bool)>) {
        let key = dir.to_string_lossy().to_lowercase();
        if !self.dirs.contains_key(&key) && self.dirs.len() >= MAX_DIRS {
            return;
        }
        let d = self.dirs.entry(key).or_insert_with(|| Dir { path: dir.to_path_buf(), ..Default::default() });
        match name {
            None => d.any = true,
            Some((n, true)) => {
                d.content.insert(n);
            }
            Some((n, false)) => {
                d.presence.insert(n);
            }
        }
    }
}

/// Directories and keys to watch for what a scan read. `is_dir` and `local`
/// are parameters so tests can describe a station without touching it.
pub fn plan(reads: &[Read], is_dir: &dyn Fn(&Path) -> bool, local: &dyn Fn(&Path) -> bool) -> Plan {
    let mut out = Plan::default();
    for r in reads {
        let (dir, mut name) = match r {
            Read::File(p) | Read::Exists(p) => {
                let p = norm(p);
                let (Some(parent), Some(n)) = (p.parent().map(Path::to_path_buf), leaf(&p)) else { continue };
                (parent, Some((n, matches!(r, Read::File(_)))))
            }
            Read::List(p) => (norm(p), None),
            Read::Key(k) => {
                // User hives are left alone, see the module comment.
                if let Some(sub) = k.strip_prefix("HKLM\\") {
                    if out.keys.len() < MAX_KEYS {
                        out.keys.insert(sub.to_string());
                    }
                }
                continue;
            }
        };
        if !local(&dir) {
            continue;
        }
        // Walk up to the nearest existing folder; a missing part is watched for its creation.
        let mut dir = dir;
        loop {
            if is_dir(&dir) {
                out.add(&dir, name);
                break;
            }
            let Some(parent) = dir.parent().map(Path::to_path_buf) else { break };
            if parent == dir || parent.as_os_str().is_empty() {
                break;
            }
            name = leaf(&dir).map(|n| (n, false));
            dir = parent;
        }
    }
    out
}

/// Plan for the real station.
pub fn plan_here(reads: &[Read]) -> Plan {
    plan(reads, &|p: &Path| p.is_dir(), &sys::is_local)
}

pub use sys::spawn;

mod sys {
    //! The watching thread.

    use std::collections::{BTreeMap, HashMap};
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, Receiver, SyncSender};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDriveTypeW, ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
        FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_WOW64_64KEY,
        REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_THREAD_AGNOSTIC,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED};

    use super::{Dir, Plan};

    const DRIVE_FIXED: u32 = 3;
    const BUF_WORDS: usize = 4096; // 16 KiB, DWORD aligned as the API requires
    const WAIT_MS: u32 = 200;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// A local fixed disk ("C:\..."); network shares and removable drives are not watched.
    pub fn is_local(p: &Path) -> bool {
        let s = p.to_string_lossy();
        let b = s.as_bytes();
        if b.len() < 2 || b[1] != b':' || !b[0].is_ascii_alphabetic() {
            return false;
        }
        let root = wide(std::ffi::OsStr::new(&format!("{}:\\", b[0] as char)));
        // SAFETY: `root` is a NUL-terminated UTF-16 string.
        unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
    }

    struct Watched {
        dir: Dir,
        handle: HANDLE,
        // Boxed: the kernel writes to both while a request is pending, so they
        // must not move and must outlive the request.
        ov: Box<OVERLAPPED>,
        buf: Box<[u32; BUF_WORDS]>,
        armed: bool,
    }

    impl Watched {
        fn open(dir: &Dir, port: HANDLE, id: usize) -> Option<Watched> {
            let path = wide(dir.path.as_os_str());
            // SAFETY: plain Win32 calls with valid arguments; the handle is checked.
            let handle = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return None;
            }
            // SAFETY: `handle` is a valid overlapped handle, `port` a valid port.
            if unsafe { CreateIoCompletionPort(handle, port, id, 0) }.is_null() {
                unsafe { CloseHandle(handle) };
                return None;
            }
            let mut w = Watched { dir: dir.clone(), handle, ov: Box::default(), buf: Box::new([0; BUF_WORDS]), armed: false };
            if !w.arm() {
                unsafe { CloseHandle(handle) };
                return None;
            }
            Some(w)
        }

        fn arm(&mut self) -> bool {
            let mut filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME;
            if self.dir.needs_writes() {
                filter |= FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
            }
            *self.ov = OVERLAPPED::default();
            // SAFETY: buffer and OVERLAPPED are heap allocations owned by `self`,
            // kept alive until the request completes (see `Watcher::remove`).
            self.armed = unsafe {
                ReadDirectoryChangesW(
                    self.handle,
                    self.buf.as_mut_ptr().cast(),
                    (BUF_WORDS * 4) as u32,
                    0,
                    filter,
                    std::ptr::null_mut(),
                    &mut *self.ov,
                    None,
                )
            } != 0;
            self.armed
        }

        /// Names of entries in a completed buffer, with their action.
        fn events(&self, bytes: usize) -> Vec<(u32, String)> {
            let mut out = Vec::new();
            let base = self.buf.as_ptr().cast::<u8>();
            let mut off = 0usize;
            let len = bytes.min(BUF_WORDS * 4);
            while off + 12 <= len {
                // SAFETY: FILE_NOTIFY_INFORMATION records written by the kernel,
                // each DWORD aligned, inside the first `bytes` of the buffer.
                let (next, action, name_len) = unsafe {
                    let p = base.add(off).cast::<u32>();
                    (*p as usize, *p.add(1), *p.add(2) as usize)
                };
                if off + 12 + name_len > len {
                    break;
                }
                let name = unsafe { std::slice::from_raw_parts(base.add(off + 12).cast::<u16>(), name_len / 2) };
                out.push((action, String::from_utf16_lossy(name)));
                if next == 0 {
                    break;
                }
                off += next;
            }
            out
        }
    }

    struct Key {
        path: String,
        hkey: HKEY,
        event: HANDLE,
    }

    impl Key {
        /// Open `sub` under HKLM or, when it does not exist, its nearest existing parent.
        fn open(sub: &str) -> Option<Key> {
            let mut path = sub.trim_matches('\\').to_string();
            while !path.is_empty() {
                let w = wide(std::ffi::OsStr::new(&path));
                let mut hkey: HKEY = std::ptr::null_mut();
                // SAFETY: valid NUL-terminated name and out pointer.
                if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, w.as_ptr(), 0, KEY_NOTIFY | KEY_WOW64_64KEY, &mut hkey) } == 0 {
                    // SAFETY: an auto-reset, unnamed event.
                    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
                    if event.is_null() {
                        unsafe { RegCloseKey(hkey) };
                        return None;
                    }
                    let k = Key { path, hkey, event };
                    return k.arm().then_some(k);
                }
                match path.rfind('\\') {
                    Some(i) => path.truncate(i),
                    None => break,
                }
            }
            None
        }

        fn arm(&self) -> bool {
            let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC;
            // SAFETY: open key and event owned by `self`.
            unsafe { RegNotifyChangeKeyValue(self.hkey, 0, filter, self.event, 1) == 0 }
        }

        fn fired(&self) -> bool {
            // SAFETY: valid event handle; zero timeout, never blocks.
            unsafe { WaitForSingleObject(self.event, 0) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.hkey);
                CloseHandle(self.event);
            }
        }
    }

    struct Watcher {
        port: HANDLE,
        next_id: usize,
        active: HashMap<usize, Watched>,
        /// Cancelled, waiting for the cancellation to complete before freeing the buffers.
        closing: HashMap<usize, Watched>,
        keys: BTreeMap<String, Key>,
        changes: SyncSender<PathBuf>,
    }

    impl Watcher {
        fn send(&self, p: PathBuf) {
            // A full channel means the main loop already knows something changed.
            let _ = self.changes.try_send(p);
        }

        fn remove(&mut self, id: usize) {
            if let Some(w) = self.active.remove(&id) {
                // SAFETY: valid handle; a pending request completes as aborted.
                unsafe {
                    CancelIoEx(w.handle, std::ptr::null());
                    CloseHandle(w.handle);
                }
                if w.armed {
                    self.closing.insert(id, w);
                }
            }
        }

        fn apply(&mut self, plan: &Plan) {
            let wanted: HashMap<String, &Dir> = plan.dirs.iter().map(|(k, d)| (k.clone(), d)).collect();
            let stale: Vec<usize> = self
                .active
                .iter()
                .filter(|(_, w)| wanted.get(&w.dir.path.to_string_lossy().to_lowercase()).is_none_or(|d| **d != w.dir))
                .map(|(id, _)| *id)
                .collect();
            for id in stale {
                self.remove(id);
            }
            let have: std::collections::HashSet<String> = self.active.values().map(|w| w.dir.path.to_string_lossy().to_lowercase()).collect();
            for (key, dir) in wanted {
                if have.contains(&key) {
                    continue;
                }
                let id = self.next_id;
                self.next_id += 1;
                if let Some(w) = Watched::open(dir, self.port, id) {
                    self.active.insert(id, w);
                }
            }
            // Keys: re-resolve every time, a missing key may exist by now.
            let mut keys = BTreeMap::new();
            for sub in &plan.keys {
                if let Some(k) = Key::open(sub) {
                    keys.entry(k.path.to_lowercase()).or_insert(k);
                }
            }
            self.keys = keys;
        }

        fn count(&self) -> usize {
            self.active.len() + self.keys.len()
        }

        /// Handle one completion packet; false on timeout.
        fn pump(&mut self, wait_ms: u32) -> bool {
            let (mut bytes, mut id, mut ov) = (0u32, 0usize, std::ptr::null_mut::<OVERLAPPED>());
            // SAFETY: valid port and out pointers.
            let ok = unsafe { GetQueuedCompletionStatus(self.port, &mut bytes, &mut id, &mut ov, wait_ms) } != 0;
            if ov.is_null() {
                return false;
            }
            if self.closing.remove(&id).is_some() {
                return true;
            }
            let Some(w) = self.active.get_mut(&id) else { return true };
            w.armed = false;
            if !ok {
                // The folder was removed or became unreadable: report it, the next plan decides.
                let p = w.dir.path.clone();
                self.remove(id);
                self.send(p);
                return true;
            }
            let hits: Vec<PathBuf> = if bytes == 0 {
                // Buffer overflow: names are lost, assume the worst.
                vec![w.dir.path.clone()]
            } else {
                w.events(bytes as usize).into_iter().filter(|(a, n)| w.dir.matches(*a, n)).map(|(_, n)| w.dir.path.join(n)).collect()
            };
            if !w.arm() {
                let p = w.dir.path.clone();
                self.remove(id);
                self.send(p);
            }
            for p in hits {
                self.send(p);
            }
            true
        }

        fn poll_keys(&mut self) {
            let fired: Vec<String> = self.keys.iter().filter(|(_, k)| k.fired()).map(|(n, _)| n.clone()).collect();
            for name in fired {
                if let Some(k) = self.keys.get(&name) {
                    let label = format!("HKLM\\{}", k.path);
                    if !k.arm() {
                        self.keys.remove(&name);
                    }
                    self.send(PathBuf::from(label));
                }
            }
        }

        fn shutdown(mut self) {
            let ids: Vec<usize> = self.active.keys().copied().collect();
            for id in ids {
                self.remove(id);
            }
            self.keys.clear();
            let until = Instant::now() + Duration::from_secs(1);
            while !self.closing.is_empty() && Instant::now() < until {
                self.pump(50);
            }
            // A request the kernel still owns must keep its buffers: leak them rather than free them.
            for (_, w) in self.closing.drain() {
                std::mem::forget(w);
            }
            unsafe { CloseHandle(self.port) };
        }
    }

    /// Start the watching thread. It follows the latest plan sent on the
    /// returned sender, reports relevant paths on `changes` and stores the
    /// number of watched places in `count`. The returned receiver gets a
    /// message when the thread has finished.
    pub fn spawn(stop: Arc<AtomicBool>, changes: SyncSender<PathBuf>, count: Arc<AtomicUsize>) -> (std::sync::mpsc::Sender<Plan>, Receiver<()>) {
        let (plan_tx, plans) = channel::<Plan>();
        let (done_tx, done) = channel::<()>();
        std::thread::spawn(move || {
            // SAFETY: creates a new completion port.
            let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1) };
            if port.is_null() {
                crate::log!("sledování změn nastavení nejde spustit (completion port)");
                let _ = done_tx.send(());
                return;
            }
            let mut w = Watcher { port, next_id: 1, active: HashMap::new(), closing: HashMap::new(), keys: BTreeMap::new(), changes };
            while !stop.load(Ordering::Relaxed) {
                let mut latest = None;
                while let Ok(p) = plans.try_recv() {
                    latest = Some(p);
                }
                if let Some(p) = latest {
                    w.apply(&p);
                    count.store(w.count(), Ordering::Relaxed);
                }
                if w.pump(WAIT_MS) {
                    // Drain what else is queued without waiting.
                    for _ in 0..64 {
                        if !w.pump(0) {
                            break;
                        }
                    }
                    count.store(w.count(), Ordering::Relaxed);
                }
                w.poll_keys();
            }
            w.shutdown();
            count.store(0, Ordering::Relaxed);
            let _ = done_tx.send(());
        });
        (plan_tx, done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exists_in<'a>(dirs: &'a [&'a str]) -> impl Fn(&Path) -> bool + 'a {
        move |p: &Path| dirs.iter().any(|d| p.to_string_lossy().eq_ignore_ascii_case(d))
    }

    fn local(_: &Path) -> bool {
        true
    }

    #[test]
    fn record_collects_reads_and_skips_unwatched() {
        let ((), reads) = record(|| {
            let _ = metadata(Path::new("C:\\nowhere\\a.json"));
            unwatched(|| {
                let _ = metadata(Path::new("C:\\nowhere\\project\\.mcp.json"));
            });
            let _ = is_dir(Path::new("C:\\nowhere\\b"));
        });
        assert_eq!(reads, vec![Read::File("C:\\nowhere\\a.json".into()), Read::Exists("C:\\nowhere\\b".into())]);
        // Outside `record` nothing is collected.
        let _ = metadata(Path::new("C:\\nowhere\\c.json"));
        let ((), reads) = record(|| ());
        assert!(reads.is_empty());
    }

    #[test]
    fn plan_watches_files_missing_folders_lists_and_machine_keys() {
        let reads = vec![
            Read::File("C:\\Users\\alice\\.claude\\settings.json".into()),
            Read::File("C:\\Users\\alice\\.claude.json".into()),
            Read::File("C:\\Users\\alice\\.codex\\config.toml".into()),
            Read::File("C:\\Users\\alice\\AppData\\Roaming\\Zed\\settings.json".into()),
            Read::Exists("C:\\Users\\alice\\AppData\\Roaming\\Code\\User".into()),
            Read::List("C:\\Program Files\\ClaudeCode\\managed-settings.d".into()),
            Read::File("\\\\server\\share\\x.json".into()),
            Read::Key("HKLM\\SOFTWARE\\Policies\\ClaudeCode".into()),
            Read::Key("HKU\\S-1-5-21-1\\SOFTWARE\\Policies\\Google\\Chrome".into()),
        ];
        let dirs = ["C:\\Users\\alice", "C:\\Users\\alice\\.claude", "C:\\Users\\alice\\AppData\\Roaming", "C:\\Program Files"];
        let p = plan(&reads, &exists_in(&dirs), &|p: &Path| !p.to_string_lossy().starts_with("\\\\"));
        let root = &p.dirs["c:\\users\\alice"];
        assert!(root.content.contains(".claude.json"));
        // .codex is missing: its creation in the profile root counts.
        assert!(root.presence.contains(".codex"));
        assert!(root.matches(ACTION_ADDED, ".CODEX"));
        assert!(!root.matches(ACTION_MODIFIED, ".codex"));
        assert!(!root.matches(ACTION_MODIFIED, "NTUSER.DAT"));
        assert!(p.notices(Path::new("C:\\Users\\alice\\.claude\\settings.json"), ACTION_MODIFIED));
        assert!(!p.notices(Path::new("C:\\Users\\alice\\.claude\\history.jsonl"), ACTION_MODIFIED));
        let roaming = &p.dirs["c:\\users\\alice\\appdata\\roaming"];
        assert!(roaming.presence.contains("zed") && roaming.presence.contains("code"));
        assert!(!roaming.needs_writes(), "a folder watched for presence only needs no write notifications");
        assert!(p.dirs["c:\\program files"].presence.contains("claudecode"));
        assert!(!p.dirs.keys().any(|k| k.starts_with("\\\\")), "network paths are not watched");
        assert_eq!(p.keys.iter().collect::<Vec<_>>(), vec!["SOFTWARE\\Policies\\ClaudeCode"]);
        assert_eq!(p.len(), 5);
    }

    /// Every file and registry read of the scanners goes through the helpers
    /// above; a direct read would leave a new tool's settings unwatched.
    #[test]
    fn scanners_read_only_through_watch_helpers() {
        let forbidden = ["std::fs::", "fs::read", "File::open", "open_subkey", ".exists()", ".is_dir()", ".is_file()", "read_dir("];
        for (name, src) in [("configs.rs", include_str!("configs.rs")), ("policy.rs", include_str!("policy.rs")), ("browser.rs", include_str!("browser.rs")), ("keep.rs", include_str!("keep.rs"))] {
            let code = src.split("#[cfg(test)]").next().unwrap();
            for (i, line) in code.lines().enumerate() {
                let line = line.trim();
                if line.starts_with("//") || line.contains("watch::") || line.ends_with("// watch: not a setting") {
                    continue;
                }
                // `Metadata::is_file` on what `watch::metadata` returned is fine.
                let line = line.replace("meta.is_file()", "");
                for f in forbidden {
                    assert!(!line.contains(f), "{name}:{}: `{f}` bypasses the watch helpers: {line}", i + 1);
                }
            }
        }
    }

    #[test]
    fn plan_for_an_existing_listed_folder_takes_any_entry() {
        let reads = vec![Read::List("C:\\Program Files\\ClaudeCode\\managed-settings.d".into())];
        let dirs = ["C:\\Program Files\\ClaudeCode\\managed-settings.d"];
        let p = plan(&reads, &exists_in(&dirs), &local);
        assert!(p.notices(Path::new("C:\\Program Files\\ClaudeCode\\managed-settings.d\\20-new.json"), ACTION_ADDED));
    }
}
