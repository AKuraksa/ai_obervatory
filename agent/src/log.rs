//! Minimal logging: stderr in console mode, a rotating file when running as a service.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static TO_FILE: AtomicBool = AtomicBool::new(false);
static LOCK: Mutex<()> = Mutex::new(());
/// Everything logged by all tests of this process, to check that secrets never reach the log.
#[cfg(test)]
pub static CAPTURED: Mutex<String> = Mutex::new(String::new());

/// Rotate to `agent.log.old` above this size.
const MAX_LOG: u64 = 2 << 20;
/// UTF-8 byte order mark: Windows PowerShell 5.1 reads a file without it in
/// the ANSI code page, which breaks Czech characters in `Get-Content`.
const BOM: &[u8] = b"\xEF\xBB\xBF";

pub fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into())).join("AIObservatory")
}

pub fn to_file() {
    TO_FILE.store(true, Ordering::Relaxed);
}

pub fn write(msg: &str) {
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let line = format!("{ts} {msg}\n");
    #[cfg(test)]
    if let Ok(mut c) = CAPTURED.lock() {
        c.push_str(&line);
    }
    if !TO_FILE.load(Ordering::Relaxed) {
        eprint!("{line}");
        return;
    }
    let _g = LOCK.lock();
    let dir = data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let _ = append(&dir.join("agent.log"), &line, MAX_LOG);
}

/// Append a line; a new file (also after rotation) starts with a BOM. An
/// existing log is appended to as it is, without rewriting it.
fn append(path: &Path, line: &str, max: u64) -> std::io::Result<()> {
    if std::fs::metadata(path).map(|m| m.len() > max).unwrap_or(false) {
        let mut old = path.as_os_str().to_owned();
        old.push(".old");
        let _ = std::fs::rename(path, PathBuf::from(old));
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    if f.metadata()?.len() == 0 {
        f.write_all(BOM)?;
    }
    f.write_all(line.as_bytes())
}

#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { $crate::log::write(&format!($($t)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ao-test-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("agent.log")
    }

    #[test]
    fn bom_only_in_new_or_rotated_log() {
        let p = tmp("new");
        append(&p, "1 služba spuštěna\n", MAX_LOG).unwrap();
        append(&p, "2 report odeslán\n", MAX_LOG).unwrap();
        let bytes = std::fs::read(&p).unwrap();
        assert!(bytes.starts_with(BOM));
        assert_eq!(bytes.windows(3).filter(|w| *w == BOM).count(), 1);
        assert_eq!(std::str::from_utf8(&bytes[3..]).unwrap(), "1 služba spuštěna\n2 report odeslán\n");
        // An existing log without a BOM is kept as it is.
        let p = tmp("old");
        std::fs::write(&p, "1 starý záznam\n").unwrap();
        append(&p, "2 nový\n", MAX_LOG).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "1 starý záznam\n2 nový\n");
        // A rotated log starts again with a BOM.
        let p = tmp("rotate");
        std::fs::write(&p, "x".repeat(64)).unwrap();
        append(&p, "po rotaci\n", 32).unwrap();
        let old = std::fs::read_to_string(p.with_file_name("agent.log.old")).unwrap();
        assert_eq!(old.len(), 64, "rotated content kept");
        let bytes = std::fs::read(&p).unwrap();
        assert!(bytes.starts_with(BOM));
        assert_eq!(std::str::from_utf8(&bytes[3..]).unwrap(), "po rotaci\n");
    }
}
