//! Standalone SQLite snapshots. Never run startup migrations on the source.
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use chrono::{NaiveDateTime, Utc};
use rusqlite::{
    backup::{Backup, StepResult},
    Connection, OpenFlags,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const STAMP: &str = "%Y%m%dT%H%M%S%9fZ";

fn reserve(path: &Path) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create_new(true).open(path)?;
    Ok(())
}

#[cfg(windows)]
fn restrict_acl(path: &Path) -> Result<()> {
    // Drop inherited permissions before writing any data.
    use std::process::Command;
    let system = PathBuf::from(std::env::var_os("SystemRoot").ok_or("Chybí SystemRoot.")?).join("System32");
    let user = Command::new(system.join("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    let sid = String::from_utf8_lossy(&user.stdout);
    let sid = sid.trim().rsplit(',').next().unwrap_or("").trim_matches('"');
    if !user.status.success()
        || !sid.starts_with("S-1-")
        || !sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err("Nelze zjistit SID účtu služby.".into());
    }
    let acl = Command::new(system.join("icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F"), "/q"])
        .output()?;
    if !acl.status.success() {
        return Err("Nelze omezit práva souboru zálohy.".into());
    }
    Ok(())
}

fn snapshot(source: &Connection, path: &Path) -> Result<()> {
    #[cfg(windows)]
    restrict_acl(path)?;
    let mut dest = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    crate::db::register_order(&dest)?;
    if !matches!(Backup::new(source, &mut dest)?.step(-1)?, StepResult::Done) {
        return Err("Databáze je zaneprázdněna, zkuste zálohu znovu.".into());
    }
    let check: String = dest.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(format!("Kontrola zálohy selhala: {check}").into());
    }
    dest.close().map_err(|(_, e)| e)?;
    Ok(())
}

pub fn create(db: &Path, target: Option<&Path>) -> Result<PathBuf> {
    if target.is_some_and(|path| path.file_name().is_none()) {
        return Err("Uveďte cílový soubor zálohy.".into());
    }
    let mut source = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    // Pin both the schema number and all committed WAL pages to one snapshot.
    let tx = source.transaction()?;
    let version: u32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let path = match target {
        Some(path) => path.to_owned(),
        None => {
            let name = db
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("Chybí název databáze.")?;
            db.with_file_name(format!("{name}.{version}.{}.bak", Utc::now().format(STAMP)))
        }
    };
    // Publish only a verified file, atomically and without overwriting an
    // existing backup or following a symlink at the destination.
    let temp = path.with_file_name(format!(
        ".ao-backup-{}-{}.tmp",
        std::process::id(),
        Utc::now().format(STAMP)
    ));
    reserve(&temp)?;
    let result = snapshot(&tx, &temp).and_then(|_| Ok(fs::hard_link(&temp, &path)?));
    fs::remove_file(&temp)?;
    result?;
    drop(tx);
    if target.is_none() {
        rotate(db, &path)?;
    }
    Ok(path)
}

fn rotate(db: &Path, newest: &Path) -> Result<()> {
    let prefix = format!("{}.", db.file_name().unwrap().to_string_lossy());
    let mut previous = Vec::new();
    for entry in fs::read_dir(
        db.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )? {
        let entry = entry?;
        let name = entry.file_name();
        if name == newest.file_name().unwrap() || !entry.file_type()?.is_file() {
            continue;
        }
        let Some((version, date)) = name
            .to_str()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.strip_suffix(".bak"))
            .and_then(|s| s.split_once('.'))
        else {
            continue;
        };
        if version.parse::<u32>().is_ok()
            && date.len() == 25
            && NaiveDateTime::parse_from_str(date, STAMP).is_ok()
        {
            previous.push((date.to_owned(), entry.path()));
        }
    }
    previous.sort_unstable();
    for (_, path) in previous.into_iter().rev().skip(2) {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, test_support};

    fn directory(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ao-{name}-{}-{}",
            std::process::id(),
            Utc::now().format(STAMP)
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn restore_committed_wal_snapshot_while_writer_is_active() {
        let dir = directory("restore");
        let db = dir.join("ao.db");
        let target = dir.join("snímek '01'.bak");
        let mut writer = db::open(db.to_str().unwrap()).unwrap();
        writer
            .execute_batch("PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        let report = proto::Report {
            hostname: "LAB01".into(),
            ..Default::default()
        };
        db::ingest(&mut writer, &report, "127.0.0.1", crate::now()).unwrap();
        let pending = writer.transaction().unwrap();
        pending
            .execute(
                "INSERT INTO hosts(hostname,first_seen,last_seen) VALUES ('PENDING',1,2)",
                [],
            )
            .unwrap();
        create(&db, Some(&target)).unwrap();
        pending.commit().unwrap();
        assert!(create(&db, Some(&target)).is_err());
        drop(writer);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let restored = dir.join("restored.db");
        fs::copy(&target, &restored).unwrap();
        let state = test_support::state(&dir, restored.to_str().unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (stop, signal) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(crate::serve(state, listener, None, None, async {
            signal.await.unwrap()
        }));
        tokio::task::spawn_blocking(move || {
            let client = test_support::http_client();
            let html = client
                .get(&format!("{base}/hosts"))
                .call()
                .unwrap()
                .into_string()
                .unwrap();
            assert!(html.contains("/host/LAB01") && !html.contains("PENDING"));
        })
        .await
        .unwrap();
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn update_uses_source_version_and_rotates_only_automatic_backups_by_date() {
        let dir = directory("rotate");
        let db = dir.join("custom.db");
        assert!(create(&db, None).is_err() && !db.exists());
        Connection::open(&db)
            .unwrap()
            .execute_batch("CREATE TABLE legacy(id); PRAGMA user_version=7")
            .unwrap();
        let keep = [
            "manual.bak",
            "custom.db.9.other.bak",
            "other.db.1.20240101T000000000000000Z.bak",
            "custom.db.2.20240103T000000000000000Z.bak",
            "custom.db.1.20240102T000000000000000Z.bak",
        ];
        let oldest = dir.join("custom.db.99.20240101T000000000000000Z.bak");
        for path in keep.map(|name| dir.join(name)).iter().chain([&oldest]) {
            fs::write(path, b"fixture").unwrap();
        }
        let backup = create(&db, None).unwrap();
        assert!(backup
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("custom.db.7."));
        assert!(!oldest.exists() && keep.iter().all(|name| dir.join(name).exists()));
        for path in [db, backup] {
            let c = Connection::open(path).unwrap();
            assert_eq!(
                c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                7
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
