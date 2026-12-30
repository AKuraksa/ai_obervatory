use std::fs;
use std::process::{Command, Output};

const DB: &str = "testovací data.db";

fn run_backup(args: &[&str], source: Option<&[u8]>) -> Output {
    let dir = std::env::temp_dir().join(format!(
        "ao-{}-{}-{}-{}",
        args[0],
        if source.is_some() { "invalid" } else { "missing" },
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    if let Some(data) = source {
        fs::write(dir.join(DB), data).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_ao-server"))
        .current_dir(&dir)
        .env("AO_DB", DB)
        .args(args)
        .output()
        .unwrap();
    if let Some(data) = source {
        assert_eq!(fs::read(dir.join(DB)).unwrap(), data);
        fs::remove_file(dir.join(DB)).unwrap();
    }
    // Neither the missing database nor any backup or temporary file may remain.
    fs::remove_dir(dir).unwrap();
    output
}

#[test]
fn update_skips_missing_database() {
    let output = run_backup(&["backup-before-update"], None);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim_end(),
        format!("Databáze {DB} zatím neexistuje, záloha se přeskakuje.")
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn manual_backup_reports_missing_database() {
    let output = run_backup(&["backup", "copy.bak"], None);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim_end(),
        format!("Zálohování selhalo: Databáze {DB} neexistuje.")
    );
}

#[test]
fn update_fails_on_invalid_database() {
    let output = run_backup(&["backup-before-update"], Some(b"not a SQLite database"));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.starts_with("Zálohování selhalo:".as_bytes()));
}
