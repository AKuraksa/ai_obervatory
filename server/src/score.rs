//! Server-side command scoring. Keep the original evidence intact for exports.
use rusqlite::{params, Result, Transaction};

pub const WEIGHTS: &[(&str, i64)] = &[
    ("agent-shell", 0),
    ("shell", 0),
    ("mentions", 1),
    ("system-info", 2),
    ("network-probe", 3),
    ("download", 4),
    ("agent-encoded", 4),
    ("ssh", 5),
    ("privilege", 6),
    ("destructive", 6),
    ("network-scan", 7),
    ("encoded-exec", 7),
    ("ad-recon", 8),
    ("remote-exec", 8),
    ("dangerous-mode", 8),
    ("security-tamper", 9),
    ("credentials", 10),
];

pub fn band(score: i64) -> (&'static str, &'static str) {
    match score {
        ..=2 => ("info", "informativní"),
        3..=4 => ("low", "nízké"),
        5..=6 => ("medium", "střední"),
        7..=8 => ("high", "vysoké"),
        _ => ("critical", "kritické"),
    }
}

// Older agents flagged the wrapper itself as encoded execution. Replace only
// that signal, keeping independent evidence (e.g. credentials or download).
pub fn legacy_tag(tags: &str, cmd: &str, chain: &str) -> Option<&'static str> {
    if tags
        .split(',')
        .any(|t| matches!(t.trim(), "agent-shell" | "agent-encoded" | "mentions"))
    {
        return None;
    }
    let cmd = cmd.to_ascii_lowercase();
    if let Some((before, _)) = cmd.split_once("invoke-expression -command $__claudecodescript") {
        if before.contains("$__claudecodescript") {
            return Some("agent-shell");
        }
    }
    let mut names = chain.rsplit('>').map(str::trim);
    if names.next()?.eq_ignore_ascii_case("powershell.exe")
        && names.next()?.eq_ignore_ascii_case("claude.exe")
        && cmd
            .split_ascii_whitespace()
            .zip(cmd.split_ascii_whitespace().skip(1))
            .any(|(arg, value)| arg == "-encodedcommand" && value.trim_matches('"') == "***")
    {
        return Some("agent-encoded");
    }
    None
}

pub struct Rating {
    pub score: i64,
    // Only fixed catalog strings are safe to include in a notification.
    pub label: &'static str,
}

pub fn rate(tags: &str, severity: i64, cmd: &str, chain: &str) -> Rating {
    let legacy = legacy_tag(tags, cmd, chain);
    let tags: Vec<_> = tags.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    let has = |tag: &str| tags.contains(&tag);
    let fallback = ("neurčeno", [0, 2, 4, 7][severity.clamp(0, 3) as usize]);
    let (label, base) = tags
        .iter()
        .copied()
        .filter(|t| !matches!(*t, "elevated" | "in-dangerous-mode") && !(*t == "encoded-exec" && legacy.is_some()))
        .chain(legacy)
        .map(|tag| WEIGHTS.iter().copied().find(|&(key, _)| key == tag).unwrap_or(fallback))
        .max_by_key(|&(_, weight)| weight)
        .unwrap_or(if tags.is_empty() { fallback } else { ("bez štítku", 0) });
    let encoded =
        legacy == Some("agent-encoded") || has("agent-encoded") || (legacy.is_none() && has("encoded-exec"));
    let combo = (has("download") && (encoded || has("credentials")))
        || (has("remote-exec") && (has("network-scan") || has("ad-recon")));
    let score = base + 2 * i64::from(combo) + i64::from(has("elevated")) + i64::from(has("in-dangerous-mode"));
    Rating {
        score: score.min(10),
        label,
    }
}

pub fn backfill(tx: &Transaction) -> Result<()> {
    // Bound memory independently of history size. Read by immutable primary key.
    let mut read = tx.prepare("SELECT id,tags,severity,cmdline,chain FROM activity ORDER BY id")?;
    let mut write = tx.prepare("UPDATE activity SET score=?1 WHERE id=?2")?;
    let mut rows = read.query([])?;
    while let Some(row) = rows.next()? {
        let text = |i: usize| row.get::<_, String>(i);
        let rating = rate(&text(1)?, row.get(2)?, &text(3)?, &text(4)?);
        write.execute(params![rating.score, row.get::<_, i64>(0)?])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, test_support};

    const SCRIPT: &str =
        "powershell -Command \"$__claudeCodeScript = 'demo'; Invoke-Expression -Command $__claudeCodeScript\"";
    const ENCODED: &str = "powershell.exe -NoProfile -EncodedCommand ***";
    const CHAIN: &str = "claude.exe > powershell.exe";

    #[test]
    fn weights_modifiers_combinations_and_fallback() {
        for &(tag, weight) in WEIGHTS {
            assert_eq!(rate(tag, 3, "", "").score, weight, "{tag}");
        }
        for (tags, expected) in [
            ("shell, mentions", 1),
            ("agent-shell, elevated", 1),
            ("agent-encoded, download", 6),
            ("download, encoded-exec", 9),
            ("remote-exec, network-scan", 10),
            ("ad-recon, remote-exec", 10),
            ("credentials, download", 10),
            ("network-scan, ad-recon", 8),
            ("agent-encoded, download, elevated, in-dangerous-mode, elevated", 8),
            ("in-dangerous-mode, elevated", 2),
            ("encoded-exec, elevated, in-dangerous-mode", 9),
            ("credentials, elevated, in-dangerous-mode", 10),
        ] {
            assert_eq!(rate(tags, 0, "", "").score, expected, "{tags}");
        }
        for (rank, score) in [0, 2, 4, 7].into_iter().enumerate() {
            assert_eq!(rate("shell, unknown", rank as i64, "", "").score, score);
        }
        assert_eq!(rate("", 0, "", "").score, 0);
    }

    #[test]
    fn only_recognized_legacy_wrappers_replace_encoded_execution() {
        let old = |cmd, chain| rate("encoded-exec, shell", 3, cmd, chain).score;
        assert_eq!(old(SCRIPT, ""), 0);
        assert_eq!(old("Invoke-Expression -Command $__claudeCodeScript", CHAIN), 7);
        assert_eq!(old("$__claudeCodeScript = 'demo'", CHAIN), 7);
        assert_eq!(old(ENCODED, "CLAUDE.EXE > PowerShell.exe"), 4);
        for other in [
            "otherclaude.exe > powershell.exe",
            "claude.exe > cmd.exe > powershell.exe",
            "claude.exe > powershell.exe > child.exe",
            "",
        ] {
            assert_eq!(old(ENCODED, other), 7);
        }
        assert_eq!(old("powershell -EncodedCommand ***extra", CHAIN), 7);
        assert_eq!(rate("encoded-exec, credentials", 3, SCRIPT, CHAIN).score, 10);
        assert_eq!(rate("encoded-exec, download", 3, ENCODED, CHAIN).score, 6);
        assert_eq!(rate("mentions", 3, SCRIPT, CHAIN).score, 1);
    }

    #[test]
    fn schema_24_history_and_new_reports_use_the_same_scoring() {
        let mut c = test_support::schema(24);
        for (cmd, chain, tags) in [
            (SCRIPT, CHAIN, "encoded-exec, shell"),
            (ENCODED, CHAIN, "encoded-exec"),
            ("demo", "", "unknown"),
            ("test", "", "security-tamper, elevated"),
        ] {
            c.execute(
                "INSERT INTO activity(hostname,ts,agent,process,cmdline,chain,tags,severity,count)
                VALUES ('LAB',1,'demo','sample',?1,?2,?3,3,4)",
                [cmd, chain, tags],
            )
            .unwrap();
        }
        db::migrate(&mut c).unwrap();
        let report = serde_json::from_value(serde_json::json!({"hostname":"lab","activity":[
            {"cmdline":SCRIPT,"chain":CHAIN,"tags":["encoded-exec","shell"],"severity":"high","count":4},
            {"cmdline":ENCODED,"chain":CHAIN,"tags":["encoded-exec"],"severity":"high","count":4}
        ]}))
        .unwrap();
        db::ingest(&mut c, &report, "127.0.0.1", 100).unwrap();
        db::migrate(&mut c).unwrap();
        let scores: String = c
            .query_row(
                "SELECT group_concat(score,',' ORDER BY id) FROM activity WHERE severity=3 AND count=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(scores, "0,4,7,10,0,4");
        assert_eq!(
            c.query_row("SELECT tags FROM activity WHERE id=1", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "encoded-exec, shell"
        );
        assert_eq!(
            c.query_row("SELECT COUNT(*) FROM webhook_queue", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
