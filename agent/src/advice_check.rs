//! Every finding code and tag the agent can produce must have an entry in
//! `proto::advice`, so the dashboard can explain it. Finding codes are read
//! from the agent's own sources: any `ctx.finding(..)` call and any
//! `code: "..."` field outside test modules. A new code without a text, or a
//! code that is not a string literal (and so cannot be checked), fails here.

use std::collections::BTreeSet;

use proto::advice;

use crate::rules;

/// Agent sources without their test modules.
fn sources() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") && path.file_name().is_some_and(|n| n != "advice_check.rs") {
            let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            out.push((path.file_name().unwrap().to_string_lossy().into_owned(), strip_test_modules(&text)));
        }
    }
    assert!(out.iter().any(|(n, _)| n == "configs.rs"), "sources not found in {}", dir.display());
    out
}

/// Cut the file at its first inline test module (`#[cfg(test)]` + `mod x {`);
/// test modules sit at the end of each file. Test-only items such as
/// `#[cfg(test)] mod advice_check;` or a single function are kept.
fn strip_test_modules(text: &str) -> String {
    let mut from = 0;
    while let Some(pos) = text[from..].find("#[cfg(test)]\nmod ") {
        let at = from + pos;
        let line_end = text[at + "#[cfg(test)]\n".len()..].find('\n').map_or(text.len(), |e| at + "#[cfg(test)]\n".len() + e);
        if text[..line_end].trim_end().ends_with('{') {
            return text[..at].to_string();
        }
        from = line_end;
    }
    text.to_string()
}

/// The string literal at the start of `s` (after whitespace), if any.
fn literal(s: &str) -> Option<String> {
    let s = s.trim_start().strip_prefix('"')?;
    Some(s[..s.find('"')?].to_string())
}

/// Top-level arguments of a call whose text starts right after `(`.
fn call_args(s: &str) -> Vec<&str> {
    let (mut depth, mut start, mut in_str, mut args) = (0i32, 0usize, false, Vec::new());
    let mut prev = ' ';
    for (i, c) in s.char_indices() {
        if in_str {
            if c == '"' && prev != '\\' {
                in_str = false;
            }
        } else {
            match c {
                '"' => in_str = true,
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' if depth == 0 => {
                    args.push(&s[start..i]);
                    return args;
                }
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => {
                    args.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        prev = c;
    }
    args
}

/// Finding codes the agent can emit, and problems that prevent checking them.
fn finding_codes() -> (BTreeSet<String>, Vec<String>) {
    let (mut codes, mut problems) = (BTreeSet::new(), Vec::new());
    for (file, text) in sources() {
        for (pos, _) in text.match_indices(".finding(") {
            let args = call_args(&text[pos + ".finding(".len()..]);
            match args.get(2).and_then(|a| literal(a)) {
                Some(code) => {
                    codes.insert(code);
                }
                None => problems.push(format!("{file}: finding code is not a string literal: {:?}", args.get(2))),
            }
        }
        for (pos, _) in text.match_indices("code: ") {
            if text[..pos].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                continue; // e.g. `exit_code: `
            }
            let rest = &text[pos + "code: ".len()..];
            match literal(rest) {
                Some(code) => {
                    codes.insert(code);
                }
                // The helper in configs.rs that every `ctx.finding` call goes through,
                // and its parameter declaration.
                None if rest.starts_with("code.into()") || rest.starts_with("&str") => {}
                None => problems.push(format!("{file}: finding code is not a string literal: {:?}", &rest[..rest.len().min(40)])),
            }
        }
    }
    (codes, problems)
}

/// Tags written as literals into an activity (`tags: vec!["..."]`) outside the rule table.
fn literal_activity_tags() -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    for (_, text) in sources() {
        for (pos, _) in text.match_indices("tags: vec![") {
            for arg in call_args(&text[pos + "tags: vec![".len()..]) {
                if let Some(t) = literal(arg) {
                    tags.insert(t);
                }
            }
        }
    }
    tags
}

/// Literal tags `tag_mcp` pushes on top of the MCP rule table.
fn literal_mcp_tags() -> BTreeSet<String> {
    let text = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join("rules.rs")).unwrap().replace("\r\n", "\n");
    let body = text.split("pub fn tag_mcp").nth(1).unwrap_or("").split("\n}\n").next().unwrap_or("").to_string();
    body.match_indices("tags.push(").filter_map(|(pos, _)| literal(&body[pos + "tags.push(".len()..])).collect()
}

#[test]
fn finding_codes_and_advice_match_both_ways() {
    let (codes, problems) = finding_codes();
    assert!(problems.is_empty(), "{problems:#?}");
    // Sanity: the scan really sees the agent's codes.
    for known in ["claude.bypass-permissions", "codex.yolo", "mcp.risky-server", "claude.managed-policy", "ollama.lan-exposed"] {
        assert!(codes.contains(known), "scan missed {known}: {codes:?}");
    }
    let missing: Vec<&String> = codes.iter().filter(|c| advice::finding(c).is_none()).collect();
    assert!(missing.is_empty(), "finding codes without text in proto::advice::FINDINGS: {missing:?}");
    // Stale texts are harmless but confusing; keep the catalog in step with the agent.
    // Codes the server derives from facts in the report have texts but no agent source.
    let stale: Vec<&str> =
        advice::FINDINGS.iter().map(|a| a.key).filter(|k| !codes.contains(*k) && !advice::SERVER_FINDINGS.contains(k)).collect();
    assert!(stale.is_empty(), "texts for codes the agent no longer produces: {stale:?}");
    for code in advice::SERVER_FINDINGS {
        assert!(advice::finding(code).is_some(), "server finding {code} without text");
        assert!(!codes.contains(*code), "{code} is the server's to create (its severity follows server policy), not the agent's");
    }
}

#[test]
fn every_command_and_mcp_tag_has_advice() {
    let mut tags: BTreeSet<String> = rules::command_rule_tags().into_iter().map(str::to_string).collect();
    tags.extend(literal_activity_tags());
    tags.insert(crate::admin::ELEVATED_TAG.to_string());
    assert!(tags.contains("dangerous-mode") && tags.contains("network-scan"), "{tags:?}");
    let missing: Vec<&String> = tags.iter().filter(|t| advice::command_tag(t).is_none()).collect();
    assert!(missing.is_empty(), "command tags without text in proto::advice::COMMAND_TAGS: {missing:?}");
    let mut tags: BTreeSet<String> = rules::mcp_rule_tags().into_iter().map(str::to_string).collect();
    tags.extend(literal_mcp_tags());
    assert!(tags.contains("filesystem-broad") && tags.contains("remote-endpoint"), "{tags:?}");
    let missing: Vec<&String> = tags.iter().filter(|t| advice::mcp_tag(t).is_none()).collect();
    assert!(missing.is_empty(), "MCP tags without text in proto::advice::MCP_TAGS: {missing:?}");
}

#[test]
fn scanner_cuts_test_modules_and_rejects_non_literal_codes() {
    let src = "a\n#[cfg(test)]\nmod advice_check;\nb\n#[cfg(test)]\nfn helper() {}\nc\n#[cfg(test)]\nmod tests {\n code: \"x.y\"\n}\n";
    let kept = strip_test_modules(src);
    assert!(kept.contains("b\n") && kept.contains("c\n") && !kept.contains("x.y"), "{kept}");
    let args = call_args(r#"editor, Severity::High, "editor.x", "t, with comma", format!("{a}", b), &p);"#);
    assert_eq!(args.len(), 6);
    assert_eq!(literal(args[2]).as_deref(), Some("editor.x"));
    assert_eq!(literal(" some_var"), None);
}
