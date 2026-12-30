//! Tagging rules for commands launched by AI agents and for MCP servers.

use proto::Severity;

struct Rule {
    tag: &'static str,
    severity: Severity,
    /// Lowercase needles. A needle matches only at a word start, so "ping"
    /// matches "ping.exe" and "\ping " but not "mapping".
    needles: &'static [&'static str],
}

static COMMAND_RULES: &[Rule] = &[
    Rule {
        tag: "network-scan",
        severity: Severity::High,
        needles: &[
            "nmap", "masscan", "zmap", "rustscan", "angryip", "ipscan", "advanced_ip_scanner", "netscan",
            "test-netconnection", "tnc ", "portqry", "get-netneighbor", "arp -a", "arp.exe", "nbtstat",
            "net view", "net.exe view", "netdiscover", "fping", "1..254", "for /l", "test-connection -computername",
            "invoke-portscan", "nc -z", "ncat", "netcat",
        ],
    },
    Rule {
        tag: "ad-recon",
        severity: Severity::High,
        needles: &[
            "get-aduser", "get-adcomputer", "get-adgroup", "get-addomain", "dsquery", "nltest", "net user /domain",
            "net.exe user /domain", "net group", "net.exe group", "ldapsearch", "adfind", "sharphound", "bloodhound",
            "powerview", "get-netdomain", "setspn", "klist",
        ],
    },
    Rule {
        tag: "remote-exec",
        severity: Severity::High,
        needles: &[
            "psexec", "paexec", "enter-pssession", "new-pssession", "invoke-command", "winrs", "wmic /node",
            "invoke-wmimethod", "invoke-cimmethod -computername", "mstsc", "evil-winrm", "crackmapexec", "netexec",
        ],
    },
    Rule {
        tag: "credentials",
        severity: Severity::High,
        needles: &[
            "mimikatz", "sekurlsa", "lsass", "cmdkey", "vaultcmd", "reg save", "reg.exe save", "procdump", "lazagne",
            "convertfrom-securestring", "get-storedcredential", "credentialmanager", "\\microsoft\\credentials",
            "login data", "\\.ssh\\id_",
        ],
    },
    Rule {
        tag: "security-tamper",
        severity: Severity::High,
        needles: &[
            "set-mppreference", "add-mppreference", "disableantispyware", "disablerealtimemonitoring", "netsh advfirewall",
            "netsh firewall", "set-netfirewallprofile", "bcdedit", "vssadmin", "wevtutil cl", "clear-eventlog",
            "auditpol", "set-executionpolicy unrestricted", "set-executionpolicy bypass",
        ],
    },
    Rule {
        tag: "encoded-exec",
        severity: Severity::High,
        needles: &["-encodedcommand", "-enc ", "-ec ", "frombase64string", "iex ", "iex(", "invoke-expression", "downloadstring"],
    },
    Rule {
        tag: "ssh",
        severity: Severity::Medium,
        needles: &["ssh ", "ssh.exe", "plink", "scp ", "scp.exe", "pscp", "sftp"],
    },
    Rule {
        tag: "network-probe",
        severity: Severity::Medium,
        needles: &["ping", "tracert", "pathping", "nslookup", "resolve-dnsname", "test-connection", "telnet"],
    },
    Rule {
        tag: "privilege",
        severity: Severity::Medium,
        needles: &[
            "runas", "-verb runas", "net localgroup administrators", "net.exe localgroup", "add-localgroupmember",
            "takeown", "icacls", "new-localuser", "net user ",
        ],
    },
    Rule {
        tag: "download",
        severity: Severity::Medium,
        needles: &[
            "invoke-webrequest", "iwr ", "invoke-restmethod", "irm ", "curl", "wget", "start-bitstransfer",
            "certutil -urlcache", "certutil.exe -urlcache", "bitsadmin", "downloadfile",
        ],
    },
    Rule {
        tag: "destructive",
        severity: Severity::Medium,
        needles: &[
            "remove-item -recurse", "rm -rf", "rm -fr", "rmdir /s", "rd /s", "del /s", "del /f", "format c:",
            "diskpart", "cipher /w", "clear-disk", "remove-partition",
        ],
    },
    Rule {
        tag: "system-info",
        severity: Severity::Low,
        needles: &[
            "systeminfo", "whoami", "ipconfig", "get-computerinfo", "netstat", "get-nettcpconnection", "route print",
            "get-netipaddress", "get-wmiobject", "get-ciminstance", "tasklist", "get-localuser",
        ],
    },
    Rule {
        tag: "shell",
        severity: Severity::Info,
        needles: &["powershell", "pwsh", "cmd.exe", "bash.exe", "wsl.exe", "sh.exe"],
    },
];

/// Claude Code's own shell launcher (see `is_claude_shell_wrapper`).
pub const AGENT_SHELL: &str = "agent-shell";
/// `-EncodedCommand` started directly by the AI agent process.
pub const AGENT_ENCODED: &str = "agent-encoded";
/// A text search tool whose pattern names a risky command.
pub const MENTIONS: &str = "mentions";
/// The command descends from an agent started with a dangerous flag.
pub const IN_DANGEROUS_MODE: &str = "in-dangerous-mode";
const ENCODED_EXEC: &str = "encoded-exec";

/// Tags a text search tool only mentions in its pattern; see `tag_spawned`.
const MENTION_ONLY: &[&str] = &["network-scan", "ad-recon", "remote-exec", "credentials", "security-tamper", ENCODED_EXEC];

/// Catalog ids of Claude Code (CLI and IDE extension), whose shells the launcher wraps.
const CLAUDE_CODE: &[&str] = &["claude-code", "ext-claude-code"];

/// Every tag `tag_spawned` and the watcher can produce (for the advice coverage test).
#[cfg(test)]
pub fn command_rule_tags() -> Vec<&'static str> {
    let mut tags: Vec<&str> = COMMAND_RULES.iter().map(|r| r.tag).collect();
    tags.extend([AGENT_SHELL, AGENT_ENCODED, MENTIONS, IN_DANGEROUS_MODE]);
    tags
}

fn tag_severity(tag: &str) -> Severity {
    match tag {
        AGENT_ENCODED => Severity::Medium,
        MENTIONS => Severity::Low,
        _ => COMMAND_RULES.iter().find(|r| r.tag == tag).map_or(Severity::Info, |r| r.severity),
    }
}

/// Flags that switch an agent into "do anything without asking" mode.
static DANGEROUS_FLAGS: &[(&str, &str)] = &[
    ("--dangerously-skip-permissions", "Claude Code spuštěn bez potvrzování"),
    ("--permission-mode bypasspermissions", "Claude Code spuštěn bez potvrzování"),
    ("--dangerously-bypass-approvals-and-sandbox", "Codex spuštěn bez sandboxu a potvrzování"),
    ("--yolo", "Agent spuštěn v režimu YOLO"),
    ("--approval-mode yolo", "Agent spuštěn v režimu YOLO"),
    ("--sandbox danger-full-access", "Codex spuštěn s plným přístupem"),
    ("--full-auto", "Codex spuštěn v plně automatickém režimu"),
    ("--allow-all-tools", "Copilot CLI spuštěn se všemi nástroji"),
    // Copilot CLI: tools, paths and URLs (docs.github.com, read 2026-12-28).
    ("--allow-all", "Copilot CLI spuštěn se všemi oprávněními"),
    // Kiro CLI (kiro.dev/docs/permissions, read 2026-12-28).
    ("--trust-all-tools", "Kiro CLI spuštěn s důvěrou ke všem nástrojům"),
    // Warp agent CLI and Cline CLI; `--auto-approve false` is handled below.
    ("--auto-approve", "Agent spuštěn s automatickým schvalováním"),
];

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// True if `needle` occurs in `hay` at a position not preceded by a word character.
pub fn contains_word(hay: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = hay[start..].find(needle) {
        let abs = start + pos;
        let before_ok = hay[..abs].chars().next_back().map_or(true, |c| !is_word_char(c));
        if before_ok {
            return true;
        }
        start = abs + needle.len().max(1);
        if start >= hay.len() {
            break;
        }
    }
    false
}

/// Tags of the command rules whose needles occur in `text`, in rule order.
fn rule_tags(text: &str) -> Vec<String> {
    let hay = text.to_lowercase();
    COMMAND_RULES.iter().filter(|r| r.needles.iter().any(|n| contains_word(&hay, n))).map(|r| r.tag.to_string()).collect()
}

fn max_severity(tags: &[String]) -> Severity {
    tags.iter().map(|t| tag_severity(t)).max().unwrap_or(Severity::Info)
}

/// Tags and the highest severity of a command line by the rule table alone.
#[cfg(test)]
pub fn tag_command(process: &str, cmdline: &str) -> (Vec<String>, Severity) {
    let tags = rule_tags(&format!("{process} {cmdline}"));
    let sev = max_severity(&tags);
    (tags, sev)
}

/// Where a spawned process sits under its AI agent.
pub struct Origin<'a> {
    /// Catalog id of the nearest watched AI tool above the process.
    pub agent: &'a str,
    /// The AI tool process is the direct parent.
    pub parent_is_agent: bool,
}

/// Tags and the highest severity for a process spawned under an AI agent.
///
/// On top of the rule table:
/// - Claude Code's shell launcher, and nothing else in the command, is `agent-shell` (info).
/// - A PowerShell `-EncodedCommand` is decoded here and its text goes through
///   the rule table. The text stays in this function: it is not returned,
///   logged or stored, and the reported command line keeps `***`
///   (`redact_cmdline`). Started directly by the agent it is `agent-encoded`,
///   otherwise, and whenever it cannot be decoded, `encoded-exec`.
/// - A text search tool (grep, rg, findstr, git grep, git log -S/-G) only
///   mentions what it searches for: the high-risk tags become `mentions`.
pub fn tag_spawned(process: &str, cmdline: &str, origin: &Origin) -> (Vec<String>, Severity) {
    let exe = exe_name(process);
    if CLAUDE_CODE.contains(&origin.agent) && matches!(exe.as_str(), "cmd" | "powershell" | "pwsh") && is_claude_shell_wrapper(cmdline) {
        return (vec![AGENT_SHELL.into()], Severity::Info);
    }
    let mut tags = match encoded_argument(&exe, cmdline) {
        Some((outer, payload)) => {
            let mut tags = rule_tags(&format!("{process} {outer}"));
            let decoded = decode_powershell(payload).map(|text| rule_tags(&text));
            let marker = if decoded.is_some() && origin.parent_is_agent { AGENT_ENCODED } else { ENCODED_EXEC };
            tags.extend(decoded.unwrap_or_default());
            tags.push(marker.into());
            tags
        }
        None => rule_tags(&format!("{process} {cmdline}")),
    };
    if is_text_search(&exe, cmdline) {
        let before = tags.len();
        tags.retain(|t| !MENTION_ONLY.contains(&t.as_str()));
        if tags.len() < before {
            tags.push(MENTIONS.into());
        }
    }
    let mut seen = std::collections::HashSet::new();
    tags.retain(|t| seen.insert(t.clone()));
    let sev = max_severity(&tags);
    (tags, sev)
}

/// Lowercase file name of an executable without `.exe`, quotes and path.
fn exe_name(path: &str) -> String {
    let name = path.trim_matches(['"', '\'']).rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase();
    name.strip_suffix(".exe").map(str::to_string).unwrap_or(name)
}

fn is_powershell(token: &str) -> bool {
    matches!(exe_name(token).as_str(), "powershell" | "pwsh")
}

/// A PowerShell parameter name (`-x` or `/x`) without its prefix, lowercase.
fn ps_param(token: &str) -> Option<String> {
    let t = token.trim_matches(['"', '\'']);
    let name = t.strip_prefix('-').or_else(|| t.strip_prefix('/'))?;
    (!name.is_empty()).then(|| name.to_lowercase())
}

/// `-EncodedCommand` and the abbreviations PowerShell accepts (`-e`, `-enc`, `-ec`).
fn is_encoded_flag(token: &str) -> bool {
    ps_param(token).is_some_and(|p| p == "ec" || "encodedcommand".starts_with(&p))
}

/// `-Command` or `-File`: what follows belongs to the script, not to powershell.exe.
fn ends_ps_params(token: &str) -> bool {
    ps_param(token).is_some_and(|p| "command".starts_with(&p) || "file".starts_with(&p))
}

/// The base64 argument of `-EncodedCommand` and the command line without the
/// flag and its argument. Only parameters of a PowerShell executable count:
/// `grep -e x` is not an encoded command.
fn encoded_argument<'a>(exe: &str, cmdline: &'a str) -> Option<(String, &'a str)> {
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let mut in_ps = exe == "powershell" || exe == "pwsh";
    for (i, t) in tokens.iter().enumerate() {
        if is_powershell(t) {
            in_ps = true;
        } else if in_ps && is_encoded_flag(t) {
            let payload = tokens.get(i + 1)?.trim_matches(['"', '\'']);
            let outer: Vec<&str> = tokens.iter().enumerate().filter(|(j, _)| *j != i && *j != i + 1).map(|(_, t)| *t).collect();
            return Some((outer.join(" "), payload));
        } else if in_ps && ends_ps_params(t) {
            in_ps = false;
        }
    }
    None
}

/// Largest `-EncodedCommand` argument decoded; Windows command lines end at 32 767 characters.
const MAX_ENCODED: usize = 32 * 1024;

/// The script of `-EncodedCommand`: base64 of UTF-16LE text.
fn decode_powershell(payload: &str) -> Option<String> {
    let bytes = decode_base64(payload)?;
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16(&units).ok()
}

/// Standard base64, padding optional.
fn decode_base64(s: &str) -> Option<Vec<u8>> {
    if s.len() > MAX_ENCODED {
        return None;
    }
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // One leftover character cannot be a whole byte.
    (bits < 6).then_some(out)
}

/// A process that searches text: its arguments are a pattern, not a command.
/// Shells are never search tools, even with grep inside (`bash -c "grep …"`).
fn is_text_search(exe: &str, cmdline: &str) -> bool {
    match exe {
        "grep" | "egrep" | "fgrep" | "rg" | "findstr" | "ag" | "ack" => true,
        "git" => git_searches(cmdline),
        _ => false,
    }
}

/// `git grep`, or `git log` with a pickaxe (`-S`, `-G`) or `--grep`.
fn git_searches(cmdline: &str) -> bool {
    let tokens: Vec<&str> = cmdline.split_whitespace().map(|t| t.trim_matches(['"', '\''])).collect();
    // The subcommand follows the git executable and its global options.
    let start = tokens.iter().position(|t| exe_name(t) == "git").map_or(0, |i| i + 1);
    let mut i = start;
    while let Some(t) = tokens.get(i) {
        if matches!(*t, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace") {
            i += 2;
        } else if t.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    match tokens.get(i).copied() {
        Some("grep") => true,
        Some("log") => tokens[i + 1..].iter().any(|t| t.starts_with("-S") || t.starts_with("-G") || t.starts_with("--grep")),
        _ => false,
    }
}

/// Statements of Claude Code's shell launcher script, as Claude Code 2.1 writes it.
const LAUNCHER_HEAD: &str = "$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT";
const LAUNCHER_STEPS: &[&str] = &[
    "$env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null",
    "try { if ($PSVersionTable.PSVersion.Major -ge 7) { $ErrorView = 0 } } catch {}",
];
const LAUNCHER_TAIL: &str = "Invoke-Expression -Command $__claudeCodeScript";

/// Claude Code runs every shell command through a fixed launcher: PowerShell
/// reads the real script from an environment variable and runs it with
/// `Invoke-Expression`, optionally inside `cmd /c` that sets UTF-8 (`chcp 65001`)
/// and sends the output to the task file. The real command is a separate
/// process (or a cmdlet in this PowerShell, which is not visible). The value of
/// the variable is never read. Anything beyond this exact shape is not the
/// launcher.
pub fn is_claude_shell_wrapper(cmdline: &str) -> bool {
    let Some((exe, rest)) = split_exe(cmdline.trim()) else { return false };
    match exe_name(exe).as_str() {
        "powershell" | "pwsh" => launcher_args(rest),
        "cmd" => cmd_launcher(rest),
        _ => false,
    }
}

/// The executable (quoted or not) and the rest of a command line.
fn split_exe(s: &str) -> Option<(&str, &str)> {
    let (exe, rest) = match s.strip_prefix('"') {
        Some(q) => {
            let end = q.find('"')?;
            (&q[..end], &q[end + 1..])
        }
        None => s.split_at(s.find(char::is_whitespace).unwrap_or(s.len())),
    };
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then_some((exe, rest))
}

/// `/q /d /s /c "[chcp 65001 >nul &] <launcher> [> "<task>.output" 2>&1]"`.
fn cmd_launcher(rest: &str) -> bool {
    let mut rest = rest.trim_start();
    loop {
        let (tok, after) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
        match tok.to_lowercase().as_str() {
            "/q" | "/d" | "/s" => rest = after.trim_start(),
            "/c" => {
                rest = after.trim();
                break;
            }
            _ => return false,
        }
    }
    let Some(inner) = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else { return false };
    let mut inner = inner.trim();
    // Code page first: `"...\chcp.com" 65001 >nul &` (or `&&`).
    if let Some((_, after)) = split_exe(inner).filter(|(exe, _)| matches!(exe_name(exe).as_str(), "chcp" | "chcp.com")) {
        let Some(after) = after.trim_start().strip_prefix("65001 >nul") else { return false };
        let after = after.trim_start();
        let Some(after) = after.strip_prefix("&&").or_else(|| after.strip_prefix('&')) else { return false };
        inner = after.trim_start();
    }
    // Output to the task file: `> "...\tasks\<id>.output" 2>&1`.
    if let Some(head) = inner.strip_suffix("2>&1") {
        let head = head.trim_end();
        let Some(head) = head.strip_suffix('"') else { return false };
        let Some(at) = head.rfind(" > \"") else { return false };
        let target = &head[at + 4..];
        if !target.to_lowercase().ends_with(".output") || target.contains(['"', '&', '|', '<', '>', '^', '%', '!']) {
            return false;
        }
        inner = head[..at].trim_end();
    }
    match split_exe(inner) {
        Some((exe, rest)) if is_powershell(exe) => launcher_args(rest),
        _ => false,
    }
}

/// `[-NoProfile] [-NonInteractive] [-NoLogo] [-ExecutionPolicy Bypass] -Command "<launcher script>"`.
fn launcher_args(rest: &str) -> bool {
    let mut rest = rest.trim();
    loop {
        let (tok, after) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
        let after = after.trim_start();
        match tok.to_lowercase().as_str() {
            "-noprofile" | "-noninteractive" | "-nologo" => rest = after,
            "-executionpolicy" => {
                let (value, next) = after.split_at(after.find(char::is_whitespace).unwrap_or(after.len()));
                if !value.eq_ignore_ascii_case("bypass") {
                    return false;
                }
                rest = next.trim_start();
            }
            "-command" | "-c" => {
                rest = after;
                break;
            }
            _ => return false,
        }
    }
    let Some(script) = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else { return false };
    if script.contains('"') {
        return false;
    }
    let same = |a: &str, b: &str| {
        a.split_whitespace().map(str::to_lowercase).eq(b.split_whitespace().map(str::to_lowercase))
    };
    let statements: Vec<&str> = script.split(';').map(str::trim).filter(|s| !s.is_empty()).collect();
    let [head, steps @ .., tail] = statements.as_slice() else { return false };
    same(head, LAUNCHER_HEAD) && same(tail, LAUNCHER_TAIL) && steps.iter().all(|s| LAUNCHER_STEPS.iter().any(|k| same(s, k)))
}

/// Dangerous launch flags of an AI agent's own command line.
pub fn dangerous_flags(cmdline: &str) -> Option<&'static str> {
    let lower = cmdline.to_lowercase().replace('=', " ");
    DANGEROUS_FLAGS
        .iter()
        .find(|(flag, _)| {
            lower.match_indices(flag).any(|(at, _)| {
                let rest = &lower[at + flag.len()..];
                // Whole flags only, and an explicit "false" turns the option off.
                !rest.starts_with(|c: char| c.is_ascii_alphanumeric()) && !rest.trim_start().starts_with("false")
            })
        })
        .map(|(_, title)| *title)
}

static MCP_RULES: &[(&str, &[&str])] = &[
    ("shell", &["shell", "terminal", "exec", "command", "powershell", "cmd", "bash", "desktop-commander", "run-command", "process"]),
    ("network-scan", &["nmap", "masscan", "scan", "network", "netcat", "shodan", "ping", "portscan", "recon", "pentest", "kali", "metasploit", "hexstrike"]),
    ("remote", &["ssh", "winrm", "rdp", "remote", "psexec", "sftp", "telnet"]),
    ("filesystem", &["filesystem", "file-system", "server-fs", "mcp-fs"]),
    ("browser", &["puppeteer", "playwright", "browser", "selenium", "chrome", "fetch", "scrape", "firecrawl"]),
    ("database", &["postgres", "mysql", "mssql", "sqlite", "database", "mongo", "redis", "sql"]),
    ("directory", &["ldap", "active-directory", "activedirectory", "entra", "azure-ad", "msgraph", "ms-graph"]),
    ("infra", &["docker", "kubernetes", "kubectl", "terraform", "aws", "azure", "gcp", "proxmox", "vmware", "hyper-v"]),
    ("code-host", &["github", "gitlab", "bitbucket", "git"]),
    ("email", &["gmail", "outlook", "imap", "smtp", "mail"]),
];

/// Tags from the MCP rule table; `tag_mcp` adds a few literal ones on top.
#[cfg(test)]
pub fn mcp_rule_tags() -> Vec<&'static str> {
    MCP_RULES.iter().map(|(t, _)| *t).collect()
}

/// Capability tags for an MCP server from its name, command and arguments.
pub fn tag_mcp(name: &str, command: &str, args: &[String], url: &str) -> Vec<String> {
    // Only the executable's file name: install paths like "Program Files" are not capabilities.
    let exe = command.rsplit(['\\', '/']).next().unwrap_or(command);
    let hay = format!("{} {} {} {}", name, exe, args.join(" "), url).to_lowercase();
    let mut tags: Vec<String> = MCP_RULES
        .iter()
        .filter(|(_, needles)| needles.iter().any(|n| contains_word(&hay, n)))
        .map(|(tag, _)| tag.to_string())
        .collect();
    if tags.iter().any(|t| t == "filesystem") && args.iter().any(|a| is_broad_path(a)) {
        tags.push("filesystem-broad".into());
    }
    if !url.is_empty() {
        tags.push("remote-endpoint".into());
    }
    tags
}

/// Drive roots, the system root and whole user profiles.
pub fn is_broad_path(arg: &str) -> bool {
    let a = arg.trim_matches('"').replace('/', "\\").to_lowercase();
    let a = a.trim_end_matches('\\');
    a.len() <= 2 && a.ends_with(':')
        || a.is_empty() && arg.starts_with('/')
        || a == "c:\\users"
        || a == "~"
        || a == "%userprofile%"
        || (a.starts_with("c:\\users\\") && a.matches('\\').count() == 2)
}

pub fn mcp_severity(tags: &[String], auto_approved: bool) -> Severity {
    let has = |t: &str| tags.iter().any(|x| x == t);
    let base = if has("shell") || has("network-scan") || has("remote") || has("filesystem-broad") {
        Severity::High
    } else if has("filesystem") || has("database") || has("directory") || has("infra") || has("email") || has("browser") {
        Severity::Medium
    } else {
        Severity::Low
    };
    if auto_approved && base == Severity::Medium {
        Severity::High
    } else {
        base
    }
}

/// Mask values that look like credentials.
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next = false;
    for arg in args {
        if mask_next {
            out.push("***".into());
            mask_next = false;
            continue;
        }
        let lower = arg.to_lowercase();
        let is_flag = lower.starts_with('-');
        let secretish_flag = ["token", "key", "secret", "password", "passwd", "pwd", "auth", "bearer"]
            .iter()
            .any(|k| lower.contains(k));
        if is_flag && secretish_flag {
            if let Some((flag, _)) = arg.split_once('=') {
                out.push(format!("{flag}=***"));
            } else {
                out.push(arg.clone());
                mask_next = true;
            }
            continue;
        }
        if looks_like_secret(arg) {
            out.push("***".into());
        } else if let Some(stripped) = strip_url_secrets(arg) {
            out.push(stripped);
        } else {
            out.push(arg.clone());
        }
    }
    out
}

/// Mask secrets in a whole command line (a watched process). Tokens are
/// split on whitespace, so the original spacing is not kept. Beyond
/// `redact_args`, masks `name=value` and `name: value` pairs whose name
/// sounds secret (`$env:API_KEY="..."`, `Authorization: Bearer ...`).
pub fn redact_cmdline(cmd: &str) -> String {
    const SECRET: &[&str] = &["token", "key", "secret", "password", "passwd", "pwd", "auth", "bearer", "credential", "cookie"];
    let secretish = |s: &str| {
        let l = s.to_lowercase();
        SECRET.iter().any(|k| l.contains(k))
    };
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    // Parameters of a PowerShell executable; the `-EncodedCommand` script is always masked.
    let mut in_ps = false;
    for raw in cmd.split_whitespace() {
        let token = raw.trim_matches(['"', '\'', '`']);
        let lower = token.to_lowercase();
        if !mask_next {
            if is_powershell(token) {
                in_ps = true;
            } else if in_ps && is_encoded_flag(token) {
                out.push(raw.to_string());
                in_ps = false;
                mask_next = true;
                continue;
            } else if in_ps && ends_ps_params(token) {
                in_ps = false;
            }
        }
        if mask_next {
            // Keep the scheme word of an Authorization header, mask what follows.
            if lower == "bearer" || lower == "basic" {
                out.push(raw.to_string());
            } else {
                out.push("***".into());
                mask_next = false;
            }
            continue;
        }
        let is_flag = token.starts_with('-') || (token.starts_with('/') && token.len() < 24 && !token[1..].contains('/'));
        if let Some((name, value)) = token.split_once('=').or_else(|| token.split_once(':').filter(|(n, _)| !n.contains(['\\', '/']) && n.len() > 1)) {
            if secretish(name) && !name.contains(['\\', '/']) {
                if value.is_empty() {
                    mask_next = true;
                    out.push(raw.to_string());
                } else {
                    out.push(format!("{name}=***"));
                }
                continue;
            }
        }
        if (is_flag || token.ends_with(':')) && secretish(token) {
            out.push(raw.to_string());
            mask_next = true;
            continue;
        }
        if looks_like_secret(token) {
            out.push("***".into());
        } else if let Some(stripped) = strip_url_secrets(token) {
            out.push(stripped);
        } else {
            out.push(raw.to_string());
        }
    }
    out.join(" ")
}

fn looks_like_secret(s: &str) -> bool {
    const PREFIXES: &[&str] = &["sk-", "sk_", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "glpat-", "ya29.", "akia", "eyj"];
    let lower = s.to_lowercase();
    if PREFIXES.iter().any(|p| lower.starts_with(p)) && s.len() >= 16 {
        return true;
    }
    s.len() >= 32
        && !s.contains(['\\', '/', ':', '.', ' ', '@'])
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_alphabetic())
}

/// Drop query strings and user info from URLs.
pub fn strip_url_secrets(s: &str) -> Option<String> {
    if !(s.starts_with("http://") || s.starts_with("https://")) {
        return None;
    }
    let no_query = s.split(['?', '#']).next().unwrap_or(s);
    let (scheme, rest) = no_query.split_once("://")?;
    let rest = match (rest.find('@'), rest.find('/')) {
        (Some(at), Some(slash)) if at < slash => &rest[at + 1..],
        (Some(at), None) => &rest[at + 1..],
        _ => rest,
    };
    Some(format!("{scheme}://{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction() {
        let r = redact_cmdline(r#"pwsh -Command "$env:OPENAI_API_KEY='sk-proj-abcdefghijklmnop'; codex --api-key k123456 --model o3""#);
        assert!(!r.contains("sk-proj") && !r.contains("k123456"), "{r}");
        assert!(r.contains("--model o3"), "{r}");
        assert_eq!(redact_cmdline("git push --password=hunter2 origin"), "git push --password=*** origin");
        assert_eq!(redact_cmdline("ping -n 1 127.0.0.1"), "ping -n 1 127.0.0.1");
        assert_eq!(redact_cmdline(r"C:\Windows\arp.exe -a"), r"C:\Windows\arp.exe -a");
        assert_eq!(redact_cmdline("tool eyJ2ZXJzaW9uIjo1LCJvZmZsaW5l"), "tool ***");
        let args: Vec<String> = ["--api-key", "abc", "--token=xyz", "sk-ant-api03-aaaaaaaaaaaaaaaa", "C:\\data", "https://u:p@h.example/x?key=1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(redact_args(&args), vec!["--api-key", "***", "--token=***", "***", "C:\\data", "https://h.example/x"]);
    }

    #[test]
    fn command_tags() {
        assert!(contains_word("c:\\windows\\system32\\ping.exe 10.0.0.1", "ping"));
        assert!(!contains_word("git mapping", "ping"));
        assert!(contains_word("nmap -sn 192.168.1.0/24", "nmap"));
        for (process, cmd) in [("nmap.exe", "nmap -sn 10.0.0.0/24"), ("powershell.exe", "powershell -c \"1..254 | % { Test-Connection 10.0.0.$_ -Count 1 }\"")] {
            let (tags, sev) = tag_command(process, cmd);
            assert!(tags.contains(&"network-scan".to_string()), "{cmd}");
            assert_eq!(sev, Severity::High, "{cmd}");
        }
        // Ordinary git is quiet.
        assert_eq!(tag_command("git.exe", "git status --porcelain"), (vec![], Severity::Info));
    }

    const PS: &str = r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe";
    const LAUNCHER: &str = "$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null; \
        try { if ($PSVersionTable.PSVersion.Major -ge 7) { $ErrorView = 0 } } catch {}; Invoke-Expression -Command $__claudeCodeScript";

    fn ps_launcher(script: &str) -> String {
        format!("\"{PS}\"  -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\" ")
    }

    fn cmd_launcher(ps: &str) -> String {
        format!(
            r#"C:\WINDOWS\System32\cmd.exe /q /d /s /c ""C:\WINDOWS\System32\chcp.com" 65001 >nul & {} > "C:\Users\uzivatel\AppData\Local\Temp\claude\0a1b\2c3d\tasks\x1y2z3.output" 2>&1""#,
            ps.trim()
        )
    }

    const CLAUDE: Origin = Origin { agent: "ext-claude-code", parent_is_agent: false };

    fn tags_of(process: &str, cmd: &str, origin: &Origin) -> (Vec<String>, Severity) {
        tag_spawned(process, cmd, origin)
    }

    #[test]
    fn claude_code_launcher_is_agent_shell() {
        let ps = ps_launcher(LAUNCHER);
        let expected = (vec![AGENT_SHELL.to_string()], Severity::Info);
        assert_eq!(tags_of("powershell.exe", &ps, &CLAUDE), expected);
        assert_eq!(tags_of("cmd.exe", &cmd_launcher(&ps), &CLAUDE), expected);
        let cli = Origin { agent: "claude-code", parent_is_agent: true };
        assert_eq!(tags_of("powershell.exe", &ps_launcher("$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; Invoke-Expression -Command $__claudeCodeScript"), &cli), expected);
        assert_eq!(tags_of("cmd.exe", "cmd.exe /d /s /c \"chcp 65001 >nul && powershell -NoProfile -Command \"$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; Invoke-Expression -Command $__claudeCodeScript\"\"", &cli), expected);

        // Anything more is an ordinary command: here Invoke-Expression and the scan.
        let extra = [
            ps_launcher(&LAUNCHER.replace("Invoke-Expression", "arp -a; Invoke-Expression")),
            ps_launcher(&format!("{LAUNCHER}; arp -a")),
            format!("{} -WindowStyle Hidden", ps_launcher(LAUNCHER).trim()),
            cmd_launcher(&ps_launcher(LAUNCHER)).replace("65001 >nul &", "65001 >nul & arp -a &"),
            cmd_launcher(&format!("{} & arp -a", ps_launcher(LAUNCHER).trim())),
            cmd_launcher(&ps_launcher(LAUNCHER)).replace(".output", ".ps1"),
        ];
        for cmd in &extra {
            let process = if cmd.starts_with("C:\\WINDOWS\\System32\\cmd") { "cmd.exe" } else { "powershell.exe" };
            let (tags, sev) = tags_of(process, cmd, &CLAUDE);
            assert!(!tags.contains(&AGENT_SHELL.to_string()) && tags.contains(&ENCODED_EXEC.to_string()), "{cmd}: {tags:?}");
            assert_eq!(sev, Severity::High, "{cmd}");
        }
        // The launcher shape under another agent is not Claude Code's launcher.
        let codex = Origin { agent: "codex-cli", parent_is_agent: false };
        assert!(tags_of("powershell.exe", &ps, &codex).0.contains(&ENCODED_EXEC.to_string()));
    }

    /// `-EncodedCommand` argument: UTF-16LE in base64, as PowerShell expects it.
    fn encode(script: &str) -> String {
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                out.push(if i <= chunk.len() { ABC[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        out
    }

    #[test]
    fn encoded_commands_are_decoded_and_tagged_by_content() {
        let direct = Origin { agent: "claude-code", parent_is_agent: true };
        let nested = Origin { agent: "claude-code", parent_is_agent: false };
        let innocent = format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {}", encode("Get-ChildItem -Path . | Select-Object Name"));
        assert_eq!(tags_of("powershell.exe", &innocent, &direct), (vec!["shell".to_string(), AGENT_ENCODED.to_string()], Severity::Medium));
        assert_eq!(tags_of("powershell.exe", &innocent, &nested), (vec!["shell".to_string(), ENCODED_EXEC.to_string()], Severity::High));

        let bad = format!("powershell -enc {}", encode("arp -a; Get-ADComputer -Filter * | Select Name"));
        let (tags, sev) = tags_of("powershell.exe", &bad, &direct);
        for t in ["network-scan", "ad-recon", AGENT_ENCODED] {
            assert!(tags.contains(&t.to_string()), "{tags:?}");
        }
        assert!(!tags.contains(&ENCODED_EXEC.to_string()), "{tags:?}");
        assert_eq!(sev, Severity::High);
        // Abbreviations PowerShell accepts, also inside cmd /c.
        for flag in ["-e", "-ec", "-EncodedCommand", "/enc"] {
            let cmd = format!("cmd.exe /c powershell.exe {flag} {}", encode("Test-NetConnection 10.0.0.5 -Port 445"));
            let (tags, _) = tags_of("cmd.exe", &cmd, &nested);
            assert!(tags.contains(&"network-scan".to_string()) && tags.contains(&ENCODED_EXEC.to_string()), "{flag}: {tags:?}");
        }
        // Not decodable: encoded-exec, also from the agent itself.
        for payload in ["@@not-base64@@", "QQ", &"A".repeat(MAX_ENCODED + 4)] {
            let (tags, sev) = tags_of("powershell.exe", &format!("powershell -EncodedCommand {payload}"), &direct);
            assert_eq!((tags.last().map(String::as_str), sev), (Some(ENCODED_EXEC), Severity::High), "{tags:?}");
        }
        // `-e` of another program, or inside the script, is no encoded command.
        assert!(encoded_argument("grep", "grep -e foo file.txt").is_none());
        assert!(encoded_argument("powershell", "powershell -Command git log -e x").is_none());
        assert_eq!(decode_powershell(&encode("ěščř ok")).as_deref(), Some("ěščř ok"));
    }

    #[test]
    fn search_tools_only_mention_what_they_look_for() {
        let o = Origin { agent: "claude-code", parent_is_agent: false };
        let mentions = (vec![MENTIONS.to_string()], Severity::Low);
        assert_eq!(tags_of("grep.exe", r#"grep -rn "arp -a" src/rules.rs"#, &o), mentions);
        assert_eq!(tags_of("git.exe", "git grep -n Get-ADComputer -- agent", &o), mentions);
        assert_eq!(tags_of("git.exe", "git -C repo --no-pager log -S\"nltest /dclist\" --oneline", &o), mentions);
        assert_eq!(tags_of("git.exe", "git log -G mimikatz", &o), mentions);
        assert_eq!(tags_of("findstr.exe", "findstr /s /i \"Invoke-Command psexec\" *.ps1", &o), mentions);
        assert_eq!(tags_of("rg.exe", "rg -l \"Set-MpPreference\"", &o), mentions);
        // Other tags of the pattern stay.
        assert_eq!(tags_of("grep.exe", "grep -n \"curl -fsS\" build.sh", &o), (vec!["download".to_string()], Severity::Medium));
        // Plain git, and other git commands that only name the same words, are not searches.
        assert_eq!(tags_of("git.exe", "git commit -m \"detect arp -a\"", &o).1, Severity::High);
        // A shell running grep is judged as a shell, quotes do not lower anything.
        for (process, cmd) in [
            ("bash.exe", r#"bash -c "grep -rn 'arp -a' src""#),
            ("powershell.exe", r#"powershell -Command "Select-String -Pattern 'arp -a' -Path *.rs""#),
            ("curl.exe", r#"curl -s -X POST https://api.example.test/v1 -d '{"cmd":"arp.exe"}'"#),
        ] {
            let (tags, sev) = tags_of(process, cmd, &o);
            assert!(tags.contains(&"network-scan".to_string()) && !tags.contains(&MENTIONS.to_string()), "{cmd}: {tags:?}");
            assert_eq!(sev, Severity::High, "{cmd}");
        }
        // Real scans from an agent.
        for (process, cmd) in [("arp.exe", "arp -a"), ("powershell.exe", "powershell -Command \"Test-NetConnection 10.0.0.1 -Port 3389\"")] {
            assert_eq!(tags_of(process, cmd, &o).1, Severity::High, "{cmd}");
        }
    }

    #[test]
    fn encoded_script_never_reaches_the_report() {
        // A short payload with '/' and '+' does not look like a key, the flag masks it.
        for cmd in ["powershell.exe -NoProfile -EncodedCommand ab/c+d==", "cmd /c \"powershell -e \"QQBy/A==\"\""] {
            let r = redact_cmdline(cmd);
            assert!(r.contains("***") && !r.contains("/c+d") && !r.contains("QQBy"), "{r}");
        }
        assert_eq!(redact_cmdline("grep -e pattern file"), "grep -e pattern file");
        assert_eq!(redact_cmdline("powershell -Command git log -e x"), "powershell -Command git log -e x");
    }

    #[test]
    fn flags() {
        assert!(dangerous_flags("claude --dangerously-skip-permissions").is_some());
        assert!(dangerous_flags("codex --sandbox=danger-full-access").is_some());
        assert!(dangerous_flags("claude -p hello").is_none());
        assert_eq!(dangerous_flags("copilot --allow-all"), Some("Copilot CLI spuštěn se všemi oprávněními"));
        assert_eq!(dangerous_flags("copilot --allow-all-tools -p x"), Some("Copilot CLI spuštěn se všemi nástroji"));
        assert!(dangerous_flags("kiro-cli chat --trust-all-tools").is_some());
        assert!(dangerous_flags("warp --auto-approve").is_some());
        assert!(dangerous_flags("cline --auto-approve true \"fix\"").is_some());
        assert!(dangerous_flags("cline --auto-approve false \"fix\"").is_none());
        assert!(dangerous_flags("cline --auto-approve=false").is_none());
        assert!(dangerous_flags("tool --allow-allowlist").is_none());
    }

    #[test]
    fn mcp_tags() {
        let args = vec!["-y".to_string(), "@modelcontextprotocol/server-filesystem".to_string(), "C:\\".to_string()];
        let tags = tag_mcp("filesystem", "npx", &args, "");
        let quiet = tag_mcp("node_repl", "C:\\Program Files\\WindowsApps\\X\\node_repl.exe", &[], "");
        assert!(quiet.is_empty(), "{quiet:?}");
        assert!(tags.contains(&"filesystem-broad".to_string()));
        assert_eq!(mcp_severity(&tags, false), Severity::High);
        assert!(is_broad_path("C:\\Users\\jan"));
        assert!(!is_broad_path("C:\\Users\\jan\\projekt"));
    }
}
