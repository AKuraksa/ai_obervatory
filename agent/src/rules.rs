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

/// Every tag `tag_command` can produce (for the advice coverage test).
#[cfg(test)]
pub fn command_rule_tags() -> Vec<&'static str> {
    COMMAND_RULES.iter().map(|r| r.tag).collect()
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

/// Tags and the highest severity for a spawned process.
pub fn tag_command(process: &str, cmdline: &str) -> (Vec<String>, Severity) {
    let hay = format!("{} {}", process.to_lowercase(), cmdline.to_lowercase());
    let mut tags = Vec::new();
    let mut sev = Severity::Info;
    for rule in COMMAND_RULES {
        if rule.needles.iter().any(|n| contains_word(&hay, n)) {
            tags.push(rule.tag.to_string());
            sev = sev.max(rule.severity);
        }
    }
    (tags, sev)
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
    for raw in cmd.split_whitespace() {
        let token = raw.trim_matches(['"', '\'', '`']);
        let lower = token.to_lowercase();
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
    fn cmdline_redaction() {
        let r = redact_cmdline(r#"pwsh -Command "$env:OPENAI_API_KEY='sk-proj-abcdefghijklmnop'; codex --api-key k123456 --model o3""#);
        assert!(!r.contains("sk-proj") && !r.contains("k123456"), "{r}");
        assert!(r.contains("--model o3"), "{r}");
        assert_eq!(redact_cmdline("git push --password=hunter2 origin"), "git push --password=*** origin");
        assert_eq!(redact_cmdline("ping -n 1 127.0.0.1"), "ping -n 1 127.0.0.1");
        assert_eq!(redact_cmdline(r"C:\Windows\arp.exe -a"), r"C:\Windows\arp.exe -a");
        assert_eq!(redact_cmdline("tool eyJ2ZXJzaW9uIjo1LCJvZmZsaW5l"), "tool ***");
    }

    #[test]
    fn word_matching() {
        assert!(contains_word("c:\\windows\\system32\\ping.exe 10.0.0.1", "ping"));
        assert!(!contains_word("git mapping", "ping"));
        assert!(contains_word("nmap -sn 192.168.1.0/24", "nmap"));
    }

    #[test]
    fn scan_is_high() {
        let (tags, sev) = tag_command("nmap.exe", "nmap -sn 10.0.0.0/24");
        assert!(tags.contains(&"network-scan".to_string()));
        assert_eq!(sev, Severity::High);
        let (tags, sev) = tag_command("powershell.exe", "powershell -c \"1..254 | % { Test-Connection 10.0.0.$_ -Count 1 }\"");
        assert!(tags.contains(&"network-scan".to_string()));
        assert_eq!(sev, Severity::High);
    }

    #[test]
    fn ordinary_git_is_quiet() {
        let (tags, sev) = tag_command("git.exe", "git status --porcelain");
        assert!(tags.is_empty());
        assert_eq!(sev, Severity::Info);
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
    fn redaction() {
        let args: Vec<String> = ["--api-key", "abc", "--token=xyz", "sk-ant-api03-aaaaaaaaaaaaaaaa", "C:\\data", "https://u:p@h.example/x?key=1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let r = redact_args(&args);
        assert_eq!(r, vec!["--api-key", "***", "--token=***", "***", "C:\\data", "https://h.example/x"]);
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
