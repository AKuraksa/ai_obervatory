//! Usage time of AI tools and commands spawned by AI agents.
//!
//! Process starts come from ETW when available (admin/SYSTEM), otherwise from
//! Toolhelp snapshots every two seconds. The watcher keeps its own process
//! tree, including processes that already ended, so a chain such as
//! claude.exe > bash.exe > ping.exe resolves even when bash and ping lived
//! for milliseconds.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use proto::{Activity, Severity, Usage};

use crate::admin::ELEVATED_TAG;
use crate::catalog::{self, classify_process, needs_details, Watch};
use crate::dns::Source;
use crate::rules::{dangerous_flags, redact_cmdline, tag_spawned, Origin, IN_DANGEROUS_MODE};
use crate::{etw, win};

const MAX_CMDLINE: usize = 600;
/// Distinct commands kept per report window. Repeats of a kept command only
/// raise its count. A risky command displaces an info one when the window is
/// full, so risky ones are lost only past MAX_ACTIVITY distinct risky commands.
pub const MAX_INFO_ACTIVITY: usize = 300;
pub const MAX_ACTIVITY: usize = 2000;
/// Keep ended processes this long so their children can still be attributed.
const KEEP_DEAD_SECS: u64 = 120;

/// Shells through which an agent runs commands. An info-level process is
/// recorded only when a shell sits between it and the agent; what an AI app
/// spawns directly (its runtime, MCP servers, `git --version` probes) is
/// plumbing, unless a rule rates it Medium or higher.
const SHELLS: &[&str] = &["pwsh.exe", "powershell.exe", "cmd.exe", "bash.exe", "sh.exe", "zsh.exe", "fish.exe", "nu.exe"];

/// Spawned helpers that say nothing about what the agent does.
const NOISE: &[&str] = &[
    "conhost.exe", "crashpad_handler.exe", "werfault.exe", "openconsole.exe", "msedgewebview2.exe",
    "rg.exe", "esbuild.exe", "fsnotifier.exe", "tsserver.exe", "winpty-agent.exe", "cygpath.exe",
];

/// Commands left out of a report because of the limits; `risky` is the part
/// rated above info and is included in `total`.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dropped {
    pub total: u64,
    pub risky: u64,
}

impl Dropped {
    fn count(&mut self, severity: Severity) {
        self.total += 1;
        if severity > Severity::Info {
            self.risky += 1;
        }
    }
}

#[derive(Default)]
pub struct Collected {
    usage: HashMap<(String, Option<String>), u64>,
    activity: HashMap<(String, Option<String>, String, String), Activity>,
    info_count: usize,
    dropped: Dropped,
}

impl Collected {
    pub fn drain(&mut self) -> (Vec<Usage>, Vec<Activity>, Dropped) {
        let usage = self.usage.drain().map(|((tool, user), seconds)| Usage { tool, user, seconds }).collect();
        let mut activity: Vec<Activity> = self.activity.drain().map(|(_, a)| a).collect();
        activity.sort_by_key(|a| a.ts);
        let dropped = std::mem::take(&mut self.dropped);
        self.info_count = 0;
        (usage, activity, dropped)
    }

    /// Put back data that could not be delivered.
    pub fn restore(&mut self, usage: Vec<Usage>, activity: Vec<Activity>, dropped: Dropped) {
        self.dropped.total += dropped.total;
        self.dropped.risky += dropped.risky;
        for u in usage {
            *self.usage.entry((u.tool, u.user)).or_default() += u.seconds;
        }
        for a in activity {
            self.add(a);
        }
    }

    fn add(&mut self, a: Activity) {
        let key = (a.agent.clone(), a.user.clone(), a.process.clone(), a.cmdline.clone());
        if let Some(existing) = self.activity.get_mut(&key) {
            existing.count += a.count;
            return;
        }
        let info = a.severity == Severity::Info;
        if info && self.info_count >= MAX_INFO_ACTIVITY {
            self.dropped.count(a.severity);
            return;
        }
        if self.activity.len() >= MAX_ACTIVITY {
            let evict = if info { None } else {
                self.activity.iter().find(|(_, x)| x.severity == Severity::Info).map(|(k, _)| k.clone())
            };
            match evict.and_then(|k| self.activity.remove(&k)) {
                Some(old) => {
                    self.info_count -= 1;
                    self.dropped.count(old.severity);
                }
                None => {
                    self.dropped.count(a.severity);
                    return;
                }
            }
        }
        if info {
            self.info_count += 1;
        }
        self.activity.insert(key, a);
    }
}

struct Node {
    ppid: u32,
    name: String,
    session: Option<u32>,
    tool: Option<&'static str>,
    last_alive: Instant,
    /// Full administrator token; probed once for AI tool processes in a user
    /// session, None for others and when the process could not be opened.
    elevated: Option<bool>,
    /// An AI tool started with a dangerous flag (`rules::dangerous_flags`).
    dangerous: bool,
}

struct Fresh {
    pid: u32,
    cmdline: Option<String>,
}

pub struct Watcher {
    tree: HashMap<u32, Node>,
    users: HashMap<u32, Option<String>>,
    users_at: Option<Instant>,
    events: Option<Receiver<etw::Start>>,
    _etw: Option<etw::Etw>,
    /// Catalog domains asked for by a process (DNS-Client ETW).
    dns_events: Option<Receiver<etw::DnsQuery>>,
    _dns: Option<etw::DnsTrace>,
    /// Kernel network events for browser traffic with AI services (WP-31).
    _net: Option<etw::NetTrace>,
    first: bool,
    /// Print every recorded event to stdout (console mode).
    pub verbose: bool,
    /// `admin::process_elevated`, replaced in tests.
    elevation: fn(u32) -> Option<bool>,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_CMDLINE {
        let mut cut = MAX_CMDLINE;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

impl Watcher {
    pub fn new() -> Self {
        let (tx, rx) = channel();
        let (etw, events) = match etw::start(tx) {
            Ok(e) => (Some(e), Some(rx)),
            Err(e) => {
                crate::log!("ETW nedostupné ({e}), sleduji procesy snímkováním");
                (None, None)
            }
        };
        let (dns_tx, dns_rx) = channel();
        let (dns, dns_events) = match etw::start_dns(dns_tx) {
            Ok(d) => (Some(d), Some(dns_rx)),
            Err(e) => {
                crate::log!("DNS dotazy nejde přiřadit procesům ({e}), weby AI beru z celé DNS cache");
                (None, None)
            }
        };
        crate::dns::set_attributed(dns.is_some());
        // Addresses come from DNS answers, so without DNS events there is nothing to match.
        let net = if dns.is_some() {
            match etw::start_net() {
                Ok(n) => {
                    crate::status::set_web_traffic(crate::status::WEB_ON);
                    Some(n)
                }
                Err(e) => {
                    crate::status::set_web_traffic(crate::status::WEB_NO_NET);
                    crate::log!("síťové události ETW nedostupné ({e}), provoz prohlížečů s AI neměřím, weby AI jen z DNS");
                    None
                }
            }
        } else {
            crate::status::set_web_traffic(crate::status::WEB_NO_DNS);
            None
        };
        Watcher {
            tree: HashMap::new(),
            users: HashMap::new(),
            users_at: None,
            events,
            _etw: etw,
            dns_events,
            _dns: dns,
            _net: net,
            first: true,
            verbose: false,
            elevation: crate::admin::process_elevated,
        }
    }

    /// Probe the token of an AI tool process in a user session; other processes
    /// are probed only when one of their commands is recorded.
    fn probe(&self, pid: u32, tool: Option<&'static str>, session: Option<u32>) -> Option<bool> {
        (tool.is_some() && session.is_some_and(|s| s != 0)).then(|| (self.elevation)(pid)).flatten()
    }

    /// True while browser traffic with AI services is measured.
    pub fn measures_web_use(&self) -> bool {
        self._net.is_some()
    }

    /// The browser a process is, by its executable name (also when an AI tool started it).
    fn browser_of(&self, pid: u32) -> Option<(&'static str, Option<u32>)> {
        let n = self.tree.get(&pid)?;
        proto::BROWSERS.iter().find(|(exe, _)| *exe == n.name).map(|(_, b)| (*b, n.session))
    }

    /// Network bytes since the last tick go to their browser and user; traffic
    /// of other processes (AI apps, the system) is not web use and is dropped.
    fn attribute_traffic(&mut self, cells: Vec<((u32, &'static str, i64), (u64, u64))>, meter: &mut crate::webuse::Meter) {
        for ((pid, domain, minute), (sent, received)) in cells {
            let Some((browser, session)) = self.browser_of(pid) else { continue };
            let user = self.user_of_session(session);
            meter.add(browser, domain, user, minute, sent, received);
        }
    }

    pub fn uses_etw(&self) -> bool {
        self._etw.is_some()
    }

    /// ETW events carry the command line, so even very short commands have one.
    pub fn etw_has_cmdline(&self) -> bool {
        self._etw.as_ref().is_some_and(|e| e.has_cmdline())
    }

    fn user_of_session(&mut self, session: Option<u32>) -> Option<String> {
        if self.users_at.is_none_or(|t| t.elapsed().as_secs() > 60) {
            self.users.clear();
            self.users_at = Some(Instant::now());
        }
        let s = session.filter(|s| *s != 0)?;
        self.users.entry(s).or_insert_with(|| win::session_user(s)).clone()
    }

    fn classify(name: &str, path: Option<&str>, pid: u32, cmd: Option<&str>) -> (Option<&'static str>, Option<String>) {
        if needs_details(name) {
            let path = path.map(str::to_string).or_else(|| win::image_path(pid)).unwrap_or_default().to_lowercase();
            let cmd = cmd.map(str::to_string).or_else(|| win::command_line(pid));
            let tool = classify_process(name, &path, &cmd.as_deref().unwrap_or("").to_lowercase());
            (tool, cmd)
        } else {
            (classify_process(name, "", ""), cmd.map(str::to_string))
        }
    }

    pub fn tick(&mut self, out: &mut Collected, dt: u64) {
        let mut fresh: Vec<Fresh> = Vec::new();
        let tick_start = Instant::now();

        // 1. Exact starts from ETW, in order.
        if let Some(rx) = &self.events {
            let starts: Vec<etw::Start> = rx.try_iter().collect();
            for s in starts {
                let name = file_name(&s.image);
                // The kernel provider gives only the file name; then read the path from the process.
                let path = Some(s.image.as_str()).filter(|p| p.contains('\\'));
                let (tool, cmd) = Self::classify(&name, path, s.pid, s.cmdline.as_deref());
                let elevated = self.probe(s.pid, tool, Some(s.session));
                self.tree.insert(s.pid, Node { ppid: s.ppid, name, session: Some(s.session), tool, last_alive: tick_start, elevated, dangerous: false });
                fresh.push(Fresh { pid: s.pid, cmdline: cmd });
            }
        }

        // 2. Snapshot: liveness, usage and anything ETW did not report.
        let procs = win::processes();
        for p in procs.values() {
            match self.tree.get_mut(&p.pid) {
                Some(n) if n.name == p.name => n.last_alive = tick_start,
                _ => {
                    let (tool, cmd) = Self::classify(&p.name, None, p.pid, None);
                    let session = win::process_session(p.pid);
                    let elevated = self.probe(p.pid, tool, session);
                    self.tree.insert(p.pid, Node { ppid: p.ppid, name: p.name.clone(), session, tool, last_alive: tick_start, elevated, dangerous: false });
                    fresh.push(Fresh { pid: p.pid, cmdline: cmd });
                }
            }
        }

        // Usage: one tick per tool and signed-in user with a running process.
        let mut running: HashSet<(&'static str, u32)> = HashSet::new();
        for pid in procs.keys() {
            let Some(n) = self.tree.get(pid) else { continue };
            let (Some(tool), Some(session)) = (n.tool, n.session) else { continue };
            if session != 0 && !catalog::tool(tool).is_some_and(|t| t.category == "host") {
                running.insert((tool, session));
            }
        }
        let mut by_session: BTreeMap<u32, std::collections::BTreeSet<&'static str>> = BTreeMap::new();
        for &(tool, session) in &running {
            by_session.entry(session).or_default().insert(tool);
        }
        crate::admin::note_running(by_session);
        for (tool, session) in running {
            let user = self.user_of_session(Some(session));
            *out.usage.entry((tool.to_string(), user)).or_default() += dt;
        }
        let elevated = self.elevated_now(procs.keys().copied());
        crate::admin::note_elevated(elevated);

        // Who asked for AI domains: the tree now holds the asking processes.
        if let Some(rx) = &self.dns_events {
            let queries: Vec<etw::DnsQuery> = rx.try_iter().collect();
            for q in queries {
                crate::dns::note_query(q.domain, self.dns_source(q.pid, tick_start));
            }
        }
        if self._net.is_some() {
            let cells = crate::webuse::take_raw();
            crate::webuse::with_meter(|m| self.attribute_traffic(cells, m));
        }

        // 3. Attribute new processes. AI tools first, so their children in the
        // same tick already know whether the tool runs in dangerous mode.
        self.agents_first(&mut fresh);
        for f in fresh {
            self.inspect(out, f);
        }

        // 4. Forget processes that ended a while ago.
        self.tree.retain(|pid, n| procs.contains_key(pid) || n.last_alive.elapsed().as_secs() < KEEP_DEAD_SECS);
        self.first = false;
    }

    /// AI tool processes among `alive` that run elevated in a user session, by
    /// (tool, user), with the first process name. Hosts (VS Code) are not AI tools.
    fn elevated_now(&mut self, alive: impl Iterator<Item = u32>) -> BTreeMap<(String, Option<String>), String> {
        let mut hits: Vec<(&'static str, Option<u32>, String)> = alive
            .filter_map(|pid| self.tree.get(&pid))
            .filter(|n| n.elevated == Some(true))
            .filter_map(|n| n.tool.filter(|t| catalog::tool(t).is_some_and(|x| x.category != "host")).map(|t| (t, n.session, n.name.clone())))
            .collect();
        hits.sort();
        let mut out = BTreeMap::new();
        for (tool, session, name) in hits {
            let user = self.user_of_session(session);
            out.entry((tool.to_string(), user)).or_insert(name);
        }
        out
    }

    /// Whether a recorded command ran elevated: its own token, or, when it has
    /// already ended, the token of the AI tool it descends from.
    fn command_elevated(&self, pid: u32, agent_pid: Option<u32>) -> bool {
        (self.elevation)(pid).or_else(|| agent_pid.and_then(|a| self.tree.get(&a)).and_then(|n| n.elevated)) == Some(true)
    }

    /// A DNS query from this process is the tool's own traffic, not web use:
    /// the process or an ancestor is an AI tool or its host (Code.exe runs the
    /// Codex extension's views). A browser counts as web even when an AI tool
    /// started it.
    fn dns_source(&self, pid: u32, tick_start: Instant) -> Source {
        let mut cursor = pid;
        for _ in 0..16 {
            let Some(n) = self.tree.get(&cursor) else { break };
            if let Some(&(_, browser)) = proto::BROWSERS.iter().find(|(exe, _)| *exe == n.name) {
                // Exclude browser ancestors and stale PIDs retained for process chains.
                return if cursor == pid && n.last_alive >= tick_start {
                    Source::Browser(browser)
                } else {
                    Source::Unknown
                };
            }
            if n.tool.is_some() {
                return Source::Ai;
            }
            if n.ppid == 0 || n.ppid == 4 || n.ppid == cursor {
                break;
            }
            cursor = n.ppid;
        }
        Source::Unknown
    }

    fn inspect(&mut self, out: &mut Collected, f: Fresh) {
        let Some(node) = self.tree.get(&f.pid) else { return };
        let (name, own_tool, session, ppid) = (node.name.clone(), node.tool, node.session, node.ppid);

        // An agent started in "no questions asked" mode.
        if let Some(tool) = own_tool.filter(|t| catalog::tool(t).is_some_and(|x| x.watch != Watch::No)) {
            let cmd = f.cmdline.clone().or_else(|| win::command_line(f.pid)).unwrap_or_default();
            if let Some(title) = dangerous_flags(&cmd) {
                if let Some(n) = self.tree.get_mut(&f.pid) {
                    n.dangerous = true;
                }
                let user = self.user_of_session(session);
                let mut a = Activity {
                    ts: now(),
                    user,
                    agent: tool.into(),
                    process: name.clone(),
                    cmdline: truncate(redact_cmdline(&cmd)),
                    chain: format!("{name} ({title})"),
                    tags: vec!["dangerous-mode".into()],
                    severity: Severity::High,
                    count: 1,
                };
                if self.command_elevated(f.pid, Some(f.pid)) {
                    a.tags.push(ELEVATED_TAG.into());
                }
                self.emit(out, a);
            }
        }
        if self.first || NOISE.contains(&name.as_str()) {
            return;
        }

        // Nearest ancestor that is a watched AI tool.
        let mut chain = vec![name.clone()];
        let mut cursor = ppid;
        let mut agent: Option<(&'static str, Watch)> = None;
        let mut via_shell = false;
        for _ in 0..16 {
            if cursor == 0 || cursor == 4 || cursor == f.pid {
                break;
            }
            let Some(parent) = self.tree.get(&cursor) else { break };
            chain.push(parent.name.clone());
            if let Some(t) = parent.tool.and_then(catalog::tool).filter(|t| t.watch != Watch::No) {
                agent = Some((t.id, t.watch));
                break;
            }
            via_shell |= SHELLS.contains(&parent.name.as_str());
            cursor = parent.ppid;
        }
        let Some((agent, watch)) = agent else { return };
        if own_tool == Some(agent) {
            return;
        }
        // The loop stopped at the agent: the process and the agent, nothing between.
        let parent_is_agent = chain.len() == 2;
        chain.reverse();
        let cmd = f.cmdline.or_else(|| win::command_line(f.pid)).unwrap_or_default();
        let (mut tags, severity) = tag_spawned(&name, &cmd, &Origin { agent, parent_is_agent });
        if severity < Severity::Medium && (watch == Watch::Risky || (severity == Severity::Info && !via_shell)) {
            return;
        }
        // `cursor` is the AI tool the loop above stopped at.
        if self.under_dangerous_agent(cursor) {
            tags.push(IN_DANGEROUS_MODE.into());
        }
        if self.command_elevated(f.pid, Some(cursor)) {
            tags.push(ELEVATED_TAG.into());
        }
        let user = self.user_of_session(session);
        self.emit(out, Activity {
            ts: now(),
            user,
            agent: agent.into(),
            process: name,
            cmdline: truncate(redact_cmdline(&cmd)),
            chain: chain.join(" > "),
            tags,
            severity,
            count: 1,
        });
    }

    /// AI tool processes first, otherwise in the order they came (ETW order is start order).
    fn agents_first(&self, fresh: &mut [Fresh]) {
        fresh.sort_by_key(|f| self.tree.get(&f.pid).is_none_or(|n| n.tool.is_none()));
    }

    /// The AI tool `pid`, or an AI tool above it, was started with a dangerous flag.
    fn under_dangerous_agent(&self, pid: u32) -> bool {
        let mut cursor = pid;
        for _ in 0..16 {
            let Some(n) = self.tree.get(&cursor) else { break };
            if n.dangerous {
                return true;
            }
            if n.ppid == 0 || n.ppid == 4 || n.ppid == cursor {
                break;
            }
            cursor = n.ppid;
        }
        false
    }

    fn emit(&self, out: &mut Collected, a: Activity) {
        if self.verbose {
            let cmd: String = a.cmdline.chars().take(160).collect();
            println!("[{}] {} {} | {} | {} | {}", a.severity.as_str(), a.agent, a.user.as_deref().unwrap_or("-"), a.chain, a.tags.join(","), cmd);
        }
        out.add(a);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A watcher over a fixed process tree: (pid, ppid, name, tool).
    fn watcher(procs: &[(u32, u32, &str, Option<&'static str>)]) -> Watcher {
        let mut tree = HashMap::new();
        for &(pid, ppid, name, tool) in procs {
            tree.insert(pid, Node { ppid, name: name.into(), session: Some(0), tool, last_alive: Instant::now(), elevated: None, dangerous: false });
        }
        Watcher {
            tree,
            users: HashMap::new(),
            users_at: None,
            events: None,
            _etw: None,
            dns_events: None,
            _dns: None,
            _net: None,
            first: false,
            verbose: false,
            elevation: |_| None,
        }
    }

    #[test]
    fn commands_of_an_elevated_agent_are_tagged_and_the_agent_is_noted() {
        // Synthetic tokens: pids 100-199 are elevated, 3 is not, the rest cannot be opened.
        fn tokens(pid: u32) -> Option<bool> {
            match pid {
                100..=199 => Some(true),
                3 => Some(false),
                _ => None,
            }
        }
        let mut w = watcher(&[
            (100, 0, "claude.exe", Some("claude-code")),
            (101, 100, "pwsh.exe", None),
            (102, 101, "arp.exe", None),
            (1, 0, "codex.exe", Some("codex-cli")),
            (2, 1, "pwsh.exe", None),
            (3, 2, "arp.exe", None),
            (4, 2, "nmap.exe", None),
            (150, 0, "code.exe", Some("vscode")),
        ]);
        w.elevation = tokens;
        for (pid, elevated) in [(100, Some(true)), (1, Some(false)), (150, Some(true))] {
            w.tree.get_mut(&pid).unwrap().elevated = elevated;
        }
        let tags = |w: &mut Watcher, pid: u32, cmd: &str| record(w, pid, cmd).first().map(|a| a.tags.clone()).unwrap_or_default();
        // The command's own token is elevated.
        assert!(tags(&mut w, 102, "arp -a").contains(&ELEVATED_TAG.to_string()));
        // Not elevated, also when the agent's token is unknown.
        assert!(!tags(&mut w, 3, "arp -a").contains(&ELEVATED_TAG.to_string()));
        // The command already ended: the agent's token decides (codex.exe is not elevated).
        let nmap = tags(&mut w, 4, "nmap -sn 10.0.0.0/24");
        assert!(nmap.contains(&"network-scan".to_string()) && !nmap.contains(&ELEVATED_TAG.to_string()), "{nmap:?}");
        w.tree.get_mut(&1).unwrap().elevated = Some(true);
        assert!(tags(&mut w, 4, "nmap -sn 10.0.0.0/24").contains(&ELEVATED_TAG.to_string()));
        // The agent itself started elevated in "no questions asked" mode.
        let danger = record(&mut w, 100, "claude --dangerously-skip-permissions");
        assert_eq!(danger[0].tags, vec!["dangerous-mode".to_string(), ELEVATED_TAG.to_string()]);

        // The note for the finding: AI tools only (VS Code is a host), by tool and user.
        let noted = w.elevated_now([100, 101, 102, 1, 2, 150].into_iter());
        let tools: Vec<(&str, &str)> = noted.iter().map(|((t, _), p)| (t.as_str(), p.as_str())).collect();
        assert_eq!(tools, vec![("claude-code", "claude.exe"), ("codex-cli", "codex.exe")]);
        // Processes that ended are not running now.
        assert!(w.elevated_now([101, 102].into_iter()).is_empty());
        // Only AI tools in a user session are probed; plain processes are probed
        // only when one of their commands is recorded.
        assert_eq!(w.probe(100, Some("claude-code"), Some(1)), Some(true));
        assert_eq!(w.probe(100, Some("claude-code"), Some(0)), None);
        assert_eq!(w.probe(101, None, Some(1)), None);
    }

    fn cmd(i: usize, severity: Severity) -> Activity {
        Activity { agent: "codex-cli".into(), process: "x.exe".into(), cmdline: format!("x.exe {i}"), severity, count: 1, ..Default::default() }
    }

    #[test]
    fn info_over_its_limit_is_dropped_without_touching_risky() {
        let mut c = Collected::default();
        for i in 0..MAX_INFO_ACTIVITY + 25 {
            c.add(cmd(i, Severity::Info));
        }
        c.add(cmd(0, Severity::Info)); // a repeat only raises the count
        c.add(cmd(100_000, Severity::High));
        let (_, kept, dropped) = c.drain();
        assert_eq!(dropped, Dropped { total: 25, risky: 0 });
        assert_eq!(kept.len(), MAX_INFO_ACTIVITY + 1);
        assert!(kept.iter().any(|a| a.severity == Severity::High));
    }

    #[test]
    fn risky_command_displaces_info_when_the_window_is_full() {
        let mut c = Collected::default();
        for i in 0..MAX_INFO_ACTIVITY {
            c.add(cmd(i, Severity::Info));
        }
        let risky_room = MAX_ACTIVITY - MAX_INFO_ACTIVITY;
        for i in 0..risky_room {
            c.add(cmd(10_000 + i, Severity::Medium));
        }
        // Full: each new risky command pushes out one info command.
        for i in 0..MAX_INFO_ACTIVITY {
            c.add(cmd(20_000 + i, Severity::High));
        }
        assert_eq!(c.dropped, Dropped { total: MAX_INFO_ACTIVITY as u64, risky: 0 });
        // No info left to displace: now a risky command is lost and counted as such.
        c.add(cmd(30_000, Severity::High));
        c.add(cmd(30_001, Severity::Info));
        let (_, kept, dropped) = c.drain();
        assert_eq!(kept.len(), MAX_ACTIVITY);
        assert!(kept.iter().all(|a| a.severity > Severity::Info));
        assert_eq!(dropped, Dropped { total: MAX_INFO_ACTIVITY as u64 + 2, risky: 1 });
        // The window starts fresh after a drain.
        c.add(cmd(0, Severity::Info));
        assert_eq!(c.drain().2, Dropped::default());
    }

    #[test]
    fn restore_keeps_both_counters() {
        let mut c = Collected::default();
        c.restore(vec![], vec![cmd(1, Severity::High)], Dropped { total: 9, risky: 2 });
        let (_, kept, dropped) = c.drain();
        assert_eq!((kept.len(), dropped), (1, Dropped { total: 9, risky: 2 }));
    }

    fn record(w: &mut Watcher, pid: u32, cmd: &str) -> Vec<Activity> {
        let mut c = Collected::default();
        w.inspect(&mut c, Fresh { pid, cmdline: Some(cmd.into()) });
        c.drain().1
    }

    // Process chains as seen on a Windows 11 station with Codex Desktop.
    #[test]
    fn app_plumbing_is_skipped_but_shell_commands_are_kept() {
        let mut w = watcher(&[
            (10, 1, "chatgpt.exe", Some("chatgpt-desktop")),
            (11, 10, "git.exe", None),
            (12, 10, "node.exe", None),
            (20, 10, "codex.exe", Some("codex-desktop")),
            (21, 20, "codex-command-runner.exe", None),
            (22, 21, "pwsh.exe", None),
            (23, 22, "arp.exe", None),
            (24, 22, "git.exe", None),
            (25, 21, "nmap.exe", None),
            (26, 20, "codex-windows-sandbox-setup.exe", None),
        ]);
        // The app's own core process is not a command of the app, nor is its sandbox setup.
        assert!(record(&mut w, 20, "codex.exe app-server").is_empty());
        assert!(record(&mut w, 26, "codex-windows-sandbox-setup.exe --payload eyJhYmMiOiJkZWYifQ").is_empty());
        assert!(record(&mut w, 11, "git.exe --version").is_empty());
        assert!(record(&mut w, 12, "node.exe host-daemon.mjs").is_empty());
        assert!(record(&mut w, 21, "codex-core-command-runner.exe --pipe-in=x").is_empty());
        // The shell itself is plumbing unless its command line is risky.
        assert!(record(&mut w, 22, "pwsh.exe -NoProfile -Command \"git status\"").is_empty());
        let shell = record(&mut w, 22, "pwsh.exe -NoProfile -Command \"arp -a\"");
        assert_eq!(shell[0].severity, Severity::High);

        // Short-lived arp without a command line is still a network scan.
        let arp = record(&mut w, 23, "");
        assert_eq!(arp.len(), 1);
        assert_eq!(arp[0].agent, "codex-desktop");
        assert_eq!(arp[0].chain, "codex.exe > codex-command-runner.exe > pwsh.exe > arp.exe");
        assert_eq!(arp[0].severity, Severity::High);

        let git = record(&mut w, 24, "git status");
        assert_eq!((git.len(), git[0].severity), (1, Severity::Info));
        // Risky commands are kept even without a shell in between.
        assert_eq!(record(&mut w, 25, "nmap -sn 10.0.0.0/24")[0].severity, Severity::High);
    }

    #[test]
    fn claude_code_launcher_encoded_commands_and_dangerous_mode() {
        // No pid 4: the walk up the tree stops at the System process.
        let mut w = watcher(&[
            (21, 0, "code.exe", Some("vscode")),
            (22, 21, "claude.exe", Some("ext-claude-code")),
            (23, 22, "cmd.exe", None),
            (24, 23, "powershell.exe", None),
            (25, 24, "arp.exe", None),
            (26, 22, "powershell.exe", None),
            (27, 23, "powershell.exe", None),
            (10, 0, "claude.exe", Some("claude-code")),
            (11, 10, "node.exe", None),
            (12, 11, "claude.exe", Some("claude-code")),
            (13, 12, "bash.exe", None),
            (14, 13, "nmap.exe", None),
            (15, 13, "git.exe", None),
        ]);
        let script = "$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null; Invoke-Expression -Command $__claudeCodeScript";
        let ps = format!(r#""C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "{script}""#);
        let cmd = format!(r#"C:\WINDOWS\System32\cmd.exe /q /d /s /c ""C:\WINDOWS\System32\chcp.com" 65001 >nul & {ps} > "C:\Users\uzivatel\AppData\Local\Temp\claude\t\tasks\a1.output" 2>&1""#);
        // The launcher's cmd.exe is plumbing of the agent; its PowerShell is kept as info.
        assert!(record(&mut w, 23, &cmd).is_empty());
        let launcher = record(&mut w, 24, &ps);
        assert_eq!((launcher[0].tags.clone(), launcher[0].severity), (vec!["agent-shell".to_string()], Severity::Info));
        // The real command below the launcher is judged on its own.
        assert_eq!(record(&mut w, 25, "arp -a")[0].tags, vec!["network-scan".to_string()]);

        // -EncodedCommand straight from claude.exe vs. through the launcher's cmd.exe.
        // "Get-Date" in UTF-16LE base64.
        let enc = "powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA==";
        let direct = record(&mut w, 26, enc);
        assert_eq!((direct[0].tags.clone(), direct[0].severity), (vec!["shell".to_string(), "agent-encoded".to_string()], Severity::Medium));
        assert!(direct[0].cmdline.ends_with("-EncodedCommand ***"), "{}", direct[0].cmdline);
        let nested = record(&mut w, 27, enc);
        assert_eq!(nested[0].severity, Severity::High);
        assert!(nested[0].tags.contains(&"encoded-exec".to_string()));

        // Nothing is in dangerous mode yet.
        assert!(!record(&mut w, 14, "nmap -sn 10.0.0.0/24")[0].tags.contains(&"in-dangerous-mode".to_string()));
        // The outer agent starts with a dangerous flag: commands of the agent it runs inherit it.
        assert_eq!(record(&mut w, 10, "claude --dangerously-skip-permissions")[0].tags, vec!["dangerous-mode".to_string()]);
        let scan = record(&mut w, 14, "nmap -sn 10.0.0.0/24");
        assert_eq!(scan[0].tags, vec!["network-scan".to_string(), "in-dangerous-mode".to_string()]);
        assert_eq!(scan[0].severity, Severity::High);
        let git = record(&mut w, 15, "git status");
        assert_eq!((git[0].tags.clone(), git[0].severity), (vec!["in-dangerous-mode".to_string()], Severity::Info));
        // The VS Code agent is not in dangerous mode.
        assert!(!record(&mut w, 25, "arp -a")[0].tags.contains(&"in-dangerous-mode".to_string()));
    }

    #[test]
    fn agents_are_inspected_before_their_children_in_one_tick() {
        let mut fresh = vec![Fresh { pid: 2, cmdline: None }, Fresh { pid: 1, cmdline: None }, Fresh { pid: 3, cmdline: None }];
        let w = watcher(&[(1, 0, "claude.exe", Some("claude-code")), (2, 1, "bash.exe", None), (3, 2, "nmap.exe", None)]);
        w.agents_first(&mut fresh);
        assert_eq!(fresh.iter().map(|f| f.pid).collect::<Vec<_>>(), vec![1, 2, 3]);
    }

    #[test]
    fn recorded_command_lines_are_redacted() {
        let mut w = watcher(&[(1, 0, "claude.exe", Some("claude-code")), (2, 1, "bash.exe", None), (3, 2, "curl.exe", None)]);
        let a = record(&mut w, 3, "curl -H \"Authorization: Bearer abcdef0123456789abcdef\" https://u:p@x.local/a?token=1 -d @f");
        let cmd = &a[0].cmdline;
        assert!(!cmd.contains("abcdef0123456789") && !cmd.contains("u:p@") && !cmd.contains("token=1"), "{cmd}");
        assert!(cmd.contains("Bearer ***") && cmd.contains("https://x.local/a"), "{cmd}");
    }

    #[test]
    fn dns_queries_of_ai_tools_and_their_hosts_are_not_web() {
        let tick = Instant::now();
        let w = watcher(&[
            (1, 0, "code.exe", Some("vscode")),
            (2, 1, "codex.exe", Some("ext-codex")),
            (3, 0, "chatgpt.exe", Some("codex-desktop")),
            (4, 3, "msedgewebview2.exe", None),
            (5, 0, "msedge.exe", None),
            (6, 1, "pwsh.exe", None),
            (7, 6, "chrome.exe", None),
            (8, 0, "explorer.exe", None),
            (9, 7, "helper.exe", None),
        ]);
        for pid in [1, 2, 3, 4] {
            assert_eq!(w.dns_source(pid, tick), Source::Ai, "{pid}");
        }
        assert_eq!(w.dns_source(5, tick), Source::Browser("Edge"));
        assert_eq!(w.dns_source(7, tick), Source::Browser("Chrome"));
        assert_eq!(w.dns_source(7, w.tree[&7].last_alive + std::time::Duration::from_secs(1)), Source::Unknown);
        for pid in [8, 9, 99] {
            assert_eq!(w.dns_source(pid, tick), Source::Unknown, "{pid}");
        }
        for &(exe, name) in proto::BROWSERS {
            assert_eq!(watcher(&[(10, 0, exe, None)]).dns_source(10, tick), Source::Browser(name));
        }
    }

    #[test]
    fn traffic_counts_only_for_browsers_and_goes_to_their_user() {
        let mut w = watcher(&[
            (1, 0, "chatgpt.exe", Some("chatgpt-desktop")),
            (2, 0, "chrome.exe", None),
            (3, 1, "msedge.exe", None),
            (4, 0, "svchost.exe", None),
        ]);
        w.tree.get_mut(&2).unwrap().session = Some(3);
        w.tree.get_mut(&3).unwrap().session = Some(4);
        w.users = HashMap::from([(3, Some("FIRMA\\jan".to_string())), (4, Some("FIRMA\\eva".to_string()))]);
        w.users_at = Some(Instant::now());
        let cells = vec![
            ((1, "chatgpt.com", 10), (50_000, 50_000)),
            ((2, "chatgpt.com", 10), (6_000, 90_000)),
            ((2, "chatgpt.com", 11), (100, 100)),
            ((3, "claude.ai", 10), (1, 2)),
            ((4, "claude.ai", 10), (9_000, 9_000)),
            ((99, "claude.ai", 10), (9_000, 9_000)),
        ];
        let mut meter = crate::webuse::Meter::default();
        w.attribute_traffic(cells, &mut meter);
        let out = meter.take(100);
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!((out[0].browser.as_str(), out[0].domain.as_str(), out[0].user.as_deref()), ("Chrome", "chatgpt.com", Some("FIRMA\\jan")));
        assert_eq!((out[0].active_minutes, out[0].bytes_sent, out[0].bytes_received), (1, 6_100, 90_100));
        // A browser that an AI app started still counts as the browser.
        assert_eq!((out[1].browser.as_str(), out[1].user.as_deref(), out[1].active_minutes), ("Edge", Some("FIRMA\\eva"), 0));
    }
}
