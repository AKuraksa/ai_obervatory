//! Usage time of AI tools and commands spawned by AI agents.
//!
//! Process starts come from ETW when available (admin/SYSTEM), otherwise from
//! Toolhelp snapshots every two seconds. The watcher keeps its own process
//! tree, including processes that already ended, so a chain such as
//! claude.exe > bash.exe > ping.exe resolves even when bash and ping lived
//! for milliseconds.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use proto::{Activity, Severity, Usage};

use crate::catalog::{self, classify_process, needs_details, Watch};
use crate::rules::{dangerous_flags, tag_command};
use crate::{etw, win};

const MAX_CMDLINE: usize = 600;
const MAX_INFO_ACTIVITY: usize = 300;
const MAX_ACTIVITY: usize = 2000;
/// Keep ended processes this long so their children can still be attributed.
const KEEP_DEAD_SECS: u64 = 120;

/// Spawned helpers that say nothing about what the agent does.
const NOISE: &[&str] = &[
    "conhost.exe", "crashpad_handler.exe", "werfault.exe", "openconsole.exe", "msedgewebview2.exe",
    "rg.exe", "esbuild.exe", "fsnotifier.exe", "tsserver.exe", "winpty-agent.exe", "cygpath.exe",
];

#[derive(Default)]
pub struct Collected {
    usage: HashMap<(String, Option<String>), u64>,
    activity: HashMap<(String, Option<String>, String, String), Activity>,
    info_count: usize,
    dropped: u64,
}

impl Collected {
    pub fn drain(&mut self) -> (Vec<Usage>, Vec<Activity>, u64) {
        let usage = self.usage.drain().map(|((tool, user), seconds)| Usage { tool, user, seconds }).collect();
        let mut activity: Vec<Activity> = self.activity.drain().map(|(_, a)| a).collect();
        activity.sort_by_key(|a| a.ts);
        let dropped = std::mem::take(&mut self.dropped);
        self.info_count = 0;
        (usage, activity, dropped)
    }

    /// Put back data that could not be delivered.
    pub fn restore(&mut self, usage: Vec<Usage>, activity: Vec<Activity>, dropped: u64) {
        self.dropped += dropped;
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
        if self.activity.len() >= MAX_ACTIVITY || (a.severity == Severity::Info && self.info_count >= MAX_INFO_ACTIVITY) {
            self.dropped += 1;
            return;
        }
        if a.severity == Severity::Info {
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
    first: bool,
    /// Print every recorded event to stdout (console mode).
    pub verbose: bool,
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
        Watcher { tree: HashMap::new(), users: HashMap::new(), users_at: None, events, _etw: etw, first: true, verbose: false }
    }

    pub fn uses_etw(&self) -> bool {
        self._etw.is_some()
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
                let (tool, cmd) = Self::classify(&name, Some(&s.image), s.pid, s.cmdline.as_deref());
                self.tree.insert(s.pid, Node { ppid: s.ppid, name, session: Some(s.session), tool, last_alive: tick_start });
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
                    self.tree.insert(p.pid, Node { ppid: p.ppid, name: p.name.clone(), session: win::process_session(p.pid), tool, last_alive: tick_start });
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
        for (tool, session) in running {
            let user = self.user_of_session(Some(session));
            *out.usage.entry((tool.to_string(), user)).or_default() += dt;
        }

        // 3. Attribute new processes.
        for f in fresh {
            self.inspect(out, f);
        }

        // 4. Forget processes that ended a while ago.
        self.tree.retain(|pid, n| procs.contains_key(pid) || n.last_alive.elapsed().as_secs() < KEEP_DEAD_SECS);
        self.first = false;
    }

    fn inspect(&mut self, out: &mut Collected, f: Fresh) {
        let Some(node) = self.tree.get(&f.pid) else { return };
        let (name, own_tool, session, ppid) = (node.name.clone(), node.tool, node.session, node.ppid);

        // An agent started in "no questions asked" mode.
        if let Some(tool) = own_tool.filter(|t| catalog::tool(t).is_some_and(|x| x.watch != Watch::No)) {
            let cmd = f.cmdline.clone().or_else(|| win::command_line(f.pid)).unwrap_or_default();
            if let Some(title) = dangerous_flags(&cmd) {
                let user = self.user_of_session(session);
                self.emit(out, Activity {
                    ts: now(),
                    user,
                    agent: tool.into(),
                    process: name.clone(),
                    cmdline: truncate(cmd),
                    chain: format!("{name} ({title})"),
                    tags: vec!["dangerous-mode".into()],
                    severity: Severity::High,
                    count: 1,
                });
            }
        }
        if self.first || NOISE.contains(&name.as_str()) {
            return;
        }

        // Nearest ancestor that is a watched AI tool.
        let mut chain = vec![name.clone()];
        let mut cursor = ppid;
        let mut agent: Option<(&'static str, Watch)> = None;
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
            cursor = parent.ppid;
        }
        let Some((agent, watch)) = agent else { return };
        if own_tool == Some(agent) {
            return;
        }
        chain.reverse();
        let cmd = f.cmdline.or_else(|| win::command_line(f.pid)).unwrap_or_default();
        let (tags, severity) = tag_command(&name, &cmd);
        if watch == Watch::Risky && severity < Severity::Medium {
            return;
        }
        let user = self.user_of_session(session);
        self.emit(out, Activity {
            ts: now(),
            user,
            agent: agent.into(),
            process: name,
            cmdline: truncate(cmd),
            chain: chain.join(" > "),
            tags,
            severity,
            count: 1,
        });
    }

    fn emit(&self, out: &mut Collected, a: Activity) {
        if self.verbose {
            let cmd: String = a.cmdline.chars().take(160).collect();
            println!("[{}] {} {} | {} | {} | {}", a.severity.as_str(), a.agent, a.user.as_deref().unwrap_or("-"), a.chain, a.tags.join(","), cmd);
        }
        out.add(a);
    }
}
