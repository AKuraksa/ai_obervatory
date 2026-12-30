//! AI Observatory agent for Windows.
//!
//! Send-only: the agent opens connections to the configured server and never
//! accepts commands or configuration from it.

mod adctx;
mod admin;
#[cfg(test)]
mod advice_check;
mod browser;
mod catalog;
mod config;
mod configs;
mod dns;
mod doh;
mod etw;
mod inventory;
mod keep;
#[macro_use]
mod log;
mod net;
mod policy;
mod procwatch;
mod rules;
mod service;
mod sidnames;
mod spool;
mod stationkey;
mod status;
mod watch;
mod webapp;
mod webext;
mod webuse;
mod win;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proto::{Activity, Report, Usage, WebHit, PROTOCOL};

use config::Config;
use procwatch::{Collected, Dropped, Watcher};
use spool::{Pending, Spool};

const TICK: Duration = Duration::from_secs(2);
const DNS_EVERY: Duration = Duration::from_secs(300);

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Build a full report: fresh inventory plus the events gathered since the last delivery.
/// A scan slower than this logs how long each step took.
const SLOW_SCAN: Duration = Duration::from_secs(5);

/// Durations of the steps of one scan, for diagnosing slow stations.
struct Phases {
    start: Instant,
    last: Instant,
    parts: Vec<(&'static str, u128)>,
}

impl Phases {
    fn new() -> Self {
        let now = Instant::now();
        Phases { start: now, last: now, parts: Vec::new() }
    }

    fn mark(&mut self, name: &'static str) {
        let now = Instant::now();
        self.parts.push((name, now.duration_since(self.last).as_millis()));
        self.last = now;
    }

    fn summary(&self) -> String {
        self.parts.iter().map(|(n, ms)| format!("{n} {ms} ms")).collect::<Vec<_>>().join(", ")
    }
}

pub fn build_report(usage: Vec<Usage>, activity: Vec<Activity>, web: Vec<WebHit>, period: u64, dropped: Dropped) -> Report {
    let mut phases = Phases::new();
    let profiles = win::profiles();
    phases.mark("profily");
    let mut findings = Vec::new();
    let mut installs = inventory::scan(&profiles, &mut findings);
    phases.mark("instalace");
    let cfg = configs::scan(&profiles);
    phases.mark("konfigurace");
    // Settings files and policies: a source that cannot be read keeps its last
    // confirmed findings for a while instead of reporting them resolved.
    let (mut settings, browser_unreadable) = browser::scan(&profiles);
    settings.extend(cfg.findings);
    let mut unreadable = cfg.unreadable;
    unreadable.extend(browser_unreadable);
    let mut errors = keep::memory().lock().unwrap_or_else(|e| e.into_inner()).apply(&mut settings, &unreadable, &cfg.links, now());
    findings.extend(settings);
    findings.extend(doh::scan(&profiles));
    let (extensions, extension_findings) = webext::scan(&profiles);
    installs.extend(extensions);
    findings.extend(extension_findings);
    phases.mark("prohlížeče");
    errors.extend(dropped_notes(dropped));
    if !win::is_elevated_or_system() {
        errors.push("agent neběží jako SYSTEM, ostatní profily nemusely být čitelné".into());
    }
    let ad = adctx::read();
    phases.mark("OU z GPO");
    let (hostname, domain, os) = (win::hostname(), win::dns_domain(), win::os_version());
    phases.mark("stanice");
    let rights = admin::scan(&win::sessions());
    findings.extend(rights.findings);
    errors.extend(rights.errors);
    phases.mark("relace a práva správce");
    if phases.start.elapsed() >= SLOW_SCAN {
        log!("pomalý sken: {}", phases.summary());
    }
    Report {
        protocol: PROTOCOL,
        agent_version: proto::version(),
        hostname,
        domain,
        os,
        generated_at: now(),
        period_seconds: period,
        sessions: rights.sessions,
        profiles: profiles.iter().map(|p| p.user.clone()).collect(),
        installs,
        findings,
        mcp_servers: cfg.mcp,
        usage,
        activity,
        web,
        errors,
        report_id: String::new(),
        computer_dn: ad.computer_dn,
        computer_ou: ad.computer_ou,
        user_ous: ad.users,
        // The loop sets the state and interval; a one-off `send` is a regular report.
        state: String::new(),
        interval_s: 0,
        boot_time: win::boot_time(),
        agent_sha256: agent_sha256().to_string(),
        local_admins: rights.local_admins,
        // Browser traffic belongs to the event batch; `full_report` adds it.
        web_use: Vec::new(),
    }
}

/// SHA-256 of the running `ao-agent.exe`, read once per run (a replaced file
/// takes effect only with a restart of the service, which an upgrade does).
fn agent_sha256() -> &'static str {
    static SHA: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SHA.get_or_init(|| own_sha256(std::env::current_exe()))
}

/// The fingerprint for the report, empty when the path or the file cannot be read.
fn own_sha256(exe: std::io::Result<PathBuf>) -> String {
    match exe.and_then(|p| file_sha256(&p)) {
        Ok(h) => h,
        Err(e) => {
            log!("SHA-256 programu nelze spočítat: {e}");
            String::new()
        }
    }
}

pub fn send(cfg: &Config, report: &Report) -> Result<(), String> {
    send_within(cfg, report, Duration::from_secs(10), Duration::from_secs(30))
}

/// `send` with explicit limits for connecting and for the whole request.
fn send_within(cfg: &Config, report: &Report, connect: Duration, total: Duration) -> Result<(), String> {
    if cfg.server.is_empty() {
        return Err("není nastaven server (ServerUrl)".into());
    }
    let url = format!("{}/api/v1/report", cfg.server.trim_end_matches('/'));
    let client = net::Client::new(cfg, connect, total)?;
    let mut req = client.agent.post(&url).set("Authorization", &format!("Bearer {}", cfg.token));
    // Without a key (older install, or `send` run without admin rights) the server sees an agent "bez klíče".
    // The key goes only to ServerUrl from the registry, never to a server named by --server or AO_SERVER.
    let keyed = station_key_for(cfg);
    if let Some(k) = keyed {
        req = req.set(proto::station::HEADER, k.wire());
    }
    match req.send_json(report) {
        Ok(_) => Ok(()),
        // The body is never read: a current server sends only {"ok":false},
        // an older one a text that does not belong in the log or status.
        Err(ureq::Error::Status(code, _)) => Err(format!("server vrátil {code}: {}", refusal(code, keyed.is_some()))),
        Err(e) => Err(net::scrub(&client.explain(&url, &e), cfg)),
    }
}

/// Why the server refused a report, from the HTTP status alone (WP-35).
fn refusal(status: u16, sent_key: bool) -> &'static str {
    match status {
        401 => "neplatný token (zkontrolujte Token v nastavení agenta a AO_TOKEN na serveru)",
        403 if sent_key => "server odmítl klíč stanice – je potřeba zrušit vazbu stanice na nástěnce (detail stanice, Zrušit vazbu)",
        403 => "server odmítl hlášení bez klíče stanice – spusťte agenta jako službu (klíč je v HKLM), \
                nebo zrušte vazbu stanice na nástěnce",
        400 => "hlášení odmítnuto jako chybné (neplatný formát hlášení, názvu stanice nebo klíče stanice)",
        413 => "hlášení je příliš velké",
        429 | 503 => "server přetížen, hlášení se zopakuje později",
        500..=599 => "chyba na serveru, podrobnosti jsou v logu serveru",
        _ => "neočekávaná odpověď serveru",
    }
}

/// The station key, if this report goes to the server it belongs to.
fn station_key_for(cfg: &Config) -> Option<&stationkey::StationKey> {
    cfg.station_key.as_ref().filter(|_| config::same_server(&cfg.server, &cfg.key_server))
}

/// Make sure the station has its key; logs only the fingerprint.
fn ensure_station_key() {
    match stationkey::ensure(&stationkey::Store::machine()) {
        Ok((k, true)) => log!("klíč stanice vygenerován, {k}"),
        Ok((_, false)) => {}
        Err(e) => log!("{e}; hlášení odejdou bez klíče stanice"),
    }
}

/// How long a stop may wait for a delivery already in flight; the stop report
/// (`STOP_SEND`) follows it, both within `STOP_BUDGET`.
const STOP_WAIT_SEND: Duration = Duration::from_secs(1);
/// Total time from a stop request to the spool being written.
const STOP_BUDGET: Duration = Duration::from_secs(3);
/// Limit for the stop or shutdown report.
const STOP_SEND: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(200);
/// A wall clock that moved this much more (or less) than the monotonic clock
/// means the station was resumed, e.g. a virtual machine from a snapshot.
const CLOCK_JUMP_MS: i64 = 2 * 60 * 1000;

/// What the service control handler tells the main loop besides "stop".
#[derive(Default)]
pub struct Signals {
    /// Windows shuts down or restarts, not only the service stops.
    shutdown: AtomicBool,
    /// Resumed from sleep or hibernation.
    resume: AtomicBool,
}

impl Signals {
    pub fn shutting_down(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    pub fn resumed(&self) {
        self.resume.store(true, Ordering::SeqCst);
    }
}

/// Watches the wall clock against the monotonic one.
struct ClockWatch {
    mono: Instant,
    wall_ms: i64,
}

impl ClockWatch {
    fn new(mono: Instant, wall_ms: i64) -> Self {
        ClockWatch { mono, wall_ms }
    }

    /// The jump in milliseconds since the last check, when it exceeds `CLOCK_JUMP_MS`.
    fn jumped(&mut self, mono: Instant, wall_ms: i64) -> Option<i64> {
        let expected = self.wall_ms + mono.duration_since(self.mono).as_millis() as i64;
        let skew = wall_ms - expected;
        (self.mono, self.wall_ms) = (mono, wall_ms);
        (skew.abs() > CLOCK_JUMP_MS).then_some(skew)
    }
}

/// Marker written by `install` just before it stops the running service to
/// replace the binary. The new version starts seconds later and says "start",
/// so the old one sends no stop report (the server would announce a stopped agent).
fn upgrade_marker(spool: &std::path::Path) -> PathBuf {
    spool.with_file_name("upgrade.flag")
}

/// A marker older than this is left over from an install that failed.
const UPGRADE_MARKER_AGE: i64 = 5 * 60;

pub fn mark_upgrade() {
    let p = upgrade_marker(&spool::default_path());
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&p, now().to_string()) {
        log!("značku aktualizace {} nejde zapsat: {e}", p.display());
    }
}

fn upgrade_pending(spool: &std::path::Path, now: i64) -> bool {
    std::fs::read_to_string(upgrade_marker(spool))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .is_some_and(|at| (0..=UPGRADE_MARKER_AGE).contains(&(now - at)))
}

fn wall_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Quiet time after the last settings change before the agent scans again.
pub const QUIET: Duration = Duration::from_secs(2);
/// During a storm of changes the settings are still scanned this often.
const MAX_DIRTY: Duration = Duration::from_secs(10);
/// At most one extra report in this time; later changes are merged into the next one.
pub const EXTRA_GAP: Duration = Duration::from_secs(30);
/// The same changed path is logged at most once in this time.
const LOG_SAME_PATH: Duration = Duration::from_secs(60);

/// Hash of the findings and MCP servers: the part of a report a settings change alters.
pub fn fingerprint(r: &Report) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut items: Vec<String> = r
        .findings
        .iter()
        .map(|f| serde_json::to_string(f).unwrap_or_default())
        .chain(r.mcp_servers.iter().map(|m| format!("mcp {}", serde_json::to_string(m).unwrap_or_default())))
        .collect();
    items.sort();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    items.hash(&mut h);
    h.finish()
}

pub type BuildFn = Arc<dyn Fn(&Pending, u64) -> Report + Send + Sync>;

/// Settings of the main loop. `service()` gives the production values; tests
/// replace the report builder and configuration and turn off the sensors.
pub struct LoopOpts {
    pub verbose: bool,
    pub first_report: Duration,
    pub spool: PathBuf,
    /// Process watcher and DNS sampling.
    pub sensors: bool,
    /// Change notifications for the settings the scan reads.
    pub watch: bool,
    pub quiet: Duration,
    pub extra_gap: Duration,
    pub config: Box<dyn Fn() -> Config + Send>,
    pub build: BuildFn,
    /// Create the station key in HKLM when it is missing (service and `run`).
    pub station_key: bool,
    /// Stop reason and resume, from the service control handler.
    pub signals: Arc<Signals>,
    /// Wall clock in Unix milliseconds, compared with `Instant` to notice a resume.
    pub wall_ms: Box<dyn Fn() -> i64 + Send>,
}

impl LoopOpts {
    pub fn service(verbose: bool) -> Self {
        // The "start" report goes out within about 5 s (scan included), 1–3 s
        // apart between stations so a whole floor booting at once is spread a little.
        let first_report = Duration::from_millis(1000 + (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) % 2000) as u64);
        LoopOpts {
            verbose,
            first_report,
            spool: spool::default_path(),
            sensors: true,
            watch: true,
            quiet: QUIET,
            extra_gap: EXTRA_GAP,
            config: Box::new(Config::load),
            build: Arc::new(full_report),
            station_key: true,
            signals: Arc::new(Signals::default()),
            wall_ms: Box::new(wall_ms),
        }
    }
}

/// Czech plural: 1, 2–4, other.
fn plural(n: u64, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    match n {
        1 => one,
        2..=4 => few,
        _ => many,
    }
}

/// Agent notes about commands left out of the report. Info commands over the
/// limit are routine; a lost risky command is reported separately.
fn dropped_notes(d: Dropped) -> Vec<String> {
    let mut notes = Vec::new();
    let risky = d.risky.min(d.total);
    let info = d.total - risky;
    if risky > 0 {
        notes.push(format!(
            "POZOR: {risky} {} nad limit {} různých příkazů za interval",
            plural(risky, "rizikový příkaz nezaznamenán", "rizikové příkazy nezaznamenány", "rizikových příkazů nezaznamenáno"),
            procwatch::MAX_ACTIVITY,
        ));
    }
    if info > 0 {
        let tail = if risky == 0 { ", rizikové zachyceny všechny" } else { "" };
        notes.push(format!(
            "{info} {} nad limit {} za interval{tail}",
            plural(info, "běžný (info) příkaz nezaznamenán", "běžné (info) příkazy nezaznamenány", "běžných (info) příkazů nezaznamenáno"),
            procwatch::MAX_INFO_ACTIVITY,
        ));
    }
    notes
}

fn full_report(p: &Pending, period: u64) -> Report {
    let mut r = build_report(p.usage.clone(), p.activity.clone(), p.web.clone(), period, Dropped { total: p.dropped, risky: p.dropped_risky });
    r.web_use = p.web_use.clone();
    r
}

struct Delivered {
    installs: usize,
    findings: usize,
    activity: usize,
    scan_ms: u128,
}

/// A regular report goes out every interval; an extra one only when a
/// settings change altered the findings or MCP servers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Regular,
    Extra,
}

/// Outcome of one scan: what to watch next, the fingerprint and the delivery
/// (`Ok(None)`: an extra scan found nothing new and sent nothing).
struct Scanned {
    plan: Option<watch::Plan>,
    fp: u64,
    sent: Result<Option<Delivered>, String>,
    /// The scan without its events, for the stop report.
    inventory: Option<Report>,
}

struct InFlight {
    rx: Receiver<Scanned>,
    batch: Pending,
    kind: Kind,
    state: &'static str,
}

fn interval_s(cfg: &Config) -> u32 {
    u32::try_from(cfg.interval_min.saturating_mul(60)).unwrap_or(u32::MAX)
}

/// Stop or shutdown report: the last scan's inventory unchanged (no new scan,
/// and an older server keeps the station as it was), with the events of `p`.
fn final_report(inventory: &Report, p: &Pending, state: &'static str, cfg: &Config) -> Report {
    let mut r = inventory.clone();
    r.state = state.into();
    r.interval_s = interval_s(cfg);
    r.boot_time = win::boot_time();
    r.generated_at = now();
    r.period_seconds = (p.until - p.since).max(0) as u64;
    r.report_id = p.id.clone();
    r.usage = p.usage.clone();
    r.activity = p.activity.clone();
    r.web = p.web.clone();
    r.web_use = p.web_use.clone();
    r.errors.extend(dropped_notes(Dropped { total: p.dropped, risky: p.dropped_risky }));
    r
}

/// Scan and deliver aside, so a slow disk or a hanging server never delays a stop.
fn start_scan(cfg: Config, batch: &Pending, build: BuildFn, kind: Kind, known: Option<u64>, state: &'static str) -> Receiver<Scanned> {
    let period = (batch.until - batch.since).max(0) as u64;
    let (tx, rx) = channel();
    let job = batch.clone();
    std::thread::spawn(move || {
        let started = Instant::now();
        let (mut report, reads) = watch::record(|| build(&job, period));
        report.report_id = job.id.clone();
        report.state = state.into();
        report.interval_s = interval_s(&cfg);
        report.boot_time = win::boot_time();
        let notes = dropped_notes(Dropped { total: job.dropped, risky: job.dropped_risky });
        let inventory = Report {
            usage: Vec::new(),
            activity: Vec::new(),
            web: Vec::new(),
            web_use: Vec::new(),
            errors: report.errors.iter().filter(|e| !notes.contains(e)).cloned().collect(),
            ..report.clone()
        };
        let scan_ms = started.elapsed().as_millis();
        let plan = watch::plan_here(&reads);
        let fp = fingerprint(&report);
        let sent = if kind == Kind::Extra && known == Some(fp) {
            Ok(None)
        } else {
            send(&cfg, &report).map(|()| {
                Some(Delivered { installs: report.installs.len(), findings: report.findings.len(), activity: report.activity.len(), scan_ms })
            })
        };
        let _ = tx.send(Scanned { plan: Some(plan), fp, sent, inventory: Some(inventory) });
    });
    rx
}

/// Settings changes not yet scanned.
struct Dirty {
    first: Instant,
    last: Instant,
}

/// Events gathered since the last delivery, owned by the main loop.
struct State {
    collected: Arc<Mutex<Collected>>,
    web: HashMap<String, WebHit>,
    since: i64,
    /// A batch that was sent but not confirmed. It is resent unchanged, with
    /// its id, before any newer events, so the server can drop a duplicate.
    unsent: Option<Pending>,
}

impl State {
    /// Take the current events; the next window starts now.
    fn take(&mut self) -> Pending {
        dns::take_browsers(&mut self.web);
        let (usage, activity, dropped) = lock(&self.collected).map(|mut c| c.drain()).unwrap_or_default();
        let until = now();
        let since = std::mem::replace(&mut self.since, until);
        Pending { id: String::new(), since, until, dropped: dropped.total, dropped_risky: dropped.risky, usage, activity, web: self.web.drain().map(|(_, w)| w).collect(), web_use: webuse::take() }
    }

    /// Put back current events (never a batch that already went out).
    fn give_back(&mut self, p: Pending) {
        if p.since > 0 {
            self.since = self.since.min(p.since);
        }
        for mut w in p.web {
            self.web.entry(w.domain.clone()).and_modify(|e| {
                e.samples += w.samples;
                e.browsers.append(&mut w.browsers);
            }).or_insert(w);
        }
        webuse::give_back(p.web_use);
        if let Some(mut c) = lock(&self.collected) {
            c.restore(p.usage, p.activity, Dropped { total: p.dropped, risky: p.dropped_risky });
        }
    }

    /// The batch for the next delivery: the unconfirmed one first, otherwise
    /// the current events under a new id.
    fn next_batch(&mut self) -> Pending {
        if let Some(u) = &self.unsent {
            return u.clone();
        }
        let mut p = self.take();
        p.id = spool::new_id();
        p
    }

    /// Write both batches to the spool without consuming them; removes the file when empty.
    fn persist(&mut self, path: &std::path::Path) {
        let current = self.take();
        let s = Spool { format: 0, unsent: self.unsent.clone(), current };
        let result = spool::save(path, &s);
        let n = s.current.activity.len() + s.unsent.as_ref().map_or(0, |u| u.activity.len());
        self.give_back(s.current);
        match result {
            Ok(()) => {
                if n > 0 {
                    log!("spool uložen: {n} událostí");
                }
            }
            Err(e) => log!("zápis spoolu {} selhal: {e}", path.display()),
        }
    }
}

/// Lock without blocking forever: a stuck watcher must not hold up a stop.
fn lock(m: &Mutex<Collected>) -> Option<std::sync::MutexGuard<'_, Collected>> {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        match m.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return None,
        }
    }
}

/// Main loop shared by the service and the `run` command. Returns within
/// `STOP_BUDGET` of `stop` being set, also while a delivery is in flight;
/// undelivered events go to the spool.
pub fn agent_loop(stop: &AtomicBool, opts: LoopOpts) {
    if opts.station_key {
        ensure_station_key();
    }
    let collected = Arc::new(Mutex::new(Collected::default()));
    let mut state = State { collected: collected.clone(), web: HashMap::new(), since: now(), unsent: None };

    // This is the new version an upgrade started, or the marker is stale.
    let _ = std::fs::remove_file(upgrade_marker(&opts.spool));
    let saved = spool::load(&opts.spool);
    // A spool file exists until everything is delivered.
    let mut spooled = !saved.is_empty();
    if spooled {
        let unsent = saved.unsent.as_ref().map_or(0, |u| u.activity.len());
        log!("načten spool: {} událostí, z toho {unsent} v nepotvrzené dávce", saved.current.activity.len() + unsent);
        state.unsent = saved.unsent.filter(|u| !u.is_empty());
        state.give_back(saved.current);
    }

    let status_path = status::path_next_to(&opts.spool);
    let mut health = status::AgentStatus {
        version: proto::version(),
        pid: std::process::id(),
        started_at: now(),
        server: (opts.config)().server,
        ..Default::default()
    };
    let _ = status::save(&status_path, &health);

    let watcher_stop = Arc::new(AtomicBool::new(false));
    let (watcher_done_tx, watcher_done) = channel::<()>();
    if opts.sensors {
        let collected = collected.clone();
        let stop = watcher_stop.clone();
        let verbose = opts.verbose;
        std::thread::spawn(move || {
            let mut w = Watcher::new();
            w.verbose = verbose;
            status::set_collector(match (w.uses_etw(), w.etw_has_cmdline()) {
                (true, true) => status::COLLECTOR_ETW_KERNEL,
                (true, false) => status::COLLECTOR_ETW,
                _ => status::COLLECTOR_SNAPSHOT,
            });
            if w.measures_web_use() {
                log!("měřím provoz prohlížečů s AI službami (síťové ETW)");
            }
            let mut last = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                let dt = last.elapsed().as_secs().clamp(1, 10);
                last = Instant::now();
                if let Ok(mut c) = collected.lock() {
                    w.tick(&mut c, dt);
                }
                let next = Instant::now() + TICK;
                while Instant::now() < next && !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            drop(w);
            let _ = watcher_done_tx.send(());
        });
    } else {
        drop(watcher_done_tx);
    }

    // Settings watcher: started now, watches what the first scan reads.
    let watched = Arc::new(AtomicUsize::new(0));
    let (change_tx, changes) = sync_channel::<PathBuf>(1024);
    let (plan_tx, watch_done) = if opts.watch {
        let (tx, done) = watch::spawn(watcher_stop.clone(), change_tx, watched.clone());
        (Some(tx), Some(done))
    } else {
        drop(change_tx);
        (None, None)
    };

    let mut next_report = Instant::now() + opts.first_report;
    let mut next_dns = Instant::now() + Duration::from_secs(10);
    let mut failures = 0u32;
    let mut inflight: Option<InFlight> = None;
    let mut dirty: Option<Dirty> = None;
    let mut logged: HashMap<PathBuf, Instant> = HashMap::new();
    let mut last_extra: Option<Instant> = None;
    // Fingerprint of the last report the server confirmed.
    let mut known: Option<u64> = None;
    // State for the next report, until the server confirms one that carried it.
    let mut pending_state: &'static str = proto::state::START;
    // Send a full report now instead of at `next_report`.
    let mut resume_due = false;
    let mut clock = ClockWatch::new(Instant::now(), (opts.wall_ms)());
    // Inventory of the last scan in this run, repeated in the stop report.
    let mut last_scan: Option<Report> = None;

    while !stop.load(Ordering::SeqCst) {
        if opts.signals.resume.swap(false, Ordering::SeqCst) {
            log!("probuzení ze spánku, posílám hlášení");
            resume_due = true;
        }
        if let Some(skew) = clock.jumped(Instant::now(), (opts.wall_ms)()) {
            log!("systémové hodiny poskočily o {} s (obnova snapshotu nebo změna času), posílám hlášení", skew / 1000);
            resume_due = true;
        }
        if resume_due {
            pending_state = proto::state::RESUME;
        }
        if opts.sensors && Instant::now() >= next_dns {
            dns::sample(&mut state.web);
            next_dns = Instant::now() + DNS_EVERY;
        }
        while let Ok(path) = changes.try_recv() {
            let t = Instant::now();
            dirty.get_or_insert(Dirty { first: t, last: t }).last = t;
            if logged.get(&path).is_none_or(|at| t.duration_since(*at) >= LOG_SAME_PATH) {
                log!("změna nastavení: {}", path.display());
                logged.insert(path, t);
            }
        }
        if logged.len() > 1000 {
            logged.retain(|_, at| at.elapsed() < LOG_SAME_PATH);
        }
        if inflight.is_none() {
            let t = Instant::now();
            let kind = if t >= next_report || resume_due {
                resume_due = false;
                Some(Kind::Regular)
            } else {
                // After the changes settle (or a storm runs long), at most once per gap,
                // and only once a report went through to compare with.
                dirty.as_ref().and_then(|d| {
                    let settled = t.duration_since(d.last) >= opts.quiet || t.duration_since(d.first) >= MAX_DIRTY;
                    let allowed = last_extra.is_none_or(|at| t.duration_since(at) >= opts.extra_gap);
                    (settled && allowed && known.is_some()).then_some(Kind::Extra)
                })
            };
            if let Some(kind) = kind {
                // The scan sees every change made until now.
                dirty = None;
                let batch = state.next_batch();
                let rx = start_scan((opts.config)(), &batch, opts.build.clone(), kind, known, pending_state);
                inflight = Some(InFlight { rx, batch, kind, state: pending_state });
            }
        }
        if let Some(f) = &inflight {
            let result = match f.rx.try_recv() {
                Err(TryRecvError::Empty) => None,
                Ok(r) => Some(r),
                Err(TryRecvError::Disconnected) => Some(Scanned { plan: None, fp: 0, sent: Err("vlákno odesílání skončilo chybou".into()), inventory: None }),
            };
            if let Some(result) = result {
                let f = inflight.take().unwrap();
                if result.inventory.is_some() {
                    last_scan = result.inventory;
                }
                if let (Some(tx), Some(plan)) = (&plan_tx, result.plan) {
                    let _ = tx.send(plan);
                }
                let extra = f.kind == Kind::Extra;
                let skipped = matches!(&result.sent, Ok(None));
                let cfg = (opts.config)();
                let interval = cfg.interval_min * 60;
                match result.sent {
                    Ok(None) => {
                        // Nothing new: the events stay for the next report.
                        if state.unsent.is_none() {
                            state.give_back(f.batch);
                        }
                    }
                    Ok(Some(d)) => {
                        let what = if extra { "mimořádný report po změně nastavení" } else { "report" };
                        let tag = if f.state.is_empty() { String::new() } else { format!(" (stav {})", f.state) };
                        log!("{what}{tag} odeslán: {} nástrojů, {} nálezů, {} událostí, sken {} ms", d.installs, d.findings, d.activity, d.scan_ms);
                        failures = 0;
                        known = Some(result.fp);
                        health.note_state(f.state, now());
                        if pending_state == f.state {
                            pending_state = proto::state::REGULAR;
                        }
                        health.last_attempt = now();
                        health.last_ok = now();
                        health.last_error.clear();
                        health.failures = 0;
                        let was_retry = state.unsent.take().is_some();
                        if spooled {
                            state.persist(&opts.spool);
                            spooled = opts.spool.exists();
                        }
                        // After a backlog, deliver the newer events soon instead of waiting a whole interval.
                        let soon = Instant::now() + Duration::from_secs(5);
                        if extra {
                            // The regular interval keeps its pace.
                            last_extra = Some(Instant::now());
                            health.last_extra = now();
                            if was_retry {
                                next_report = next_report.min(soon);
                            }
                        } else {
                            next_report = if was_retry { soon } else { Instant::now() + Duration::from_secs(interval) };
                        }
                    }
                    Err(e) => {
                        log!("odeslání selhalo: {e}");
                        // The server may have stored it anyway: keep the batch intact, with its id.
                        state.unsent = Some(f.batch);
                        // Keep the backlog on disk in case the station loses power.
                        state.persist(&opts.spool);
                        spooled = true;
                        failures += 1;
                        health.last_attempt = now();
                        health.last_error = e.chars().take(300).collect();
                        health.failures = failures;
                        let backoff = Instant::now() + Duration::from_secs((60u64 << failures.min(5)).min(interval));
                        if extra {
                            last_extra = Some(Instant::now());
                            next_report = next_report.min(backoff);
                        } else {
                            next_report = backoff;
                        }
                    }
                }
                if !skipped {
                    health.server = cfg.server;
                    health.collector = status::collector();
                    health.web_traffic = status::web_traffic();
                    health.pending_events = state.unsent.as_ref().map_or(0, |u| u.activity.len());
                    health.watched = watched.load(Ordering::Relaxed);
                    let _ = status::save(&status_path, &health);
                }
            }
        }
        let n = watched.load(Ordering::Relaxed);
        if n != health.watched {
            health.watched = n;
            let _ = status::save(&status_path, &health);
        }
        std::thread::sleep(POLL);
    }

    // Stop: bounded waits only, then spool whatever was not delivered.
    let deadline = Instant::now() + STOP_BUDGET;
    watcher_stop.store(true, Ordering::Relaxed);
    let final_state = if opts.signals.shutdown.load(Ordering::SeqCst) { proto::state::SHUTDOWN } else { proto::state::STOP };
    // A delivery in flight goes first, so the stop report is the last thing
    // the server hears and repeats the newest inventory.
    if let Some(f) = inflight.take() {
        match f.rx.recv_timeout(STOP_WAIT_SEND.min(deadline.saturating_duration_since(Instant::now()))) {
            Ok(r) => {
                if r.inventory.is_some() {
                    last_scan = r.inventory;
                }
                match r.sent {
                    Ok(Some(_)) => {
                        log!("report odeslán během zastavování");
                        state.unsent = None;
                        health.note_state(f.state, now());
                    }
                    Ok(None) => {
                        if state.unsent.is_none() {
                            state.give_back(f.batch);
                        }
                    }
                    Err(e) => {
                        log!("odeslání selhalo: {e}");
                        state.unsent = Some(f.batch);
                    }
                }
            }
            Err(_) => {
                log!("odeslání nedokončeno, dávku ukládám do spoolu");
                state.unsent = Some(f.batch);
            }
        }
    }
    // Tell the server, with the events not yet delivered. Without a scan in
    // this run there is no inventory to repeat, and an empty one would clear
    // the station on a server that does not know `state`.
    let upgrade = final_state == proto::state::STOP && upgrade_pending(&opts.spool, now());
    match &last_scan {
        _ if upgrade => log!("zastavení kvůli aktualizaci agenta, hlášení o zastavení se neposílá"),
        None => log!("hlášení o zastavení neodesláno: v tomto běhu zatím neproběhl sken"),
        Some(inventory) => {
            let batch = state.next_batch();
            let cfg = (opts.config)();
            let report = final_report(inventory, &batch, final_state, &cfg);
            let limit = STOP_SEND.min(deadline.saturating_duration_since(Instant::now()));
            let (tx, rx) = channel();
            // Aside, so even a name lookup that ignores the timeouts cannot hold up the stop.
            std::thread::spawn(move || {
                let _ = tx.send(send_within(&cfg, &report, limit, limit));
            });
            let failed = match rx.recv_timeout(limit) {
                Ok(Ok(())) => {
                    log!("hlášení o zastavení odesláno (stav {final_state})");
                    health.note_state(final_state, now());
                    state.unsent = None;
                    None
                }
                Ok(Err(e)) => Some(e),
                Err(_) => Some(format!("server neodpověděl do {} ms", limit.as_millis())),
            };
            if let Some(e) = failed {
                log!("hlášení o zastavení neodesláno: {e}");
                health.last_error = format!("hlášení o zastavení neodesláno: {e}").chars().take(300).collect();
                // The server may have stored it: keep its events under the same id.
                if !batch.is_empty() {
                    state.unsent = Some(batch);
                }
            }
        }
    }
    if watcher_done.recv_timeout(deadline.saturating_duration_since(Instant::now())).is_err() && opts.sensors {
        log!("sledování procesů se nezastavilo včas");
    }
    if let Some(done) = watch_done {
        if done.recv_timeout(deadline.saturating_duration_since(Instant::now())).is_err() {
            log!("sledování změn nastavení se nezastavilo včas");
        }
    }
    // Writes the backlog, or removes the spool when everything was delivered.
    state.persist(&opts.spool);
    health.pid = 0;
    health.collector = status::collector();
    health.web_traffic = status::web_traffic();
    health.watched = watched.load(Ordering::Relaxed);
    let _ = status::save(&status_path, &health);
}

/// Ask the server's public /health endpoint for its version (no token involved).
/// Uses the same TLS settings as the reports, so a wrong pin shows here too.
fn server_health(cfg: &Config) -> Result<String, String> {
    let url = format!("{}/health", cfg.server.trim_end_matches('/'));
    let client = net::Client::new(cfg, Duration::from_secs(5), Duration::from_secs(5))?;
    let body = client.agent.get(&url).call().map_err(|e| client.explain(&url, &e))?.into_string().map_err(|e| e.to_string())?;
    Ok(serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("version").and_then(|x| x.as_str()).map(str::to_string))
        .unwrap_or_else(|| "odpovídá (starší server bez verze)".into()))
}

/// The station key line of `ao-agent status`: never the key, only its fingerprint.
fn station_key_line(found: &stationkey::Found) -> String {
    match found {
        stationkey::Found::Key(k) => format!("nastaven, {k}"),
        stationkey::Found::Missing => "chybí (vytvoří ho služba nebo `ao-agent install`)".into(),
        stationkey::Found::Invalid => "neplatný (služba vytvoří nový, na serveru pak zrušte vazbu stanice)".into(),
        stationkey::Found::Denied => "nelze přečíst (spusťte jako správce)".into(),
    }
}

/// Lines and problems about the connection settings, without contacting the server.
fn connection_lines(cfg: &Config, found: &stationkey::Found) -> (Vec<String>, Vec<&'static str>, Vec<&'static str>) {
    let mut lines = Vec::new();
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    lines.push(format!("  server:        {}", if cfg.server.is_empty() { "(nenastaven)" } else { &cfg.server }));
    lines.push(format!("  token:         {}", if cfg.token.is_empty() { "(nenastaven)" } else { "nastaven" }));
    lines.push(format!("  klíč stanice:  {}", station_key_line(found)));
    lines.push(format!("  interval:      {} min", cfg.interval_min));
    if cfg.server.is_empty() || cfg.token.is_empty() {
        problems.push("chybí ServerUrl nebo Token v HKLM\\SOFTWARE\\AIObservatory");
    }
    if matches!(found, stationkey::Found::Missing | stationkey::Found::Invalid) {
        problems.push("chybí klíč stanice");
    }
    if !cfg.server.is_empty() {
        match cfg.check() {
            Ok(()) => {
                lines.push(format!("  šifrování:     {}", net::describe(cfg)));
                if net::mode(cfg) == net::Mode::Plain {
                    warnings.push("nešifrované spojení");
                }
            }
            Err(e) => {
                lines.push(format!("  šifrování:     CHYBA NASTAVENÍ ({e})"));
                problems.push("chybné nastavení spojení");
            }
        }
    }
    (lines, problems, warnings)
}

/// SHA-256 of a file as lowercase hex, the same form as `SHA256SUMS` and
/// `Get-FileHash` (there upper case). Reads the whole file (the agent is ~2.5 MB).
fn file_sha256(path: &std::path::Path) -> std::io::Result<String> {
    Ok(proto::station::hex(&proto::station::sha256(&std::fs::read(path)?)))
}

/// `status` lines naming this program and its SHA-256, so an administrator can
/// compare the binary on the station with `SHA256SUMS` of a reproduced build.
fn binary_lines(exe: std::io::Result<PathBuf>) -> Vec<String> {
    match exe {
        Ok(p) => vec![
            format!("  program:       {}", p.display()),
            match file_sha256(&p) {
                Ok(h) => format!("  SHA-256:       {h}"),
                Err(e) => format!("  SHA-256:       nelze spočítat ({e})"),
            },
        ],
        Err(e) => vec![format!("  program:       cestu nelze zjistit ({e})")],
    }
}

fn print_status() -> i32 {
    let cfg = Config::load();
    let now = now();
    println!("AI Observatory agent {}", proto::version());
    for l in binary_lines(std::env::current_exe()) {
        println!("{l}");
    }
    println!("  služba:        {}", service::status());
    let found = stationkey::read(&stationkey::Store::machine());
    let (lines, mut problems, warnings) = connection_lines(&cfg, &found);
    for l in lines {
        println!("{l}");
    }
    match status::load(&status::path_next_to(&spool::default_path())) {
        Some(h) => {
            let running = if h.pid != 0 { format!("běží (PID {})", h.pid) } else { "zastaven".into() };
            println!("  běh agenta:    {running}, verze {}, spuštěn {}", h.version, status::age(h.started_at, now));
            println!("  procesy:       {}", status::collector_name(h.collector));
            println!("  provoz s AI:   {}", status::web_traffic_name(h.web_traffic));
            println!("  poslední pokus: {}", status::age(h.last_attempt, now));
            println!("  poslední OK:   {}", status::age(h.last_ok, now));
            for l in state_lines(&h, now) {
                println!("{l}");
            }
            if !h.last_error.is_empty() {
                println!("  poslední chyba: {} (neúspěchů po sobě: {})", h.last_error, h.failures);
                problems.push(if h.last_error.starts_with(net::PIN_MISMATCH) {
                    "poslední odeslání selhalo, otisk certifikátu nesouhlasí"
                } else {
                    "poslední odeslání selhalo"
                });
            }
            println!("  sledování změn: {}", status::places(h.watched));
            println!("  mimořádné hlášení: {}", status::age(h.last_extra, now));
            if h.pending_events > 0 {
                println!("  čeká k odeslání: {} událostí", h.pending_events);
            }
            if h.version != proto::version() {
                println!("  pozor: běžící služba má jinou verzi než tento program ({})", proto::version());
            }
            if h.collector == status::COLLECTOR_SNAPSHOT && h.pid != 0 {
                problems.push("ETW nedostupné, krátké příkazy agentů mohou chybět");
            }
            if matches!(h.web_traffic, status::WEB_NO_DNS | status::WEB_NO_NET) && h.pid != 0 {
                problems.push("provoz prohlížečů s webovými AI se neměří");
            }
        }
        None => println!("  běh agenta:    zatím žádný záznam (služba ještě neodeslala hlášení)"),
    }
    if !cfg.server.is_empty() && cfg.check().is_ok() {
        match server_health(&cfg) {
            Ok(v) => println!("  spojení:       server odpovídá, verze {v}"),
            Err(e) if e.starts_with(net::PIN_MISMATCH) => {
                println!("  spojení:       OTISK NESOUHLASÍ ({e})");
                problems.push("otisk certifikátu serveru nesouhlasí");
            }
            Err(e) => {
                println!("  spojení:       NEDOSTUPNÝ ({e})");
                problems.push("server není dostupný");
            }
        }
    }
    println!("  log:           {}", log::data_dir().join("agent.log").display());
    println!("\n{}", verdict_line(&problems, &warnings));
    if problems.is_empty() {
        0
    } else {
        1
    }
}

/// The station state the server last confirmed, for `status` (WP-25).
fn state_lines(h: &status::AgentStatus, now: i64) -> Vec<String> {
    if h.last_state_at <= 0 {
        return vec!["  odeslaný stav: zatím žádný (starší verze agenta stav neposílá)".into()];
    }
    let mut lines = vec![format!("  odeslaný stav: {} ({})", status::state_label(&h.last_state), status::age(h.last_state_at, now))];
    if !h.last_state.is_empty() || h.last_transition_at <= 0 {
        return lines;
    }
    lines.push(format!("  poslední změna: {} ({})", status::state_label(&h.last_transition), status::age(h.last_transition_at, now)));
    lines
}

/// Last line of `status`. A warning alone keeps the result "v pořádku" (exit 0).
fn verdict_line(problems: &[&str], warnings: &[&str]) -> String {
    let mut s = if problems.is_empty() { "Výsledek: v pořádku".to_string() } else { format!("Výsledek: {}", problems.join("; ")) };
    if !warnings.is_empty() {
        s.push_str(&format!(" (upozornění: {})", warnings.join("; ")));
    }
    s
}

/// "FIRMA\jan (správce přes FIRMA\IT-Admins)" for the scan summary.
fn session_text(s: &proto::Session) -> String {
    match s.local_admin {
        Some(true) if s.admin_via.is_empty() => format!("{} (správce)", s.user),
        Some(true) => format!("{} (správce přes {})", s.user, s.admin_via.join(", ")),
        Some(false) => format!("{} (bez práv správce)", s.user),
        None => format!("{} (práva nezjištěna)", s.user),
    }
}

/// Human-readable summary of a report for `ao-agent scan`.
fn scan_text(r: &Report) -> String {
    use std::fmt::Write;
    let or_dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
    let mut o = String::new();
    let _ = writeln!(o, "AI Observatory agent {} (sken, nic se neodesílá)", r.agent_version);
    let _ = writeln!(o, "  stanice:      {} ({})", r.hostname, or_dash(&r.domain));
    let _ = writeln!(o, "  systém:       {}", r.os);
    if r.computer_dn.is_empty() {
        let _ = writeln!(o, "  OU stanice:   - (mimo doménu nebo bez GPO)");
    } else {
        let _ = writeln!(o, "  OU stanice:   {}", or_dash(&r.computer_ou));
        let _ = writeln!(o, "                {}", r.computer_dn);
    }
    if r.user_ous.is_empty() {
        let _ = writeln!(o, "  OU uživatelů: -");
    } else {
        let _ = writeln!(o, "  OU uživatelů:");
        for u in &r.user_ous {
            let _ = writeln!(o, "    {}: {}", u.user, or_dash(&u.ou));
            let _ = writeln!(o, "      {}", u.dn);
        }
    }
    let users: Vec<String> = r.sessions.iter().map(session_text).collect();
    let _ = writeln!(o, "  přihlášení:   {}", if users.is_empty() { "-".into() } else { users.join(", ") });
    let _ = writeln!(o, "  správci:      {}", if r.local_admins.is_empty() { "-".into() } else { r.local_admins.join(", ") });
    let _ = writeln!(o, "  nástroje:     {}", r.installs.len());
    for i in &r.installs {
        let who = i.user.as_deref().unwrap_or("celá stanice");
        let version = i.version.as_deref().map(|v| format!(" {v}")).unwrap_or_default();
        let _ = writeln!(o, "    {}{version} ({who})", i.name);
    }
    let _ = writeln!(o, "  nálezy:       {}", r.findings.len());
    for f in &r.findings {
        let _ = writeln!(o, "    [{}] {} {}: {}", f.severity.as_str(), f.code, f.user.as_deref().unwrap_or(""), f.title);
    }
    let _ = writeln!(o, "  MCP servery:  {}", r.mcp_servers.len());
    let _ = writeln!(o, "  weby AI:      {}", r.web.len());
    for u in &r.web_use {
        let who = u.user.as_deref().unwrap_or("neznámý uživatel");
        let _ = writeln!(o, "    {} v {} ({who}): {} min, odesláno {} B, přijato {} B", u.service, u.browser, u.active_minutes, u.bytes_sent, u.bytes_received);
    }
    for e in &r.errors {
        let _ = writeln!(o, "  pozor: {e}");
    }
    o
}

fn usage_text() -> &'static str {
    "AI Observatory agent

Použití:
  ao-agent install --server http://SERVER:8080 --token TOKEN [--interval 15]
                   [--pin SHA256 | --no-pin]
                     nainstaluje službu (spusťte jako správce, GPO startup skript)
                     --pin: SHA-256 otisk certifikátu serveru pro https:// (uloží ServerCertSha256)
                     klíč stanice vytvoří jen jednou, opakovaná instalace ho nemění
  ao-agent uninstall [--purge]   odstraní službu a klíč stanice (s --purge i konfiguraci a logy)
  ao-agent status                diagnostika: služba, verze, poslední odeslání, ETW, spojení
  ao-agent scan [--json]         jednorázový sken, vypíše souhrn (s --json celé hlášení), nic neodesílá
  ao-agent send [--server URL --token T]
                                 jednorázový sken a odeslání
  ao-agent watch                 v konzoli vypisuje příkazy spouštěné AI agenty
  ao-agent run                   běží v popředí jako služba (ladění)
  ao-agent version"
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let rest = if args.len() > 2 { &args[2..] } else { &[][..] };
    let code = match cmd {
        "service" => match service::run_dispatcher() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}\nTento příkaz spouští správce služeb Windows. Pro ruční běh použijte `ao-agent run`.");
                1
            }
        },
        "install" => {
            let mut cfg = Config::load();
            match cfg.apply_flags(rest).and_then(|_| service::install(&cfg)) {
                Ok(msg) => {
                    println!("AI Observatory agent {}: {msg}", proto::version());
                    0
                }
                Err(e) => {
                    eprintln!("Instalace selhala: {e}");
                    1
                }
            }
        }
        "uninstall" => match service::uninstall(rest.iter().any(|a| a == "--purge")) {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        "status" => print_status(),
        "scan" => {
            let mut web = HashMap::new();
            dns::sample(&mut web);
            let report = build_report(vec![], vec![], web.into_values().collect(), 0, Dropped::default());
            if rest.iter().any(|a| a == "--json") {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                print!("{}", scan_text(&report));
            }
            0
        }
        "send" => {
            let mut cfg = Config::load();
            if let Err(e) = cfg.apply_flags(rest) {
                eprintln!("{e}");
                std::process::exit(2);
            }
            // As administrator the key is created if missing; without admin rights the report goes without it.
            if cfg.station_key.is_none() && win::is_elevated_or_system() {
                ensure_station_key();
                let fresh = Config::load();
                cfg.station_key = fresh.station_key;
                cfg.key_server = fresh.key_server;
            }
            if cfg.station_key.is_some() && station_key_for(&cfg).is_none() {
                println!("Klíč stanice se neposílá: {} není ServerUrl z registru ({}).", cfg.server, if cfg.key_server.is_empty() { "nenastaven" } else { &cfg.key_server });
            }
            let mut web = HashMap::new();
            dns::sample(&mut web);
            let report = build_report(vec![], vec![], web.into_values().collect(), 0, Dropped::default());
            match send(&cfg, &report) {
                Ok(()) => {
                    println!("Odesláno na {}: {} nástrojů, {} nálezů, {} MCP serverů.", cfg.server, report.installs.len(), report.findings.len(), report.mcp_servers.len());
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "watch" => {
            let mut w = Watcher::new();
            println!(
                "Sleduji procesy spouštěné AI nástroji přes {} (Ctrl+C ukončí)…",
                match (w.uses_etw(), w.etw_has_cmdline()) {
                    (true, true) => "ETW jádra",
                    (true, false) => "ETW Kernel-Process",
                    _ => "snímkování, bez práv správce",
                }
            );
            println!(
                "Provoz prohlížečů s AI službami: {}",
                if w.measures_web_use() { "měřím (vypíšu jednou za minutu)" } else { "neměřím, síťové události ETW nejsou k dispozici" }
            );
            w.verbose = true;
            let mut c = Collected::default();
            let mut last = Instant::now();
            loop {
                w.tick(&mut c, 2);
                if last.elapsed() >= Duration::from_secs(60) {
                    last = Instant::now();
                    for u in webuse::take() {
                        let who = u.user.as_deref().unwrap_or("-");
                        println!("[web] {} {} {who}: {} min, odesláno {} B, přijato {} B", u.browser, u.domain, u.active_minutes, u.bytes_sent, u.bytes_received);
                    }
                }
                std::thread::sleep(TICK);
            }
        }
        "run" => {
            if !console::install() {
                log!("obsluhu Ctrl+C se nepodařilo nastavit, spool se při ukončení nemusí zapsat");
            }
            win::lower_priority();
            agent_loop(&console::STOP, LoopOpts::service(true));
            console::DONE.store(true, Ordering::SeqCst);
            log!("ukončeno, nedoručené události jsou ve spoolu");
            0
        }
        "version" | "--version" | "-V" => {
            println!("{}", proto::version());
            0
        }
        _ => {
            println!("{}", usage_text());
            if cmd.is_empty() { 0 } else { 2 }
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod scan_text_tests {
    use super::*;

    #[test]
    fn slow_scan_summary_names_every_step() {
        let mut p = Phases::new();
        p.mark("profily");
        p.mark("instalace");
        let s = p.summary();
        assert!(s.starts_with("profily ") && s.contains(", instalace ") && s.ends_with(" ms"), "{s}");
    }

    #[test]
    fn shows_ou_inside_and_outside_domain() {
        let r = Report {
            hostname: "LAB01".into(),
            computer_dn: "CN=LAB01,OU=IT,OU=Praha,DC=firma,DC=local".into(),
            computer_ou: "Praha/IT".into(),
            user_ous: vec![proto::UserOu { user: "FIRMA\\jan".into(), dn: "CN=Jan,OU=Účetnictví,DC=firma,DC=local".into(), ou: "Účetnictví".into() }],
            ..Default::default()
        };
        let t = scan_text(&r);
        assert!(t.contains("OU stanice:   Praha/IT"), "{t}");
        assert!(t.contains("CN=LAB01,OU=IT,OU=Praha,DC=firma,DC=local"), "{t}");
        assert!(t.contains("FIRMA\\jan: Účetnictví"), "{t}");
        // Outside a domain the text says so.
        let t = scan_text(&Report { hostname: "HOME".into(), ..Default::default() });
        assert!(t.contains("mimo doménu nebo bez GPO"), "{t}");
        assert!(t.contains("OU uživatelů: -"), "{t}");
        assert!(t.contains("správci:      -"), "{t}");
    }

    #[test]
    fn shows_admin_rights_of_sessions() {
        let s = |user: &str, admin: Option<bool>, via: &[&str]| proto::Session {
            user: user.into(),
            state: "active".into(),
            local_admin: admin,
            admin_via: via.iter().map(|v| v.to_string()).collect(),
        };
        let r = Report {
            sessions: vec![
                s("FIRMA\\jan", Some(true), &["FIRMA\\IT-Admins"]),
                s("FIRMA\\eva", Some(false), &[]),
                s("FIRMA\\host", None, &[]),
                s("LAB01\\servis", Some(true), &[]),
            ],
            local_admins: vec!["FIRMA\\IT-Admins".into(), "LAB01\\Administrator".into()],
            ..Default::default()
        };
        let t = scan_text(&r);
        assert!(t.contains("FIRMA\\jan (správce přes FIRMA\\IT-Admins), FIRMA\\eva (bez práv správce), FIRMA\\host (práva nezjištěna), LAB01\\servis (správce)"), "{t}");
        assert!(t.contains("správci:      FIRMA\\IT-Admins, LAB01\\Administrator"), "{t}");
    }

    #[test]
    fn dropped_notes_tell_routine_info_from_lost_risky_commands() {
        assert!(dropped_notes(Dropped::default()).is_empty());
        assert_eq!(dropped_notes(Dropped { total: 1867, risky: 0 }),
            ["1867 běžných (info) příkazů nezaznamenáno nad limit 300 za interval, rizikové zachyceny všechny"]);
        assert_eq!(dropped_notes(Dropped { total: 3, risky: 0 }),
            ["3 běžné (info) příkazy nezaznamenány nad limit 300 za interval, rizikové zachyceny všechny"]);
        assert_eq!(dropped_notes(Dropped { total: 6, risky: 1 }), [
            "POZOR: 1 rizikový příkaz nezaznamenán nad limit 2000 různých příkazů za interval",
            "5 běžných (info) příkazů nezaznamenáno nad limit 300 za interval",
        ]);
        // A risky count larger than the total (hand-edited spool) does not underflow.
        assert_eq!(dropped_notes(Dropped { total: 2, risky: 5 }).len(), 1);
    }
}

/// Ctrl+C, Ctrl+Break and closing the console window in `ao-agent run`: stop
/// the loop like the service does, so undelivered events reach the spool.
mod console {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    pub static STOP: AtomicBool = AtomicBool::new(false);
    /// Set once the loop has returned and the spool is written.
    pub static DONE: AtomicBool = AtomicBool::new(false);

    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    /// Window closed, logoff, shutdown: Windows ends the process as soon as the
    /// handler returns (after at most ~5 s), so the handler waits for the loop.
    const CTRL_CLOSE_EVENT: u32 = 2;
    const CTRL_LOGOFF_EVENT: u32 = 5;
    const CTRL_SHUTDOWN_EVENT: u32 = 6;
    /// Below the system limit for close events, above the loop's stop budget.
    pub const CLOSE_WAIT: Duration = Duration::from_millis(4500);

    /// What the handler does for `event`; true means "handled".
    pub fn handle(event: u32, stop: &AtomicBool, done: &AtomicBool, wait: Duration) -> bool {
        match event {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                stop.store(true, Ordering::SeqCst);
                true
            }
            CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
                stop.store(true, Ordering::SeqCst);
                let until = Instant::now() + wait;
                while !done.load(Ordering::SeqCst) && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(50));
                }
                true
            }
            _ => false,
        }
    }

    unsafe extern "system" fn handler(event: u32) -> windows_sys::core::BOOL {
        handle(event, &STOP, &DONE, CLOSE_WAIT) as windows_sys::core::BOOL
    }

    pub fn install() -> bool {
        // SAFETY: registers a handler with static lifetime; called once at start.
        unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(handler), 1) != 0 }
    }
}

#[cfg(test)]
mod console_tests {
    use super::console::{handle, CLOSE_WAIT};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// Waiting for a loop that finishes is covered with the real loop in
    /// `loop_tests::stop_with_a_hanging_server_keeps_the_batch_and_a_restart_resends_it`.
    #[test]
    fn console_events_stop_the_loop_within_limits() {
        // Ctrl+C and Ctrl+Break stop without waiting (waiting would take all of CLOSE_WAIT).
        for event in [0, 1] {
            let (stop, done) = (AtomicBool::new(false), AtomicBool::new(false));
            let t = Instant::now();
            assert!(handle(event, &stop, &done, CLOSE_WAIT));
            assert!(stop.load(Ordering::SeqCst));
            assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        }
        // A loop that never finishes does not hold the handler past its limit.
        let (stop, done) = (AtomicBool::new(false), AtomicBool::new(false));
        let t = Instant::now();
        assert!(handle(6, &stop, &done, Duration::from_millis(300)));
        assert!(t.elapsed() < Duration::from_secs(1));
        // Other events are not ours.
        assert!(!handle(99, &stop, &done, CLOSE_WAIT));
    }
}

#[cfg(test)]
mod loop_tests {
    use super::*;
    use proto::Severity;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc::Sender;

    fn tmp_spool(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ao-test-loop-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("spool.json")
    }

    /// Report with the pending events only, no scan of the real station.
    fn events_only(p: &Pending, period: u64) -> Report {
        Report {
            protocol: PROTOCOL,
            hostname: "TEST-PC".into(),
            period_seconds: period,
            usage: p.usage.clone(),
            activity: p.activity.clone(),
            web: p.web.clone(),
            web_use: p.web_use.clone(),
            ..Default::default()
        }
    }

    fn opts(spool: PathBuf, port: u16) -> LoopOpts {
        LoopOpts {
            verbose: false,
            first_report: Duration::ZERO,
            spool,
            sensors: false,
            watch: false,
            quiet: QUIET,
            extra_gap: EXTRA_GAP,
            config: Box::new(move || Config { server: format!("http://127.0.0.1:{port}"), token: "test-token".into(), interval_min: 15, ..Default::default() }),
            build: Arc::new(events_only),
            station_key: false,
            signals: Arc::new(Signals::default()),
            wall_ms: Box::new(wall_ms),
        }
    }

    /// A spool with synthetic current events, as left by an earlier run.
    fn synthetic(cmd: &str) -> Spool {
        let current = Pending {
            since: now() - 600,
            until: now(),
            usage: vec![Usage { tool: "claude-code".into(), user: Some("TEST\\alice".into()), seconds: 90 }],
            activity: vec![Activity {
                ts: now() - 300,
                user: Some("TEST\\alice".into()),
                agent: "claude-code".into(),
                process: "arp.exe".into(),
                cmdline: cmd.into(),
                chain: "claude.exe > arp.exe".into(),
                tags: vec!["network-scan".into()],
                severity: Severity::High,
                count: 1,
            }],
            ..Default::default()
        };
        Spool { current, ..Default::default() }
    }

    fn body(req: &str) -> Report {
        serde_json::from_str(&req[req.find("\r\n\r\n").unwrap() + 4..]).unwrap()
    }

    /// Upper limit for helper waits only (a report arrives, the loop takes in an
    /// answer, the watcher is armed). Limits that check a requirement stay in the tests.
    const SETTLE: Duration = Duration::from_secs(30);

    /// Read timeout of the fake servers: they stop reading as soon as the body
    /// is complete, so a long one only helps a request that arrives slowly.
    const SERVER_READ: Duration = Duration::from_secs(10);

    /// Wait until `cond` holds, at most `SETTLE`.
    fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
        let until = Instant::now() + SETTLE;
        while !cond() {
            assert!(Instant::now() < until, "still waiting after {SETTLE:?}: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn status_at(spool: &std::path::Path) -> status::AgentStatus {
        status::load(&status::path_next_to(spool)).unwrap_or_default()
    }

    /// Wait until the loop has taken in the server's answer and written status.json.
    fn wait_status(spool: &std::path::Path, what: &str, cond: impl Fn(&status::AgentStatus) -> bool) {
        wait_for(what, || cond(&status_at(spool)));
    }

    /// When status.json was last written; the loop writes it after every answer.
    fn status_written(spool: &std::path::Path) -> Option<std::time::SystemTime> {
        std::fs::metadata(status::path_next_to(spool)).and_then(|m| m.modified()).ok()
    }

    /// Answers every request with `{"ok":true}` and sends it to the channel.
    fn fake_server() -> (u16, std::sync::mpsc::Receiver<String>) {
        let (port, timed) = timed_fake_server();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for (_, req) in timed {
                if tx.send(req).is_err() {
                    return;
                }
            }
        });
        (port, rx)
    }

    /// `fake_server` that also notes when each request was read, so a delayed
    /// receiver does not change the measured spacing.
    fn timed_fake_server() -> (u16, std::sync::mpsc::Receiver<(Instant, String)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx): (Sender<(Instant, String)>, _) = channel();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { return };
                s.set_read_timeout(Some(SERVER_READ)).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(h) = text.find("\r\n\r\n") {
                        let len = text[..h]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if buf.len() >= h + 4 + len {
                            break;
                        }
                    }
                }
                let _ = tx.send((Instant::now(), String::from_utf8_lossy(&buf).into_owned()));
                let body = r#"{"ok":true}"#;
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        (port, rx)
    }

    // ------------------------------------------------------------ station state (WP-25)

    /// Answers the n-th request with `answers[n]` (the last one repeats):
    /// `Some(status)`, or `None` to hold the connection without answering.
    /// Every connection has its own thread, so a hanging one blocks no other.
    fn scripted_server(answers: Vec<Option<u16>>) -> (u16, std::sync::mpsc::Receiver<(Instant, Report)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for (n, conn) in listener.incoming().enumerate() {
                let Ok(mut s) = conn else { return };
                let answer = answers[n.min(answers.len() - 1)];
                let tx = tx.clone();
                std::thread::spawn(move || {
                    s.set_read_timeout(Some(SERVER_READ)).unwrap();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 8192];
                    let done = |buf: &[u8]| {
                        let text = String::from_utf8_lossy(buf);
                        text.find("\r\n\r\n").is_some_and(|h| {
                            let len = text[..h]
                                .lines()
                                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                                .unwrap_or(0);
                            buf.len() >= h + 4 + len
                        })
                    };
                    while !done(&buf) {
                        match s.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = tx.send((Instant::now(), body(&String::from_utf8_lossy(&buf))));
                    match answer {
                        Some(code) => {
                            let body = if code == 200 { r#"{"ok":true}"# } else { r#"{"ok":false}"# };
                            let _ = write!(s, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        }
                        None => std::thread::sleep(Duration::from_secs(60)),
                    }
                });
            }
        });
        (port, rx)
    }

    /// Reports with one install, so a stop report can be checked for the repeated inventory.
    fn with_install(p: &Pending, period: u64) -> Report {
        Report { installs: vec![proto::Install { tool: "demo".into(), name: "Demo".into(), ..Default::default() }], ..events_only(p, period) }
    }

    fn state_opts(path: &std::path::Path, port: u16) -> LoopOpts {
        let mut o = opts(path.to_path_buf(), port);
        o.build = Arc::new(with_install);
        o
    }

    fn run(o: LoopOpts) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        (stop, std::thread::spawn(move || agent_loop(&s, o)))
    }

    #[test]
    fn start_report_within_5_s_and_stop_report_within_2_s() {
        let path = tmp_spool("state-stop");
        let (port, requests) = scripted_server(vec![Some(200)]);
        let mut o = state_opts(&path, port);
        // The production delay, not a test value.
        o.first_report = LoopOpts::service(false).first_report;
        assert!(o.first_report <= Duration::from_secs(3), "{:?}", o.first_report);
        let started = Instant::now();
        let (stop, runner) = run(o);
        let (at, first) = requests.recv_timeout(Duration::from_secs(5)).expect("no start report within 5 s");
        assert!(at - started < Duration::from_secs(5), "start report after {:?}", at - started);
        assert_eq!(first.state, proto::state::START);
        assert_eq!(first.interval_s, 15 * 60);
        assert!(first.boot_time > 1_500_000_000 && first.boot_time <= now(), "{}", first.boot_time);
        assert_eq!(first.installs.len(), 1);
        // The state was confirmed, so it is not repeated.
        wait_status(&path, "start state confirmed", |h| h.last_state == proto::state::START);
        let status_path = status::path_next_to(&path);

        let asked = Instant::now();
        stop.store(true, Ordering::SeqCst);
        let (at, last) = requests.recv_timeout(SETTLE).expect("no stop report");
        assert!(at - asked < Duration::from_secs(2), "stop report after {:?}", at - asked);
        runner.join().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(5), "stop took {:?}", asked.elapsed());
        assert_eq!(last.state, proto::state::STOP);
        assert_eq!((last.hostname.as_str(), last.installs.len()), ("TEST-PC", 1), "inventory must be repeated");
        assert_eq!(last.boot_time, first.boot_time);
        assert!(requests.try_recv().is_err(), "one stop report only");
        let h = status::load(&status_path).unwrap();
        assert_eq!((h.last_state.as_str(), h.last_transition.as_str(), h.pid), ("stop", "stop", 0));
        assert!(!path.exists(), "nothing undelivered, no spool");
    }

    #[test]
    fn shutdown_report_carries_undelivered_events_under_their_id() {
        let path = tmp_spool("state-shutdown");
        spool::save(&path, &synthetic("arp -a")).unwrap();
        // The start report is refused, the shutdown report accepted.
        let (port, requests) = scripted_server(vec![Some(500), Some(200)]);
        let o = state_opts(&path, port);
        let signals = o.signals.clone();
        let (stop, runner) = run(o);
        let (_, first) = requests.recv_timeout(SETTLE).expect("no start report");
        assert_eq!((first.state.as_str(), first.activity.len()), ("start", 1));
        wait_status(&path, "refusal taken in", |h| h.failures >= 1);
        signals.shutting_down();
        stop.store(true, Ordering::SeqCst);
        // The loop itself bounds the shutdown report (`STOP_SEND`); this only waits for it.
        let (_, last) = requests.recv_timeout(SETTLE).expect("no shutdown report");
        runner.join().unwrap();
        assert_eq!(last.state, proto::state::SHUTDOWN);
        assert_eq!(last.report_id, first.report_id, "the undelivered batch keeps its id");
        assert_eq!(last.activity[0].cmdline, "arp -a");
        assert_eq!(last.usage[0].seconds, 90);
        assert_eq!(last.installs.len(), 1);
        assert!(!path.exists(), "events delivered with the shutdown report, no spool");
    }

    #[test]
    fn stop_with_a_hanging_server_keeps_the_batch_and_a_restart_resends_it() {
        let path = tmp_spool("state-hang");
        spool::save(&path, &synthetic("whoami /all")).unwrap();
        // The start report is refused (events stay), the stop report never answered.
        let (port, requests) = scripted_server(vec![Some(500), None]);
        let (stop, done) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (s, d, o) = (stop.clone(), done.clone(), state_opts(&path, port));
        let runner = std::thread::spawn(move || {
            agent_loop(&s, o);
            d.store(true, Ordering::SeqCst);
        });
        let (_, first) = requests.recv_timeout(SETTLE).expect("no start report");
        wait_status(&path, "refusal taken in", |h| h.failures >= 1);
        // Closing the console: the handler returns only after the loop is done.
        let asked = Instant::now();
        assert!(console::handle(2, &stop, &done, console::CLOSE_WAIT));
        assert!(done.load(Ordering::SeqCst), "handler returned before the spool was written");
        let took = asked.elapsed();
        assert!(took < STOP_BUDGET + Duration::from_millis(800), "stop took {took:?}, budget {STOP_BUDGET:?}");
        let (_, last) = requests.recv_timeout(SETTLE).expect("no stop report");
        assert_eq!(last.state, proto::state::STOP);
        runner.join().unwrap();
        let kept = spool::load(&path);
        let unsent = kept.unsent.expect("events lost");
        assert_eq!((unsent.id.as_str(), unsent.activity[0].cmdline.as_str()), (first.report_id.as_str(), "whoami /all"));
        assert_eq!(unsent.usage[0].seconds, 90);
        assert!(kept.current.is_empty(), "batch must not be merged into newer events");
        let h = status::load(&status::path_next_to(&path)).unwrap();
        assert!(h.last_error.starts_with("hlášení o zastavení neodesláno"), "{}", h.last_error);
        assert_ne!(h.last_state, proto::state::STOP);

        // After a restart the same batch goes out again under the same id, then the spool is gone.
        let (port, requests) = scripted_server(vec![Some(200)]);
        let (stop, runner) = run(state_opts(&path, port));
        let (_, again) = requests.recv_timeout(SETTLE).expect("no start report");
        assert_eq!((again.report_id.as_str(), again.activity[0].cmdline.as_str()), (first.report_id.as_str(), "whoami /all"));
        wait_for("spool removed after delivery", || !path.exists());
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        assert!(!path.exists(), "nothing left, so stop must not write a spool");
    }

    #[test]
    fn stop_for_an_upgrade_sends_no_stop_report_but_keeps_the_events() {
        let path = tmp_spool("state-upgrade");
        let (port, requests) = scripted_server(vec![Some(200)]);
        // A marker left over from an earlier, failed install is removed at start.
        std::fs::write(upgrade_marker(&path), now().to_string()).unwrap();
        let (stop, runner) = run(state_opts(&path, port));
        requests.recv_timeout(SETTLE).expect("no start report");
        assert!(!upgrade_marker(&path).exists(), "stale marker not removed at start");
        wait_status(&path, "start state confirmed", |h| h.last_state == proto::state::START);
        // `install` of a new version, just before it stops the service.
        std::fs::write(upgrade_marker(&path), now().to_string()).unwrap();
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        assert!(requests.recv_timeout(Duration::from_millis(500)).is_err(), "no stop report during an upgrade");

        // A marker older than five minutes is ignored: the stop report goes out.
        // The new run writes a fresh status.json before its start report, so this
        // waits for its own confirmation, not the one left by the first run.
        let (stop, runner) = run(state_opts(&path, port));
        requests.recv_timeout(SETTLE).expect("no start report");
        wait_status(&path, "start state confirmed", |h| h.last_state == proto::state::START);
        std::fs::write(upgrade_marker(&path), (now() - 10 * 60).to_string()).unwrap();
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        assert_eq!(requests.recv_timeout(SETTLE).expect("no stop report").1.state, proto::state::STOP);
        assert!(upgrade_pending(&path, now() - 10 * 60 + 1) && !upgrade_pending(&path, now()));
        assert!(!upgrade_pending(&tmp_spool("state-no-marker"), now()));
    }

    #[test]
    fn stop_before_the_first_scan_sends_nothing() {
        let path = tmp_spool("state-early");
        let (port, requests) = scripted_server(vec![Some(200)]);
        let mut o = state_opts(&path, port);
        o.first_report = Duration::from_secs(60);
        let (stop, runner) = run(o);
        // The loop has started (it writes status.json first), the scan is a minute away.
        wait_for("loop started", || status_written(&path).is_some());
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        // An empty inventory would clear the station on a server that ignores `state`.
        assert!(requests.recv_timeout(Duration::from_millis(500)).is_err());
    }

    #[test]
    fn clock_jump_and_power_resume_send_a_full_resume_report() {
        let path = tmp_spool("state-resume");
        let (port, requests) = scripted_server(vec![Some(200)]);
        let offset = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let mut o = state_opts(&path, port);
        let off = offset.clone();
        o.wall_ms = Box::new(move || wall_ms() + off.load(Ordering::SeqCst));
        let signals = o.signals.clone();
        let (stop, runner) = run(o);
        let (_, first) = requests.recv_timeout(SETTLE).expect("no start report");
        assert_eq!(first.state, proto::state::START);
        wait_status(&path, "start state confirmed", |h| h.last_state == proto::state::START);

        // A minute is ordinary clock correction: nothing is sent.
        offset.fetch_add(60_000, Ordering::SeqCst);
        assert!(requests.recv_timeout(Duration::from_millis(1500)).is_err(), "a small correction is not a resume");

        // A virtual machine restored from a snapshot: the clock jumps ahead, also backwards.
        for jump in [10 * 60_000, -3 * 3_600_000] {
            let written = status_written(&path);
            let at = Instant::now();
            offset.fetch_add(jump, Ordering::SeqCst);
            let (got, r) = requests.recv_timeout(SETTLE).expect("no resume report");
            assert!(got - at < Duration::from_secs(2), "resume report after {:?}", got - at);
            assert_eq!(r.state, proto::state::RESUME, "jump {jump}");
            assert_eq!(r.installs.len(), 1, "a resume report is a full one");
            assert_ne!(r.report_id, first.report_id);
            // The answer is taken in before the next jump (the state stays `resume`).
            wait_for("resume answer taken in", || status_written(&path) != written);
            assert_eq!(status_at(&path).last_state, proto::state::RESUME);
        }

        // Woken from sleep.
        let written = status_written(&path);
        signals.resumed();
        let (_, r) = requests.recv_timeout(SETTLE).expect("no report after the power event");
        assert_eq!(r.state, proto::state::RESUME);
        wait_for("resume answer taken in", || status_written(&path) != written);
        assert_eq!(status_at(&path).last_state, proto::state::RESUME);
        assert!(requests.try_recv().is_err(), "one report per resume");

        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        assert_eq!(requests.recv_timeout(SETTLE).expect("no stop report").1.state, proto::state::STOP);
    }

    #[test]
    fn clock_watch_tells_a_jump_from_drift() {
        let t0 = Instant::now();
        let mut c = ClockWatch::new(t0, 1_000_000);
        // Both clocks advance together, or with a small correction.
        assert_eq!(c.jumped(t0 + Duration::from_secs(10), 1_010_000), None);
        assert_eq!(c.jumped(t0 + Duration::from_secs(20), 1_020_000 + 90_000), None);
        // The wall clock moved 5 minutes more than the monotonic one.
        assert_eq!(c.jumped(t0 + Duration::from_secs(21), 1_111_000 + 300_000), Some(300_000));
        // Backwards: restored without time sync.
        assert_eq!(c.jumped(t0 + Duration::from_secs(22), 1_412_000 - 600_000), Some(-600_000));
        // After a jump the new clock is the reference.
        assert_eq!(c.jumped(t0 + Duration::from_secs(23), 813_000), None);
    }

    #[test]
    fn status_shows_the_last_state() {
        let now = 1_800_000_000;
        let none = status::AgentStatus::default();
        assert_eq!(state_lines(&none, now), vec!["  odeslaný stav: zatím žádný (starší verze agenta stav neposílá)"]);
        let mut h = status::AgentStatus::default();
        h.note_state(proto::state::START, now - 600);
        assert_eq!(state_lines(&h, now), vec!["  odeslaný stav: start agenta (před 10 min)"]);
        h.note_state(proto::state::REGULAR, now - 60);
        assert_eq!(
            state_lines(&h, now),
            vec!["  odeslaný stav: běžné hlášení (před 1 min)", "  poslední změna: start agenta (před 10 min)"]
        );
        h.note_state(proto::state::SHUTDOWN, now - 5);
        assert_eq!(state_lines(&h, now), vec!["  odeslaný stav: vypnutí nebo restart Windows (před 5 s)"]);
    }

    // ------------------------------------------------------------ station key (WP-14)

    /// Answers every request with `status` and the request echoed in the body,
    /// like a careless proxy would. Requests go to the channel.
    fn echo_server(status: u16) -> (u16, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { return };
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let req = net::tests::read_request(&mut s);
                let body = if status == 200 { r#"{"ok":true}"#.to_string() } else { format!("refused: {}", req.replace("\r\n", " ")) };
                let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = tx.send(req);
            }
        });
        (port, rx)
    }

    fn keyed(port: u16, key: &stationkey::StationKey) -> Config {
        let server = format!("http://127.0.0.1:{port}");
        Config { key_server: server.clone(), server, token: "test-token-1234567890".into(), interval_min: 15, station_key: Some(key.clone()), ..Default::default() }
    }

    #[test]
    fn report_carries_the_station_key_header() {
        let key = stationkey::StationKey::from_bytes([0x5a; 32]);
        let (port, rx) = echo_server(200);
        send(&keyed(port, &key), &Report { hostname: "TEST-PC".into(), ..Default::default() }).unwrap();
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let head = &req[..req.find("\r\n\r\n").unwrap()];
        let line = head.lines().find(|l| l.to_ascii_lowercase().starts_with("x-ao-station-key:")).expect("no station key header");
        let value = line.split_once(':').unwrap().1.trim();
        assert_eq!(value, key.wire());
        assert_eq!(proto::station::fingerprint(value).unwrap(), key.fingerprint());
        assert!(head.contains("Authorization: Bearer test-token-1234567890"));
        // The key is not part of the report body.
        assert!(!req[head.len()..].contains(key.wire()));

        // Without a key the report goes as from an older agent.
        let mut cfg = keyed(port, &key);
        cfg.station_key = None;
        send(&cfg, &Report::default()).unwrap();
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!req.to_ascii_lowercase().contains("x-ao-station-key"), "{req}");
    }

    #[test]
    fn station_key_is_not_sent_to_another_server() {
        // `send --server http://lab:8080` or AO_SERVER: the lab server gets the token it was given, not the key.
        let key = stationkey::StationKey::from_bytes([0x77; 32]);
        let (lab, rx) = echo_server(200);
        let mut cfg = keyed(lab, &key);
        cfg.key_server = "http://ao.firma.local:8080".into();
        assert!(station_key_for(&cfg).is_none());
        send(&cfg, &Report::default()).unwrap();
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!req.to_ascii_lowercase().contains("x-ao-station-key") && !req.contains(key.wire()), "{req}");
        // The same server written differently still gets it, another scheme does not.
        cfg.key_server = format!(" HTTP://127.0.0.1:{lab}/ ");
        assert!(station_key_for(&cfg).is_some());
        cfg.key_server = format!("https://127.0.0.1:{lab}");
        assert!(station_key_for(&cfg).is_none());
        // No ServerUrl in the registry: nothing to compare with, no key.
        cfg.key_server.clear();
        assert!(station_key_for(&cfg).is_none());
    }

    #[test]
    fn station_key_never_reaches_log_or_status() {
        let key = stationkey::StationKey::from_bytes([0xc3; 32]);
        // The server refuses and echoes the whole request, header included.
        let (port, rx) = echo_server(403);
        let e = send(&keyed(port, &key), &Report::default()).unwrap_err();
        assert!(e.starts_with("server vrátil 403"), "{e}");
        assert!(!e.contains(key.wire()) && !e.contains("test-token-1234567890"), "{e}");
        assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap().contains(key.wire()), "server must have seen the key");

        // Through the service loop: the error lands in the log and in status.json.
        let path = tmp_spool("keylog");
        spool::save(&path, &synthetic("whoami")).unwrap();
        let mut o = opts(path.clone(), port);
        let k = key.clone();
        o.config = Box::new(move || keyed(port, &k));
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let runner = std::thread::spawn(move || agent_loop(&s, o));
        rx.recv_timeout(Duration::from_secs(10)).expect("agent sent nothing");
        let status_path = status::path_next_to(&path);
        let until = Instant::now() + Duration::from_secs(5);
        while status::load(&status_path).is_none_or(|h| h.last_error.is_empty()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        let raw = std::fs::read_to_string(&status_path).unwrap();
        assert!(raw.contains("server vrátil 403: server odmítl klíč stanice"), "{raw}");
        let log = log::CAPTURED.lock().unwrap().clone();
        assert!(log.contains("server vrátil 403: server odmítl klíč stanice"), "loop did not log the failure");
        // The echoed body is not read at all.
        assert!(!raw.contains("refused") && !log.contains("refused:"), "response body stored");
        let spooled = std::fs::read_to_string(&path).unwrap_or_default();
        for (what, text) in [("status.json", &raw), ("log", &log), ("spool", &spooled)] {
            assert!(!text.contains(key.wire()), "station key in {what}");
            assert!(!text.to_ascii_lowercase().contains(&key.wire()[..16]), "part of the key in {what}");
        }

        // `ao-agent status` shows only the fingerprint.
        let (lines, problems, warnings) = connection_lines(&keyed(port, &key), &stationkey::Found::Key(key.clone()));
        let text = lines.join("\n");
        assert!(text.contains(&format!("klíč stanice:  nastaven, otisk {}", key.short())), "{text}");
        assert!(!text.contains(key.wire()) && !text.contains("test-token-1234567890"), "{text}");
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(warnings, vec!["nešifrované spojení"]);
        assert!(text.contains("šifrování:     NEŠIFROVANÉ SPOJENÍ"), "{text}");
    }

    /// Answers one request with `status` and the body of a server before WP-35.
    fn old_server(status: u16, body: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else { return };
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = net::tests::read_request(&mut s);
            let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        });
        port
    }

    #[test]
    fn refusal_reason_comes_from_the_status_code() {
        let key = stationkey::StationKey::from_bytes([0x42; 32]);
        let old = r#"{"ok":false,"message":"TEXT ZE SERVERU","error":"station key mismatch"}"#;
        let cases = [
            (401, true, "neplatný token"),
            (403, true, "server odmítl klíč stanice – je potřeba zrušit vazbu"),
            (403, false, "server odmítl hlášení bez klíče stanice"),
            (400, true, "hlášení odmítnuto jako chybné"),
            (413, true, "hlášení je příliš velké"),
            (429, true, "server přetížen"),
            (503, true, "server přetížen"),
            (500, true, "chyba na serveru"),
            (418, true, "neočekávaná odpověď serveru"),
        ];
        for (code, with_key, reason) in cases {
            for body in [old, r#"{"ok":false}"#, ""] {
                let mut cfg = keyed(old_server(code, body), &key);
                if !with_key { cfg.station_key = None; }
                let e = send(&cfg, &Report::default()).unwrap_err();
                assert!(e.starts_with(&format!("server vrátil {code}: {reason}")), "{code} {with_key}: {e}");
                assert_eq!(e, format!("server vrátil {code}: {}", refusal(code, with_key)));
                assert!(!e.contains("TEXT ZE SERVERU") && !e.contains("mismatch"), "{e}");
            }
        }
        // An older server's acknowledgement with a message still counts as delivered.
        for body in [r#"{"ok":true,"message":"přijato"}"#, r#"{"ok":true}"#] {
            send(&keyed(old_server(200, body), &key), &Report::default()).unwrap();
        }
    }

    #[test]
    fn status_shows_sha256_of_the_program() {
        let dir = std::env::temp_dir().join(format!("ao-binhash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("ao-agent.exe");
        std::fs::write(&exe, b"abc").unwrap();
        let lines = binary_lines(Ok(exe.clone()));
        assert_eq!(lines[0], format!("  program:       {}", exe.display()));
        // Known answer, the same value as `sha256sum` and `Get-FileHash` print.
        assert_eq!(lines[1], "  SHA-256:       ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::fs::remove_file(&exe).unwrap();
        assert!(binary_lines(Ok(exe)).join("\n").contains("nelze spočítat"));
        let gone = binary_lines(Err(std::io::Error::other("x")));
        assert_eq!(gone, vec!["  program:       cestu nelze zjistit (x)".to_string()]);
        // The test binary itself: what `current_exe` gives must hash.
        let own = binary_lines(std::env::current_exe());
        assert!(own[1].len() == "  SHA-256:       ".len() + 64, "{own:?}");
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn report_carries_sha256_of_the_program_or_nothing() {
        let dir = std::env::temp_dir().join(format!("ao-reporthash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("ao-agent.exe");
        std::fs::write(&exe, b"abc").unwrap();
        assert_eq!(own_sha256(Ok(exe.clone())), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        // A file that cannot be read, or no path at all: the field stays empty.
        std::fs::remove_file(&exe).unwrap();
        assert_eq!(own_sha256(Ok(exe)), "");
        assert_eq!(own_sha256(Err(std::io::Error::other("x"))), "");
        let _ = std::fs::remove_dir(&dir);
        // The running program, the same value as `ao-agent status` prints, read once.
        let own = agent_sha256();
        assert_eq!(own, file_sha256(&std::env::current_exe().unwrap()).unwrap());
        assert!(own.len() == 64 && own.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{own}");
        assert!(std::ptr::eq(own, agent_sha256()), "computed more than once");
        // The stop report repeats it from the last scan.
        let scan = Report { agent_sha256: own.into(), ..Default::default() };
        let stop = final_report(&scan, &Pending::default(), proto::state::STOP, &Config::default());
        assert_eq!(stop.agent_sha256, own);
    }

    #[test]
    fn status_lines_for_key_and_transport() {
        let pin = "bd725797b9655e88330ead5a7ee284f5aa133368479af9371130df599f93f7b8";
        let mut cfg = Config { server: "https://ao.firma.local".into(), token: "t".repeat(20), pin: pin.into(), ..Default::default() };
        let (lines, problems, warnings) = connection_lines(&cfg, &stationkey::Found::Missing);
        let text = lines.join("\n");
        assert!(text.contains("TLS s ověřením otisku certifikátu bd72 5797 b965 5e88"), "{text}");
        assert!(warnings.is_empty());
        assert_eq!(problems, vec!["chybí klíč stanice"]);
        let (lines, problems, _) = connection_lines(&cfg, &stationkey::Found::Denied);
        assert!(lines.join("\n").contains("nelze přečíst (spusťte jako správce)"));
        assert!(problems.is_empty());
        cfg.pin.clear();
        assert!(connection_lines(&cfg, &stationkey::Found::Denied).0.join("\n").contains("veřejných certifikačních autorit"));
        // A pin with http:// is a configuration error, not just a warning.
        cfg.server = "http://ao:8080".into();
        cfg.pin = pin.into();
        let (lines, problems, _) = connection_lines(&cfg, &stationkey::Found::Denied);
        assert!(lines.join("\n").contains("CHYBA NASTAVENÍ"), "{lines:?}");
        assert_eq!(problems, vec!["chybné nastavení spojení"]);
        assert_eq!(verdict_line(&[], &["nešifrované spojení"]), "Výsledek: v pořádku (upozornění: nešifrované spojení)");
        assert_eq!(verdict_line(&["a", "b"], &[]), "Výsledek: a; b");
    }

    #[test]
    fn pin_mismatch_shows_in_status_error() {
        let (port, _rx) = net::tests::tls_server(net::tests::CERT_B, net::tests::KEY_B, 200);
        let key = stationkey::StationKey::from_bytes([0x11; 32]);
        let mut cfg = keyed(port, &key);
        cfg.server = format!("https://127.0.0.1:{port}");
        cfg.key_server = cfg.server.clone();
        cfg.pin = net::tests::fp(net::tests::CERT_A);
        let e = send(&cfg, &Report::default()).unwrap_err();
        assert!(e.starts_with(net::PIN_MISMATCH), "{e}");
        let e = server_health(&cfg).unwrap_err();
        assert!(e.starts_with(net::PIN_MISMATCH), "{e}");
        // The right pin delivers over TLS with the key header.
        cfg.pin = net::tests::fp(net::tests::CERT_B);
        send(&cfg, &Report::default()).unwrap();
    }

    // ------------------------------------------------------------ settings watch

    fn put_file(p: &std::path::Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        // Retried while a scan has the file open.
        let until = Instant::now() + SETTLE;
        while let Err(e) = std::fs::write(p, text) {
            assert!(Instant::now() < until, "cannot write {}: {e}", p.display());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Scan of synthetic profiles and policies only, nothing of the real station.
    fn synthetic_build(profiles: Arc<Mutex<Vec<PathBuf>>>, policy_root: PathBuf) -> BuildFn {
        Arc::new(move |p: &Pending, period: u64| {
            let profs: Vec<win::Profile> = profiles
                .lock()
                .unwrap()
                .iter()
                .map(|d| win::Profile { user: format!("TEST\\{}", d.file_name().unwrap().to_string_lossy()), dir: d.clone(), sid: String::new() })
                .collect();
            let cfg = configs::scan_with(&profs, &policy::read_from(&policy::tests::sources(&policy_root, None)));
            Report { findings: cfg.findings, mcp_servers: cfg.mcp, ..events_only(p, period) }
        })
    }

    struct Station {
        root: PathBuf,
        profiles: Arc<Mutex<Vec<PathBuf>>>,
        spool: PathBuf,
    }

    impl Station {
        fn new(name: &str, users: &[&str]) -> Station {
            let spool = tmp_spool(&format!("watch-{name}"));
            let root = spool.parent().unwrap().to_path_buf();
            let dirs: Vec<PathBuf> = users.iter().map(|u| root.join("Users").join(u)).collect();
            for d in &dirs {
                std::fs::create_dir_all(d).unwrap();
            }
            Station { root, profiles: Arc::new(Mutex::new(dirs)), spool }
        }

        fn home(&self, user: &str) -> PathBuf {
            self.root.join("Users").join(user)
        }

        fn start(&self, port: u16, gap: Duration) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
            let mut o = opts(self.spool.clone(), port);
            o.watch = true;
            o.extra_gap = gap;
            o.build = synthetic_build(self.profiles.clone(), self.root.clone());
            let stop = Arc::new(AtomicBool::new(false));
            let s = stop.clone();
            (stop, std::thread::spawn(move || agent_loop(&s, o)))
        }

        fn status(&self) -> status::AgentStatus {
            status::load(&status::path_next_to(&self.spool)).unwrap_or_default()
        }

        /// Wait until the watcher covers more than `than` places.
        fn watched_more_than(&self, than: usize) -> usize {
            wait_for(&format!("watcher covers more than {than} places"), || self.status().watched > than);
            self.status().watched
        }
    }

    fn codes(r: &Report) -> Vec<String> {
        r.findings.iter().map(|f| format!("{}@{}", f.code, f.user.as_deref().unwrap_or(""))).collect()
    }

    const BYPASS: &str = r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#;
    const ASK: &str = r#"{"permissions":{"defaultMode":"default"}}"#;

    #[test]
    fn risky_setting_on_and_off_is_reported_both_ways() {
        let st = Station::new("toggle", &["alice"]);
        let (port, requests) = fake_server();
        let (stop, runner) = st.start(port, Duration::from_secs(4));
        let first = body(&requests.recv_timeout(SETTLE).expect("no first report"));
        assert!(first.findings.is_empty(), "{:?}", codes(&first));
        st.watched_more_than(0);

        // On for three seconds, then off again.
        let settings = st.home("alice").join(".claude\\settings.json");
        let on = Instant::now();
        put_file(&settings, BYPASS);
        let r = body(&requests.recv_timeout(SETTLE).expect("change not reported"));
        let took = on.elapsed();
        assert!(took < Duration::from_secs(5), "reported after {took:?}");
        assert_eq!(codes(&r), vec!["claude.bypass-permissions@TEST\\alice"]);
        assert_eq!(r.report_id.len(), 32);
        assert_ne!(r.report_id, first.report_id);
        std::thread::sleep(Duration::from_secs(3).saturating_sub(on.elapsed()));
        put_file(&settings, ASK);
        let r = body(&requests.recv_timeout(SETTLE).expect("removal not reported"));
        assert!(r.findings.is_empty(), "{:?}", codes(&r));
        assert!(st.status().last_extra > 0);
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        // Only the stop report follows, with the last scan's findings and no new scan.
        // It was sent last, so nothing can follow it.
        let last = body(&requests.recv_timeout(SETTLE).expect("no stop report"));
        assert_eq!(last.state, proto::state::STOP);
        assert!(last.findings.is_empty(), "{:?}", codes(&last));
        assert!(requests.try_recv().is_err(), "no more reports expected");
    }

    #[test]
    fn storm_of_changes_gives_at_most_one_extra_report_per_gap() {
        let gap = Duration::from_secs(5);
        let st = Station::new("storm", &["alice"]);
        let (port, requests) = timed_fake_server();
        let (stop, runner) = st.start(port, gap);
        body(&requests.recv_timeout(SETTLE).expect("no first report").1);
        st.watched_more_than(0);

        // About 1000 writes a minute for 12 s, alternating a risky and a safe mode.
        let settings = st.home("alice").join(".claude\\settings.json");
        // Collect while the storm runs; the server noted the arrival times.
        let got = Arc::new(Mutex::new(Vec::<(Instant, Report)>::new()));
        let sink = got.clone();
        let collector = std::thread::spawn(move || {
            while let Ok((at, req)) = requests.recv_timeout(Duration::from_secs(12)) {
                sink.lock().unwrap().push((at, body(&req)));
            }
        });
        let started = Instant::now();
        let mut i = 0u32;
        while started.elapsed() < Duration::from_secs(12) {
            put_file(&settings, if i % 2 == 0 { BYPASS } else { r#"{"permissions":{"defaultMode":"acceptEdits"}}"# });
            i += 1;
            std::thread::sleep(Duration::from_millis(60));
        }
        let last = if (i - 1) % 2 == 0 { "claude.bypass-permissions" } else { "claude.accept-edits" };
        // The collector ends 12 s after the last report.
        collector.join().unwrap();
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        let got = got.lock().unwrap();
        assert!(!got.is_empty() && got.len() <= 3, "{} extra reports for {i} writes", got.len());
        for w in got.windows(2) {
            let apart = w[1].0.duration_since(w[0].0);
            assert!(apart + Duration::from_millis(300) >= gap, "extra reports only {apart:?} apart");
        }
        // The merged changes end in the state that was written last.
        let (_, final_report) = got.last().unwrap();
        assert_eq!(final_report.findings.iter().map(|f| f.code.as_str()).collect::<Vec<_>>(), vec![last]);
    }

    #[test]
    fn unrelated_change_sends_nothing_but_picks_up_a_new_profile() {
        let st = Station::new("unrelated", &["alice"]);
        let settings = st.home("alice").join(".claude\\settings.json");
        put_file(&settings, r#"{"permissions":{"defaultMode":"bypassPermissions"},"theme":"dark"}"#);
        let (port, requests) = fake_server();
        let (stop, runner) = st.start(port, Duration::from_secs(4));
        let first = body(&requests.recv_timeout(SETTLE).expect("no first report"));
        assert_eq!(codes(&first), vec!["claude.bypass-permissions@TEST\\alice"]);
        let before = st.watched_more_than(0);

        // A new user signs in; the scan after the next change picks the profile up.
        let bob = st.home("bob");
        std::fs::create_dir_all(&bob).unwrap();
        st.profiles.lock().unwrap().push(bob.clone());
        for theme in ["light", "dark", "solarized"] {
            put_file(&settings, &format!(r#"{{"permissions":{{"defaultMode":"bypassPermissions"}},"theme":"{theme}"}}"#));
            std::thread::sleep(Duration::from_millis(700));
        }
        // An unread file in a watched folder does not even start a scan.
        put_file(&st.home("alice").join(".claude\\history.jsonl"), "{}\n");
        assert!(requests.recv_timeout(Duration::from_secs(6)).is_err(), "a report was sent for an unrelated change");
        assert_eq!(st.status().last_extra, 0);
        st.watched_more_than(before);

        put_file(&bob.join(".codex\\config.toml"), "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n");
        let r = body(&requests.recv_timeout(SETTLE).expect("change in the new profile not reported"));
        assert_eq!(codes(&r), vec!["claude.bypass-permissions@TEST\\alice", "codex.yolo@TEST\\bob"]);
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
    }

    #[test]
    fn stop_is_fast_while_watching_during_changes() {
        let users: Vec<String> = (0..30).map(|i| format!("user{i}")).collect();
        let st = Station::new("stop", &users.iter().map(String::as_str).collect::<Vec<_>>());
        for u in &users {
            put_file(&st.home(u).join(".claude\\settings.json"), ASK);
        }
        let (port, requests) = fake_server();
        let (stop, runner) = st.start(port, Duration::from_secs(30));
        body(&requests.recv_timeout(SETTLE).expect("no first report"));
        st.watched_more_than(30);
        // Keep writing while the service stops.
        let writing = Arc::new(AtomicBool::new(true));
        let (w, file) = (writing.clone(), st.home("user0").join(".claude\\settings.json"));
        let writer = std::thread::spawn(move || {
            let mut i = 0;
            while w.load(Ordering::SeqCst) {
                put_file(&file, if i % 2 == 0 { BYPASS } else { ASK });
                i += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        std::thread::sleep(Duration::from_secs(1));
        let asked = Instant::now();
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        let took = asked.elapsed();
        writing.store(false, Ordering::SeqCst);
        writer.join().unwrap();
        assert!(took < Duration::from_secs(5), "stop took {took:?}");
        assert_eq!(st.status().watched, 0, "the watcher thread did not finish");
        assert_eq!(st.status().pid, 0);
    }

    #[test]
    fn service_uses_the_agreed_limits() {
        let o = LoopOpts::service(false);
        assert!(o.watch);
        assert!(o.station_key, "the service creates a missing station key");
        assert_eq!((o.quiet, o.extra_gap), (Duration::from_secs(2), Duration::from_secs(30)));
    }

    /// CPU time and working set of this process.
    fn usage_now() -> (Duration, usize, usize) {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let ft = |f: FILETIME| Duration::from_nanos(((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) * 100);
        unsafe {
            let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
            GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u);
            let mut m = PROCESS_MEMORY_COUNTERS { cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32, ..Default::default() };
            K32GetProcessMemoryInfo(GetCurrentProcess(), &mut m, m.cb);
            (ft(k) + ft(u), m.WorkingSetSize, m.PeakWorkingSetSize)
        }
    }

    /// Manual: `cargo test --release -- --ignored --nocapture watch_cost`. Scans
    /// 20 synthetic profiles with risky settings and synthetic policies only
    /// (`synthetic_build`, nothing of this station is read; reports go to
    /// 127.0.0.1), idles 60 s, then a separate process writes one synthetic
    /// settings file 1000 times a minute for 60 s.
    #[test]
    #[ignore = "manual measurement, about two minutes"]
    fn watch_cost_measurement() {
        let users: Vec<String> = std::iter::once("alice".to_string()).chain((1..20).map(|i| format!("user{i}"))).collect();
        let st = Station::new("cost", &users.iter().map(String::as_str).collect::<Vec<_>>());
        for u in users.iter().skip(1) {
            let home = st.home(u);
            put_file(&home.join(".claude\\settings.json"), BYPASS);
            put_file(&home.join(".codex\\config.toml"), "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n");
            put_file(&home.join(".claude.json"), r#"{"mcpServers":{"kali":{"command":"docker","args":["run","kali-mcp"]}}}"#);
        }
        let settings = st.home("alice").join(".claude\\settings.json");
        put_file(&settings, r#"{"theme":"dark"}"#);
        let (port, requests) = fake_server();
        let mut o = opts(st.spool.clone(), port);
        o.watch = true;
        o.build = synthetic_build(st.profiles.clone(), st.root.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let runner = std::thread::spawn(move || agent_loop(&s, o));
        requests.recv_timeout(Duration::from_secs(60)).expect("no first report");
        let n = st.watched_more_than(0);
        let phase = |name: &str, secs: u64, f: &dyn Fn()| {
            let (cpu0, _, _) = usage_now();
            let t0 = Instant::now();
            f();
            std::thread::sleep(Duration::from_secs(secs).saturating_sub(t0.elapsed()));
            let (cpu1, ws, peak) = usage_now();
            let wall = t0.elapsed();
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
            let pct = cpu1.saturating_sub(cpu0).as_secs_f64() / wall.as_secs_f64() * 100.0;
            println!(
                "{name}: CPU {:.2} s za {:.0} s = {pct:.2} % jednoho jádra ({:.3} % ze {cores} jader), RAM {:.1} MB, špička {:.1} MB",
                cpu1.saturating_sub(cpu0).as_secs_f64(),
                wall.as_secs_f64(),
                pct / cores,
                ws as f64 / 1048576.0,
                peak as f64 / 1048576.0
            );
        };
        println!("sledováno míst: {n}");
        phase("klid", 60, &|| {});
        let target = settings.display().to_string();
        phase("bouře 1000 zápisů/min", 60, &|| {
            let script = format!(
                "for($i=0;$i -lt 1000;$i++){{[IO.File]::WriteAllText('{target}','{{\"theme\":\"t'+$i+'\"}}'); Start-Sleep -Milliseconds 55}}"
            );
            let _ = std::process::Command::new("powershell.exe").args(["-NoProfile", "-Command", &script]).spawn();
        });
        let extra = requests.try_iter().count();
        println!("hlášení během měření: {extra} (nesouvisející změny nemají posílat nic)");
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
    }

}
