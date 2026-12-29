//! AI Observatory agent for Windows.
//!
//! Send-only: the agent opens connections to the configured server and never
//! accepts commands or configuration from it.

mod adctx;
#[cfg(test)]
mod advice_check;
mod browser;
mod catalog;
mod config;
mod configs;
mod dns;
mod etw;
mod inventory;
#[macro_use]
mod log;
mod policy;
mod procwatch;
mod rules;
mod service;
mod sidnames;
mod spool;
mod status;
mod win;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proto::{Activity, Report, Session, Usage, WebHit, PROTOCOL};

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
    let installs = inventory::scan(&profiles, &mut findings);
    phases.mark("instalace");
    let cfg = configs::scan(&profiles);
    phases.mark("konfigurace");
    findings.extend(cfg.findings);
    findings.extend(browser::scan(&profiles));
    phases.mark("prohlížeče");
    let mut errors = cfg.errors;
    errors.extend(dropped_notes(dropped));
    if !win::is_elevated_or_system() {
        errors.push("agent neběží jako SYSTEM, ostatní profily nemusely být čitelné".into());
    }
    let ad = adctx::read();
    phases.mark("OU z GPO");
    let (hostname, domain, os) = (win::hostname(), win::dns_domain(), win::os_version());
    let sessions = win::sessions().into_iter().map(|s| Session { user: s.user, state: s.state }).collect();
    phases.mark("stanice a relace");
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
        sessions,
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
    }
}

pub fn send(cfg: &Config, report: &Report) -> Result<(), String> {
    if cfg.server.is_empty() {
        return Err("není nastaven server (ServerUrl)".into());
    }
    let url = format!("{}/api/v1/report", cfg.server.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirects(0)
        .build();
    match agent.post(&url).set("Authorization", &format!("Bearer {}", cfg.token)).send_json(report) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Err(format!("server vrátil {code}: {}", body.chars().take(200).collect::<String>()))
        }
        Err(e) => Err(format!("spojení se serverem {url}: {e}")),
    }
}

/// How long a stop may wait for a delivery already in flight.
const STOP_WAIT_SEND: Duration = Duration::from_secs(2);
/// Total time from a stop request to the spool being written.
const STOP_BUDGET: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_millis(200);

/// Settings of the main loop. `service()` gives the production values; tests
/// replace the report builder and configuration and turn off the sensors.
pub struct LoopOpts {
    pub verbose: bool,
    pub first_report: Duration,
    pub spool: PathBuf,
    /// Process watcher and DNS sampling.
    pub sensors: bool,
    pub config: Box<dyn Fn() -> Config + Send>,
    pub build: fn(&Pending, u64) -> Report,
}

impl LoopOpts {
    pub fn service(verbose: bool) -> Self {
        // Spread 300 stations over the first minutes after boot.
        let first_report = if verbose {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(20 + (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) % 100) as u64)
        };
        LoopOpts { verbose, first_report, spool: spool::default_path(), sensors: true, config: Box::new(Config::load), build: full_report }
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
    build_report(p.usage.clone(), p.activity.clone(), p.web.clone(), period, Dropped { total: p.dropped, risky: p.dropped_risky })
}

struct Delivered {
    installs: usize,
    findings: usize,
    activity: usize,
    scan_ms: u128,
}

struct InFlight {
    rx: Receiver<Result<Delivered, String>>,
    batch: Pending,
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
        let (usage, activity, dropped) = lock(&self.collected).map(|mut c| c.drain()).unwrap_or_default();
        let until = now();
        let since = std::mem::replace(&mut self.since, until);
        Pending { id: String::new(), since, until, dropped: dropped.total, dropped_risky: dropped.risky, usage, activity, web: self.web.drain().map(|(_, w)| w).collect() }
    }

    /// Put back current events (never a batch that already went out).
    fn give_back(&mut self, p: Pending) {
        if p.since > 0 {
            self.since = self.since.min(p.since);
        }
        for w in p.web {
            self.web.entry(w.domain.clone()).and_modify(|e| e.samples += w.samples).or_insert(w);
        }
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
    let collected = Arc::new(Mutex::new(Collected::default()));
    let mut state = State { collected: collected.clone(), web: HashMap::new(), since: now(), unsent: None };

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

    let mut next_report = Instant::now() + opts.first_report;
    let mut next_dns = Instant::now() + Duration::from_secs(10);
    let mut failures = 0u32;
    let mut inflight: Option<InFlight> = None;

    while !stop.load(Ordering::SeqCst) {
        if opts.sensors && Instant::now() >= next_dns {
            dns::sample(&mut state.web);
            next_dns = Instant::now() + DNS_EVERY;
        }
        if inflight.is_none() && Instant::now() >= next_report {
            let cfg = (opts.config)();
            let batch = state.next_batch();
            let period = (batch.until - batch.since).max(0) as u64;
            let (tx, rx) = channel();
            let (job, build) = (batch.clone(), opts.build);
            // Scan and delivery run aside, so a slow disk or a hanging server never delays a stop.
            std::thread::spawn(move || {
                let started = Instant::now();
                let mut report = build(&job, period);
                report.report_id = job.id.clone();
                let scan_ms = started.elapsed().as_millis();
                let result = send(&cfg, &report).map(|()| Delivered {
                    installs: report.installs.len(),
                    findings: report.findings.len(),
                    activity: report.activity.len(),
                    scan_ms,
                });
                let _ = tx.send(result);
            });
            inflight = Some(InFlight { rx, batch });
        }
        if let Some(f) = &inflight {
            let result = match f.rx.try_recv() {
                Err(TryRecvError::Empty) => None,
                Ok(r) => Some(r),
                Err(TryRecvError::Disconnected) => Some(Err("vlákno odesílání skončilo chybou".into())),
            };
            if let Some(result) = result {
                let f = inflight.take().unwrap();
                let cfg = (opts.config)();
                let interval = cfg.interval_min * 60;
                health.last_attempt = now();
                health.server = cfg.server;
                health.collector = status::collector();
                match result {
                    Ok(d) => {
                        log!("report odeslán: {} nástrojů, {} nálezů, {} událostí, sken {} ms", d.installs, d.findings, d.activity, d.scan_ms);
                        failures = 0;
                        health.last_ok = now();
                        health.last_error.clear();
                        health.failures = 0;
                        let was_retry = state.unsent.take().is_some();
                        if spooled {
                            state.persist(&opts.spool);
                            spooled = opts.spool.exists();
                        }
                        // After a backlog, deliver the newer events soon instead of waiting a whole interval.
                        let wait = if was_retry { Duration::from_secs(5) } else { Duration::from_secs(interval) };
                        next_report = Instant::now() + wait;
                    }
                    Err(e) => {
                        log!("odeslání selhalo: {e}");
                        // The server may have stored it anyway: keep the batch intact, with its id.
                        state.unsent = Some(f.batch);
                        // Keep the backlog on disk in case the station loses power.
                        state.persist(&opts.spool);
                        spooled = true;
                        failures += 1;
                        health.last_error = e.chars().take(300).collect();
                        health.failures = failures;
                        let backoff = (60u64 << failures.min(5)).min(interval);
                        next_report = Instant::now() + Duration::from_secs(backoff);
                    }
                }
                health.pending_events = state.unsent.as_ref().map_or(0, |u| u.activity.len());
                let _ = status::save(&status_path, &health);
            }
        }
        std::thread::sleep(POLL);
    }

    // Stop: bounded waits only, then spool whatever was not delivered.
    let deadline = Instant::now() + STOP_BUDGET;
    watcher_stop.store(true, Ordering::Relaxed);
    if let Some(f) = inflight.take() {
        match f.rx.recv_timeout(STOP_WAIT_SEND) {
            Ok(Ok(_)) => {
                log!("report odeslán během zastavování");
                state.unsent = None;
            }
            Ok(Err(e)) => {
                log!("odeslání selhalo: {e}");
                state.unsent = Some(f.batch);
            }
            Err(_) => {
                log!("odeslání nedokončeno, dávku ukládám do spoolu");
                state.unsent = Some(f.batch);
            }
        }
    }
    if watcher_done.recv_timeout(deadline.saturating_duration_since(Instant::now())).is_err() && opts.sensors {
        log!("sledování procesů se nezastavilo včas");
    }
    // Writes the backlog, or removes the spool when everything was delivered.
    state.persist(&opts.spool);
    health.pid = 0;
    health.collector = status::collector();
    let _ = status::save(&status_path, &health);
}

/// Ask the server's public /health endpoint for its version (no token involved).
fn server_health(server: &str) -> Result<String, String> {
    let url = format!("{}/health", server.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).redirects(0).build();
    let body = agent.get(&url).call().map_err(|e| format!("{e}"))?.into_string().map_err(|e| e.to_string())?;
    Ok(serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("version").and_then(|x| x.as_str()).map(str::to_string))
        .unwrap_or_else(|| "odpovídá (starší server bez verze)".into()))
}

fn print_status() -> i32 {
    let cfg = Config::load();
    let now = now();
    let mut problems = Vec::new();
    println!("AI Observatory agent {}", proto::version());
    println!("  služba:        {}", service::status());
    println!("  server:        {}", if cfg.server.is_empty() { "(nenastaven)" } else { &cfg.server });
    println!("  token:         {}", if cfg.token.is_empty() { "(nenastaven)" } else { "nastaven" });
    println!("  interval:      {} min", cfg.interval_min);
    if cfg.server.is_empty() || cfg.token.is_empty() {
        problems.push("chybí ServerUrl nebo Token v HKLM\\SOFTWARE\\AIObservatory");
    }
    match status::load(&status::path_next_to(&spool::default_path())) {
        Some(h) => {
            let running = if h.pid != 0 { format!("běží (PID {})", h.pid) } else { "zastaven".into() };
            println!("  běh agenta:    {running}, verze {}, spuštěn {}", h.version, status::age(h.started_at, now));
            println!("  procesy:       {}", status::collector_name(h.collector));
            println!("  poslední pokus: {}", status::age(h.last_attempt, now));
            println!("  poslední OK:   {}", status::age(h.last_ok, now));
            if !h.last_error.is_empty() {
                println!("  poslední chyba: {} (neúspěchů po sobě: {})", h.last_error, h.failures);
                problems.push("poslední odeslání selhalo");
            }
            if h.pending_events > 0 {
                println!("  čeká k odeslání: {} událostí", h.pending_events);
            }
            if h.version != proto::version() {
                println!("  pozor: běžící služba má jinou verzi než tento program ({})", proto::version());
            }
            if h.collector == status::COLLECTOR_SNAPSHOT && h.pid != 0 {
                problems.push("ETW nedostupné, krátké příkazy agentů mohou chybět");
            }
        }
        None => println!("  běh agenta:    zatím žádný záznam (služba ještě neodeslala hlášení)"),
    }
    if !cfg.server.is_empty() {
        match server_health(&cfg.server) {
            Ok(v) => println!("  spojení:       server odpovídá, verze {v}"),
            Err(e) => {
                println!("  spojení:       NEDOSTUPNÝ ({e})");
                problems.push("server není dostupný");
            }
        }
    }
    println!("  log:           {}", log::data_dir().join("agent.log").display());
    if problems.is_empty() {
        println!("\nVýsledek: v pořádku");
        0
    } else {
        println!("\nVýsledek: {}", problems.join("; "));
        1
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
    let users: Vec<&str> = r.sessions.iter().map(|s| s.user.as_str()).collect();
    let _ = writeln!(o, "  přihlášení:   {}", if users.is_empty() { "-".into() } else { users.join(", ") });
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
    for e in &r.errors {
        let _ = writeln!(o, "  pozor: {e}");
    }
    o
}

fn usage_text() -> &'static str {
    "AI Observatory agent

Použití:
  ao-agent install --server http://SERVER:8080 --token TOKEN [--interval 15]
                     nainstaluje službu (spusťte jako správce, GPO startup skript)
  ao-agent uninstall [--purge]   odstraní službu (a s --purge i konfiguraci a logy)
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
            w.verbose = true;
            let mut c = Collected::default();
            loop {
                w.tick(&mut c, 2);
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
    /// `loop_tests::ctrl_c_during_delivery_writes_the_spool`.
    #[test]
    fn console_events_stop_the_loop_within_limits() {
        // Ctrl+C and Ctrl+Break stop without waiting.
        for event in [0, 1] {
            let (stop, done) = (AtomicBool::new(false), AtomicBool::new(false));
            let t = Instant::now();
            assert!(handle(event, &stop, &done, CLOSE_WAIT));
            assert!(stop.load(Ordering::SeqCst));
            assert!(t.elapsed() < Duration::from_millis(100));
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
            ..Default::default()
        }
    }

    fn opts(spool: PathBuf, port: u16) -> LoopOpts {
        LoopOpts {
            verbose: false,
            first_report: Duration::ZERO,
            spool,
            sensors: false,
            config: Box::new(move || Config { server: format!("http://127.0.0.1:{port}"), token: "test-token".into(), interval_min: 15 }),
            build: events_only,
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

    fn start(path: &std::path::Path, port: u16) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let stop = Arc::new(AtomicBool::new(false));
        let (s, o) = (stop.clone(), opts(path.to_path_buf(), port));
        (stop, std::thread::spawn(move || agent_loop(&s, o)))
    }

    /// Reads one request and either answers `{"ok":true}` or never answers.
    fn fake_server(answer: bool) -> (u16, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx): (Sender<String>, _) = channel();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { return };
                s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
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
                let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
                if answer {
                    let body = r#"{"ok":true}"#;
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                } else {
                    // Hold the connection open without answering.
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        });
        (port, rx)
    }

    #[test]
    fn unconfirmed_batch_survives_restart_and_keeps_its_id() {
        let path = tmp_spool("hang");
        spool::save(&path, &synthetic("arp -a")).unwrap();

        // 1. The server takes the request and never answers; the service is stopped meanwhile.
        let (port, requests) = fake_server(false);
        let (stop, runner) = start(&path, port);
        let first = body(&requests.recv_timeout(Duration::from_secs(10)).expect("agent sent nothing"));
        assert_eq!(first.activity[0].cmdline, "arp -a");
        assert_eq!(first.report_id.len(), 32);
        let asked = Instant::now();
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        let took = asked.elapsed();
        assert!(took < Duration::from_secs(5), "stop took {took:?}");
        let kept = spool::load(&path);
        let unsent = kept.unsent.as_ref().expect("in-flight batch not spooled");
        assert_eq!(unsent.id, first.report_id);
        assert_eq!(unsent.activity[0].cmdline, "arp -a");
        assert_eq!(unsent.usage[0].seconds, 90);
        assert!(kept.current.is_empty(), "batch must not be merged into newer events");

        // 2. After a restart the same batch goes out again under the same id, then the spool is gone.
        let (port, requests) = fake_server(true);
        let (stop, runner) = start(&path, port);
        let again = body(&requests.recv_timeout(Duration::from_secs(10)).expect("agent sent nothing"));
        assert_eq!(again.report_id, first.report_id);
        assert_eq!(again.activity[0].cmdline, "arp -a");
        let until = Instant::now() + Duration::from_secs(5);
        while path.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!path.exists(), "spool not removed after delivery");
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        assert!(!path.exists(), "nothing left, so stop must not write a spool");
    }

    #[test]
    fn ctrl_c_during_delivery_writes_the_spool() {
        let path = tmp_spool("ctrlc");
        spool::save(&path, &synthetic("ping -n 1 127.0.0.1")).unwrap();
        let (port, requests) = fake_server(false);
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let (s, d, o) = (stop.clone(), done.clone(), opts(path.clone(), port));
        let runner = std::thread::spawn(move || {
            agent_loop(&s, o);
            d.store(true, Ordering::SeqCst);
        });
        requests.recv_timeout(Duration::from_secs(10)).expect("agent sent nothing");
        // Closing the console: the handler returns only after the loop is done.
        assert!(console::handle(2, &stop, &done, console::CLOSE_WAIT));
        assert!(done.load(Ordering::SeqCst), "handler returned before the spool was written");
        runner.join().unwrap();
        let kept = spool::load(&path);
        assert_eq!(kept.unsent.expect("in-flight batch not spooled").activity[0].cmdline, "ping -n 1 127.0.0.1");
    }

    #[test]
    fn refused_delivery_keeps_batch_once() {
        // Nothing listens on this port: the connection is refused at once.
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let path = tmp_spool("refused");
        spool::save(&path, &synthetic("whoami /all")).unwrap();
        let (stop, runner) = start(&path, port);
        std::thread::sleep(Duration::from_secs(2));
        stop.store(true, Ordering::SeqCst);
        runner.join().unwrap();
        let kept = spool::load(&path);
        let unsent = kept.unsent.expect("failed batch not kept");
        assert_eq!(unsent.id.len(), 32);
        assert_eq!(unsent.activity.len(), 1, "events lost after a failed delivery");
        assert_eq!(unsent.usage[0].seconds, 90);
        assert!(kept.current.usage.is_empty(), "usage counted twice");
    }
}
