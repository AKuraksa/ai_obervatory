//! AI Observatory agent for Windows.
//!
//! Send-only: the agent opens connections to the configured server and never
//! accepts commands or configuration from it.

mod catalog;
mod config;
mod configs;
mod dns;
mod etw;
mod inventory;
#[macro_use]
mod log;
mod procwatch;
mod rules;
mod service;
mod win;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proto::{Activity, Report, Session, Usage, WebHit, PROTOCOL};

use config::Config;
use procwatch::{Collected, Watcher};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TICK: Duration = Duration::from_secs(2);
const DNS_EVERY: Duration = Duration::from_secs(300);

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Build a full report: fresh inventory plus the events gathered since the last delivery.
pub fn build_report(usage: Vec<Usage>, activity: Vec<Activity>, web: Vec<WebHit>, period: u64, dropped: u64) -> Report {
    let profiles = win::profiles();
    let mut findings = Vec::new();
    let installs = inventory::scan(&profiles, &mut findings);
    let cfg = configs::scan(&profiles);
    findings.extend(cfg.findings);
    let mut errors = cfg.errors;
    if dropped > 0 {
        errors.push(format!("{dropped} událostí zahozeno kvůli limitu"));
    }
    if !win::is_elevated_or_system() {
        errors.push("agent neběží jako SYSTEM, ostatní profily nemusely být čitelné".into());
    }
    Report {
        protocol: PROTOCOL,
        agent_version: VERSION.into(),
        hostname: win::hostname(),
        domain: win::dns_domain(),
        os: win::os_version(),
        generated_at: now(),
        period_seconds: period,
        sessions: win::sessions().into_iter().map(|s| Session { user: s.user, state: s.state }).collect(),
        profiles: profiles.iter().map(|p| p.user.clone()).collect(),
        installs,
        findings,
        mcp_servers: cfg.mcp,
        usage,
        activity,
        web,
        errors,
    }
}

pub fn send(cfg: &Config, report: &Report) -> Result<(), String> {
    if cfg.server.is_empty() {
        return Err("není nastaven server (ServerUrl)".into());
    }
    let url = format!("{}/api/v1/report", cfg.server.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).redirects(0).build();
    match agent.post(&url).set("Authorization", &format!("Bearer {}", cfg.token)).send_json(report) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Err(format!("server vrátil {code}: {}", body.chars().take(200).collect::<String>()))
        }
        Err(e) => Err(format!("spojení se serverem {url}: {e}")),
    }
}

/// Main loop shared by the service and the `run` command.
pub fn agent_loop(stop: &AtomicBool, verbose: bool) {
    win::lower_priority();
    let collected = Arc::new(Mutex::new(Collected::default()));

    let watcher_stop = Arc::new(AtomicBool::new(false));
    let watcher = {
        let collected = collected.clone();
        let stop = watcher_stop.clone();
        std::thread::spawn(move || {
            let mut w = Watcher::new();
            w.verbose = verbose;
            let mut last = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                let dt = last.elapsed().as_secs().clamp(1, 10);
                last = Instant::now();
                if let Ok(mut c) = collected.lock() {
                    w.tick(&mut c, dt);
                }
                std::thread::sleep(TICK);
            }
        })
    };

    let mut web: HashMap<String, WebHit> = HashMap::new();
    // Spread 300 stations over the first minutes after boot.
    let jitter = if verbose {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(20 + (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) % 100) as u64)
    };
    let mut next_report = Instant::now() + jitter;
    let mut next_dns = Instant::now() + Duration::from_secs(10);
    let mut window_start = Instant::now();
    let mut failures = 0u32;

    while !stop.load(Ordering::SeqCst) {
        if Instant::now() >= next_dns {
            dns::sample(&mut web);
            next_dns = Instant::now() + DNS_EVERY;
        }
        if Instant::now() >= next_report {
            let cfg = Config::load();
            let (usage, activity, dropped) = collected.lock().map(|mut c| c.drain()).unwrap_or_default();
            let web_list: Vec<WebHit> = web.values().cloned().collect();
            let period = window_start.elapsed().as_secs();
            let started = Instant::now();
            let report = build_report(usage, activity, web_list, period, dropped);
            let scan_ms = started.elapsed().as_millis();
            match send(&cfg, &report) {
                Ok(()) => {
                    log!("report odeslán: {} nástrojů, {} nálezů, {} událostí, sken {} ms", report.installs.len(), report.findings.len(), report.activity.len(), scan_ms);
                    web.clear();
                    window_start = Instant::now();
                    failures = 0;
                    next_report = Instant::now() + Duration::from_secs(cfg.interval_min * 60);
                }
                Err(e) => {
                    log!("odeslání selhalo: {e}");
                    if let Ok(mut c) = collected.lock() {
                        c.restore(report.usage, report.activity);
                    }
                    failures += 1;
                    let backoff = (60u64 << failures.min(5)).min(cfg.interval_min * 60);
                    next_report = Instant::now() + Duration::from_secs(backoff);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    watcher_stop.store(true, Ordering::Relaxed);
    let _ = watcher.join();
}

fn usage_text() -> &'static str {
    "AI Observatory agent

Použití:
  ao-agent install --server http://SERVER:8080 --token TOKEN [--interval 15]
                     nainstaluje službu (spusťte jako správce, GPO startup skript)
  ao-agent uninstall [--purge]   odstraní službu (a s --purge i konfiguraci a logy)
  ao-agent status                stav služby a konfigurace
  ao-agent scan                  jednorázový sken, vypíše JSON (nic neodesílá)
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
                    println!("AI Observatory agent {VERSION}: {msg}");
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
        "status" => {
            let cfg = Config::load();
            println!("verze:    {VERSION}");
            println!("služba:   {}", service::status());
            println!("server:   {}", if cfg.server.is_empty() { "(nenastaven)" } else { &cfg.server });
            println!("token:    {}", if cfg.token.is_empty() { "(nenastaven)" } else { "nastaven" });
            println!("interval: {} min", cfg.interval_min);
            println!("log:      {}", log::data_dir().join("agent.log").display());
            0
        }
        "scan" => {
            let mut web = HashMap::new();
            dns::sample(&mut web);
            let report = build_report(vec![], vec![], web.into_values().collect(), 0, 0);
            println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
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
            let report = build_report(vec![], vec![], web.into_values().collect(), 0, 0);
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
                if w.uses_etw() { "ETW" } else { "snímkování, bez práv správce" }
            );
            w.verbose = true;
            let mut c = Collected::default();
            loop {
                w.tick(&mut c, 2);
                std::thread::sleep(TICK);
            }
        }
        "run" => {
            let stop = AtomicBool::new(false);
            agent_loop(&stop, true);
            0
        }
        "version" | "--version" | "-V" => {
            println!("{VERSION}");
            0
        }
        _ => {
            println!("{}", usage_text());
            if cmd.is_empty() { 0 } else { 2 }
        }
    };
    std::process::exit(code);
}
