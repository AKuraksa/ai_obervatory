//! Process start events from ETW: the kernel process provider (with the
//! command line), else Microsoft-Windows-Kernel-Process.
//!
//! Requires administrator or SYSTEM rights. Catches processes that live for
//! milliseconds (ping, whoami, arp), which periodic snapshots miss.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

use ferrisetw::parser::Parser;
use ferrisetw::provider::{kernel_providers, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{KernelTrace, TraceTrait, UserTrace};
use ferrisetw::EventRecord;

use crate::win;

const KERNEL_PROCESS: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
const KEYWORD_PROCESS: u64 = 0x10;
const SESSION_NAME: &str = "AIObservatoryAgent";
const KERNEL_SESSION_NAME: &str = "AIObservatoryAgentKernel";

pub struct Start {
    pub pid: u32,
    pub ppid: u32,
    pub session: u32,
    /// Lowercase image: an NT path such as \device\harddiskvolume3\windows\system32\ping.exe
    /// (Kernel-Process) or only the file name (kernel provider).
    pub image: String,
    /// From the event (kernel provider) or read right after it; None if the
    /// process already ended.
    pub cmdline: Option<String>,
}

pub struct Etw {
    _trace: Trace,
    kernel: bool,
}

/// Held only so that Drop stops the session.
#[allow(dead_code)]
enum Trace {
    Kernel(KernelTrace),
    User(UserTrace),
}

impl Etw {
    /// True when events carry the command line (kernel process provider).
    pub fn has_cmdline(&self) -> bool {
        self.kernel
    }
}

/// Starts the kernel process provider in its own system logger session
/// (Windows 8+), whose start events carry the command line, so it is known
/// even for a process that lived for milliseconds. If that session cannot
/// start or delivers nothing, falls back to Microsoft-Windows-Kernel-Process,
/// whose events have no command line (it is read from the live process).
pub fn start(tx: Sender<Start>) -> Result<Etw, String> {
    match start_kernel(tx.clone()) {
        Ok(etw) => return Ok(etw),
        Err(e) => crate::log!("ETW jádra nedostupné ({e}), používám Kernel-Process bez příkazových řádků"),
    }
    start_user(tx)
}

fn stop_leftover(name: &str) {
    // A session left over from a crashed agent blocks the name; stop it first.
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("logman")
        .creation_flags(0x0800_0000)
        .args(["stop", name, "-ets"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn start_kernel(tx: Sender<Start>) -> Result<Etw, String> {
    // The session replays running processes (rundown, opcode 3) when it
    // starts; seeing them proves that events arrive and parse.
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    let callback = move |record: &EventRecord, locator: &SchemaLocator| {
        let opcode = record.opcode();
        if opcode != 1 && opcode != 3 {
            return;
        }
        let Ok(schema) = locator.event_schema(record) else { return };
        let parser = Parser::create(record, &schema);
        let pid: u32 = parser.try_parse("ProcessId").unwrap_or(0);
        if pid == 0 {
            return;
        }
        counter.fetch_add(1, Ordering::Relaxed);
        if opcode != 1 {
            return;
        }
        let ppid: u32 = parser.try_parse("ParentId").unwrap_or(0);
        let session: u32 = parser.try_parse("SessionId").unwrap_or(0);
        let cmdline = parser
            .try_parse::<String>("CommandLine")
            .ok()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| win::command_line(pid));
        // ImageFileName is only the file name; the full path comes from the
        // process when the name needs it (see catalog::needs_details).
        let image: String = parser.try_parse("ImageFileName").unwrap_or_default();
        let _ = tx.send(Start { pid, ppid, session, image: image.to_lowercase(), cmdline });
    };
    let provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER).add_callback(callback).build();
    stop_leftover(KERNEL_SESSION_NAME);
    let (trace, handle) = KernelTrace::new()
        .named(KERNEL_SESSION_NAME.to_string())
        .enable(provider)
        .start()
        .map_err(|e| format!("{e:?}"))?;
    std::thread::spawn(move || {
        let _ = KernelTrace::process_from_handle(handle);
    });
    for _ in 0..50 {
        if seen.load(Ordering::Relaxed) > 0 {
            return Ok(Etw { _trace: Trace::Kernel(trace), kernel: true });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("žádné události do 5 s".into())
}

fn start_user(tx: Sender<Start>) -> Result<Etw, String> {
    let callback = move |record: &EventRecord, locator: &SchemaLocator| {
        if record.event_id() != 1 {
            return;
        }
        let Ok(schema) = locator.event_schema(record) else { return };
        let parser = Parser::create(record, &schema);
        let pid: u32 = parser.try_parse("ProcessID").unwrap_or(0);
        if pid == 0 {
            return;
        }
        let ppid: u32 = parser.try_parse("ParentProcessID").unwrap_or(0);
        let session: u32 = parser.try_parse("SessionID").unwrap_or(0);
        let image: String = parser.try_parse("ImageName").unwrap_or_default();
        let cmdline = win::command_line(pid);
        let _ = tx.send(Start { pid, ppid, session, image: image.to_lowercase(), cmdline });
    };
    let provider = Provider::by_guid(KERNEL_PROCESS).any(KEYWORD_PROCESS).add_callback(callback).build();
    stop_leftover(SESSION_NAME);
    let (trace, handle) = UserTrace::new()
        .named(SESSION_NAME.to_string())
        .enable(provider)
        .start()
        .map_err(|e| format!("ETW: {e:?}"))?;
    std::thread::spawn(move || {
        let _ = UserTrace::process_from_handle(handle);
    });
    Ok(Etw { _trace: Trace::User(trace), kernel: false })
}

const DNS_CLIENT: u128 = 0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d;
const DNS_SESSION_NAME: &str = "AIObservatoryAgentDns";
/// DNS-Client "query called" and "query completed". Both are logged in the
/// process that asks (dnsapi.dll), so the event header carries its PID.
const DNS_QUERY_EVENTS: [u16; 2] = [3006, 3008];

/// A process asked the system resolver for a catalog domain.
pub struct DnsQuery {
    pub pid: u32,
    pub domain: &'static str,
}

/// Held only so that Drop stops the session.
pub struct DnsTrace {
    _trace: UserTrace,
}

/// Starts Microsoft-Windows-DNS-Client in its own session. Only names in the
/// catalog leave the callback; other names are neither kept nor sent.
pub fn start_dns(tx: Sender<DnsQuery>) -> Result<DnsTrace, String> {
    let callback = move |record: &EventRecord, locator: &SchemaLocator| {
        if !DNS_QUERY_EVENTS.contains(&record.event_id()) {
            return;
        }
        let Ok(schema) = locator.event_schema(record) else { return };
        let parser = Parser::create(record, &schema);
        let Ok(name) = parser.try_parse::<String>("QueryName") else { return };
        if let Some(domain) = crate::dns::domain_of(&name.to_lowercase()) {
            let _ = tx.send(DnsQuery { pid: record.process_id(), domain });
        }
    };
    let provider = Provider::by_guid(DNS_CLIENT).add_callback(callback).build();
    stop_leftover(DNS_SESSION_NAME);
    let (trace, handle) = UserTrace::new()
        .named(DNS_SESSION_NAME.to_string())
        .enable(provider)
        .start()
        .map_err(|e| format!("ETW DNS: {e:?}"))?;
    std::thread::spawn(move || {
        let _ = UserTrace::process_from_handle(handle);
    });
    Ok(DnsTrace { _trace: trace })
}
