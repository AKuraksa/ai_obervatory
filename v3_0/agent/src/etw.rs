//! Process start events from the Microsoft-Windows-Kernel-Process ETW provider.
//!
//! Requires administrator or SYSTEM rights. Catches processes that live for
//! milliseconds (ping, whoami, arp), which periodic snapshots miss.

use std::sync::mpsc::Sender;

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceTrait, UserTrace};
use ferrisetw::EventRecord;

use crate::win;

const KERNEL_PROCESS: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
const KEYWORD_PROCESS: u64 = 0x10;
const SESSION_NAME: &str = "AIObservatoryAgent";

pub struct Start {
    pub pid: u32,
    pub ppid: u32,
    pub session: u32,
    /// Lowercase NT image path, e.g. \device\harddiskvolume3\windows\system32\ping.exe
    pub image: String,
    /// Read right after the event; None if the process already ended.
    pub cmdline: Option<String>,
}

pub struct Etw {
    _trace: UserTrace,
}

pub fn start(tx: Sender<Start>) -> Result<Etw, String> {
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

    // A session left over from a crashed agent blocks the name; stop it first.
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("logman")
        .creation_flags(0x0800_0000)
        .args(["stop", SESSION_NAME, "-ets"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    let (trace, handle) = UserTrace::new()
        .named(SESSION_NAME.to_string())
        .enable(provider)
        .start()
        .map_err(|e| format!("ETW: {e:?}"))?;
    std::thread::spawn(move || {
        let _ = UserTrace::process_from_handle(handle);
    });
    Ok(Etw { _trace: trace })
}
