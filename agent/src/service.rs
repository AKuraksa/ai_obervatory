//! Windows service plumbing: install, uninstall and the SCM entry point.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows_service::service::{
    PowerEventParam, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::config::Config;
use crate::log;
use crate::stationkey;

pub const NAME: &str = "AIObservatoryAgent";
const DISPLAY: &str = "AI Observatory Agent";
const DESCRIPTION: &str = "Inventář AI nástrojů a jejich rizikových nastavení. Pouze odesílá data na firemní server.";

pub fn install_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into())).join("AIObservatory")
}

define_windows_service!(ffi_service_main, service_main);

pub fn run_dispatcher() -> Result<(), String> {
    log::to_file();
    service_dispatcher::start(NAME, ffi_service_main).map_err(|e| format!("service dispatcher: {e}"))
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        log!("service failed: {e}");
    }
}

fn run_service() -> windows_service::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_handler = stop.clone();
    let opts = crate::LoopOpts::service(false);
    let signals = opts.signals.clone();
    // The handler needs the status handle that registering it returns.
    let handle: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let handle_cb = handle.clone();
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            // Preshutdown comes first while the network is still up; Shutdown only
            // if Windows skipped it. Either way the report says "shutdown".
            if !matches!(event, ServiceControl::Stop) {
                signals.shutting_down();
            }
            stop_handler.store(true, Ordering::SeqCst);
            if let Some(h) = handle_cb.get() {
                let _ = h.set_service_status(status_of(ServiceState::StopPending));
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(PowerEventParam::ResumeAutomatic) => {
            signals.resumed();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(_) | ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(NAME, handler)?;
    let _ = handle.set(status);
    status.set_service_status(status_of(ServiceState::Running))?;
    log!("service started, version {}", proto::version());
    crate::win::lower_priority();
    crate::agent_loop(&stop, opts);
    status.set_service_status(status_of(ServiceState::Stopped))?;
    log!("service stopped");
    Ok(())
}

fn status_of(state: ServiceState) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::PRESHUTDOWN | ServiceControlAccept::POWER_EVENT
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: if state == ServiceState::StopPending { 1 } else { 0 },
        // The agent loop returns within its stop budget (3 s).
        wait_hint: if state == ServiceState::StopPending { Duration::from_secs(5) } else { Duration::default() },
        process_id: None,
    }
}

fn wait_state(svc: &windows_service::service::Service, want: ServiceState, secs: u64) -> bool {
    let start = Instant::now();
    while start.elapsed().as_secs() < secs {
        if svc.query_status().map(|s| s.current_state == want).unwrap_or(false) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

fn same_file(a: &PathBuf, b: &PathBuf) -> bool {
    match (std::fs::read(a), std::fs::read(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Copy this executable to Program Files, store the configuration and (re)start the service.
/// Running it again with an identical binary only refreshes the configuration.
pub fn install(cfg: &Config) -> Result<String, String> {
    if cfg.server.is_empty() || cfg.token.is_empty() {
        return Err("chybí --server nebo --token (a v registru nejsou uloženy)".into());
    }
    cfg.check()?;
    let changed_cfg = {
        let old = Config::load();
        old.server != cfg.server || old.token != cfg.token || old.interval_min != cfg.interval_min || old.pin != cfg.pin
    };
    cfg.save().map_err(|e| format!("zápis do HKLM\\{} selhal (spusťte jako správce): {e}", crate::config::KEY))?;
    // Created once; a reinstall (Group Policy at every boot) keeps it, so the server binding stays valid.
    let key = match stationkey::ensure(&stationkey::Store::machine())? {
        (k, true) => format!("klíč stanice vygenerován, {k}"),
        (k, false) => format!("klíč stanice ponechán, {k}"),
    };
    let msg = install_service(changed_cfg)?;
    Ok(format!("{msg}; {key}"))
}

/// Copy the binary and create, upgrade or start the service.
fn install_service(changed_cfg: bool) -> Result<String, String> {
    let dir = install_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let target = dir.join("ao-agent.exe");
    let me = std::env::current_exe().map_err(|e| e.to_string())?;

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("správce služeb: {e} (spusťte jako správce)"))?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let existing = manager.open_service(NAME, access).ok();

    let same_binary = me == target || same_file(&me, &target);
    let state = existing.as_ref().and_then(|svc| svc.query_status().ok()).map(|s| s.current_state);
    match plan(existing.is_some(), same_binary, state) {
        Plan::KeepRunning => {
            // The agent reads its settings before every report, so a changed configuration needs no restart.
            return Ok(if changed_cfg { "aktuální verze, konfigurace uložena (projeví se při dalším hlášení)".into() } else { "aktuální verze, beze změny".into() });
        }
        Plan::Start => {
            let svc = existing.unwrap();
            wait_state(&svc, ServiceState::Stopped, 10);
            svc.start::<&str>(&[]).map_err(|e| format!("start služby: {e}"))?;
            return Ok("aktuální verze, služba spuštěna".into());
        }
        Plan::Upgrade | Plan::Create => {}
    }

    if let Some(svc) = &existing {
        // The running agent then skips its stop report; the new version reports "start".
        crate::mark_upgrade();
        let _ = svc.stop();
        wait_state(svc, ServiceState::Stopped, 30);
    }
    if me != target {
        // A stopped service may keep the file locked for a moment.
        let mut last = None;
        for _ in 0..20 {
            match std::fs::copy(&me, &target) {
                Ok(_) => {
                    last = None;
                    break;
                }
                Err(e) => {
                    last = Some(e);
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
        if let Some(e) = last {
            return Err(format!("kopie do {}: {e}", target.display()));
        }
    }

    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: target.clone(),
        launch_arguments: vec!["service".into()],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let svc = match existing {
        Some(svc) => {
            svc.change_config(&info).map_err(|e| format!("změna služby: {e}"))?;
            svc
        }
        None => manager.create_service(&info, access).map_err(|e| format!("vytvoření služby: {e}"))?,
    };
    let _ = svc.set_description(DESCRIPTION);
    let _ = svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(300) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(900) },
        ]),
    });
    svc.start::<&str>(&[]).map_err(|e| format!("start služby: {e}"))?;
    Ok(format!("nainstalováno do {}", target.display()))
}

#[derive(Debug, PartialEq)]
enum Plan {
    /// Same binary, service running or starting: touch nothing.
    KeepRunning,
    /// Same binary, service not running: start it.
    Start,
    /// Different binary: stop, replace, start.
    Upgrade,
    Create,
}

/// What `install` does. Group Policy runs it at every boot, so the common case must change nothing.
fn plan(exists: bool, same_binary: bool, state: Option<ServiceState>) -> Plan {
    match (exists, same_binary) {
        (false, _) => Plan::Create,
        (true, false) => Plan::Upgrade,
        (true, true) => match state {
            Some(ServiceState::Running | ServiceState::StartPending | ServiceState::ContinuePending) => Plan::KeepRunning,
            _ => Plan::Start,
        },
    }
}

pub fn uninstall(purge: bool) -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("správce služeb: {e}"))?;
    if let Ok(svc) = manager.open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        let _ = svc.stop();
        wait_state(&svc, ServiceState::Stopped, 30);
        svc.delete().map_err(|e| format!("odstranění služby: {e}"))?;
    }
    let target = install_dir().join("ao-agent.exe");
    let me = std::env::current_exe().unwrap_or_default();
    if me != target {
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_dir(install_dir());
    }
    // Always, also without --purge: a new installation gets a new key, and the
    // administrator removes the old binding on the server.
    stationkey::remove(&stationkey::Store::machine())?;
    if purge {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        let _ = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all(crate::config::KEY);
        let _ = std::fs::remove_dir_all(log::data_dir());
    }
    Ok("služba a klíč stanice odstraněny (při nové instalaci zrušte vazbu stanice na serveru)".into())
}

pub fn status() -> String {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return "neznámý".into();
    };
    match manager.open_service(NAME, ServiceAccess::QUERY_STATUS) {
        Ok(svc) => match svc.query_status() {
            Ok(s) => format!("{:?}", s.current_state),
            Err(e) => format!("chyba: {e}"),
        },
        Err(_) => "nenainstalována".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_plan() {
        // Reinstalling the same binary leaves a running service alone.
        assert_eq!(plan(true, true, Some(ServiceState::Running)), Plan::KeepRunning);
        assert_eq!(plan(true, true, Some(ServiceState::StartPending)), Plan::KeepRunning);
        // A stopped service is started without copying.
        assert_eq!(plan(true, true, Some(ServiceState::Stopped)), Plan::Start);
        assert_eq!(plan(true, true, Some(ServiceState::StopPending)), Plan::Start);
        assert_eq!(plan(true, true, None), Plan::Start);
        // A new binary upgrades, a missing service is created.
        assert_eq!(plan(true, false, Some(ServiceState::Running)), Plan::Upgrade);
        assert_eq!(plan(false, false, None), Plan::Create);
        assert_eq!(plan(false, true, None), Plan::Create);
    }
}
