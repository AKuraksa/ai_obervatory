//! Windows service plumbing: install, uninstall and the SCM entry point.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::config::Config;
use crate::log;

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
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop_handler.store(true, Ordering::SeqCst);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(NAME, handler)?;
    let mut st = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    status.set_service_status(st.clone())?;
    log!("service started, version {}", env!("CARGO_PKG_VERSION"));
    crate::agent_loop(&stop, false);
    st.current_state = ServiceState::Stopped;
    st.controls_accepted = ServiceControlAccept::empty();
    status.set_service_status(st)?;
    log!("service stopped");
    Ok(())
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
    let changed_cfg = {
        let old = Config::load();
        old.server != cfg.server || old.token != cfg.token || old.interval_min != cfg.interval_min
    };
    cfg.save().map_err(|e| format!("zápis do HKLM\\{} selhal (spusťte jako správce): {e}", crate::config::KEY))?;

    let dir = install_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let target = dir.join("ao-agent.exe");
    let me = std::env::current_exe().map_err(|e| e.to_string())?;

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("správce služeb: {e} (spusťte jako správce)"))?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let existing = manager.open_service(NAME, access).ok();

    let up_to_date = existing.is_some() && (me == target || same_file(&me, &target));
    if up_to_date {
        let svc = existing.unwrap();
        let running = svc.query_status().map(|s| s.current_state == ServiceState::Running).unwrap_or(false);
        if running && changed_cfg {
            let _ = svc.stop();
            wait_state(&svc, ServiceState::Stopped, 20);
        }
        if !running || changed_cfg {
            svc.start::<&str>(&[]).map_err(|e| format!("start služby: {e}"))?;
        }
        return Ok(if changed_cfg { "aktuální verze, konfigurace aktualizována".into() } else { "aktuální verze, beze změny".into() });
    }

    if let Some(svc) = &existing {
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
    if purge {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        let _ = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all(crate::config::KEY);
        let _ = std::fs::remove_dir_all(log::data_dir());
    }
    Ok("služba odstraněna".into())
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
