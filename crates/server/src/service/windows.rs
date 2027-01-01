// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The Windows service manager.
//!
//! The service runs as LocalSystem and starts at boot. Its data folder
//! and the CA secret's folder are limited to SYSTEM and the
//! Administrators group (inheritance removed), so other local users cannot
//! read the admin token or the key. It logs to `<data_dir>/server.log`
//! unless the config names a log file. Only the system scope exists on
//! Windows.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use super::{Install, WINDOWS_NAME, sh};
use crate::config::{Config, Scope};
use crate::{Error, Result};

const NOT_INSTALLED: i32 = 1060; // ERROR_SERVICE_DOES_NOT_EXIST

fn err(e: windows_service::Error) -> Error {
    Error::Service(e.to_string())
}

fn system_only(scope: Scope) -> Result<()> {
    match scope {
        Scope::System => Ok(()),
        Scope::User => Err(Error::Service(
            "Windows services are for the whole machine; --user is for Linux and macOS".into(),
        )),
    }
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | access)
        .map_err(err)
}

fn not_installed(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(NOT_INSTALLED))
}

/// Limit a folder to SYSTEM and Administrators (by SID, so the command
/// works in every language).
fn restrict(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| Error::Io(dir.to_path_buf(), e))?;
    sh(Command::new("icacls").arg(dir).args([
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
        "/grant:r",
        "*S-1-5-32-544:(OI)(CI)F",
        "/q",
    ]))
    .map(drop)
}

/// Register the service and start it.
pub fn install(i: &Install, config: &Config) -> Result<()> {
    system_only(i.scope)?;
    restrict(&config.data_dir)?;
    if let Some(d) = config.ca_secret.parent() {
        restrict(d)?;
    }
    let m = manager(ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: WINDOWS_NAME.into(),
        display_name: "FeroVault server".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: i.exe.clone(),
        launch_arguments: vec![
            "service-run".into(),
            "--config".into(),
            i.config.clone().into(),
        ],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let s = m
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .map_err(err)?;
    s.set_description("FeroVault web archive: proxy and admin API")
        .map_err(err)?;
    s.start::<&str>(&[]).map_err(err)
}

fn wait_for(s: &windows_service::service::Service, state: ServiceState) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(45);
    while s.query_status().map_err(err)?.current_state != state {
        if Instant::now() > until {
            return Err(Error::Service(format!(
                "the service did not reach {state:?}"
            )));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

/// Stop the service and remove it.
pub fn uninstall(scope: Scope) -> Result<()> {
    system_only(scope)?;
    let m = manager(ServiceManagerAccess::empty())?;
    let s = m
        .open_service(
            WINDOWS_NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        )
        .map_err(err)?;
    if s.query_status().map_err(err)?.current_state != ServiceState::Stopped {
        let _ = s.stop();
        wait_for(&s, ServiceState::Stopped)?;
    }
    s.delete().map_err(err)
}

/// Start the service.
pub fn start(scope: Scope) -> Result<()> {
    system_only(scope)?;
    let m = manager(ServiceManagerAccess::empty())?;
    let s = m
        .open_service(
            WINDOWS_NAME,
            ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(err)?;
    s.start::<&str>(&[]).map_err(err)?;
    wait_for(&s, ServiceState::Running)
}

/// Stop the service.
pub fn stop(scope: Scope) -> Result<()> {
    system_only(scope)?;
    let m = manager(ServiceManagerAccess::empty())?;
    let s = m
        .open_service(
            WINDOWS_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        )
        .map_err(err)?;
    s.stop().map_err(err)?;
    wait_for(&s, ServiceState::Stopped)
}

/// `running`, `stopped` or `not installed`.
pub fn status(scope: Scope) -> Result<&'static str> {
    system_only(scope)?;
    let m = manager(ServiceManagerAccess::empty())?;
    match m.open_service(WINDOWS_NAME, ServiceAccess::QUERY_STATUS) {
        Err(e) if not_installed(&e) => Ok("not installed"),
        Err(e) => Err(err(e)),
        Ok(s) => Ok(match s.query_status().map_err(err)?.current_state {
            ServiceState::Running => "running",
            ServiceState::StartPending => "starting",
            _ => "stopped",
        }),
    }
}

static CONFIG: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hand the process to the service manager, which calls back into the
/// server. Only works when the service manager started this process.
pub fn dispatch(config: PathBuf) -> Result<()> {
    let _ = CONFIG.set(config);
    service_dispatcher::start(WINDOWS_NAME, ffi_service_main).map_err(err)
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = serve() {
        tracing::error!(error = %e, "service failed");
    }
}

fn serve() -> Result<()> {
    let path = CONFIG.get().cloned().unwrap_or_default();
    let config = Config::load(&path).map_err(Error::Config);
    let log = match &config {
        Ok(c) => Some(
            c.log_file
                .clone()
                .unwrap_or_else(|| c.data_dir.join("server.log")),
        ),
        Err(_) => None,
    };
    crate::init_log(log.as_deref())?;
    let stop = Arc::new(tokio::sync::Notify::new());
    let on_stop = stop.clone();
    let handle = service_control_handler::register(WINDOWS_NAME, move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            on_stop.notify_one();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(err)?;
    let status = |state, accept, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: code,
        checkpoint: 0,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    };
    handle
        .set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ServiceExitCode::Win32(0),
        ))
        .map_err(err)?;
    let result = config.and_then(|c| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Service(e.to_string()))?
            .block_on(crate::run(c, async move { stop.notified().await }))
    });
    if let Err(e) = &result {
        tracing::error!(error = %e, "server failed");
    }
    let code = match result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(_) => ServiceExitCode::ServiceSpecific(1),
    };
    handle
        .set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            code,
        ))
        .map_err(err)
}
