use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use tracing::{error, info};
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

use oversight_core::config::OversightConfig;
use oversight_monitor::MonitorEngine;

const SERVICE_NAME: &str = "OversightMonitor";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

define_windows_service!(ffi_service_main, service_main);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Check if running interactively (for install/uninstall commands)
    let args: Vec<String> = std::env::args().collect();

    if args.len() > 1 {
        match args[1].as_str() {
            "install" => {
                install_service()?;
                return Ok(());
            }
            "uninstall" => {
                uninstall_service()?;
                return Ok(());
            }
            "run" => {
                // Run as console app for debugging
                run_as_console()?;
                return Ok(());
            }
            _ => {
                eprintln!("Usage: oversight-service [install|uninstall|run]");
                eprintln!("  install   - Install as Windows service");
                eprintln!("  uninstall - Remove the Windows service");
                eprintln!("  run       - Run interactively (for debugging)");
                return Ok(());
            }
        }
    }

    // Dispatch as a Windows service
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("Failed to start service dispatcher: {:?}", e))?;

    Ok(())
}

fn service_main(arguments: Vec<OsString>) {
    if let Err(e) = run_service(arguments) {
        error!("Service error: {}", e);
    }
}

fn run_service(_arguments: Vec<OsString>) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Load config FIRST so we know where artifacts go
    let config = OversightConfig::load(&PathBuf::from("config\\baseline.toml"))
        .or_else(|_| {
            // Try alongside the service executable
            let exe_dir = std::env::current_exe()
                .unwrap_or_default()
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .to_path_buf();
            OversightConfig::load(&exe_dir.join("baseline.toml"))
        })
        .or_else(|_| {
            // Try config/baseline.toml relative to exe
            let exe_dir = std::env::current_exe()
                .unwrap_or_default()
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .to_path_buf();
            OversightConfig::load(&exe_dir.join("config").join("baseline.toml"))
        })
        .unwrap_or_else(|e| {
            // Fallback panic before we can even log
            panic!("Cannot start without configuration: {}", e);
        });

    // 2. Set up file-based logging using config
    let artifact_dir = PathBuf::from(&config.global.artifact_dir);
    let _ = std::fs::create_dir_all(&artifact_dir);

    let log_dir = artifact_dir.join("logs");
    let _ = std::fs::create_dir_all(&log_dir);

    let file_appender = tracing_appender::rolling::daily(&log_dir, "oversight-service.log");
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);

    tracing_subscriber::registry()
        .with(EnvFilter::new("oversight=info"))
        .with(fmt::layer().with_writer(non_blocking).with_ansi(false))
        .init();

    info!("Oversight service starting...");

    // Channel for service control events
    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();

    // Register service control handler
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                info!("Service stop requested");
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .map_err(|e| format!("Failed to register control handler: {:?}", e))?;

    // Report service as running
    status_handle
        .set_service_status(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
        .map_err(|e| format!("Failed to set running status: {:?}", e))?;

    info!("Service status: RUNNING");

    let db_path = artifact_dir.join("oversight.db");

    // Create tokio runtime for async monitor
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2) // Minimal thread pool
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to build runtime: {:?}", e))?;

    rt.block_on(async {
        let (watch_tx, watch_rx) = tokio::sync::watch::channel(false);

        // Spawn the shutdown listener
        let watch_tx_clone = watch_tx.clone();
        std::thread::spawn(move || {
            let _ = shutdown_rx.recv(); // Block until stop signal
            let _ = watch_tx_clone.send(true);
        });

        match MonitorEngine::new(config, &db_path, &artifact_dir) {
            Ok(mut engine) => {
                if let Err(e) = engine.run(watch_rx).await {
                    error!("Monitor engine error: {}", e);
                }
            }
            Err(e) => {
                error!("Failed to create monitor engine: {}", e);
            }
        }
    });

    // Report stopped
    status_handle
        .set_service_status(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
        .ok();

    info!("Service stopped.");
    Ok(())
}

/// Install the service using sc.exe
fn install_service() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let output = std::process::Command::new("sc")
        .args([
            "create",
            SERVICE_NAME,
            "binPath=",
            &exe_path.to_string_lossy(),
            "DisplayName=",
            "Oversight Threat Monitor",
            "start=",
            "auto",
            "obj=",
            "LocalSystem",
        ])
        .output()?;

    if output.status.success() {
        println!("Service '{}' installed successfully.", SERVICE_NAME);
        println!("Binary: {}", exe_path.display());
        println!("Start with: sc start {}", SERVICE_NAME);

        // Set description
        let _ = std::process::Command::new("sc")
            .args(["description", SERVICE_NAME,
                "Hyper-paranoid read-only threat hunting and monitoring service. ZERO-TEETH: does not block or modify."])
            .output();

        // Set recovery to restart on failure
        let _ = std::process::Command::new("sc")
            .args([
                "failure",
                SERVICE_NAME,
                "reset=",
                "86400",
                "actions=",
                "restart/60000/restart/120000//",
            ])
            .output();
    } else {
        eprintln!("Failed to install service:");
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    }

    Ok(())
}

/// Uninstall the service.
fn uninstall_service() -> Result<(), Box<dyn std::error::Error>> {
    // Stop first
    let _ = std::process::Command::new("sc")
        .args(["stop", SERVICE_NAME])
        .output();

    std::thread::sleep(Duration::from_secs(2));

    let output = std::process::Command::new("sc")
        .args(["delete", SERVICE_NAME])
        .output()?;

    if output.status.success() {
        println!("Service '{}' uninstalled.", SERVICE_NAME);
    } else {
        eprintln!("Failed: {}", String::from_utf8_lossy(&output.stderr));
    }

    Ok(())
}

/// Run the monitor as a console application (for debugging).
fn run_as_console() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::registry()
        .with(EnvFilter::new("oversight=debug"))
        .with(fmt::layer().with_target(true))
        .init();

    info!("Running Oversight monitor in console mode...");

    let config = OversightConfig::load(&PathBuf::from("config\\baseline.toml"))?;
    let artifact_dir = PathBuf::from(&config.global.artifact_dir);
    let _ = std::fs::create_dir_all(&artifact_dir);
    let db_path = artifact_dir.join("oversight.db");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    rt.block_on(async {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            tokio::signal::ctrl_c().await.ok();
            info!("Ctrl+C received. Stopping...");
            let _ = tx.send(true);
        });

        let mut engine = MonitorEngine::new(config, &db_path, &artifact_dir)?;
        engine.run(shutdown_rx).await
    })?;

    Ok(())
}
