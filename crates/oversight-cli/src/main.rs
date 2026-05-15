use clap::{Parser, Subcommand};
use oversight_core::config::OversightConfig;
use oversight_monitor::MonitorEngine;
use std::path::PathBuf;
use tracing::{error, info};
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// ╔══════════════════════════════════════════════════════════════╗
/// ║  OVERSIGHT — Hyper-Paranoid Threat Hunting System           ║
/// ║  ZERO-TEETH POLICY: Read-Only Observer                     ║
/// ║  This tool does NOT block, quarantine, or modify anything. ║
/// ╚══════════════════════════════════════════════════════════════╝
#[derive(Parser)]
#[command(name = "oversight")]
#[command(about = "Hyper-paranoid, read-only threat hunting and monitoring system for Windows")]
#[command(version)]
struct Cli {
    /// Path to the baseline configuration file
    #[arg(short, long, default_value = "config\\baseline.toml")]
    config: PathBuf,

    /// Override the artifact output directory
    #[arg(short, long)]
    artifact_dir: Option<PathBuf>,

    /// Verbosity level (-v, -vv, -vvv)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start real-time monitoring via ETW (requires admin)
    Monitor {
        /// Run in foreground (don't daemonize)
        #[arg(long, default_value_t = true)]
        foreground: bool,
    },

    /// Run the 60-day historical forensic scan
    Scan {
        /// Number of days to look back
        #[arg(long, default_value_t = 60)]
        days: u32,
    },

    /// Generate a report from collected data
    Report {
        /// Report type: daily, full, csv
        #[arg(long, default_value = "daily")]
        report_type: String,
    },

    /// Show current monitoring status
    Status,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Set up logging
    let filter = match cli.verbose {
        0 => "oversight=info,warn",
        1 => "oversight=debug,info",
        2 => "oversight=trace,debug",
        _ => "trace",
    };

    // Log to both console and file
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter));

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt::layer().with_target(true).with_thread_ids(true))
        .init();

    info!("╔══════════════════════════════════════════════════════════════╗");
    info!(
        "║  OVERSIGHT v{}                                          ║",
        env!("CARGO_PKG_VERSION")
    );
    info!("║  Hyper-Paranoid Threat Hunting System                       ║");
    info!("║  ZERO-TEETH POLICY: Read-Only Observer                      ║");
    info!("╚══════════════════════════════════════════════════════════════╝");

    // Load configuration
    let config = OversightConfig::load(&cli.config)?;
    info!("Configuration loaded from: {}", cli.config.display());
    info!("Alert level: {}", config.global.alert_level);
    info!("Lookback: {} days", config.global.lookback_days);
    info!(
        "Whitelisted tools: {}",
        config
            .tools
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let artifact_dir = cli
        .artifact_dir
        .unwrap_or_else(|| PathBuf::from(&config.global.artifact_dir));

    // Ensure artifact directory exists
    std::fs::create_dir_all(&artifact_dir)?;
    let db_path = artifact_dir.join("oversight.db");

    match cli.command {
        Commands::Monitor { foreground: _ } => {
            info!("Starting real-time monitor...");

            // Check for admin privileges
            if !is_elevated() {
                error!("╔══════════════════════════════════════════════════════════╗");
                error!("║  ERROR: Administrator privileges required!               ║");
                error!("║  ETW kernel providers need admin access.                 ║");
                error!("║  Please run this from an elevated command prompt.        ║");
                error!("╚══════════════════════════════════════════════════════════╝");
                std::process::exit(1);
            }

            let mut engine = MonitorEngine::new(config, &db_path, &artifact_dir)?;

            // Set up shutdown signal (Ctrl+C)
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

            let ctrlc_tx = shutdown_tx.clone();
            tokio::spawn(async move {
                tokio::signal::ctrl_c()
                    .await
                    .expect("Failed to listen for Ctrl+C");
                info!("Ctrl+C received. Initiating graceful shutdown...");
                let _ = ctrlc_tx.send(true);
            });

            engine.run(shutdown_rx).await?;

            info!("Oversight monitor stopped cleanly.");
        }

        Commands::Scan { days } => {
            info!(
                "Starting Phase D: Environment Reconnaissance & Historical Forensics ({} days)",
                days
            );

            if !is_elevated() {
                error!("Administrator privileges required for historical forensics.");
                std::process::exit(1);
            }

            let db = oversight_report::EventDatabase::open(&db_path)?;

            info!("Running dynamic environment reconnaissance...");
            let _snapshot = oversight_recon::run_recon_with_report(&artifact_dir)?;
            info!("Recon complete. Output saved to recon_report.md.");

            info!("Starting {}-day historical forensic excavation...", days);
            let summary = oversight_forensics::run_forensic_sweep(&db, &artifact_dir, days)?;

            info!("Forensic sweep complete!");
            info!(
                "Findings: {} persistence mechanisms, {} scheduled tasks, {} certificate anomalies",
                summary.persistence_count,
                summary.scheduled_task_count,
                summary.certificate_anomalies
            );
        }

        Commands::Report { report_type } => {
            info!("Report generation: type={}", report_type);
            let db = oversight_report::EventDatabase::open(&db_path)?;
            let report_path =
                oversight_report::markdown::generate_daily_briefing(&db, &artifact_dir)?;
            info!("Report generated: {}", report_path.display());
        }

        Commands::Status => {
            info!("Checking monitoring status...");
            if db_path.exists() {
                let db = oversight_report::EventDatabase::open(&db_path)?;
                let total = db.total_events()?;
                let critical = db.count_by_severity("CRITICAL")?;
                let high = db.count_by_severity("HIGH")?;
                info!("Database: {}", db_path.display());
                info!("Total events: {}", total);
                info!("Critical: {}, High: {}", critical, high);
            } else {
                info!("No database found. Monitor has not been started yet.");
            }
        }
    }

    Ok(())
}

/// Check if the current process is running with elevated privileges.
fn is_elevated() -> bool {
    use std::mem;

    #[cfg(target_os = "windows")]
    {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        // SAFETY: Read-only elevation check on current process token
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }

            let mut elevation = TOKEN_ELEVATION::default();
            let mut return_length = 0u32;
            let size = mem::size_of::<TOKEN_ELEVATION>() as u32;

            let result = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut _),
                size,
                &mut return_length,
            );

            result.is_ok() && elevation.TokenIsElevated != 0
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}
