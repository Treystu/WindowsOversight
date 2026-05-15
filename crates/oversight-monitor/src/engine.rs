use chrono::Utc;
use oversight_baseline::BaselineEngine;
use oversight_core::config::OversightConfig;
use oversight_core::types::*;
use oversight_report::{AlertWriter, EventDatabase};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use super::network_monitor::NetworkMonitor;
use super::process_monitor::ProcessMonitor;

/// The core monitoring engine. Orchestrates ETW consumers, baseline checks,
/// and event persistence.
pub struct MonitorEngine {
    baseline: Arc<BaselineEngine>,
    db: Arc<EventDatabase>,
    alert_writer: Arc<AlertWriter>,
    /// Channel for security events from all monitors
    event_tx: mpsc::UnboundedSender<SecurityEvent>,
    event_rx: Option<mpsc::UnboundedReceiver<SecurityEvent>>,
    /// Track processes we've already seen (by PID) to avoid duplicate alerts
    known_processes: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
}

impl MonitorEngine {
    /// Create a new monitor engine with the given configuration.
    pub fn new(
        config: OversightConfig,
        db_path: &Path,
        artifact_dir: &Path,
    ) -> anyhow::Result<Self> {
        let db = EventDatabase::open(db_path)?;
        let alert_writer = AlertWriter::new(artifact_dir);
        let baseline = BaselineEngine::new(config);
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        Ok(Self {
            baseline: Arc::new(baseline),
            db: Arc::new(db),
            alert_writer: Arc::new(alert_writer),
            event_tx,
            event_rx: Some(event_rx),
            known_processes: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Start the monitoring loop. This runs until cancelled.
    pub async fn run(
        &mut self,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        info!("╔══════════════════════════════════════════════════════════╗");
        info!("║  OVERSIGHT — Real-Time Monitor Starting                 ║");
        info!("║  Policy: ZERO-TEETH (Read-Only Observer)                ║");
        info!("║  Mode: Paranoid                                         ║");
        info!("╚══════════════════════════════════════════════════════════╝");

        // Log startup event
        let startup_event = SecurityEvent::new(
            Severity::Info,
            AlertCategory::SystemIntegrity,
            EventSource::EtwProcess,
            "Oversight Monitor Started",
            format!(
                "Real-time monitoring initiated at {}. Zero-teeth policy active.",
                Utc::now().to_rfc3339()
            ),
        );
        self.db.insert_event(&startup_event)?;

        // Take the receiver out of self so we can move it
        let mut event_rx = self
            .event_rx
            .take()
            .ok_or_else(|| anyhow::anyhow!("Event receiver already taken"))?;

        // Start the process monitor
        let process_tx = self.event_tx.clone();
        let process_baseline = self.baseline.clone();
        let process_known = self.known_processes.clone();
        let process_shutdown = shutdown.clone();
        let _process_handle = tokio::task::spawn_blocking(move || {
            info!("Starting process monitor...");
            let monitor = ProcessMonitor::new(process_tx, process_baseline, process_known);
            monitor.run_etw(process_shutdown);
        });

        // Start the network monitor
        let network_tx = self.event_tx.clone();
        let network_baseline = self.baseline.clone();
        let network_known = self.known_processes.clone();
        let network_shutdown = shutdown.clone();
        let _network_handle = tokio::task::spawn_blocking(move || {
            info!("Starting network monitor...");
            let monitor = NetworkMonitor::new(network_tx, network_baseline, network_known);
            monitor.run_etw(network_shutdown);
        });

        // Event consumer loop — persists events to DB and writes alerts
        let db = self.db.clone();
        let alert_writer = self.alert_writer.clone();
        let mut shutdown_rx = shutdown.clone();

        info!("Event consumer loop started. Waiting for events...");

        loop {
            tokio::select! {
                Some(event) = event_rx.recv() => {
                    // Log to console
                    match event.severity {
                        Severity::Critical => error!("[CRITICAL] {}: {}", event.title, event.detail),
                        Severity::High => warn!("[HIGH] {}: {}", event.title, event.detail),
                        Severity::Medium => warn!("[MEDIUM] {}: {}", event.title, event.detail),
                        Severity::Low => info!("[LOW] {}: {}", event.title, event.detail),
                        Severity::Info => debug!("[INFO] {}: {}", event.title, event.detail),
                    }

                    // Persist to database
                    if let Err(e) = db.insert_event(&event) {
                        error!("Failed to persist event: {}", e);
                    }

                    // Write alert file for Critical/High
                    if event.severity >= Severity::High {
                        if let Err(e) = alert_writer.write_alert(&event) {
                            error!("Failed to write alert file: {}", e);
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("Shutdown signal received. Stopping monitors...");
                        break;
                    }
                }
            }
        }

        info!("Monitor engine stopped.");
        Ok(())
    }
}
