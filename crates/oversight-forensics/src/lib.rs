//! # Oversight Forensics
//!
//! 60-day deep historical excavation engine. Parses raw Windows artifacts
//! to reconstruct a timeline of system activity, persistence mechanisms,
//! and potential indicators of compromise.

pub mod certificates;
pub mod event_logs;
pub mod persistence;
pub mod powershell_history;
pub mod scheduled_tasks;
pub mod timeline;

use oversight_core::errors::OversightResult;
use oversight_report::EventDatabase;
use std::path::Path;
use tracing::info;

/// Run the full 60-day forensic sweep, writing all findings to the database.
pub fn run_forensic_sweep(
    db: &EventDatabase,
    artifact_dir: &Path,
    lookback_days: u32,
) -> OversightResult<ForensicSummary> {
    info!("Starting {}-day forensic sweep...", lookback_days);
    let _cutoff = chrono::Utc::now() - chrono::Duration::days(lookback_days as i64);
    let mut summary = ForensicSummary::default();

    // 1. Persistence mechanisms
    info!("  Scanning persistence mechanisms...");
    let persistence_events = persistence::scan_all_persistence();
    summary.persistence_count = persistence_events.len();
    for event in &persistence_events {
        let _ = db.insert_event(event);
    }

    // 2. Scheduled tasks
    info!("  Scanning scheduled tasks...");
    let task_events = scheduled_tasks::scan_scheduled_tasks();
    summary.scheduled_task_count = task_events.len();
    for event in &task_events {
        let _ = db.insert_event(event);
    }

    // 3. Event logs
    info!("  Analyzing event logs...");
    let log_events = event_logs::scan_security_events(lookback_days);
    summary.suspicious_events = log_events.len();
    for event in &log_events {
        let _ = db.insert_event(event);
    }

    // 3.5 Crash events
    info!("  Analyzing system crashes and hangs...");
    let crash_events = event_logs::scan_crash_events(lookback_days);
    summary.crash_events = crash_events.len();
    for event in &crash_events {
        let _ = db.insert_event(event);
    }

    // 4. Certificate store
    info!("  Auditing certificate store...");
    let cert_events = certificates::audit_certificate_store();
    summary.certificate_anomalies = cert_events.len();
    for event in &cert_events {
        let _ = db.insert_event(event);
    }

    // 5. PowerShell history
    info!("  Checking PowerShell history...");
    let ps_events = powershell_history::scan_history(lookback_days);
    summary.powershell_findings = ps_events.len();
    for event in &ps_events {
        let _ = db.insert_event(event);
    }

    let mut combined_events = log_events;
    combined_events.extend(crash_events);

    // 6. Generate timeline CSV
    info!("  Generating forensic timeline...");
    timeline::generate_timeline_csv(
        artifact_dir,
        &persistence_events,
        &task_events,
        &combined_events,
    )?;

    info!(
        "Forensic sweep complete. Total findings: {}",
        summary.total()
    );
    Ok(summary)
}

#[derive(Debug, Default)]
pub struct ForensicSummary {
    pub persistence_count: usize,
    pub scheduled_task_count: usize,
    pub suspicious_events: usize,
    pub crash_events: usize,
    pub certificate_anomalies: usize,
    pub powershell_findings: usize,
}

impl ForensicSummary {
    pub fn total(&self) -> usize {
        self.persistence_count
            + self.scheduled_task_count
            + self.suspicious_events
            + self.crash_events
            + self.certificate_anomalies
            + self.powershell_findings
    }
}
