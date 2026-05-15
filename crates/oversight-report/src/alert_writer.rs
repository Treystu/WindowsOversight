use oversight_core::types::*;
use std::fs;
use std::path::{Path, PathBuf};
use tracing::info;

/// Writes Markdown alert files and daily briefing reports.
pub struct AlertWriter {
    artifact_dir: PathBuf,
}

impl AlertWriter {
    pub fn new(artifact_dir: &Path) -> Self {
        let alerts_dir = artifact_dir.join("alerts");
        let reports_dir = artifact_dir.join("reports");
        let _ = fs::create_dir_all(&alerts_dir);
        let _ = fs::create_dir_all(&reports_dir);
        Self {
            artifact_dir: artifact_dir.to_path_buf(),
        }
    }

    /// Write a CRITICAL or HIGH alert immediately to disk.
    pub fn write_alert(&self, event: &SecurityEvent) -> std::io::Result<PathBuf> {
        let timestamp = event.timestamp.format("%Y%m%d_%H%M%S");
        let filename = format!("{}_{}.md", event.severity, timestamp);
        let path = self.artifact_dir.join("alerts").join(&filename);

        let content = format!(
            "# {} Alert: {}\n\n\
             **Timestamp**: {}  \n\
             **Severity**: {}  \n\
             **Category**: {}  \n\
             **MITRE ATT&CK**: {}  \n\
             **Source**: {}  \n\n\
             ## Detail\n\n{}\n\n\
             ## Context\n\n\
             | Field | Value |\n\
             |-------|-------|\n\
             | Process | {} |\n\
             | PID | {} |\n\
             | Parent PID | {} |\n\
             | Path | {} |\n\
             | Hash | {} |\n\
             | Network | {} |\n\
             | File | {} |\n\
             | Registry | {} |\n\
             | Command Line | {} |\n\
             | Baseline Rule | {} |\n",
            event.severity,
            event.title,
            event.timestamp.to_rfc3339(),
            event.severity,
            event.category,
            event.mitre_id.as_deref().unwrap_or("N/A"),
            event.source,
            event.detail,
            event.process_name.as_deref().unwrap_or("N/A"),
            event
                .process_pid
                .map_or("N/A".to_string(), |p| p.to_string()),
            event
                .parent_pid
                .map_or("N/A".to_string(), |p| p.to_string()),
            event.process_path.as_deref().unwrap_or("N/A"),
            event.hash_sha256.as_deref().unwrap_or("N/A"),
            event.network_dst.as_deref().unwrap_or("N/A"),
            event.file_path.as_deref().unwrap_or("N/A"),
            event.registry_key.as_deref().unwrap_or("N/A"),
            event.command_line.as_deref().unwrap_or("N/A"),
            event.baseline_violation.as_deref().unwrap_or("N/A"),
        );

        fs::write(&path, content)?;
        info!("Alert written: {}", path.display());
        Ok(path)
    }

    /// Generate a startup summary report.
    pub fn write_startup_report(&self, events_logged: i64) -> std::io::Result<PathBuf> {
        let now = chrono::Utc::now();
        let filename = format!("{}_startup_report.md", now.format("%Y-%m-%d_%H%M%S"));
        let path = self.artifact_dir.join("reports").join(&filename);

        let content = format!(
            "# Oversight — Monitor Startup Report\n\n\
             **Started**: {}  \n\
             **Events Logged**: {}  \n\
             **Mode**: Real-time ETW monitoring  \n\
             **Policy**: ZERO-TEETH (read-only observer)  \n\n\
             ## Active Monitoring\n\n\
             - Process creation / termination (ETW Kernel-Process)\n\
             - Network connections (ETW Kernel-Network)\n\
             - File system changes (USN Journal)\n\
             - Registry modifications (ETW Kernel-Registry)\n\
             - DNS queries (ETW DNS-Client)\n\n\
             ## Status\n\n\
             Monitoring is active. All events are being logged to the SQLite database.\n\
             Critical and High severity alerts will be written to `alerts/` immediately.\n",
            now.to_rfc3339(),
            events_logged,
        );

        fs::write(&path, content)?;
        info!("Startup report written: {}", path.display());
        Ok(path)
    }
}
