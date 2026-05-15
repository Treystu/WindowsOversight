use oversight_core::types::*;
use std::path::Path;

/// Scan PowerShell console history files for suspicious commands.
pub fn scan_history(lookback_days: u32) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let cutoff = chrono::Utc::now() - chrono::Duration::days(lookback_days as i64);

    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let history_path = format!(
        "{}\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt",
        home
    );

    let path = Path::new(&history_path);
    if !path.exists() {
        return events;
    }

    // Check modification time
    if let Ok(metadata) = path.metadata() {
        if let Ok(modified) = metadata.modified() {
            let mod_time: chrono::DateTime<chrono::Utc> = modified.into();
            if mod_time < cutoff {
                return events;
            }
        }
    }

    if let Ok(content) = std::fs::read_to_string(path) {
        let suspicious_patterns = [
            (
                "invoke-mimikatz",
                "Credential dumping tool",
                Severity::Critical,
            ),
            (
                "invoke-kerberoast",
                "Kerberoasting attack",
                Severity::Critical,
            ),
            ("invoke-bloodhound", "AD reconnaissance", Severity::Critical),
            (
                "-encodedcommand",
                "Encoded PowerShell execution",
                Severity::High,
            ),
            ("downloadstring", "Remote code download", Severity::High),
            (
                "invoke-webrequest.*exe",
                "Executable download",
                Severity::High,
            ),
            ("net user.*add", "User account creation", Severity::High),
            (
                "net localgroup.*admin",
                "Admin group modification",
                Severity::High,
            ),
            (
                "disable-realtimemonitoring",
                "Defender tampering",
                Severity::Critical,
            ),
            (
                "set-mppreference.*-disable",
                "Defender policy change",
                Severity::Critical,
            ),
            ("amsiutils", "AMSI bypass", Severity::Critical),
            ("bypass", "Execution policy bypass", Severity::Medium),
            (
                "new-psdrive.*registry",
                "Registry drive mounting",
                Severity::Low,
            ),
            ("reg add", "Registry modification", Severity::Medium),
            (
                "schtasks /create",
                "Scheduled task creation",
                Severity::Medium,
            ),
            ("sc create", "Service creation", Severity::Medium),
            (
                "certutil -urlcache",
                "File download via certutil",
                Severity::High,
            ),
        ];

        for line in content.lines() {
            let lower = line.to_lowercase().trim().to_string();
            if lower.is_empty() {
                continue;
            }

            for (pattern, description, severity) in &suspicious_patterns {
                if lower.contains(pattern) {
                    let event = SecurityEvent::new(
                        *severity,
                        AlertCategory::ProcessExecution,
                        EventSource::Forensics,
                        format!("Suspicious PowerShell history: {}", description),
                        format!("Command: {}\nHistory file: {}", line.trim(), history_path),
                    )
                    .with_mitre("T1059.001")
                    .with_command_line(line.trim());

                    events.push(event);
                    break;
                }
            }
        }
    }

    events
}
