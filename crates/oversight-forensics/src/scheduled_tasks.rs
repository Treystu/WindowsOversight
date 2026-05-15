use oversight_core::types::*;
use std::path::Path;

/// Scan all scheduled tasks for suspicious entries.
pub fn scan_scheduled_tasks() -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    // Use schtasks to enumerate all tasks in CSV format
    if let Ok(output) = std::process::Command::new("schtasks")
        .args(["/Query", "/FO", "CSV", "/V", "/NH"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let fields: Vec<&str> = parse_csv_line(line);
            if fields.len() < 9 {
                continue;
            }

            let task_name = fields[1].trim_matches('"');
            let status = fields[3].trim_matches('"');
            let run_as = fields[6].trim_matches('"');
            let action = if fields.len() > 8 {
                fields[8].trim_matches('"')
            } else {
                ""
            };

            // Skip Microsoft built-in tasks
            if task_name.starts_with("\\Microsoft\\") {
                continue;
            }

            let severity = assess_task_risk(task_name, action, run_as);

            if severity >= Severity::Low {
                let event = SecurityEvent::new(
                    severity,
                    AlertCategory::ScheduledTask,
                    EventSource::Forensics,
                    format!("Scheduled Task: {}", task_name),
                    format!("Action: {}\nRun As: {}\nStatus: {}", action, run_as, status),
                )
                .with_mitre("T1053.005");

                events.push(event);
            }
        }
    }

    // Also scan for hidden tasks via registry (missing SD value)
    events.extend(scan_hidden_tasks());

    // Scan task XML files directly
    events.extend(scan_task_xml_files());

    events
}

fn assess_task_risk(_name: &str, action: &str, run_as: &str) -> Severity {
    let lower_action = action.to_lowercase();

    // High risk indicators
    if lower_action.contains("\\temp\\")
        || lower_action.contains("\\tmp\\")
        || lower_action.contains("\\appdata\\")
        || lower_action.contains("\\public\\")
        || lower_action.contains("-encodedcommand")
        || lower_action.contains("-enc ")
        || lower_action.contains("downloadstring")
        || lower_action.contains("invoke-expression")
        || lower_action.contains("iex ")
        || lower_action.contains("base64")
    {
        return Severity::High;
    }

    // Medium: LOLBins in scheduled tasks
    let lolbins = [
        "mshta",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "wscript",
        "cscript",
    ];
    if lolbins.iter().any(|l| lower_action.contains(l)) {
        return Severity::Medium;
    }

    // Running as SYSTEM from non-standard path
    if run_as.eq_ignore_ascii_case("SYSTEM")
        && !lower_action.contains("\\windows\\")
        && !lower_action.contains("\\program files")
    {
        return Severity::Medium;
    }

    Severity::Low
}

/// Scan for tasks with missing Security Descriptor (hidden tasks technique).
fn scan_hidden_tasks() -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    if let Ok(output) = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree",
            "/s",
            "/v",
            "SD",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let mut current_key = String::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("HKEY_") {
                current_key = trimmed.to_string();
            }
            // If we find "ERROR" after a key, the SD is missing -> hidden task
            if trimmed.contains("ERROR") && !current_key.is_empty() {
                let task_name = current_key.rsplit('\\').next().unwrap_or("unknown");

                // Skip some known system entries
                if task_name == "Tree" {
                    continue;
                }

                let event = SecurityEvent::new(
                    Severity::Critical,
                    AlertCategory::ScheduledTask,
                    EventSource::Forensics,
                    format!("HIDDEN scheduled task detected: {}", task_name),
                    format!("Registry key {} is missing Security Descriptor. This is a known technique (Tarrask) to hide tasks from schtasks.exe and Task Scheduler GUI.", current_key),
                )
                .with_mitre("T1053.005")
                .with_registry(&current_key);

                events.push(event);
            }
        }
    }

    events
}

/// Scan XML task definitions directly on disk.
fn scan_task_xml_files() -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let tasks_dir = Path::new(r"C:\Windows\System32\Tasks");

    if !tasks_dir.exists() {
        return events;
    }

    scan_task_dir(tasks_dir, &mut events);
    events
}

fn scan_task_dir(dir: &Path, events: &mut Vec<SecurityEvent>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                // Skip Microsoft directory (too many legitimate tasks)
                if path.file_name().map(|n| n.to_string_lossy().to_lowercase())
                    == Some("microsoft".to_string())
                {
                    continue;
                }
                scan_task_dir(&path, events);
            } else if let Ok(content) = std::fs::read_to_string(&path) {
                analyze_task_xml(&path, &content, events);
            }
        }
    }
}

fn analyze_task_xml(path: &Path, content: &str, events: &mut Vec<SecurityEvent>) {
    let lower = content.to_lowercase();

    // Check for suspicious command content in XML
    let suspicious_patterns = [
        ("powershell.*-enc", "Encoded PowerShell command"),
        ("cmd.*/c", "Command shell execution"),
        ("downloadstring", "Download and execute pattern"),
        ("invoke-webrequest", "Web request in task"),
        ("certutil.*-urlcache", "Certutil download technique"),
        ("bitsadmin.*transfer", "BITS transfer technique"),
    ];

    for (pattern, description) in &suspicious_patterns {
        if lower.contains(&pattern.replace(".*", "")) {
            let event = SecurityEvent::new(
                Severity::High,
                AlertCategory::ScheduledTask,
                EventSource::Forensics,
                format!(
                    "Suspicious task XML: {}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ),
                format!(
                    "Pattern: {}\nFile: {}\nExcerpt: {}",
                    description,
                    path.display(),
                    &content[..std::cmp::min(500, content.len())]
                ),
            )
            .with_mitre("T1053.005")
            .with_file(path.to_string_lossy().to_string());

            events.push(event);
            break; // One alert per file
        }
    }
}

fn parse_csv_line(line: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                fields.push(&line[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    fields.push(&line[start..]);
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_csv_quoted() {
        let line = r#""a,b",c"#;
        let parsed = parse_csv_line(line);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], r#""a,b""#);
        assert_eq!(parsed[1], "c");
    }

    #[test]
    fn test_assess_task_risk_encoded() {
        let sev = assess_task_risk("Name", "powershell.exe -encodedcommand AAAAA", "SYSTEM");
        assert_eq!(sev, Severity::High);
    }
}
