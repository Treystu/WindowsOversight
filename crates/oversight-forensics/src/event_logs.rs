use oversight_core::types::*;

/// Scan Windows Event Logs for suspicious activity in the lookback window.
pub fn scan_security_events(lookback_days: u32) -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    // Query Security log for interesting event IDs via wevtutil
    events.extend(query_new_services(lookback_days));
    events.extend(query_account_changes(lookback_days));
    events.extend(query_powershell_scriptblocks(lookback_days));
    events.extend(query_suspicious_process_creation(lookback_days));

    events
}

/// Query for system crashes, application hangs, and bugchecks.
pub fn scan_crash_events(lookback_days: u32) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let ms = lookback_days as u64 * 86400 * 1000;

    // System Log: 6008 (Unexpected shutdown), 41 (Kernel-Power), 1001 (Bugcheck/BSOD), 7031/7034 (Service Crash)
    let sys_query = format!(
        "*[System[(EventID=6008 or EventID=41 or EventID=1001 or EventID=7031 or EventID=7034) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        ms
    );
    if let Ok(output) = std::process::Command::new("wevtutil")
        .args([
            "qe",
            "System",
            &format!("/q:{}", sys_query),
            "/f:text",
            "/c:100",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for chunk in text.split("Event[") {
            if chunk.trim().is_empty() {
                continue;
            }
            let excerpt = &chunk[..std::cmp::min(1000, chunk.len())];
            let event = SecurityEvent::new(
                Severity::High,
                AlertCategory::SystemIntegrity,
                EventSource::Forensics,
                "System Crash / Unexpected Shutdown Detected",
                format!("Excerpt:\n{}", excerpt),
            )
            .with_mitre("T1529");
            events.push(event);
        }
    }

    // Application Log: 1000 (App Crash), 1002 (App Hang)
    let app_query = format!(
        "*[System[(EventID=1000 or EventID=1002) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        ms
    );
    if let Ok(output) = std::process::Command::new("wevtutil")
        .args([
            "qe",
            "Application",
            &format!("/q:{}", app_query),
            "/f:text",
            "/c:100",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for chunk in text.split("Event[") {
            if chunk.trim().is_empty() {
                continue;
            }
            let excerpt = &chunk[..std::cmp::min(1000, chunk.len())];
            let event = SecurityEvent::new(
                Severity::Medium,
                AlertCategory::SystemIntegrity,
                EventSource::Forensics,
                "Application Crash or Hang Detected",
                format!("Excerpt:\n{}", excerpt),
            )
            .with_mitre("T1489");
            events.push(event);
        }
    }

    events
}

/// Query for new service installations (Event ID 7045 in System log).
fn query_new_services(lookback_days: u32) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let ms = lookback_days as u64 * 86400 * 1000;

    let query = format!(
        "*[System[(EventID=7045) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        ms
    );

    if let Ok(output) = std::process::Command::new("wevtutil")
        .args([
            "qe",
            "System",
            &format!("/q:{}", query),
            "/f:text",
            "/c:100",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let entries = parse_wevtutil_text(&text);

        for entry in entries {
            let service_name = entry.get("ServiceName").cloned().unwrap_or_default();
            let image_path = entry.get("ImagePath").cloned().unwrap_or_default();
            let service_type = entry.get("ServiceType").cloned().unwrap_or_default();
            let start_type = entry.get("StartType").cloned().unwrap_or_default();
            let timestamp = entry.get("TimeCreated").cloned().unwrap_or_default();

            let lower_path = image_path.to_lowercase();
            let severity = if lower_path.contains("\\temp\\")
                || lower_path.contains("\\appdata\\")
                || lower_path.contains("powershell")
                || lower_path.contains("cmd.exe /")
            {
                Severity::High
            } else if !lower_path.contains("\\windows\\") && !lower_path.contains("\\program files")
            {
                Severity::Medium
            } else {
                Severity::Low
            };

            let event = SecurityEvent::new(
                severity,
                AlertCategory::ServiceInstall,
                EventSource::Forensics,
                format!("New service installed: {}", service_name),
                format!(
                    "Time: {}\nPath: {}\nType: {}\nStart: {}",
                    timestamp, image_path, service_type, start_type
                ),
            )
            .with_mitre("T1543.003")
            .with_file(&image_path);

            events.push(event);
        }
    }
    events
}

/// Query for account creation and group membership changes.
fn query_account_changes(lookback_days: u32) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let ms = lookback_days as u64 * 86400 * 1000;

    // Event IDs: 4720 (account created), 4732 (member added to group)
    let query = format!(
        "*[System[(EventID=4720 or EventID=4732 or EventID=4728) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        ms
    );

    if let Ok(output) = std::process::Command::new("wevtutil")
        .args([
            "qe",
            "Security",
            &format!("/q:{}", query),
            "/f:text",
            "/c:50",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        if !text.trim().is_empty() && text.contains("Event[") {
            let event = SecurityEvent::new(
                Severity::High,
                AlertCategory::PrivilegeEscalation,
                EventSource::Forensics,
                "Account creation or group membership change detected",
                format!(
                    "Security events found in last {} days. Raw output:\n{}",
                    lookback_days,
                    &text[..std::cmp::min(2000, text.len())]
                ),
            )
            .with_mitre("T1136.001");

            events.push(event);
        }
    }
    events
}

/// Query PowerShell Script Block Logging (Event ID 4104).
fn query_powershell_scriptblocks(lookback_days: u32) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let ms = lookback_days as u64 * 86400 * 1000;

    let query = format!(
        "*[System[(EventID=4104) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        ms
    );

    if let Ok(output) = std::process::Command::new("wevtutil")
        .args([
            "qe",
            "Microsoft-Windows-PowerShell/Operational",
            &format!("/q:{}", query),
            "/f:text",
            "/c:200",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let suspicious = [
            "invoke-mimikatz",
            "invoke-expression",
            "downloadstring",
            "net.webclient",
            "iex(",
            "frombase64string",
            "bypass",
            "-enc ",
            "-encodedcommand",
            "amsiutils",
            "disable-realtimemonitoring",
            "set-mppreference",
            "new-object system.net.sockets",
            "invoke-shellcode",
        ];

        for chunk in text.split("Event[") {
            let lower = chunk.to_lowercase();
            for pattern in &suspicious {
                if lower.contains(pattern) {
                    let excerpt = &chunk[..std::cmp::min(1000, chunk.len())];
                    let event = SecurityEvent::new(
                        Severity::High,
                        AlertCategory::ProcessExecution,
                        EventSource::Forensics,
                        format!("Suspicious PowerShell script block: {}", pattern),
                        format!("Matched pattern: {}\nExcerpt:\n{}", pattern, excerpt),
                    )
                    .with_mitre("T1059.001");

                    events.push(event);
                    break; // One alert per script block
                }
            }
        }
    }
    events
}

/// Query for suspicious process creation (Event ID 4688 if audit is enabled).
fn query_suspicious_process_creation(lookback_days: u32) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let ms = lookback_days as u64 * 86400 * 1000;

    let query = format!(
        "*[System[(EventID=4688) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        ms
    );

    if let Ok(output) = std::process::Command::new("wevtutil")
        .args([
            "qe",
            "Security",
            &format!("/q:{}", query),
            "/f:text",
            "/c:500",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);

        // Look for processes spawned from suspicious locations
        for chunk in text.split("Event[") {
            let lower = chunk.to_lowercase();
            if lower.contains("\\temp\\")
                || lower.contains("\\downloads\\")
                    && (lower.contains(".exe") || lower.contains(".bat") || lower.contains(".ps1"))
            {
                let excerpt = &chunk[..std::cmp::min(500, chunk.len())];
                let event = SecurityEvent::new(
                    Severity::Medium,
                    AlertCategory::ProcessExecution,
                    EventSource::Forensics,
                    "Process execution from suspicious path",
                    format!("Excerpt:\n{}", excerpt),
                )
                .with_mitre("T1204.002");

                events.push(event);
            }
        }
    }
    events
}

/// Parse wevtutil text output into a list of key-value maps.
fn parse_wevtutil_text(text: &str) -> Vec<std::collections::HashMap<String, String>> {
    let mut results = Vec::new();
    let mut current = std::collections::HashMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Event[") {
            if !current.is_empty() {
                results.push(current.clone());
                current.clear();
            }
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(": ") {
            current.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    if !current.is_empty() {
        results.push(current);
    }
    results
}
