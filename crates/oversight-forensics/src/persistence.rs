use oversight_core::types::*;

/// Scan all known Windows persistence locations.
pub fn scan_all_persistence() -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    events.extend(scan_registry_run_keys());
    events.extend(scan_services());
    events.extend(scan_startup_folder());
    events.extend(scan_ifeo());
    events.extend(scan_appinit_dlls());
    events.extend(scan_winlogon());

    events
}

/// Scan registry Run/RunOnce keys for persistence entries.
fn scan_registry_run_keys() -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let keys = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ];

    for key_path in &keys {
        if let Ok(output) = std::process::Command::new("reg")
            .args(["query", key_path])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("HKEY_") {
                    continue;
                }

                // Each value line: name  REG_SZ  data
                let parts: Vec<&str> = trimmed.splitn(3, "    ").collect();
                if parts.len() >= 3 {
                    let name = parts[0].trim();
                    let value = parts[2].trim();

                    let severity = assess_run_key_risk(name, value);

                    let event = SecurityEvent::new(
                        severity,
                        AlertCategory::PersistenceMechanism,
                        EventSource::Forensics,
                        format!("Registry Run Key: {}", name),
                        format!("Key: {}\nValue: {}\nData: {}", key_path, name, value),
                    )
                    .with_mitre("T1547.001")
                    .with_registry(*key_path)
                    .with_file(value);

                    events.push(event);
                }
            }
        }
    }
    events
}

fn assess_run_key_risk(_name: &str, value: &str) -> Severity {
    let lower = value.to_lowercase();
    // High risk: execution from temp, appdata, or using LOLBins
    if lower.contains("\\temp\\")
        || lower.contains("\\tmp\\")
        || lower.contains("\\public\\")
        || lower.contains("powershell")
        || lower.contains("cmd.exe /")
        || lower.contains("mshta")
        || lower.contains("regsvr32")
        || lower.contains("certutil")
    {
        return Severity::High;
    }
    // Medium: non-standard paths
    if !lower.contains("\\program files")
        && !lower.contains("\\windows\\")
        && !lower.contains("\\microsoft\\")
    {
        return Severity::Medium;
    }
    Severity::Low
}

/// Scan Windows services for suspicious entries.
fn scan_services() -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    if let Ok(output) = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services",
            "/s",
            "/v",
            "ImagePath",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let mut current_key = String::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("HKEY_") {
                current_key = trimmed.to_string();
            } else if trimmed.contains("ImagePath") {
                let parts: Vec<&str> = trimmed.splitn(3, "    ").collect();
                if parts.len() >= 3 {
                    let path = parts[2].trim();
                    let lower = path.to_lowercase();

                    // Flag services running from unusual locations
                    if !lower.contains("\\windows\\")
                        && !lower.contains("\\program files")
                        && !lower.contains("\\system32\\")
                        && !lower.is_empty()
                    {
                        let svc_name = current_key.rsplit('\\').next().unwrap_or("unknown");
                        let event = SecurityEvent::new(
                            Severity::Medium,
                            AlertCategory::PersistenceMechanism,
                            EventSource::Forensics,
                            format!("Non-standard service path: {}", svc_name),
                            format!("Service: {}\nImagePath: {}", current_key, path),
                        )
                        .with_mitre("T1543.003")
                        .with_registry(&current_key)
                        .with_file(path);

                        events.push(event);
                    }
                }
            }
        }
    }
    events
}

/// Scan startup folders.
fn scan_startup_folder() -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let home = std::env::var("USERPROFILE").unwrap_or_default();

    let folders = [
        format!(
            "{}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            home
        ),
        "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup".to_string(),
    ];

    for folder in &folders {
        if let Ok(entries) = std::fs::read_dir(folder) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();

                // Skip desktop.ini
                if name.to_lowercase() == "desktop.ini" {
                    continue;
                }

                let event = SecurityEvent::new(
                    Severity::Medium,
                    AlertCategory::PersistenceMechanism,
                    EventSource::Forensics,
                    format!("Startup folder entry: {}", name),
                    format!("Path: {}", path.display()),
                )
                .with_mitre("T1547.001")
                .with_file(path.to_string_lossy().to_string());

                events.push(event);
            }
        }
    }
    events
}

/// Scan Image File Execution Options for debugger hijacking.
fn scan_ifeo() -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    if let Ok(output) = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            "/s",
            "/v",
            "Debugger",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let mut current_key = String::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("HKEY_") {
                current_key = trimmed.to_string();
            } else if trimmed.contains("Debugger") {
                let parts: Vec<&str> = trimmed.splitn(3, "    ").collect();
                if parts.len() >= 3 {
                    let debugger = parts[2].trim();
                    let exe_name = current_key.rsplit('\\').next().unwrap_or("unknown");

                    let event = SecurityEvent::new(
                        Severity::High,
                        AlertCategory::PersistenceMechanism,
                        EventSource::Forensics,
                        format!("IFEO Debugger hijack: {}", exe_name),
                        format!("Target: {}\nDebugger: {}", current_key, debugger),
                    )
                    .with_mitre("T1546.012")
                    .with_registry(&current_key);

                    events.push(event);
                }
            }
        }
    }
    events
}

/// Scan AppInit_DLLs for DLL injection persistence.
fn scan_appinit_dlls() -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let keys = [
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ];

    for key in &keys {
        if let Ok(output) = std::process::Command::new("reg")
            .args(["query", key, "/v", "AppInit_DLLs"])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if line.contains("AppInit_DLLs") {
                    let parts: Vec<&str> = line.trim().splitn(3, "    ").collect();
                    if parts.len() >= 3 {
                        let dlls = parts[2].trim();
                        if !dlls.is_empty() {
                            let event = SecurityEvent::new(
                                Severity::High,
                                AlertCategory::PersistenceMechanism,
                                EventSource::Forensics,
                                "AppInit_DLLs configured",
                                format!("Key: {}\nDLLs: {}", key, dlls),
                            )
                            .with_mitre("T1546.010")
                            .with_registry(*key);

                            events.push(event);
                        }
                    }
                }
            }
        }
    }
    events
}

/// Scan Winlogon helper DLLs.
fn scan_winlogon() -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    let values = ["Shell", "Userinit", "Notify"];

    for val_name in &values {
        if let Ok(output) = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "/v",
                val_name,
            ])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if line.contains(val_name) {
                    let parts: Vec<&str> = line.trim().splitn(3, "    ").collect();
                    if parts.len() >= 3 {
                        let data = parts[2].trim();
                        let expected = match *val_name {
                            "Shell" => "explorer.exe",
                            "Userinit" => "C:\\Windows\\system32\\userinit.exe,",
                            _ => "",
                        };

                        if !expected.is_empty() && !data.eq_ignore_ascii_case(expected) {
                            let event = SecurityEvent::new(
                                Severity::Critical,
                                AlertCategory::PersistenceMechanism,
                                EventSource::Forensics,
                                format!("Winlogon {} modified", val_name),
                                format!("Expected: {}\nActual: {}", expected, data),
                            )
                            .with_mitre("T1547.004")
                            .with_registry(
                                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                            );

                            events.push(event);
                        }
                    }
                }
            }
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assess_run_key_risk_temp() {
        assert_eq!(
            assess_run_key_risk("Test", r"C:\Windows\Temp\malware.exe"),
            Severity::High
        );
        assert_eq!(
            assess_run_key_risk("Test", r"C:\Users\Admin\AppData\Local\Temp\drop.exe"),
            Severity::High
        );
    }

    #[test]
    fn test_assess_run_key_risk_program_files() {
        assert_eq!(
            assess_run_key_risk("GoodApp", r"C:\Program Files\App\good.exe"),
            Severity::Low
        );
        assert_eq!(
            assess_run_key_risk("GoodApp2", r"C:\Windows\notepad.exe"),
            Severity::Low
        );
    }

    #[test]
    fn test_assess_run_key_risk_lolbin() {
        assert_eq!(
            assess_run_key_risk("Suspicious", "powershell.exe -nop -w hidden -c ..."),
            Severity::High
        );
        assert_eq!(
            assess_run_key_risk("Cert", "certutil -urlcache -f http://..."),
            Severity::High
        );
    }

    #[test]
    fn test_assess_run_key_risk_nonstandard() {
        assert_eq!(
            assess_run_key_risk("Unknown", r"C:\MyCustomFolder\app.exe"),
            Severity::Medium
        );
    }
}
