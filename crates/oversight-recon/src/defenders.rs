use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct DefenderInfo {
    pub windows_defender_enabled: bool,
    pub defender_version: Option<String>,
    pub real_time_protection: bool,
    pub sysmon_installed: bool,
    pub sysmon_config_hash: Option<String>,
    pub other_av_products: Vec<String>,
    pub firewall_enabled: bool,
    pub secure_boot: Option<bool>,
    pub vss_available: bool,
    pub vss_shadow_count: usize,
    pub applocker_enforced: bool,
}

pub fn gather_defender_info() -> DefenderInfo {
    DefenderInfo {
        windows_defender_enabled: check_service_running("WinDefend"),
        defender_version: get_defender_version(),
        real_time_protection: check_real_time_protection(),
        sysmon_installed: check_service_running("Sysmon64") || check_service_running("Sysmon"),
        sysmon_config_hash: None,
        other_av_products: enumerate_av_products(),
        firewall_enabled: check_firewall(),
        secure_boot: check_secure_boot(),
        vss_available: check_service_exists("VSS"),
        vss_shadow_count: count_vss_shadows(),
        applocker_enforced: check_service_running("AppIDSvc"),
    }
}

fn check_service_running(name: &str) -> bool {
    std::process::Command::new("sc")
        .args(["query", name])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
        .unwrap_or(false)
}

fn check_service_exists(name: &str) -> bool {
    std::process::Command::new("sc")
        .args(["query", name])
        .output()
        .map(|o| !String::from_utf8_lossy(&o.stdout).contains("FAILED"))
        .unwrap_or(false)
}

fn get_defender_version() -> Option<String> {
    std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-MpComputerStatus).AMProductVersion",
        ])
        .output()
        .ok()
        .and_then(|o| {
            let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if t.is_empty() || t.contains("Error") {
                None
            } else {
                Some(t)
            }
        })
}

fn check_real_time_protection() -> bool {
    std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-MpPreference).DisableRealtimeMonitoring",
        ])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_lowercase() == "false")
        .unwrap_or(false)
}

fn enumerate_av_products() -> Vec<String> {
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command",
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object -ExpandProperty displayName"])
        .output().ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout).lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn check_firewall() -> bool {
    std::process::Command::new("netsh")
        .args(["advfirewall", "show", "allprofiles", "state"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("ON"))
        .unwrap_or(false)
}

fn check_secure_boot() -> Option<bool> {
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", "Confirm-SecureBootUEFI"])
        .output()
        .ok()
        .and_then(|o| {
            match String::from_utf8_lossy(&o.stdout)
                .trim()
                .to_lowercase()
                .as_str()
            {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }
        })
}

fn count_vss_shadows() -> usize {
    std::process::Command::new("vssadmin")
        .args(["list", "shadows"])
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .matches("Shadow Copy ID:")
                .count()
        })
        .unwrap_or(0)
}
