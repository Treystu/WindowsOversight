use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// ─── Severity Levels ───────────────────────────────────────────────

/// Alert severity levels, ordered from most to least critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

// ─── Alert Categories ──────────────────────────────────────────────

/// Categories of security events, loosely mapped to MITRE ATT&CK tactics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertCategory {
    ProcessExecution,
    NetworkConnection,
    FileModification,
    RegistryModification,
    PersistenceMechanism,
    MemoryAnomaly,
    DriverLoad,
    ServiceInstall,
    ScheduledTask,
    WmiPersistence,
    CertificateAnomaly,
    DnsAnomaly,
    BaselineViolation,
    PrivilegeEscalation,
    LateralMovement,
    Discovery,
    Exfiltration,
    SystemIntegrity,
}

impl std::fmt::Display for AlertCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = serde_json::to_string(self).unwrap_or_default();
        write!(f, "{}", s.trim_matches('"'))
    }
}

// ─── Event Source ──────────────────────────────────────────────────

/// Where an event was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    EtwProcess,
    EtwNetwork,
    EtwFile,
    EtwRegistry,
    EtwDns,
    Forensics,
    Yara,
    Baseline,
    Recon,
    Integrity,
}

impl std::fmt::Display for EventSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = serde_json::to_string(self).unwrap_or_default();
        write!(f, "{}", s.trim_matches('"'))
    }
}

// ─── Security Event ────────────────────────────────────────────────

/// A single security event/finding. This is the core data unit that flows
/// through the entire Oversight pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// When the event was detected
    pub timestamp: DateTime<Utc>,
    /// Severity assessment
    pub severity: Severity,
    /// Category of the event
    pub category: AlertCategory,
    /// MITRE ATT&CK technique ID (e.g., "T1547.001")
    pub mitre_id: Option<String>,
    /// Where the event was detected
    pub source: EventSource,
    /// Short human-readable title
    pub title: String,
    /// Detailed description with full context
    pub detail: String,
    /// Associated process name
    pub process_name: Option<String>,
    /// Full path to the process executable
    pub process_path: Option<String>,
    /// Process ID
    pub process_pid: Option<u32>,
    /// Parent Process ID
    pub parent_pid: Option<u32>,
    /// SHA256 hash of the process executable
    pub hash_sha256: Option<String>,
    /// Network destination (IP:port or hostname)
    pub network_dst: Option<String>,
    /// File path involved
    pub file_path: Option<String>,
    /// Registry key involved
    pub registry_key: Option<String>,
    /// Which baseline rule was violated (if applicable)
    pub baseline_violation: Option<String>,
    /// Command line arguments
    pub command_line: Option<String>,
}

impl SecurityEvent {
    /// Create a new event with required fields only.
    pub fn new(
        severity: Severity,
        category: AlertCategory,
        source: EventSource,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: Utc::now(),
            severity,
            category,
            source,
            title: title.into(),
            detail: detail.into(),
            mitre_id: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            parent_pid: None,
            hash_sha256: None,
            network_dst: None,
            file_path: None,
            registry_key: None,
            baseline_violation: None,
            command_line: None,
        }
    }

    /// Builder: set MITRE ATT&CK ID
    pub fn with_mitre(mut self, id: impl Into<String>) -> Self {
        self.mitre_id = Some(id.into());
        self
    }

    /// Builder: set process context
    pub fn with_process(
        mut self,
        name: impl Into<String>,
        path: impl Into<String>,
        pid: u32,
    ) -> Self {
        self.process_name = Some(name.into());
        self.process_path = Some(path.into());
        self.process_pid = Some(pid);
        self
    }

    /// Builder: set parent PID
    pub fn with_parent(mut self, ppid: u32) -> Self {
        self.parent_pid = Some(ppid);
        self
    }

    /// Builder: set network destination
    pub fn with_network(mut self, dst: impl Into<String>) -> Self {
        self.network_dst = Some(dst.into());
        self
    }

    /// Builder: set file path
    pub fn with_file(mut self, path: impl Into<String>) -> Self {
        self.file_path = Some(path.into());
        self
    }

    /// Builder: set registry key
    pub fn with_registry(mut self, key: impl Into<String>) -> Self {
        self.registry_key = Some(key.into());
        self
    }

    /// Builder: set command line
    pub fn with_command_line(mut self, cmd: impl Into<String>) -> Self {
        self.command_line = Some(cmd.into());
        self
    }

    /// Builder: set hash
    pub fn with_hash(mut self, hash: impl Into<String>) -> Self {
        self.hash_sha256 = Some(hash.into());
        self
    }

    /// Builder: set baseline violation
    pub fn with_baseline_violation(mut self, rule: impl Into<String>) -> Self {
        self.baseline_violation = Some(rule.into());
        self
    }
}

// ─── Process Info Snapshot ─────────────────────────────────────────

/// A snapshot of process information at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub hash_sha256: Option<String>,
    pub signer: Option<String>,
    pub start_time: Option<DateTime<Utc>>,
    pub user: Option<String>,
}

// ─── Network Connection Info ───────────────────────────────────────

/// A snapshot of a network connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnectionInfo {
    pub pid: u32,
    pub process_name: Option<String>,
    pub protocol: String, // "TCP" or "UDP"
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_event_builder() {
        let event = SecurityEvent::new(
            Severity::High,
            AlertCategory::ProcessExecution,
            EventSource::EtwProcess,
            "Test Event",
            "Detailed description",
        )
        .with_mitre("T1059")
        .with_process("cmd.exe", r"C:\Windows\System32\cmd.exe", 1234)
        .with_parent(5678)
        .with_network("1.2.3.4:443")
        .with_file(r"C:\Temp\test.txt")
        .with_registry(r"HKLM\Software\Test")
        .with_command_line("cmd.exe /c ping localhost")
        .with_hash("fakehash")
        .with_baseline_violation("allowed_child_processes");

        assert_eq!(event.severity, Severity::High);
        assert_eq!(event.category, AlertCategory::ProcessExecution);
        assert_eq!(event.mitre_id.as_deref(), Some("T1059"));
        assert_eq!(event.process_name.as_deref(), Some("cmd.exe"));
        assert_eq!(
            event.process_path.as_deref(),
            Some(r"C:\Windows\System32\cmd.exe")
        );
        assert_eq!(event.process_pid, Some(1234));
        assert_eq!(event.parent_pid, Some(5678));
        assert_eq!(event.network_dst.as_deref(), Some("1.2.3.4:443"));
        assert_eq!(event.file_path.as_deref(), Some(r"C:\Temp\test.txt"));
        assert_eq!(event.registry_key.as_deref(), Some(r"HKLM\Software\Test"));
        assert_eq!(
            event.command_line.as_deref(),
            Some("cmd.exe /c ping localhost")
        );
        assert_eq!(event.hash_sha256.as_deref(), Some("fakehash"));
        assert_eq!(
            event.baseline_violation.as_deref(),
            Some("allowed_child_processes")
        );
    }

    #[test]
    fn test_severity_display() {
        assert_eq!(format!("{}", Severity::Critical), "CRITICAL");
        assert_eq!(format!("{}", Severity::High), "HIGH");
        assert_eq!(format!("{}", Severity::Medium), "MEDIUM");
        assert_eq!(format!("{}", Severity::Low), "LOW");
        assert_eq!(format!("{}", Severity::Info), "INFO");
    }

    #[test]
    fn test_severity_ordering() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }
}
