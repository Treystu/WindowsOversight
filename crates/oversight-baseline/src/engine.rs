use oversight_core::config::{OversightConfig, ToolProfile};

/// The baseline engine evaluates process behavior against the configured
/// AI developer tool profiles. If a process matches a profile, its
/// activity is checked against the profile's constraints. If it doesn't
/// match any profile, it's flagged for review.
pub struct BaselineEngine {
    config: OversightConfig,
}

/// Result of a baseline check.
#[derive(Debug)]
pub enum BaselineVerdict {
    /// Activity matches a known tool profile and is within bounds
    Whitelisted { tool_name: String },
    /// Activity matches a known tool profile but violates a constraint
    Violation {
        tool_name: String,
        rule: String,
        detail: String,
    },
    /// Activity does not match any known tool profile
    Unknown,
}

impl BaselineEngine {
    pub fn new(config: OversightConfig) -> Self {
        Self { config }
    }

    /// Check if a process name belongs to a whitelisted tool.
    pub fn is_whitelisted_process(&self, process_name: &str) -> bool {
        self.config.find_tool_for_process(process_name).is_some()
    }

    /// Check if a process is a known Windows system process.
    pub fn is_system_process(&self, process_name: &str) -> bool {
        if let Some(ref baseline) = self.config.system_baseline {
            baseline
                .system_network_processes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(process_name))
        } else {
            false
        }
    }

    /// Evaluate a child process spawn against the parent's tool profile.
    pub fn check_child_process(
        &self,
        parent_process_name: &str,
        child_process_name: &str,
    ) -> BaselineVerdict {
        match self.config.find_tool_for_process(parent_process_name) {
            Some(profile) => {
                if self.is_child_allowed(profile, child_process_name) {
                    BaselineVerdict::Whitelisted {
                        tool_name: profile.name.clone(),
                    }
                } else {
                    BaselineVerdict::Violation {
                        tool_name: profile.name.clone(),
                        rule: "allowed_child_processes".to_string(),
                        detail: format!(
                            "{} spawned unexpected child process: {}",
                            parent_process_name, child_process_name
                        ),
                    }
                }
            }
            None => BaselineVerdict::Unknown,
        }
    }

    /// Evaluate a network connection against the process's tool profile.
    pub fn check_network_connection(
        &self,
        process_name: &str,
        destination: &str,
        port: u16,
    ) -> BaselineVerdict {
        // Localhost traffic is always allowed
        if is_localhost(destination) {
            if let Some(profile) = self.config.find_tool_for_process(process_name) {
                return BaselineVerdict::Whitelisted {
                    tool_name: profile.name.clone(),
                };
            }
        }

        match self.config.find_tool_for_process(process_name) {
            Some(profile) => {
                if self.is_network_allowed(profile, destination, port) {
                    BaselineVerdict::Whitelisted {
                        tool_name: profile.name.clone(),
                    }
                } else {
                    BaselineVerdict::Violation {
                        tool_name: profile.name.clone(),
                        rule: "allowed_network_destinations".to_string(),
                        detail: format!(
                            "{} connected to unauthorized destination: {}:{}",
                            process_name, destination, port
                        ),
                    }
                }
            }
            None => BaselineVerdict::Unknown,
        }
    }

    /// Evaluate file access against the process's tool profile.
    pub fn check_file_access(&self, process_name: &str, file_path: &str) -> BaselineVerdict {
        match self.config.find_tool_for_process(process_name) {
            Some(profile) => {
                // Check forbidden paths first — these always trigger
                if self.is_forbidden_file(profile, file_path) {
                    return BaselineVerdict::Violation {
                        tool_name: profile.name.clone(),
                        rule: "forbidden_file_access".to_string(),
                        detail: format!("{} accessed FORBIDDEN path: {}", process_name, file_path),
                    };
                }
                BaselineVerdict::Whitelisted {
                    tool_name: profile.name.clone(),
                }
            }
            None => BaselineVerdict::Unknown,
        }
    }

    /// Evaluate a port binding against the process's tool profile.
    pub fn check_port_binding(&self, process_name: &str, port: u16) -> BaselineVerdict {
        match self.config.find_tool_for_process(process_name) {
            Some(profile) => {
                if profile.allowed_ports.is_empty() || profile.allowed_ports.contains(&port) {
                    BaselineVerdict::Whitelisted {
                        tool_name: profile.name.clone(),
                    }
                } else {
                    BaselineVerdict::Violation {
                        tool_name: profile.name.clone(),
                        rule: "allowed_ports".to_string(),
                        detail: format!("{} bound to unauthorized port: {}", process_name, port),
                    }
                }
            }
            None => BaselineVerdict::Unknown,
        }
    }

    // ─── Internal helpers ──────────────────────────────────────────

    fn is_child_allowed(&self, profile: &ToolProfile, child_name: &str) -> bool {
        // Wildcard means everything is allowed
        if profile.allowed_child_processes.iter().any(|p| p == "*") {
            return true;
        }
        profile
            .allowed_child_processes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(child_name))
    }

    fn is_network_allowed(&self, profile: &ToolProfile, destination: &str, _port: u16) -> bool {
        if is_localhost(destination) {
            return true;
        }
        profile.allowed_network_destinations.iter().any(|pattern| {
            if pattern.starts_with("*.") {
                let suffix = &pattern[1..]; // ".domain.com"
                destination.ends_with(suffix) || destination == &pattern[2..]
            } else {
                pattern.eq_ignore_ascii_case(destination)
            }
        })
    }

    fn is_forbidden_file(&self, profile: &ToolProfile, file_path: &str) -> bool {
        let lower = file_path.to_lowercase();
        profile.forbidden_file_access.iter().any(|pattern| {
            let pattern_lower = pattern.to_lowercase().replace('/', "\\");
            lower.contains(&pattern_lower) || lower == pattern_lower
        })
    }
}

/// Check if an address is a localhost/loopback address.
fn is_localhost(addr: &str) -> bool {
    let addr_lower = addr.to_lowercase();
    addr_lower == "127.0.0.1"
        || addr_lower == "localhost"
        || addr_lower == "::1"
        || addr_lower.starts_with("127.")
        || addr_lower == "0.0.0.0"
}

#[cfg(test)]
mod tests {
    use super::*;
    use oversight_core::config::*;

    fn test_config() -> OversightConfig {
        OversightConfig {
            global: GlobalConfig {
                alert_level: "paranoid".to_string(),
                lookback_days: 60,
                self_memory_limit_mb: 200,
                scan_interval_hours: 6,
                artifact_dir: "C:\\ThreatHunt_Artifacts".to_string(),
            },
            tools: vec![
                ToolProfile {
                    name: "ollama".to_string(),
                    process_names: vec!["ollama.exe".to_string()],
                    install_paths: vec![],
                    allowed_ports: vec![11434],
                    allowed_child_processes: vec!["ollama_llama_server.exe".to_string()],
                    allowed_file_patterns: vec![],
                    allowed_network_destinations: vec![
                        "127.0.0.1".to_string(),
                        "*.ollama.ai".to_string(),
                    ],
                    forbidden_file_access: vec!["C:\\Windows\\System32\\config\\SAM".to_string()],
                    max_cpu_percent: None,
                    max_memory_mb: None,
                    integrity_check: false,
                },
                ToolProfile {
                    name: "wildcard_tool".to_string(),
                    process_names: vec!["wildcard.exe".to_string()],
                    install_paths: vec![],
                    allowed_ports: vec![],
                    allowed_child_processes: vec!["*".to_string()],
                    allowed_file_patterns: vec![],
                    allowed_network_destinations: vec![],
                    forbidden_file_access: vec![],
                    max_cpu_percent: None,
                    max_memory_mb: None,
                    integrity_check: false,
                },
            ],
            system_baseline: Some(SystemBaseline {
                trusted_signers: vec![],
                system_network_processes: vec!["svchost.exe".to_string()],
            }),
        }
    }

    #[test]
    fn test_whitelisted_process() {
        let engine = BaselineEngine::new(test_config());
        assert!(engine.is_whitelisted_process("ollama.exe"));
        assert!(!engine.is_whitelisted_process("malware.exe"));
    }

    #[test]
    fn test_child_process_violation() {
        let engine = BaselineEngine::new(test_config());
        let result = engine.check_child_process("ollama.exe", "cmd.exe");
        assert!(matches!(result, BaselineVerdict::Violation { .. }));
    }

    #[test]
    fn test_child_process_wildcard() {
        let engine = BaselineEngine::new(test_config());
        let result = engine.check_child_process("wildcard.exe", "any_child.exe");
        assert!(matches!(result, BaselineVerdict::Whitelisted { .. }));
    }

    #[test]
    fn test_network_localhost_allowed() {
        let engine = BaselineEngine::new(test_config());
        let result = engine.check_network_connection("ollama.exe", "127.0.0.1", 11434);
        assert!(matches!(result, BaselineVerdict::Whitelisted { .. }));
    }

    #[test]
    fn test_network_wildcard_domain() {
        let engine = BaselineEngine::new(test_config());
        let result = engine.check_network_connection("ollama.exe", "registry.ollama.ai", 443);
        assert!(matches!(result, BaselineVerdict::Whitelisted { .. }));
    }

    #[test]
    fn test_network_violation() {
        let engine = BaselineEngine::new(test_config());
        let result = engine.check_network_connection("ollama.exe", "evil.com", 80);
        assert!(matches!(result, BaselineVerdict::Violation { .. }));
    }

    #[test]
    fn test_forbidden_file_violation() {
        let engine = BaselineEngine::new(test_config());
        let result = engine.check_file_access("ollama.exe", r"C:\Windows\System32\config\SAM");
        assert!(
            matches!(result, BaselineVerdict::Violation { rule, .. } if rule == "forbidden_file_access")
        );
    }

    #[test]
    fn test_port_binding_violation() {
        let engine = BaselineEngine::new(test_config());
        let result = engine.check_port_binding("ollama.exe", 9999);
        assert!(
            matches!(result, BaselineVerdict::Violation { rule, .. } if rule == "allowed_ports")
        );
    }

    #[test]
    fn test_system_process_recognition() {
        let engine = BaselineEngine::new(test_config());
        assert!(engine.is_system_process("svchost.exe"));
        assert!(engine.is_system_process("SVCHOST.EXE"));
        assert!(!engine.is_system_process("normal.exe"));
    }
}
