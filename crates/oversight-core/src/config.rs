use crate::errors::{OversightError, OversightResult};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Top-level configuration loaded from baseline.toml
#[derive(Debug, Clone, Deserialize)]
pub struct OversightConfig {
    pub global: GlobalConfig,
    pub tools: Vec<ToolProfile>,
    pub system_baseline: Option<SystemBaseline>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GlobalConfig {
    pub alert_level: String,
    pub lookback_days: u32,
    pub self_memory_limit_mb: u32,
    pub scan_interval_hours: u32,
    pub artifact_dir: String,
}

/// A behavioral profile for a whitelisted AI/development tool.
#[derive(Debug, Clone, Deserialize)]
pub struct ToolProfile {
    pub name: String,
    pub process_names: Vec<String>,
    pub install_paths: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    #[serde(default)]
    pub allowed_child_processes: Vec<String>,
    #[serde(default)]
    pub allowed_file_patterns: Vec<String>,
    #[serde(default)]
    pub allowed_network_destinations: Vec<String>,
    #[serde(default)]
    pub forbidden_file_access: Vec<String>,
    #[serde(default)]
    pub max_cpu_percent: Option<u32>,
    #[serde(default)]
    pub max_memory_mb: Option<u32>,
    #[serde(default)]
    pub integrity_check: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SystemBaseline {
    #[serde(default)]
    pub trusted_signers: Vec<String>,
    #[serde(default)]
    pub system_network_processes: Vec<String>,
}

impl OversightConfig {
    /// Load configuration from a TOML file.
    pub fn load(path: &Path) -> OversightResult<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            OversightError::Config(format!("Failed to read config {}: {}", path.display(), e))
        })?;
        let config: OversightConfig = toml::from_str(&content)?;
        config.validate()?;
        Ok(config)
    }

    /// Load from the default config location relative to the executable.
    pub fn load_default() -> OversightResult<Self> {
        let exe_dir = std::env::current_exe()
            .map_err(|e| OversightError::Config(format!("Cannot determine exe path: {}", e)))?;
        let config_path = exe_dir
            .parent()
            .unwrap_or(Path::new("."))
            .join("..\\..\\config\\baseline.toml");

        if config_path.exists() {
            Self::load(&config_path)
        } else {
            // Try current directory
            let cwd_config = PathBuf::from("config\\baseline.toml");
            if cwd_config.exists() {
                Self::load(&cwd_config)
            } else {
                Err(OversightError::Config(
                    "No baseline.toml found. Searched: config/baseline.toml".to_string(),
                ))
            }
        }
    }

    /// Validate the configuration for consistency.
    fn validate(&self) -> OversightResult<()> {
        if self.tools.is_empty() {
            tracing::warn!("No tool profiles defined — all process activity will trigger alerts");
        }
        for tool in &self.tools {
            if tool.process_names.is_empty() {
                return Err(OversightError::Config(format!(
                    "Tool '{}' has no process_names defined",
                    tool.name
                )));
            }
        }
        Ok(())
    }

    /// Get the artifact output directory, creating it if necessary.
    pub fn artifact_dir(&self) -> OversightResult<PathBuf> {
        let dir = PathBuf::from(&self.global.artifact_dir);
        if !dir.exists() {
            std::fs::create_dir_all(&dir).map_err(OversightError::Io)?;
        }
        Ok(dir)
    }

    /// Find the tool profile that matches a given process name.
    pub fn find_tool_for_process(&self, process_name: &str) -> Option<&ToolProfile> {
        let lower = process_name.to_lowercase();
        self.tools
            .iter()
            .find(|t| t.process_names.iter().any(|pn| pn.to_lowercase() == lower))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_valid_config() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/baseline.toml");
        if path.exists() {
            let config = OversightConfig::load(&path).unwrap();
            assert!(config.tools.len() >= 3);
        }
    }

    #[test]
    fn test_find_tool_for_process() {
        let toml_str = r#"
            [global]
            alert_level = "paranoid"
            lookback_days = 60
            self_memory_limit_mb = 200
            scan_interval_hours = 6
            artifact_dir = "C:\\ThreatHunt_Artifacts"

            [[tools]]
            name = "test_tool"
            process_names = ["TestProc.exe", "Helper.exe"]
            install_paths = ["C:\\Temp"]
        "#;
        let config: OversightConfig = toml::from_str(toml_str).unwrap();
        assert!(config.find_tool_for_process("TESTPROC.EXE").is_some());
        assert!(config.find_tool_for_process("helper.exe").is_some());
        assert_eq!(
            config.find_tool_for_process("TestProc.exe").unwrap().name,
            "test_tool"
        );
    }

    #[test]
    fn test_find_tool_missing() {
        let toml_str = r#"
            [global]
            alert_level = "paranoid"
            lookback_days = 60
            self_memory_limit_mb = 200
            scan_interval_hours = 6
            artifact_dir = "C:\\ThreatHunt_Artifacts"

            [[tools]]
            name = "test_tool"
            process_names = ["TestProc.exe"]
            install_paths = ["C:\\Temp"]
        "#;
        let config: OversightConfig = toml::from_str(toml_str).unwrap();
        assert!(config.find_tool_for_process("unknown.exe").is_none());
    }

    #[test]
    fn test_artifact_dir_default() {
        let toml_str = r#"
            [global]
            alert_level = "paranoid"
            lookback_days = 60
            self_memory_limit_mb = 200
            scan_interval_hours = 6
            artifact_dir = "C:\\ThreatHunt_Artifacts"

            [[tools]]
            name = "test_tool"
            process_names = ["TestProc.exe"]
            install_paths = ["C:\\Temp"]
        "#;
        let config: OversightConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.global.artifact_dir, "C:\\ThreatHunt_Artifacts");
    }
}
