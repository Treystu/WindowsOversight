//! # Oversight Recon
//!
//! Dynamic environment reconnaissance. Maps the host system's privilege
//! context, hardware, network topology, installed defenses, and AI tool
//! installations without any user interaction.

pub mod ai_tools;
pub mod defenders;
pub mod hardware;
pub mod network;
pub mod privilege;
pub mod report;

use oversight_core::errors::OversightResult;
use std::path::Path;
use tracing::info;

/// Full environment snapshot produced by the recon phase.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EnvironmentSnapshot {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub privilege: privilege::PrivilegeInfo,
    pub hardware: hardware::HardwareInfo,
    pub network: network::NetworkInfo,
    pub defenders: defenders::DefenderInfo,
    pub ai_tools: ai_tools::AiToolInfo,
}

/// Run the full reconnaissance sweep and return the snapshot.
pub fn run_recon() -> OversightResult<EnvironmentSnapshot> {
    info!("Starting dynamic environment reconnaissance...");

    let priv_info = privilege::gather_privilege_info();
    info!(
        "  Privilege context: admin={}, uac={}",
        priv_info.is_admin, priv_info.uac_level
    );

    let hw_info = hardware::gather_hardware_info();
    info!(
        "  Hardware: {} cores, {} MB RAM",
        hw_info.cpu_cores, hw_info.total_memory_mb
    );

    let net_info = network::gather_network_info();
    info!("  Network: {} adapters detected", net_info.adapters.len());

    let def_info = defenders::gather_defender_info();
    info!(
        "  Defenders: Defender={}, Sysmon={}",
        def_info.windows_defender_enabled, def_info.sysmon_installed
    );

    let ai_info = ai_tools::gather_ai_tool_info();
    info!("  AI tools found: {}", ai_info.found_tools.join(", "));

    Ok(EnvironmentSnapshot {
        timestamp: chrono::Utc::now(),
        privilege: priv_info,
        hardware: hw_info,
        network: net_info,
        defenders: def_info,
        ai_tools: ai_info,
    })
}

/// Run recon and write the report to the artifact directory.
pub fn run_recon_with_report(artifact_dir: &Path) -> OversightResult<EnvironmentSnapshot> {
    let snapshot = run_recon()?;
    report::write_recon_report(&snapshot, artifact_dir)?;
    Ok(snapshot)
}
