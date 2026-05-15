use crate::EnvironmentSnapshot;
use oversight_core::errors::OversightResult;
use std::fs;
use std::path::Path;
use tracing::info;

/// Write the full recon report as Markdown.
pub fn write_recon_report(
    snapshot: &EnvironmentSnapshot,
    artifact_dir: &Path,
) -> OversightResult<()> {
    let _ = fs::create_dir_all(artifact_dir);
    let path = artifact_dir.join("recon_report.md");

    let mut md = String::new();
    md.push_str("# Oversight — Environment Reconnaissance Report\n\n");
    md.push_str(&format!(
        "**Timestamp**: {}  \n\n",
        snapshot.timestamp.to_rfc3339()
    ));

    // Privilege
    md.push_str("## Privilege Context\n\n");
    md.push_str("| Field | Value |\n|-------|-------|\n");
    md.push_str(&format!(
        "| Administrator | {} |\n",
        snapshot.privilege.is_admin
    ));
    md.push_str(&format!(
        "| UAC Level | {} |\n",
        snapshot.privilege.uac_level
    ));
    md.push_str(&format!("| Username | {} |\n", snapshot.privilege.username));
    md.push_str(&format!("| Domain | {} |\n", snapshot.privilege.domain));
    md.push_str(&format!(
        "| Integrity Level | {} |\n",
        snapshot.privilege.integrity_level
    ));
    md.push_str(&format!(
        "| Privileges | {} |\n\n",
        snapshot.privilege.privileges.len()
    ));

    // Hardware
    md.push_str("## Hardware\n\n");
    md.push_str("| Field | Value |\n|-------|-------|\n");
    md.push_str(&format!("| CPU | {} |\n", snapshot.hardware.cpu_brand));
    md.push_str(&format!(
        "| Cores / Threads | {} / {} |\n",
        snapshot.hardware.cpu_cores, snapshot.hardware.cpu_threads
    ));
    md.push_str(&format!(
        "| Total RAM | {} MB |\n",
        snapshot.hardware.total_memory_mb
    ));
    md.push_str(&format!(
        "| Available RAM | {} MB |\n",
        snapshot.hardware.available_memory_mb
    ));
    md.push_str(&format!(
        "| Safe Buffer | {} MB |\n",
        snapshot.hardware.safe_buffer_mb
    ));
    md.push_str(&format!(
        "| OS | {} {} |\n",
        snapshot.hardware.os_name, snapshot.hardware.os_version
    ));
    md.push_str(&format!(
        "| Hostname | {} |\n\n",
        snapshot.hardware.hostname
    ));

    // Network
    md.push_str("## Network\n\n");
    md.push_str(&format!(
        "**Default Gateway**: {}  \n",
        snapshot.network.default_gateway.as_deref().unwrap_or("N/A")
    ));
    md.push_str(&format!(
        "**DNS Servers**: {}  \n\n",
        snapshot.network.dns_servers.join(", ")
    ));
    for adapter in &snapshot.network.adapters {
        md.push_str(&format!("### {}\n", adapter.name));
        md.push_str(&format!("- Status: {}  \n", adapter.status));
        md.push_str(&format!("- IPs: {}  \n", adapter.ip_addresses.join(", ")));
        if let Some(ref mac) = adapter.mac_address {
            md.push_str(&format!("- MAC: {}  \n", mac));
        }
        md.push('\n');
    }

    // Defenders
    md.push_str("## Security Products\n\n");
    md.push_str("| Product | Status |\n|---------|--------|\n");
    md.push_str(&format!(
        "| Windows Defender | {} |\n",
        if snapshot.defenders.windows_defender_enabled {
            "✅ Running"
        } else {
            "❌ Not running"
        }
    ));
    md.push_str(&format!(
        "| Real-time Protection | {} |\n",
        if snapshot.defenders.real_time_protection {
            "✅ Enabled"
        } else {
            "❌ Disabled"
        }
    ));
    md.push_str(&format!(
        "| Sysmon | {} |\n",
        if snapshot.defenders.sysmon_installed {
            "✅ Installed"
        } else {
            "❌ Not found"
        }
    ));
    md.push_str(&format!(
        "| Firewall | {} |\n",
        if snapshot.defenders.firewall_enabled {
            "✅ Enabled"
        } else {
            "❌ Disabled"
        }
    ));
    md.push_str(&format!(
        "| Secure Boot | {} |\n",
        match snapshot.defenders.secure_boot {
            Some(true) => "✅ Enabled",
            Some(false) => "❌ Disabled",
            None => "⚠️ Unknown",
        }
    ));
    md.push_str(&format!(
        "| VSS | {} ({} shadows) |\n",
        if snapshot.defenders.vss_available {
            "Available"
        } else {
            "Unavailable"
        },
        snapshot.defenders.vss_shadow_count
    ));
    md.push_str(&format!(
        "| AppLocker | {} |\n\n",
        if snapshot.defenders.applocker_enforced {
            "Enforced"
        } else {
            "Not enforced"
        }
    ));

    // AI Tools
    md.push_str("## AI Tool Inventory\n\n");
    md.push_str(&format!(
        "**Found**: {}  \n\n",
        snapshot.ai_tools.found_tools.join(", ")
    ));

    if let Some(ref tool) = snapshot.ai_tools.ollama {
        md.push_str(&format!(
            "### Ollama\n- Installed: {}\n- Path: {}\n- Running: {}\n\n",
            tool.installed,
            tool.executable_path.as_deref().unwrap_or("N/A"),
            tool.service_running
        ));
    }
    if let Some(ref tool) = snapshot.ai_tools.claude_code {
        md.push_str(&format!(
            "### Claude Code\n- Installed: {}\n- Path: {}\n\n",
            tool.installed,
            tool.executable_path.as_deref().unwrap_or("N/A")
        ));
    }
    if let Some(ref tool) = snapshot.ai_tools.antigravity {
        md.push_str(&format!(
            "### Antigravity\n- Installed: {}\n- Path: {}\n\n",
            tool.installed,
            tool.executable_path.as_deref().unwrap_or("N/A")
        ));
    }

    fs::write(&path, md)?;
    info!("Recon report written to: {}", path.display());
    Ok(())
}
