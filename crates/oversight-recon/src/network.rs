use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    pub adapters: Vec<NetworkAdapter>,
    pub default_gateway: Option<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkAdapter {
    pub name: String,
    pub description: String,
    pub ip_addresses: Vec<String>,
    pub mac_address: Option<String>,
    pub adapter_type: String,
    pub status: String,
}

pub fn gather_network_info() -> NetworkInfo {
    let mut adapters = Vec::new();
    let mut gateway = None;
    let mut dns = Vec::new();

    // Use ipconfig output parsing as a reliable cross-version approach
    if let Ok(output) = std::process::Command::new("ipconfig").arg("/all").output() {
        let text = String::from_utf8_lossy(&output.stdout);
        let mut current_adapter: Option<NetworkAdapter> = None;

        for line in text.lines() {
            let trimmed = line.trim();

            // New adapter section starts with a non-indented line ending in ':'
            if !line.starts_with(' ') && !line.starts_with('\t') && line.ends_with(':') {
                if let Some(adapter) = current_adapter.take() {
                    adapters.push(adapter);
                }
                current_adapter = Some(NetworkAdapter {
                    name: trimmed.trim_end_matches(':').to_string(),
                    description: String::new(),
                    ip_addresses: Vec::new(),
                    mac_address: None,
                    adapter_type: String::new(),
                    status: "active".to_string(),
                });
            }

            if let Some(ref mut adapter) = current_adapter {
                if trimmed.starts_with("Description") {
                    adapter.description = extract_value(trimmed);
                } else if trimmed.starts_with("Physical Address") {
                    adapter.mac_address = Some(extract_value(trimmed));
                } else if trimmed.starts_with("IPv4 Address")
                    || trimmed.starts_with("IP Address")
                    || trimmed.starts_with("IPv6 Address")
                {
                    let ip = extract_value(trimmed)
                        .replace("(Preferred)", "")
                        .trim()
                        .to_string();
                    adapter.ip_addresses.push(ip);
                } else if trimmed.starts_with("Default Gateway") {
                    let gw = extract_value(trimmed);
                    if !gw.is_empty() {
                        gateway = Some(gw);
                    }
                } else if trimmed.starts_with("DNS Servers") {
                    let server = extract_value(trimmed);
                    if !server.is_empty() {
                        dns.push(server);
                    }
                } else if trimmed.starts_with("Media State") && trimmed.contains("disconnected") {
                    adapter.status = "disconnected".to_string();
                }
            }
        }

        if let Some(adapter) = current_adapter {
            adapters.push(adapter);
        }
    }

    NetworkInfo {
        adapters,
        default_gateway: gateway,
        dns_servers: dns,
    }
}

fn extract_value(line: &str) -> String {
    line.split_once(": ")
        .or_else(|| line.split_once(". . . : "))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}
