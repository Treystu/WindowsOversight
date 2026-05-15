use serde::Serialize;
use sysinfo::System;

#[derive(Debug, Clone, Serialize)]
pub struct HardwareInfo {
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub cpu_threads: usize,
    pub total_memory_mb: u64,
    pub available_memory_mb: u64,
    pub safe_buffer_mb: u64,
    pub os_name: String,
    pub os_version: String,
    pub hostname: String,
}

pub fn gather_hardware_info() -> HardwareInfo {
    let mut sys = System::new_all();
    sys.refresh_all();

    let total_memory_mb = sys.total_memory() / (1024 * 1024);
    let available_memory_mb = sys.available_memory() / (1024 * 1024);
    // Reserve no more than 200MB for Oversight, and never more than 5% of total RAM
    let safe_buffer_mb = std::cmp::min(200, total_memory_mb / 20);

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().to_string())
        .unwrap_or_else(|| "Unknown".to_string());

    HardwareInfo {
        cpu_brand,
        cpu_cores: sys.physical_core_count().unwrap_or(1),
        cpu_threads: sys.cpus().len(),
        total_memory_mb,
        available_memory_mb,
        safe_buffer_mb,
        os_name: System::name().unwrap_or_else(|| "Unknown".to_string()),
        os_version: System::os_version().unwrap_or_else(|| "Unknown".to_string()),
        hostname: System::host_name().unwrap_or_else(|| "Unknown".to_string()),
    }
}
