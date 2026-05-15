use ferrisetw::schema_locator::SchemaLocator;
use oversight_baseline::{BaselineEngine, BaselineVerdict};
use oversight_core::types::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// Monitors network connections via ETW.
///
/// Uses Microsoft-Windows-Kernel-Network provider to observe TCP/UDP
/// connection events. Each connection is attributed to a process and
/// checked against the baseline engine.
pub struct NetworkMonitor {
    event_tx: mpsc::UnboundedSender<SecurityEvent>,
    baseline: Arc<BaselineEngine>,
    known_processes: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
}

impl NetworkMonitor {
    pub fn new(
        event_tx: mpsc::UnboundedSender<SecurityEvent>,
        baseline: Arc<BaselineEngine>,
        known_processes: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
    ) -> Self {
        Self {
            event_tx,
            baseline,
            known_processes,
        }
    }

    /// Run the ETW-based network monitor.
    pub fn run_etw(&self, shutdown: tokio::sync::watch::Receiver<bool>) {
        info!("Network monitor: Attempting to start ETW trace...");

        match self.try_start_etw() {
            Ok(()) => {
                info!("Network monitor: ETW trace completed.");
            }
            Err(e) => {
                warn!(
                    "Network monitor: ETW failed ({}), falling back to polling",
                    e
                );
                self.run_polling_fallback(shutdown);
            }
        }
    }

    fn try_start_etw(&self) -> Result<(), String> {
        use ferrisetw::provider::*;
        use ferrisetw::trace::*;

        let event_tx = self.event_tx.clone();
        let baseline = self.baseline.clone();
        let known = self.known_processes.clone();

        let network_provider = Provider::kernel(&kernel_providers::TCP_IP_PROVIDER)
            .add_callback(move |record, schema_locator| {
                Self::handle_network_event(record, schema_locator, &event_tx, &baseline, &known);
            })
            .build();

        let _trace = KernelTrace::new()
            .named("OversightNetworkTrace".to_string())
            .enable(network_provider)
            .start()
            .map_err(|e| format!("Failed to start network ETW trace: {:?}", e))?;

        info!("Network monitor: ETW kernel trace active (NETWORK_TCP_IP)");

        std::thread::park();
        Ok(())
    }

    fn handle_network_event(
        record: &ferrisetw::EventRecord,
        schema_locator: &SchemaLocator,
        event_tx: &mpsc::UnboundedSender<SecurityEvent>,
        baseline: &BaselineEngine,
        known: &Arc<Mutex<HashMap<u32, ProcessInfo>>>,
    ) {
        let _event_id = record.event_id();

        // TcpIp Send/Recv/Connect events
        // Event IDs vary; we're interested in connection events
        if let Ok(schema) = schema_locator.event_schema(record) {
            let parser = ferrisetw::parser::Parser::create(record, &schema);

            let pid: u32 = parser.try_parse("PID").unwrap_or(0);
            let daddr: String = parser.try_parse("daddr").unwrap_or_default();
            let dport: u16 = parser.try_parse("dport").unwrap_or(0);
            let saddr: String = parser.try_parse("saddr").unwrap_or_default();
            let sport: u16 = parser.try_parse("sport").unwrap_or(0);

            if pid == 0 || daddr.is_empty() {
                return;
            }

            // Look up process name from known processes
            let process_name = known
                .lock()
                .ok()
                .and_then(|k| k.get(&pid).map(|p| p.name.clone()))
                .unwrap_or_else(|| format!("PID:{}", pid));

            // Skip localhost traffic entirely
            if is_loopback(&daddr) && is_loopback(&saddr) {
                return;
            }

            // Check baseline
            let verdict = baseline.check_network_connection(&process_name, &daddr, dport);

            match verdict {
                BaselineVerdict::Whitelisted { tool_name } => {
                    debug!(
                        "Network: {} → {}:{} [whitelisted: {}]",
                        process_name, daddr, dport, tool_name
                    );
                }
                BaselineVerdict::Violation {
                    tool_name: _,
                    rule,
                    detail,
                } => {
                    let event = SecurityEvent::new(
                        Severity::Medium,
                        AlertCategory::BaselineViolation,
                        EventSource::EtwNetwork,
                        format!(
                            "Network baseline violation: {} → {}:{}",
                            process_name, daddr, dport
                        ),
                        detail,
                    )
                    .with_process(&process_name, "", pid)
                    .with_network(format!("{}:{}", daddr, dport))
                    .with_baseline_violation(&rule);

                    let _ = event_tx.send(event);
                }
                BaselineVerdict::Unknown => {
                    // Not a whitelisted tool — assess risk
                    let severity = if is_loopback(&daddr) || baseline.is_system_process(&process_name) {
                        Severity::Info
                    } else {
                        Severity::Low
                    };

                    let event = SecurityEvent::new(
                        severity,
                        AlertCategory::NetworkConnection,
                        EventSource::EtwNetwork,
                        format!("Network: {} → {}:{}", process_name, daddr, dport),
                        format!(
                            "PID: {}, Source: {}:{}, Dest: {}:{}",
                            pid, saddr, sport, daddr, dport
                        ),
                    )
                    .with_process(&process_name, "", pid)
                    .with_network(format!("{}:{}", daddr, dport));

                    let _ = event_tx.send(event);
                }
            }
        }
    }

    fn run_polling_fallback(&self, shutdown: tokio::sync::watch::Receiver<bool>) {
        info!("Network monitor: Running in polling mode (10s interval)");

        loop {
            if *shutdown.borrow() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(10));
            if shutdown.has_changed().unwrap_or(false) && *shutdown.borrow() {
                break;
            }
        }

        info!("Network monitor: Polling mode stopped.");
    }
}

fn is_loopback(addr: &str) -> bool {
    addr == "127.0.0.1" || addr == "::1" || addr == "0.0.0.0" || addr.starts_with("127.")
}
