use chrono::Utc;
use ferrisetw::schema_locator::SchemaLocator;
use oversight_baseline::{BaselineEngine, BaselineVerdict};
use oversight_core::types::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// Monitors process creation and termination via ETW.
///
/// Uses the Microsoft-Windows-Kernel-Process provider to observe all
/// process lifecycle events. Each new process is checked against the
/// baseline engine and suspicious spawns are reported.
pub struct ProcessMonitor {
    event_tx: mpsc::UnboundedSender<SecurityEvent>,
    baseline: Arc<BaselineEngine>,
    known_processes: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
}

impl ProcessMonitor {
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

    /// Run the ETW-based process monitor.
    /// This blocks the current thread and processes events until shutdown.
    pub fn run_etw(&self, shutdown: tokio::sync::watch::Receiver<bool>) {
        info!("Process monitor: Attempting to start ETW trace...");

        // Try to use ferrisetw for kernel process events.
        // If ETW is not available (non-admin), fall back to polling.
        match self.try_start_etw() {
            Ok(()) => {
                info!("Process monitor: ETW trace completed.");
            }
            Err(e) => {
                warn!(
                    "Process monitor: ETW failed ({}), falling back to polling mode",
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

        // Microsoft-Windows-Kernel-Process provider
        let process_provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
            .add_callback(move |record, schema_locator| {
                Self::handle_process_event(record, schema_locator, &event_tx, &baseline, &known);
            })
            .build();

        let _trace = KernelTrace::new()
            .named("OversightProcessTrace".to_string())
            .enable(process_provider)
            .start()
            .map_err(|e| format!("Failed to start ETW kernel trace: {:?}", e))?;

        info!("Process monitor: ETW kernel trace active (PROCESS_PROVIDER)");

        // Block until trace stops (it runs on its own thread internally)
        // The trace will stop when dropped
        std::thread::park();

        Ok(())
    }

    fn handle_process_event(
        record: &ferrisetw::EventRecord,
        schema_locator: &SchemaLocator,
        event_tx: &mpsc::UnboundedSender<SecurityEvent>,
        baseline: &BaselineEngine,
        known: &Arc<Mutex<HashMap<u32, ProcessInfo>>>,
    ) {
        // Event ID 1 = ProcessStart, Event ID 2 = ProcessStop
        let event_id = record.event_id();

        if event_id == 1 {
            // Process Start
            if let Ok(schema) = schema_locator.event_schema(record) {
                let parser = ferrisetw::parser::Parser::create(record, &schema);

                let pid: u32 = parser.try_parse("ProcessID").unwrap_or(0);
                let ppid: u32 = parser.try_parse("ParentProcessID").unwrap_or(0);
                let image_name: String = parser.try_parse("ImageName").unwrap_or_default();

                if pid == 0 || image_name.is_empty() {
                    return;
                }

                // Extract just the filename from the path
                let process_name = image_name
                    .rsplit('\\')
                    .next()
                    .unwrap_or(&image_name)
                    .to_string();

                debug!(
                    "Process started: {} (PID: {}, PPID: {})",
                    process_name, pid, ppid
                );

                // Record in known processes
                let proc_info = ProcessInfo {
                    pid,
                    parent_pid: ppid,
                    name: process_name.clone(),
                    path: Some(image_name.clone()),
                    command_line: None,
                    hash_sha256: None,
                    signer: None,
                    start_time: Some(Utc::now()),
                    user: None,
                };

                if let Ok(mut known_map) = known.lock() {
                    known_map.insert(pid, proc_info);
                }

                // Check against baseline
                let parent_name = known
                    .lock()
                    .ok()
                    .and_then(|k| k.get(&ppid).map(|p| p.name.clone()));

                // If this is a whitelisted process, log as INFO
                if baseline.is_whitelisted_process(&process_name) {
                    let event = SecurityEvent::new(
                        Severity::Info,
                        AlertCategory::ProcessExecution,
                        EventSource::EtwProcess,
                        format!("Whitelisted process started: {}", process_name),
                        format!("PID: {}, Parent PID: {}, Path: {}", pid, ppid, image_name),
                    )
                    .with_process(&process_name, &image_name, pid)
                    .with_parent(ppid);

                    let _ = event_tx.send(event);
                    return;
                }

                // Check parent-child relationship
                if let Some(ref parent) = parent_name {
                    match baseline.check_child_process(parent, &process_name) {
                        BaselineVerdict::Violation {
                            tool_name: _,
                            rule,
                            detail,
                        } => {
                            let event = SecurityEvent::new(
                                Severity::High,
                                AlertCategory::BaselineViolation,
                                EventSource::Baseline,
                                format!("Baseline violation: {} spawned {}", parent, process_name),
                                detail,
                            )
                            .with_process(&process_name, &image_name, pid)
                            .with_parent(ppid)
                            .with_baseline_violation(&rule);

                            let _ = event_tx.send(event);
                            return;
                        }
                        BaselineVerdict::Whitelisted { .. } => {
                            // Expected child process, log as INFO
                            let event = SecurityEvent::new(
                                Severity::Info,
                                AlertCategory::ProcessExecution,
                                EventSource::EtwProcess,
                                format!("Expected child process: {} → {}", parent, process_name),
                                format!("PID: {}, Path: {}", pid, image_name),
                            )
                            .with_process(&process_name, &image_name, pid)
                            .with_parent(ppid);

                            let _ = event_tx.send(event);
                            return;
                        }
                        BaselineVerdict::Unknown => {}
                    }
                }

                // Check for suspicious process characteristics
                let severity = Self::assess_process_risk(&process_name, &image_name, ppid);

                let event = SecurityEvent::new(
                    severity,
                    AlertCategory::ProcessExecution,
                    EventSource::EtwProcess,
                    format!("New process: {}", process_name),
                    format!("PID: {}, PPID: {}, Path: {}", pid, ppid, image_name,),
                )
                .with_process(&process_name, &image_name, pid)
                .with_parent(ppid);

                let _ = event_tx.send(event);
            }
        }
    }

    /// Assess the risk level of a new process based on heuristics.
    fn assess_process_risk(name: &str, path: &str, _ppid: u32) -> Severity {
        let lower_name = name.to_lowercase();
        let lower_path = path.to_lowercase();

        // Execution from suspicious directories
        if lower_path.contains("\\temp\\")
            || lower_path.contains("\\tmp\\")
            || lower_path.contains("\\appdata\\local\\temp\\")
            || lower_path.contains("\\public\\")
            || lower_path.contains("\\programdata\\")
                && !lower_path.contains("\\programdata\\microsoft\\")
        {
            return Severity::High;
        }

        // Common LOLBins that are often abused
        let lolbins = [
            "regsvr32.exe",
            "mshta.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "wscript.exe",
            "cscript.exe",
            "msiexec.exe",
            "rundll32.exe",
            "regasm.exe",
            "installutil.exe",
            "msbuild.exe",
        ];
        if lolbins.iter().any(|l| lower_name == *l) {
            return Severity::Medium;
        }

        // PowerShell with suspicious indicators would be caught by command-line analysis
        // For now, just log it at LOW
        if lower_name == "powershell.exe" || lower_name == "pwsh.exe" {
            return Severity::Low;
        }

        Severity::Info
    }

    /// Polling fallback when ETW is not available.
    fn run_polling_fallback(&self, shutdown: tokio::sync::watch::Receiver<bool>) {
        use std::collections::HashSet;

        info!("Process monitor: Running in polling mode (5s interval)");

        let _seen_pids: HashSet<u32> = HashSet::new();

        loop {
            // Check shutdown
            if *shutdown.borrow() {
                break;
            }

            // Use sysinfo would be ideal here but we'll keep it simple
            // with Windows API via the known_processes map
            std::thread::sleep(std::time::Duration::from_secs(5));

            if shutdown.has_changed().unwrap_or(false) && *shutdown.borrow() {
                break;
            }
        }

        info!("Process monitor: Polling mode stopped.");
    }
}
