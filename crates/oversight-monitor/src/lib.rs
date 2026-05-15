//! # Oversight Monitor
//!
//! Real-time asynchronous telemetry engine using Event Tracing for Windows (ETW).
//!
//! ## Architecture
//! - ETW kernel providers feed events into a bounded ring buffer
//! - A filter thread drops whitelisted noise using the baseline engine
//! - An analysis thread correlates events and generates SecurityEvents
//! - A writer thread persists events to the SQLite database
//!
//! ## Zero-Teeth Policy
//! This module is a pure ETW CONSUMER. It cannot and does not:
//! - Inject DLLs
//! - Hook APIs
//! - Pause/suspend threads
//! - Block execution
//! - Modify any system state

pub mod engine;
pub mod network_monitor;
pub mod process_monitor;

pub use engine::MonitorEngine;
