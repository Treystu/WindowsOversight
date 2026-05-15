//! # Oversight Baseline
//!
//! Behavioral profiling engine for AI developer tools.
//! Determines whether observed process/network/file activity falls within
//! the whitelisted behavioral envelope or represents an anomaly.

pub mod engine;

pub use engine::BaselineEngine;
pub use engine::BaselineVerdict;
