//! # Oversight Core
//!
//! Shared types, error handling, configuration loading, and constants
//! for the Oversight threat hunting system.
//!
//! ## Zero-Teeth Policy
//! This crate (and the entire Oversight system) is strictly READ-ONLY.
//! No code in this project may block, quarantine, kill, or modify system state.

pub mod config;
pub mod errors;
pub mod hashing;
pub mod types;

pub use config::OversightConfig;
pub use errors::OversightError;
pub use types::*;
