//! # Oversight Report
//!
//! Output engine: append-only SQLite database, Markdown report generation,
//! CSV export, and real-time alert file writing.

pub mod alert_writer;
pub mod database;
pub mod markdown;

pub use alert_writer::AlertWriter;
pub use database::EventDatabase;
