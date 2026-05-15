use super::database::EventDatabase;
use oversight_core::errors::OversightResult;
use std::fs;
use std::path::{Path, PathBuf};

/// Generate a daily Markdown briefing report.
pub fn generate_daily_briefing(
    db: &EventDatabase,
    artifact_dir: &Path,
) -> OversightResult<PathBuf> {
    let now = chrono::Utc::now();
    let filename = format!("{}_daily_briefing.md", now.format("%Y-%m-%d"));
    let reports_dir = artifact_dir.join("reports");
    let _ = fs::create_dir_all(&reports_dir);
    let path = reports_dir.join(&filename);

    let total = db.total_events()?;
    let critical = db.count_by_severity("CRITICAL")?;
    let high = db.count_by_severity("HIGH")?;
    let medium = db.count_by_severity("MEDIUM")?;
    let low = db.count_by_severity("LOW")?;

    let content = format!(
        "# Oversight — Daily Briefing\n\n\
         **Date**: {}  \n\
         **Generated**: {}  \n\n\
         ## Event Summary\n\n\
         | Severity | Count |\n\
         |----------|-------|\n\
         | 🔴 CRITICAL | {} |\n\
         | 🟠 HIGH | {} |\n\
         | 🟡 MEDIUM | {} |\n\
         | 🔵 LOW | {} |\n\
         | **TOTAL** | **{}** |\n\n\
         ## Recommendations\n\n\
         {}\n",
        now.format("%Y-%m-%d"),
        now.to_rfc3339(),
        critical,
        high,
        medium,
        low,
        total,
        if critical > 0 {
            "⚠️ **CRITICAL EVENTS DETECTED** — Immediately review alerts in the `alerts/` directory."
        } else if high > 0 {
            "⚠️ High-severity events detected. Review recommended."
        } else {
            "✅ No critical or high-severity events detected in this period."
        },
    );

    fs::write(&path, content).map_err(oversight_core::errors::OversightError::Io)?;

    Ok(path)
}
