use oversight_core::errors::OversightResult;
use oversight_core::types::SecurityEvent;
use std::path::Path;
use tracing::info;

/// Generate a consolidated timeline CSV from all forensic findings.
pub fn generate_timeline_csv(
    artifact_dir: &Path,
    persistence: &[SecurityEvent],
    tasks: &[SecurityEvent],
    logs: &[SecurityEvent],
) -> OversightResult<()> {
    let path = artifact_dir.join("forensic_timeline.csv");

    let mut wtr = csv::Writer::from_path(&path).map_err(|e| {
        oversight_core::errors::OversightError::Io(std::io::Error::other(
            e.to_string(),
        ))
    })?;

    // Header
    wtr.write_record([
        "timestamp",
        "severity",
        "category",
        "mitre_id",
        "source",
        "title",
        "process_name",
        "file_path",
        "registry_key",
        "detail",
    ])
    .map_err(|e| {
        oversight_core::errors::OversightError::Io(std::io::Error::other(
            e.to_string(),
        ))
    })?;

    let all_events: Vec<&SecurityEvent> = persistence
        .iter()
        .chain(tasks.iter())
        .chain(logs.iter())
        .collect();

    for event in &all_events {
        wtr.write_record([
            &event.timestamp.to_rfc3339(),
            &event.severity.to_string(),
            &event.category.to_string(),
            event.mitre_id.as_deref().unwrap_or(""),
            &event.source.to_string(),
            &event.title,
            event.process_name.as_deref().unwrap_or(""),
            event.file_path.as_deref().unwrap_or(""),
            event.registry_key.as_deref().unwrap_or(""),
            &event.detail[..std::cmp::min(500, event.detail.len())],
        ])
        .map_err(|e| {
            oversight_core::errors::OversightError::Io(std::io::Error::other(
                e.to_string(),
            ))
        })?;
    }

    wtr.flush()
        .map_err(oversight_core::errors::OversightError::Io)?;

    info!(
        "Forensic timeline written: {} ({} events)",
        path.display(),
        all_events.len()
    );
    Ok(())
}
