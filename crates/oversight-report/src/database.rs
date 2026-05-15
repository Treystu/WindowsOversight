use oversight_core::errors::{OversightError, OversightResult};
use oversight_core::types::*;
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;
use tracing::info;

/// Append-only SQLite event database.
/// Uses WAL mode for concurrent read/write access.
/// Only INSERT operations are permitted — no UPDATE, no DELETE.
pub struct EventDatabase {
    conn: Mutex<Connection>,
}

impl EventDatabase {
    /// Open or create the database at the given path.
    pub fn open(path: &Path) -> OversightResult<Self> {
        let conn = Connection::open(path)
            .map_err(|e| OversightError::Database(format!("Failed to open DB: {}", e)))?;

        // Enable WAL mode for concurrent access
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| OversightError::Database(format!("Failed to set WAL mode: {}", e)))?;

        // Synchronous=NORMAL for better performance with WAL
        conn.execute_batch("PRAGMA synchronous = NORMAL;")
            .map_err(|e| OversightError::Database(format!("Failed to set synchronous: {}", e)))?;

        let db = Self {
            conn: Mutex::new(conn),
        };
        db.create_tables()?;

        info!("Event database opened at: {}", path.display());
        Ok(db)
    }

    fn create_tables(&self) -> OversightResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| OversightError::Database(e.to_string()))?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                mitre_id TEXT,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                process_name TEXT,
                process_path TEXT,
                process_pid INTEGER,
                parent_pid INTEGER,
                hash_sha256 TEXT,
                network_dst TEXT,
                file_path TEXT,
                registry_key TEXT,
                baseline_violation TEXT,
                command_line TEXT
            );

            CREATE TABLE IF NOT EXISTS daily_summary (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT NOT NULL,
                total_events INTEGER,
                critical_count INTEGER,
                high_count INTEGER,
                new_persistence INTEGER,
                baseline_violations INTEGER,
                report_path TEXT
            );

            CREATE TABLE IF NOT EXISTS process_baseline (
                hash_sha256 TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                process_name TEXT NOT NULL,
                process_path TEXT,
                signer TEXT,
                times_seen INTEGER DEFAULT 1,
                is_whitelisted INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
            CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
            CREATE INDEX IF NOT EXISTS idx_events_process ON events(process_name);
            ",
        )
        .map_err(|e| OversightError::Database(format!("Failed to create tables: {}", e)))?;

        Ok(())
    }

    /// Insert a security event. This is append-only.
    pub fn insert_event(&self, event: &SecurityEvent) -> OversightResult<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| OversightError::Database(e.to_string()))?;

        let severity_str = event.severity.to_string();
        let category_str = event.category.to_string();
        let source_str = event.source.to_string();
        let timestamp_str = event.timestamp.to_rfc3339();

        conn.execute(
            "INSERT INTO events (
                timestamp, severity, category, mitre_id, source,
                title, detail, process_name, process_path, process_pid,
                parent_pid, hash_sha256, network_dst, file_path,
                registry_key, baseline_violation, command_line
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17
            )",
            params![
                timestamp_str,
                severity_str,
                category_str,
                event.mitre_id,
                source_str,
                event.title,
                event.detail,
                event.process_name,
                event.process_path,
                event.process_pid,
                event.parent_pid,
                event.hash_sha256,
                event.network_dst,
                event.file_path,
                event.registry_key,
                event.baseline_violation,
                event.command_line,
            ],
        )
        .map_err(|e| OversightError::Database(format!("Failed to insert event: {}", e)))?;

        let id = conn.last_insert_rowid();
        Ok(id)
    }

    /// Record a process in the baseline tracker.
    pub fn upsert_process_baseline(
        &self,
        hash: &str,
        name: &str,
        path: Option<&str>,
        signer: Option<&str>,
        whitelisted: bool,
    ) -> OversightResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| OversightError::Database(e.to_string()))?;
        let now = chrono::Utc::now().to_rfc3339();

        conn.execute(
            "INSERT INTO process_baseline (hash_sha256, first_seen, last_seen, process_name, process_path, signer, times_seen, is_whitelisted)
             VALUES (?1, ?2, ?2, ?3, ?4, ?5, 1, ?6)
             ON CONFLICT(hash_sha256) DO UPDATE SET
                last_seen = ?2,
                times_seen = times_seen + 1",
            params![hash, now, name, path, signer, whitelisted as i32],
        ).map_err(|e| OversightError::Database(format!("Failed to upsert process: {}", e)))?;

        Ok(())
    }

    /// Get count of events by severity.
    pub fn count_by_severity(&self, severity: &str) -> OversightResult<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| OversightError::Database(e.to_string()))?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM events WHERE severity = ?1",
                params![severity],
                |row| row.get(0),
            )
            .map_err(|e| OversightError::Database(format!("Count query failed: {}", e)))?;
        Ok(count)
    }

    /// Get total event count.
    pub fn total_events(&self) -> OversightResult<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| OversightError::Database(e.to_string()))?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .map_err(|e| OversightError::Database(format!("Count query failed: {}", e)))?;
        Ok(count)
    }
}
