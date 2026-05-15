use thiserror::Error;

/// Central error type for the Oversight system.
#[derive(Error, Debug)]
pub enum OversightError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Database error: {0}")]
    Database(String),

    #[error("ETW error: {0}")]
    Etw(String),

    #[error("Windows API error: {0}")]
    WindowsApi(String),

    #[error("Parse error: {0}")]
    Parse(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Forensics error: {0}")]
    Forensics(String),

    #[error("YARA error: {0}")]
    Yara(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("Internal error: {0}")]
    Internal(String),
}

/// Convenience Result type for Oversight operations.
pub type OversightResult<T> = Result<T, OversightError>;
