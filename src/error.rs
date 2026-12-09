use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VcrError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid regex pattern '{pattern}': {source}")]
    Regex {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("cassette parse error in {path} at line {line}: {message}")]
    CassetteFormat {
        path: PathBuf,
        line: usize,
        message: String,
    },

    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("failed to spawn child command '{cmd}': {source}")]
    Spawn {
        cmd: String,
        #[source]
        source: std::io::Error,
    },

    #[error("redaction verification failed: {0} frame(s) still contain secret patterns")]
    RedactionIncomplete(usize),

    #[error("HTTP error: {0}")]
    Http(String),
}
