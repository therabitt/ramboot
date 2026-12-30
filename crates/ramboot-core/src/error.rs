use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RambootError>;

#[derive(Debug, Error)]
pub enum RambootError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("path not found: {0}")]
    NotFound(PathBuf),

    #[error("unsupported or unrecognized image: {0}")]
    UnsupportedImage(String),

    #[error("missing required tool `{tool}` ({hint})")]
    MissingTool {
        tool: &'static str,
        hint: &'static str,
    },

    #[error("command `{command}` failed: {message}")]
    CommandFailed { command: String, message: String },

    #[error("failed to parse data: {0}")]
    ParseError(String),

    #[error("preflight check blocked operation: {0}")]
    PreflightBlocked(String),

    #[error("invalid state: {0}")]
    InvalidState(String),

    #[error(
        "insufficient free space at `{path}`: need {} ({required_bytes} bytes), have {} ({available_bytes} bytes)",
        format_gib(*required_bytes),
        format_gib(*available_bytes)
    )]
    InsufficientSpace {
        path: PathBuf,
        required_bytes: u64,
        available_bytes: u64,
    },

    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),

    #[error("verification failed: {0}")]
    VerificationFailed(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),
}

fn format_gib(bytes: u64) -> String {
    format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_insufficient_space_with_gib_and_bytes() {
        let err = RambootError::InsufficientSpace {
            path: PathBuf::from("/boot"),
            required_bytes: 4_335_567_565,
            available_bytes: 4_141_707_264,
        };
        assert_eq!(
            err.to_string(),
            "insufficient free space at `/boot`: need 4.04 GiB (4335567565 bytes), have 3.86 GiB (4141707264 bytes)"
        );
    }
}
