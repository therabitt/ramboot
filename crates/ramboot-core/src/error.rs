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
    MissingTool { tool: &'static str, hint: &'static str },

    #[error("command `{command}` failed: {message}")]
    CommandFailed { command: String, message: String },

    #[error("failed to parse data: {0}")]
    ParseError(String),
}
