//! Error type — one enum for every way the crate fails.
//!
//! Deliberately small: validation problems are data problems, and the
//! fail-closed discipline treats every data problem the same way —
//! report it, change nothing.

use std::fmt;

/// Crate-wide result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Every way the crate fails, in one enum.
#[derive(Debug)]
pub enum Error {
    /// A schema, format, or identity rule was violated.
    Validation(String),
    /// The underlying I/O failed.
    Io(std::io::Error),
    /// JSON (de)serialization failed.
    Serialization(serde_json::Error),
    /// A hash algorithm name was not in the registry.
    UnknownHasher(String),
}

impl Error {
    pub(crate) fn validation(msg: impl Into<String>) -> Error {
        Error::Validation(msg.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Validation(m) => write!(f, "validation error: {m}"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Serialization(e) => write!(f, "serialization error: {e}"),
            Error::UnknownHasher(name) => write!(f, "unknown hash algorithm: {name:?}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Serialization(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Serialization(e)
    }
}
