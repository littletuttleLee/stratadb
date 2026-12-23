use std::error::Error;
use std::fmt;

/// Unified error type shared across all StrataDB crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrataError {
    Io(String),
    Corruption(String),
    KeyNotFound,
    SqlSyntax(String),
    TypeMismatch(String),
    TxConflict(String),
    NotLeader { leader_hint: Option<u64> },
    NotImplemented(&'static str),
    Internal(String),
}

/// Standard Result alias for StrataDB operations.
pub type Result<T> = std::result::Result<T, StrataError>;

impl fmt::Display for StrataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Corruption(msg) => write!(f, "data corruption: {msg}"),
            Self::KeyNotFound => write!(f, "key not found"),
            Self::SqlSyntax(msg) => write!(f, "SQL syntax error: {msg}"),
            Self::TypeMismatch(msg) => write!(f, "type mismatch: {msg}"),
            Self::TxConflict(msg) => write!(f, "transaction conflict: {msg}"),
            Self::NotLeader {
                leader_hint: Some(id),
            } => {
                write!(f, "not leader (hint: node {id})")
            }
            Self::NotLeader { leader_hint: None } => write!(f, "not leader (hint: unknown)"),
            Self::NotImplemented(feature) => write!(f, "not implemented: {feature}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl Error for StrataError {}

impl From<std::io::Error> for StrataError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}
