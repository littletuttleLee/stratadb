//! Core shared contracts for StrataDB.
//!
//! This crate intentionally has zero external dependencies so every subsystem
//! can depend on a stable, DST-friendly vocabulary of types, errors, and traits.

pub mod error;
pub mod traits;
pub mod types;

pub use error::{Result, StrataError};
pub use traits::{Clock, ManualClock, StateMachine, StorageEngine, SystemClock};
pub use types::{Key, KvPair, LogIndex, NodeId, RangeId, Term, Timestamp, TxId, Value};

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-common (Phase 0: core types, errors, and DST-friendly traits)"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn manual_clock_tracks_and_advances_time() {
        let clock = ManualClock::new(100);
        assert_eq!(clock.now(), 100);
        assert_eq!(clock.advance(25), 125);
        assert_eq!(clock.now(), 125);
        clock.set(500);
        assert_eq!(clock.now(), 500);
    }

    #[test]
    fn system_clock_returns_nonzero_timestamp() {
        let clock = SystemClock::new();
        assert!(clock.now() > 0);
    }

    #[test]
    fn strata_error_display_and_io_conversion() {
        let io_err: StrataError = io::Error::new(io::ErrorKind::NotFound, "missing file").into();
        assert_eq!(io_err.to_string(), "I/O error: missing file");

        let not_leader = StrataError::NotLeader {
            leader_hint: Some(3),
        };
        assert_eq!(not_leader.to_string(), "not leader (hint: node 3)");

        let unknown_leader = StrataError::NotLeader { leader_hint: None };
        assert_eq!(unknown_leader.to_string(), "not leader (hint: unknown)");

        assert_eq!(StrataError::KeyNotFound.to_string(), "key not found");
        assert_eq!(
            StrataError::NotImplemented("raft").to_string(),
            "not implemented: raft"
        );
    }
}
