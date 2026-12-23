//! Distributed consensus layer for StrataDB.
//!
//! Planned responsibilities (Phase 5):
//! - Raft leader election, log replication, snapshots, and membership changes.
//! - Multi-Raft range sharding and placement metadata.
//! - Two-phase commit (2PC) coordination across shards.

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-raft (Phase 5: Raft consensus, Multi-Raft, and 2PC)"
}

/// Returns a standard `NotImplemented` error until Phase 5 lands.
pub fn check_ready() -> strata_common::Result<()> {
    Err(strata_common::StrataError::NotImplemented("strata-raft"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_info_mentions_crate_name() {
        assert!(module_info().contains("strata-raft"));
        assert!(matches!(
            check_ready(),
            Err(strata_common::StrataError::NotImplemented("strata-raft"))
        ));
    }
}
