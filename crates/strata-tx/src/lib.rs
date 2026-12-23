//! Transaction, MVCC, and time-travel layer for StrataDB.
//!
//! Planned responsibilities (Phase 4):
//! - Versioned MVCC key encoding and transaction lifecycle management.
//! - Snapshot Isolation (SI) and Serializable Snapshot Isolation (SSI).
//! - Safe garbage collection watermark tracking.
//! - Historical snapshot reads for `SELECT ... AS OF TIMESTAMP / VERSION`.

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-tx (Phase 4: MVCC, ACID, and time-travel)"
}

/// Returns a standard `NotImplemented` error until Phase 4 lands.
pub fn check_ready() -> strata_common::Result<()> {
    Err(strata_common::StrataError::NotImplemented("strata-tx"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_info_mentions_crate_name() {
        assert!(module_info().contains("strata-tx"));
        assert!(matches!(
            check_ready(),
            Err(strata_common::StrataError::NotImplemented("strata-tx"))
        ));
    }
}
