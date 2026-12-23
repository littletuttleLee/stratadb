//! Server and external protocol layer for StrataDB.
//!
//! Planned responsibilities (Phase 6):
//! - PostgreSQL Wire Protocol v3 server (simple and extended query protocols).
//! - Backup and point-in-time recovery (PITR) endpoints.
//! - Prometheus metrics export and structured observability.

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-server (Phase 6: PostgreSQL Wire v3 and metrics)"
}

/// Returns a standard `NotImplemented` error until Phase 6 lands.
pub fn check_ready() -> strata_common::Result<()> {
    Err(strata_common::StrataError::NotImplemented("strata-server"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_info_mentions_crate_name() {
        assert!(module_info().contains("strata-server"));
        assert!(matches!(
            check_ready(),
            Err(strata_common::StrataError::NotImplemented("strata-server"))
        ));
    }
}
