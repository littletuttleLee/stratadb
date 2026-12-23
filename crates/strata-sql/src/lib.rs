//! SQL compilation frontend and query execution layer for StrataDB.
//!
//! Planned responsibilities:
//! - Phase 2: Hand-written lexer, recursive-descent parser, catalog, binder,
//!   and Volcano iterator executor.
//! - Phase 3: Rule-based and cost-based optimization (RBO/CBO), secondary
//!   indexes, hash/sort-merge joins, and `EXPLAIN ANALYZE`.

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-sql (Phase 2-3: parser, binder, optimizer, executor)"
}

/// Returns a standard `NotImplemented` error until Phase 2 lands.
pub fn check_ready() -> strata_common::Result<()> {
    Err(strata_common::StrataError::NotImplemented("strata-sql"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_info_mentions_crate_name() {
        assert!(module_info().contains("strata-sql"));
        assert!(matches!(
            check_ready(),
            Err(strata_common::StrataError::NotImplemented("strata-sql"))
        ));
    }
}
