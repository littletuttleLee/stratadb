//! Deterministic simulation testing (DST) and chaos engineering harness.
//!
//! Planned responsibilities (Phase 5):
//! - Virtual clock driving via `strata_common::ManualClock`.
//! - Fault-injecting wrappers around `strata_common::StorageEngine`.
//! - Simulated network with packet drops, reordering, delays, and partitions.
//! - Seed-reproducible linearizability checking across 1,000+ randomized runs.

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-sim (Phase 5: deterministic simulation and chaos harness)"
}

/// Returns a standard `NotImplemented` error until Phase 5 lands.
pub fn check_ready() -> strata_common::Result<()> {
    Err(strata_common::StrataError::NotImplemented("strata-sim"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_common::{Clock, ManualClock, StorageEngine};
    use strata_storage::InMemoryEngine;

    #[test]
    fn module_info_mentions_crate_name() {
        assert!(module_info().contains("strata-sim"));
    }

    #[test]
    fn contract_smoke_test_with_manual_clock_and_in_memory_engine() {
        let clock = ManualClock::new(1);
        let engine = InMemoryEngine::new();

        let ts = clock.advance(10);
        assert_eq!(ts, 11);
        assert_eq!(clock.now(), 11);

        engine
            .put(b"sim:key".to_vec(), ts.to_le_bytes().to_vec())
            .expect("put should succeed");
        assert_eq!(
            engine.get(b"sim:key").expect("get should succeed"),
            Some(ts.to_le_bytes().to_vec())
        );
    }
}
