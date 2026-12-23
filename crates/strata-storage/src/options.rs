use std::fmt;
use std::sync::Arc;

use strata_common::{Clock, Result, StrataError, SystemClock};

/// Deterministic non-zero default seed for SkipList level generation.
pub const DEFAULT_RNG_SEED: u64 = 0x5EED_57A7_A001_0001;

/// Configuration options for the LSM-Tree storage engine.
#[derive(Clone)]
pub struct LsmOptions {
    pub memtable_size_bytes: usize,
    pub max_immutable_memtables: usize,
    pub block_size_bytes: usize,
    pub block_cache_bytes: usize,
    pub bloom_bits_per_key: usize,
    pub l0_compaction_trigger: usize,
    pub max_levels: usize,
    pub l1_max_bytes: u64,
    pub level_size_multiplier: u64,
    pub sync_on_write: bool,
    pub enable_background_compaction: bool,
    pub clock: Arc<dyn Clock>,
    pub rng_seed: u64,
}

impl fmt::Debug for LsmOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LsmOptions")
            .field("memtable_size_bytes", &self.memtable_size_bytes)
            .field("max_immutable_memtables", &self.max_immutable_memtables)
            .field("block_size_bytes", &self.block_size_bytes)
            .field("block_cache_bytes", &self.block_cache_bytes)
            .field("bloom_bits_per_key", &self.bloom_bits_per_key)
            .field("l0_compaction_trigger", &self.l0_compaction_trigger)
            .field("max_levels", &self.max_levels)
            .field("l1_max_bytes", &self.l1_max_bytes)
            .field("level_size_multiplier", &self.level_size_multiplier)
            .field("sync_on_write", &self.sync_on_write)
            .field(
                "enable_background_compaction",
                &self.enable_background_compaction,
            )
            .field("clock", &"<dyn Clock>")
            .field("rng_seed", &self.rng_seed)
            .finish()
    }
}

impl Default for LsmOptions {
    fn default() -> Self {
        Self {
            memtable_size_bytes: 4 * 1024 * 1024,
            max_immutable_memtables: 4,
            block_size_bytes: 4 * 1024,
            block_cache_bytes: 16 * 1024 * 1024,
            bloom_bits_per_key: 10,
            l0_compaction_trigger: 4,
            max_levels: 7,
            l1_max_bytes: 10 * 1024 * 1024,
            level_size_multiplier: 10,
            sync_on_write: false,
            enable_background_compaction: true,
            clock: Arc::new(SystemClock::new()),
            rng_seed: DEFAULT_RNG_SEED,
        }
    }
}

impl LsmOptions {
    /// Validates option bounds before opening an LSM-Tree engine.
    pub fn validate(&self) -> Result<()> {
        if self.memtable_size_bytes == 0 {
            return Err(StrataError::Internal(
                "memtable_size_bytes must be > 0".to_string(),
            ));
        }
        if self.max_immutable_memtables == 0 {
            return Err(StrataError::Internal(
                "max_immutable_memtables must be > 0".to_string(),
            ));
        }
        if self.block_size_bytes == 0 {
            return Err(StrataError::Internal(
                "block_size_bytes must be > 0".to_string(),
            ));
        }
        if self.l0_compaction_trigger == 0 {
            return Err(StrataError::Internal(
                "l0_compaction_trigger must be > 0".to_string(),
            ));
        }
        if self.max_levels < 2 {
            return Err(StrataError::Internal("max_levels must be >= 2".to_string()));
        }
        if self.l1_max_bytes == 0 {
            return Err(StrataError::Internal(
                "l1_max_bytes must be > 0".to_string(),
            ));
        }
        if self.level_size_multiplier < 2 {
            return Err(StrataError::Internal(
                "level_size_multiplier must be >= 2".to_string(),
            ));
        }
        Ok(())
    }
}

/// Runtime snapshot of LSM-Tree metrics and level occupancy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LsmStats {
    pub active_memtable_bytes: usize,
    pub immutable_memtables: usize,
    pub next_seq: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_bytes_used: usize,
    pub level_file_counts: Vec<usize>,
    pub level_bytes: Vec<u64>,
    pub compactions_completed: u64,
    pub flushes_completed: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync_clone<T: Send + Sync + Clone>() {}

    #[test]
    fn defaults_and_debug_format() {
        assert_send_sync_clone::<LsmOptions>();
        let opts = LsmOptions::default();
        assert_eq!(opts.memtable_size_bytes, 4 * 1024 * 1024);
        assert_eq!(opts.max_immutable_memtables, 4);
        assert_eq!(opts.block_size_bytes, 4 * 1024);
        assert_eq!(opts.block_cache_bytes, 16 * 1024 * 1024);
        assert_eq!(opts.bloom_bits_per_key, 10);
        assert_eq!(opts.l0_compaction_trigger, 4);
        assert_eq!(opts.max_levels, 7);
        assert_eq!(opts.l1_max_bytes, 10 * 1024 * 1024);
        assert_eq!(opts.level_size_multiplier, 10);
        assert!(!opts.sync_on_write);
        assert!(opts.enable_background_compaction);
        assert_eq!(opts.rng_seed, DEFAULT_RNG_SEED);
        assert!(opts.validate().is_ok());

        let dbg = format!("{opts:?}");
        assert!(dbg.contains("<dyn Clock>"));
        assert!(dbg.contains("LsmOptions"));
    }

    #[test]
    fn validate_accepts_optional_zeroes_and_rejects_invalid_bounds() {
        let mut opts = LsmOptions {
            block_cache_bytes: 0,
            bloom_bits_per_key: 0,
            rng_seed: 0,
            ..LsmOptions::default()
        };
        assert!(opts.validate().is_ok());

        opts = LsmOptions {
            memtable_size_bytes: 0,
            ..LsmOptions::default()
        };
        assert!(matches!(opts.validate(), Err(StrataError::Internal(_))));

        opts = LsmOptions {
            max_immutable_memtables: 0,
            ..LsmOptions::default()
        };
        assert!(matches!(opts.validate(), Err(StrataError::Internal(_))));

        opts = LsmOptions {
            block_size_bytes: 0,
            ..LsmOptions::default()
        };
        assert!(matches!(opts.validate(), Err(StrataError::Internal(_))));

        opts = LsmOptions {
            l0_compaction_trigger: 0,
            ..LsmOptions::default()
        };
        assert!(matches!(opts.validate(), Err(StrataError::Internal(_))));

        for bad_levels in [0, 1] {
            opts = LsmOptions {
                max_levels: bad_levels,
                ..LsmOptions::default()
            };
            assert!(matches!(opts.validate(), Err(StrataError::Internal(_))));
        }

        opts = LsmOptions {
            l1_max_bytes: 0,
            ..LsmOptions::default()
        };
        assert!(matches!(opts.validate(), Err(StrataError::Internal(_))));

        for bad_mult in [0, 1] {
            opts = LsmOptions {
                level_size_multiplier: bad_mult,
                ..LsmOptions::default()
            };
            assert!(matches!(opts.validate(), Err(StrataError::Internal(_))));
        }
    }

    #[test]
    fn lsm_stats_default_is_zeroed() {
        let stats = LsmStats::default();
        assert_eq!(stats.active_memtable_bytes, 0);
        assert_eq!(stats.immutable_memtables, 0);
        assert_eq!(stats.next_seq, 0);
        assert_eq!(stats.cache_hits, 0);
        assert_eq!(stats.cache_misses, 0);
        assert_eq!(stats.cache_bytes_used, 0);
        assert!(stats.level_file_counts.is_empty());
        assert!(stats.level_bytes.is_empty());
        assert_eq!(stats.compactions_completed, 0);
        assert_eq!(stats.flushes_completed, 0);
    }
}
