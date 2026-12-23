use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::Result;
use crate::types::{Key, KvPair, Timestamp, Value};

/// Abstract key-value storage engine contract.
///
/// Implementations include `InMemoryEngine` (Phase 0), LSM-Tree (Phase 1),
/// and fault-injecting wrappers for deterministic simulation (Phase 5).
pub trait StorageEngine: Send + Sync {
    /// Retrieves the value associated with `key`, if present.
    fn get(&self, key: &[u8]) -> Result<Option<Value>>;

    /// Inserts or overwrites `key` with `value`.
    fn put(&self, key: Key, value: Value) -> Result<()>;

    /// Removes `key` if it exists.
    fn delete(&self, key: &[u8]) -> Result<()>;

    /// Scans all key-value pairs in the half-open range `[start, end)`.
    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<KvPair>>;

    /// Flushes any buffered writes to durable storage.
    fn flush(&self) -> Result<()>;
}

/// Abstract time source to keep core subsystems compatible with DST.
pub trait Clock: Send + Sync {
    /// Returns the current timestamp.
    fn now(&self) -> Timestamp;
}

/// Production clock backed by `SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    /// Creates a new `SystemClock`.
    pub fn new() -> Self {
        Self
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as Timestamp)
            .unwrap_or(0)
    }
}

/// Thread-safe manual clock for deterministic simulation testing (DST).
#[derive(Debug)]
pub struct ManualClock {
    current: AtomicU64,
}

impl ManualClock {
    /// Creates a new `ManualClock` initialized to `initial`.
    pub fn new(initial: Timestamp) -> Self {
        Self {
            current: AtomicU64::new(initial),
        }
    }

    /// Sets the clock to an exact timestamp.
    pub fn set(&self, timestamp: Timestamp) {
        self.current.store(timestamp, Ordering::SeqCst);
    }

    /// Advances the clock by `delta` and returns the updated timestamp.
    pub fn advance(&self, delta: u64) -> Timestamp {
        self.current.fetch_add(delta, Ordering::SeqCst) + delta
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        self.current.load(Ordering::SeqCst)
    }
}

/// Deterministic state machine driven by consensus logs (e.g., Raft).
pub trait StateMachine: Send {
    /// Applies a committed command payload and returns the response bytes.
    fn apply(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}
