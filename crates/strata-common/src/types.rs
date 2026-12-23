/// Raw byte key stored in StrataDB engines.
pub type Key = Vec<u8>;

/// Raw byte value stored in StrataDB engines.
pub type Value = Vec<u8>;

/// Logical or wall-clock timestamp (milliseconds since epoch or simulated tick).
pub type Timestamp = u64;

/// Unique identifier for a transaction.
pub type TxId = u64;

/// Unique identifier for a cluster node.
pub type NodeId = u64;

/// Raft election term.
pub type Term = u64;

/// Raft log entry index.
pub type LogIndex = u64;

/// Identifier for a Multi-Raft shard/range.
pub type RangeId = u64;

/// Owned key-value entry returned by scans.
pub type KvPair = (Key, Value);
