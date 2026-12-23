# ADR 0002: LSM-Tree Storage Engine Binary Formats and Contracts

- **Status**: Accepted
- **Date**: 2026-12-23
- **Deciders**: Chief Architect, Storage & Distributed Engineer (Phase 1 M1)

## Context

Phase 1 replaces the Phase 0 `InMemoryEngine` placeholder with a durable, crash-recoverable, pure-`std` Leveled LSM-Tree storage engine inside `crates/strata-storage`. Before implementing WAL, SSTable, Manifest, and Compaction modules, we must lock down exact on-disk binary formats, checksum coverage, ordering semantics, concurrency rules, and DST invariants so parallel implementation and recovery testing share one unambiguous contract.

Specific design pressures addressed by this ADR:
1. **Durability & Crash Recovery**: Torn EOF writes to the WAL must be cleanly distinguishable from mid-log bit flips and corrupt length headers; Manifest and SSTable updates must be atomic and strictly validated.
2. **Prefix-Key Ordering Trap**: Concatenating raw `user_key` bytes with inverted sequence numbers (`user_key || (!seq).to_be_bytes() || kind`) breaks `user_key ASC` ordering for prefix keys (e.g., `b"a"` with `seq = 0` encodes `0x61 0xFF...`, sorting *after* `b"a\x00"` which encodes `0x61 0x00...`). Similarly, length-prefixing breaks lexicographic order (`len(b"b") = 1 < len(b"aa") = 2`).
3. **Zero External Dependencies**: In alignment with ADR 0001, Phase 1 remains 100% pure-`std` so CI builds stay instantaneous and offline-reproducible.
4. **DST Readiness**: Ordering, hashing, and PRNG decisions must never depend on wall-clock time or OS-seeded hashers (`RandomState`/`DefaultHasher`).
5. **Contract Stability**: `crates/strata-common` remains untouched throughout Phase 1.

## Decision

All multi-byte integers across **every** on-disk format in `strata-storage` are encoded in **little-endian (`LE`)** byte order.

### 1.1 Global Constants and Safety Bounds

| Constant | Value | Used In |
| :--- | :--- | :--- |
| `CRC32C_POLY` | `0x82F6_3B78` (Castagnoli, reflected) | WAL, SSTable blocks, Footer, Manifest |
| `COMPRESSION_NONE` | `0u8` | SSTable block trailer |
| `SST_FORMAT_VERSION` | `1u32` | SSTable Footer |
| `SST_MAGIC` | `0x5453_5354_4152_5453u64` (`*b"STRATSST"` LE) | SSTable Footer |
| `SST_FOOTER_SIZE` | `48usize` | SSTable Footer |
| `SST_BLOCK_TRAILER_SIZE` | `5usize` (`1` compression + `4` crc32c) | Every SSTable block |
| `MANIFEST_FORMAT_VERSION` | `1u32` | Manifest header |
| `MANIFEST_MAGIC` | `0x464D_4154_4152_5453u64` (`*b"STRATAMF"` LE) | Manifest header |
| `MANIFEST_HEADER_SIZE` | `12usize` (`8` magic + `4` version) | Manifest header |
| `BLOOM_FORMAT_VERSION` | `1u8` | Bloom filter payload |
| `BLOOM_HEADER_SIZE` | `6usize` (`1` version + `1` k + `4` bit_array_len) | Bloom filter payload |
| `INTERNAL_KEY_OVERHEAD` | `13usize` (`4` key_len + `8` seq + `1` kind) | `key.rs`, Data/Index blocks |
| `MAX_USER_KEY_LEN` | `16 * 1024 * 1024` (16 MiB) | `key.rs`, WAL, SSTable, Manifest |
| `MAX_VALUE_LEN` | `48 * 1024 * 1024` (48 MiB) | WAL, SSTable Data block |
| `MAX_WAL_RECORD_SIZE` | `64 * 1024 * 1024 + 17` (64 MiB + 17 B) | WAL payload bound |
| `MAX_MANIFEST_RECORD_SIZE` | `33 * 1024 * 1024` (33 MiB) | Manifest `VersionEdit` payload bound (fits `2 * MAX_USER_KEY_LEN + 53`) |
| `BLOOM_MAX_BYTES` | `64 * 1024 * 1024` (64 MiB) | Bloom filter decode bound |

All length fields are validated against these bounds **before** heap allocation.

### 1.2 Directory File Layout

```text
<db_dir>/
  CURRENT              # Active manifest pointer: "MANIFEST-{:06}\n"
  MANIFEST-{:06}       # Atomic CRC32C-framed VersionEdit snapshot (12-byte header + edits)
  {:06}.wal            # Write-ahead log segment(s) (6+ digit zero-padded decimal u64 id)
  {:06}.sst            # Immutable SSTable file(s) (6+ digit zero-padded decimal u64 id)
  *.tmp                # Transient staging files (always deleted on recovery)
```

Rust's `{:06}` formatter pads IDs `0..=999_999` to 6 digits and formats IDs `>= 1_000_000` at full decimal width without truncation.

### 1.3 `InternalKey` Ordering and Wire Encoding

- **Logical tuple**: `(user_key: Vec<u8>, seq: u64, kind: KeyKind)` where `KeyKind::Delete = 0` and `KeyKind::Put = 1`.
- **Canonical ordering** (`compare_internal_key`): `user_key ASC`, `seq DESC`, `kind DESC` (`Put = 1` sorts strictly before `Delete = 0` at identical `(user_key, seq)`).
- **Prohibition on raw byte comparison**: Because both raw concatenation (`user_key || (!seq) || kind`) and length-prefixing (`user_key_len || user_key || ...`) violate `user_key ASC` ordering on prefix keys or varying key lengths, **no** module may compare serialized `InternalKey` bytes as raw `&[u8]`. All sorting, binary search, merging, and range checks use `crate::key::compare_internal_key` (or `InternalKey`/`InternalKeyRef`'s `Ord` impl).
- **Wire encoding** (used by `key.rs`, Data Block keys, and Index Block keys):
  ```text
  [user_key_len: u32 LE][user_key: user_key_len bytes][seq: u64 LE][kind: u8]
  ```
  - Byte offsets: `0..4` = `user_key_len`, `4..4+n` = `user_key`, `4+n..12+n` = `seq`, `12+n` = `kind`.
  - Empty `user_key` (`b""`) encodes with `user_key_len = 0` (13 bytes total).
  - Any `kind` byte other than `0` or `1`, or `user_key_len > MAX_USER_KEY_LEN`, returns `StrataError::Corruption`.

### 1.4 Write-Ahead Log (WAL) Format (`{:06}.wal`)

Records are appended sequentially from offset `0`:

```text
[payload_len: u32 LE][crc32c: u32 LE][kind: u8][seq: u64 LE][key_len: u32 LE][key][val_len: u32 LE][val]
|<--------- 8-byte header ---------->|<------------------------ payload_len bytes --------------------->|
```

- `payload_len` is the byte length of `kind..val` and **excludes** the 8-byte header.
- `crc32c` covers `payload[0..payload_len]`.
- Minimum valid `payload_len` is `1 + 8 + 4 + 0 + 4 + 0 = 17` bytes.
- **Per-record validation invariants**:
  - `17 <= payload_len <= MAX_WAL_RECORD_SIZE` (checked before allocation).
  - `payload_len as u64 <= remaining_file_bytes - 8` (checked before allocation).
  - `key_len <= MAX_USER_KEY_LEN` and `val_len <= MAX_VALUE_LEN`.
  - `17usize.checked_add(key_len).and_then(|x| x.checked_add(val_len)) == Some(payload_len)` (no trailing garbage).
  - `kind` is `0` (`Delete`) or `1` (`Put`).
  - If `kind == Delete`, `val_len` **must** equal `0`. Thus `Put(k, b"")` (`kind = 1, val_len = 0`) is never ambiguous with a tombstone (`kind = 0, val_len = 0`).
  - Computed `crc32c(&payload) == stored_crc`.
- **Torn EOF tail vs corruption policy** (at `offset`, with `remaining = file_len - offset`):
  1. `remaining == 0`: clean EOF; stop replay (`valid_end = offset`).
  2. `0 < remaining < 8`: incomplete header at EOF (torn tail); stop replay, truncate file to `valid_end = offset`, and `sync_all()`.
  3. Parse `(payload_len, stored_crc)`:
     - If `payload_len < 17 || payload_len > MAX_WAL_RECORD_SIZE`, return `Err(StrataError::Corruption(...))`.
     - If `remaining < 8 + payload_len as u64`, treat as torn tail; stop replay, truncate file to `valid_end = offset`, and `sync_all()`.
  4. Read `payload_len` bytes and validate CRC and fields:
     - Any CRC mismatch or invalid field returns `Err(StrataError::Corruption(...))` (both mid-log and final record — bit flips are never silently ignored).
  5. Advance `offset += 8 + payload_len as u64`, `valid_end = offset`.
- **Replay idempotency**: Skip already-flushed records using an explicit cutoff—either inclusive `seq <= max_flushed_seq` (from flushed SSTables) or exclusive `seq < min_seq` (from Manifest `SetNextSeq`); replay all records (including `seq = 0`) when no cutoff is set. Track `max_seq` across valid records and advance `next_seq = max(next_seq, max_seq.saturating_add(1))` (or return an error if `u64::MAX` is exhausted).
- **Durability modes**:
  - `sync_on_write = false` (default): `put()`/`delete()` call `write_all()` to the WAL FD without `fsync`; `flush()` syncs the WAL and freezes/flushes active MemTable state to an L0 SSTable.
  - `sync_on_write = true`: every `put()`/`delete()` calls `write_all()` + `sync_all()` on the active WAL before returning.
  - WAL append **always precedes** MemTable insertion; a failed WAL write never mutates the MemTable.

### 1.5 SSTable Format (`{:06}.sst`)

```text
[Data Block 0][Data Block 1]...[Data Block D-1][Bloom Filter Block (optional)][Index Block][Footer (48 B)]
```

Every valid SSTable contains at least 1 Data Block and 1 Index Block entry; empty (0-entry) SSTables are rejected.

#### Block Trailer (shared by Data, Index, and Bloom Filter Blocks)

```text
[block_payload: payload_len bytes][compression_type: u8][crc32c: u32 LE]
```

- `compression_type` must be `0` (`COMPRESSION_NONE`); any other value returns `StrataError::Corruption`.
- `crc32c` covers `block_payload[0..payload_len] || [compression_type]`.
- `BlockHandle.size` is the **total on-disk block size including the 5-byte trailer** (`payload_len + 5`).

#### Data Block and Index Block Payload (Flat Offset Array)

```text
[entry_0][entry_1]...[entry_{n-1}]
[offset_0: u32 LE][offset_1: u32 LE]...[offset_{n-1}: u32 LE]
[num_entries: u32 LE]
```

- **Data Block entry**:
  ```text
  [user_key_len: u32 LE][user_key][seq: u64 LE][kind: u8][val_len: u32 LE][value]
  ```
  `kind == Delete` requires `val_len == 0`. Entries are sorted strictly ascending by `InternalKey`.
- **Index Block entry**:
  ```text
  [user_key_len: u32 LE][user_key][seq: u64 LE][kind: u8][offset: u64 LE][size: u64 LE]
  ```
  Stores the **last `InternalKey`** of each Data Block alongside its `BlockHandle { offset, size }`. Retaining the full `InternalKey` ensures lower-bound binary search routes correctly when multiple versions of a `user_key` span adjacent Data Blocks.
- **Block validation invariants**:
  - Total block bytes `>= 9` (`4`-byte `num_entries` + `5`-byte trailer).
  - Trailer `compression_type == 0` and CRC32C valid.
  - Checked arithmetic: `offsets_bytes = num_entries.checked_mul(4)`, `offsets_start = payload_len.checked_sub(4).and_then(|x| x.checked_sub(offsets_bytes))`.
  - If `num_entries > 0`: `offset_0 == 0` and `offset_i < offset_{i+1} < offsets_start`.

#### Bloom Filter Block

- Wire payload:
  ```text
  [version: u8 = 1][k: u8][bit_array_len: u32 LE][bit_array: bit_array_len bytes]
  ```
- Keyed on **`user_key` only** (never full encoded `InternalKey`) so lookups at any `SequenceNumber` hit the filter.
- Deterministic Kirsch-Mitzenmacher double hashing using `checksum::hash64`: `h1 = h`, `h2 = h.rotate_right(32) | 1`. Since `num_bits = bit_array_len * 8` is always even and `h2` is always odd, `h2 % num_bits != 0` holds unconditionally.
- Empty/disabled filter encodes as `[1, 0, 0, 0, 0, 0]` and returns `may_contain -> true` (zero false negatives).
- When `bloom_bits_per_key == 0`, the Bloom block is omitted and `filter_handle = BlockHandle { offset: 0, size: 0 }`.
- When `filter_handle.size > 0`, require `filter_handle.size >= 11` (`6`-byte header + `5`-byte trailer) and verify trailer CRC32C prior to `BloomFilter::decode`.

#### Footer (Fixed 48 Bytes at EOF)

| Byte Offset | Width | Field | Endianness / Value |
| :--- | :---: | :--- | :--- |
| `0..8` | 8 | `index_handle.offset` | `u64 LE` |
| `8..16` | 8 | `index_handle.size` | `u64 LE` (incl. 5-byte trailer) |
| `16..24` | 8 | `filter_handle.offset` | `u64 LE` (`0` if absent) |
| `24..32` | 8 | `filter_handle.size` | `u64 LE` (`0` if absent) |
| `32..36` | 4 | `version` | `u32 LE` (`SST_FORMAT_VERSION = 1`) |
| `36..44` | 8 | `magic` | `u64 LE` (`SST_MAGIC = 0x5453_5354_4152_5453`) |
| `44..48` | 4 | `crc32c` | `u32 LE` (covers bytes `0..44`) |

- **Footer validation**: `file_len >= 48`, CRC32C matches `footer[0..44]`, `magic == SST_MAGIC`, `version == SST_FORMAT_VERSION`, `index_handle.size >= 9`, `index_handle.offset.checked_add(index_handle.size) == Some(file_len - 48)`, if `filter_handle.size == 0` then `filter_handle.offset == 0`, and if `filter_handle.size > 0` then `filter_handle.size >= 11` and `filter_handle.offset.checked_add(filter_handle.size) <= Some(index_handle.offset)`.

#### SSTable Atomic Write Sequence

1. Write complete file to `{:06}.sst.tmp`.
2. Call `file.sync_all()`.
3. Call `std::fs::rename(tmp_path, sst_path)`.
4. Open parent directory and call `dir.sync_all()`.

### 1.6 Manifest Format (`CURRENT` + `MANIFEST-{:06}`)

- **`CURRENT`**: UTF-8 text `"MANIFEST-{:06}\n"` (single optional trailing `\n` stripped via `strip_suffix('\n')`; reject `\r\n`, `\n\n`, whitespace, empty, `/`, `\`, `..`, missing `"MANIFEST-"` prefix, or invalid decimal `u64` ID with `StrataError::Corruption`).
- **`MANIFEST-{:06}`**:
  - 12-byte header: `[magic: u64 LE = 0x464D_4154_4152_5453][version: u32 LE = 1]`.
  - Followed by zero or more CRC32C-framed `VersionEdit` records:
    ```text
    [payload_len: u32 LE][crc32c: u32 LE][tag: u8][body: payload_len - 1 bytes]
    ```
  - `crc32c` covers `[tag || body]` (`payload_len` bytes).
  - `1 <= payload_len <= MAX_MANIFEST_RECORD_SIZE` and `payload_len as u64 <= remaining - 8`.
  - **Strict corruption policy**: Because Manifest files are always replaced atomically via full snapshot rewrite (never appended in place across crashes), **any** truncation, bad magic/version, out-of-bounds length, unknown tag, trailing byte inside payload, or CRC32C mismatch returns `StrataError::Corruption`.

#### `VersionEdit` Variants

| Tag (`u8`) | Variant | Wire Body (after `tag: u8`) |
| :---: | :--- | :--- |
| `1` | `AddFile` | `[level: u32 LE][file_id: u64 LE][file_size: u64 LE][min_key_len: u32 LE][min_user_key][max_key_len: u32 LE][max_user_key][min_seq: u64 LE][max_seq: u64 LE][entry_count: u64 LE]` |
| `2` | `RemoveFile` | `[level: u32 LE][file_id: u64 LE]` |
| `3` | `SetNextFileId` | `[next_file_id: u64 LE]` |
| `4` | `SetNextSeq` | `[next_seq: u64 LE]` |
| `5` | `SetMinWalId` | `[min_wal_id: u64 LE]` |

`AddFile` validates `min_key_len <= MAX_USER_KEY_LEN`, `max_key_len <= MAX_USER_KEY_LEN`, `min_user_key <= max_user_key`, `min_seq <= max_seq`, `entry_count >= 1`, `file_size >= SST_FOOTER_SIZE`, unique `file_id` across all levels, and `level < max_levels`.

#### Atomic Manifest Rewrite and Orphan Cleanup

1. Serialize full snapshot (`SetNextFileId`, `SetNextSeq`, `SetMinWalId`, and `AddFile` for all live SSTables) into `MANIFEST-{new_id:06}.tmp`.
2. `sync_all()` on `MANIFEST-{new_id:06}.tmp`.
3. `rename()` to `MANIFEST-{new_id:06}` + parent dir `sync_all()`.
4. Write `"MANIFEST-{new_id:06}\n"` to `CURRENT.tmp` + `sync_all()`.
5. `rename("CURRENT.tmp", "CURRENT")` + parent dir `sync_all()`.
6. Remove superseded `MANIFEST-{old:06}` file(s) + parent dir `sync_all()`.

Orphan cleanup runs on `open()` strictly **after** Manifest load and WAL replay succeed: remove all `*.tmp` files, unreferenced `{:06}.sst` files, superseded `MANIFEST-{:06}` files, and `{:06}.wal` files with `wal_id < min_wal_id`; then `sync_all()` parent directory if any file was deleted.

### 1.7 CRC32C Coverage Summary

| Structure | Covered Bytes | Stored Field |
| :--- | :--- | :--- |
| WAL record | `payload[0..payload_len]` (`kind..=val`) | header bytes `4..8` (`u32 LE`) |
| SSTable Data / Index / Bloom block | `payload[0..payload_len] \|\| [compression_type]` | last 4 bytes of block (`u32 LE`) |
| SSTable Footer | `footer[0..44]` (handles, `version`, `magic`) | `footer[44..48]` (`u32 LE`) |
| Manifest `VersionEdit` record | `payload[0..payload_len]` (`tag..=body`) | record header bytes `4..8` (`u32 LE`) |

### 1.8 Lock Ordering, Concurrency, Shutdown, and Tombstone GC

Strict acyclic lock hierarchy (never invert):
1. `write_lock: Mutex<()>` — serializes foreground `put`/`delete`, WAL append, `next_seq` allocation, MemTable insert, and freeze check.
2. `compaction_lock: Mutex<()>` — serializes flush/compaction execution and Manifest commits. Neither `write_lock` nor `compaction_lock` may acquire the other.
3. `state: RwLock<DbState>` — short-held lock for `active_memtable`, `immutables`, `wal_writer`, version levels/readers, sequence/file counters, and stats. No disk I/O runs under `state`.
4. Leaf locks (never acquire any other lock while held): `BlockCache::inner` (`Mutex`), `SkipList::inner` (`RwLock`).

- **Synchronous `flush()`**: Acquire `write_lock` → rotate non-empty active MemTable to `immutables` and open new WAL under `state.write()` → release `write_lock` → acquire `compaction_lock` → flush `immutables` to L0 SSTables, commit Manifest, and drop obsolete WALs.
- **Backpressure**: When `immutables.len() >= max_immutable_memtables`, writers wait on a `Condvar` after releasing locks (or trigger synchronous flush via `compaction_lock` when background compaction is disabled).
- **Poison handling**: Map poisoned engine locks to `StrataError::Internal("<lock name> lock poisoned".to_string())`.
- **Idempotent shutdown**: `close(self) -> Result<()>` and `Drop` share `shutdown(&self) -> Result<()>` guarded by `AtomicBool` + `Condvar` (signals and joins the background compaction thread, syncs/closes FDs; `Drop` ignores errors and never panics).
- **Bottommost tombstone GC**: Compaction always collapses duplicate older versions of a `user_key`. A `KeyKind::Delete` tombstone produced at target level `T` may be dropped **if and only if** no SSTable in **any** strictly deeper level (`level > T`, even if intermediate levels are empty) has `min_user_key <= user_key <= max_user_key`.

### 1.9 Governance, Zero-Dep, DST, and Safety Rules

- **Zero external dependencies**: Phase 1 stays 100% pure-`std` (`crc32c`, `splitmix64`, `hash64`, `BloomFilter`, `BlockCache`, `SkipList`, etc. are implemented locally). Any future third-party crate (`crc32fast`, `crossbeam-skiplist`, `parking_lot`) requires a dedicated ADR backed by profiling evidence.
- **`strata-common` stability**: `crates/strata-common` is untouched in Phase 1; `open`, `open_with_options`, `compact`, `scan_all`, `scan_bounds`, `stats`, and `close` are inherent methods on `LsmEngine`.
- **DST readiness**:
  - Never call `SystemTime::now()` directly inside `strata-storage`; inject `Arc<dyn Clock>` via `LsmOptions` (default `SystemClock`).
  - Ordering and deduplication use persisted monotonic `SequenceNumber` (`u64`), never wall-clock timestamps.
  - SkipList tower heights use deterministic seeded `SplitMix64` (`rng_seed` in `LsmOptions`).
  - Bloom filter hashes use deterministic `checksum::hash64` (never `RandomState`/`DefaultHasher`).
- **Zero `unsafe` code** anywhere in `strata-storage` and `strata-cli`.

## Consequences

- **Positive**:
  - Eliminates prefix-key ordering bugs and empty-value vs tombstone ambiguity by construction.
  - Uniform little-endian wire formats with pre-allocation bounds checks and end-to-end CRC32C protection simplify recovery and corruption testing.
  - Strict acyclic lock ordering and zero-`unsafe` data structures eliminate deadlocks, UB, and memory leaks by design.
  - Pure-`std` implementation preserves instant offline builds and full DST determinism.
- **Negative / Trade-offs**:
  - Software table-driven CRC32C is slower than SIMD-accelerated crates (`crc32fast`), though sufficient for Phase 1 functional correctness and benchmarking; hardware acceleration can be introduced via a later ADR if profiling identifies CRC32C as a bottleneck.
  - Structured 3-phase `InternalKey` decoding adds a small length-prefix overhead (4 bytes per key) compared to raw concatenation, in exchange for unambiguous sorting and zero-copy prefix decoding.
  - Uncompressed blocks (`compression_type = 0`) trade disk footprint for simplicity until a compression ADR adds codec framing.
