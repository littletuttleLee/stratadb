# ADR 0001: Workspace Layout and Core Interface Contracts

- **Status**: Accepted
- **Date**: 2026-12-23
- **Deciders**: Chief Architect (Phase 0 bootstrap)

## Context

StrataDB is designed as a long-running, multi-phase database project developed collaboratively by a `/teamwork` multi-agent team across storage, SQL compilation, MVCC transactions, Raft consensus, deterministic simulation testing (DST), protocol serving, and web visualization.

Without clear module boundaries and minimal shared contracts up front:
1. Parallel agents risk merge conflicts and circular dependencies across crates.
2. Core subsystems might couple directly to OS clocks, filesystem APIs, or external crates, making deterministic simulation testing difficult to retrofit in Phase 5.
3. Heavy third-party dependency graphs early on slow down CI and bootstrap builds.

## Decision

1. **Multi-crate Rust Workspace (`resolver = "2"`)**  
   Partition the repository into 8 focused crates under `crates/`:
   - `strata-common` (shared types, errors, traits)
   - `strata-storage` (LSM-Tree storage engine)
   - `strata-sql` (parser, binder, optimizer, executor)
   - `strata-tx` (MVCC, ACID transactions, time-travel)
   - `strata-raft` (Raft consensus, multi-raft, 2PC)
   - `strata-sim` (deterministic simulation and fault injection)
   - `strata-server` (PostgreSQL Wire Protocol v3 and metrics)
   - `strata-cli` (interactive REPL and CLI tools)

   Keep the Phase 7 frontend isolated under `studio/` so Rust and TypeScript toolchains remain decoupled.

2. **Zero-dependency `strata-common` Contract Layer**  
   `strata-common` holds `StrataError`, core type aliases (`Key`, `Value`, `Timestamp`, `TxId`, `NodeId`, `Term`, `LogIndex`, `RangeId`, `KvPair`), and trait abstractions (`StorageEngine`, `Clock`, `StateMachine`) using only the Rust standard library.

3. **DST-first Trait Design**  
   Time and state transitions are abstracted behind `Clock` (providing `SystemClock` for runtime and atomic `ManualClock` for simulation), `StorageEngine`, and `StateMachine` from day one. All crates in Phase 0 remain 100% stdlib-only to guarantee fast, offline-reproducible builds and tests.

4. **Strict Quality Gates in CI**  
   Every commit must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.

## Consequences

- **Positive**:
  - Clear ownership boundaries allow multiple agents to work concurrently in separate crates with minimal contention.
  - Zero external dependencies in Phase 0 keep initial builds instantaneous and deterministic.
  - `strata-sim` can seamlessly wrap `StorageEngine`, `Clock`, and `StateMachine` implementations in later phases without large refactors.
- **Negative / Trade-offs**:
  - Cross-cutting changes to `strata-common` traits require careful coordination and Chief Architect review.
  - Future phases will need targeted ADR updates when introducing necessary external dependencies (e.g., CRC32, async runtime, or frontend packages).
