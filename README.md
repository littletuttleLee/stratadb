# StrataDB

> 一套從零打造的分散式「時光回溯（Time-Travel）」SQL 資料庫引擎、確定性混沌模擬器與視覺化叢集觀測平台。

**StrataDB** 是一個以 **Rust** 為核心、專為長期系統工程演進與 `/teamwork` 多 Agent 協作設計的資料庫專案。從底層 LSM-Tree 儲存引擎、SQL 編譯與查詢最佳化器、MVCC 與 ACID 交易、Raft 分散式共識，到確定性模擬測試（Deterministic Simulation Testing, DST）與 PostgreSQL Wire Protocol 相容層，每個階段皆設有可驗證的 Exit Gate 與 Release Tag。

## 架構總覽

```text
+-----------------------------------------------------------------------+
|  Clients: psql / Drivers (PG Wire v3)   |   strata-cli   |   Studio   |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  strata-server (Phase 6: PostgreSQL Wire Protocol v3 & Metrics)       |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  strata-sql (Phase 2-3: Lexer / Parser / Binder / CBO / Executor)     |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  strata-tx (Phase 4: MVCC / SI & SSI / GC / AS OF Time-Travel)        |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  strata-raft (Phase 5: Raft / Multi-Raft Sharding / 2PC)              |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  strata-storage (Phase 1: LSM-Tree / WAL / SSTable / Compaction)      |
+-----------------------------------------------------------------------+
       ^                                                       ^
       |                +------------------------+             |
       +----------------|  strata-common         |-------------+
                        |  (Traits / Types / Err)|
                        +------------------------+
                                   ^
                                   |
                  +--------------------------------+
                  |  strata-sim (Phase 5: DST)     |
                  |  Deterministic Fault Injection |
                  +--------------------------------+
```

## 里程碑藍圖

完整規劃與勾選清單請見 [ROADMAP.md](ROADMAP.md)，團隊協作規範請見 [TEAMWORK.md](TEAMWORK.md)。

| 階段 | 名稱 | 核心交付物 | Release Tag | 狀態 |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 0** | 架構奠基與工程基礎設施 | Monorepo 骨架、核心 Trait 契約、CI、`TEAMWORK.md`、ADR | `v0.0.1-init` | Done |
| **Phase 1** | 高效能 LSM-Tree 儲存引擎 | MemTable (SkipList)、WAL (CRC32)、SSTable、Bloom Filter、Leveled Compaction | `v0.1.0-storage` | Planned |
| **Phase 2** | SQL 編譯前端與執行引擎 | Lexer/Parser、Catalog、Binder、Volcano 執行器、`strata-cli` REPL | `v0.2.0-sql` | Planned |
| **Phase 3** | 查詢最佳化器與索引系統 | RBO/CBO、二級索引、Hash/Merge Join、`EXPLAIN ANALYZE` | `v0.3.0-optimizer` | Planned |
| **Phase 4** | ACID 交易、MVCC 與時光回溯 | MVCC、SI/SSI、版本 GC、`SELECT ... AS OF TIMESTAMP/VERSION` | `v0.4.0-mvcc` | Planned |
| **Phase 5** | Raft 分散式共識與混沌模擬器 | Raft、Multi-Raft、2PC、`strata-sim` 確定性模擬器 | `v0.5.0-raft` | Planned |
| **Phase 6** | PostgreSQL 協定相容與生態整合 | PG Wire v3 Server、備份還原、Prometheus Metrics | `v0.6.0-pgwire` | Planned |
| **Phase 7** | Strata Studio 視覺化觀測平台 | SQL Notebook、Query Plan DAG、Raft 混沌演練面板、時間軸拉桿 | `v0.7.0-studio` | Planned |

## 快速開始

Phase 0 Workspace 僅使用 Rust 標準函式庫，無須下載外部依賴即可建置與測試：

```bash
# 執行所有 Crate 單元測試
cargo test --workspace

# 執行格式化與 Clippy 嚴格檢查
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 執行 CLI 狀態與儲存契約自我檢查
cargo run -p strata-cli -- status
```

## 相關文件

- [ROADMAP.md](ROADMAP.md) — 階段任務清單、Exit Gates 與 Benchmark 紀錄
- [TEAMWORK.md](TEAMWORK.md) — `/teamwork` 多 Agent 分工、模組所有權與開發契約
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 系統分層架構、Crate 相依 DAG 與 DST 設計
- [docs/adr/0001-workspace-and-interface-contracts.md](docs/adr/0001-workspace-and-interface-contracts.md) — ADR #1
- [studio/README.md](studio/README.md) — Phase 7 Strata Studio 規劃

## License

MIT — see [LICENSE](LICENSE).
