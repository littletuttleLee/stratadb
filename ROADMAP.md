# StrataDB Roadmap

> 每個階段皆設有明確的交付物與 Exit Gate。未通過該階段全部驗收條件前，不得跳至下一階段或打 Release Tag。

---

## Phase 0 — 架構奠基與工程基礎設施 (`v0.0.1-init`)

**目標**：建立乾淨的 Rust Workspace、核心零相依 Trait 契約、團隊協作規範與自動化 CI。

- [x] 建立公開 GitHub Repository (`littletuttleLee/stratadb`)
- [x] 建立 Rust Workspace (`Cargo.toml`) 與 8 個獨立 Crate 骨架
- [x] 定義 `strata-common` 核心型別、`StrataError` 與 `StorageEngine` / `Clock` / `StateMachine` Trait 契約
- [x] 建立 `strata-storage` 的參考實作 `InMemoryEngine` 與單元測試
- [x] 建立 `strata-cli` 最小可用 CLI（`status`、`--version`、`--help`）
- [x] 建立 `studio/` 佔位結構與規劃文件
- [x] 撰寫 `README.md`、`ROADMAP.md`、`TEAMWORK.md`、`docs/ARCHITECTURE.md` 與 ADR #1
- [x] 設定 GitHub Actions CI（`cargo fmt`、`cargo clippy`、`cargo test`）
- [x] 通過全部本地驗證並推送 `v0.0.1-init` Tag

**Exit Gate**：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 與 `cargo run -p strata-cli -- status` 全部回傳 Exit Code 0。

---

## Phase 1 — 高效能 LSM-Tree 儲存引擎 (`v0.1.0-storage`)

**目標**：實作具備崩潰恢復能力的磁碟型 LSM-Tree 儲存引擎。

- [x] 實作 thread-safe SkipList MemTable 與 Immutable MemTable 凍結機制
- [x] 實作 Write-Ahead Log (WAL)，支援 CRC32 校驗與崩潰恢復重放
- [x] 實作 SSTable 磁碟格式（Data Block、Index Block、Footer）
- [x] 實作 Bloom Filter 與 LRU Block Cache
- [x] 實作 Manifest 檔案與 Leveled Compaction（含 tombstone 回收）
- [x] 提供嵌入式 CLI 子命令（`get` / `put` / `delete` / `scan` / `compact`）
- [x] 完成隨機讀寫壓測與強制斷電恢復測試（Crash Recovery Suite）
- [x] 產出 YCSB 風格 Benchmark 報告並填入下方演進表

**Exit Gate**：隨機讀寫與模擬斷電恢復測試 100% 通過；Benchmark 報告完成且無記憶體/檔案控制代碼洩漏。

---

## Phase 2 — SQL 編譯前端與執行引擎 (`v0.2.0-sql`)

**目標**：實作可執行 DDL/DML/JOIN/聚合/子查詢的 SQL 編譯與 Volcano 執行管線。

- [ ] 手寫 Lexer 與 Recursive Descent Parser（`CREATE TABLE`、`INSERT`、`SELECT`、`UPDATE`、`DELETE`、`JOIN`、`GROUP BY`、`ORDER BY`、`LIMIT`、子查詢）
- [ ] 實作持久化 Catalog（資料表與欄位 Schema 管理）
- [ ] 實作型別檢查與 Binder（含隱式/顯式型別規則與錯誤訊息）
- [ ] 實作 Volcano Iterator 執行模型與基礎運算子
- [ ] 升級 `strata-cli` 為互動式 SQL REPL（支援多行輸入、表格化輸出與 `.tables` / `.schema`）
- [ ] 建立並跑通數百條 SQLLogicTest 測試案例

**Exit Gate**：SQLLogicTest 套件 100% 通過；REPL 可流暢完成建表、匯入、JOIN 與聚合查詢。

---

## Phase 3 — 查詢最佳化器與索引系統 (`v0.3.0-optimizer`)

**目標**：透過規則與成本模型顯著提升複雜查詢效能，並提供可解釋的執行計畫。

- [ ] 實作規則式最佳化器（RBO：謂詞下推、投影剪枝、常數折疊、子查詢改寫）
- [ ] 實作統計資訊收集與成本式最佳化器（CBO）
- [ ] 實作二級索引（Secondary Index）建立、維護與 Index Scan / Range Scan
- [ ] 實作 Hash Join 與 Sort-Merge Join
- [ ] 實作 `EXPLAIN` 與 `EXPLAIN ANALYZE` 樹狀執行計畫輸出
- [ ] 建立差異測試驗證最佳化前後結果 100% 一致

**Exit Gate**：差異測試零不一致；針對複雜 JOIN 與過濾查詢，產出量化加速比（加速幅度記錄於 Benchmark 演進表）。

---

## Phase 4 — ACID 交易、MVCC 與時光回溯 (`v0.4.0-mvcc`)

**目標**：支援多版本並發控制、高隔離等級與 StrataDB 招牌的 Time-Travel 查詢。

- [ ] 實作 MVCC 版本化鍵值編碼與交易管理器（`BEGIN`、`COMMIT`、`ROLLBACK`）
- [ ] 實作 Snapshot Isolation (SI) 與 Serializable Snapshot Isolation (SSI) 衝突偵測
- [ ] 實作安全版本垃圾回收（GC Watermark）與保留期限策略
- [ ] 擴充 SQL 語法支援 `SELECT ... AS OF TIMESTAMP '...'` 與 `AS OF VERSION <n>`
- [ ] 建立高並發壓力測試套件驗證無髒讀、不可重複讀與寫偏斜（Write Skew）

**Exit Gate**：高並發並發測試 100% 通過；可精確回溯查詢任意未回收歷史時間點／版本的資料快照。

---

## Phase 5 — Raft 分散式共識與混沌模擬器 (`v0.5.0-raft`)

**目標**：將單機引擎擴展為容錯分散式叢集，並以確定性模擬器驗證線性一致性。

- [ ] 實作完整 Raft 共識協定（Leader Election、Log Replication、InstallSnapshot、動態成員變更）
- [ ] 實作 Multi-Raft 分片（Range Split / Merge / Placement）
- [ ] 實作跨分片 2PC 分散式交易協調器
- [ ] 建立 `strata-sim` 確定性模擬器（注入 `ManualClock`、虛擬網路、封包遺失/亂序/延遲、網路分區、節點崩潰與重啟）
- [ ] 實作 Linearizability（Porcupine 風格）歷史紀錄驗證器

**Exit Gate**：在固定隨機種子可重現前提下，連續通過 1,000+ 輪混沌故障注入模擬，零資料遺失與零線性一致性違反。

---

## Phase 6 — PostgreSQL 協定相容與生態整合 (`v0.6.0-pgwire`)

**目標**：對接既有 PostgreSQL 生態工具與觀測標準。

- [ ] 實作 PostgreSQL Wire Protocol v3 伺服器（Simple Query & Extended Query Protocol）
- [ ] 實作交易、Prepared Statements 與基礎系統目錄相容性（讓 `psql` 正常運作）
- [ ] 實作線上備份與時間點還原（PITR）工具
- [ ] 實作 Prometheus `/metrics` 端點與結構化日誌

**Exit Gate**：透過真實 `psql` 與至少一種主流語言 Client Driver（Python / Node.js）完成完整 CRUD、交易與 `AS OF` 整合測試。

---

## Phase 7 — Strata Studio 視覺化觀測平台 (`v0.7.0-studio`)

**目標**：打造零外部付費依賴的 Web 觀測台，讓叢集狀態、查詢計畫與時光回溯一目了然。

- [ ] 使用 React + Vite + TypeScript 建置 `studio/` 應用
- [ ] 實作 Web SQL Notebook（支援語法高亮、執行結果表格與歷史紀錄）
- [ ] 實作 Query Plan DAG 視覺化檢視器（對接 `EXPLAIN ANALYZE`）
- [ ] 實作即時 Raft 拓撲圖與「一鍵斷網／隔離／擊殺節點」混沌演練控制面板
- [ ] 實作 Time-Travel 時間軸拉桿（拖曳即時切換 `AS OF` 歷史資料狀態）
- [ ] 提供本地一鍵啟動多節點叢集 + Studio 腳本與端對端驗證

**Exit Gate**：本地一鍵啟動叢集後，可透過瀏覽器完成 SQL 查詢、計畫分析、故障演練與時間軸回溯全部互動流程。

---

## Phase 8+ — 長期演進池（Backlog）

- [ ] SIMD 向量化執行引擎（Vectorized / Columnar Batch Execution）
- [ ] SQLancer 風格持續自動化邏輯錯誤模糊測試引擎
- [ ] 原生向量索引（Vector Search / HNSW）
- [ ] 跨區域複製（Geo-Replication）與 Follower Read
- [ ] 增量物化視圖（Incremental Materialized Views）

---

## Benchmark 演進表

| Phase / Tag | 工作負載 | 吞吐量 (ops/s) | P50 延遲 | P99 延遲 | 備註 / 硬體環境 |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `v0.0.1-init` | — | — | — | — | Phase 0 僅含契約與 `InMemoryEngine` 佔位 |
| `v0.1.0-storage` | YCSB-A (50%R/50%U) / YCSB-B (95%R/5%U) / YCSB-C (100%R/0%U); 50k records, 50k ops/workload, 16B key / 256B val, Zipfian θ=0.99, `sync_on_write=false`, memtable 4MiB, cache 16MiB, bloom 10b/key | A: 172,168 / B: 283,961 / C: 340,400 (Load: 93,481) | A: 3.56 us / B: 1.97 us / C: 1.81 us | A: 33.29 us / B: 23.12 us / C: 21.61 us | `--release` (`rustc 1.100.0`); 4× Intel Xeon @ 2.00GHz, 15Gi RAM, Linux 6.18.65, overlay on virtio `vda` (`ROTA=1`); CacheHit% A: 61.01% / B: 89.64% / C: 95.47% |
| `v0.3.0-optimizer` | Join & Filter Suite (TBD) | TBD | TBD | TBD | 待 Phase 3 填入 |
| `v0.4.0-mvcc` | Concurrent Tx Mix (TBD) | TBD | TBD | TBD | 待 Phase 4 填入 |
| `v0.5.0-raft` | 3-Node Multi-Raft (TBD) | TBD | TBD | TBD | 待 Phase 5 填入 |
