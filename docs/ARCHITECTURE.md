# StrataDB Architecture

本文件定義 StrataDB 的分層架構、Crate 相依 DAG、查詢生命週期與確定性模擬測試（DST）核心設計。

---

## 1. 分層架構總覽

StrataDB 採用嚴格的由上而下分層設計，每一層僅透過明確的 Trait 與資料型別與下層溝通：

1. **Client & Presentation Layer**
   - `strata-cli`：互動式命令列工具（REPL、狀態自檢、基準測試）。
   - `studio/`：Web 視覺化叢集觀測平台（React + Vite + TypeScript）。
   - 外部工具：`psql` 與標準 PostgreSQL Drivers。
2. **Protocol & Serving Layer (`strata-server`)**
   - 實作 PostgreSQL Wire Protocol v3、連線管理、備份還原入口與 Prometheus `/metrics`。
3. **SQL & Query Layer (`strata-sql`)**
   - Lexer → Parser → AST → Binder/Catalog → RBO/CBO Optimizer → Volcano / (未來) Vectorized Executor。
4. **Transaction & Time-Travel Layer (`strata-tx`)**
   - 管理交易生命週期、MVCC 多版本編碼、SI/SSI 衝突偵測、版本 GC 以及 `AS OF TIMESTAMP/VERSION` 歷史快照讀取。
5. **Distributed Consensus Layer (`strata-raft`)**
   - Raft 狀態機複製、Multi-Raft 分片（Range）管理、動態成員變更與跨分片 2PC。
6. **Storage Engine Layer (`strata-storage`)**
   - Phase 0 提供 `InMemoryEngine` 參考實作；Phase 1 起實作完整 LSM-Tree（SkipList MemTable、WAL、SSTable、Bloom Filter、Block Cache、Leveled Compaction）。
7. **Core Contracts (`strata-common`)**
   - 零外部相依的基礎層，定義全域共用的型別別名、`StrataError` 與核心 Trait。
8. **Deterministic Simulation Harness (`strata-sim`)**
   - 橫跨測試時注入虛擬時鐘、虛擬網路與故障注入儲存層，驗證分散式與持久化不變量。

---

## 2. Crate 相依 DAG（嚴格禁止循環相依）

```text
strata-common  (zero external deps; core types, errors, traits)
  ^
  |--- strata-storage (depends on: strata-common)
  |--- strata-sql     (depends on: strata-common; later: strata-tx)
  |--- strata-tx      (depends on: strata-common; later: strata-storage / strata-raft)
  |--- strata-raft    (depends on: strata-common; later: strata-storage)
  |--- strata-server  (depends on: strata-common; later: strata-sql, strata-tx, strata-raft)
  |--- strata-sim     (depends on: strata-common, strata-storage; later: strata-raft, strata-tx)
  |--- strata-cli     (depends on: strata-common, strata-storage; later: strata-sql, strata-server)
```

> **Phase 0 狀態**：目前 `strata-sql`、`strata-tx`、`strata-raft`、`strata-server` 僅依賴 `strata-common`，`strata-sim` 與 `strata-cli` 額外依賴 `strata-storage` 以驗證核心契約與執行自我檢查。隨各階段展開，新的相依邊仍必須維持 DAG 無環結構並經 Chief Architect 審查。

---

## 3. 典型請求生命週期（Request Lifecycle）

以下說明一條含時光回溯或寫入的 SQL 請求如何穿越系統各層：

1. **Ingress**：請求由 `psql`（透過 `strata-server` PG Wire v3）、`strata-cli` 或 `studio/` 送達。
2. **Compile (`strata-sql`)**：
   - Lexer/Parser 解析為 AST（包含 `AS OF` 子句）。
   - Binder 查閱 Catalog 驗證表名、欄位與型別。
   - Optimizer（RBO/CBO）執行謂詞下推、投影剪枝、索引選擇與 Join 順序規劃。
3. **Execute & Coordinate (`strata-sql` → `strata-tx`)**：
   - 讀取交易取得快照時間戳（若指定 `AS OF TIMESTAMP/VERSION` 則鎖定該歷史時間點，並確認未被 GC 回收）。
   - 寫入交易收集寫入集（Write Set）並執行 SI/SSI 衝突驗證。
4. **Replicate (`strata-tx` → `strata-raft`)**：
   - 透過 Raft 提議寫入指令；跨分片交易由 2PC 協調器確保原子提交。
   - 多數節點持久化 WAL 後提交日誌並呼叫 `StateMachine::apply`。
5. **Persist (`strata-raft` → `strata-storage`)**：
   - 以版本化 Key 寫入 WAL 與 MemTable，背景非同步 Flush 成 SSTable 並執行 Leveled Compaction。
6. **Respond**：結果序列化回傳給 Client，同時更新內部觀測指標。

---

## 4. 確定性模擬測試（DST）設計

StrataDB 借鏡 FoundationDB 的核心工程思想，將不確定性來源抽離至 `strata-common::traits`：

- **`Clock` Trait**：
  - 生產環境使用 `SystemClock`（單調遞增／系統 Epoch 毫秒時間戳）。
  - 測試與 `strata-sim` 環境注入 `ManualClock`（內部為 `AtomicU64`，可確定性地推進時間、模擬時鐘回撥或跨節點時鐘偏移）。
- **`StorageEngine` Trait**：
  - 統一抽象 `get`、`put`、`delete`、`scan`、`flush`。
  - 在 `strata-sim` 中可包裹一層故障注入引擎，模擬磁碟寫入失敗、斷電遺失未 `flush` 資料或位元翻轉損毀（觸發 `StrataError::Corruption`）。
- **`StateMachine` Trait**：
  - 將共識層（Raft）與應用狀態邏輯解耦：`apply(&mut self, command: &[u8]) -> Result<Vec<u8>>`。
  - 同樣輸入日誌序列在任何節點上都必須產生完全一致的狀態與回傳值。

這三組 Trait 確保從 Phase 1 到 Phase 5 的每一項核心演算法，都可以在單一執行緒、固定隨機種子的模擬迴圈中以極高速度反覆執行與完整重現 Bug。
