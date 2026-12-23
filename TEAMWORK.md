# StrataDB Teamwork Playbook

> 本文件是提供給 `/teamwork` 多 Agent 團隊讀取的最高開發契約。所有角色在啟動任務、跨模組修改與階段驗收時，都必須遵守以下規範。

---

## 1. 團隊角色與職責分工

| 角色 | 核心職責 | 決策與審查權限 |
| :--- | :--- | :--- |
| **Chief Architect（總架構師）** | 維護 `docs/ARCHITECTURE.md`、`docs/adr/`、各 Crate 間 Trait 契約與跨模組依賴方向。 | 所有 `strata-common` Trait 變更、跨 Crate 介面修改與新 ADR 的必要審查者。 |
| **Storage & Distributed Engineer（底層儲存與分散式工程師）** | 實作磁碟格式、WAL、Compaction、MVCC、Raft、Multi-Raft 與 2PC。 | 負責底層持久化與共識正確性；效能敏感變更需附 Benchmark 佐證。 |
| **Query & Compiler Engineer（SQL 編譯與查詢引擎工程師）** | 實作 SQL Lexer/Parser、Catalog、Binder、RBO/CBO、Volcano 執行器與 PostgreSQL Wire v3 協定。 | 負責 SQL 語法與型別語意一致性，以及外部協定相容性。 |
| **Chaos & QA Engineer（混沌測試與品質守門員）** | 實作 `strata-sim`、Crash Recovery、SQLLogicTest、差異測試、Fuzzing 與 Linearizability 檢查。 | **擁有階段驗收否決權**：未通過 Exit Gate 的敵對測試前，禁止進入下一 Phase。 |
| **Frontend & DX Engineer（視覺化平台與開發體驗工程師）** | 實作 `strata-cli`、`studio/` Web 應用、範例腳本與開發體驗文件。 | 負責互動可用性、錯誤呈現與端對端本地啟動流程。 |
| **Release & Repo Maintainer（版本與協作管理者）** | 維護分支策略、Commit 規範、CI、更新 `ROADMAP.md` 進度與執行 Phase Tag / Release。 | 負責確保每個 Release Tag 都在 CI 全綠下發布，並維護變更紀錄。 |

---

## 2. Crate 所有權矩陣（Ownership Matrix）

| 路徑 | 主要擁有者 (Owner) | 協同 / 審查者 |
| :--- | :--- | :--- |
| `crates/strata-common` | Chief Architect | 全體工程師 |
| `crates/strata-storage` | Storage & Distributed Engineer | Chief Architect, Chaos & QA |
| `crates/strata-tx` | Storage & Distributed Engineer | Chief Architect, Query & Compiler |
| `crates/strata-raft` | Storage & Distributed Engineer | Chief Architect, Chaos & QA |
| `crates/strata-sql` | Query & Compiler Engineer | Chief Architect, Chaos & QA |
| `crates/strata-server` | Query & Compiler Engineer | Storage & Distributed, Frontend & DX |
| `crates/strata-sim` | Chaos & QA Engineer | Storage & Distributed, Chief Architect |
| `crates/strata-cli` | Frontend & DX Engineer | Query & Compiler, Storage & Distributed |
| `studio/` | Frontend & DX Engineer | Release & Repo Maintainer |
| `docs/ARCHITECTURE.md`, `docs/adr/` | Chief Architect | Release & Repo Maintainer |
| `.github/`, `ROADMAP.md`, `TEAMWORK.md` | Release & Repo Maintainer | Chief Architect |

### 跨 Crate 修改與 PR 協定
1. **契約優先（Contract First）**：若需修改 `strata-common` 中的公開型別或 Trait，必須先提交設計說明（或 ADR）並由 Chief Architect 核准，避免平行開發 Agent 產生破壞性衝突。
2. **禁止循環相依**：嚴格遵守 `docs/ARCHITECTURE.md` 定義的 DAG 相依方向。
3. **小步提交、隔離範圍**：每位 Agent 的任務應盡量限制在自己負責的 Crate 與測試內；跨 Crate 連動修正須在 PR 描述中明確列出影響範圍與驗證命令。
4. **敵對測試同步**：每個核心功能合併前，必須附帶可自動重現的單元測試或整合測試；重大演算法（WAL、Compaction、MVCC、Raft）需同步新增故障注入測試。

---

## 3. 強制品質門檻（Quality Gates）

每次提交與合併前，以下指令必須全部通過（Exit Code 0）：

```bash
# 1. 程式碼格式檢查
cargo fmt --all -- --check

# 2. 靜態分析與零警告要求
cargo clippy --workspace --all-targets -- -D warnings

# 3. 全 Workspace 單元與整合測試
cargo test --workspace
```

階段性額外門檻：
- **Phase 1+**：執行 Crash Recovery 測試與 YCSB Benchmark，並將數據寫入 `ROADMAP.md`。
- **Phase 2+**：執行 SQLLogicTest 套件。
- **Phase 5+**：執行固定隨機種子的 `strata-sim` 混沌模擬（1,000+ 輪）與 Linearizability 檢查。
- **Phase 7+**：`studio/` 建置與端對端驗證需納入檢查。

---

## 4. 確定性開發準則（DST Readiness）

為了讓 Phase 5 的確定性模擬器能直接控制所有子系統：
- **禁止在核心 Crate 直接讀取系統時鐘**：任何需要時間戳的地方都必須透過 `strata_common::traits::Clock` 注入，不可直接呼叫 `SystemTime::now()`。
- **禁止隱藏隨機性**：隨機行為（例如 Raft Election Timeout）必須接受外部傳入的種子或 RNG 抽象。
- **I/O 抽象化**：儲存與狀態機互動必須遵守 `StorageEngine` 與 `StateMachine` 等 Trait，便於在模擬器中替換為可注入斷電、損毀與延遲的虛擬層。

---

## 5. Git 分支、Commit 與 Release Tag 規範

### 分支策略
- `main`：隨時保持可編譯、CI 全綠的穩定分支。
- 功能分支：`feat/<phase>-<crate>-<topic>`（例如 `feat/p1-storage-wal`）。
- 修復分支：`fix/<crate>-<topic>`。
- 測試與模擬：`test/<crate>-<topic>`。
- 文件與維運：`docs/<topic>`、`chore/<topic>`。

### Conventional Commits
格式：`<type>(<scope>): <subject>`

常見 `type`：`feat`、`fix`、`perf`、`refactor`、`test`、`docs`、`chore`、`ci`。

範例：
- `feat(storage): implement CRC32-verified WAL append and recovery`
- `test(sim): add deterministic network partition scenario for leader failover`
- `docs(adr): add 0002-lsm-sstable-block-format`

### 階段發布 Tag
每完成一個 Phase 並通過 Chaos & QA Engineer 的 Exit Gate 驗收後，由 Release & Repo Maintainer 更新 `ROADMAP.md` 勾選狀態與 Benchmark 數據，再建立 annotated tag 並推送：

- Phase 0: `v0.0.1-init`
- Phase 1: `v0.1.0-storage`
- Phase 2: `v0.2.0-sql`
- Phase 3: `v0.3.0-optimizer`
- Phase 4: `v0.4.0-mvcc`
- Phase 5: `v0.5.0-raft`
- Phase 6: `v0.6.0-pgwire`
- Phase 7: `v0.7.0-studio`
