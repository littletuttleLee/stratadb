# Strata Studio (Phase 7)

**Strata Studio** 是 StrataDB 的視覺化叢集觀測與互動開發平台，預計於 **Phase 7 (`v0.7.0-studio`)** 使用 **React + Vite + TypeScript** 建置。

## 規劃功能
- **Web SQL Notebook**：語法高亮、執行歷史與結果表格檢視。
- **Query Plan DAG Viewer**：將 `EXPLAIN ANALYZE` 輸出繪製成互動式執行計畫圖。
- **Raft Topology & Chaos Control Panel**：即時顯示 Leader/Follower/Candidate 狀態與日誌複製進度，並支援「一鍵斷網／隔離／擊殺節點」演練。
- **Time-Travel 時間軸拉桿**：直覺拖曳時間軸，即時以 `SELECT ... AS OF TIMESTAMP` 檢視歷史資料快照。
