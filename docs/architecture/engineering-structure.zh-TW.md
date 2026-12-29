# Northstar 工程結構藍圖

更新：2026-10-21。基線提交：`10d598234c74fefcdc7b7856026e2dd654fe1e1c`。

本文是**結構工作**（程式碼放在哪裡、由誰擁有、如何機械驗證）的唯一權威。
它不改變任何協議、交易、migration 或安全語義。剩餘的語義邊界工作與發布驗證依
[模組化執行計劃](../MODULARIZATION_EXECUTION_PLAN.md)，實驗架構重建仍依
[重建帳本](experimental-rebuild-plan.zh-TW.md)，產品限制仍依
[已知問題](../KNOWN_ISSUES.md)。三者與本文分工見第 7 節。

## 1. 「結構明確」的可驗收定義

1. **一處一責**：每個原始碼檔案屬於唯一的層與擁有模組，能從路徑判斷。
2. **檔案可讀**：生產檔案有行數預算；超出的既有檔案只能縮小（ratchet）。
3. **測試歸位**：測試與受測模組放在一起，`src/` 根目錄不放測試檔。
4. **門禁不綁版面**：靜態門禁以「模組」而非「單一檔案＋函式相鄰順序」定位原始碼，
   拆檔不會讓門禁失效或被迫放寬。
5. **狀態單一來源**：每類狀態只有一份權威文件，其他文件只連結。
6. **變更可追溯**：每個結構變更屬於一個工作包（WP），提交訊息帶 WP 編號，`dev` 不收 WIP 提交。

## 2. 基線量測（`10d5982`）

| 指標 | 數值 | 問題 |
| --- | ---: | --- |
| 根 crate `rust-xmpp-server` Rust 行數 | 393,655（503 檔） | 佔全部 Rust 的 81%；`crates/` 只有 82,698 行 |
| 超過 3,000 行的檔案 | 23 | 最大 `src/db/mix.rs` 8,619 行、`src/cluster.rs` 8,553 行、`src/state.rs` 7,744 行 |
| 超過 1,500 行的檔案 | 87 | 審閱與合併衝突成本高 |
| `src/` 根目錄平放的 `.rs` | 41 檔／68,077 行 | 執行期、安全、傳輸、工具、測試混在同一層 |
| `src/` 根目錄測試檔 | 7（6 個 `*_tests.rs`＋`test_activation.rs`） | 測試沒有與受測模組放在一起 |
| `scripts/` 項目 | 330 | 門禁、fixture、VM 工具、一次性證據工具平放 |
| `check-architecture-boundaries.mjs` | 4,051 行、238 次讀檔 | 以固定路徑讀檔 |
| shell 門禁的相鄰範圍擷取 | 例：`sed -n '/^async fn A(/,/^fn B(/p' src/db/mix.rs` | 搬動或拆分函式即失效 |

第 4 項是後續一切拆檔的前置障礙：先讓門禁對版面不敏感，才能低風險地拆檔。

## 3. 目標分層

S16 起 workspace 的 crate 結構以[目標架構](target-architecture.zh-TW.md)為準：crate 依目錄分為 kernel、platform、contexts、edges 與 tools，由 R10 執行。
根 crate 內部曾以頂層模組分層，依賴只能由上往下，分層清單是 `catalog/source-layers.json`，由 R9 執行。S32 後根 crate
的生產碼只剩組合一層，R9 退役（WP-509），層級只由 R10 的 crate 圖執行：

```text
組合            main.rs（設定、子命令、啟動與關機）、node（ServerNode：上下文模組、host 實作、port 綁定、worker 註冊）、
                runtime（程序角色、維護設定與所有權、MUC 關機通知視窗的回報）
函式庫          crates/{kernel,platform,contexts/*,edges}/*，不得依賴根 crate
測試專用        只在 #[cfg(test)]：xmpp（協定測試與 Stage 4 harness）、stage4_replay、direct_replay；資料庫整合測試
                在 tooling crate tools/northstar-db-it
```

介面卡呼叫應用服務，應用服務經 port 使用持久化與傳輸，因此介面卡在應用服務之上。S10 之前本節把兩者
的順序寫反，平台層也沒有列出 worker 監督；S10 依呼叫方向修正，並量測現有的違規（5.6）。S17 把平台層與相容
facade 移出根 crate（5.13），根 crate 剩下組合、介面卡與應用服務三層。S19–S30 把應用服務與 db、bosh、s2s、api、
storage、cluster 介面卡移為 crate，S31 後只剩組合與 `xmpp` 兩層（5.27）；S32 把 `xmpp` 的窄遙測移入 `node`，
`xmpp` 只在測試中編譯（WP-508）。S33 把組合根中仍含流程的程式碼移入擁有的 crate，窄遙測與服務工作監督也已
移出（5.29）。

### 3.1 根 crate 目標目錄（S4 階段才搬動）

| 目標目錄 | 現有來源 | 說明 |
| --- | --- | --- |
| `src/runtime/` | `workers.rs`、`operation_runtime.rs`、`capacity_maintenance.rs`、`upload_worker.rs`、`retention.rs`、`subscription_cleanup.rs`、`connection_actors.rs`、`subservers*` | 組合根以外的監督、worker 與程序角色 |
| `src/security/` | `tls.rs`、`crl.rs`、`ocsp.rs`、`password_work.rs`、`abuse.rs`、`account_recovery.rs` | 憑證、密碼工作量、反濫用 |
| `src/cluster/` | `cluster.rs`、`cluster_security.rs`（併入） | 叢集控制面 |
| `src/xmpp/`、`src/s2s/` | `components.rs`、`outbound.rs`、`transport_parsing.rs`、`mam_pubsub_parsing.rs` | 依實際呼叫方歸入傳輸或聯邦 |
| `src/platform/` | `config.rs`、`error.rs`、`logging.rs`、`metrics.rs` | 平台橫切 |
| `src/tools/` | `pie.rs`、`identity_audit.rs` | 離線運維工具 |
| 受測模組內 | 7 個根目錄測試檔 | 改為 `<模組>/tests*.rs` |

`auth.rs`、`jid.rs`、`mam_pubsub_parsing.rs` 等相容 facade 在呼叫方遷完後移除。
搬動以「新路徑＋舊路徑暫時 `pub(crate) use` 轉出」進行，最後一個 WP 刪除轉出。

WP-495 後，operation runtime 的現行位置為
`crates/contexts/operations/northstar-operations-xmpp/src/operation_runtime.rs`，測試位於同名目錄的
`tests.rs`；根 crate 的 `src/node/adapters/operation_runtime_adapters.rs` 綁定一般 operation worker 的 ports，
`src/main.rs` 保留其 `spawn_service_task`。WP-500 後，受監督的管理員會話清理由
`src/node/workers/operations.rs` 綁定 ports 並註冊；`src/main.rs` 只呼叫一次
`ServerNode::start_workers()`，`src/node/workers.rs` 依原順序委派各 concern 子模組建構 context 並註冊 worker。
路徑與型別名稱依 WP-501 的 `src/state` → `src/node`、`AppState` → `ServerNode` 更新，組合根的版面見 5.27。
上表與 WP-44 紀錄保留 S4 搬移當時的配置。

## 4. 結構規則（由門禁執行）

| 規則 | 內容 | 執行方式 |
| --- | --- | --- |
| R1 行數預算 | 生產 `.rs` 檔 ≤ 1,500 行；測試檔 ≤ 3,000 行。既有超標檔記錄在基線，只能縮小（S43 起基線為空）；新檔不得超標。超標的生產檔不得保留頂層內嵌測試模組（`#[cfg(test)] mod x { … }`），測試移為子檔（S7）。範圍是 `src/`、`crates/` 與 `tools/` 下的 `.rs`（S42 起，之前只有 `src/`）；`tests` 與 `protocol_regression_tests` 目錄、`tools/northstar-db-it/src` 算測試檔 | `scripts/check-source-structure.mjs`＋`catalog/source-structure-baseline.json` |
| R2 根目錄收斂 | `src/` 根目錄 `.rs` 數只能減少；不得新增根目錄測試檔 | 同上 |
| R3 模組拆分方式 | 大檔拆成「`foo.rs`＋`foo/子模組.rs`」，保持原有模組路徑；拆分 WP 只移動程式碼，不改邏輯。可見性的不變式：搬移後每個名稱的可見範圍只能維持或縮小，不得擴大。維持原範圍的寫法是「私有→`pub(super)`、`pub(super)`→`pub(in <父模組的上層>)`（如 `pub(in crate::xmpp::protocol)`、`pub(in crate::db)`）、`pub(crate)`／`pub` 不動」，適用於搬入子檔的頂層項目、結構欄位與固有 impl 成員；不需跨檔使用者也可維持私有（範圍縮小）。WP-24 起一律採維持原範圍的寫法，由只移動檢查的 `VISIBILITY:` 行逐項核對，免去依編譯錯誤反覆補可見性。協議模組的父檔以明確的 `use self::子模組::{…};` 列出兄弟子檔與測試使用的名稱（只供測試者加 `#[cfg(test)]`），模組外使用者以原可見性轉出（`pub(super) use`／`pub(crate) use`）；已由 `db/mod.rs` 以 `pub use x::*` 整體轉出的 db 模組，父檔改以 `pub use self::子模組::*;` 轉出（bin crate 中未被使用的明確轉出是 unused import，`-D warnings` 下失敗） | 「只移動」差異檢查（第 6 節，`scripts/check-move-only.mjs`） |
| R4 門禁定位 | 門禁以模組讀原始碼（`foo.rs` 與 `foo/**.rs` 視為同一模組），以括號配對擷取指定項目；禁止新增依函式相鄰順序的擷取。Rust 單元測試以 `include_str!` 讀自身模組原始碼者，拆分時改讀父檔的 `#[cfg(test)] const MODULE_SOURCE`（父檔＋各正式子檔），並以守衛測試確認清單與非測試的 `mod` 宣告一致。子檔依拆分前在單檔中的先後順序列出：有些契約以出現不只一次的標記切割原始碼，依字母排列會取錯片段（WP-25 的 `let exact_replay =`）。模組目錄另有獨立擁有模組的 `xmpp/protocol.rs`、`api/mod.rs`、`bosh.rs` 不以模組讀取（會納入無關模組），門禁改讀「父檔＋`catalog/source-role-splits.json` 所列角色子檔」（`roleSplitFiles`／`readRoleSplitFile`，CLI `--role-split`）；結構門禁驗證該清單（鍵依序排列、子檔為葉檔、父檔有非測試的 `mod` 宣告且清單依宣告順序），這些檔案的守衛測試改比對該清單（WP-82g） | `scripts/lib/source-module.mjs`、`catalog/source-role-splits.json`；Rust 測試見 `src/db/cluster_muc.rs`、`src/db/archive.rs` |
| R5 證據不可改寫 | （2026-12-12：Stage 4 純測試 lane、其夾具與 `docs/evidence/experimental-rebuild` 的階段證據已移出工作樹，保存在刪除前的 commit `d19a206`。）`scripts/fixtures/**/historical*`、`docs/evidence/**` 與已記錄的 Stage 證據不得因結構工作修改；Stage 4 純測試 lane 以 SHA-256 綁定的腳本逐位元組不變，搬移與路徑改寫都略過它們（讀現行樹的 `test-experiment-contract.py` 隨路徑改寫並重新綁定，見 5.12）。S16（WP-164）起 `src/` 不再被釘住：已保存的 Stage 4 證據綁定其原提交，historical75 lane 改用 `scripts/fixtures/stage4-profile-binding-v1/historical` 中 `bosh/response_owner.rs` 的凍結副本 | 審閱；各 lane 自行比對綁定的大小與雜湊。`catalog/source-structure-baseline.json` 若再出現 `pinned` 即視為無效 |
| R6 測試專用碼 | 受控重播與實驗程式只能存在於 `#[cfg(test)]` 模組 | 既有門禁＋審閱 |
| R7 提交 | 一個 WP 一至數個提交，訊息首行以 `[WP-xx]` 開頭；不推 WIP | 審閱 |
| R8 文件不留舊路徑 | 現行文件與 `crates/*/MIGRATION.md` 不得寫 S4 已移走的根目錄模組路徑（含 `../src/` 與目錄形式）；有日期的紀錄（`docs/` 下的 `evidence`、`archive`、`handoff`、`changelog`、`releases` 與 `CHANGELOG.md`）、本文與固定提交的連結保留當時的路徑 | `scripts/check-documentation-consistency.mjs` |
| R10 crate 層級 | workspace crate 依所在目錄屬於 kernel、platform、context（core／application／adapter）、edge、composition 或 tooling 層（[目標架構](target-architecture.zh-TW.md) 4.1）；只能依 [crate 政策](crate-policy.md) 的規則依賴其他 workspace crate 與外部 crate，dev-dependency 不檢查 | `tools/architecture-validator`＋`catalog/crates.yaml`（由 `scripts/generate-crate-catalog.mjs` 產生） |
| R9 層級方向 | S32 退役（WP-509）：根 crate 的生產碼只剩組合一層，層級改由 R10 的 crate 圖執行。退役前的規則：根 crate 的每個頂層模組屬於 `catalog/source-layers.json` 的一層（第 3 節）；一層只能使用同層與 `may_use` 所列的層，`may_use` 不得列出 rank 較高的層。檢查範圍是從 `src/main.rs` 沿 `mod` 宣告走到的生產碼：測試專用 cfg 下宣告的模組連同整個子樹不算，檔內測試專用的項目、欄位、分支與陳述式也不算。既有違規以「檔案→目標頂層模組」記錄在同一檔案的 `baseline`，只能減少：新的違規、不再需要的基線項目與不屬任何層的目標都失敗。搬移 WP 以 `--write` 重寫基線，審閱時確認只刪不增 | 已刪除（原為 `scripts/check-layer-dependencies.mjs`＋`catalog/source-layers.json`） |

## 5. 工作包順序

| 階段 | WP | 內容 | 退出條件 |
| --- | --- | --- | --- |
| S0 護欄 | WP-01 | `scripts/lib/source-module.mjs`：模組檔案解析、模組全文讀取、Rust 項目括號配對擷取（略過字串、字元、註解）；提供 CLI 給 shell／Python 門禁；附單元測試 | 新測試通過；不改任何既有門禁 |
| | WP-02 | `scripts/check-source-structure.mjs`＋基線 JSON（R1／R2 ratchet）；接入 CI `web-static` | 在基線提交上通過；人為加長檔案時失敗 |
| S1 門禁解耦 | WP-1x | 依拆檔目標，逐一把引用該檔的門禁改為模組讀取（R4）。盤點以檔案路徑全文搜尋 `scripts/`（含 shell／WSL 套件與 Python 實驗程式）、`catalog/`、`.github/` 與 `CODEOWNERS`，並搜尋 `src/`、`crates/` 中的 `include_str!("*.rs")`，不只看 `ci.yml` 中的 node 門禁。禁止型斷言（「原始碼不得含 X」）只讀單一檔案時，拆分後不會失敗而是靜默失效，因此盤點不能只靠「拆完後測試仍通過」（WP-31 時 `runtime-experiments.json` 的測試 anchor 隨測試搬家；`muc-cluster-wsl.sh` 綁定 `db/cluster_muc.rs`，由 WP-13 先行解耦）。盤點結果見 5.1 | 改寫前後門禁在同一提交都通過；以故意刪除被檢片段的反例確認仍會失敗（shell 門禁同樣需要反例，WP-13 即由反例抓到傳入絕對路徑而全部失敗的錯誤） |
| | WP-11 | `check-outbound-xml-construction.mjs` 的基線項目加上 `module`／`file` 範圍：`module` 以 `productionModuleFiles` 展開（拆出的子檔自動繼承預算）；子樹內已有既存發現的 `protocol.rs`、`services/mix.rs` 維持 `file` | 展開後的檔案集合包含原清單；在 `federated_muc/` 下放入原始 XML 字面值時失敗 |
| | WP-12 | `check-architecture-boundaries.mjs` 對 `federated_muc.rs` 改用 `readProductionModule`；修正 2148／2259／2262 行在 template literal 中被吞掉的 `\b`、`\s`、`\.` 跳脫 | 修正後的禁止規則對注入的 `db::` 呼叫會失敗；現行原始碼仍通過 |
| S2 拆大檔 | WP-2x | 一次拆一個大檔（順序：`federated_muc.rs` → `db/pubsub.rs`、`db/cluster_muc.rs`（後者先做 WP-13）→ `xmpp/protocol/muc.rs` → `db/archive.rs` → `xmpp/protocol/mix.rs` → `db/mix.rs` → `state.rs` → `cluster.rs` → `config.rs`） | 只移動差異檢查通過；fmt、受影響套件 check／clippy `-D warnings`、單元測試與相關門禁通過；基線下修 |
| S3 測試歸位 | WP-3x | 7 個根目錄測試檔移入受測模組（WP-32 搬 cluster 四個與 abuse 一個；`shutdown_notification_tests.rs` 測的是 `main.rs` 的關機監督，`test_activation.rs` 是只因檔名被歸為測試的正式模組，兩者改在 S4 隨 `main.rs` 的程式碼搬入 `src/runtime/` 時歸位） | 測試數量與名稱集合不變 |
| S4 根目錄分層 | WP-4x | 依 3.1 分組搬動，最後移除舊路徑轉出（分組、規則與綁定見 5.2） | `src/` 根目錄只剩 `main.rs` 與各層目錄宣告；5.2 列出的保留檔除外 |
| S5 領域收斂 | — | 依模組化執行計劃 C1／C2／D1 把邏輯移入 crates | 依該計劃 |
| S6 文件收斂 | WP-61–63 | 修正 KNOWN_ISSUES 的遷移鏈敘述與 README 的發佈敘述（WP-61）；HANDOFF 改為只記錄其他文件沒有的現況，`docs/README.md` 建立狀態地圖（WP-62）；現行文件與 `crates/*/MIGRATION.md` 改用分層路徑，`resource-bounds` 的原始碼連結固定到審閱提交（WP-63） | 文件一致性門禁通過，並檢查遷移鏈敘述、狀態地圖與舊路徑（R8）。已完成 |
| S7 R1 收斂 | WP-71a–c | 超標生產檔的頂層內嵌測試模組移為子檔，只移動、不改測試；最後由結構門禁拒絕超標生產檔保留內嵌測試模組（R1）。盤點見 5.3 | 測試名稱集合不變；全部門禁與完整 CI 通過；基線刪除降到上限內的條目並下修其餘條目。已完成 |
| S8 角色拆分 | WP-81a–f、WP-82a–i、WP-83a–z、WP-84a–c | 其餘 35 個超標生產檔依角色拆為「`foo.rs`＋`foo/子模組.rs`」（R3）；以單檔讀取原始碼的門禁先改讀正式模組（R4），模組目錄另有獨立模組的三檔改讀角色拆分清單（WP-82g）。盤點見 5.4 | 只移動檢查通過；全部門禁與完整 CI 通過；基線刪除降到上限內的條目。已完成：基線只剩被釘住的 3 個生產檔（R5）與 2 個超過測試上限的測試檔（`db/pubsub_integration_tests.rs` 6,108 行、`db/upload_tests.rs` 3,429 行），由 S9 拆分 |
| S9 測試檔拆分 | WP-91、WP-92a–b、WP-93 | 超過測試上限的兩個測試檔拆為「`x_tests.rs`＋`x_tests/角色_tests.rs`」，子檔是原測試模組的子模組；只移動檢查先改為依所在檔案解析 `include_str!`／`include_bytes!` 的路徑（WP-91）。盤點見 5.5 | 只移動檢查通過；去掉子模組一段後測試名稱與 ignored 測試集合不變；WSL 腳本的每個選擇器恰好對應一個測試；全部門禁與完整 CI 通過。已完成：基線只剩被釘住的 3 個生產檔（R5） |
| S10 層級方向 | WP-101–104 | 依頂層模組定義五層並以門禁執行（R9，WP-101）；被下層使用、本身不依賴上層的程式往下搬：worker 與連線 actor 監督（WP-102）、JID 文字工具（WP-103）移到 `platform`，MUC 占用者紀錄移到 `services::muc`（WP-104）。盤點見 5.6 | 搬移只改路徑；測試名稱依路徑對應後不變；基線只刪不增；全部門禁與完整 CI 通過。已完成：基線由 139 條降到 104 條，其餘見 5.6、5.7 |
| S11 層級搬移第二批 | WP-110–118 | 逐條核對 5.6 剩下的 104 條，不需新 port 的 33 條以搬移定義或改寫路徑處理：`services` 經轉出引用的 crate 型別改為直接引用 crate（WP-111）；retention repository port 移到 `services`、PIE 匯入紀錄移到 `db`（WP-112、113）；DANE 與 lab DNSSEC、XEP 擴充註冊表、`SmIpPolicy` 與遞送佇列計數器、叢集匯流排簽章與金鑰紀錄移到平台層（WP-114–117）；被下層使用的純資料紀錄移到使用它的那一層（WP-118）。盤點見 5.7 | 搬移只改路徑；測試名稱依路徑對應後不變；基線只刪不增；全部門禁與完整 CI 通過。已完成：基線由 104 條降到 71 條（68 檔），其中 20 條由 S12 處理（見 5.8） |
| S12 層級搬移第三批 | WP-120–128 | 核對 5.7 剩下的 71 條，20 條只需搬到使用者所在的層，或加一個只委派既有方法的小 port：abuse guard、帳號刪除復原與 standalone MUC 維護 worker 移到使用它們的層（WP-121、122、126）；XML 工具與 stanza 驗證移到 `services`（WP-123）；`services` 對 `cluster`、`s2s` 各一處的呼叫改經自己擁有的 port（WP-124、125）；REST 處理器的 context 與服務綁定移到 `api::contexts`，即時 session 與 MUC 占用者經 port 讀取（WP-127）；叢集監聽器的訊息政策移到 `cluster`（WP-128）。盤點見 5.8 | 搬移只改路徑，新 port 只委派原有方法；測試名稱依路徑對應後不變；基線只刪不增；全部門禁與完整 CI 通過。已完成：基線由 71 條降到 51 條（50 檔），平台層不再向上引用，其中 20 條由 S13 處理（見 5.9） |
| S13 層級搬移第四批 | WP-130–136 | 核對 5.8 剩下的 51 條，20 條只需把 context 的定義與組合層的建構分開，或加一個只委派既有方法的小 port：REST 端點與上傳 context 移到 `api::contexts`，建構子留在 `state`（WP-131）；帳號拆除、MUC 占用計數、SM 指標與帳號管理快取改經 port 讀取（WP-132–134）；本節點的 session 與 MUC 占用者紀錄移到 `xmpp::local_routes`，即時路由表與其操作留在 `state`（WP-135）；session 清理流程移到它依賴的 `state`（WP-136）。盤點見 5.9 | 搬移只改路徑，新 port 只委派原有方法；測試名稱依路徑對應後不變；基線只刪不增；全部門禁與完整 CI 通過。已完成：基線由 51 條降到 31 條（31 檔），`services` 只剩對 `xmpp` 對外佇列的 2 條，其餘依 5.9 交給模組化執行計劃 |
| S14 叢集介面卡解耦 | WP-140–144 | 核對 5.9 中 `cluster` 的 4 條：它們不持有組合根做事，只是 worker 與監聽器的 context 定義在 `state`，或 worker 啟動時以 `AppState` 建構 context。先把 S13 留在 `state`、不碰 `AppState` 的即時路由表操作移到 `xmpp::local_routes`（WP-141），再依 S13 的做法把 context 的定義移到 `cluster`／`xmpp`、建構子留在 `state`：MUC 遞送與 outbox worker（WP-142）、叢集維護（WP-143）、監聽器與故障監督（WP-144）；`cluster` 的 worker 改收組合根建好的 context。盤點見 5.10 | 搬移只改路徑；測試名稱依路徑對應後不變；基線只刪不增；全部門禁與完整 CI 通過。已完成：基線由 31 條降到 27 條，`cluster` 不再引用組合層 |
| S15 介面卡參數收窄 | WP-150–154 | 核對 5.10 剩下的 27 條中只讀少數設定或句柄的介面卡函式：不再收整個組合根，改收實際用到的值，或收介面卡定義、`state` 建構的小 context。S2S 的 TLS 函式改收 `&TlsContext`，DNS 函式改收 `FederationDnsContext`（WP-151）；dialback 的 stream features 改收 `S2sFeaturePolicy`，向權威伺服器驗證金鑰的 `verify_remote` 移到 `s2s::outbound`（WP-152）；S2S 直送路由的 port 介面卡移到 `state`（WP-153）；MIX／MUC 鏡像連結改收 MIX 服務（WP-154）。盤點見 5.11 | 函式行為不變，複製的只有固定設定，共享狀態仍以借用在原處讀取；測試名稱不變；基線只刪不增；全部門禁與完整 CI 通過。已完成：基線由 27 條降到 22 條，`s2s` 只剩持有組合根的 4 個檔案 |
| S16 地基 | WP-160–165 | 依[目標架構](target-architecture.zh-TW.md)開始整體重構（WP-160）。刪除未整合的 `services/*` 微服務原型與只為它存在的 crate、工具、契約、目錄、部署檔與 CI 步驟，ADR 0002–0007 標為 superseded（WP-161）；56 個 crate 以 `git mv` 移入 `crates/{kernel,platform,contexts/<context>}` 與 `tools/`，套件名稱不變（WP-162）；crate 依賴圖依層級檢查（R10，WP-163）；解除 Stage 4 對 `src/` 的釘選與 S4 的 `crate::outbound` shim（WP-164）；記錄建置時間基準（WP-165）。盤點見 5.12 | 測試名稱不變；根 crate 行數不變；全部門禁與完整 CI 通過。已完成 |
| S17 平台 | WP-171–178 | 根 crate 的平台橫切移為 crate：`jid`、`auth` 相容 facade 退役，呼叫端直接引用 `northstar-xmpp-types`、`northstar-auth-core`（WP-171）；worker 監督與連線 actor 移入 `northstar-runtime`，日誌、指標登錄、遞送計數器與 PubSub 准入計量移入 `northstar-telemetry`（WP-172）；`src/security` 的安全機制與受保護的秘密檔讀取移入 `northstar-security`（WP-173）；XEP 擴充目錄成為 kernel 的 `northstar-xep-catalog`，JID 與 XML 文字工具併入 `northstar-xmpp-types`、`northstar-xml-builder`，`AppError` 移到 `api::error`（WP-174）；設定模組不再引用 auth core（WP-175），原始碼讀取器支援 crate 根 `lib.rs`（WP-176），設定移入 `northstar-config`（WP-177）；記錄階段與建置時間（WP-178）。`src/storage` 只服務上傳，改隨 S19 進 upload 上下文。盤點見 5.13 | 搬移只改路徑與可見性；測試名稱依路徑對應後不變；R9 基線不增；全部門禁與完整 CI 通過。已完成：`src/platform`、`src/security` 與兩個 facade 不再存在 |
| S18 會話核心介面 | WP-181–185 | 新的 edge crate `northstar-stream` 提供 IQ 路由表：`IqRoute`（酬載元素、命名空間、get／set）、`IqRouter`（排序後以借用的鍵二分搜尋）與 `IqHandler`（WP-181）；訊息遞送經 session 應用層的 `RemoteRoutePort` 送往遠端網域，協定處理器不再引用 `crate::s2s`（WP-182）；`ProtocolSession::iq` 的 match 改為 48 條各註冊一次的路由，路由的閘門決定請求交給處理器、回 `service-unavailable`，或與沒有路由一樣回 `feature-not-implemented`（WP-183、184）；記錄階段（WP-185）。盤點見 5.14 | 測試名稱只增加；全部門禁、模糊測試編譯與完整 CI 通過。已完成：client IQ 只經路由表分派；協定處理器的生產程式碼不再引用 `bosh`、`s2s` |
| S19 upload 上下文 | WP-191–203 | 上傳的槽服務、維護 port 與安全閘門移入 `northstar-upload-application`（WP-191）；`-storage` 成為介面卡角色（WP-192），`src/storage` 成為 `northstar-upload-storage`（WP-193），儲存 port 移入 application（WP-194），上傳維護 worker 移入 application（WP-195）；migration 集合移入新的 platform crate `northstar-postgres`（WP-196）；`db/upload*` 成為 `northstar-upload-postgres`（WP-197–199）；IQ 回應與 stanza 錯誤移入 `northstar_xml_builder::stanza`（WP-200）；XEP-0363 槽處理移入 `northstar-upload-xmpp`，會話能力是窄 trait `UploadSlotSession`（WP-201）；`AppState` 的上傳欄位與啟動程式成為組合根的 `UploadModule`（WP-202）；記錄階段（WP-203）。盤點見 5.15 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與完整 CI 通過。已完成：上傳的應用、儲存、持久化與 XMPP 程式碼不再在根 crate；HTTP 端點與管理員重試的去處見 5.15 |
| S20 archive 上下文 | WP-210–214 | `services/xml_util` 中不依賴伺服器狀態的根元素改寫移入 `northstar_xml_builder::rewrite`，XEP-0359 的權威改寫移入 `northstar_xep_0359::annotate`（WP-210）；`MamService` 移入 `northstar-archive-application`（WP-211）；個人封存、偏好與 MAM 查詢成為 `northstar-archive-postgres`（WP-212）；XEP-0313 處理移入 `northstar-archive-xmpp`，會話能力是窄 trait `MamSession`（WP-213）；記錄階段（WP-214）。盤點見 5.16 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與完整 CI 通過。已完成：archive 自有的應用、持久化與 XMPP 程式碼不再在根 crate；與房間、訊息、聯邦共用交易的部分及保存期限清理的去處見 5.16 |
| S21 pubsub 上下文 | WP-220–231 | `services/durable_outbox` 移入 `northstar_runtime`（WP-220）；`services/{pubsub,profile,private_storage}` 移入 `northstar-pubsub-application`（WP-221）；PubSub、PEP、vCard、私有儲存與 outbox 的持久化成為 `northstar-pubsub-postgres`（WP-222）；文字檢查移入 kernel（WP-223）；`northstar-pubsub-xmpp` 建立並取得 PEP 載荷驗證（WP-224）、PubSub IQ（WP-225）、私有 XML（WP-226）、vCard（WP-227）與 PEP（WP-228）；`AppState` 以 `PubSubModule` 持有三個服務（WP-229）；記錄階段（WP-230）；PubSub outbox 套件改選 crate 中的測試（WP-231）。盤點見 5.17 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與完整 CI 通過。已完成：pubsub 自有的應用、持久化與 XMPP 處理不再在根 crate；跨名冊交易、caps 與投遞工作者的去處見 5.17 |
| S22 roster 上下文 | WP-240–248 | `services/{blocking,privacy,presence,s2s_roster_authorization,roster}` 移入 `northstar-roster-application`（WP-240）；名冊、封鎖、隱私與待處理訂閱的持久化成為 `northstar-roster-postgres`，跨上下文的交易步驟抽成 `RosterTransactionEffects`（WP-241）；`northstar-roster-xmpp` 建立（WP-242）並取得 XEP-0191（WP-243）、XEP-0016（WP-244）、RFC 6121 名冊（WP-245）與出席（WP-246）；`AppState` 以 `RosterModule` 持有五個服務（WP-247）；記錄階段（WP-248）。盤點見 5.18 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯、本機 PostgreSQL 套件與完整 CI 通過。已完成：roster 自有的應用、持久化與 XMPP 處理不再在根 crate；跨上下文的交易步驟、線上會話分送與出席組合的去處見 5.18 |
| S23 abuse 上下文 | WP-250–255 | 根 crate 的重複合約型別併入 `northstar-abuse-policy`（WP-250）；提交觀察改經 core 的 `AdmissionCommitObserver`（WP-251）；guard、登入與挑戰服務成為 `northstar-abuse-application`（WP-252）；十個 repository 成為 `northstar-abuse-postgres`，碰到別人資料表的兩步抽成 `AbuseEffects`（WP-253）；`AppState` 以 `AbuseModule` 持有這些服務（WP-254）；記錄階段（WP-255）。盤點見 5.19 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯、本機 PostgreSQL 套件與完整 CI 通過。已完成：abuse 自有的應用與持久化不再在根 crate；與帳號交易共用的驗證呼叫、訊息准入 port 的去處見 5.19 |
| S24 auth 上下文 | WP-256–264 | API 命令合約成為 `northstar-operations-core`，API 工作階段值併入 `northstar-auth-core`（WP-256）；憑證收據與結束值進入 core（WP-257）；認證服務成為 `northstar-auth-application`（WP-258），帳號與登入服務隨後加入（WP-259）；帳號、API 工作階段與撤銷 outbox 成為 `northstar-auth-postgres`（WP-260），FAST、憑證 repository 與 passkey 隨後加入（WP-261）；SASL2 與註冊的純解析及線路格式成為 `northstar-auth-xmpp`（WP-262）；`AppState` 以 `AuthModule` 持有九個服務（WP-263）；記錄階段（WP-264）。盤點見 5.20 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與本機 PostgreSQL 套件通過。未完成：與別的上下文同交易的帳號流程等 `northstar-workflows`，SASL 流程控制等 S29/S30，去處見 5.20 |
| S25 operations 上下文 | WP-265–276 | 運維服務讀取的上傳死信值與濫用金鑰身分下放到 core，API 登出併入 auth（WP-265）；運維服務成為 `northstar-operations-application`（WP-266）；REST 命令儲存、操作日誌、檢舉與資料生命週期成為 `northstar-operations-postgres`（WP-267），管理命令會話與執行期控制隨後加入，角色證明進入 `northstar-postgres`（WP-268）；建立 `northstar-workflows`，驗證器加入 workflows 角色（WP-269）；帳號生命週期、管理命令、保存與分頁查詢進入 workflows，操作工作者的 repository 進入 `-postgres`（WP-270）；封存保存 worker 進入 application（WP-271）；管理命令成為 `northstar-operations-xmpp`（WP-272）；REST 查詢進入 workflows（WP-273）；`AppState` 以 `OperationsModule` 持有十五個服務（WP-274）；帳號 repository 進入 workflows（WP-275）；記錄階段（WP-276）。盤點見 5.21 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與本機 PostgreSQL 套件通過。未完成：房間資料表上的操作等 S26，就緒與容量等 S29，去處見 5.21 |
| S26 room 上下文 | WP-280–299 | MUC 節文輔助進入 `northstar-room-core`（WP-280）；小型房間服務（WP-281）、MUC 服務（WP-282）與 MIX 服務（WP-284）進入 `northstar-room-application`，MIX 內容金鑰環先下放到 `northstar-abuse-policy`（WP-283）；MUC 持久化成為 `northstar-room-postgres`，碰到別人資料表的步驟抽成 `RoomEffects`（WP-285），跨上下文的 repository 進入 `northstar-workflows`（WP-286），MIX 持久化與房間 MAM 授權隨後加入（WP-287、WP-288）；MUC 叢集靜態合約改指新路徑（WP-289）；MIX 介面卡需要的值下放（WP-290–292），`northstar-mix-xmpp` 建立（WP-293）；房間記錄與訊息提示政策下放（WP-294、WP-295），`northstar-muc-xmpp` 建立（WP-296）；`AppState` 以 `RoomModule` 持有七個欄位（WP-297）；`AccountDeletionEffects` 退役（WP-298）；記錄階段（WP-299）。盤點見 5.22 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與本機 PostgreSQL 套件通過。未完成：MIX 封存與房間 MAM 分頁等 S27，房間的執行期路由與叢集投影等 S29，去處見 5.22 |
| S27 message 上下文 | WP-300–315 | Jingle 與節文檢查下放（WP-300）；`services/xml_util` 退役（WP-301）；准入合約進入 `northstar-abuse-policy`（WP-302）；Carbons、推播與直接 spool 喚醒（WP-303）、訊息准入（WP-304）、撤回服務（WP-305）與訊息服務（WP-307）進入 `northstar-message-application`，線上路由合約改為對項目泛型（WP-306）；S2S outbox 模組提前成為 `northstar-federation-postgres`（WP-308）；`northstar-message-postgres` 建立（WP-309）；跨上下文的訊息交易（WP-310）與 MAM、MIX 封存流程（WP-311）進入 `northstar-workflows`；`northstar-message-xmpp` 建立（WP-312）；`AppState` 以 `MessageModule` 持有上下文（WP-313）；extdisco 與撤回意圖到期歸入 message（WP-314）；記錄階段（WP-315）。盤點見 5.23 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與本機 PostgreSQL 套件通過。未完成：重放、`xmpp/direct_delivery.rs` 與 outbound 等 S29/S30，去處見 5.23 |
| S28 federation 上下文 | WP-317–328 | outbox 服務與 repository 進入上下文 crate，`FederationRoute` 取代 `MixFederationPort`（WP-317）；outbox 資料庫測試搬到介面卡旁（WP-318）；S2S 遙測格（WP-319）與兩項政策（WP-320）離開根 crate；S2S SM、dialback 與串流限制、純 wire 形式進入 `northstar-federation-core`（WP-321–323）；路由表（WP-324）、元件路由與 wire（WP-325）、端點探索的純邏輯（WP-326）進入 `northstar-federation-application`；`AppState` 以 `FederationModule` 持有上下文（WP-327）；記錄階段（WP-328）。盤點見 5.24 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與本機 PostgreSQL 套件通過。未完成：入站節處理等 S29 後進入 `northstar-federation-xmpp`（S30 改為分入各上下文的 `-xmpp` crate，見 5.26），連線、TLS、DNS 與 HTTPS I/O 等 S30，去處見 5.24 |
| S29 會話與叢集 | WP-329–356 | 連線池關閉在交易中被釋放的連線（WP-329）；直接交接與路由項目合約進入 `northstar-message-core`（WP-330）；會話維護服務進入 `northstar-session-application`（WP-331）；workflows 的帳號介面卡別名依擁有者改名（WP-332）；回覆第二輪雲端報告（WP-333）；憑證發佈事實進入 `northstar-session-core`（WP-334）；SM、暫停與重放服務進入 session-application，`src/services` 不再存在（WP-335）；outbound 佇列進入 `northstar-stream`（WP-336）；post-action 監督進入 session-application（WP-337）；名冊同步閘門進入 `northstar-roster-core`（WP-338）；本機路由表進入 `northstar-stream`（WP-339）；`northstar-session-postgres` 建立（WP-340）；SM 儲存進入 `northstar-workflows`（WP-341）；叢集會話路由（WP-342）與六個跨上下文介面卡（WP-343）離開根 crate；叢集 MUC 快照值進入 `northstar-room-core`（WP-344）；session-postgres 的測試自帶 test-support（WP-345）；叢集經 `ClusterSessionStore` port 到達 PostgreSQL 權威（WP-346），context 對 `ClusterAdapters` 泛型（WP-347），直接命名 XML 與 frame 值的擁有 crate（WP-348）；離線重播驅動（WP-349）與 MUC 端點遞送（WP-350）進入 `northstar-stream`；叢集用到的兩個節建構函式進入 kernel（WP-351）；`src/cluster` 成為 edge crate `northstar-cluster`（WP-352），叢集測試夾具跟著讀新路徑（WP-355）；根 crate 剩下的會話時期資料庫程式碼移出（WP-353）；`AppState` 以 `SessionModule` 持有上下文（WP-354）；記錄階段（WP-356）。盤點見 5.25 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與搬移過的 PostgreSQL 套件通過。未完成：`ProtocolSession` 與建立在它上面的 caps、直接遞送、認證發佈等 S30，`state` 中把叢集與會話清理綁到 `AppState` 的接縫等 S31，去處見 5.25 |
| S30 傳輸 | WP-360–423 | 傳輸值、frame 執行、認證發佈與 `Action` 進入 `northstar-stream`，`StreamSession` 列出傳輸可向會話要求的操作（WP-360–365）；客戶端傳輸與 BOSH 改經 host（WP-366、367）後成為 `northstar-c2s`、`northstar-bosh`（WP-368、369）；S2S 的探索、TLS、串流 I/O、傳輸與外部元件經 `S2sHost`、`ComponentHost` 進入 `northstar-s2s`（WP-370–374）；REST 經 `HttpRepositories`、`HttpHost` 泛型後成為 `northstar-http`，WebSocket 升級進入 c2s（WP-375–383）；`ProtocolSession` 對 host 泛型（WP-386），各上下文的 glue 取得 host trait（WP-387–390、396–400），核心依呼叫圖由下而上改為泛型（WP-391–395），釘住核心的根 crate 型別移走（WP-401–407、410–412）後核心進入`northstar_stream::protocol`（WP-413）；glue 進入各 `-xmpp` crate（WP-414–418），核心項目收窄（WP-419）；S2S 入站的訊息、出席與 PEP 處理器進入各上下文介面卡（WP-420–422）；期間的 CI 與相依修正（WP-384、385、408、409）；記錄階段（WP-423）。盤點見 5.26 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯與搬移過的 PostgreSQL 套件通過。未完成：`state` 的 host 實作與接縫、IQ 路由表、服務探索與 S2S 入站分派等組合程式碼，等 S31，去處見 5.26 |
| SQLx 0.9 | WP-435 | SQLx 0.8.6 升到 0.9.0。`query*()` 只收靜態字串或 `AssertSqlSafe`：執行時組出的 SQL（session 設定、識別字清單、測試 schema）在傳入處以 `sqlx::AssertSqlSafe` 標明，每個呼叫者傳一條字面 SQL 的四個 helper 改收 `&'static str`；`QueryBuilder` 去掉生命週期，`Migrator` 字面值以 `Migrator::DEFAULT` 補新欄位；`macros` 不再帶出 `json`，綁定 `serde_json` 值的 abuse、roster 介面卡自己開啟。lockfile 不再記錄 rsa，RUSTSEC-2023-0071 的忽略刪除 | migration checksum 不變；全部門禁、workspace 測試、各 `-postgres` crate 單獨建置與受影響的 PostgreSQL 套件通過；SQLite 驅動仍記錄 libsqlite3-sys 0.30.1，RUSTSEC-2026-0459 的忽略保留。已完成 |
| S31 組合根 | WP-470–506 | 只服務叢集的路由與 standalone MUC 佔用維護進入 `northstar-cluster`（WP-470、471、483）；出席扇出進入 `northstar-roster-xmpp`（WP-472）；即時會話表與 MUC 佔用表成為 `northstar-stream` 的型別（WP-473、474）；MUC 的 SM 恢復、暫停端點轉換、本機驗證、關機通知與鎖定房間到期進入 stream 與 `northstar-muc-xmpp`（WP-475–478、489）；SM 暫停與復原、會話清理協調、容量租約維護、CAPS 效果分派、SM 拆除效果與離線出席經 port 進入 `northstar-stream`（WP-479、481、484、485、491）；PubSub 遞送 worker、CAPS 觸發的 PEP 遞送、政策檢查後的通知遞送與訂閱清理進入 pubsub 上下文（WP-482、488、490、492）；帳號刪除復原與拆除進入 `northstar-auth-xmpp`（WP-486）；S2S 入站分派與 IQ 路由進入 `northstar-s2s`（WP-493），服務探索與用戶端 IQ 路由表進入 `northstar_stream::protocol`（WP-494、497）；operation runtime 與上傳儲存遷移工具進入各自的上下文（WP-495、496）；`AppState` 的設定、遙測與服務 accessor 外觀退役，上下文模組擁有自己的服務，worker 在註冊處組合（WP-498–500）；`src/state` 改為 `src/node`，`AppState` 改名為 `ServerNode`（WP-501）；資料庫整合測試進入 tooling crate `northstar-db-it`（WP-502）；套件與二進位檔改名為 `northstar-server`（WP-503）；根 crate 刪除不再命名的依賴（WP-504），層級目錄只列仍存在的模組（WP-505）；quinn 的 RustSec 修正（WP-480）；記錄階段（WP-506）。WP-487 保留未用。盤點見 5.27 | 測試名稱依路徑對應後不變；全部門禁、模糊測試編譯、受影響 crate 的單獨建置、搬移過的 PostgreSQL 套件與離線 CI 通過。未完成：讀原始碼的邊界門禁退役與 R9 的去留改為 S32；`runtime_control` 的重新整理（原 WP-487）、MIX outbox 等仍含流程的介面卡與 `xmpp/capabilities.rs` 留在根 crate，見 5.27 |
| S32 門禁退役 | WP-507–510 | 讀原始碼的邊界門禁 `check-architecture-boundaries.mjs` 逐段對照 crate 圖盤點，刪除 crate 圖或其他門禁已涵蓋的 14 段（WP-507）；`xmpp/capabilities.rs` 的窄遙測移入 `node`，`src/xmpp` 只在測試中編譯（WP-508）；根 crate 的生產碼只剩組合一層，R9 退役（WP-509）；記錄階段（WP-510）。盤點見 5.28 | 測試名稱依路徑對應後不變；退役的兩項之外，全部門禁、Python 腳本測試與離線 CI 通過。未完成：保留的語義與接線檢查改寫為擁有 crate 的測試；`node/adapters` 中仍含流程的介面卡、`runtime_control` 的重新整理、`ServerNode` 的即時狀態與 `SessionHost` 的拆分，改為 S33，見 5.28 |
| S33 組合根收斂 | WP-511–537 | 依唯讀審計（A1–A25）把組合根中仍含流程的程式碼移入擁有者：遙測葉節點移入 message、pubsub、room、roster 與 session 上下文（WP-511）；C2S 連線准入由 `northstar-stream` 的 `ClientAdmission` 擁有（WP-512）；啟動時的資料庫連線重試與執行期控制專用連線移入 `northstar-postgres`、`northstar-operations-postgres`（WP-513）；TLS 重新載入效果移入 operations 應用層（WP-514）；註冊開放狀態移入 auth 應用層（WP-515）；本機會話快照移入 stream 與 HTTP edge（WP-516）；有效聯邦政策與元件憑證移出根 crate（WP-517），六處聯邦檢查改經同一政策（WP-518）；MIX 能力圍欄移入 stream 會話表（WP-519），會話清理時的 MIX 出席撤回移入 `northstar-mix-xmpp`（WP-520）；離開房間與佔用者投影移入 room 上下文（WP-521）；個人訊息的會話判斷移為 `OnlineSession` 的方法（WP-522），推播路由移入 `northstar-message-xmpp` 與 stream（WP-523）；SM 拆除改用 stream 的圍欄與精確撤銷，帳號拆除流程移入 auth 應用層（WP-524）；管理員出席與公告扇出移入 operations（WP-525）；名冊推送與移除出席（WP-526）、封鎖與隱私扇出、MIX 出席守衛與同帳號出席（WP-527）、PubSub 忙碌回應、服務探索後備、頭像出席與 PEP 篩選（WP-528）移入各上下文介面卡；runtime control 協調器（WP-529）、反濫用金鑰權威輪詢與維護工作（WP-530）移入 operations 應用層；上傳啟動權威與暫存清理移入 upload 上下文（WP-531）；服務工作監督、測試就緒紀錄與容器健康探測移入 `northstar-runtime`、`northstar-http`（WP-532），維護子伺服器的私有健康監聽移入 `northstar-http`（WP-533）；啟動秘密政策移入 config 與 security（WP-534）；`SessionHost` 拆成 13 個關注點 trait（WP-535）；stream 的測試會話夾具與 roster 扇出測試（WP-536）；記錄階段（WP-537）。盤點見 5.29 | 測試名稱依路徑對應後不變，擁有 crate 新增 86 個測試；全部門禁、Python 腳本測試與離線 CI 通過。未完成：`ServerNode` 仍持有會話表、caps 索引、叢集與 BOSH 管理器、連線准入與 runtime control 的狀態；`main.rs` 的關機監督、維護所有權監控、啟動稽核序列與叢集 claim 留在組合根；門禁只改指向，語義檢查改寫為測試後刪除改為 S34，見 5.29 |
| S34 組合根狀態 | WP-540–555 | 依狀態審計（F1–F23）把 `ServerNode` 的即時狀態與組合根中剩下的流程移入擁有者：會話表、caps 索引、連線准入、連線 actor 與 BOSH 管理器移入 SessionModule（WP-540），程序生命週期狀態移入 RuntimeModule（WP-541），HTTP 探索與閘道憑證移入 HttpModule（WP-542）；維護設定移入 `northstar-config`（WP-543），聯邦 DNS 解析器的建構移入 `northstar-security`（WP-544）；推播守衛與 PubSub 位址後備移入上下文（WP-545）；叢集的發佈靜止後釋放與 MUC 探索順序移入擁有者（WP-546）；MIX 出席恢復、IQ 轉送路由與遠端節點排序移入 `northstar-mix-xmpp`（WP-547）；caps 快照與隱私查詢移入 protocol-runtime 與 stream（WP-548）；維護程序的所有權監控移入 operations 應用層（WP-549），核心程序的關機監督移入 `northstar-runtime`（WP-550）；上傳儲存的啟動與准入移入 upload-storage 與 HTTP（WP-551）；叢集啟動權威序列移入 `ClusterManager`（WP-552），持久稽核與重啟恢復移入 operations 應用層（WP-553）；passkey 與邀請制判斷移入 config（WP-554）；記錄階段（WP-555）。盤點見 5.30 | 測試名稱依路徑對應後不變，擁有 crate 新增 65 個測試；全部門禁、Python 腳本測試與離線 CI 通過。`ServerNode` 只持有設定、平台控制代碼、13 個上下文模組與 `ClusterManager`。未做：ClusterModule（決定不做，見 5.30）；門禁改寫為測試改為 S35 |
| S35 門禁改寫為測試 | WP-556–580 | 依 S34 的門禁審計為擁有者補上行為測試（WP-556–573）：abuse 政策與准入（WP-556）、auth 服務與憑證收據（WP-557）、config、啟動與 OMEMO 指標（WP-558）、operations 與 PubSub 清理（WP-559）、會話發佈與 SM 所有權（WP-560）、caps 閘道等待者與飽和佇列（WP-561）、訊息准入與直接流程（WP-562）、message-xmpp 准入與聯邦路由（WP-563）、HTTP 健康、上傳、OMEMO 與 CSP（WP-564）、delivery-core 提交與 MIX outbox（WP-565）、BOSH 所有權與回應快取（WP-566）、C2S 原生寫入與會話入口（WP-567）、叢集 MUC 投遞、權威與名冊（WP-568）、MIX outbox worker 通道與已認領效果（WP-569）、MUC 討論信封與訊息階段（WP-570）、MIX 與 MUC 討論服務（WP-571）、`northstar-stream` 的 SM、重播、caps 與 inline 恢復（WP-572）、PostgreSQL 介面卡一致性（WP-573，31 個 ignored 測試與新的資料庫 CI 套件）；再依案例帳本刪除被涵蓋的檢查：架構門禁（WP-574）、執行門禁（WP-575）、abuse 與准入門禁（WP-576）、subserver、會話生命週期、聯邦路由、OMEMO 與 CSP 門禁（WP-577）。關機事件的日誌 target 恢復為 `northstar_server`（WP-578），架構門禁的 worker 清單略過測試目錄（WP-579）；記錄階段（WP-580）。盤點見 5.31 | 測試名稱依路徑對應後不變，擁有 crate 新增 154 個測試（31 個是 `northstar-db-it` 的 ignored 測試，由新的資料庫 CI 套件執行）；全部門禁、Python 腳本測試與離線 CI 通過。未完成：43 個 KEEP 案例與含它們的 4 個執行門禁完整驗證器留給 S36 |
| S36 門禁改寫收尾 | WP-581–595 | 寫出 S35 的 KEEP 案例：frame 與 runtime control 啟動預算的數值（WP-585）、帳號刪除恢復的分派（WP-582，`northstar-auth-xmpp`）、測試以明確變數表建構生產設定的 `Config::from_variables`（WP-587）、傳輸 ACK、SM 與 BOSH 收據的資料庫測試（WP-581，`northstar-db-it` 加上 `northstar-delivery-core`）、runtime control 的保留連線（WP-588，加上 `northstar-config`）、BOSH actor 的轉交與回應路徑（WP-583，新的測試 host）與入口、發佈、啟用與退出（WP-584）、訊息 burst 的驗證範圍（WP-594）；WP-581 的測試發現 MIX 傳輸圍欄在最大 TTL 時到期時間超過 TTL，兩個 INSERT 改為只讀一次時鐘（WP-589）；chrono 與 humantime 的 unmaintained 公告列為例外（WP-586）；再依案例帳本刪除被涵蓋的檢查：abuse 門禁（WP-592）、架構門禁（WP-591）、執行門禁的 4 個完整驗證器與 5 個謂詞（WP-590）、BOSH actor 的執行與會話生命週期檢查（WP-593）；記錄階段（WP-595）。盤點見 5.32 | 測試名稱依路徑對應後不變，擁有 crate 新增 33 個測試（9 個是 ignored 資料庫測試，資料庫套件由 31 個增為 40 個）；全部門禁、Python 腳本測試、資料庫套件與離線 CI 通過。43 個 KEEP 中 37 個有測試；其餘 6 個需要生產 hook，留在門禁，見 5.32 |
| S37 時間型別遷移 | WP-597–603 | 新的 kernel crate `northstar-time` 以 chrono 0.4.45 的名稱與語義提供工作區用到的子集，曆法換算交給 `time`，serde 與 SQLx 的 PostgreSQL 編解碼在 feature 之後（WP-597）；以真實 PostgreSQL 跨程式庫比對 SQLx 編解碼（WP-598，`northstar-db-it`）；55 個 manifest 與 202 個檔案由 chrono 換為 `northstar-time`（WP-599）；凍結兩份證明、移除 chrono，crate 圖拒絕直接依賴 chrono（WP-600）；記錄階段（WP-601）；第三方聲明列出移植自 chrono 與 SQLx 的程式碼（WP-602）；修正 soak 測試讀 `/proc` 的競態（WP-603）。盤點見 5.33 | 測試名稱不變，新增 14 個測試（1 個是 ignored 資料庫測試，資料庫套件由 40 個增為 41 個）；26,000 個 chrono 固定案例與 435 筆 PostgreSQL 結果凍結重播；全部門禁、Python 腳本測試、資料庫套件與離線 CI 通過。object_store 仍帶入 chrono 與 humantime，RUSTSEC-2026-0543、0542 的例外保留 |
| S38 會話核心收窄 | WP-604–607 | 每個會話的出站佇列（`OutboundSender`、`OutboundItem`）由 `northstar-stream` 移入 `northstar-session-application`，stream 以原路徑轉出，`northstar-session-postgres` 不再依賴 edge（WP-604）；SASL2 與 IBR 的線路格式由 `northstar-auth-xmpp` 移入 `northstar_stream::wire`（WP-605）；crate 圖只允許 `-xmpp` 介面卡依賴 `northstar-stream`，並刪除 stream 依賴 `auth-xmpp` 的例外（WP-606）；記錄階段（WP-607）。盤點見 5.34 | 23 個單元測試隨模組搬移、名稱不變，驗證器的例外測試改寫為規則測試並新增 1 個；全部門禁、Python 腳本測試與離線 CI 通過 |
| S39 依賴圖衛生 | WP-608–611 | 刪除 S16 為 `services/*` 原型保留、之後再無使用者的 5 個 `foundation-*` crate，crate 圖驗證器與 catalog 產生器移除 `foundation-`、`service-` 前綴規則（WP-608）；遷移政策、金鑰管理與資料庫不變式 3 份文件依現行程式碼改寫（WP-609）；移除 12 個 manifest 中 16 個沒有原始碼使用的依賴、`northstar-xep-0357` 的空 `serde` feature 與執行過的 `strip_serde.ps1`，以及 `northstar-auth-core` 下被 cargo 忽略的舊 `Cargo.lock`（WP-610）；記錄階段（WP-611）。盤點見 5.35 | 刪除的 12 個單元測試只測被刪的 crate，其餘測試名稱不變；Cargo.lock 由 493 個套件減為 488 個；全部門禁、Python 腳本測試與離線 CI 通過 |
| S40 微服務時代殘留清除 | WP-612–614 | 刪除 S16 保留的 `db-bootstrap`、`restore-verifier`、`kafka-policy-generator` 與它們讀取的 `data-ownership.yaml`、`restore-order.yaml`、`topics.yaml`，移除兩個丟棄產出的 CI 步驟；架構驗證器只產生編譯期 crate 圖，刪除 data-access 圖與重複的 `graphs.json`（WP-612）；刪除沒有讀取者的 `key-classes.yaml`、`rpc-authorization.yaml`、`deploy/spire`、`deploy/otel-collector` 與描述微服務設計的 3 份文件（WP-613）；記錄階段（WP-614）。盤點見 5.36 | 刪除的 4 個單元測試只測被刪的工具，其餘測試名稱不變；Cargo.lock 由 488 個套件減為 485 個；全部門禁、Python 腳本測試與離線 CI 通過 |
| S41 根 crate 測試碼遷出 | WP-615–623 | backup 映像檔補上伺服器二進位檔連結程式碼的 4 份授權檔，`pool.rs` 與邊界門禁的註解改為 SQLx 0.9（WP-615）；唯讀審計根 crate 的 358 個測試（WP-616）；直接訊息測試移入 `northstar-message-xmpp`（WP-617）；MUC 與聯邦 MUC 測試移入 `northstar-muc-xmpp`，PostCommitPlan 測試移入 room 應用層，刪除一個重複測試，`northstar-archive-postgres` 補上它需要的 `northstar-time` postgres feature（WP-618）；MIX 測試依擁有者移入 `northstar-mix-xmpp`、room 應用層、room core 與 stream（WP-619）；其餘 saved-case 重播、Stage 4 擷取介面卡與 native/frame harness 原樣移入 `northstar-test-harness` 的整合測試目標 `saved_replay`，根 crate 刪除只服務這些測試的依賴，腳本中的品質指令加上 `--workspace`（WP-620）；文件、CODEOWNERS 與 test-support 註解改指新位置，刪除空的 `northstar-auth-xmpp` test-support feature（WP-621）；`test-ocsp-stapling.sh` 改從 `northstar-s2s` 執行 OCSP 測試（WP-622）；記錄階段（WP-623）。盤點見 5.37 | 357 個測試依名稱對應後不變，1 個與 room 應用層測試重複的刪除；根 crate 的 `src/` 只剩組合根與它自己的測試；全部門禁、Python 腳本測試與離線 CI 通過 |
| S42 門禁再審計 | WP-624–634 | 唯讀審計架構與執行門禁（WP-624），以及其他 17 支讀 Rust 內容的門禁、結構門禁的範圍與兩份過時文件（WP-625）；擁有者 crate 補上 13 個測試：Drop、Clone、簽章與欄位型別探針（WP-626），會話路由移除、MIX 重試喚醒、ReplayService 傳輸方法與三個 context 的欄位清單（WP-627）；兩個內嵌測試模組移為子檔（WP-628）；架構門禁（WP-629）、執行門禁（WP-630）與其他 9 支門禁（WP-631）刪除空轉、重複、已有測試涵蓋與已改寫為測試的檢查；結構門禁擴及 `crates/` 與 `tools/`（WP-632）；改寫 `MODULARIZATION_PROGRESS_REPORT.md` 與 `LIBRARY_SPLIT_LEDGER.md`（WP-633）；記錄階段（WP-634）。盤點見 5.38 | 讀 Rust 的門禁淨減 471 行，自測減少 79 個案例；workspace 測試由 3,461 個增為 3,474 個，原有名稱不變；全部門禁、Python 腳本測試與離線 CI 通過 |
| S43 執行計劃與超標檔 | WP-635–642 | 唯讀審計重構前的執行計劃（WP-635）；依職責拆分 Caps 執行期（WP-636）、叢集單元測試（WP-637）、Stage 4 saved replay 模組（WP-638）與 compact 編解碼的支援程式碼（WP-639），全部只移動；清空結構門禁的超標基線（WP-640）；把執行計劃改寫為現況指南（WP-641）；記錄階段（WP-642）。盤點見 5.39 | 4 個超標檔都降到預算內，基線沒有例外；執行計劃由 1,027 行減為 203 行；workspace 測試仍是 3,474 個，76 個叢集測試依路徑改名；全部門禁、Python 腳本測試與離線 CI 通過 |
| S44 C1 語義退出（第一批） | WP-643–652 | 唯讀審計 C1 PubSub/PEP（WP-643）與 C2 Archive/MAM（WP-644）；`northstar-stream` 的 `misc.rs` 依職責只移動地拆分（WP-645）；自動建立節點的發布改為一個交易（WP-646）；服務節點的項目與訂閱選項讀取（WP-647）、探索與自身清單（WP-648）、PEP 讀取與探索（WP-649）、MIX 的 profile 轉送（WP-650）與 Private XML 讀取（WP-651）各由一個唯讀快照回答，PEP 建立與 Private XML 一般寫入檢查帳號 generation；記錄階段（WP-652）。盤點見 5.40 | C1 的 16 項發現關閉 8 項；新增 21 個單元測試與 33 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的 DB 腳本，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱不變；全部門禁、Python 腳本測試與離線 CI 通過 |
| S45 C2 語義退出 | WP-653–661 | MUC MAM 在同一快照證明確切的持久 occupancy、房間鎖定狀態與帳號權威（WP-653）；MIX MAM 的本地與聯邦查詢各由一個權威快照回答，聯邦查詢在 mutation replay 之前分派（WP-654）；個人歷史在寫入交易內取樣封存偏好（WP-655）；MIX 發布者身分在儲存交易內核對（WP-656）；MUC 討論是否封存由鎖定的 room 列決定（WP-657）；MAM 關閉時隱藏附屬介面（WP-658）；以資料庫測試固定刪除與 legal hold 下的分頁與撤回行為（WP-659）；vCard store 的測試專用 import 加上 cfg（WP-660）；記錄階段（WP-661）。盤點見 5.41 | C2 的 15 項發現關閉 10 項，C2-12 的目前行為由測試固定，需要產品決策的 4 項留在已知問題；新增 26 個單元測試與 22 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的 DB 腳本，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱不變；全部門禁、Python 腳本測試與離線 CI 通過 |
| S46 C1 語義退出（第二批）與預先拆分 | WP-662–684 | 後續路線圖（WP-662）；接近行數上限的 9 個檔案依職責拆分：PubSub service（WP-663）、PubSub PostgreSQL 模組（WP-664）、direct lifecycle 的測試（WP-665）、XEP-0198 SM（WP-666）、BOSH crate 根（WP-667）與憑證發布（WP-668）只移動，叢集 listener（WP-669）、MUC join（WP-670）與聯邦 MUC 訊息（WP-671）的單一長函式依原順序抽成步驟函式；PubSub core 與 application 的 crate 根依宣告族拆分（WP-672）；型別化權威、注入的時鐘與 ID、型別化 admission 鍵的共用契約（WP-673）；按需的鎖與延遲量測（WP-674）；一般 presence 重播（WP-675）與 PEP 最新項目重播（WP-676）每頁一個唯讀快照；訂閱命令在訂閱鎖下決定（WP-677）；發布政策與擁有者寫入以鎖定狀態為準（WP-678）；PEP 發布與擁有者表單由一份 core 政策決定（WP-679）；頭像 presence 快取依擁有者 fence（WP-680）；其餘變更以型別化鍵 admission（WP-682）；PostgreSQL 與 workflow 的事件 ID 由服務的來源產生（WP-683）；`northstar-http` 健康檢查 fixture 保留連接埠（WP-681）；記錄階段（WP-684）。盤點見 5.42 | C1 的 16 項發現全部關閉；最大的生產檔由 1,492 行降為 1,425 行；拆分通過只移動檢查或逐行比對；新增 51 個單元測試與 29 個 ignored 資料庫測試（24 個登記在 CI 執行的 DB 腳本，5 個是按需量測），合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱不變；全部門禁、Python 腳本測試與離線 CI 通過 |
| S47 C2 產品決策 | WP-685–691 | 依使用者對 S44 C2 審計 4 項的決定實作：先只移動地拆分 MIX repository port（WP-685）與治理資料生命週期模組（WP-686）；MIX 個人副本以永久的來源撤回事實收斂到頻道撤回（WP-687，migration 0159）；聯邦 MUC MAM 入列以交易內的 generation 列 fence outbox 配額（WP-688，migration 0160）；本地與聯邦 MUC MAM 共用 room-core 的一個投影（WP-689）；legal hold 期間撤回與審核經顯示覆蓋層成功，匯出改為附帶顯示變更的 V3 雜湊鏈（WP-690，migration 0161）；記錄階段（WP-691） |
| S48 C3 語義退出 | WP-695–704、715 | 唯讀審計 room 上下文（C3 MUC、C4 MIX 各 19 項）後修正 C3：共用的確切 occupant 路由契約（WP-695）；groupchat 與撤回投遞給 admission 時提交的受眾，本地路徑先取使用者鎖（WP-698）；房間退役回傳確切的效果（WP-699）；延遲事件以提交時的事實渲染、ordinal 保留取完整 claim、容量分片依升序鎖定（WP-700）；房間讀取在一個唯讀快照回答且不寫入（WP-701）；加入與 SM resume 以提交的權威渲染（WP-696）；私訊、voice 請求與邀請以確切路由投遞（WP-697）；注入的時鐘與 ID，鎖定房間的期限由 PostgreSQL 判斷（WP-702）；型別化的轉換與行動者權威（WP-703）；runtime 執行緒的 stack 提高到 8 MiB，修正推送後 CI 在 debug build 抓到的溢位（WP-715）；記錄階段（WP-704）。盤點見 5.44 | C3 的 19 項發現全部關閉；新增 47 個單元測試與 43 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的 DB 腳本，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱不變；全部門禁、Python 腳本測試與離線 CI 通過 |
| S49 C4 語義退出 | WP-705–714、716、717 | 修正 S48 審計的 C4（MIX）：先只移動地把 MIX 協定與儲存的大檔拆成葉模組（WP-705），加入型別化的 MIX 位址與權威（WP-706）；presence 復原以資料庫時鐘的 cutoff 分頁清完（WP-709）；反射流量以一個 PAM 快照 admission，只有新的儲存扇出給入准帳號（WP-708）；PAM 投影與名冊 delta 跟 Core 成員同交易提交，遠端 PAM 加入轉送邀請與 ANON 偏好（WP-707）；管理表單以稀疏 patch 在頻道鎖下合併，項目時間戳由注入的時鐘取一次（WP-710）；託管探索在一個快照回答、隱藏頻道與不存在的頻道相同，MUC 鏡像在建立之後以頻道 UUID fence 連結（WP-711）；relay 回程只到 admission 時的確切路由，回覆與逾時恰好一個消費者（WP-712）；一般發布只渲染一次，持久投遞綁定收件者帳號（WP-713，migration 0163）；聯邦邀請的授權、token 與結果原子提交（WP-714）；叢集測試改等維護掃除已崩潰節點的 MUC 成員（WP-716）；記錄階段（WP-717）。盤點見 5.45 | C4 的 19 項發現全部關閉，room 上下文完成；新增 38 個單元測試與 45 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的 `mix-family-db-wsl.sh`，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱除了 WP-713 改名的一個之外不變；全部門禁、Python 腳本測試、離線 CI 與本機 PostgreSQL protocol integration 通過 |
| S50 C5 語義退出 | WP-718、722–735 | 唯讀審計 message 上下文（WP-718，C5 的 21 項）後修正：先只移動地拆分訊息處理的大檔（WP-722），單獨修正持久叢集信封送到同名重建帳號的問題（WP-723），落地行動者 fence 與事件來源（WP-724）；叢集訊息契約第 14 版攜帶初始預留與確切受眾（WP-725）；直接訊息以一個政策快照授權提交，隱私查詢唯讀（WP-726）；重播重驗權威，Bind2 以確切的 MAM 投影證明才抑制（WP-727）；撤回綁定寄件者帳號並取消未被持有的原文（WP-728，migration 0164）；Push 的 claim 快照與擁有者 fence（WP-729）；C2S、S2S 與元件共用一個處理政策（WP-730）；ExtDisco 的查詢與命令型別化（WP-731）；bare JID 主要訊息依全叢集優先權排序（WP-732）；Carbons 投遞到擷取並重驗的受眾（WP-733）；記錄階段（WP-734）；推送後修正叢集測試的 ACK probe（WP-735）。盤點見 5.46 | C5 的 21 項發現全部關閉；新增 47 個單元測試與 35 個 ignored 測試（32 個資料庫測試登記在 CI 執行的 `message-authority-db-wsl.sh`，3 個 Redis 測試在 `muc-cluster-wsl.sh`），合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱全部保留；全部門禁、Python 腳本測試、離線 CI 與本機 PostgreSQL protocol integration 通過 |
| S51 C6/C7 語義退出 | WP-736–760 | 平行唯讀審計 roster／presence（WP-736，C6 的 22 項）與隱私／封鎖（WP-737，C7 的 19 項）後修正：先只移動地拆分名冊、presence、隱私與封鎖處理的大檔（WP-738、739），落地共用的名冊行動者與確切路由型別（WP-740）、叢集確切控制契約第 15 版（WP-741）與唯讀的通訊政策讀取（WP-742）；訂閱轉移型別化，聯邦回覆在名冊交易內進 outbox（WP-743）；名冊推送依每資源游標排序並送到確切收件者（WP-744）；本地 available 在讀取完成後原子提交，CSI 依連線比較（WP-745）；服務通知的 claim 轉交 fence（WP-746）；MIX 偏好寫入先鎖帳號（WP-747）；名冊、政策推送與 caps 的協定 ID 與時間改為注入（WP-748）；封鎖清單修訂 journal（WP-749，migration 0165）；隱私命令 fence 行動者與租約拓撲（WP-750）；active 隱私選擇只有一個租約生命週期（WP-751）；本地廣播與 probe 由快照決定（WP-752）；full-JID IQ、caps 與 stanza 的資源可見性一次決定（WP-753）；聯邦 presence 經擷取的擁有節點投遞（WP-754）；待處理訂閱的重播依資源 gate（WP-755）；終止 presence 擷取受眾並逐目標重試（WP-756）；封鎖 presence 由提交的事實推導（WP-757）；MUC 與 MIX 共用房間投遞政策（WP-758）；PubSub 通知依確切路由政策 admission（WP-759）；記錄階段（WP-760）。盤點見 5.47 | C6 與 C7 的 41 項發現全部關閉；新增 115 個單元測試與 79 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的 `roster-presence-db-wsl.sh`，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱全部保留；全部門禁、Python 腳本測試、離線 CI 與本機 PostgreSQL protocol integration 通過 |
| S52 C8/C9 語義退出 | WP-761–804 | 平行唯讀審計認證與工作階段權威（WP-761，C8 的 20 項）與帳號生命週期（WP-762，C9 的 21 項）後修正：先只移動地拆分帳號生命週期、註冊、認證與 OMEMO 恢復的大檔（WP-765、766）；開始刪除不可逆並保留最後一位管理員（WP-767，migration 0166）；鎖定房間、MIX 角色與 PEP 訂閱綁定確切帳號（WP-768、771、772，migration 0167、0168）；帳號權威閘鎖排在所有帳號鎖之前（WP-769）；改密的 teardown 以提交世代為 cutoff（WP-770）；邀請屬於部署（WP-773）；bootstrap 管理員的並行啟動（WP-774）；公開註冊的 admission ledger、以提交的設定判斷註冊、可解除的拒絕保留 PoW 標記（WP-775–777，migration 0169）；OMEMO 恢復的期限與重播（WP-778、779）；入侵撤銷（WP-780，migration 0170）；刪除的租約、outbox 與確切扇出（WP-781–784）；登入 epoch 發佈與延續的世代 fence（WP-785、786）；FAST 的鎖順序與遺失的回覆（WP-787、790）；嘗試處置與授權掃描的快照（WP-788、789）；Bind2 中繼資料、passkey 的密碼步驟與挑戰、REST 登入重播、SCRAM 升級（WP-791–795）；FAST 與 EXTERNAL 的信任決定（WP-796）；abuse 的推進命令（WP-797）；注入的 entropy（WP-798、799、803）；passkey、FAST 與 teardown 的型別（WP-800–802）；記錄階段（WP-804）。盤點見 5.48 | C8 與 C9 的 41 項發現關閉（C8-16、C8-17、C9-18 跨到 session／傳輸的部分延後）；新增 67 個單元測試與 43 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的既有 runner，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱除了 WP-776、789 改寫的兩個之外全部保留；全部門禁、Python 腳本測試、離線 CI 與本機 PostgreSQL protocol integration 通過 |
| S53 C10/C11 語義退出 | WP-805–833 | 平行唯讀審計工作階段生命週期（WP-806，C10 的 15 項）與用戶端傳輸（WP-807，C11 的 10 項）後修正：先只移動地拆分 SM resume（WP-809）與 c2s 根模組（WP-814）；resume 在 MUC 還原之後失敗時回滾（WP-810）；暫停的 pending 處置（WP-811）；CSI 延遲佇列倒入 SM 未確認 FIFO（WP-812）；SM 建立的世代鎖與唯讀的 live 綁定 fence（WP-813，migration 0171）；accept 錯誤分類、TCP 寫入前的撤銷檢查與 STARTTLS 的憑證快照（WP-815）；型別化的 stream 與 BOSH 條件（WP-816、817）；傳輸的時鐘與 entropy（WP-818）；移除未使用的 SM 參數（WP-819）；SM IP 政策、撤銷 drain 與續約越過單一失敗（WP-820）；BOSH 來源白名單（WP-821）；IPv6 依網段的 admission（WP-822）；帶原因的終止（WP-825）；工作階段 entropy 與快照估算失敗的重設（WP-826）；移除未使用的終止 presence 授權路徑（WP-827）；可設定的用戶端期限（WP-828）；SM 擁有者狀態、teardown 範圍、帳號位址與叢集節點 id 型別化（WP-829、830）；checkpoint 逾時保留可恢復性（WP-831）；認證世代型別化（WP-832）；維護：tracing 擷取的 flake（WP-805）、聯邦壓力測試的 JIT 退化（WP-808）、SM 資料庫套件的隔離 schema（WP-823）、被撤回的 pin-project-lite（WP-824）；記錄階段（WP-833）。盤點見 5.49 | C10 與 C11 的 25 項發現關閉（C10-15 接受現狀）；新增 52 個單元測試與 3 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的既有 runner，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱除了隨行為或介面改寫或移除的 10 個之外全部保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL protocol integration 與聯邦、MIX 聯邦壓力測試通過 |
| S54 C12/C13 語義退出 | WP-834–848 | 架構負責人唯讀審計聯邦權威（C12 的 7 項）與 S2S 傳輸（C13 的 5 項，報告不入庫）後修正：outbox 過期與 FIFO 依租約判斷（WP-834）；遲到與失去租約的 S2S 確認先套用（WP-835）；不以錯誤回覆錯誤（WP-836）；dialback 驗證連線正常關閉（WP-837）；型別化的 stanza 錯誤條件（WP-838）；admission 的 stanza 識別與型別化結果（WP-839）；放棄的 stanza 經本地 router 退回（WP-840）；受監督的 `federation outbox` 任務（WP-841）；未協商 bidi 的回覆經 outbox（WP-842）；outbox 處置與託管網域只定義一次（WP-843）；host-meta 的 HTTP framing 移到 S2S edge（WP-844）、快取歸節點擁有（WP-845）；S2S 與元件 listener 的 accept 分類（WP-847，S53 的延續）；維護：runtime 連線池關閉 JIT（WP-846）；記錄階段（WP-848）。盤點見 5.50 | C12 與 C13 的 12 項發現關閉（C13-05 的無 type IQ 由既有驗證處理）；新增 13 個單元與整合測試，以及 2 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的既有 runner，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱除了 WP-835、WP-838 隨行為改名的 2 個之外全部保留（2 個 host-meta 測試隨 WP-844 移到 S2S edge）；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL protocol integration 與聯邦、MIX 聯邦壓力測試通過 |
| S55 C14/C15 語義退出 | WP-849–853 | 架構負責人唯讀審計上傳寫入權威（C14 的 7 項）與上傳清理（C15 的 3 項，報告不入庫）後修正：停用擁有者的預留與 claim 及型別化的預留結果（WP-849，migration 0172）；收到本體後的交接對 `55P03` 有界重試（WP-850）；續約放棄時釋放 claim、讀本體前檢查後端、下載只允許私有快取（WP-851）；S3 沒有記錄版本的 attempt 以 HEAD 解析後精確刪除（WP-852）；文件與記錄階段（WP-853）。盤點見 5.51 | C14 與 C15 的 10 項發現關閉（C14-06、C15-02、C15-03 只寫入文件）；新增 3 個單元測試與 1 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的既有 runner，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱除了 WP-852 隨行為改名的 1 個之外全部保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL protocol integration 與聯邦、MIX 聯邦壓力測試通過 |
| S56 C16/C17 語義退出 | WP-855–860 | 架構負責人唯讀審計防濫用（C16 的 4 項）與營運（C17 的 5 項，報告不入庫）後修正：反濫用狀態忙碌在 HTTP 與 XMPP 回可重試的結果（WP-855）；首次使用的狀態列與挑戰視窗被清理刪除時重新建立並鎖定（WP-856）；審核清除先鎖定候選再以第二個語句重新檢查資格，審核時間用 `clock_timestamp()`（WP-857）；歡迎訊息以 `ON CONFLICT DO NOTHING` 認領、MOTD 清理跳過被鎖的列（WP-858）；舉報、申訴、管理命令與保留政策的 `Idempotency-Key` 先在短交易保留，業務交易以 lease token 續約（WP-859）；文件與記錄階段（WP-860）。盤點見 5.52 | C16 與 C17 的 9 項發現關閉（C16-03、C16-04、C17-05 只寫入文件）；新增 2 個單元測試與 1 個 ignored 資料庫測試，既有的審核清除資料庫測試加一個斷言，資料庫測試登記在 CI 執行的既有 runner，合併前在本機 PostgreSQL 全部通過；workspace 測試原有名稱全部保留；沒有 migration；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL protocol integration 與聯邦、MIX 聯邦壓力測試通過 |
| S57 `northstar-workflows` 範圍審查（E） | WP-861–866 | 先只移動地把 `northstar-operations-postgres` 的 `api_control.rs`（1,458 行）拆成 `acquire.rs`、`lease.rs`、`codec.rs` 三個子模組（WP-861）；盤點 `northstar-workflows` 的 54 個生產模組，只碰一個上下文的帳號刪除收尾租約移到 `northstar-auth-postgres`（WP-862）、兩階段冪等保留移到 `northstar-operations-postgres`（WP-863）；修正保留租約常數的註解（WP-864）；量測增量編譯與依賴扇入後決定維持一個 workflow crate；S56 推送後 CI 的 RustSec 與 cargo-deny 因新公告失敗，把 serde_json 升到 1.0.157（WP-865）；記錄階段（WP-866）。盤點見 5.53 | 只移動檢查通過；除了 serde_json 的修補版之外沒有行為、wire、儲存、設定或 migration 的變更；workspace 測試 4,311 個，名稱全部保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL protocol integration 與聯邦、MIX 聯邦壓力測試通過 |
| S58 服務能力收斂（F） | WP-867–872 | 盤點組合根中每個 worker 與傳輸入口拿到的能力：Redis pub/sub listener 是唯一把整個 `ServerNode` 捕獲進受監督閉包的 worker，改為在受監督前只組一次 listener runtime（WP-867）；刪除沒有生產呼叫者的 port 方法與只服務它們的 helper：roster（WP-868）、room、message、upload 與 pubsub（WP-869）、s2s、stream、SM 復原與聯邦名冊授權（WP-870）；新門禁 `check-port-methods.mjs` 要求每個 port 方法都有生產呼叫者，架構門禁禁止 worker 組合 clone 節點（WP-871）；關閉已知問題 `ARCH-SVC`，記錄階段（WP-872）。盤點見 5.54 | 沒有行為、wire、儲存、設定或 migration 的變更；workspace 測試 4,306 個，刪除 6 個測試（聯邦名冊授權服務的 2 個、`privacy_list_active_locally` 的 4 個），新增 1 個 poisoned lock 下的 `privacy_active_snapshot` 測試，其餘名稱保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL protocol integration 與聯邦、MIX 聯邦壓力測試通過 |
| S59 資料庫角色分權：認證第一片（G） | WP-873–876 | 把兩張 bearer 憑證表移到 typed capability：FAST token 的簽發、候選、計數器、收尾、撤銷與清理改經 migration 0173 的 6 個 runtime 專用 `SECURITY DEFINER` 函式，runtime 失去 `fast_tokens` 的全部權限（WP-873）；`check-runtime-row-locks.py` 加入寫入門禁，生產 SQL 對 runtime 在 manifest 中沒有該權限的關聯寫入即失敗（WP-874）；REST API session 的建立、持有、登出、撤銷與清理改經 migration 0174 的 5 個函式，runtime 只保留 `api_sessions` 的 `SELECT`，每次建立都寫入稽核列（WP-875）；記錄階段（WP-876）。盤點見 5.55 | migration 0173、0174 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；passkey 登入也寫入 `user.session.login` 稽核列；workspace 測試 4,314 個，新增 8 個資料庫測試，其餘名稱保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL 的 38 個資料庫 runner 與 protocol integration、聯邦與 MIX 聯邦壓力測試通過；角色邊界 CI 只在 CI 執行 |
| S60 資料庫角色分權：認證第二片（G） | WP-877–880 | 再把三組認證表移到 typed capability：XEP-0388 登入 epoch 的暫存、發布與清理改經 migration 0175 的 3 個函式，runtime 只保留 `user_agent_login_epochs` 的 `SELECT`，序列與暫存表沒有權限（WP-877）；帳號刪除收尾的租約改經 migration 0176 的 5 個函式，runtime 只保留 `account_deletion_requests` 的 `SELECT`，重試延遲由資料庫依嘗試次數推導（WP-878）；邀請的建立、撤銷與 replay 持有改經 migration 0177 的 3 個函式，runtime 只保留 `invitation_tokens` 的 `SELECT`，每次建立與撤銷都寫入稽核列（WP-879）；記錄階段（WP-880）。盤點見 5.56 | 三個 migration 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；workspace 測試 4,323 個，新增 9 個資料庫測試，其餘名稱保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL 的 38 個資料庫 runner 與 protocol integration、聯邦與 MIX 聯邦壓力測試通過；角色邊界 CI 只在 CI 執行 |
| S61 資料庫角色分權：認證第三片（G） | WP-881–882 | OMEMO 裝置轉移復原的準備、封存、消費、撤銷與清理改經 migration 0178 的 5 個函式，runtime 對 `omemo_recovery_counters`、`omemo_recovery_transfers`、`omemo_recovery_poll_capabilities` 只保留 `SELECT`；每個變更都在函式內以預期世代鎖住帳號、再鎖住活的 API session，消費在同一個陳述式內推進授權世代、撤銷全部 FAST token 與 API session、使較舊的串流恢復過期並推高已消費的高水位（WP-881）；記錄階段（WP-882）。盤點見 5.57 | migration 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；workspace 測試 4,327 個，新增 4 個資料庫測試，其餘名稱保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL 的 38 個資料庫 runner 與 protocol integration、聯邦與 MIX 聯邦壓力測試通過；角色邊界 CI 只在 CI 執行 |
| S62 資料庫角色分權：訊息第一片（G） | WP-883–886 | XEP-0357 推播註冊的啟用、停用、到期清理、認領、無法路由與回應完成改經 migration 0179 的 7 個函式，runtime 對 `push_subscriptions`、`push_delivery_attempts` 只保留 `SELECT`、對 `push_enable_rate_limits` 沒有權限（WP-883）；XEP-0313 偏好的取代改經 migration 0180 的函式，修正 runtime 無法持有帳號 `FOR SHARE` 鎖而使偏好變更以 42501 失敗的潛在錯誤（WP-884）；行鎖門禁解析格式字串的常數與 `concat!`，無法歸屬的鎖一律失敗（WP-885）；記錄階段（WP-886）。盤點見 5.58 | migration 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；workspace 測試 4,333 個，新增 6 個資料庫測試，其餘名稱保留；全部門禁、Python 腳本測試、離線 CI、本機 PostgreSQL 的 38 個資料庫 runner 與 protocol integration、聯邦與 MIX 聯邦壓力測試通過；角色邊界 CI 只在 CI 執行 |

獨立於結構工作的已知缺陷另以 `BUG-xx` 工作包處理。BUG-01（`operation_runtime::run_one`
取消時 lease heartbeat 未停止）已修正；修正會讓檔案超過行數預算，因此先以 WP-31 把該檔測試
移出，再套用修正，而不是放寬基線。

### 5.1 S1 盤點：剩餘 S2 目標的路徑綁定（`1d524b9`）

拆檔前，下表每個綁定都要確認在拆分後仍成立：已以模組讀取者不需動；以單一檔案讀取且被檢內容
可能搬進子檔者，先開 WP-1x 改為模組讀取（R4）。

| 目標 | 以檔案路徑綁定的門禁與資料 |
| --- | --- |
| `xmpp/protocol/muc.rs` | `check-architecture-boundaries.mjs`、`check-execution-boundaries.mjs`（兩者 WP-14 起以模組讀取）、`check-outbound-xml-construction.mjs`（WP-11 起以模組讀取）、`check-database-role-boundaries.sh`（只要求父檔保留 `#[path = "muc_tests.rs"]`） |
| `db/archive.rs` | `check-architecture-boundaries.mjs`、`check-execution-boundaries.mjs`（兩者 WP-15 起以模組讀取）、自身測試的 `include_str!("archive.rs")`（WP-25 起改讀 `MODULE_SOURCE`） |
| `xmpp/protocol/mix.rs` | `check-architecture-boundaries.mjs`、`check-execution-boundaries.mjs`、`test-mix-outbox-boundaries.mjs`（三者 WP-16 起以模組讀取）、`check-outbound-xml-construction.mjs`（WP-11 起以模組讀取）、`check-migration-versions.sh`（WP-17 起以模組讀取）、`test-source-module.mjs`（只要求子檔含 `worker.rs`、不含 `stage4_saved`）、架構門禁的工作者註冊表與 `catalog/runtime-experiments.json` 的 `owner`（`mix-iq-relay-expiry`、`mix-presence-recovery` 綁定註冊所在的檔案，註冊搬進子檔時兩處同步修改，否則門禁直接失敗；WP-26 把兩個註冊留在父檔）。執行門禁逐字比對 `deliver_channel_stanza_inner` 的簽名與 `MixOutboxDeliveryPort` 的結構本體，兩者依 R3 改為 `pub(super)` 後，門禁的期望與自測的變異原文在 WP-26 同步更新 |
| `db/mix.rs` | `check-architecture-boundaries.mjs`、`check-execution-boundaries.mjs`、`check-migration-versions.sh`、`check-database-role-boundaries.sh`（四者 WP-17 起以模組讀取：遷移檢查的必要片段讀正式檔、禁止片段讀含測試子檔的全模組，四段 `sed` 相鄰範圍改為依宣告讀取項目；架構門禁的三項全 src 呼叫者掃描豁免模組的每個檔案）、`check-outbound-xml-construction.mjs`（WP-11 起以模組讀取）。就地套用 R3 可見性（92 行）後，五個門禁與執行、MIX outbox 兩組自測都照常通過，沒有逐字比對可見性的期望；WP-27 拆分時門禁與自測都不需修改 |
| `state.rs` | `check-architecture-boundaries.mjs`、`check-execution-boundaries.mjs`、`check-session-lifecycle-boundary.mjs`、`check-subserver-boundaries.mjs`、`check-omemo.mjs`、`check-migration-versions.sh`、`check-database-role-boundaries.sh`（七者 WP-18 起以模組讀取：架構門禁的項目擷取要求宣告唯一，AppState 服務存取器只從各 `impl AppState` 區塊收集）、`.github/CODEOWNERS`（WP-18 起另列 `src/state/**`）、架構門禁的工作者註冊表與 `catalog/runtime-experiments.json` 的 `owner`（綁定 `.supervise(`／`.register_observer(` 註冊所在的檔案：WP-28 拆分時兩個 `.supervise(` 註冊 `start_locked_muc_expiry`、`start_runtime_control_refresh` 留在父檔，session-cleanup observer 的註冊隨 `AppState::new` 搬入 `construction.rs`，其 `owner` 同步改為 `src/state/construction.rs`）。`AppState` 結構也留在父檔：架構門禁要求其欄位全為私有，搬出後 R3 會改為 `pub(super)`。除該結構外就地套用 R3 可見性（159 行）後，七個門禁與執行、子伺服器、MIX outbox 三組自測都照常通過；WP-28 拆分時門禁與自測都不需修改 |
| `cluster.rs` | `check-architecture-boundaries.mjs`、`check-migration-versions.sh`（兩者 WP-19 起以模組讀取：架構門禁的 13 處擷取要求宣告唯一）、`check-outbound-xml-construction.mjs`（WP-11 起以模組讀取）、`muc-cluster-wsl.sh`（WP-13 起以模組讀取）、`cluster-wsl.py`（以 `^const NODE_PROTOCOL_VERSION` 讀父檔，CI 的 `test-cluster-*.py` 在匯入時即讀取；套用 R3 後會直接失敗，因此該常數留在父檔）、架構門禁的工作者註冊表與 `catalog/runtime-experiments.json` 的 `owner`（`cluster-muc-outbox` 綁定 `start_muc_outbox_delivery` 中的註冊，拆分時留在父檔）。就地套用 R3 可見性（490 行）後，架構、對外 XML、遷移門禁與 MUC 叢集靜態契約都照常通過；WP-29 拆分時兩者都留在父檔，門禁、自測與目錄都不需修改 |
| `config.rs` | `check-architecture-boundaries.mjs`、`check-abuse.mjs`（兩者 WP-20 起以模組讀取：架構門禁的 3 處擷取要求宣告唯一）。正式模組只排除測試子檔，檔案內嵌的 `#[cfg(test)] mod tests` 仍在讀取範圍內，必要片段只出現在測試中時仍會通過；拆分時把該模組移為獨立測試檔即可補上。`listener-readiness-stress-wsl.sh` 只在註解中提到該檔，實際讀取執行檔 `--runtime-connection-budget` 的輸出；`config/environment.rs` 的 `include_str!` 以自身位置為基準。就地套用 R3 可見性（189 行）後，兩個門禁照常通過；WP-30 把內嵌測試模組移為 `config/tests.rs`，上述缺口隨之補上（必要片段只出現在測試檔時改為失敗），門禁與自測都不需修改 |

### 5.2 S4 盤點：根目錄檔案的路徑綁定（`1761f49`）

盤點範圍同 5.1：`scripts/`、`catalog/`、`.github/`、`fuzz/`，以及 `src/`、`crates/` 中的 `include_str!`、
`#[path]` 與以字串組出的原始碼路徑。`recovery/*.json` 是歷史快照的雜湊清單、`scripts/fixtures/**`
與 `docs/evidence/**` 屬 R5 證據，都沒有程式拿來比對現行原始碼，不隨搬移修改。
`check-documentation-consistency.mjs` 要求 `README.md`、`docs/**` 等文件中的本地 Markdown 連結都存在，
因此指向被搬檔案的連結（`docs/TRACEABILITY.md` 18 處、`docs/architecture/resource-bounds.zh-TW.md`
6 處）也是路徑綁定，在同一 WP 改寫。這項綁定在 WP-41 的完整 CI 才發現，之後改以掃描全部連結的
腳本盤點，結果列入下表。只在內文提到的舊路徑（`docs/` 與 `crates/*/MIGRATION.md`），以及
`resource-bounds` 連結上已過時的行號錨點，由 S6 的 WP-63 修正。tracing 事件的預設 target 是模組路徑，
搬移後會改變（例如 `rust_xmpp_server::tools::pie`）；`RUST_LOG` 設定、WSL 腳本與文件只篩選不搬移
的模組（`cluster`、`s2s::inbound`、`xmpp::…`），因此不受影響。

模組路徑本身也是綁定，搬移後測試名稱會多一層前綴（例如 `tools::pie::tests::…`）。WP-43 的單元
測試發現第一類：測試以 `current_exe()` 重新執行測試執行檔並指定 `--exact` 測試路徑
（`config/environment.rs`、`logging.rs`），選不到測試時子程序的結果會讓父測試失敗。接著以字串
搜尋盤點出第二類：WSL 測試腳本以 `cargo test <路徑> -- --exact` 選取測試。不加 `--exact` 的選取
是子字串比對（`abuse::tests::…`、`tls::tests::generated_`、`catalog/runtime-experiments.json` 的
命令），搬移後仍然選得到；加了 `--exact` 的選取會選不到測試，而 cargo 選不到任何測試時仍然成功
結束。`pie-db-wsl.sh`、`identity-audit-db-wsl.sh` 檢查「1 passed」，會明確失敗；
`runtime-tls-test-wsl.sh` 的 CRL 案例沒有檢查，在 CI 中靜默通過但沒有執行任何測試。這三處由
WP-41c 修正，WP-44 的 `retention-db-wsl.sh` 列入下表。第三類是門禁比對呼叫端程式碼中的舊模組
路徑（`config::load_dotenv()?;`、`identity_audit::maybe_run(`、`retention::serve_context(`、
`subscription_cleanup::serve_context(`、`subservers::run_maintenance()`、
`logging::report_result(run().await)`、`password_work::reserve()`），搬移 WP 不改呼叫端，因此
只影響 WP-48。

搬移規則：

1. 架構負責人以 `git mv` 整棵搬移（`x.rs` 連同 `x/`）；分層目錄以 `mod.rs` 宣告，與既有的
   `api`、`db`、`s2s`、`services`、`xmpp` 一致。`main.rs` 改為 `mod <層>;`，並以私有的
   `use <層>::<模組>;` 暫時保留舊路徑，因此搬移 WP 不改任何呼叫端；WP-48 改寫呼叫端並刪除轉出。
2. 子樹內的 `super::` 與 `pub(super)` 都相對於子樹，搬移後不變。被搬模組頂層檔案中的
   `pub(super)` 原本是全 crate 可見，依 R3 改為 `pub(crate)`；頂層檔案的 `super::` 原指 crate
   根，改為 `crate::`。
3. 超標檔隨 `git mv` 改名時，基線條目同步改名、行數不變，並以 `git diff -M` 證明是同一檔案；這不
   放寬 R1，內容一有變更就照常適用。
4. 門禁、目錄、fuzz、`include_str!`、文件連結與 `--exact` 測試選取綁定的路徑在同一 WP 改寫，
   並以反例確認新路徑仍受檢查；`--exact` 選取要以 `cargo test <路徑> -- --exact --list` 確認
   恰好選到一個測試。

| WP | 目標 | 搬入的檔案 | 以檔案路徑綁定的門禁與資料 |
| --- | --- | --- | --- |
| WP-41 | `src/tools/` | `pie.rs`（2,779 行，超標）、`identity_audit.rs`（2,168 行，超標） | `check-database-role-boundaries.sh` 的 `pie_source`；`db/upload_tests.rs` 的 `include_str!("../pie.rs")`；`TRACEABILITY.md` 連結 1 處 |
| WP-42 | `src/security/` | `tls.rs`（2,190 行，超標）、`crl.rs`、`ocsp.rs`、`password_work.rs`、`abuse.rs`（2,622 行，超標）連同 `abuse/`、`account_recovery.rs` | `check-abuse.mjs` 與架構門禁讀 `abuse.rs`、`account_recovery.rs`，架構門禁另讀 `tls.rs`；`abuse/tests.rs` 的 migration `include_str!` 多一層 `../`；`TRACEABILITY.md` 連結 6 處（abuse、crl、ocsp、tls） |
| WP-43 | `src/platform/` | `config.rs` 連同 `config/`、`error.rs`、`logging.rs`、`metrics.rs` | `check-abuse.mjs`（`config`、`error`）、架構門禁（`config` 以模組讀取）、`check-omemo.mjs`（`metrics`）；`config/environment.rs` 的 `.env.development.example` `include_str!` 多一層 `../`；連結 7 處（`TRACEABILITY.md` 的 config 3、metrics 2，`resource-bounds` 的 config 2）；`config/environment.rs`、`logging.rs` 以 `--exact` 重新執行自身測試的路徑字串 |
| WP-44 | `src/runtime/` | `workers.rs`（1,717 行，超標）、`operation_runtime.rs` 連同目錄、`capacity_maintenance.rs`、`upload_worker.rs`（1,990 行，超標）、`retention.rs`、`subscription_cleanup.rs`、`connection_actors.rs`、`subservers.rs` 連同目錄、`test_activation.rs` | `catalog/runtime-experiments.json` 的 `owner`（workers、operation_runtime、upload_worker、subservers）與架構門禁的工作者註冊表、`check-subserver-boundaries.mjs`（retention、subscription_cleanup、subservers）、`test-source-module.mjs`（以 operation_runtime 為夾具）、`db/upload_tests.rs` 的 `include_str!("../upload_worker.rs")`；連結 6 處（`TRACEABILITY.md` 的 operation_runtime、retention、upload_worker，`resource-bounds` 的 connection_actors 1、workers 2）；`retention-db-wsl.sh` 以 `--exact` 選取的 `subscription_cleanup::tests::…` |
| WP-45 | `src/runtime/` | `main.rs` 的服務任務監督與關機通知（`ServiceTaskExit`、`await_shutdown_notifications`、`drain_service_tasks` 等）連同 `shutdown_notification_tests.rs` | 只移動拆分，依 R3 與只移動檢查；先盤點門禁對 `main.rs` 的讀取 |
| WP-46 | `src/cluster/` | `cluster_security.rs` 併為 `cluster/security.rs` | `catalog/runtime-experiments.json` 兩處；`TRACEABILITY.md` 連結 1 處 |
| WP-47 | `src/xmpp/`、`src/s2s/` | `components.rs`（2,638 行，超標）、`outbound.rs`、`transport_parsing.rs`、`mam_pubsub_parsing.rs`，依實際呼叫方歸入 | 架構、對外 XML 與執行門禁；`fuzz/fuzz_targets/bosh_ws_framing.rs` 的 `#[path = "../../src/transport_parsing.rs"]`、`check-parser-fuzz-coverage.mjs`、`test-parser-fuzz-coverage.mjs`、`fuzz/Cargo.toml`；連結 3 處（`TRACEABILITY.md` 的 components、outbound，`resource-bounds` 的 outbound） |
| WP-48 | — | 改寫呼叫端（`crate::<模組>` 改為 `crate::<層>::<模組>`）並刪除 `main.rs` 的暫時轉出，可依層再分。較長的路徑使 rustfmt 折行，十個超標檔會變長（R1），因此 WP-48a 先把其中八個的內嵌測試模組移為子檔，再改寫這十個檔案並一次調降基線 | 只改路徑，不改語義；門禁比對呼叫端舊模組路徑的片段同步改寫。盤點時列出 `check-subserver-boundaries.mjs` 與其自測、`check-abuse.mjs`、架構門禁的 `logging::report_result`；各子 WP 先在暫存副本跑全部門禁，另找到執行門禁的 `crate::outbound::…` 片段與其自測、`check-federated-route-boundaries.mjs` 與其自測、架構門禁的工作者監督參數、兩條以可選前綴比對 `Metrics` 的排除規則（新路徑可以繞過，WP-48g 收緊），以及 `fuzz/fuzz_targets/rest_extractors.rs` 為 `#[path]` 引入的 `api/extract.rs` 提供的 `error` 替身（WP-48e）。`bosh/response_owner.rs` 與 `stage4_replay.rs` 的內容被 Stage 4 證據釘住，不改寫；`main.rs` 為它們保留 `outbound` 轉出，結構門禁拒絕其他檔案使用 `crate::outbound`（WP-48d、WP-48g） |

S4 後根目錄保留的檔案：`main.rs`；同名目錄的模組檔 `state.rs`、`cluster.rs`、`bosh.rs`、`storage.rs`
（`bosh/response_owner.rs` 由 CI 的 Stage 4 綁定測試與 `stage4_build_record.py` 以路徑讀取）；只在
`#[cfg(test)]` 編譯的 `stage4_replay.rs`（`controlled_admission_supervision.py` 綁定它與
`stage4_replay/compact.rs`）與 `direct_replay.rs`；相容 facade `auth.rs`、`jid.rs`（分別有 38、170 個
使用檔），在 S5 呼叫方改用 crate 後移除。

`bosh/response_owner.rs` 與 `stage4_replay.rs` 的綁定不只是路徑。`test-stage4-saved-profile-historical.py`
與 `stage4_build_record.py` 釘住 `response_owner.rs` 的大小、SHA-256 與變異位移，`controlled_admission_supervision.py`
釘住 `stage4_replay.rs`、`stage4_replay/compact.rs` 的 SHA-256，`stage4_case.py` 釘住 16 個存檔夾具。上表的盤點只找路徑綁定，
因此 WP-48b 改了 `stage4_replay.rs` 的一行匯入；這項比對只在驗證組合實驗契約時執行，離線 CI 沒有抓到。WP-48d 的完整 CI
因 `response_owner.rs` 的歷史綁定測試失敗才發現。WP-48d 先恢復 `stage4_replay.rs`，並把這 19 個檔案的 SHA-256 記錄為結構基線的
`pinned`，由結構門禁比對（R5）。這兩個檔案只用到 `crate::outbound` 一個舊路徑，WP-48 不改寫它們，`main.rs` 的
`outbound` 轉出保留給它們。

### 5.3 S7 盤點：超標生產檔的內嵌測試模組（`657a660`）

S4 完成時有 60 個超標生產檔，共 144,606 行，其中 47 個含 54 個頂層內嵌測試模組。測試留在超標檔中有兩個問題。
第一，之後依角色拆分時，正式碼和測試要一起搬。第二，以模組讀取的門禁讀正式模組時只排除測試子檔，
內嵌模組仍在讀取範圍內，必要片段只出現在測試中時門禁也會通過（見 5.1 的 `config.rs`）。

S7 依 WP-30、WP-48a 的作法處理 45 個檔案的 52 個模組：`foo.rs` 的模組移到 `foo/<模組>.rs`，
`mod.rs` 的模組移到同一目錄，原處只留 `#[cfg(test)] mod <模組>;`。`bosh/response_owner.rs` 與
`stage4_replay.rs` 的內容被 Stage 4 證據釘住（R5），保留內嵌測試。

| WP | 範圍 | 檔案／模組 | 降到上限內 |
| --- | --- | --- | --- |
| WP-71a | `src/xmpp/`：`frame_execution.rs`、`auth_publication.rs` 與 `protocol/` 下 11 個檔案 | 13／14 | 6 |
| WP-71b | `src/db/` | 14／16 | 6 |
| WP-71c | `crates/edges/northstar-http/src/`、`src/runtime/`、`src/s2s/`、`src/services/`、`src/storage*`、`src/tools/`、`direct_replay.rs`；結構門禁新增 R1 的內嵌測試規則 | 18／22 | 10 |

子檔多一層目錄，相對路徑的 `include_str!`／`include!` 要多一個 `../`。`api/mod.rs` 的子檔在同一目錄，
路徑不變。`catalog/runtime-experiments.json` 有兩個測試錨點：`frame_execution.rs` 的 `mod tests {`
改為 `mod tests;`；workers 測試的檔案路徑改為 `src/runtime/workers/tests.rs`。全部移完後，在暫存副本上
2,191 個測試名稱不變，全部門禁結果與 dev 相同，fmt、clippy 與單元測試都通過。

S7 結束時剩 38 個超標生產檔，共 91,605 行。除了 3 個被釘住的檔案（R5），其餘 35 個要依角色拆分
（S2 的作法），見 5.4。

### 5.4 S8 盤點：依角色拆分其餘超標檔（`bf66ccc`）

這 35 個檔案各拆為「`foo.rs`＋`foo/子模組.rs`」（R3），依門禁綁定分三組：

| 組 | WP | 檔案 | 前置條件 |
| --- | --- | --- | --- |
| 無單檔綁定 | WP-81a–f | `db/pubsub_repository.rs`、`db/api_operations.rs`、`db/upload.rs`、`tools/identity_audit.rs`、`xmpp/protocol/messaging/saved_case.rs`、`direct_replay.rs` | 無：只有結構基線與 R5 夾具提到路徑 |
| 門禁以單檔讀取 | WP-82a–e 解耦（WP-82f、82h 為拆分後的跟進），WP-83a–z 拆分 | 其餘 26 檔（如 `s2s/inbound.rs`、`services/mix.rs`、`db/users.rs`、`xmpp/protocol/sasl2.rs`） | 14 個門禁腳本改為讀正式模組（R4），以模擬拆分的反例確認仍會失敗 |
| 模組目錄另有獨立模組 | WP-82g 讀取範圍，WP-84a–c 拆分 | `xmpp/protocol.rs`（63 個正式子模組）、`api/mod.rs`（18 個）、`bosh.rs`（3 個，含被釘住的 `response_owner.rs`） | 門禁刻意以單檔讀取，改為讀整個模組會納入無關模組；WP-82g 改讀「父檔＋`catalog/source-role-splits.json` 所列角色子檔」，清單為空時門禁輸出逐字不變（R4） |

拆分沿用 S2 的規則：只移動整個項目，`use` 不移動；R3 的可見性改寫由只移動檢查的 `VISIBILITY:` 行逐項核對；
`db/mod.rs` 以 `pub use x::*` 整體轉出的模組，父檔以 `pub use self::子模組::*;` 轉出，其他模組由父檔明確匯入
並以原可見性轉出；子模組只含 trait impl 時父檔只宣告模組。

每個檔案先由唯讀提案取得設計：依角色分組的行號範圍，以及路徑與項目名稱的綁定盤點（門禁、catalog、
`include_str!`、測試選取）。第一輪提案把公開入口與整個 `impl` 留在父檔，`security/abuse.rs`、
`xmpp/protocol/messaging.rs`、`presence.rs`、`pep.rs` 因單一 `impl` 就超過 1,500 行而無解，另有九個檔案的
父檔接近上限。第二輪改用 WP-24 已採用的作法：固有 impl 的成員可分到子檔中標頭相同的 `impl` 區塊（只移動
檢查以「impl 標頭＋成員」為鍵）；公開入口不必留在父檔，函式與型別的路徑由父檔轉出保留，方法在哪個子檔
定義都可呼叫。留在父檔的是：`use`、模組文件、測試模組宣告與 `#[cfg(test)]` 輔助項目、被門禁或測試連同
可見性逐字比對的項目、工作者註冊（`.supervise(`／`.register_observer(`）與 catalog 錨點。單一函式與 trait
impl 不能以搬移分割（`cluster/listener.rs` 的 `listen_once` 1,453 行、`xmpp/protocol/messaging.rs` 的
`message` 方法 1,436 行、`db/mix_repository.rs` 的 `impl MixRepository` 1,444 行），只能整體留在父檔或移入自己的子檔。

拆分時須保留的綁定（WP-82 與提案盤點）：

- 以 `include_str!` 讀原始碼的 Rust 測試改讀 `MODULE_SOURCE`（R4）：`s2s/inbound_tests.rs`、`xmpp/protocol/pep/tests.rs`、
  `db/cluster_muc_tests.rs`（讀 `db/muc.rs`）、`db/upload_tests.rs`（讀 `db/users.rs` 與 `tools/pie.rs`）、
  `db/replay/bosh_ack_bound_schema_tests.rs`、`api/tests.rs` 與 `api/system/tests.rs`（讀 `api/mod.rs`）。
  讀者在模組外時，`MODULE_SOURCE` 與 `module_source()` 用可達的最窄可見性
  （`pub(super)`、`pub(crate)`）；`db/mod.rs` 的 glob 轉出會把它們帶進 `db`，同名不衝突，未使用時也不產生警告。
  `upload_tests.rs` 已超過測試檔上限，不得變長，守衛測試一律放在新的測試子檔 `module_source_tests.rs`（WP-81c）。
- 依相鄰順序切割的測試：`upload_tests.rs` 取 `async fn delete_user_with_roster_inner(` 到
  `pub(super) async fn delete_user_with_roster_locked_in_transaction(` 之間（含可見性，兩者留在 `db/users.rs` 父檔）；
  `pep/tests.rs` 取 `pep_subscribe`、`pep_unsubscribe`、`pep_target_owner` 之間（三者須在同一檔案且依序）。
- 逐字比對：執行門禁比對 `services/mix.rs` 三個 ACK 函式與 `db/muc.rs` 的 `admit_muc_discussion_observed` 的正規化本體；
  架構門禁的 DB MIX 生產者方法以呼叫者允許清單綁定 `db/mix_repository.rs`；`catalog/runtime-experiments.json`
  以 `pub(crate) struct PubSubService<R> {` 綁定 `services/pubsub.rs`，以 `API_BODY_LIMIT_BYTES` 綁定 `api/mod.rs`；
  `state/pubsub_delivery.rs` 的兩個工作者註冊由架構門禁與 catalog 綁定該檔。

### 5.5 S9 盤點：超過上限的測試檔（`f1b63cc`）

`db/upload_tests.rs`（3,429 行，模組 `db::upload::tests`）與 `db/pubsub_integration_tests.rs`（6,108 行，模組
`db::pubsub::integration_tests`）都只以 `#[cfg(test)] #[path]` 從父檔載入，沒有門禁讀它們的原始碼，綁定在測試路徑
與檔案位置：

- 測試路徑：CI 的 PubSub 資料庫分片執行 `scripts/pubsub-db-wsl.sh`，以 `--exact` 逐一選取其中 27 個測試，
  拆分後選擇器須加上子模組；HTTP Upload 分片的 `scripts/upload-db-wsl.sh` 以子字串 `db::upload::tests` 選取。
  子檔若改成父檔的兄弟模組（`db/mix.rs` 的 `*_integration_tests` 寫法），upload 測試會落出這個篩選而靜默不跑，
  因此子檔一律是原測試模組的子模組，測試路徑變為「原模組::子模組::名稱」。
- 子檔位置：以 `#[path]` 載入的檔案被當作 `mod.rs`，其中的 `mod x;` 會找 `src/db/x.rs`，子檔須以
  `#[path = "x_tests/角色_tests.rs"]` 明確宣告。子檔名以 `_tests.rs` 結尾：結構門禁的 `classify` 與架構門禁的
  工作者註冊掃描都依檔名辨識測試檔，`x_tests/` 目錄名不算。子檔不放進生產模組目錄（如 `db/upload/`），
  否則會被模組讀取（R4）當成正式子檔。
- 相對路徑：upload 測試有 12 個 `include_str!`（migration、`pie.rs`、`users.rs`、`runtime/upload_worker.rs`）
  與 3 個 `super::module_source()`，pubsub 測試有 4 個 `super::super::` 路徑，搬入子檔後各多一層。
  只移動檢查原本逐位元組比對字串，WP-91 改為依所在檔案解析 include 路徑後比對。
- 不受影響：`docs/evidence/tasks/M00-03.yaml` 只以函式名提到兩個測試（R5，不改）。
- 既有缺口：`pubsub-db-wsl.sh` 原本沒有列出 `collection_edges_require_child_ownership_and_legacy_edges_do_not_disclose`
  與 `collection_edge_insert_linearizes_after_child_owner_revocation`，CI 從未執行這兩個資料庫測試；WP-93 補上。

### 5.6 S10 盤點：層級依賴（`bc1e493`）

依第 3 節的分層，WP-101 的門禁在 `bc1e493` 走到 624 個生產檔，其中 110 檔有 139 條違反方向的引用（同一檔案對
同一目標頂層模組算一條）：

| 方向 | 條數 | 組成 |
| --- | ---: | --- |
| 介面卡 → 組合 | 90 | 對 `state` 73（`xmpp` 35、`api` 15、`cluster` 13、`s2s` 8、`bosh`、`db` 各 1）、對 `runtime` 16（`xmpp` 5、`cluster` 4、`s2s` 3、`db` 2、`api`、`bosh` 各 1）、`db` 對 `tools` 1 |
| 應用 → 介面卡、組合 | 32 | `services` 對 `xmpp` 15、`cluster` 8、`db` 4、`s2s` 1、`runtime` 2、`state` 2 |
| 平台 → 上層 | 17 | `platform` 對 `s2s` 3、`cluster`、`xmpp`、`db` 各 2、`services` 1；`security` 對 `db` 3、`services`、`runtime`、`state`、`xmpp` 各 1 |

S10 只搬「被下層使用、本身不依賴上層」的程式，搬移只改路徑：

- `runtime/workers.rs`（含測試）與 `runtime/connection_actors.rs` 不使用 crate 內其他模組，搬到 `platform`（WP-102，
  減少 18 條：各介面卡、`services` 與 `security` 對 `runtime` 的引用）。
- `state/jid_text.rs` 的五個字串工具沒有 crate 依賴，搬到 `platform`（WP-103，減少 6 條）。
- `SerializableMucOccupant`、`LocalMucOccupantIdentity` 與兩者間的轉換是純資料，搬到 `services::muc::occupancy`
  （WP-104，減少 11 條）。`MucOccupant` 的 endpoint 持有 session handle，連同兩個 `From<&MucOccupant>` 留在 `state`。

S10 後剩 104 條，分布在 90 個檔案。S10 當時判斷這些都要先有 port 或窄化的 context；S11 逐條核對後，其中 33 條
只是定義放錯層或經轉出引用，以搬移處理（5.7）。S10 後的組成：

- 介面卡經組合層取得狀態（58）：`xmpp` 24、`api` 15、`cluster` 8、`s2s` 8、`bosh` 1 引用 `AppState` 與 `state` 中
  定義的窄化 context（如 `ApiQueryContext`、`ClusterMaintenanceContext`），context 型別由 `state` 組裝也定義在
  `state`；`db/retention.rs` 實作的 retention 與訂閱清理 repository trait 定義在 `runtime`，`db/pie.rs` 使用的
  PIE 匯入型別定義在 `tools::pie`，這兩組 port 要先移到應用層。
- 應用服務直接使用介面卡（30）：`services` 使用 `xmpp` 的對外佇列與 XML 工具（15）、`cluster` 的就緒與路由查詢
  （8）、`db` 的列型別（4）、`s2s` 的元件註冊表（1），以及 `state` 的 session 清理 context 與 `MucOccupant`（2）。
- 平台層向上（16）：`platform::config` 持有 `s2s` 的 `DaneMode`、`xmpp` 的 `ExtensionRuntime`、`cluster` 的
  `ClusterSecurityConfig` 與 `db` 的 `SmIpPolicy`；`platform::metrics` 讀 `db` 與 `services` 的計數器；
  `security::abuse` 使用 `db` 的 abuse repository 與 `services` 的訊息准入，`security::account_recovery` 使用
  `state` 與 `xmpp`。

### 5.7 S11 盤點：第二批層級搬移（`d5d18b0`）

S11 逐條檢查 5.6 剩下的 104 條引用指向什麼：被引用的若是型別定義或轉出路徑，而不是需要注入的行為，搬移定義或
改寫路徑就能消除，不需要新 port。這類共 33 條，分為 8 個 WP，由 codex 平行執行（減少數以依序整合時的基線重寫為準）：

| WP | 減少 | 內容 |
| --- | ---: | --- |
| WP-111 | 12 | `services` 與 `xmpp/protocol/sm_owner.rs` 經 `xmpp::outbound`、`cluster`、`db`、`state` 引用的型別其實定義在 workspace crate（`northstar_delivery_core`、`northstar_xml_builder`、`northstar_message_core`、`northstar_xep_0016`、`northstar_session_core`），改為直接引用 crate |
| WP-112 | 1 | `db/retention.rs` 實作的 retention 與訂閱清理 repository trait 由 `runtime` 移到 `services::maintenance_repositories` |
| WP-113 | 1 | `db/pie.rs` 寫入的 PIE 匯入紀錄由 `tools::pie` 移到 `db::pie::model` |
| WP-114 | 3 | `platform::config` 持有的 DANE 模式與 lab DNSSEC 錨點，連同兩者共用的公開 IP 判斷，由 `s2s` 移到 `security`（`dane`、`lab_dnssec`、`address_scope`） |
| WP-115 | 2 | XEP 擴充註冊表由 `xmpp` 移到 `platform::extensions` |
| WP-116 | 3 | `SmIpPolicy` 由 `services::sm` 移到 `platform::config`；PubSub、MIX、S2S 遞送佇列的 10 個計數器由 `db` 移到 `platform::delivery_counters`；指標登錄直接讀 `northstar_pubsub_application` 的 PubSub 准入計數 |
| WP-117 | 6 | 叢集匯流排簽章由 `cluster::security` 移到 `security::cluster_bus`；叢集金鑰紀錄與就緒探測身分由 `db`、`cluster` 移到 `security::cluster_keys` |
| WP-118 | 5 | 管理者 session 清理紀錄移到 `services::admin_session_cleanup_worker`；abuse guard 與 repository 交換的紀錄移到 `security::abuse::records`；叢集指標快照移到 `services::metrics_snapshot` |

S11 後剩 71 條，分布在 68 個檔案。S11 判斷它們都要先有 port 或窄化的 context；S12 逐條核對後，其中 20 條只需搬移
或一個委派既有方法的小 port（見 5.8）。S11 結束時的分布：

- 介面卡經組合層取得狀態（55）：`xmpp` 23、`api` 15、`cluster` 8、`s2s` 8、`bosh` 1 引用 `AppState` 與 `state` 中
  定義的窄化 context。
- 應用服務直接使用介面卡或組合層（12）：`xmpp` 7（對外佇列的 `OutboundItem`、`RouteSendError` 與 `xml_util` 的
  stanza 工具）、`cluster` 2（`ClusterMixRouteLookup`、`ClusterMucDeparture` 等叢集能力）、`state` 2（session 清理
  使用的 `AppState`、`MucOccupant` 與 standalone MUC 維護 context）、`s2s` 1（元件註冊表）。
- 平台層向上（4）：`security::abuse` 使用 `services` 的訊息准入見證，`security::abuse::key_management` 建立 `db` 的
  abuse persistence，`security::account_recovery` 使用 `state` 與 `xmpp`。

### 5.8 S12 盤點：第三批層級搬移（`366f507`）

S12 逐條核對 5.7 的 71 條引用。依賴上層、也只有上層在用的程式往上搬（WP-121、122、126）；只依賴下層、被下層使用的
程式往下搬（WP-123、127、128）；下層若只呼叫上層物件的一個方法，就由下層定義只含該方法的 port，上層實作時委派原有
方法，呼叫端不變（WP-124、125，WP-121、127 也各用一個）。這類共 20 條，分為 8 個 WP，由 codex 平行執行（減少數以
依序整合時的基線重寫為準）：

| WP | 減少 | 內容 |
| --- | ---: | --- |
| WP-121 | 2 | abuse guard 由 `security::abuse` 移到 `services::abuse`：平台層沒有使用者，guard 本身依賴訊息准入服務。guard 改收既有的 `AbusePersistence` port，PostgreSQL 實作由組合層建立 |
| WP-122 | 2 | 帳號刪除復原由 `security::account_recovery` 移到 `state::account_recovery`，它完全依賴 `AppState` 與 `AccountDeletionRecoveryContext` |
| WP-123 | 5 | XML 工具（含三個子模組與三個測試檔）、client stanza 驗證與 Jingle 驗證由 `xmpp` 移到 `services`；三者只依賴 `jid`、`platform`、`security`、`services` 與 workspace crate |
| WP-124 | 1 | `services::mix` 定義 `MixClusterRouteLookup` port，叢集介面卡實作時委派原有的 `lookup_nodes` |
| WP-125 | 1 | `ComponentRoute` 移到 `services::federation_outbox`，該模組新增 `ComponentWake` port，由 s2s 元件註冊表實作 |
| WP-126 | 1 | standalone MUC 占用維護 worker 由 `services` 移到 `state`，與它的 context 以及叢集版 worker 放在一起 |
| WP-127 | 6 | REST 的查詢、治理、保留、檢舉與 HTTP 入口 context，以及 10 個服務綁定別名，由 `state` 移到 `api::contexts`；查詢 context 經 `LocalPresenceDirectory` port 讀取本節點的 session 與 MUC 占用者，由 `state::api_query_presence` 實作；`FromRef` 實作留在 `state.rs` |
| WP-128 | 2 | 叢集監聽器的訊息政策與兩個命令結果 enum 由 `state` 移到 `cluster::listener_policy`；`privacy_allows_session` 改收 session 的三個值，不再收 `OnlineSession` |

S12 後剩 51 條，分布在 50 個檔案，平台層已沒有向上引用。S12 判斷它們都要先有 session／傳輸 port，或把 context 從
組合層拆出；S13 逐條核對後，其中 20 條只需把 context 的定義與建構分開，或一個委派既有方法的小 port（見 5.9）。
S12 結束時的分布：

- 介面卡經組合層取得狀態（47）：`xmpp` 23、`api` 9、`s2s` 8、`cluster` 6、`bosh` 1 引用 `AppState` 與 `state` 中
  需要 `AppState` 的 context（例如帳號管理的 `RegistrationAdminContext`、`SessionAdminContext`）。
- 應用服務直接使用介面卡或組合層（4）：`services::messaging` 與 `services::messaging::direct_workflow` 使用 `xmpp`
  對外佇列的 `OutboundItem`、`RouteEnqueue` 與 `RouteSendError`；`services::session_cleanup` 使用 `state` 的
  `AppState`、`MucOccupant`、`SuspendedMucEndpoint`，以及 `cluster` 的 `ClusterMucDeparture`、
  `ClusterSessionRouteRelease`。

### 5.9 S13 盤點：第四批層級搬移（`3f32a6d`）

S13 逐條核對 5.8 的 51 條引用。介面卡經 `state` 取得的不全是 `AppState` 本身，有一部分是定義在 `state` 的 context
或紀錄：這些 context 的欄位只有服務、政策與計數器，只因 `FromRef` 建構子讀 `AppState` 才放在組合層。做法是把定義移到
使用者所在的層，建構子與 `FromRef` 留在 `state`；context 若要呼叫組合層的物件，就由介面卡定義只含該方法的 port，
`state` 實作時委派原有方法。這類共 20 條，分為 6 個 WP，由 codex 平行執行（減少數以依序整合時的基線重寫為準）：

| WP | 減少 | 內容 |
| --- | ---: | --- |
| WP-131 | 2 | 12 個 REST 端點與上傳 context（登入、註冊、挑戰、登出、密碼變更、passkey、OMEMO 復原與輪詢、上傳讀寫刪）移到 `api::contexts`；`FromRef` 建構子集中到 `state::rest_endpoint_contexts`；OMEMO 輪詢的准入上限與上傳准入守衛隨 context 搬移 |
| WP-132 | 3 | `api::contexts::account_teardown` 定義 `AccountSessionTeardown`、`AccountGenerationTeardown` 兩個 port 與可複製的 handle；`state` 的兩個拆除流程實作時委派原有方法，程式本身不變 |
| WP-133 | 1 | readiness 與 metrics context 移到 `api::contexts`；MUC 占用數經 `OccupancyCount` port、SM 指標經 `SmRecoveryGauges` port 讀取，SM 探針與建構留在 `state::metrics_context` |
| WP-134 | 2 | `RegistrationAdminContext`、`SessionAdminContext` 移到 `api::contexts`，以 `Arc<dyn RegistrationCache>`、`Arc<dyn AdminSessionLookup>` 綁定 `services::account_admin` 既有的 port |
| WP-135 | 10 | `OnlineSession`、MUC 占用者、暫停中的 SM 端點等紀錄與只操作單一紀錄的方法移到 `xmpp::local_routes::{session, muc}`；即時路由表與其全部操作留在 `state`，以私有匯入使用 |
| WP-136 | 2 | `services::session_cleanup` 移到 `state::session_cleanup`：它以 `Arc<AppState>` 建構，使用十個組合層 context，只有 `state` 與 XMPP 協議 actor 使用 |

S13 後剩 31 條，分布在 31 個檔案。R9 的門禁只計算具名路徑：`api/route_composition.rs` 經 `api/mod.rs` 的匯入仍收
`Arc<AppState>`，這條依賴記在 `api/mod.rs`。剩下的都持有或傳遞組合根本身，要先有 session／傳輸 port，交給
[模組化執行計劃（25e6c3c 版）](https://github.com/takanashi-tetsuya/northstar/blob/25e6c3c9640f7458acb1abaf82dda537f566e8f7/docs/MODULARIZATION_EXECUTION_PLAN.md)（Phase D 的 session／傳輸 port、Phase E 的基礎設施 port 與
8.1 的 D1）；之後每減少一條，都由 R9 的基線 ratchet 記錄：

- 介面卡經組合層取得狀態（29）：`xmpp` 15（`xmpp/mod.rs`、協議 actor `protocol.rs` 與 13 個協議子模組，actor 持有
  `Arc<AppState>`）、`s2s` 8（元件、dialback、DNS、TLS、入站、出站與 SM）、`cluster` 4（`cluster.rs`、MUC outbox、
  復原重播與 worker）、`api` 1（`api/mod.rs` 的 listener 與路由組裝）、`bosh` 1。
- 應用服務直接使用介面卡（2）：`services::messaging` 與 `services::messaging::direct_workflow` 使用 `xmpp` 對外佇列的
  `OutboundItem`、`RouteEnqueue` 與 `RouteSendError`，這些型別另有 `crate::outbound::…` 路徑的使用者，要等對外佇列
  有 port 後一起處理。

### 5.10 S14 盤點：叢集介面卡解耦（`4d63ba7`）

S14 核對 5.9 中 `cluster` 的 4 條（`cluster.rs`、`cluster/muc_outbox.rs`、`cluster/recovery_replay.rs`、
`cluster/workers.rs`）。這幾個檔案不持有 `AppState` 做事：`cluster.rs` 與 `workers.rs` 只在 worker 啟動時以
`AppState` 建構 context，其餘是 context 型別定義在 `state`。這些 context 的邏輯呼叫 S13 留在 `state` 的即時路由表
操作（`session_entries_for_in`、`fence_local_session_in` 等），所以先把這些只接 `&DashMap`、不碰 `AppState` 的自由
函式移到介面卡層，再依 S13 的做法把 context 的定義與建構分開。WP-142、143 平行執行，WP-144 要用 WP-142 搬出的
型別，在兩者整合後才開始（減少數以依序整合時的基線重寫為準）：

| WP | 減少 | 內容 |
| --- | ---: | --- |
| WP-141 | 0 | `state/local_session.rs`、`local_muc.rs`、`suspended_muc.rs` 中只操作即時路由表的自由函式與快照紀錄移到 `xmpp::local_routes::{session_table, muc_table, suspended_muc}`；`AppState` 仍擁有路由表與全部方法 |
| WP-142 | 2 | `MucDeliveryContext` 移到 `xmpp::muc_delivery`，`ClusterMucDeliveryEndpoints`、`ClusterMucOutboxWorkerContext` 移到 `cluster`；`start_muc_outbox_delivery` 改收 worker registry 與建好的 context |
| WP-143 | 1 | 復原重播喚醒、直送 spool 喚醒、維護用的本地投影與 `ClusterMaintenanceContext` 移到 `cluster` |
| WP-144 | 1 | 監聽器的 dispatch、MIX caps、封鎖出席、SM MUC 拆除與故障監督 context 移到 `cluster`，`SmTeardownLocalEffects` 移到 `xmpp::local_routes::sm_teardown`；`ClusterListenerRuntime` 由 `state` 建構，`run_pubsub_listener` 改收 runtime |

S14 後剩 27 條，分布在 27 個檔案：介面卡經組合層取得狀態 25 條（`xmpp` 15、`s2s` 8、`api` 1、`bosh` 1），應用服務
直接使用 `xmpp` 對外佇列 2 條，都持有或傳遞組合根本身，依 5.9 交給模組化執行計劃。

### 5.11 S15 盤點：介面卡參數收窄（`5c16fed`）

S15 核對 5.10 剩下的 27 條，找出只向 `AppState` 讀幾個設定值或句柄、不持有組合根做事的檔案。`s2s` 的 8 條中，
`tls.rs`、`dns.rs` 只讀聯邦 TLS 素材、一個 OCSP 旗標、解析器、DNS 覆寫與兩個位址政策；`dialback.rs` 讀三個旗標，
另有一個向權威伺服器開連線的函式；`inbound/direct_route.rs` 是包住 `&AppState` 實作傳訊服務 port 的組合接線。
`xmpp` 的 15 條中只有 `protocol/mix_muc.rs` 屬於這一類。四個 WP 平行執行、依序整合：

| WP | 減少 | 內容 |
| --- | ---: | --- |
| WP-151 | 2 | TLS 函式改收 `&TlsContext`，`s2s_client_config` 另收 OCSP 旗標；DNS 函式改收 `s2s::dns` 定義、`state` 建構的 `FederationDnsContext`（`Copy`，解析器、覆寫與 TLS 素材以借用傳入）；`AppState::s2s_dns_override` 移為 context 的方法 |
| WP-152 | 1 | `features` 改收 `S2sFeaturePolicy`；`verify_remote` 逐位元組移到 `s2s/outbound/dialback_verify.rs`，由 `s2s::outbound` 轉出 |
| WP-153 | 1 | `S2sDirectRoutePort` 以 `git mv` 移到 `state/s2s_direct_route.rs`；`check-federated-route-boundaries` 改讀新路徑，並要求 `state.rs` 註冊該模組 |
| WP-154 | 1 | `maybe_link_local_mirror` 改收鏡像旗標、本地網域與 `&MixService<R>`，對 `MixRepository` 泛型，不點名 `db` 型別；架構門禁改為要求這個參數與其上的 `link_local_muc_mirror` 呼叫 |

S15 後剩 22 條，分布在 22 個檔案：介面卡經組合層取得狀態 20 條（`xmpp` 14、`s2s` 4、`api` 1、`bosh` 1），應用服務
直接使用 `xmpp` 對外佇列 2 條。`s2s` 剩下的 `components.rs`、`inbound.rs`、`outbound.rs`、`sm.rs` 以及 `xmpp` 的
協定處理器都持有或傳遞組合根本身，依 5.9 交給模組化執行計劃。

### 5.12 S16 盤點：原型刪除、crate 搬移與層級門禁（`f6d3517`）

刪除前逐項確認使用者：只被 `services/*` 使用的 crate、工具與資料刪除，仍有使用者的保留。

| 處置 | 項目 |
| --- | --- |
| 刪除 | `services/*`（15 個 crate）；`foundation-contracts`、`-service-runtime`、`-telemetry`、`-security`；`tools/data-split-migrator`、`tools/catalog-validator`；Buf 契約（`contracts/`、`buf*.yaml`、`tests/contracts`、`docs/contracts`）與其相容性腳本、CI 工作；Program 6 收斂稽核；服務、路由、XEP 擁有權、資料分類、保存期限與叢集目錄；`deploy/compose`、`deploy/kubernetes`；切換、workload identity 與語意慣例文件 |
| 保留 | `restore-verifier`、`db-bootstrap`、Kafka 政策產生器與 `catalog/topics.yaml`、`rpc-authorization.yaml`、`key-classes.yaml`、`deploy/spire`、`deploy/otel-collector`、`foundation-postgres`、`-db-test`、`-eventing`、`-eventing-postgres`、`-kms`、`architecture-validator`（移除路由目錄與執行期圖） |
| 標為 superseded | ADR 0002–0007 |

crate 的去處：`northstar-xmpp-types`、`-xml-builder`、`-xml-framing`、`-xep-core` 與 24 個 `northstar-xep-*` 進
`crates/kernel`；`northstar-web-surface` 與 5 個 `foundation-*` 進 `crates/platform`；其餘 21 個依目標架構 4.2 的上下文進
`crates/contexts/<context>`；`northstar-test-harness` 進 `tools/`。搬移腳本依固定的對應表 `git mv`，再改寫 manifest 的
`path`、workspace members、`fuzz/Cargo.toml` 與現行文件、腳本中的 `crates/<name>` 一律改為新路徑；有日期的紀錄、
固定提交的連結與 Stage 4 凍結腳本不改。以 `crates/` 目錄列舉或組路徑的三個門禁（文件一致性、parser fuzz 覆蓋、
XEP 外掛）改由 `scripts/lib/workspace-members.mjs` 讀 workspace members。

Stage 4 純測試 lane 綁定 22 個檔案，它們只在隔離目錄執行、描述的是證據當時的原始碼，維持不變，例外有二：
`src/bosh/response_owner.rs` 改由 `scripts/fixtures/stage4-profile-binding-v1/historical` 的凍結副本提供；
`scripts/test-experiment-contract.py` 另在一般 CI 讀現行樹的 abuse-policy 模型計算來源雜湊，因此路徑跟著 crate 改，
public100 lane 重新綁定它的大小與雜湊。`src/` 的釘選解除後，`response_owner.rs` 由 2,884 行降到 814 行而離開超標清單，
`stage4_replay.rs` 由 7,270 行降到 4,521 行（內嵌測試移到子檔）。

層級門禁上線時現有依賴圖沒有違規：S1–S15 已把 crate 之間的方向整理好，S16 只把它固定下來。

建置時間基準（`f6d3517`，16 核、rustc 1.97.1，獨立 target 目錄、debug、`--workspace --all-targets`）：

| 量測 | 時間 |
| --- | --- |
| 乾淨建置 | 203.7 秒 |
| 改動根 crate（`src/main.rs`）後重建 | 25.4 秒 |
| 改動 `northstar-xmpp-types` 後重建 | 35.5 秒 |
| 無變更 | 1.1 秒 |

根 crate 單一編譯單元的時間（`--timings`）：測試版 binary 151.8 秒、正式 binary 87.7 秒，兩者都在第 51.9 秒（依賴編完）才開始，是乾淨建置的關鍵路徑。之後每個階段以同樣方式量測並比較。

### 5.13 S17 盤點：平台橫切移為 crate（`a0ebe279`）

| 原位置 | 去處 | 層 |
| --- | --- | --- |
| `src/jid.rs`、`src/auth.rs`（只轉出型別） | 刪除，呼叫端直接引用 `northstar_xmpp_types::jid`、`northstar_auth_core` | — |
| `src/platform/workers.rs`、`connection_actors.rs` | `northstar-runtime` | platform |
| `src/platform/{logging,metrics,delivery_counters}.rs`；`northstar-pubsub-application` 的准入計量 | `northstar-telemetry` | platform |
| `src/security/*`、`src/platform/config/secret_files.rs` | `northstar-security` | platform |
| `src/platform/extensions.rs` | `northstar-xep-catalog` | kernel |
| `src/platform/jid_text.rs` | `northstar_xmpp_types::jid_text`（JID 切分）、`northstar_xml_builder::escape`（XML 跳脫） | kernel |
| `src/platform/error.rs` | `crates/edges/northstar-http/src/error.rs` | 根 crate（介面卡） |
| `src/platform/config.rs` 與 `config/` | `northstar-config` | platform |

搬移由腳本完成：`git mv`、`pub(crate)` 改為 `pub`、把 `crate::<舊路徑>` 改寫為新 crate 的路徑（`use crate::{...}`
群組中搬走的項目拆成自己的 `use`），基底變了就在新基底上重跑腳本，而不是解衝突。依層級規則需要調整的有三處：
PubSub 准入計量原本在上下文 crate、由指標登錄讀取，platform 不能依賴上下文，因此計量移到 `northstar-telemetry`、由
PubSub 更新（WP-172）；設定比對秘密改用 `subtle::ConstantTimeEq`，SCRAM 迭代次數的上下限成為設定常數，由驗證服務的
測試確認與 auth core 一致（WP-175）；根 crate 測試使用的建構子與探測改放在 `test-support` feature 後面，只由根 crate
的 dev-dependencies 開啟，執行期 binary 不含它們（WP-172、173）。

讀原始碼的門禁跟著路徑改：執行期實驗可以指名 workspace 套件（`cargo test --locked -p <套件> <選擇器>`，WP-172）；
`readProductionModule` 把 crate 根 `lib.rs` 當作 `mod.rs`，子模組是同目錄的檔案，同目錄的 `main.rs` 與 `bin/` 是另一個
crate 根而略過（WP-176）；R9 的層級清單刪除平台層與 facade 層，基線維持 22 條。

根 crate 由 834 檔 396,498 行降到 797 檔 381,964 行；五個新 crate 共 14,716 行（config 4,447、security 5,759、
runtime 2,203、telemetry 1,862、xep-catalog 445）。`src/storage`（物件儲存、S3、備份、遷移）只有上傳使用，屬於
upload 上下文的介面卡，S19 隨上傳一起移出；目標架構因此不再列 `northstar-object-store`。

建置時間（`a0ebe279`，量法同 5.12）。這次量測時機器同時執行其他工作（負載約 6），因此在同樣條件下重測了 S16，
兩個階段以同一次重測比較：

| 量測 | S16（5.12，閒置） | S16（同負載重測） | S17 |
| --- | --- | --- | --- |
| 乾淨建置 | 203.7 秒 | 240.7 秒 | 243.6 秒 |
| 改動根 crate（`src/main.rs`）後重建 | 25.4 秒 | 43.8 秒 | 34.8 秒 |
| 改動 `northstar-xmpp-types` 後重建 | 35.5 秒 | 37.3 秒 | 44.6 秒 |
| 無變更 | 1.1 秒 | 0.6 秒 | 2.0 秒 |

同負載下乾淨建置持平；改動根 crate 後的重建由 43.8 秒降到 34.8 秒，平台程式碼不再隨根 crate 重新編譯；改動
`northstar-xmpp-types` 後的重建由 37.3 秒增為 44.6 秒，新的平台 crate 也依賴它而要重新編譯。負載下的單次量測有誤差，
之後的階段在機器閒置時量測。

### 5.14 S18 盤點：會話核心介面（`7fc57a4`）

| 項目 | 位置 | 說明 |
| --- | --- | --- |
| IQ 路由表 | `crates/edges/northstar-stream`（457 行） | `IqRoute`、`IqRouter`、`IqHandler`；處理器對會話與回應型別泛型，型別留在根 crate 直到會話搬入 |
| 路由註冊 | `src/xmpp/protocol/dispatch/iq_routes.rs` | 48 條路由；閘門 `Always`、`RouteEnabled`、`RouteEnabledOrUnavailable`、`HttpUpload` |
| 分派 | `ProtocolSession::iq`（`src/xmpp/protocol/dispatch.rs`） | 查表後依 `Admission` 處理；原本的 match 刪除 |
| 遠端路由 port | session 應用層的 `RemoteRoutePort`；`src/state/remote_route.rs` 由 `AppState` 實作 | XEP-0334 no-store 訊息改經 port 送往遠端網域 |

與目標架構 S18 列的差異：只有 IQ 依鍵分派，因此本階段只建立 IQ 路由表；訊息、出席與串流層 nonza 在 `handle` 中
依元素名稱各有一個入口，屬於串流狀態邏輯，是否需要 `StanzaHandler` 留到 S30 拆解 `ProtocolSession` 時決定。
`SessionContext` 不做成單一 trait：各上下文把處理器搬進自己的 `-xmpp` crate 時，定義該處理器需要的會話能力
（已驗證的使用者、網域、服務），由 `ProtocolSession` 實作，與 S15 收窄介面卡參數的做法相同。路由的處理器目前是
`ProtocolSession` 的函式，註冊在靜態路由表中；處理器搬出時只換註冊的函式，路由表不必改。

`src/xmpp/protocol` 中仍有 4 處引用 `crate::bosh`，都在 `#[cfg(test)]` 的 saved-case 夾具
（`messaging/saved_case*`、`sm_owner/tests.rs`）；依 4.6，它們隨測試支援 crate 移出，不屬於協定處理器的依賴。

根 crate 由 797 檔 381,964 行變為 799 檔 382,566 行：match 分支改寫為具名的處理器函式，並新增路由註冊與 port 實作。
S17 推上 dev 後 CI 的模糊測試編譯失敗：`rest_extractors` 以 `#[path]` 讀 `crates/edges/northstar-http/src/extract.rs`，它的 `AppError` 替身
模組仍叫 `platform`；本地驗證沒有編譯模糊測試。WP-179 修正替身並刪除 WP-171 留下的未使用匯入，驗證腳本也加入
`cargo check --manifest-path fuzz/Cargo.toml --bins`。刪掉的匯入卻是 `check-parser-fuzz-coverage` 要求的：被納入的
驗證器原本以 `crate::jid` 引用 JID crate，門禁因此要求模糊測試匯入它；WP-171 後驗證器以完整路徑引用，匯入成為未使用。
WP-179 只跑了模糊測試編譯、沒有重跑門禁，dev 的 CI 仍失敗；WP-186 讓 crate 需求可以指定由被納入的正式模組引用。

### 5.15 S19 盤點：upload 上下文（`aef5f0cc`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/upload*`：槽服務、維護 port、安全閘門 | `northstar_upload_application::{service, maintenance, safety}` | application |
| `src/storage.rs` 與子模組：本機與 S3 儲存、I/O 准入守衛、物件完整性、離線物件備份 | `northstar-upload-storage` | adapter（`-storage`） |
| 儲存 port：`UploadStore`、暫存與已存物件、完整性錯誤、`GuardedUploadStore` | `northstar_upload_application::store` | application |
| `runtime/upload_worker.rs` | `northstar_upload_application::worker` | application |
| `db/mod.rs` 的 migration 集合；`db/api_pages.rs` 的交易時鐘 | `northstar-postgres` 的 `MIGRATOR` 與 `database_cursor_clock_in_tx`（根 crate 轉出為 `db::MIGRATOR`） | platform |
| `db/upload.rs` 與子模組、`db/upload_maintenance.rs`、`db/upload_migration.rs` | `northstar-upload-postgres`，`maintenance`、`migration` 模組 | adapter |
| 死信型別（`services/api_queries.rs`）與查詢（`db/upload_admin.rs`） | `northstar_upload_application::admin`、`northstar_upload_postgres::admin` | application、adapter |
| `services/xml_util.rs` 的 IQ 回應與 stanza 錯誤 | `northstar_xml_builder::stanza`（`xml_util` 轉出） | kernel |
| `xmpp/protocol/upload.rs` 的 XEP-0363 槽處理 | `northstar-upload-xmpp`：`UploadSlotSession` 與 `http_upload_slot` | adapter |
| `AppState` 的 8 個上傳欄位與 `AppState::new` 中的上傳啟動區塊 | `src/state/upload_module.rs` 的 `UploadModule` | 組合根 |

上傳的四個 crate 共 13,084 行（application 4,318、storage 3,246、postgres 5,313、xmpp 207）。`northstar-upload-xmpp` 只依賴 upload application、kernel 與
`anyhow`、`roxmltree`、`tracing`、`uuid`，不依賴 `-postgres`、`-storage` 與根 crate，由 crate 圖門禁保證。
`UploadSlotSession` 是 S18 決定的第一個會話能力 trait：處理器需要的已驗證使用者、上傳服務網域與公開 URL、槽限制、
儲存後端與槽保留，由 `ProtocolSession` 實作並委派。

根 crate 中仍與上傳有關的程式碼與去處：

- HTTP 端點（`api/upload.rs`、`api/upload_admin.rs`、`api/contexts/upload_*`）：依 4.3 由 `northstar-http` 提供，
  S30 移出。端點使用的應用層型別隨上下文移動（死信型別，WP-199）。
- 管理員重試死信（`services/upload_admin.rs`、`db/upload_admin_repository.rs`）：在同一交易中使用 operations 的
  管理命令冪等儲存與上傳的重試查詢，依 4.5 屬於 `northstar-workflows`，隨 S25 移出。
- 讀寫其他上下文的 PostgreSQL 測試：`db/upload_account_tests.rs`（帳號刪除、PIE 匯入、API session）與
  `db/upload_admin_tests.rs`（冪等重播、API session、授權）。`northstar-upload-postgres` 以 `test-support` feature
  提供它們需要的容量常數與原始碼；依 4.6，它們隨組合根移到 `northstar-server/tests`。
- `ProtocolSession` 對 `UploadSlotSession` 的實作：S30 拆解 `ProtocolSession` 時處理。
- `state/upload_module.rs` 與 `main.rs` 的離線遷移命令分派：組合根與二進位檔的子命令（4.4）。遷移驅動位於 `crates/contexts/upload/northstar-upload-storage/src/storage_migration.rs`，journal port 與 manifest 位於 `crates/contexts/upload/northstar-upload-application/src/storage_migration.rs`。

與目標架構 S19–S28 列的差異：該列要求把 `api` 的程式碼也移入上下文 crate，但 4.3 把 REST、管理 API 與上傳端點
放在 `northstar-http`。端點共用 `AppError`、抽取器、API session 驗證與冪等框架，後兩者屬於 auth 與 operations；
介面卡不能依賴其他上下文的 application，逐上下文的 `-http` crate 因此要先有不屬於任何上下文的 HTTP 驗證 port。
本階段依 4.3：端點留到 S30，S19–S28 列改為只移 `services`、`db`、`xmpp/protocol`。「`AppState` 不再持有它的
服務」改為由組合根建構上下文模組、`AppState` 只持有該模組（4.4）。

根 crate 由 799 檔 382,566 行變為 776 檔 369,707 行。

### 5.16 S20 盤點：archive 上下文（`1d5bdf16`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/xml_util/stanza_rewrite.rs` 的根元素改寫 | `northstar_xml_builder::rewrite`（`xml_util` 轉出） | kernel |
| `add_stanza_id`、`strip_stanza_ids_by_domain` | `northstar_xep_0359::annotate`（`xml_util` 轉出） | kernel |
| `mam_extended_form` | 逐位元組相同的 `northstar_xep_0313::build_extended_form` | kernel |
| `services/mam.rs` 的 `MamService` | `northstar_archive_application::service` | application |
| `db/archive.rs` 的個人封存邊界、偏好與封存判斷；`db/archive/mam_query.rs` | `northstar-archive-postgres` | adapter |
| `xmpp/protocol/mam.rs` 的 XEP-0313 解析與處理 | `northstar-archive-xmpp`：`MamSession`、`MamReply` 與五個處理函式 | adapter |

archive 的四個 crate 共 2,887 行（core 817、application 647、postgres 710、xmpp 713）。`northstar-archive-xmpp` 只依賴 archive application、kernel 與
`anyhow`、`chrono`、`roxmltree`、`uuid`，不依賴 `-postgres` 與根 crate。`MamSession` 是第二個會話能力 trait：
處理器需要的帳號、完整 JID、網域、已加入的房間與 MAM 服務由 `ProtocolSession` 提供，MAM 服務以不透明的
repository 型別（`impl MamQueryRepository + MamPreferencesWriter`）回傳，協定層不命名 PostgreSQL repository；房間訊息的呈現（occupant id
與真實 JID 揭露）屬於 room 上下文，經 `MamSession::mam_room_stanza` 由根 crate 提供。`AppState` 的 archive 欄位
只有 `mam_service`，它本身就是組合根建構的上下文模組，不另設模組型別。

根 crate 中仍與 archive 有關的程式碼與去處：

- `db/archive/mam_room.rs`（房間 MAM 授權）與 `db/archive/mix_archive.rs`（MIX 反射封存，由 MIX outbox 觀察提交
  錯誤）：S26 移走了授權與房間鎖，其餘部分 S27 進入 `northstar-workflows`，見 5.23。
- `db/archive/offline.rs` 與 `db/archive/personal_history.rs`：離線佇列與個人歷史准入屬於 message，S27 已移出，見 5.23。
- `db/mam.rs` 的 `PostgresMamRepository`：在同一 PostgreSQL 交易中讀寫封存、房間政策與 S2S outbox，依 4.5 屬於
  `northstar-workflows`，S27 已移動，見 5.23。
- `db/retention.rs` 與 `runtime/retention.rs`：保存期限清理跨封存、離線、房間、帳號與法律保留，屬於 operations
  （4.2 已改），隨 S25 移出。
- `services/xml_util` 中的 occupant id 與房間 MAM 呈現屬於 room，XEP-0153 頭像更新（`avatar_update.rs`）屬於
  pubsub，隨各上下文移出。
- `ProtocolSession` 對 `MamSession` 的實作：S30 拆解 `ProtocolSession` 時處理。

根 crate 由 776 檔 369,707 行變為 774 檔 367,951 行。

### 5.17 S21 盤點：pubsub 上下文（`f85fe7eb`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/durable_outbox` | `northstar_runtime::durable_outbox` | platform |
| `valid_language_tag`、`contains_unsafe_bidi_controls` | `northstar_xmpp_types::text` | kernel |
| `services/{pubsub,profile,private_storage}` | `northstar-pubsub-application` 的 `service`、`profile`、`private_storage` | application |
| `db/{pubsub,pubsub_outbox,pep,vcard,private}` 與 PubSub outbox 的渲染實作 | `northstar-pubsub-postgres` | adapter |
| `xmpp/protocol/pep/payload_validation.rs` | `northstar_pubsub_xmpp::payload` | adapter |
| `xmpp/protocol/pubsub/`、`xmpp/mam_pubsub_parsing.rs` | `northstar_pubsub_xmpp::pubsub`：`PubSubHost`、`PubSubReply` 與處理函式 | adapter |
| `xmpp/protocol/private.rs` | `northstar_pubsub_xmpp::private_xml`：`PrivateXmlSession` | adapter |
| `xmpp/protocol/vcard.rs`、個人檔案項目事件 | `northstar_pubsub_xmpp::{vcard,events}`：`VCardSession` | adapter |
| `xmpp/protocol/pep/` | `northstar_pubsub_xmpp::pep`：`PepSession`、`PepAudienceRouting`、`PepLastItemDelivery` | adapter |
| `AppState` 的三個服務欄位 | `state/pubsub_module.rs` 的 `PubSubModule` | 組合根 |

pubsub 的四個 crate 共 24,612 行（core 1,437、application 5,744、postgres 8,611、xmpp 8,820）。`northstar-pubsub-xmpp` 可依賴 pubsub 的 application、
各上下文的 core、kernel、platform 與 `northstar-stream`，不依賴 `-postgres`、其他上下文的 application 與根 crate。處理器是對窄 trait 泛型的自由函式：會話層的
`PepSession`、`VCardSession`、`PrivateXmlSession` 由 `ProtocolSession` 實作；主機層的 `PubSubHost`、
`PepAudienceRouting` 由 `AppState` 實作；`PepLastItemDelivery` 由 `northstar_pubsub_xmpp::pep_last_items::PepLastItemsContext` 實作。trait 方法回傳
`&Service<impl Ports>`，`PubSubRepositories` 把 16 個 PubSub 與 PEP port 集中成一個界限。
`PepLastItemDelivery` 以關聯型別 `CapsEpoch` 帶入 caps 世代；具體 context 使用 `northstar_session_core::LocalCapsEpoch`，
CAPS 索引所在的 `northstar-protocol-runtime` 則經根 crate 的 `PepLastItemsPorts` 介面卡存取。
根 crate 的同名函式保留 `&AppState` 簽章，只委派給 crate，所以 S2S、discovery 與組合程式碼的呼叫點不變。

根 crate 中仍與 pubsub 有關的程式碼與去處：

- `db/pubsub_repository.rs` 的 `PostgresPubSubRepository`、`db/profile.rs` 與 `db/pep_roster.rs`：在 pubsub 交易
  中讀取名冊與隱私資料表（`db/profile.rs` 還用 `db::roster::blocked_jid_matches`），依 4.5 屬於
  `northstar-workflows`。`db::pubsub_integration_tests` 與 `db/pubsub_repository/service_tests.rs` 驗證根 crate
  綁定的服務，隨它們移動。
- `xmpp/protocol/caps.rs`：實體能力與叢集、S2S、`AppState`、MIX 緊密耦合，驅動會話路由，屬於 session（4.2 已改）。
  它建立在 `ProtocolSession` 上，S29 沒有移出，隨 S30 處理，見 5.25。
- `xmpp/capabilities.rs`：多個上下文共用的窄遙測，隨各使用者移出，不屬於 pubsub（4.2 已改）。
- `crates/contexts/pubsub/northstar-pubsub-xmpp/src/pep_last_items.rs`：CAPS 觸發的 PEP send-last 讀取、世代檢查與投遞；
  `state/pep_last_items.rs` 只保留建構與 CAPS、隱私、叢集及聯邦路由的介面卡。
- `crates/contexts/pubsub/northstar-pubsub-xmpp/src/notification_delivery.rs`：持久 PubSub 通知的封鎖、隱私、show 值及本機、叢集、聯邦投遞；
  `state/pubsub_notification_delivery.rs` 只保留建構與 `PubSubRootRoutes` 委派，並共用 `state/pep_last_items.rs` 的介面卡。
- `state/{pubsub_digest_worker,pubsub_event_outbox_worker,caps_effect_dispatch}`
  與根 `pubsub.rs` 的投遞函式：經叢集與聯邦路由投遞，持有 `AppState`，S29 後仍在根 crate，隨 S30、S31 移出，見 5.25。
- 根 `xmpp/protocol/{pubsub,pep,private,vcard}.rs` 的 `ProtocolSession` 入口與 trait 實作：S30 拆解
  `ProtocolSession` 時處理。
- `services/xml_util/avatar_update.rs`（XEP-0153）：出席路徑也使用，S22 移入 `northstar_roster_xmpp::presence`。

根 crate 由 774 檔 367,951 行變為 745 檔 347,496 行。

### 5.18 S22 盤點：roster 上下文（`99a0485a`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `stanza_error`、`blocked_stanza_error`、`reflected_stanza_error`、`child_text` | `northstar_xml_builder::stanza` | kernel |
| `services/{blocking,privacy,presence,s2s_roster_authorization,roster}` | `northstar-roster-application` 的同名模組與 `service` | application |
| `db/roster/`、`db/privacy`、`db/s2s_roster_authorization_repository` | `northstar-roster-postgres` | adapter |
| `xmpp/protocol/blocking.rs` | `northstar_roster_xmpp::blocking`：`BlockingSession` | adapter |
| `xmpp/protocol/privacy.rs` | `northstar_roster_xmpp::privacy`：`PrivacySession` | adapter |
| `xmpp/protocol/roster.rs` 的處理、解析與渲染 | `northstar_roster_xmpp::roster`：`RosterSession`、`RosterGetOutcome` | adapter |
| `xmpp/protocol/presence/` 與 `services/xml_util/avatar_update.rs` | `northstar_roster_xmpp::presence`：`PresenceSession`、`PresenceGate` | adapter |
| `AppState` 的五個服務欄位 | `state/roster_module.rs` 的 `RosterModule` | 組合根 |

roster 的五個 crate 共 8,262 行（roster-core 273、presence-core 102、roster-application 1,722、roster-postgres 3,223、roster-xmpp 2,942）。`northstar-roster-xmpp` 只依賴 roster 的 core 與 application、
kernel 與通用函式庫，不依賴 `-postgres`、其他上下文與根 crate。四個處理模組都是對會話 trait 泛型的自由函式，
`PresenceSession` 以 `BlockingSession + PrivacySession + RosterSession` 為父 trait，不重複宣告能力；這些 trait 都由
`ProtocolSession` 實作。名冊取得要在回覆送達傳輸層之後才開始同步，只有會話做得到，所以回傳 `RosterGetOutcome`，
由根 crate 延遲執行。

`northstar-roster-postgres` 不能依賴其他上下文。名冊交易中有三步碰到別人的資料表：取消失去存取權的 PEP 訂閱、
寫入 S2S outbox、讀取 MIX 參與者。`RosterTransactionEffects` 把它們定義成接受開啟中交易的 port，放在介面卡內，
因為它要命名 sqlx。每個會走到這三步的函式都接收 `effects`，呼叫位置不變，所以鎖順序與原子性不變。
`S2sOutboxPolicy` 與 `normalize_username` 由 `northstar-roster-application` re-export 給介面卡。

根 crate 中仍與 roster 有關的程式碼與去處：

- `db/roster.rs` 的 `RootRosterEffects`：上述三步的實作，依 4.5 屬於 `northstar-workflows`。`db/roster.rs` 其餘是
  舊簽章的轉接函式，隨呼叫者（`db/users.rs`、MIX）移出。
- `db/presence_repository.rs`：`PresenceRepository` 同時呼叫 auth、pubsub 的 vCard、operations 的服務訊息與 session
  的叢集權威，屬於組合，隨這些上下文移動時拆開。
- `db/privacy.rs` 的 `privacy_denies_for_sm_session`：讀 session 的資料表，雲端 WP-425 已移入 `northstar-workflows`。
- 根 `xmpp/protocol/{blocking,privacy,roster,presence}.rs`：`ProtocolSession` 入口與 trait 實作。線上會話分送
  （`OnlineSession` 的 `sender`、`available`、`directed_presence`）與目前可用性重播依賴 session，`OnlineSession` S29 已進入 `northstar_stream::local_routes`，見 5.25；
  入口隨 S30 拆解 `ProtocolSession` 處理。
- `ProtocolSession::presence` 的 MIX、PubSub、MUC 分派與 MIX 閘門下的可用性轉換：跨上下文組合與會話狀態，隨 S29、
  S30 處理。
- `db::presence_service_tests`、`db::privacy_service_tests`、`db::privacy::tests`、`db::roster::blocking_match_tests`：
  驗證根 crate 綁定的服務或經根 crate 的轉接函式，隨它們移動。

根 crate 由 745 檔 347,496 行變為 738 檔 341,186 行。

### 5.19 S23 盤點：abuse 上下文（`9000962e`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/abuse.rs` 的 `PowIntent`、`MessageAdmissionRequest`、`MessageDedupe*`、`ContentIdentityAuthenticator*` | 併入 `northstar-abuse-policy` 的同名型別 | core |
| `services/message_admission/witness.rs` 對 guard 與介面卡暴露的提交觀察 | `northstar_abuse_policy::admission_execution::AdmissionCommitObserver` | core |
| `services/abuse.rs` 與 `services/abuse/` | `northstar_abuse_application::guard` | application |
| `services/login_abuse.rs`、`services/challenge_issuance.rs` | `northstar_abuse_application::{login,challenge}` | application |
| `db/abuse_*`、`db/challenge_*`、`db/login_abuse_repository`、`db/message_admission_repository` | `northstar-abuse-postgres` 的 `actor_state`、`challenge`、`challenge_cleanup`、`challenge_issuance`、`keys`、`login`、`message_admission`、`persistence`、`transaction`、`verification` | adapter |
| `commit_observed` | `northstar_abuse_postgres::commit` | adapter |
| `AppState` 的五個欄位 | `state/abuse_module.rs` 的 `AbuseModule` | 組合根 |

abuse 的三個 crate 共 10,128 行（abuse-policy 4,611、abuse-application 3,676、abuse-postgres 1,841）。abuse 沒有 `-xmpp` crate：`misc.rs` 與 `ibr.rs` 中的 PoW 節處理屬於
註冊，隨 S24 auth 移動。

根 crate 原本有一份與 policy 欄位相同的合約型別，錯誤文字與可失敗性略有差異。其他上下文的 application 只能依賴
abuse 的 core，所以 WP-250 先把型別併入 policy，並採用根 crate 的行為：`IntentError` 的文字會經 `AppError` 到達 HTTP
回應。`ContentIdentityPurpose` 也只留 policy 一份，它現在是公開型別，防止別處選擇用途的門禁因此擴大掃描
`crates/contexts`。

`AdmissionWitness` 的 `Retained` 變體持有訊息上下文的 `DirectLifecycle`，不能移進 abuse。guard 與介面卡只看
`AdmissionCommitObserver`，由根 crate 實作；trait 放在 core，因為訊息上下文只能依賴 abuse 的 core。

`northstar-abuse-postgres` 有兩步碰到別人的資料表，由 `AbuseEffects` 交給根 crate 的 `RootAbuseEffects`：

- 金鑰退役時計算仍引用舊金鑰的離線准入、個人訊息、撤回與 MIX 業務資料列。這一步原本和 abuse 自己的計數是同一條
  語句，現在是同一個部署諮詢鎖交易內的第二條語句。這個檢查的安全性來自諮詢鎖與失敗即拒絕，兩條語句不改變結論。
- 清理過期的離線准入。它仍是清理的最後一步，而且每條語句本來就各自提交。

根 crate 中仍與 abuse 有關的程式碼與去處：

- `db/users.rs`、`db/users/{authentication,registration}.rs`、`db/account_repository.rs`、
  `db/http_login_repository.rs`、`db/password_change_repository.rs`、`db/report_repository.rs` 在自己的交易中呼叫
  `northstar_abuse_postgres::transaction`。根 crate 可以依賴介面卡，但 `auth-postgres` 不行：S24 要把這些呼叫改成
  port 或移入 `northstar-workflows`，否則證明消耗與帳號變更無法留在同一交易。
- `db/abuse_effects.rs` 的 `RootAbuseEffects`：依 4.5 屬於 `northstar-workflows`。
- `MessageAdmissionRepository` 與 `db/message_admission_port.rs`：訊息上下文的 port，S27 已移動，見 5.23。
- `db::abuse_guard_tests`、`db::abuse_keys_tests`：需要根 crate 的 fixture 或其他上下文的資料表，隨它們移動。
  `persistent_guard` 因為要提供 `RootAbuseEffects` 而留在 `db/abuse_effects.rs`。

根 crate 由 738 檔 341,186 行變為 725 檔 335,699 行。

### 5.20 S24 盤點：auth 上下文（`2a2ebac6`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/api_mutations.rs`、`valid_administrative_text` | `northstar-operations-core` | core |
| `ApiPrincipal`、`ApiReadAuthority` | `northstar_auth_core` | core |
| 憑證提交收據與 FAST 提交值 | `northstar_auth_core` | core |
| 綁定與續接的結束值 | `northstar-session-core` | core |
| `services/authentication.rs`、`services/authentication/publication.rs` | `northstar_auth_application::authentication` | application |
| `services/{account,account_admin,account_revocation_consumer,account_teardown,http_login,invitation_admin,passkeys,password_change}.rs` | `northstar_auth_application` 的同名模組 | application |
| `db/users.rs` 中只碰自有資料表的項目、`db/users/{api_sessions,authentication,registration}.rs` | `northstar_auth_postgres::users` | adapter |
| `db/account_revocations.rs`、`db/account_revocation_repository.rs`、`db/account_teardown_repository.rs` | `northstar-auth-postgres` 的同名模組 | adapter |
| `db/fast.rs`、`db/authentication.rs`、`db/passkeys.rs` | `northstar_auth_postgres::{fast,authentication,passkeys}` | adapter |
| `xmpp/protocol/sasl2.rs`、`sasl2/{authentication,parsing}.rs`、`legacy_auth.rs` 的請求型別、解析與線路格式 | `northstar_auth_xmpp::sasl2` | adapter |
| `xmpp/protocol/ibr.rs` 的提交值、解析與線路格式 | `northstar_auth_xmpp::ibr` | adapter |
| `services/xml_util.rs` 的 `strict_xdata_submit` | `northstar_xml_builder::xdata` | kernel |
| `AppState` 的九個服務欄位 | `state/auth_module.rs` 的 `AuthModule` | 組合根 |

auth 的四個 crate 共 12,477 行（auth-core 2,182、auth-application 5,188、auth-postgres 4,020、auth-xmpp 1,087）。

`northstar-auth-postgres` 的 `PostgresAuthenticationRepository<E>` 有三步碰到別人的資料表，由 `AuthenticationEffects` 在
同一交易內交給根 crate 的 `RootAuthenticationEffects`：發布登入 epoch（同一條語句讀部署會話宣告）、把連線移到存活會話
資料列、讀帳號的封存邊界。根 crate 以型別別名固定 `E`，所以呼叫端與測試只多一個建構參數。

`FAST` 與憑證 repository 必須同一個 WP 搬移：兩邊值之間的 `From` 實作在孤兒規則下只能跟著其中一邊走。

新決定：

- `strict_xdata_submit` 進入 kernel，因為它不含伺服器知識，帳號命令與註冊都要用。變成公開 API 後不能再回傳
  `Result<_, ()>`，它和 `parse_response` 改回傳具名的 `InvalidForm`；呼叫端都只判斷失敗，行為不變。
- `PowProof` 屬於 abuse 的 core，介面卡不能直接引用，由 `northstar_auth_application::account` 轉出。
- 被抽出的 handler 上下文的服務不是根 crate 的型別，所以 `FromRef<Arc<AppState>>` 不能直接實作。根 crate 用
  `api::contexts::ServiceContext<S>` 包住服務。
- 測試留在根 crate 的條件和 S23 相同：需要根 crate 的 fixture 或別的上下文的資料表。`db::authentication_tests`、
  `db::fast_tests`、`db::passkeys_tests`、`db::account_revocations_tests` 都是這種情況；純測試隨程式碼移動。

根 crate 中仍與 auth 有關的程式碼與去處：

- `db/account_repository.rs`、`db/http_login_repository.rs`、`db/password_change_repository.rs`、
  `db/account_admin_repository.rs`，以及 `db/users.rs` 的 `delete_user_with_roster*`、`set_user_status*`、
  `end_user_sessions`、`replace_admins`、`change_password_guarded_v2`、`create_user_with_invitation_guarded_in_tx_*`：
  它們和 abuse、冪等命令或別的上下文的資料表共用同一交易，依 4.5 進入 `northstar-workflows`。
- `db/authentication_effects.rs` 與 `publish_user_agent_login_epoch_in_transaction`：同樣屬於 `northstar-workflows`。
- `counts_in_tx`、`operational_counts_in_tx`：運維計數，隨 S25 移動。
- `sasl2.rs`、`legacy_auth.rs`、`ibr.rs` 的 `impl ProtocolSession` 流程與 `xmpp/auth_publication`：依 4.3 屬於
  `northstar-stream` 的認證流程控制，隨 S29/S30 移動。串流開頭的解析（`sasl2/parsing.rs`）同樣留到那時。
- `session_identity`、`jid_identity`：依賴會話與別的上下文，隨 `northstar-workflows` 決定。

WP-255a 是 S23 推上 dev 後才補的：WP-253 改了 Stage 4 綁定的 `scripts/test-experiment-contract.py`，但沒有更新
`_SOURCE_BINDINGS` 的大小與雜湊，本機驗證沒有這條檢查，所以只在 CI 的 Web static 工作失敗。本機的門禁比對與完整驗證
現在都會檢查這些綁定。

根 crate 由 725 檔 335,699 行變為 705 檔 325,446 行。

### 5.21 S25 盤點：operations 上下文與 `northstar-workflows`（`1a7cf9d4`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `northstar-upload-application` 的 `admin.rs` | `northstar-upload-core` | core |
| 濫用金鑰身分 | `northstar-abuse-policy` | core |
| `ServiceMessageDeliveryClaim` | `northstar-roster-core` | core |
| `services/api_sessions.rs`、`db/api_session_repository.rs` | `northstar_auth_application`、`northstar_auth_postgres` 的同名模組 | application、adapter |
| `services/{admin_commands,admin_dispatch,admin_session_cleanup_worker,api_queries,governance,maintenance_repositories,metrics_snapshot,operation_effect_fence,operation_journal_worker,operation_muc_destroy,operations,readiness,report_moderation,reports,retention_policy,runtime_control,upload_admin}.rs` | `northstar_operations_application` 的同名模組 | application |
| `runtime/retention.rs` | `northstar_operations_application::retention_worker` | application |
| `db/{api_control,api_mutations,api_operations,data_lifecycle,reports}.rs`、`db/api_operations/*` | `northstar-operations-postgres` 的同名模組 | adapter |
| `db/admin_commands/{command_sessions,runtime_control}.rs`、`db/{admin_session_cleanup_worker,runtime_control,operation_effect_fence,operation_journal_worker}_repository.rs` | `northstar-operations-postgres` 的同名模組 | adapter |
| `xmpp/protocol/commands/{execution,forms}.rs` 與 `commands.rs` 的處理器 | `northstar_operations_xmpp::commands` | adapter |
| `db/role_attestation.rs`、`db/role_attestation/*` | `northstar_postgres::role_attestation` | platform |
| `db/{admin_mutations,admin_dispatch_repository,governance_repository,invitation_admin_repository,operation_admin_repository,report_repository,report_moderation_repository,upload_admin_repository}.rs` | `northstar-workflows` 的同名模組 | workflows |
| `db/users.rs` 的跨上下文項目 | `northstar_workflows::account_lifecycle` | workflows |
| `db/admin_commands.rs`、`db/admin_commands/accounts.rs` | `northstar_workflows::admin_accounts` | workflows |
| `db/{admin_command_repository,account_admin_repository,retention_policy_repository,metrics_snapshot_repository}.rs`、`db/{api_pages,api_queries}.rs`、`db/retention.rs` 的清除函式 | `northstar-workflows` 的同名模組 | workflows |
| `db/{account_repository,account_deletion,http_login_repository,password_change_repository}.rs` | `northstar-workflows` 的同名模組 | workflows |
| `AppState` 的十五個服務欄位 | `state/operations_module.rs` 的 `OperationsModule` | 組合根 |

operations 的四個 crate 共 14,649 行（core 180、application 5,051、postgres 7,446、xmpp 1,972），`northstar-workflows` 7,502 行。

`northstar-workflows` 是唯一可以同時依賴多個上下文 `-postgres` 的 crate。驗證器與 crate 目錄多了 workflows 角色：kernel、
platform、任何 core、任何 application、任何 `-postgres`；不可依賴 `-xmpp`、`-http` 與 edge。舊的分層表把它列為 adapter，
和 4.5 矛盾，這次改正。

`PostgresAccountRepository<E>` 與 `PostgresAdminCommandRepository<E>` 的帳號刪除有一步碰到房間資料表，由
`AccountDeletionEffects` 在同一交易內交給根 crate 的 `RootRosterEffects`。它繼承 `RosterTransactionEffects`，所以名冊的
三步也走同一個實作。根 crate 以型別別名固定 `E`。

新決定：

- `AdminMutationStore` 嵌在許多 repository 中，不做成泛型。叢集健康經 `AdminMutationGate` 這個同步 port 傳入，
  `ClusterAdmission` 實作，存成 `Arc<dyn>`。連線池准入之後的再次檢查不變。
- `db/capacity` 不進 operations。它的函式全是 session 上下文的存活會話租約，4.2 的 session 列本來就列了容量，所以
  operations 列改掉，檔案 S29 已進入 `northstar_session_postgres::capacity`，見 5.25。
- 角色證明檢查整個 schema，不屬於任何上下文，進入 `northstar-postgres`。
- 封存保存 worker 只用 tokio 的計時，沒有網路，可以留在 application 層。
- 稽核過的法律保留清單要通過 auth 的 bearer fence，交易在 workflows 的 governance repository；
  `northstar-operations-postgres` 只保留界限檢查與交易內的查詢。步驟順序不變。
- 管理命令的處理器對 `CommandSession` 泛型，回覆是 `Result<String>`；根 crate 為 `ProtocolSession` 實作這個 trait，並把回覆
  轉成 `Action::Send`。形式與 `RosterSession` 相同。
- `OperationRecord.idempotency_id` 在兩個 crate 中都會建構，cfg 限定的欄位做不到，改成無條件欄位。
- 測試留在根 crate 的條件和 S23 相同。REST 操作、帳號刪除、註冊防護、密碼變更、管理命令與保存的資料庫測試都是這種情況，
  留在 `src/db/*_tests.rs`；純測試隨程式碼移動。

根 crate 中仍與 operations 有關的程式碼與去處：

- `db/operation_muc_destroy_repository.rs`、`db/operation_muc_wake_repository.rs`、`services/operation_muc_wake.rs`：
  操作的是房間資料表，S26 已移動，見 5.22。
- `AccountDeletionEffects`：S26 已退役，見 5.22。`db/roster.rs` 的別名還綁著 `RosterTransactionEffects` 的根 crate 實作，隨那些步驟的上下文移動。
- `db/retention.rs` 剩下的 `PostgresMaintenanceRepository` 與 `purge_expired_retraction_intents`：後者 S27 已移動，前者等 OMEMO 恢復移走，見 5.23。
- `db/readiness_repository.rs`（讀叢集金鑰）、`db/capacity*`、`db/authentication_effects.rs`（呼叫 `capacity`）：
  S29 已移動，見 5.25。`session_identity` 由雲端 WP-411 移入 workflows 的身分 migration。
- `xmpp/protocol/commands.rs` 的 `CommandSession` 綁定與 `api/*` 的 handler：隨 S30/S31 移動。

根 crate 由 705 檔 325,446 行變為 653 檔 302,731 行。

### 5.22 S26 盤點：room 上下文（`c21d5746`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/xml_util/muc.rs` | `northstar_room_core::stanza` | core |
| 根 crate 的 MIX 合約值與 `services/muc/occupancy.rs` 的佔用者記錄 | `northstar_room_core` 的 `mix`、`mix_iq_relay`、`occupancy`、`telemetry` | core |
| disco 請求值、訊息提示政策、xdata 布林解析 | `northstar-xml-builder` 的 `disco`、`message_policy`、`xdata` | kernel |
| MIX 內容金鑰環 | `northstar_abuse_policy::content_identity` | core |
| `services/{cluster_muc_delivery_item,cluster_muc_delivery_read,cluster_muc_outbox_claim,cluster_muc_outbox_housekeeping,cluster_muc_outbox_preclaim,cluster_muc_outbox_settlement,cluster_muc_receipt_claim,locked_muc_expiry,muc_delivery,operation_muc_wake,sm_teardown_muc}.rs` | `northstar-room-application` 的同名模組 | application |
| `services/muc.rs`、`services/muc/*` | `northstar_room_application::muc_service` | application |
| `services/mix.rs`、`services/mix/*` | `northstar_room_application::mix_service` | application |
| `xmpp/protocol/mix_muc.rs` | `northstar_room_application::mix_muc` | application |
| `db/{room,muc,cluster_muc}.rs` 與子模組、七個 `db/cluster_muc_*_repository.rs`、`db/{locked_muc_expiry,operation_muc_wake}_repository.rs` | `northstar-room-postgres` 的同名模組 | adapter |
| `db/{mix,mix_identity,mix_muc,mix_repository}.rs` 與子模組 | `northstar-room-postgres` 的同名模組 | adapter |
| `db/archive/mam_room.rs` 的房間快照、聯邦房間鎖與 occupant-id 密鑰修復 | `northstar_room_postgres::mam_authorization` | adapter |
| `db/{operation_muc_destroy_repository,sm_teardown_muc_repository}.rs` | `northstar-workflows` 的同名模組 | workflows |
| `xmpp/protocol/mix/*` | `northstar-mix-xmpp` | adapter |
| `xmpp/protocol/{muc,federated_muc}/*` | `northstar-muc-xmpp` 的 `muc`、`federated_muc` | adapter |
| `AppState` 的七個欄位 | `state/room_module.rs` 的 `RoomModule` | 組合根 |

room 的五個 crate 共 60,524 行（core 1,681、application 11,073、postgres 24,174、mix-xmpp 8,314、muc-xmpp 15,282）。

S25 留下的兩項已收尾：`operation_muc_destroy_repository` 進入 `northstar-workflows`，`operation_muc_wake` 的服務與
repository 分別進入 application 與 `-postgres`；`AccountDeletionEffects` 退役，`northstar-workflows` 在同一交易的同一位置
直接呼叫 `northstar_room_postgres::cluster_muc::revoke_cluster_muc_account_in_tx`。

新決定：

- `RoomEffects` 的方法名含 `sqlx::Transaction`，所以放在 `northstar-room-postgres`。根 crate 的 `RootRoomEffects` 是暫時
  實作。需要在呼叫者交易內執行某一步的函式把 effects 當參數，步驟仍在原位置執行，也隨同一交易回滾。
- `northstar-room-postgres` 以自己的 `accounts.rs` 讀取與鎖定 `users`，形式與 pubsub、roster 相同；寫入仍屬 auth。
- 應用層模組命名為 `muc_service`、`mix_service`，因為 `mix`、`discussion` 已經是 port 模組。
- `FederationOutboxAdmission` 成為 room application 的 port，MIX 是它唯一的使用者；根 crate 的聯邦服務實作它。
- MIX 服務持有兩種內容金鑰環，application 可讀別的上下文的 core，不可讀它的 application，所以金鑰環下放到
  `northstar-abuse-policy`。兩種用途仍是不同型別，guard 改經建構函式。
- XEP-0408 鏡像輔助函式同時給 MIX 與 MUC 介面卡使用，介面卡不可依賴兄弟介面卡，所以進入 room application。
- 協定處理器都是泛型自由函式。`MixHost` 與 `MucHost` 由 `AppState` 實作，`MixSession`、`MucSession` 由 `ProtocolSession`
  實作，回覆是 `MixAction`、`MucAction`，由根 crate 轉成 `Action`。`MucHost` 的 repository、會話與 outbound 型別都是
  關聯型別：它們要被其他 trait 綁定，RPITIT 回傳型別做不到。
- 根 crate 的協定檔不可 `use crate::db::...`，所以 `impl MucHost for AppState` 放在 `state/muc_host.rs`。
- `MucOccupant<L, S>` 對本機會話與 outbound 泛型，不用 `dyn`。佔用者表在 fan-out 路徑上，這個形狀讓根 crate 的值原樣留在
  表中，也不必把 `OnlineSession` 搬進 core。
- 解析函式的拒絕改用具名單元錯誤 `MalformedMucStanza`、`InvalidXdataBool`，公開函式不能回傳 `Result<_, ()>`。
- `valid_avatar_data`、`valid_avatar_metadata` 目前是 host 方法，這是妥協：pubsub 的介面卡不能被 room 介面卡依賴。把
  XEP-0084 的檢查放到 kernel 會更乾淨，留給之後的清理。
- 測試留在根 crate 的條件和 S23 相同，另加一條：驅動真實 `ProtocolSession` 與 frame fixture 的協定測試留在 seam 旁
  （`xmpp/protocol/{mix,muc}_tests.rs`、`mix/stage4_saved`）。

根 crate 中仍與 room 有關的程式碼與去處：

- `db/archive/mix_archive.rs`：寫入 `message_archive`，經 `RoomEffects` 到達，S27 已移動，見 5.23。
- `db/archive/mam_room.rs` 剩下的分頁與邊界讀取：S27 已進入 `northstar-workflows`，見 5.23。
- `db/room_effects.rs`：S29 成為 `northstar-workflows` 的 `WorkflowRoomEffects`，見 5.25。
- `db/muc_delivery_repository.rs`：S29 已進入 `northstar-workflows`，見 5.25。
- `northstar_room_postgres::cluster_muc` 的 `ClusterSessionRouteClaimProof` 與 session 的 `SessionRouteClaimProof` 重複，
  S29 已隨會話路由進入 `northstar_session_postgres::cluster_session_route`，以 `From` 由 core 的值轉換；那裡可以
  直接命名 session-core，兩者可以合併。
- `xmpp/muc_delivery.rs`、`xmpp/local_routes/{muc,muc_table,suspended_muc}.rs`、
  `state/{local_muc,muc_cluster_effects,muc_cluster_routing,muc_delivery,muc_resume,federated_muc_cluster_effects}.rs`、
  `state/cluster_muc_*.rs`、`cluster/muc_*.rs`：房間的執行期路由與叢集投影，依賴本機會話表與叢集。S29 已移出 `xmpp` 與 `cluster` 中的部分
  （`northstar_stream::{muc_delivery,local_routes}`、`northstar-cluster`），`state` 中的接縫隨 S31 處理，見 5.25。
- `OutboundSender`：S29 已進入 `northstar_stream::outbound`，`MixDeliveryLanes`、`MucOutbound` 的實作移入兩個房間
  `-xmpp` crate，見 5.25。
- `xmpp/protocol/{mix,muc,federated_muc}.rs` 與 `state/muc_host.rs`：`ProtocolSession` 與 `AppState` 的接縫，隨 S30、S31 退役。

根 crate 由 653 檔 302,731 行變為 545 檔 248,281 行。

### 5.23 S27 盤點：message 上下文（`c08216a5`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/jingle` | `northstar_message_core::jingle` | core |
| `services/stanza_validation` | `northstar_xml_builder::stanza_validation` | kernel |
| `services/xml_util` 的訊息驗證 | `northstar_message_core::validation` | core |
| `services/xml_util` 的串流元素與 IQ 錯誤反射 | `northstar-xml-builder` 的 `stream`、`stanza` | kernel |
| `services/xml_util` 的工作量證明元素、准入合約與個人內容金鑰環 | `northstar-abuse-policy` 的 `stanza`、`message_admission`、`content_identity` | core |
| `services/{direct_spool_wake,message_carbons,push,message_admission,retractions,messaging}` 與直接路由、直接流程 | `northstar-message-application` 的同名模組 | application |
| 根 crate 的 `PersonalMessageTelemetry` | `northstar_message_application::telemetry` | application |
| 根 crate 的線上路由型別 | `northstar_message_application::route_item`（`RouteItem`） | application |
| `services/extdisco.rs` | `northstar_message_application::extdisco` | application |
| 撤回解析與 `direct_delivery_mode` | `northstar_message_core` 的 `retraction` 與根模組 | core |
| `db/s2s*` 的 outbox 模組 | `northstar-federation-postgres` | adapter |
| 直接提交的 advisory lock | `northstar_postgres::cluster_lock` | platform |
| `db/archive/{offline,personal_history}.rs` 的訊息資料表部分、`db/push.rs`、直接 spool 喚醒 | `northstar-message-postgres` 的 `offline`、`personal_history`、`push`、`direct_spool_wake`、`direct_cluster`、`accounts` | adapter |
| `purge_expired_retraction_intents` | `northstar_message_postgres::retraction_intents` | adapter |
| `db/{messaging,retractions}.rs`、推播 repository、個人歷史准入交易 | `northstar-workflows` 的 `message_repository`、`retraction_repository`、`push_repository`、`personal_history` | workflows |
| 准入 port | `northstar_workflows::message_admission_port`（`AbuseMessageAdmissionPort`） | workflows |
| `db/mam.rs`、`db/archive/{mam_room,mix_archive}.rs` | `northstar-workflows` 的 `mam_repository`、`mam_room`、`mix_archive` | workflows |
| `xmpp/protocol/{messaging,retractions,extdisco}` | `northstar-message-xmpp` | adapter |
| `AppState` 的五個欄位 | `state/message_module.rs` 的 `MessageModule` | 組合根 |

message 的五個 crate 共 26,579 行（delivery-core 6,280、core 3,992、application 11,774、postgres 1,686、xmpp 2,847）。`northstar-federation-postgres` 675 行。

S26 留下的兩項已收尾：`db/archive/mix_archive.rs` 與 `db/archive/mam_room.rs` 的分頁都進入 `northstar-workflows`。根 crate
的 `db/archive.rs` 只剩 `#[cfg(test)]` 的跨上下文 fixture。

新決定：

- `northstar-message-postgres` 只寫 message 自己的資料表。撤回套用是一筆橫跨封存、離線與聯邦 outbox 的交易，
  `PostgresMessageRepository` 組合名冊、封存、房間、聯邦與訊息，兩者都整筆進入 `northstar-workflows`，連同 SQL。撤回 SQL
  在 `northstar_workflows::retraction_repository`，訊息資料表上的到期清除則在 `northstar-message-postgres`。
- S2S outbox 在訊息持久化之前先成為獨立 crate（WP-308）。為一個階段加暫時的 effects trait，S28 又要拆掉，不如提前搬。
- 直接提交對叢集的依賴收斂成物件安全的 `DirectCommitCluster`。不碰資料表的 advisory lock 進入 `northstar-postgres`，
  `RoomEffects` 少了這把鎖。
- 線上路由合約對 `RouteItem` 泛型，根 crate 的 `OutboundItem` 實作它。佇列滿時先取消背壓再拒絕的行為不變。
- 介面卡不可命名別的上下文的 application，所以 `MessageHost` 用自己的方法轉發：`send_volatile` 取代 `RemoteRoutePort`，
  `direct_invite_room`、`direct_invite_affiliation` 取代房間服務，PubSub busy 錯誤在根 crate 的 seam 轉成已處理。
- 撤回解析與 `direct_delivery_mode` 放在 core，因為 S2S 也要用，S28 不能依賴別的上下文的介面卡。解析失敗改用具名單元錯誤
  `InvalidPersonalRetraction`。`encrypted_retraction_archive` 包裝退役，呼叫者直接用 XML builder。
- 根 crate 不可為外來型別實作外來 trait，所以准入 port 成為 `northstar-workflows` 的 newtype。
- extdisco 簽發的 TURN 憑證給 Jingle 使用，所以歸 message。服務仍在 `AppState::new` 消耗 TURN 密鑰的同一位置建構，再交給
  `MessageModule`，密鑰離開 `Config` 的時機不變。
- 測試留在根 crate 的條件和 S23 相同，另加兩條：跑真實佇列或 frame runner 的流程測試留在 seam 旁到 S30，換成假佇列會削弱
  它們；需要模組私有密封值的測試留在 crate 內，不為測試開公開建構函式。根 crate 要驅動的私有型別由 `test-support` feature
  下的 `RoutePayloadFixture`、`messaging::preparation_fixture` 提供，正式程式碼的可見性不變。

根 crate 中仍與 message 有關的程式碼與去處：

- `db/federation_outbox_repository.rs`、`db/s2s_outbox_dispatch_repository.rs`、`db/s2s_sm_outbox_repository.rs`：S28 已移動，見 5.24。
- `services/replay.rs`、`db/replay.rs` 與子模組、`db/replay_repository.rs`、`xmpp/protocol/replay.rs`、
  `cluster/recovery_replay_wake.rs`：S29 已移動，服務進入 session-application，資料表 SQL 進入 session-postgres，
  驅動進入 `northstar_stream::replay`，喚醒進入 `northstar-cluster`，見 5.25。
- `xmpp/direct_delivery.rs`：建立在 `ProtocolSession` 與 `OutboundItem` 上，屬於會話一側，隨 S30 移動。`OutboundItem`、
  `OutboundSender` S29 已進入 `northstar_stream::outbound`。4.2 的 message 列已改。
- `db/direct_commit_cluster.rs`：S29 成為組合根 `state/cluster_direct_commit.rs` 的 newtype，見 5.25。
- `services/node_message_contract_verifier.rs`、`db/node_message_projection_repository.rs`：S29 已分別進入
  session-application 與 session-postgres，見 5.25。
- `db/retention.rs` 的 `PostgresMaintenanceRepository`：實作 operations 的 port 並轉發到各上下文，還要呼叫根 crate 的
  OMEMO 清理，等 OMEMO 恢復移走後進入 `northstar-workflows`。
- `services/omemo_recovery.rs`、`db/omemo_recovery*.rs`、`api/omemo_recovery.rs`：不屬於 message。`omemo_recovery_*` 三張
  資料表尚未列入 `catalog/data-ownership.yaml`，這批程式碼讀 `users`、`api_sessions`、`fast_tokens` 與 `audit_log`，暫定歸
  auth，之後再移動。
- `db/push_identity.rs`：RFC 7622 的推播金鑰遷移，由 `db/identity_migration.rs` 呼叫，隨它移動。
- `OfflineStorePolicy`、`OfflineStoreOutcome` 在 `northstar-message-postgres` 與 `northstar-room-core` 各有一份，
  `RootRoomEffects` 還在兩者之間轉換，之後合併到 `northstar-message-core`。
- `xmpp/protocol/{messaging,extdisco}.rs` 與 `state/message_host.rs`：`ProtocolSession` 與 `AppState` 的接縫，隨 S30、S31 退役。

根 crate 由 545 檔 248,281 行變為 515 檔 228,309 行。

### 5.24 S28 盤點：federation 上下文（`d1a0213a`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `services/{federation_outbox,s2s_outbox_dispatch,s2s_sm_outbox}.rs` | `northstar-federation-application` 的 `outbox`、`dispatch`、`sm_outbox` | application |
| `db/{federation_outbox,s2s_outbox_dispatch,s2s_sm_outbox}_repository.rs` | `northstar-federation-postgres` 的 `outbox_repository`、`dispatch_repository`、`sm_outbox_repository` | adapter |
| `db/s2s_tests.rs` | `northstar_federation_postgres::db_tests` | adapter 測試 |
| `s2s/telemetry.rs` | `northstar_federation_application::telemetry` | application |
| `state/federation_policy.rs` 的 `FederationWritePolicy` | `northstar_federation_application::write_policy` | application |
| `state/federation_policy.rs` 的 `RuntimeFederationPolicy` 與規則比對 | `northstar_federation_core::policy` | core |
| `s2s/sm.rs` 的 XEP-0198 wire 形式 | `northstar_federation_core::sm` | core |
| `s2s/dialback.rs`、`IO_TIMEOUT` 與 S2S 大小、閒置限制 | `northstar_federation_core::dialback` 與 crate 根 | core |
| `s2s/util.rs` 的串流開頭、命名空間與節錯誤 | `northstar_federation_core::wire` | core |
| `s2s/registry.rs`、會話句柄與 `bidi_connection_key` | `northstar_federation_application::registry` | application |
| `s2s/components.rs` 的 `ComponentRegistry`、`ComponentTelemetry` 與路由型別，`components/wire.rs` 的驗證與轉換，`components/session.rs` 的節形狀檢查 | `northstar_federation_application::components` | application |
| `s2s/dns.rs` 的 `FederationEndpoint`、XEP-0487 解析、HTTP framing、RFC 2782 排序與 host-meta 快取准入 | `northstar_federation_application::endpoint` | application |
| `AppState` 的十六個欄位 | `state/federation_module.rs` 的 `FederationModule` | 組合根 |

federation 的三個 crate 共 7,642 行（core 1,751、application 4,202、postgres 1,689）。`src/s2s` 還有 11,519 行。

新決定：

- 別的上下文的介面卡需要的聯邦合約放在 core，由 application 的型別實作。MIX 的 `MixFederationPort` 退役，`northstar-mix-xmpp`
  改用 `northstar_federation_core::FederationRoute`：介面卡不可命名別的上下文的 application，但可以命名任何 core。
- 邊緣 crate 看不到 `-xmpp` 介面卡，所以 `northstar-s2s` 將來要用的 wire 程式碼放在 core。命名平台型別的部分（`DaneSrvBinding`、
  `ComponentCredential`）不能進 core，放在 application。端點探索因此進 application，雖然它不做 I/O。
- 路由表持有的連線恢復表存著 `tokio_rustls` 串流，application 不可命名，所以拆成 `AppState` 上獨立的 `s2s_resumption`，
  留在 `s2s/resume.rs` 等 S30。
- XEP-0133 實體規則原本在 `AppState` 與 dispatch context 各寫一次，現在都走 `RuntimeFederationPolicy::allows_entity`。
- dialback 的 `key`、`valid_key`、`matches_key` 包裝退役，呼叫者直接用 core 的函式。`S2S_MAX_STANZA_BYTES` 併入
  `MAX_S2S_STANZA_BYTES`。`ComponentRegistry` 只留 `Default` 一個建構方式，`validate_modern_opening` 改收本地網域。
- 元件憑證與 dialback 密鑰仍在 `AppState::new` 離開 `Config`，再按值交給 `FederationModule`，離開的時機不變。門禁改檢查模組的
  欄位。兩個 DNS 解析器改在模組內建構，讀取系統 DNS 設定失敗的時間點比原本晚，兩者都中止啟動，行為相同。

根 crate 中仍與 federation 有關的程式碼與去處：

- `s2s/inbound/{dispatch,iq,presence}.rs`：入站節處理，依賴會話路由，S29 之後進入 `northstar-federation-xmpp`。S30
  改為各上下文的處理器進入自己的 `-xmpp` crate，分派與 `<iq/>` 路由留在組合根，見 5.26。
- `s2s/outbound.rs` 與子模組、`s2s/inbound/{negotiation,session}.rs`、`s2s/tls.rs`、`s2s/resume.rs`、`s2s/util.rs` 的 frame 讀取、
  `s2s/sm.rs` 的 `StreamManagement`、`s2s/dns.rs` 的解析器、HTTPS 擷取與端點驗證、`s2s/components/{connections,session}.rs` 與
  監督迴圈：連線、背壓與 socket 寫入，S30 進入 `northstar-s2s`。
- `state/{s2s_direct_route,s2s_cluster_routing,s2s_outbox_dispatch,federated_muc_cluster_effects,federation_policy,federation_dns}.rs`：
  根 crate 的 seam，隨 S29 到 S31 退役。`s2s_direct_route` 已在 S30 退役，其餘等 S31。

根 crate 由 515 檔 228,309 行變為 505 檔 221,910 行。

### 5.25 S29 盤點：session 上下文與叢集 edge（`4627e5de`）

S28 之後，雲端工作流 WP-405–434（見 `docs/handoff/2026-11-02/`）先把根 crate 由 505 檔 221,910 行降到 463 檔 200,870 行。
S29 接在其上。

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| message-application 的 `direct_handoff`、`route_item` | `northstar_message_core` | core |
| `services/` 的會話維護服務 | `northstar-session-application` 的同名模組 | application |
| `services/background_housekeeping.rs` | `northstar-operations-application` | application |
| auth-application 的憑證發佈事實 | `northstar_session_core::publication`；`AuthenticationResult` 進入 auth-core | core |
| `services/{sm,sm_suspension,replay}.rs` | `northstar_session_application::{sm,sm_suspension,replay}` | application |
| `xmpp/outbound.rs` 的 `OutboundItem`、`OutboundSender` | `northstar_stream::outbound` | edge |
| `xmpp/protocol.rs`、`xmpp/capabilities.rs` 的 post-action 監督與遙測 | `northstar_session_application::post_actions` | application |
| roster-application 的 `RosterSyncGate` | `northstar_roster_core::roster_sync` | core |
| `xmpp/local_routes` | `northstar_stream::local_routes` | edge |
| `db/capacity*`、叢集節點金鑰、實例與信封重放柵欄、`db/replay*`、`db/node_message_projection_repository.rs` | `northstar-session-postgres` | adapter |
| `db/sm*` 的 XEP-0198 儲存與 SM、暫停、拆除 repository | `northstar_workflows::sm` 與同族模組 | workflows |
| room-postgres `cluster_muc` 中的會話路由，與重放、路由維護、會話終止權威 | `northstar_session_postgres::cluster_session_route` 與同族模組 | adapter |
| `db/{room_effects,authentication_effects,muc_delivery_repository,readiness_repository}.rs`、背景清理、會話權威清掃 | `northstar-workflows`（`Root*Effects` 改名 `Workflow*Effects`） | workflows |
| room-postgres 的叢集 MUC 快照值 | `northstar_room_core::cluster_muc` | core |
| 叢集持有的權威 `PgPool` | session-application 的 `ClusterSessionStore`、`RecoveryReplayStore` port，session-postgres 實作 | port |
| 叢集 context 直接命名的 PostgreSQL repository | `ClusterAdapters` 介面卡家族，組合根在 `state/cluster_adapters.rs` 綁定 | 組合根 |
| `MAX_XMPP_FRAME_BYTES` | `northstar-stream` 的 crate 根 | edge |
| `xmpp/protocol/replay.rs` | `northstar_stream::replay` | edge |
| `xmpp/muc_delivery.rs` 的 `MucDeliveryContext` | `northstar_stream::muc_delivery`，對 repository、回條認領與 `FederationRoute` 泛型；根 crate 留別名 | edge |
| roster-xmpp 的 XEP-0153 頭像雜湊改寫、muc-xmpp 的離線從屬變更通知 | `northstar_xmpp_avatar::vcard_update`、`northstar_xep_0045::notice` | kernel |
| `src/cluster` | `crates/edges/northstar-cluster` | edge |
| `db/direct_commit_cluster.rs` | `state/cluster_direct_commit.rs` 的 newtype | 組合根 |
| `db/{api_operations_tests,api_operations_idle_tests,authentication_tests}.rs` | `northstar_workflows::{api_operations_tests,authentication_tests}` | workflows 測試 |
| `db/authority_listener.rs` | `northstar_workflows::authority_listener` | workflows |
| `db/maintenance_ownership.rs` | `northstar_operations_postgres::maintenance_ownership` | adapter |
| `AppState` 的 `sm_service`、`replay_service`、`sm_suspension_recovery`、`sm_memory_governor` | `state/session_module.rs` 的 `SessionModule` | 組合根 |

各 crate 的行數：`session-core` 3,154、`session-application` 6,411、`session-postgres` 9,253、`northstar-stream` 4,175、`northstar-cluster` 16,135。`src/state` 還有 19,302 行。

新決定：

- edge 不可依賴 `-xmpp` 介面卡，所以 transport 與叢集共用的會話執行期（outbound 佇列、本機路由表、離線重播驅動、MUC 端點
  遞送）放在 `northstar-stream`，叢集需要的純節建構函式放在 kernel 的協定 crate，roster-xmpp 轉出頭像雜湊改寫。
- 叢集的 worker、監聽器與復原 context 對 `ClusterAdapters` 泛型，關聯型別是它們用到的 repository；組合根只命名一次
  PostgreSQL 這一族。叢集以 trait 物件持有 `ClusterSessionStore`，所以它的 future 是 boxed。
- 架構驗證器讓 edge 以 redis 作跨節點傳輸（`EDGE_TRANSPORT_STORES`），sqlx 與上下文的 `-postgres` 仍然禁止。
- 一條 SQL 或一個交易碰到別的上下文資料表的 repository 進入 `northstar-workflows`；只碰 session 資料表的進入
  `northstar-session-postgres`。需要完整 migration 的跨上下文資料庫測試也在 workflows，測試以 `SingleNodeAdminMutationGate`
  取代 `ClusterManager`：未啟用的叢集准入本來就全部放行。
- sqlx 0.8 在 BEGIN 得到回應前丟棄 future 時，連線會帶著交易回到池中。所有伺服器與工具的池改由
  `northstar_postgres::pool::options()` 建立，釋放時以一個 simple query 檢查並關閉仍在交易中的連線，門禁禁止生產程式碼
  直接 `PgPoolOptions::new()`。SQLx 0.9 已在丟棄時送出 ROLLBACK，這個檢查保留（WP-435）。
- 明寫 `target: "rust_xmpp_server::cluster"` 的叢集日誌保留原 target；其餘事件的預設 target 變成 `northstar_cluster::*`，
  `scripts/cluster-wsl.sh` 的 `RUST_LOG` 已加上。

根 crate 中仍與 session、叢集有關的程式碼與去處：

- `xmpp/protocol.rs` 與 `xmpp/protocol/*`、`xmpp/{framing,frame_execution,tcp_action,websocket_action,transport_parsing}.rs`、
  `bosh`：`ProtocolSession` 與傳輸，S30 拆解。建立在它上面的 `xmpp/protocol/caps.rs`、`xmpp/direct_delivery.rs`、
  `xmpp/auth_publication` 隨之移動。
- `state/cluster_*.rs` 與 `state/{local_muc,muc_cluster_effects,muc_cluster_routing,muc_delivery,muc_resume,message_cluster_routing,presence_cluster_routing,s2s_cluster_routing}.rs`：
  以 `AppState` 建構叢集 context 並實作路由 port 的接縫，S31 組合根收斂時處理。
- `state/{session_cleanup*,sm_teardown_*,suspension,sm_expiry,local_session,suspended_muc,session_cluster_route}.rs`：會話結束與
  SM 暫停的流程跨多個上下文模組，由 `AppState` 驅動，S31 處理。`SessionModule` 持有的 `SmSuspensionRecoveryQueue` 因此
  仍定義在 `state/session_cleanup.rs`。
- `xmpp/muc_delivery.rs`：`MucDeliveryContext` 的根 crate 別名，S31 退役。
- `db/*_tests.rs`：驅動根 crate 服務綁定或 `AppState` 的資料庫測試，隨各自綁定的程式碼移動。`db/privacy.rs` 的
  `communication_denied` 只有它旁邊的測試使用。

根 crate 由 463 檔 200,870 行變為 363 檔 157,352 行。

### 5.26 S30 盤點：傳輸與 `ProtocolSession`（`52f17b8b`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `xmpp/framing` 外觀 | 呼叫者直接用 `northstar_xml_framing` | 退役 |
| `ClientTransport`、`StreamLimits`、`TlsSessionEvidence`、`SessionTerminationSignals`、`Action`、恢復負載 | `northstar_stream::transport` | edge |
| `xmpp/{frame_execution,auth_publication,transport_parsing}` | `northstar_stream` 的同名模組 | edge |
| `xmpp/mod.rs` 的 TCP、STARTTLS、direct TLS 迴圈，`tcp_action`、`websocket_action`、`direct_delivery`、WebSocket 升級 | `crates/edges/northstar-c2s`，對 `C2sHost` 泛型 | edge |
| `bosh.rs` 與 `bosh/*` | `crates/edges/northstar-bosh`，對 `BoshHost` 泛型 | edge |
| `s2s/{dns,tls,util,resume,sm}.rs`、`s2s/outbound*`、`s2s/inbound/{negotiation,session}.rs`、`s2s/components/*` | `crates/edges/northstar-s2s`，對 `S2sHost`、`ComponentHost` 泛型 | edge |
| `src/api` | `crates/edges/northstar-http`：handler 對 `HttpRepositories` 泛型，router 對 `HttpHost` 泛型 | edge |
| `AppError` 的 sqlx 爭用分類 | `northstar_postgres::is_retryable_contention` | platform |
| REST 讀取的叢集健康 | operations-application 的 `ClusterReadiness`、`ClusterMetrics` port | port |
| `ip_actor`、`login_abuse_identity` | `northstar_auth_application::abuse_identity` | application |
| `xmpp/capabilities.rs` 的十二個會話遙測檢視 | `northstar_session_application::telemetry` | application |
| `SmBufferLimits`、`SmSessionPolicy`、`Sasl2FastTokenPolicy`、`FinalizeAccountDeletion` | session-application、auth-application | application |
| `CleanupReport`、`SessionCleanupPlan` 等會話結束契約 | `northstar_stream::session_cleanup` | edge |
| caps、PEP 中以 `&AppState` 寫成的節點端函式與 `PepAudienceRouting` 實作 | `src/state` | 組合根 |
| `ProtocolSession` 與核心模組（`protocol.rs`、`session_transport`、`session_sm`、`stream_session`、`sm`、`sm_owner`、`csi`、`misc`、`caps`、`dispatch`、`sasl2`、`legacy_auth`、`ibr`） | `northstar_stream::protocol`，`ProtocolSession<H: SessionHost>` | edge |
| `direct_write.rs`、`bosh_record.rs` | `northstar-c2s`、`northstar-bosh` | edge |
| 各上下文的會話 glue：pep、private、vcard、pubsub；mam；upload；extdisco；roster、blocking、privacy、presence；muc；mix | 各 `-xmpp` crate 的 `protocol_session.rs`，`impl<H: SessionHost + 上下文 host> 處理器 trait for ProtocolSession<H>` | adapter |
| `s2s/inbound` 的聯邦訊息路由、`presence.rs`、`iq.rs` 的 PEP items 與訂閱分支 | `northstar_message_xmpp::federated_message`、`northstar_roster_xmpp::federated_presence`、`northstar_pubsub_xmpp::federated_pep` | adapter |

各 crate 的行數：`northstar-stream` 22,105（S29 後 4,175）、`northstar-c2s` 3,686、`northstar-bosh` 7,458、`northstar-s2s`
8,483、`northstar-http` 13,049。`src/state` 有 124 檔，測試以外 20,281 行。

新決定：

- edge 之間只可依賴 `northstar-stream`，所以 BOSH 與 WebSocket 的路由由組合根掛進 HTTP router。串流協商屬於會話核心，
  `northstar-stream` 因此可依賴 SASL、SASL2、IBR 的線路格式 crate `northstar-auth-xmpp`（4.1），這是 edge 唯一可用的介面卡。
- `ProtocolSession` 必須在 `northstar-stream`：`-xmpp` crate 為它實作自己定義的 trait，而介面卡在 edge 中只能依賴 stream。
  根 crate 不能為 `ProtocolSession<AppState>` 實作外部 trait（E0117），只能為 `AppState` 實作 host trait，所以核心需要上下文
  的地方（訊息、出席、MUC 與 MIX 訊息、PubSub 授權回應、會話清理）都是取 `&mut ProtocolSession<Self>` 的 host hook，由
  組合根以 `-xmpp` 的處理器填入。服務網域是 host 提供的事實，網域規則留在各上下文 crate。
- 拆解依方法呼叫圖由下而上：先讓各上下文的 glue 對 host 泛型，再逐層把核心方法改為 `impl<H: SessionHost>`，移走仍命名
  根 crate 型別的簽名（PostgreSQL repository 成為 `SessionHost` 的關聯型別），最後一次搬移核心，再把 glue 移入 `-xmpp`
  crate。
- REST 的每個用例是 `HttpRepositories` 的一個關聯型別，PostgreSQL 這一族在根 crate 的 `state/http_repositories.rs`；29 個
  `FromRef<Arc<AppState>>` 改為 `HttpHost`，在 `state/http_host.rs` 實作。投影別名（`type X<R> = Foo<<R as T>::Y>`）推不出
  `R`，所以收這種值的 helper 對結構自己的型別參數泛型。
- S2S 入站的處理器以同樣方式進入各上下文：對 host 子 trait（例如 `FederatedPresenceHost`）泛型，與既有 hook 等價的不再
  另開。分派與 `<iq/>` 路由在 S30 留於組合根；WP-493 已移至 `crates/edges/northstar-s2s/src/inbound/{dispatch,iq}.rs`，
  對 `InboundHost` 泛型，根 crate 在 `src/state/s2s_inbound_host.rs` 綁定上下文處理器、資料查詢與本地／叢集路由。
- 搬移改變日誌 target 時，grep 那一行的執行期腳本要在 `RUST_LOG` 選新的 target（`northstar_s2s=debug` 等）。
- 門禁的模組讀取把 `lib.rs` 入口旁的所有檔案視為正式程式碼，只依名稱排除 `#[cfg(test)]` 子模組，所以 crate 中的測試放在
  `<module>/tests.rs`，不放兄弟檔 `<module>_tests.rs`。
- 期間的相依變更：hickory 升到 0.26.2（WP-408、409），RUSTSEC-2026-0459 在 SQLx 改用 libsqlite3-sys 0.39 以上前忽略
  （WP-385）。SQLx 0.9 是 S30 之後的獨立階段。

根 crate 中仍有的程式碼與去處：

- `state/*`：各 host trait 的實作、上下文模組的建構，以及叢集與會話清理接縫，S31 組合根收斂時處理。`SessionHost` 仍是
  一個約百個方法的 trait，`AppState` 刪除時依關注點拆分。
- `xmpp/capabilities.rs` 剩下執行期工作用的窄遙測，S31 隨組合根移動。
- 用戶端 IQ 路由表位於 `crates/edges/northstar-stream/src/protocol/iq_routes.rs`（WP-497），
  對 `IqRouteHost` 泛型；根 crate 在 `src/state/iq_route_host.rs` 綁定上下文處理器並建立一次靜態路由表。
  服務探索位於 `crates/edges/northstar-stream/src/protocol/discovery.rs`（WP-494）。
- S2S 入站分派與 IQ 路由目前位於 `crates/edges/northstar-s2s/src/inbound/{dispatch,iq}.rs`（WP-493）。
- `runtime/*`、`main.rs`、`tools/`：啟動、監督與子命令，S31。
- `xmpp/protocol/{messaging,muc,mix,federated_muc}` 下的測試與 Stage 4 harness、`xmpp/stage4_*`、`stage4_replay`、
  `direct_replay`：`#[cfg(test)]`，以 `AppState` 建構。凍結工具釘住測試路徑
  `xmpp::protocol::messaging::saved_case::replay_saved_case`，所以 `messaging/saved_case` 留在根 crate。
- `db/*_tests.rs`（60 檔 37,692 行）：驅動 `AppState` 或根 crate 綁定的資料庫測試，隨各自綁定的程式碼移動。

根 crate 由 363 檔 157,352 行變為 256 檔 106,099 行。S31 對上列項目的處理見 5.27。

### 5.27 S31 盤點：組合根（`a2d32a98`）

| 原位置 | 去處 | 角色 |
| --- | --- | --- |
| `state` 中只服務叢集的路由方法，出席、帳號與訊息的叢集路由，standalone MUC 佔用維護 | `northstar-cluster`（`impl ClusterManager`、路由模組、MUC 維護） | edge |
| `state/presence_delivery.rs` 的出席扇出 | `northstar_roster_xmpp::presence_delivery`，對 `PresenceDeliveryHost` 泛型 | adapter |
| `local_session.rs`、`local_muc.rs` 中的即時表 | `northstar_stream::local_routes` 的 `LocalSessionTable`、`LocalMucOccupantTable` | edge |
| `muc_resume`、`suspended_muc`、本機 MUC 驗證、關機通知、鎖定房間到期 | `northstar_muc_xmpp::{resume,shutdown}` 等，暫停端點轉換在 `northstar_stream::local_routes::suspended_muc` | adapter、edge |
| SM 暫停與復原 worker、會話清理協調、SM 拆除效果與離線出席 | `northstar_stream::session_cleanup::{suspension,recovery,local,service,sm_teardown,unavailable}`，經 `SessionCleanupPorts` | edge |
| 部署容量租約維護、CAPS 效果分派 | `northstar-stream`，CAPS 經 `CapsEffectPorts` | edge |
| PubSub 摘要與事件 outbox worker、CAPS 觸發的 PEP 最後項目、政策檢查後的通知遞送 | `northstar_pubsub_xmpp::delivery` 等，經 `PubSubDeliveryRoutes` | adapter |
| `runtime/subscription_cleanup.rs` | `northstar_pubsub_application::subscription_cleanup`，SQL 在 `northstar-pubsub-postgres` | application |
| 帳號刪除復原與帳號世代拆除 | `northstar_auth_xmpp::{account_deletion,account_generation_teardown}` | adapter |
| `s2s/inbound/{dispatch,iq}.rs` | `northstar_s2s::inbound::{dispatch,iq}`，對 `InboundHost` 泛型 | edge |
| `xmpp/protocol/{discovery,iq_routes}.rs` | `northstar_stream::protocol::{discovery,iq_routes}`，路由表對 `IqRouteHost` 泛型 | edge |
| `runtime/operation_runtime.rs` | `northstar_operations_xmpp::operation_runtime` | adapter |
| `tools/storage_migration.rs` | `northstar-upload-storage`，流程在 `northstar_upload_application::storage_migration` | adapter |
| `state/{runtime_config,telemetry_accessors}.rs` | 呼叫者直接讀 `config`、`metrics` 與模組欄位；有邏輯的設定判斷進入 `impl Config`，指標記錄進入 `impl Metrics` | 退役 |
| `state/service_accessors.rs` | 各上下文模組擁有並公開自己的服務（`impl AuthModule` 等） | 組合根 |
| `state/runtime_contexts.rs`、`AppState::start_*`、`main.rs` 的 worker 建構 | `src/node/workers/*`，每個 worker 的 context 在註冊處建構 | 組合根 |
| `src/state`、`AppState` | `src/node`：`ServerNode`（`node.rs`）、`construction.rs`、`modules/`、`hosts/`、`adapters/`、`workers/` | 組合根 |
| `src/db` 的資料庫整合測試（56 個 `*_tests.rs`）與測試支援 | `tools/northstar-db-it`，依擁有的上下文分模組 | tooling |
| 套件與二進位檔 `rust-xmpp-server`、日誌 target `rust_xmpp_server::*` | `northstar-server`、`northstar_server::*`；安裝的執行檔仍是 `xmpp-server` | 組合根 |

各 crate 的行數（括號內是 S30 後的增量）：`northstar-stream` 28,841（+6,736）、`northstar-cluster` 17,901（+1,763）、
`northstar-muc-xmpp` 16,802（+1,276）、`northstar-pubsub-xmpp` 10,381（+1,008）、`northstar-s2s` 9,683（+1,200）、
`northstar-roster-xmpp` 5,018（+613）、`northstar-operations-xmpp` 3,718（+1,629）、`northstar-auth-xmpp` 1,643（+556）、
`northstar-db-it` 37,707（新）。

組合根的版面（R9 走到的生產碼 119 檔、15,748 行）：

- `main.rs`：載入設定、子命令、依程序角色啟動與關機。
- `node.rs`：`ServerNode`，持有設定、連線池、遙測、十一個上下文模組，以及尚未歸到擁有者的即時狀態；欄位一律私有。
- `node/construction.rs`、`node/modules/*`：建構平台與上下文模組；每個上下文的服務由自己的模組建構並公開。
- `node/hosts/*`：`ServerNode` 對各 edge 與上下文 host trait 的實作（`node` 中共 33 個 `impl … for ServerNode`）。
- `node/adapters/*`：跨上下文的 port 綁定（68 檔）。
- `node/workers/*`：依關注點建構 worker 的 context 並註冊，`main.rs` 只呼叫一次 `ServerNode::start_workers()`。
- `runtime/*`：依程序角色（core、maintenance、standalone）啟動 edge 與子伺服器，監督服務工作。
- `xmpp/`：公告的伺服器能力（`capabilities.rs`），其餘是 `#[cfg(test)]` 的協定測試與 Stage 4 harness。

新決定：

- host trait 本身就是收窄：協定與 worker 的流程進入 crate 後，`AppState` 的固有 accessor 外觀只是重複 host trait，因此
  退役。呼叫逐一改寫，不只刪包裝函式：host trait 有同名方法（`local_domain` 等），固有方法一刪，呼叫就變成歧義。
- `ServerNode` 的欄位維持私有（門禁上限 0），讀取欄位的程式碼都是 `node` 模組的子模組。
- 資料庫整合測試需要完整 schema（`migrate_for_tests`），有些還用到 edge 與 `northstar-cluster`。放進上下文 crate 會讓
  adapter 依賴 workflows，以 dev-dependency 迴避又會把受測 crate 編譯第二份，所以集中在 tooling crate：tooling 可依賴
  任何層，只有 tooling 可依賴它。CI 的資料庫腳本改以 `-p northstar-db-it` 選取測試，測試名稱由
  `rust_xmpp_server:db::x_tests::y` 對應為 `northstar_db_it:<上下文>::x::y`。
- 套件與二進位檔都改名為 `northstar-server`（使用者決定）。凍結的 Stage 4 工具（R5）不改，仍寫著舊名稱：它的 CI lane
  使用合成 record；之後若要產生新的 Stage 4 record，本來就要重新產生來源契約。釘住的日誌 target 一起
  改名，`RUST_LOG` 的篩選要改用 `northstar_server`。
- 根 crate 只宣告自己命名的依賴，加上每個具體的 `northstar-xep-*` 外掛（外掛門禁要求組合根消費全部外掛）。刪除外部
  依賴前確認相同的 feature 仍由實際使用者宣告：workspace 的 feature 統一會把缺口藏起來。
- `catalog/source-layers.json` 只剩組合（`main`、`node`、`runtime`）與介面卡（`xmpp`）兩層；不再有生產檔的模組留在
  目錄中時，層級門禁失敗（`staleModules`）。
- S31 的目標原本包括讓 R9 與其餘讀原始碼的邊界門禁退役。`check-architecture-boundaries.mjs` 有 4,194 行、386 項檢查，
  要逐項核對哪些已由 crate 圖保證，因此改為獨立的 S32。
- 期間的相依變更：quinn-proto 0.11.19、quinn-udp 0.5.16（WP-480）。RUSTSEC-2026-0459 的忽略仍保留到 SQLx 改用
  libsqlite3-sys 0.39 以上。

根 crate 中仍有的程式碼與去處：

- `node/adapters/*` 中仍含流程的介面卡：`mix_outbox.rs`（449 行）、`mix_presence_recovery.rs`、
  `message_carbon_delivery.rs`、`message_cluster_routing.rs` 等，之後依擁有者移入 room 與 message 上下文。
- `node/adapters/runtime_control{,_refresh}.rs`：執行期控制與設定重新整理，原定的 WP-487 未做。
- `xmpp/capabilities.rs`：執行期工作用的窄遙測。
- `SessionHost` 仍是約百個方法的 trait，`ServerNode` 對它的實作有 935 行，之後依關注點拆分。
- `ServerNode` 仍直接持有即時會話表、caps 快取與索引、連線計數、叢集與 BOSH 管理器。目標架構 4.4 要求即時狀態歸屬於
  擁有它的上下文，之後移入對應的模組。
- `stage4_replay`、`direct_replay` 與 `xmpp` 下的協定測試和 Stage 4 harness（約 3.6 萬行）是 `#[cfg(test)]`，以
  `ServerNode` 建構，留在根 crate 的二進位檔測試中。

根 crate 由 256 檔 106,099 行變為 173 檔 55,549 行；生產碼 15,748 行，其餘是測試。S32 的處理見 5.28。

### 5.28 S32 盤點：門禁退役（`eb91c492`）

`scripts/check-architecture-boundaries.mjs` 有 4,194 行、120 段、386 個失敗點（`throw`）。S32 逐段核對每段保護的
性質能否由 crate 圖（`tools/architecture-validator` 的層級規則）或其他門禁保證：

| 類別 | 段數 | 失敗點 | 行數 | 處理 |
| --- | ---: | ---: | ---: | --- |
| 依賴圖 | 7 | 12 | 129 | 刪除（WP-507）。這些段落檢查某 crate 不命名另一 crate 的 PostgreSQL 函式、`PgPool` 或 sqlx（stream 重放、會話清理、服務探索、SM 收尾、聯邦 MUC、訊息路由）。受檢 crate 不依賴被命名的 crate，驗證器也禁止加上該依賴：edge 不得依賴 adapter、workflows 或 sqlx，adapter 不得依賴其他 adapter 或 workflows |
| 空洞 | 3 | 4 | 93 | 刪除。兩項 MIX producer 繞道檢查只在 `src/` 找 `db::` 呼叫，根 crate 已沒有；一項 regex 自測沒有任何掃描使用 |
| 重複 | 4 | 1 | 18 | 刪除。runtime-control 重新整理（`check-subserver-boundaries`）、原生 MIX ACK（`check-execution-boundaries`）、admission 驗證器（`test-admission-execution` 對實際原始碼執行）與 subserver 邊界，各自的門禁仍在 CI 單獨執行 |
| 語義 | 88 | 326 | 3,401 | 保留。交易與鎖的順序、permit、秘密的持有與可見性、outbox、MIX worker 的通道與期限等不是依賴邊，crate 圖無法保證 |
| 組合根接線 | 18 | 43 | 553 | 保留。`ServerNode` 欄位私有、worker 的窄 context、啟動與關機順序；`northstar-server` 的組合測試可取代 |

刪除後門禁剩 3,977 行、369 個失敗點；保留的段落維持原本的模式、訊息與順序，只被刪除段落使用的 import 與 helper
一併刪除。

新決定：

- 讀原始碼的門禁不整體改寫。語義檢查要先在擁有該行為的 crate 有替代測試才能退役（目標架構 4.7）；盤點已為每段列出
  擁有者與替代方式，例如 MIX worker 的通道、期限與排空由 `northstar-mix-xmpp` 以暫停時鐘的測試取代，連線預算與模式
  矩陣由 `northstar-config` 的邊界測試取代，runtime control 的連線保留與重試由 `northstar-server` 的測試取代。這些
  改寫隨 S33 移動對應程式碼時一起做。
- `src/xmpp` 在生產中只提供兩樣東西：`capabilities.rs` 的窄遙測與 `ClientSession` 別名。遙測原樣移為
  `node/telemetry.rs`，別名定義在 `node.rs`，`src/main.rs` 以 `#[cfg(test)]` 宣告 `mod xmpp`（WP-508）。根 crate 的
  `MessageHandlers` trait 只有一個轉呼叫 `northstar_message_xmpp::messaging::message` 的方法，session host 改為直接
  呼叫後刪除。凍結工具釘住的 `xmpp::protocol::messaging::saved_case` 與 `src/xmpp/mod.rs` 不動。
- R9 退役（WP-509）。WP-508 後 R9 走到的生產碼是 113 檔、15,532 行，全部屬於組合層，基線 0 條，門禁不可能再發現
  違規。它曾排序的每一層都已是 workspace crate，方向由 R10 執行。

根 crate 中仍有的程式碼與去處（S33）：

- `node/adapters/*` 中仍含流程的介面卡：`mix_outbox.rs`、`mix_presence_recovery.rs`、`message_carbon_delivery.rs`、
  `message_cluster_routing.rs` 等，依擁有者移入 room 與 message 上下文。
- `node/adapters/runtime_control{,_refresh}.rs`：執行期控制與設定重新整理，移入 operations 上下文。
- `ServerNode` 直接持有的即時會話表、caps 快取與索引、連線計數、叢集與 BOSH 管理器，移入擁有它的上下文模組（目標
  架構 4.4）。
- `SessionHost` 約百個方法，`ServerNode` 對它的實作有 935 行，依關注點拆分。
- 隨上列程式碼移動，把對應的語義與接線檢查改寫為擁有 crate 的測試，再從門禁刪除。

根 crate 由 173 檔 55,549 行變為 173 檔 55,519 行；生產碼由 119 檔 15,748 行變為 113 檔 15,532 行。門禁腳本、測試、目錄
與 CI 共淨刪除 1,145 行。

### 5.29 S33 盤點：組合根收斂（`ea38fc53`）

S32 後根 crate 的生產碼只剩組合一層，但 `node/adapters`、`node/construction.rs`、`runtime` 與 `main.rs` 中仍有不屬於
組合的流程。S33 先做唯讀審計，列出 25 項（A1–A25），每項寫明根 crate 中的流程、擁有者與替代測試，再依相依關係
分三條鏈交付：

| 類別 | WP | 移入 | 留在根 crate |
| --- | --- | --- | --- |
| 遙測葉節點 | 511 | message、pubsub、room、roster、session 上下文 | 無 |
| 准入與啟動連線 | 512、513 | `northstar-stream` 的 `ClientAdmission`；`northstar-postgres` 的啟動重試；`northstar-operations-postgres` 的 runtime control 專用連線 | `ServerNode` 仍持有 `client_admission` |
| operations 與 auth 狀態 | 514、515、525、529、530 | operations 應用層（TLS 重新載入、管理員出席與公告、runtime control 協調器、反濫用金鑰權威輪詢與維護工作）；auth 應用層（註冊開放狀態） | runtime control 的活性欄位 |
| 會話快照與聯邦政策 | 516–519 | stream 與 HTTP edge 的會話快照；六個上下文共用的 `EffectiveFederationPolicy`；stream 會話表的 MIX 能力圍欄 | `mix_outbox.rs` 剩 port 綁定（449 行變為 130 行） |
| 會話清理與拆除 | 520–524 | `northstar-mix-xmpp`（MIX 出席撤回）、room（離開與佔用者投影）、`OnlineSession`（個人訊息判斷）、`northstar-message-xmpp`（推播路由）、auth 應用層（帳號拆除） | `mix_presence_recovery.rs`（158 行）、`mix_iq_relay.rs`（71 行）的流程 |
| 扇出 | 526–528 | roster、room、pubsub 介面卡 | 無 |
| 上傳、執行期與啟動政策 | 531–534 | upload 上下文；`northstar-runtime`（服務工作監督、測試就緒紀錄）；`northstar-http`（容器健康探測、維護健康監聽）；`northstar-config`（部署判斷、元件憑證遮蔽）；`northstar-security`（秘密編碼） | `main.rs` 的關機順序、維護所有權監控、`MaintenanceConfig`、啟動稽核序列與叢集 claim |
| `SessionHost` | 535 | 13 個關注點 trait | `ServerNode` 的 13 個實作區塊（961 行） |
| 測試夾具 | 536 | stream 的 `test_online_session` | — |

與審計的差異：

- A7（ClusterModule）未做。叢集管理器與路由由 `ServerNode` 直接持有，`cluster_*` 介面卡逐一讀取它；要先把這些讀取
  改經模組，留給 S34。
- A6 縮小為快照。`ServerNode` 的即時狀態欄位（`sessions`、五個 caps 索引、`client_admission`、`connection_actors`、
  `bosh`、`cluster`、`started_at`、`process_started_at`、`service_shutdown`、`runtime_control_liveness`）不動，WP-516
  只把讀這些狀態的快照移出。
- A8 拆成 WP-518（政策）與 WP-519（圍欄）；A12 與 A13 合併為 WP-524；A9 的 MIX 出席恢復與 IQ 轉送本體留在根 crate。
- A23、A24 縮小：關機順序由門禁以字面值檢查，啟動稽核序列與叢集 claim 依賴組合根的連線順序，這些留在 `main.rs`。
- 測試就緒紀錄移入 `northstar-runtime`，不是審計建議的 `northstar-config`：它是程序執行期的行為，只讀設定。
- 測試缺口：WP-520 沒有單元測試，WP-521 缺少臨時房間的案例，WP-528 的 PubSub 忙碌回應、服務探索後備與 PEP 篩選沒有
  測試。WP-526–528 的名冊、封鎖、隱私與頭像測試由 WP-536 補上。
- 門禁只改指向，不刪除：8 個腳本與目錄檔共 +77/−60 行，字面值、訊息與強度不變，讀取的檔案改為擁有的 crate。

新決定：

- 介面卡不能命名其他上下文的應用層（4.1），它的測試需要的跨上下文值由下層 edge 以 `test-support` feature 提供夾具，
  不放寬層級規則。`northstar-stream` 的 `test-support` 因此要啟用 auth 與 session 的測試 hook，否則只啟用它的 crate
  單獨建置會失敗（WP-536）。
- `SessionHost` 是 13 個關注點 trait 的聚合，以 blanket impl 自動實作。只用到 host 參考的自由函式改為最窄的關注點
  組合（caps 的 11 個函式、推播的 2 個、`from_state`）；`ProtocolSession<H: SessionHost>` 與介面卡橋接不變。
- `ServerNode` 的即時狀態要和 host 實作、worker 註冊一起移動，不能單獨搬，因此整體留給 S34。

根 crate 中仍有的程式碼與去處（S34）：

- `ServerNode` 的即時狀態：會話表、caps 索引、連線准入、連線 actor 與 BOSH 管理器移入 SessionModule，叢集管理器與
  路由移入 ClusterModule（目標架構 4.4）。
- MIX 出席恢復與 IQ 轉送移入 `northstar-mix-xmpp`。
- `main.rs` 的關機監督移入 `northstar-runtime`，維護所有權監控移入 operations，啟動稽核序列與叢集 claim 經啟動 port。
- 對移動過的程式碼，把門禁中的語義與接線檢查改寫為擁有 crate 的測試，再從門禁刪除。

根 crate 由 173 檔 55,519 行變為 165 檔 52,180 行；`src/xmpp`、`stage4_replay`、`direct_replay` 以外、檔名不屬測試的
生產碼由 112 檔 15,391 行變為 108 檔 13,088 行（兩個數字用同一量法，行內 `#[cfg(test)]` 計入生產碼）。根 crate 刪除
4,558 行、新增 1,219 行，crates 新增 8,972 行、刪除 744 行。workspace 測試由 3,125 個增為 3,211 個，既有測試的名稱
依路徑對應後不變。

### 5.30 S34 盤點：組合根狀態（`9f5ed972`）

S34 從兩份唯讀審計開始。狀態審計列出 `ServerNode` 的每個欄位與組合根中仍有的 23 項判斷（F1–F23），提出 20 個 WP；
門禁審計逐段分類 17 支讀 Rust 原始碼的門禁（見目標架構 4.7）。狀態與流程的移動分兩條鏈交付，門禁改寫為測試另立 S35：

| 類別 | WP | 移入 | 留在根 crate |
| --- | --- | --- | --- |
| 即時狀態 | 540–542 | SessionModule 的私有 `SessionLiveState`（會話表、5 個 caps 索引與分派器、連線准入、連線 actor、BOSH 管理器）；RuntimeModule（啟動時刻、XEP-0133 關機槽、runtime control 活性、worker 登錄）；HttpModule（公開探索政策、HTTP 本體准入、指標與管理閘道 token） | 欄位的建構點與共用的會話表配置 |
| 設定與安全 | 543、544、554 | `northstar_config::maintenance`（`MaintenanceConfig`、`RetentionPolicy`）；`northstar_security::dns_resolvers`；`Config::passkey_login_configured`、`configured_registration_is_invitation_only` | 維護程序讀環境的時機 |
| 上下文流程 | 545–548 | `northstar-message-xmpp` 的推播守衛；PubSub 缺位址的後備；`ClusterManager` 的發佈靜止後釋放與 PG MUC 權威判斷；`northstar-muc-xmpp` 的探索順序；`northstar-mix-xmpp` 的 MIX 出席恢復路由、IQ 轉送路由與遠端節點排序；`MixSessionCapability::from_verified_features`；`northstar-protocol-runtime` 的 caps 快照；`LocalSessionTable::privacy_list_active_locally` | `mix_presence_recovery.rs`、`mix_iq_relay.rs` 只剩 port 綁定 |
| 程序監督 | 549、550 | operations 應用層的 `supervise_maintenance`（所有權探測與關閉經 `MaintenanceOwnership` port，operations-postgres 在保留的連線上實作）；`northstar-runtime` 的 `supervise_process_shutdown`、監聽位址清單；`northstar-telemetry` 的 `init_process_logging` | 子伺服器與 listener 的建構、CLI |
| 啟動 | 551–553 | `northstar-upload-storage` 的 S3 設定、命名空間身分與後端選擇；`northstar-http` 的 `UploadRuntime`；`ClusterManager::establish_startup_authority`（金鑰部署 SQL 經 `ClusterKeyDeploymentPort`）；operations 應用層的 `audit_durable_capacity`、`recover_after_restart` | 啟動順序本身：上傳權威、儲存與協調、稽核交接；三個 port 綁定（`cluster_key_deployment.rs`、`startup_recovery.rs`、`process_shutdown.rs`） |

與審計的差異：

- 審計 WP2 的 ClusterModule 不做。`ClusterManager` 是叢集 edge 自己的聚合，組合根與 100 多個呼叫點直接用它；外包一層
  模組只增加轉發，不移動任何判斷。發佈靜止後的釋放與 PG MUC 權威判斷改為它的方法（WP-546）。
- 審計 WP6（MIX outbox 排序與 host 分類）併入 WP-547；WP9 與 WP10 併為 WP-545；WP7 與 WP8 併為 WP-548；WP15 拆為
  叢集啟動權威（WP-552）與持久稽核（WP-553）。
- F18 的路由綁定、F10 的選用 PG 離開、F13 的 PubSub 回覆型別轉接、F20–F23 的 worker 註冊選擇與順序留在根 crate：判斷
  謂詞已由擁有者提供（`ClusterManager::is_enabled`、`ProcessRole::embeds_retention`、HTTP
  探索政策），根 crate 只把具體的處理器與 worker 綁上去。`northstar-http` 依層級規則不能依賴 C2S 與 BOSH，改以回呼
  交出路由安裝只多一層轉發。F19 的靜默上限計算由 WP-549 的 `RetentionPolicy::max_silence` 取代。
- 門禁只改指向（3 個腳本 +82/−32 行），字面值、訊息與強度不變；WP-552、553 的啟動順序原本沒有門禁，由新測試守護。
  門禁改寫為測試再刪除需要 24 個擁有者套件的測試，規模超過一個階段的收尾，另立 S35。

新決定：

- 擁有者的 port trait 由組合根以 `&T` 實作時，呼叫端傳 `Arc::as_ref()`；不為 `Arc<ServerNode>` 另寫實作（WP-550）。
- 啟動 port 的介面卡在每個呼叫點以區域值建構，避免借用 `config` 的欄位跨過之後的 `take`（WP-553）。
- 門禁審計的 `compile_fail` doctest 不採用：CI 以 `cargo test --all-targets` 執行，不跑 doctest。型別不可 Clone 改以
  單元測試中的固有方法探針檢查（S35）。

根 crate 由 165 檔 52,180 行變為 169 檔 51,681 行；`src/xmpp`、`stage4_replay`、`direct_replay` 以外、檔名不屬測試的
生產碼由 108 檔 13,088 行變為 112 檔 12,742 行（量法同 5.29；新增的是三個啟動與關機的 port 綁定和 RuntimeModule、
HttpModule）。根 crate 刪除 1,237 行、新增 738 行，crates 新增 3,626 行、刪除 48 行。workspace 測試由 3,211 個增為
3,276 個，既有測試的名稱依路徑對應後不變。`ServerNode` 只持有設定、連線池、遙測、TLS、持久 outbox 准入、13 個上下文
模組與 `ClusterManager`。

### 5.31 S35 盤點：門禁改寫為測試（`7264de60`）

S35 以 S34 的門禁審計為輸入（5.30、目標架構 4.7），分兩步。先由 18 個 WP 在擁有 crate 補測試，每個審計案例在 WP 報告中
標為 written（新測試）、existing（已有測試涵蓋）或 KEEP（寫不出，附原因）：467 個案例有測試（written 360、existing
107），43 個 KEEP。報告合成案例帳本後，4 個 WP 逐段刪除門禁：一段檢查所附的案例全部是 written 或 existing 才刪，混合的
OR/AND 謂詞只刪被取代的運算元，只服務被刪檢查的輔助函式、讀檔與自測變異一併刪除，其餘都保留。

| 門禁 | 行數 | 刪除的段 | 保留的可改寫檢查 |
| --- | --- | --- | --- |
| `check-architecture-boundaries.mjs` | 4,028 → 3,168 | 42，含 MIX outbox 生命週期驗證器與其自測 `test-mix-outbox-boundaries.mjs` | T01、T03、T23、T37（測試需要依賴或私有 hook）；帳本沒有的 C02、C04–C07、C09、C20；具體 producer 介面卡、Redis 與 MUC fixture 的檢查；T55 |
| `check-execution-boundaries.mjs` | 1,924 → 980 | 204，含原生 ACK 驗證器與 D13、D14 的不可 Clone 探針；自測刪除 236 個變異 | 原生寫入、SM 所有權、BOSH 轉交與 BOSH 回應四個完整驗證器（各含 KEEP 案例）；帳本沒有點名的 e1194、e1206、e1209、e1268、e1310 |
| `check-abuse.mjs`、`check-admission-execution.mjs` | 743 → 442 | 91；准入自測刪除 46 個變異、保留 26 個 | 讀環境的設定驗證；需要 `northstar-auth-xmpp` 的帳號恢復 runner 分派 |
| subserver、會話生命週期、聯邦路由、OMEMO、web-auth | 2,389 → 2,264 | 44 | BOSH 的 frame 入口運算元；聯邦路由的歷史轉送；OMEMO 的重複計數守衛 |

每支門禁的結構規則、組合根接線與基礎設施檢查都不在刪除範圍內。

與審計的差異：

- `northstar-db-it` 的 31 個測試以真實 PostgreSQL 介面卡對照另行提交的資料列，需要隨機 schema 與一般權限的擁有者角色。
  既有的資料庫 CI 套件都不提供，新增 `scripts/repository-conformance-db-wsl.sh`，列入 `stateful-database-ci.sh` 的
  auth-identity 分片並由 `check-stateful-database-ci.mjs` 驗證。
- 43 個 KEEP 中，21 個在 `northstar-db-it`：17 個需要它沒有依賴的 `northstar-delivery-core`、`northstar-config` 或
  `northstar-auth-xmpp`，3 個的最後一個分支需要私有 hook 或在持鎖時到不了。另一個是審計預期錯了：註冊在守衛拒絕時，
  生產碼明確放棄保留，審計原以為保留會存續。BOSH 的 19 個 actor 案例需要 TransportHost fake。這些留給 S36。
- 執行門禁的四個完整驗證器以整支為一段，含 KEEP 案例就整支保留，其中已涵蓋的謂詞也還在；拆成逐謂詞留給 S36。

新決定：

- 從根 crate 移出的程式碼保留原來的日誌 target：`northstar-runtime` 的關機事件以 `target: "northstar_server"` 發出，
  因為 runtime harness 以 `RUST_LOG=northstar_server=info` 等待 "shutdown complete"（WP-578）。
- 架構門禁的 worker 註冊清單只掃生產碼：`tests.rs`、`*_tests.rs` 與 `tests/` 模組目錄下的檔案略過（WP-579）。

S35 沒有改動根 crate（169 檔 51,681 行不變）。crates 與 tools 新增 33,617 行、刪除 1,236 行（大型測試模組拆檔）；門禁
與自測新增 46 行、刪除 3,453 行，讀 Rust 的 9 支門禁由 9,084 行減為 6,854 行。workspace 測試由 3,276 個增為 3,430 個
（ignored 由 255 個增為 286 個），既有測試名稱不變。

### 5.32 S36 盤點：門禁改寫收尾（`5d0579ac`）

S36 處理 S35 留下的 43 個 KEEP 案例與 4 個整支保留的執行門禁驗證器（5.31）。KEEP 多半是缺依賴，不是寫不出：
`northstar-db-it` 加上 `northstar-delivery-core` 與 `northstar-config`（`test-support`）的 dev 依賴後，傳輸收據與
runtime control 的案例寫成 9 個資料庫測試，列入 `repository-conformance-db-wsl.sh`（套件由 31 個增為 40 個，分片不變）；
`northstar-config` 新增 `Config::from_variables`，以明確的變數表走完整的載入與驗證，不讀環境（WP-587）；
`northstar-bosh` 的測試 host 以真實的 manager 接上記錄用的會話、重播 repository 與 MIX repository，直接驅動 actor
（WP-583、584）。帳本規則同 S35。S36 的帳本另外補記審計已有測試、S35 帳本沒有點名的 13 個案例（C02、C04–C07、C09、
C20、C24–C27 與啟動預算），並把 S35 保留的 T23 owner-token 圍欄、T37 與 T55 的中間運算元重新分類為 existing。

| 門禁 | 行數 | 刪除 | 保留的可改寫檢查 |
| --- | --- | --- | --- |
| `check-execution-boundaries.mjs` | 980 → 562（自測 725 → 466） | 原生寫入、SM 所有權、BOSH 轉交與 BOSH 回應四個完整驗證器（72 個審計案例）與只供它們讀的 16 個檔案；frame runner、inline 預算、BOSH 發佈閘道與相容 finish 的 5 個謂詞；BOSH 入口、發佈順序、FIFO 准入、啟用與續接的 7 個謂詞 | e906、e1532 到不了的分支 |
| `check-architecture-boundaries.mjs` | 3,168 → 3,043 | C02 與啟動預算；C04–C06、C07、C20 的設定側或結構化半段；C09；T37；T55 的中間運算元；T23 的 owner-token 圍欄；T01 的兩個 attestation 運算元 | T01 的連線池選項與專用 `.acquire()`；T03 的 15 秒期限；T23 的重試耗盡 |
| `check-abuse.mjs` | 273 → 263 | 帳號刪除恢復的 3 個斷言；訊息 burst 的驗證範圍 | 無 |
| `check-session-lifecycle-boundary.mjs` | 128 → 102 | BOSH actor 的退出順序；BOSH frame 入口與其變異 | 無 |

剩下 6 個 KEEP 都需要生產碼提供 hook：T03 的期限是私有的固定 15 秒；T01 的連線池選項是私有的建構參數，專用
`.acquire()` 只在 loopback 伺服器上斷言得到，CI 的資料庫不是 loopback；T23 的重試耗盡、e906 的兩個 stage 缺失分支與
e1532 的第二個衝突分支在持鎖或序列化時到不了；`check-admission-execution.mjs` 的 admission_229（兩次同步讀取之間的快照
呼叫次數）沒有可觀察的點。這些不為測試加 hook，留在門禁。

與計劃的差異：

- 執行門禁的 4 個完整驗證器沒有拆成逐謂詞：所附案例在 S36 全部有了測試，整支刪除（WP-590）。
- WP-581 的測試發現生產缺陷：MIX 傳輸圍欄（`mix_cluster_delivery_fences`、`mix_bosh_delivery_fences`）的
  `first_owned_at` 與 `expires_at` 各以 DEFAULT 或運算式讀一次 `clock_timestamp()`，PostgreSQL 依欄位順序計算，到期時間
  減首次擁有時間可能超過 TTL；以拋棄式 PostgreSQL 在最大 TTL 下抽樣 20,000 次，失敗 464 次。兩個 INSERT 改為以 CTE
  讀一次時鐘（WP-589）。C2S 的 `bosh_delivery_fences` 的 `first_owned_at` 由後來的 ALTER TABLE 加入、排在最後計算，
  不受影響。
- `northstar-db-it` 沒有加上 `northstar-auth-xmpp`：帳號刪除恢復的分派在擁有 crate 中以單元測試表達（WP-582）。
- RustSec 與 cargo-deny 新增 chrono（RUSTSEC-2026-0543）與 humantime（RUSTSEC-2026-0542）的 unmaintained 公告，兩者都
  不是漏洞。依決定列為例外並計劃遷移（WP-586，見目標架構第 5 節 S37）。

新決定：

- 其他 crate 的測試以 `Config::from_variables`（`test-support`）建構生產設定：變數表明確傳入，經過與 `Config::from_env`
  相同的載入與驗證，不改程序環境（WP-587）。
- 需要同一時間點的欄位在 SQL 中只讀一次時鐘，不靠多個 DEFAULT 或多次 `clock_timestamp()`（WP-589）。

S36 沒有改動根 crate（169 檔 51,681 行不變）。crates 與 tools 新增 6,753 行、刪除 13 行，生產碼的改動只有 WP-589 的兩個
INSERT 與 WP-587 的 `from_variables`；門禁與自測新增 17 行、刪除 846 行，讀 Rust 的 9 支門禁由 6,854 行減為 6,275 行。
workspace 測試由 3,430 個增為 3,463 個（ignored 由 286 個增為 295 個），既有測試名稱不變。

### 5.33 S37 盤點：時間型別遷移（`078cf9b3`）

S36 把 chrono（RUSTSEC-2026-0543）與 humantime（RUSTSEC-2026-0542）的 unmaintained 公告列為例外並計劃遷移（WP-586）。
原計劃（目標架構第 5 節）是 SQLx 改用 `time` feature、51 個 crate 的 `DateTime<Utc>` 改為 `OffsetDateTime`。審計使用處
後改變做法：`OffsetDateTime` 的 Display、serde 與 RFC 3339 文字、可表示的年份範圍（不開 `large-dates` 時為 ±9999）、
閏秒與溢位行為都和 chrono 不同，直接替換會在數百處改變 wire、JSON 與資料庫的位元組，而且無法逐一證明。S37 改為新增
kernel crate `northstar-time`：以 chrono 0.4.45 的名稱與語義提供工作區用到的子集（`DateTime`、`Utc`、`FixedOffset`、
`TimeZone`、`Offset`、`TimeDelta`/`Duration`、`NaiveDate`、`NaiveTime`、`NaiveDateTime`、`SecondsFormat`、`ParseError`、
`MappedLocalTime`/`LocalResult` 與 `format::DelayedFormat`）。曆法換算交給已在 Cargo.lock 中的 `time` 0.3.55
（`large-dates`）；閏秒、±262,143 年的範圍、溢位結果、panic 訊息、Debug 與 Display 文字、RFC 3339 與 strftime 由 chrono
移植（`LICENSE-chrono.txt`）。strftime 只支援工作區用到的項目（字面值、空白、`%%`、`%Y`、`%m`、`%d`、`%e`、`%b`、`%H`、
`%M`、`%S`、`%.f`、`%z`、`%#z`），其他項目格式化失敗、解析回傳 `BadFormat`。serde 與 SQLx 的 PostgreSQL 編解碼在 `serde`、
`postgres` feature 之後，後者改寫自 sqlx-postgres 0.9.0 的 chrono 實作（`LICENSE-sqlx.txt`）。遷移因此只是路徑替換。

| WP | 內容 |
| --- | --- |
| WP-597 | `northstar-time`（原始碼 3,449 行）。證明：`tests/support/evaluate.rs` 以 `include!` 分別對 `northstar_time` 與 chrono 編譯，差分測試以 6 個種子比對 600,000 個生成案例（建構、運算、時間戳、時區對應、格式化、解析、serde、PostgreSQL 位元組、`SystemTime`），26,000 個固定案例的 chrono 結果寫入 `tests/fixtures/chrono-0.4.45.jsonl`。解析輸入依目標解析器的格式成形再少量變異，每個解析器都有成功與失敗的案例。crate 圖：`northstar-time` 只能以 optional 依賴 `sqlx`，啟用 `northstar-time/postgres`（直接或經 feature 轉發）的 crate 必須可依賴 `sqlx` |
| WP-598 | `northstar-db-it` 的 `time_codec` 以真實 PostgreSQL 比對兩個程式庫的 SQLx 編解碼：TIMESTAMPTZ 的編碼（文字、跨程式庫相等、epoch）、NULL、陣列與 DATE；binary 與 text 協定的解碼（text 在 UTC、Asia/Tokyo、America/St_Johns 三個時區），含 BC、262144 年、PostgreSQL 的界限與 infinity。435 筆結果寫入 fixture；資料庫錯誤記為 SQLSTATE 與訊息。列入 `repository-conformance-db-wsl.sh` |
| WP-599 | 55 個 manifest 的 chrono 改為 `northstar-time` 的路徑依賴（chrono 開 serde 的加 `serde`，同表 SQLx 開 `chrono` 的加 `postgres`），SQLx 不再啟用 `chrono`，202 個檔案中 681 處 `chrono::` 改為 `northstar_time::`，其餘原始碼不變，workspace 無警告編譯。Cargo.lock 只有 51 條 workspace 邊改變；fuzz 的 lock 跟進，版本對齊主 lock。XEP 插件門禁允許 `northstar-time` 作為無能力的共享 crate（`northstar-xep-0215` 以它解析 RFC 3339）；以 chrono 命名的兩個輔助函式改名 |
| WP-600 | 凍結：刪除 chrono oracle（差分測試、語料產生器、`time_codec` 的 chrono 一半），兩份 fixture 改為純重播，不能再生成。crate 圖拒絕 workspace crate 以任何方式（含 dev 依賴）依賴 chrono。`cargo tree -i chrono` 只剩 object_store，RUSTSEC-2026-0543、0542 的例外保留，`deny.toml` 與 `.cargo/audit.toml` 的說明改寫 |
| WP-601 | 記錄階段 |
| WP-602 | `THIRD_PARTY_NOTICES.md` 列出 `northstar-time` 移植自 chrono 0.4.45、SQLx 0.9.0 的程式碼（MIT OR Apache-2.0）；兩份授權檔隨主映像（`/usr/share/licenses/northstar/` 下同路徑）與發佈包出貨 |
| WP-603 | `test-mixed-traffic-soak.py` 等待被殺程序的孫程序消失時，`open` 與 `read` 之間被回收的 ESRCH（`ProcessLookupError`）也視為已消失；驗證 WP-602 的離線 CI 碰到一次 |

與計劃的差異：

- 不改用 `OffsetDateTime`：改用以 chrono 為合約的相容 crate，理由見上。`time` 仍是曆法引擎，chrono 不再是工作區的依賴。
- SQLx 不改用 `time` feature：`northstar-time` 自己實作 `Type`、`Encode`、`Decode` 與 `PgHasArrayType`，PostgreSQL 的
  位元組與 chrono 時相同（WP-598）。
- 本機的 PostgreSQL 17 與 CI 的映像建置不同。SQLx 的 `PgDatabaseError` 的 Display 附帶伺服器原始碼行號，第一次 bless 的
  fixture 因此帶了行號；改為記 SQLSTATE 與訊息後重新 bless。

新決定：

- 時間戳一律用 `northstar-time`；workspace crate 直接依賴 chrono 由 crate 圖拒絕（WP-600）。需要 chrono 沒有、或
  `northstar-time` 尚未支援的功能（例如新的 strftime 項目）時，擴充 `northstar-time` 並寫測試，不重新引入 chrono。
- 移除第三方程式庫以凍結的 oracle 結果證明：先讓相容實作與舊程式庫在同一份評估程式上差分比對，再把舊程式庫的結果寫成
  fixture，移除後持續重播。
- 移植進 workspace crate 的第三方程式碼保留原授權檔於該 crate，並列入 `THIRD_PARTY_NOTICES.md`；授權檔隨主映像與發佈包
  出貨（WP-602）。

S37 改動根 crate 9 個檔案（新增 23 行、刪除 20 行，只有路徑）。crates 與 tools 的替換涉及 249 個檔案（新增 728 行、刪除
637 行）；新增的程式碼是 `northstar-time`（原始碼 3,449 行、測試 1,077 行）、`time_codec`（549 行）與 architecture-validator
的規則與測試（225 行），另有兩份 fixture（26,000 行與 435 行）。workspace 測試由 3,463 個增為 3,477 個（ignored 由 295 個
增為 296 個），既有測試名稱不變。

### 5.34 S38 盤點：會話核心收窄（`72361a13`）

S37 後量測 `northstar-stream`：生產碼約 2.4 萬行、48 個內部依賴，是最大的 edge。目標架構 4.3 讓它負責串流協商、SM、
CSI、caps 與分派，這部分符合目標；但 crate 圖有兩處和 4.1 的層級表不一致。其一，驗證器允許每個 context 介面卡依賴
`northstar-stream`，4.1 只允許 `-xmpp`；`northstar-session-postgres` 因此依賴會話核心，只為了 `outbound` 模組（每個會話
的出站佇列 `OutboundSender`、`OutboundItem`、密封的 `AuthControl`、MIX 傳輸交接，以及 `northstar-delivery-core` 持久
投遞型別的轉出）。其二，`northstar-stream` 依賴 `northstar-auth-xmpp` 取得 SASL2 與 IBR 的線路格式，是 edge 依賴介面卡
的例外；這兩個模組除了 stream 只有根 crate 的一個 Stage 4 測試使用。

| WP | 內容 |
| --- | --- |
| WP-604 | `outbound` 原樣移入 `northstar-session-application`（它已有所需的全部依賴），stream 以 `pub use` 保留 `northstar_stream::outbound`，傳輸、`-xmpp` 介面卡與組合根的路徑不變；`northstar-session-postgres` 改用新路徑並移除 stream 依賴（含 test-support）。`send_durable_if_current` 由 `pub(crate)` 改為 `pub`。門禁與兩份文件的檔案路徑跟進 |
| WP-605 | `auth-xmpp` 的 `sasl2`（含解析與測試）與 `ibr` 原樣移為 `northstar_stream::wire::{sasl2, ibr}`；stream 移除 `auth-xmpp` 依賴，`auth-xmpp` 只剩帳號刪除協調與帳號世代拆除，移除只有線路格式使用的 5 個依賴。outbound XML 門禁的零字面值基準跟著檔案移動 |
| WP-606 | architecture-validator：介面卡依賴 `northstar-stream` 限於 `*-xmpp`，刪除 stream 依賴 `auth-xmpp` 的例外，edge 不再依賴任何介面卡。釘住例外的測試改為 `no_edge_may_depend_on_a_context_adapter`，新增 `only_xmpp_adapters_may_depend_on_the_session_core`；`crate-policy.md` 跟進 |
| WP-607 | 記錄階段 |

與計劃的差異：S38 沒有預先列在目標架構第 5 節；它來自 S37 後的量測，修正的是 crate 圖比 4.1 寬的地方，不改變 4.3 的
分工。`muc_delivery`、`local_routes` 的 MUC 路由表與 `auth_publication` 留在 stream：它們是本機路由與傳輸授權，叢集
edge 也要用，放進房間或 auth 的 application 會形成跨上下文的 application 依賴。

新決定：

- 只有 `-xmpp` 介面卡可以依賴 `northstar-stream`；持久化與物件儲存介面卡需要會話型別時，型別屬於 session 上下文的
  application 或 core（WP-604、WP-606）。
- 會話核心執行的協商，其線路格式放在 `northstar_stream::wire`；edge 不依賴任何介面卡（WP-605、WP-606）。

S38 改動根 crate 1 行（Stage 4 測試的路徑）。crates 與 tools 涉及 28 個檔案（新增 215 行、刪除 187 行），幾乎全是搬移與
路徑；生產碼的行為不變。`northstar-stream` 的內部依賴由 48 個減為 47 個，`northstar-session-postgres` 不再依賴 edge，
`northstar-auth-xmpp` 少 5 個依賴。workspace 測試由 3,477 個增為 3,478 個（ignored 296 個不變），搬移的 23 個測試只換了
所屬的測試二進位。

### 5.35 S39 盤點：依賴圖衛生（`6425cc21`）

S38 後以 `cargo metadata` 與原始碼比對整個 crate 圖，找出三類殘留。其一，S16 刪除 `services/*` 時保留的 5 個
`foundation-*` crate（`foundation-postgres`、`-db-test`、`-eventing`、`-eventing-postgres`、`-kms`，合計 1,363 行、12 個單元
測試）此後沒有任何 workspace 成員、腳本或 CI 工作使用，但 3 份現行文件仍把它們寫成正在執行的設計：遷移政策說啟動時以
`foundation-postgres::verify_migrations` 校驗發佈清單，金鑰管理說所有金鑰都在 `foundation-kms` 提供者與 SPIFFE 身分之後，
資料庫不變式說明指向 `foundation-db-test` 的模型。其二，12 個 manifest 宣告了 16 個沒有任何原始碼使用的依賴。其三，
兩個一次性產物留在 crate 目錄：`northstar-xep-0357` 的 `strip_serde.ps1`（已執行過，留下沒有任何 `cfg` 使用的 `serde`
feature）與 `northstar-auth-core` 下的舊 `Cargo.lock`（workspace 成員的 lock 會被 cargo 忽略，但依賴掃描工具仍會讀它）。

| WP | 內容 |
| --- | --- |
| WP-608 | 刪除 5 個 `foundation-*` crate 與其 workspace 成員；catalog、編譯期依賴圖與 Cargo.lock 重新產生（493 → 488 個套件）。architecture-validator 不再把 `foundation-` 前綴視為專案 crate，`generate-crate-catalog.mjs` 刪除已無對象的 `foundation-` 與 `service-` 擁有者規則 |
| WP-609 | 依程式碼改寫 3 份文件：`docs/database/migration-policy.md`（內嵌的 `MIGRATOR`、產生的 SHA-384 帳本清單與其 CI 檢查、`migrate` 指令的角色、鎖與 schema 擁有者檢查、`attest_runtime_role` 與 `verify_schema` 兩道啟動校驗、共用的 SQLSTATE 判斷）；`docs/security/key-management.md`（掛載的 `*_FILE` 祕密清單、讀檔規則、分離檢查與各輪替程序的位置）；`tests/database-invariants/README.md`（每類不變式由哪個套件與 CI 工作測試） |
| WP-610 | 移除沒有原始碼使用的依賴：根 crate 的 `envy`；`abuse-application` 的 `hmac`、`northstar-xmpp-types`；`message-postgres`、`muc-xmpp` 的 `sha2`；`room-postgres` 的 `northstar-session-core`；`roster-core`、`session-core`、`upload-core` 的 `northstar-xmpp-types`；`upload-application` 的 `northstar-time`、`northstar-xmpp-types`、`zeroize`；`upload-storage` 的 `thiserror`；`s2s` 的 `arc-swap`；`xep-0357` 的 optional `serde` 與其 feature。刪除 `strip_serde.ps1` 與 `northstar-auth-core/Cargo.lock` |
| WP-611 | 記錄階段 |

與計劃的差異：S39 沒有預先列在目標架構第 5 節，它來自 S38 後的量測。掃描報告的 `rustls-webpki`（`northstar-s2s`、
`northstar-security`）是誤報：程式碼以函式庫名稱 `webpki` 使用它，保留。根 crate 看似未使用的 XEP 插件依賴是 XEP 插件
門禁要求的組合根接線，保留。各 crate 的 `MIGRATION.md` 是搬移紀錄，其中的依賴清單不跟著改。

尚未處理：S16「保留」列中的 `catalog/key-classes.yaml`、`topics.yaml`、`rpc-authorization.yaml`、Kafka 政策產生器、
`deploy/spire` 仍描述微服務時代的設計；`key-classes.yaml` 沒有任何工具讀取，Kafka 政策產生器仍在 CI 中執行。改寫後的
金鑰管理文件不再以 `key-classes.yaml` 為權威清單。

新決定：

- workspace 成員只放在 4.1 的層級目錄中，crate 名稱一律以 `northstar-` 開頭；驗證器與 catalog 產生器不保留其他前綴的
  規則（WP-608）。
- 現行文件描述的設計必須有程式碼對應；程式碼刪除時，描述它的現行文件同時改寫或刪除（WP-609）。
- manifest 只宣告原始碼實際使用的依賴；只為啟用 feature 而存在的依賴要在 manifest 註明用途（WP-610）。

S39 刪除 crates 與 tools 下 2,310 行（5 個 crate 1,443 行、舊 lock 840 行、腳本 8 行、依賴 19 行），新增 1 行；根 crate
只少 1 行 manifest。workspace 測試由 3,478 個減為 3,466 個（ignored 296 個不變），減少的 12 個都屬於被刪的 crate。
Cargo.lock 由 493 個套件減為 488 個。

### 5.36 S40 盤點：微服務時代殘留清除（`5b1cd3e2`）

S39 的盤點（5.35）列出 S16「保留」列中仍描述微服務設計的項目。S40 逐項確認讀取者：伺服器只有一個 PostgreSQL 資料庫，
角色見 `docs/DATABASE_ROLES.md`；沒有 Kafka、SPIRE 或 OTLP 用戶端。`db-bootstrap` 依 `data-ownership.yaml` 為每個服務的
邏輯資料庫產生五角色 SQL，`restore-verifier` 檢查這些資料庫的還原順序，`kafka-policy-generator` 依 `topics.yaml` 產生 Kafka
ACL；CI 執行這三個工具，但產出寫到暫存目錄後丟棄。架構驗證器讀 `data-ownership.yaml` 只為畫出服務、部署單元與資料庫之間的
data-access 圖，沒有任何檢查或文件使用這張圖。`key-classes.yaml`、`rpc-authorization.yaml`、`deploy/spire`、
`deploy/otel-collector` 與 `docs/database/role-model.md`、`backup-restore.md`、`docs/eventing/partitioning.md` 沒有任何讀取者
或連結。

| WP | 內容 |
| --- | --- |
| WP-612 | 刪除 3 個工具（647 行，含 4 個單元測試）、它們讀取的 3 份 catalog 與兩個 CI 步驟；architecture-validator 刪除 ownership catalog 的讀取與 data-access 圖，只寫編譯期圖的 DOT、Mermaid、JSON，刪除只是兩張圖合併副本的 `graphs.json`；`docs/architecture/README.md` 跟進。Cargo.lock 由 488 個套件減為 485 個 |
| WP-613 | 刪除 `key-classes.yaml`、`rpc-authorization.yaml`、`deploy/spire`、`deploy/otel-collector` 與 3 份描述微服務設計的文件；現行設計分別在 `docs/security/key-management.md`（WP-609）、`docs/DATABASE_ROLES.md`、`docs/BACKUP_SECURITY.md`。目標架構 4.2 的資料表歸屬不再以 `data-ownership.yaml` 為起點 |
| WP-614 | 記錄階段 |

與計劃的差異：S40 沒有預先列在目標架構第 5 節，它接續 S39 的盤點。ADR 0002–0007 已在 S16 標為 superseded，作為決策紀錄
保留；凍結的 Stage 4 工具中的路徑清單是歷史快照，不改。

新決定：

- `catalog/` 中的每份目錄都要有讀取它的工具或檢查；只被文件引用、沒有程式碼對應的目錄刪除（WP-612、WP-613）。
- CI 步驟必須判定結果；只產生輸出再丟棄、驗證的對象又沒有執行期對應的步驟刪除（WP-612）。
- 提交的產生物要有消費者；架構驗證器只產生編譯期 crate 圖（WP-612）。

S40 刪除 14,443 行、新增 23 行，其中 11,160 行是產生的圖、2,320 行是 catalog、647 行是 3 個工具，其餘是文件、驗證器
（新增 13 行、刪除 74 行）、CI 與 manifest。workspace 測試由 3,466 個減為 3,462 個（ignored 296 個不變），減少的 4 個都屬於
被刪的工具。`catalog/` 剩下 `crates.yaml`、`runtime-experiments.json`（含 schema）、`source-role-splits.json`、
`source-structure-baseline.json`，都有檢查讀取。

### 5.37 S41 盤點：根 crate 測試碼遷出（`d331867e`）

S40 後根 crate 的 `src/` 有 51,684 行 Rust，其中約 36,000 行只在測試中編譯：`src/xmpp`（S32 起只在測試中編譯）、
`src/stage4_replay` 與 `src/direct_replay`，共 358 個測試。它們經各上下文 crate 提供的 port 驅動協定處理，不使用組合根
的任何型別，根 crate 因此宣告 28 個 dev 項目與 4 個只有這些測試使用的正式依賴。S41 先做唯讀審計（WP-616）：逐一把
測試分為擁有者測試或跨上下文重播，列出名稱對應、每個目的地需要的 dev 依賴與可見性，以及要改的門禁、腳本與文件。
搬移只改匯入路徑，測試本體逐一比對後不變。

| WP | 內容 |
| --- | --- |
| WP-615 | backup 映像檔安裝完整的 `northstar-server` 二進位檔，卻只帶 `LICENSE` 與 `THIRD_PARTY_NOTICES.md`；補上 webauthn-rs、OpenSSL 與 chrono、SQLx 移植碼的授權檔。`release-image-check.py` 檢查兩個帶二進位檔的映像檔，`test-release-package.py`（CI 執行）在任一 Dockerfile 漏複製時失敗。`pool.rs` 與邊界門禁的註解改為 SQLx 0.9，行為已對照 0.9 原始碼確認 |
| WP-616 | 唯讀審計：358 個測試的分類與名稱對應、各目的地的 dev 依賴與可見性、要改的引用 |
| WP-617 | 27 個直接訊息測試移入 `northstar-message-xmpp` 的 `messaging::direct_{preparation,continuation,workflow}_tests` |
| WP-618 | 38 個 MUC 與聯邦 MUC 測試移入 `northstar-muc-xmpp` 的 `protocol_regression_tests`；PostCommitPlan 的順序測試移入 room 應用層；與應用層 `post_commit_plan_is_bounded_and_sealed` 斷言相同的容量測試刪除；根 crate 的聯邦 MUC 測試外殼刪除。`northstar-archive-postgres` 以 SQLx 解碼 `northstar-time` 的時間戳，卻只把它列為沒有 postgres feature 的 dev 依賴，只在同一建置中有其他 crate 啟用該 feature 時才能編譯；改為啟用 postgres 的正式依賴 |
| WP-619 | MIX 測試依擁有者分開：69 個進 `northstar-mix-xmpp`，10 個 retained-owner 測試進 room 應用層的 `mix_service`，3 個 IQ relay 並行測試進 room core 的 `mix_iq_relay`，2 個出席測試進 stream 的會話表；`mix-settlement-owner` 實驗改由 MIX 介面卡執行 |
| WP-620 | 其餘 207 個測試（saved-case 重播與其夾具、Stage 4 擷取介面卡、native/frame harness）原樣移入 `tools/northstar-test-harness/tests/saved_replay`：一個整合測試目標，模組結構不變，測試名稱保留 `stage4_replay::...`、`xmpp::protocol::...`。根 crate 刪除 serde、sha2、`northstar-xml-builder`、`northstar-xep-catalog` 與 22 個 dev 項目，只保留自身 node 測試用到的 6 個 test-support dev 依賴；Makefile、`release-preflight.sh`、`verify-wsl.sh` 加上 `--workspace`；架構、XML 與模組展開門禁改指新路徑，原始碼結構基準刪除搬走的根檔案 |
| WP-621 | CODEOWNERS、CONTRIBUTING、ARCHITECTURE、PROGRAM_RESPONSIBILITIES、message-execution、TRACEABILITY、SASL2 證據與 16 個 manifest 的 test-support 註解改指新位置；CONTRIBUTING、RELEASE_CHECKLIST、`scripts/README.md` 的指令加上 `--workspace`；刪除不控制任何程式碼、也已無人啟用的 `northstar-auth-xmpp` test-support feature |
| WP-622 | `test-ocsp-stapling.sh` 仍以 `--bin northstar-server` 選擇早已移到 `northstar-s2s` 的兩個出站 OCSP 測試，執行 0 個測試也不失敗；改為 `-p northstar-s2s`，本機執行兩個測試通過 |
| WP-623 | 記錄階段 |

與計劃的差異：審計建議 direct 與 Stage 4 重播各一個目標，但兩者共用 `xmpp` 下的擷取介面卡與 ordinary 控制，分開就要
複製或抽出共用模組；S41 只做機械搬移，放在同一個目標。審計建議 21 個訊息測試放在 message 應用層的整合測試目標並以
dev 自我依賴啟用 test-support；它們驅動的是介面卡，因此改為 `northstar-message-xmpp` 的單元測試，不需要自我依賴。審計
建議在 `scripts/fixtures` 加入 `scripts/lib/stage4_saved_case.py` 的歷史快照並改 CI；該檔沒有修改，位元組仍是 historical75
綁定的版本（6,331 bytes），因此不需要快照，它記錄的 `src/stage4_replay/fixtures` 路徑與其他凍結工具一樣是歷史快照。
審計列出根 crate 保留 5 個 dev 項目；`src/node/session_key_tests.rs` 還用到 stream test-support 的
`SuspendedMucEndpoint::new`，實際保留 6 個。

尚未處理：`docs/MODULARIZATION_PROGRESS_REPORT.md` 與 `docs/LIBRARY_SPLIT_LEDGER.md` 仍以 `src/xmpp` 等舊路徑描述模組化
進度。原始碼結構門禁只掃描根 crate 的 `src/`，搬到 `tools/` 的 `stage4_replay.rs`（4,521 行）與 `compact.rs`（3,431 行）
不受測試檔 3,000 行的預算約束。

新決定：

- 根 crate 的 `src/` 只放組合根（`main.rs`、`node`、`runtime`）與它自己的測試。擁有者的測試放在擁有者 crate 中實作旁，
  跨多個上下文的重播放在 `northstar-test-harness` 的整合測試目標（WP-617–620）。
- `default-members` 是根 crate，文件與腳本中的整體品質指令一律帶 `--workspace`（WP-620、WP-621）。
- 每個 crate 必須能以 `cargo test -p <crate>` 單獨建置，不依賴 workspace 的 feature 合併（WP-618）。
- test-support feature 的註解寫明實際使用者；沒有使用者、也不控制任何程式碼的 feature 刪除（WP-621）。

S41 後根 crate 的 `src/` 由 51,684 行減為 15,487 行：6,511 行測試進入 6 個擁有者 crate，29,668 行進入 `saved_replay`。
根 crate 的測試由 423 個減為 65 個，`northstar-test-harness` 增加 207 個。workspace 測試由 3,462 個減為 3,461 個（ignored
296 個不變），名稱依路徑對應後與基準相同；減少的 1 個是刪除的重複測試。Cargo.lock 仍是 485 個套件。

### 5.38 S42 盤點：門禁再審計（`10028dc0`）

S35、S36 把可改寫的門禁檢查改寫成擁有者測試後，S37–S41 又移動了大量程式碼。讀 Rust 原始碼的門禁因此可能留下讀不到
東西、與 crate 圖或其他檢查重複、或已由新測試涵蓋的檢查。S42 先做兩份唯讀審計，再依審計刪除檢查、補上擁有者測試。

審計 A（WP-624）逐段分類 `check-architecture-boundaries.mjs` 的 227 段（3,043 行）與 `check-execution-boundaries.mjs`
的 81 段（562 行）。架構門禁中 124 段是結構規則、48 段檢查組合根接線、26 段是基礎設施、3 段是 S36 的 hook 案例；4 段
空轉、18 段與 crate 圖或其他檢查重複、3 段已有測試涵蓋、1 段可改寫為測試。執行門禁中 16 段空轉（只釘住測試專用的事實
型別），其餘是結構、接線、基礎設施與 hook。審計 B（WP-625）處理其他 17 支能讀 Rust 內容的門禁，以邏輯檢查組計：3 組
空轉、6 組重複、13 組已涵蓋、2 組可改寫為測試，另有 62 組結構規則、14 組組合根接線、13 組 SQL 與目錄、22 組基礎設施；
並量測結構門禁未涵蓋的範圍與 5.37 列出的兩份過時文件。

| WP | 內容 |
| --- | --- |
| WP-624 | 唯讀審計架構與執行門禁：逐段分類、已涵蓋與空轉的證據、刪除範圍、擁有者測試提案與執行門禁自測的案例帳 |
| WP-625 | 唯讀審計其他 17 支讀 Rust 內容的門禁、結構門禁的範圍與 `MODULARIZATION_PROGRESS_REPORT.md`、`LIBRARY_SPLIT_LEDGER.md` |
| WP-626 | 7 個型別探針：auth core 的密碼憑證與 auth postgres 的預備憑證有自訂 Drop（`T: Drop` 約束）；BOSH 的回應續傳與 message 應用層的已套用直接訊息不可 Clone（固有方法探針）；abuse 政策的 `policy` 帶明確的訊息突發輸入（函式指標簽章）；abuse guard 只保留可選的共享持久化 port，abuse postgres 介面卡持有連線池（欄位型別存取函式） |
| WP-627 | 6 個擁有者測試：stream 會話表的 Pending 路由移除拒絕不同身分、只通知被移除的路由；room 應用層的 MIX 重試完成只在終止或路由喚醒時發布本地提交（測試 repository 補上 `retry_mix_delivery`）；session 應用層的 ReplayService 保留傳輸需要的 6 個方法；config 的維護輸入與保留政策、operations 應用層的保留 context、pubsub 應用層的訂閱清理 context 以不帶 `..` 的完整解構列出審閱過的欄位 |
| WP-628 | `northstar-pubsub-application` 的 `lib.rs`（1,548 行）與 `northstar-delivery-core` 的 `bosh_ownership/response.rs`（1,830 行）的內嵌測試模組移為子檔 `tests.rs`，只移動、不改測試；兩檔降為 1,205 與 1,078 行 |
| WP-629 | 架構門禁刪除空轉、重複與已涵蓋的檢查，以及 WP-626 取代的自訂 Drop 檢查和只為它們存在的綁定；一則訊息與一則註解縮小為實際檢查的內容。3,043 行減為 2,892 行 |
| WP-630 | 執行門禁刪除 16 段空轉的測試事實釘選、只檢查測試選擇的驗證器，以及 WP-626 取代的 BOSH 回應續傳 Clone 檢查；562 行減為 456 行，自測由 138 個案例減為 77 個 |
| WP-631 | 資料庫角色、遷移版本、abuse、准入、子伺服器、會話生命週期、聯邦路由、OMEMO 與文件一致性 9 支門禁刪除空轉、重複、已涵蓋與由 WP-626、WP-627 取代的檢查，以及只供它們使用的讀取，共 214 行；自測刪除 18 個案例 |
| WP-632 | 結構門禁改為掃描 `src/`、`crates/` 與 `tools/`（略過 `target/` 與 `.git/`），掃描根讀不到即失敗；`tools/northstar-db-it/src` 與 `protocol_regression_tests` 目錄算測試碼。基線加入 4 個既有超標檔：`northstar-protocol-runtime` 的 `caps.rs`（1,574 行）、`northstar-cluster` 的 `tests.rs`（3,222 行）與 `saved_replay` 的 `stage4_replay.rs`（4,521 行）、`compact.rs`（3,431 行） |
| WP-633 | 改寫 `MODULARIZATION_PROGRESS_REPORT.md`（現況、它不宣稱的事項與各自的追蹤位置、完成條件）與 `LIBRARY_SPLIT_LEDGER.md`（層級、XEP 函式庫與開關、測試位置），舊版以固定提交的連結保留 |
| WP-634 | 記錄階段 |

與計劃的差異：審計 A 提議以 19 個需要 PostgreSQL 的 `northstar-db-it` 案例取代架構門禁中 8 行的 MIX producer 介面卡
轉發檢查。介面卡方法逐一轉發到對應交易是一對一的結構對應，交易本身已由 `producer_conformance` 直接測試；為 8 行的
結構檢查加 19 個資料庫案例不划算，這段檢查保留，其餘 13 個測試照審計補上。審計 B 有四處行號邊界與原始碼差一行：
MV05 包含它上一行的註解，MV08 的最後一行是保留的 MV09 的開頭，MV14 只刪清單運算元而保留迴圈的 `do`，AD03 的最後
一行是保留的輔助函式的右括號；依實際範圍刪除。

尚未處理：`docs/MODULARIZATION_EXECUTION_PLAN.md`（1,027 行）仍是重構前的執行計劃，文件一致性檢查、
`LOCAL_VM_QUALIFICATION.md` 與本文都引用它。S36 的 6 個 hook 案例，以及需要生產暫停點才能確定交錯的 caps 原子替換、
啟用在儲存後的回滾，仍由門禁以結構方式檢查。

新決定：

- 讀原始碼的門禁只保留 crate 圖與測試表達不了的規則：結構規則（清單、匯入、欄位、文件同步）、組合根接線、SQL 與
  目錄、基礎設施，以及不為測試加 hook 的案例。行為與型別形狀由擁有者 crate 的測試表達：不可 Clone 用固有方法探針，
  自訂 Drop 用 `T: Drop` 約束，函式簽章用函式指標賦值，欄位清單用不帶 `..` 的完整解構（WP-626、WP-627）。
- 結構門禁的行數預算涵蓋 workspace 的全部 Rust 原始碼：`src/`、`crates/` 與 `tools/`；`fuzz/` 有自己的 manifest，
  不在範圍內（WP-632）。
- 現行文件只描述現況；過去的狀態以固定提交的連結保留（WP-633）。

S42 後讀 Rust 的門禁淨減 471 行（架構 151 行、執行 106 行、其他 9 支 214 行），自測減少 218 行、79 個案例。workspace
測試由 3,461 個增為 3,474 個（ignored 296 個不變），新增的 13 個都是擁有者測試，原有名稱不變。結構門禁掃描 1,431 個
檔案，4 個既有超標檔記錄在基線。Cargo.lock 仍是 485 個套件。

### 5.39 S43 盤點：執行計劃與超標檔（`bdaff32d87ca4f38e0291ba2c779b5cb547abe71`）

S42 結束時留下兩件事：`docs/MODULARIZATION_EXECUTION_PLAN.md`（1,027 行）仍是重構前的執行計劃；結構門禁擴及 `crates/`
與 `tools/` 後，基線記錄 4 個既有超標檔。S43 先唯讀審計執行計劃，同時只移動地拆分 4 個檔案，再清空基線、改寫計劃。

審計（WP-635）逐段標記計劃內容：已完成、被 S16–S42 取代、事實過時、規則已在其他文件說明，或仍開放。第 3 節的現況、
第 4 節的目標職責與第 5 節的 Phase A–F 已過時或被取代；第 2 節的教訓與第 6 節的驗收清單大多在其他文件有規則，但有幾條
沒有其他通則；C1、C2 的結構工作已完成，語義上的退出審查仍開放；R1–R3 與 8.2 的七個外部門禁仍開放，各有追蹤位置。
計劃有 2 個連到 8.2 錨點的深層連結、文件一致性檢查要求 `docs/README.md` 的狀態表直接連到它，凍結的 handoff 也連到它。

| WP | 內容 |
| --- | --- |
| WP-635 | 唯讀審計執行計劃：逐段分類與證據、引用它的文件與檢查、改寫建議（審計報告不入庫） |
| WP-636 | `northstar-protocol-runtime` 的 `caps.rs`（1,574 行）依職責拆出 `cache_index.rs`（226 行）、`federated_gate.rs`（109 行）、`pending_index.rs`（172 行）與 `resource_index.rs`（648 行），父模組以 `pub use` 保留公開路徑，降為 458 行；架構門禁對它的讀取改用 `readProductionModule`，讀到子檔 |
| WP-637 | `northstar-cluster` 的 `tests.rs`（3,222 行）依主題移為 7 個子模組：`delivery_contracts`、`direct_commit_recovery`、`health_and_listener`、`instance_authority`、`redis_soft_state`、`signed_envelopes`、`stanza_delivery`（298–760 行），父檔留下共用的輔助函式，降為 108 行；76 個測試依新路徑改名，`muc-cluster-wsl.sh` 的兩個選擇器跟著更新 |
| WP-638 | `saved_replay` 的 `stage4_replay.rs`（4,521 行）拆出 `saved_dispatcher.rs`（1,005 行）、`case_validation.rs`（910 行）與 `envelope.rs`（206 行），父模組以 `pub(crate) use` 保留舊路徑，降為 2,420 行；測試名稱不變 |
| WP-639 | `stage4_replay/compact.rs`（3,431 行）的支援程式碼移到 `compact/` 下的 `parser.rs`、`canonical.rs`、`framing.rs`、`identities.rs` 與 `scalars.rs`（58–388 行），降為 2,459 行；測試名稱不變 |
| WP-640 | 結構門禁的超標基線清空：掃描 1,450 個檔案，沒有超標檔 |
| WP-641 | 改寫 `docs/MODULARIZATION_EXECUTION_PLAN.md` 為現況指南：依賴方向與現況文件表、邊界規則與每個 packet 的驗收清單、仍開放的語義工作與它們的追蹤位置、其他文件沒有完整說明的交易與復原規則、原樣保留標題的 8.2 外部門禁，以及可選的 XEP 範圍；舊版以 25e6c3c 的固定連結保留。`docs/README.md` 與本文的說明跟著更新 |
| WP-642 | 記錄階段 |

拆分規則：只移動，`check-move-only.mjs` 比對每個拆分前後的項目多重集合；原本私有的項目在子模組改為 `pub(super)`，原本
`pub(super)` 的改為 `pub(in 祖父模組)`；`macro_rules!` 依文字順序生效，用到巨集的子模組宣告在巨集之後。

與計劃的差異：審計建議把目標架構第 2 節與第 5 節「與其他計劃的關係」中對 C1、C2、D1 與 R1–R3 的描述標為歷史排程。
改寫後的計劃仍以這些名稱追蹤它們，兩處描述仍然正確，所以沒有改。

尚未處理：C1、C2 的語義退出審查、R1–R3 與 8.2 的七個外部門禁仍開放，追蹤位置見執行計劃。S36 的 6 個 hook 案例仍由
門禁以結構方式檢查。

新決定：

- 結構門禁的基線沒有例外；任何 Rust 檔超過預算都要先拆分（WP-640）。
- 執行計劃只記錄仍開放的語義工作、邊界規則與發布驗證門禁；已完成的階段記錄在本文（WP-641）。

S43 後最大的生產檔是 `northstar-listener` 的 `listener.rs`（1,492 行），最大的測試檔是 `stage4_replay/tests.rs`（2,742
行）。workspace 測試仍是 3,474 個（ignored 296 個），76 個依路徑改名，其餘名稱不變。Cargo.lock 仍是 485 個套件。

### 5.40 S44 盤點：C1 語義退出第一批（`dfb0194d90fe2fc12885d3ebc4f5c6608a62da0f`）

S43 後 C1（PubSub/PEP）與 C2（Archive/MAM）的結構搬移已完成，語義退出審查仍開放。S44 先唯讀審計兩個上下文，同時只移動地
拆分 stream 的 `misc.rs`，再依 C1 審計修正並發讀寫可能回傳混合狀態、或以已撤銷的帳號身分寫入的路徑。C2 的修正排在下一階段。

C1 審計（WP-643）逐一列出服務節點、PEP、Private XML、profile 與投遞的讀寫路徑，檢查每條路徑的快照、交易與鎖順序，提出 16 項
發現：查詢分多次讀取授權事實與資料列（C1-01–05、C1-11、C1-13）、自動建立節點與發布分成兩個交易（C1-06）、選項與寫入前提在交易
外決定（C1-07–09）、兩種帳號寫入沒有 generation fence（C1-10），以及投遞受眾、權威型別、隱私租約與時鐘來源（C1-12、C1-14–16）。
C2 審計（WP-644）提出 15 項，涵蓋 MUC 與 MIX 的讀取授權、個人封存的偏好取樣、tombstone、legal hold、outbox 配額與 MAM 關閉時的
附屬介面。

| WP | 內容 |
| --- | --- |
| WP-643 | 唯讀審計 C1：操作清單、快照與競態分析、交易與鎖順序、命令／查詢分離，16 項發現與 4 個工作包（審計報告不入庫） |
| WP-644 | 唯讀審計 C2：查詢清單、tombstone 與刪除、競態分析，15 項發現與工作包（審計報告不入庫） |
| WP-645 | `northstar-stream` 的 `protocol/misc.rs`（1,429 行）依職責拆出 `account.rs`（770 行）、`binding.rs`（359 行）與 `delivery_settings.rs`（313 行），只移動；父模組降為 19 行，公開路徑不變 |
| WP-646 | 發布到不存在的服務節點時，建立節點與發布在同一個交易：名稱與擁有者配額、節點與從屬、授權、項目與兩個事件一起提交，任何發布失敗整批回滾（C1-06）。鎖順序：擁有者配額 seed 0 → 建立者儲存 seed 1 → G → A → E |
| WP-647 | 服務節點的項目 GET（葉節點與集合）與訂閱選項 GET 由一個唯讀快照回答；快照的第一個語句取 `statement_timestamp()`，所有租約與轉址判斷用同一時刻。存取判斷移到 core 的 `item_retrieval_access`（C1-01、C1-02） |
| WP-648 | 服務節點的 disco#info、disco#items 與以節點篩選的自身訂閱／從屬清單由一個快照回答，找不到節點時在同一快照內判斷轉址（C1-04） |
| WP-649 | PEP 的 C2S 與 S2S 項目讀取、節點與帳號探索、擁有者訂閱清單由一個快照回答，存取規則移到 core 的 `pep_read_access`；明確建立 PEP 節點在擁有者 advisory 鎖後以 `users FOR SHARE` 檢查帳號仍啟用、auth generation 未變（C1-03、C1-10 的 PEP 部分） |
| WP-650 | MIX 頻道與聯邦 PAM 的 vCard-temp／vCard4 轉送在一個快照內讀取參與者、PAM、封鎖、偏好與 profile；可見性規則不變，不加 PEP 節點 ACL（C1-13） |
| WP-651 | Private XML GET 一次讀取全部要求的元素與舊版書籤投影；一般 SET 在既有的 `users FOR UPDATE` 檢查 username、auth generation 與啟用狀態，不符時回滾並回 not-authorized（C1-11、C1-10 的 Private XML 部分） |
| WP-652 | 記錄階段 |

快照規則：回答需要多個事實的查詢使用一個 `REPEATABLE READ READ ONLY` 交易，沿用既有的 SQL 語句，不取列鎖或 advisory 鎖；每個
快照都有在唯讀連線上執行的資料庫測試，以及在讀取中途提交撤銷與新資料的並發測試。穩定狀態下的 XML、錯誤條件、子元素順序與
RSM 游標不變。

與審計的差異：審計把 C1-10 列為一項；它的兩種寫入分屬 PEP 與 Private XML，分別在 WP-649 與 WP-651 修正。

尚未處理：C1 的 presence 重播與其隱私租約副作用（C1-05、C1-15）、訂閱選項的修補語義與交易外的快速路徑（C1-07）、PEP 發布與
擁有者表單的政策位置（C1-08）、一般寫入的前提（C1-09）、頭像快取的 fence（C1-12）、port 中的正規化權威型別（C1-14）與注入的
時鐘和 ID（C1-16）。C2 的 MUC／MIX 讀取授權、查詢路由、記錄政策與 MAM 關閉時的附屬介面排在下一階段；需要產品決策的 4 項
（MIX 個人副本的撤回、legal hold 與撤回的顯示、outbox 配額 fence、聯邦 MUC 的 MAM 投影格式）記錄在[已知問題](../KNOWN_ISSUES.md)
（`ARCH-MIX-TOMBSTONE`、`ARCH-LEGAL-HOLD-DISPLAY`、`ARCH-OUTBOX-QUOTA`、`ARCH-MUC-MAM-PROJECTION`）。

新決定：

- 自動建立節點的發布失敗時整批回滾，不保留空節點（WP-646）。
- 帶帳號身分的寫入在既有鎖順序內檢查 id、username、auth generation 與啟用狀態，不符時回滾，以該路徑既有的未授權回覆回應
  （WP-649、WP-651）。
- 審計中改變產品行為或線上格式的項目不在修正 WP 中自行決定，先記錄在已知問題。

S44 後最大的生產檔仍是 `northstar-cluster` 的 `listener.rs`（1,492 行），最大的測試檔仍是 `stage4_replay/tests.rs`
（2,742 行）。workspace 測試由 3,474 個增為 3,528 個（ignored 由 296 個增為 329 個），原有名稱不變。Cargo.lock 仍是 485 個
套件，沒有新的 migration。

### 5.41 S45 盤點：C2 語義退出（`761bb5e509ad584fca4fba7281724a3b3f677c0e`）

S44 的 C2 審計（WP-644）提出 15 項發現。S45 修正其中不需產品決策的 10 項，以資料庫測試固定 C2-09 與 C2-12 描述的目前
行為，並補上 S44 留下的一個 cfg 缺漏（WP-660）。需要產品決策的 4 項（C2-08、C2-09、C2-10、C2-13）仍記錄在
[已知問題](../KNOWN_ISSUES.md)。

| WP | 內容 |
| --- | --- |
| WP-653 | MUC MAM 的 joined 判斷改為確切的持久 occupancy（room、incarnation、connection、active／suspended、資料庫時鐘上的租約），SQL 與叢集查詢共用；本地與聯邦的頁面、表單與 metadata 在封存讀取的同一快照檢查房間設定、從屬與 occupancy，鎖定的房間在到期前只對設定擁有者可見。個人頁面與 metadata 在一個唯讀快照內先檢查帳號 id、username、auth generation 與啟用狀態，偏好 SET 先以 `FOR SHARE` 鎖定帳號列（C2-01–03） |
| WP-654 | `MixMamReadRepository` 擁有 MIX MAM 的兩條路徑。本地讀取是一個唯讀快照：帳號、頻道授權、可見性、ID 解析、計數、分頁與索引；頻道不存在回 item-not-found，被拒的請求者回 forbidden，格式錯誤時亦同。聯邦查詢在 mutation replay 之前分派，以 READ COMMITTED 執行，第一個語句以 `FOR SHARE` 鎖定頻道列，回覆批次在既有 outbox advisory 鎖下整批入列；配額拒絕整批回滾。要求的 ID 先在可見範圍解析，再套用 with／start／end（C2-04–06） |
| WP-655 | 訊息邊界只依提示與加密規則建立型別化的封存候選；歷史交易在既有帳號 fence 之後以一個語句讀取所有候選擁有者的偏好與名冊事實，只寫入准許的投影，`mam_backed` 與 `archive_written` 由實際寫入的列推導。本地、出入站 S2S、volatile 投遞與 members-only 直接邀請都走這條路徑（C2-07） |
| WP-656 | 渲染命令攜帶 `MixPublisherIdentity`（封存 JID 可見性、暱稱、參與者 ID）；儲存交易讀取鎖定的頻道列與發布者的成員資格、暱稱和投遞偏好，撤回時鎖定目標並檢查作者或管理者權限，不符時在任何寫入之前以 `IdentityPolicyChanged` 回滾；adapter 重讀並渲染一次，再次不符回既有的 cancel／conflict（C2-11） |
| WP-657 | 邊界只傳由 stanza 推導的封存資格與封存 payload；討論 admission 從已鎖定的 room 列讀取 `logging_enabled`，回傳 `MucDiscussionAdmission::Stored { id, archived }`，反射的 stanza-id 依實際結果決定。獨立的主旨變更同樣從鎖定的列讀取；叢集主旨保留 config-version fence 與 digest 輸入，升級前記錄的重放身分不變（C2-14） |
| WP-658 | 節點建構從解析後的功能圖讀取有效的 XEP-0313 設定並放入 `PublicDiscoveryPolicy::mam_enabled`，stream 透過 `SessionAccountHost::mam_enabled` 讀取同一值。MAM 關閉（明確關閉或經 XEP-0059 連帶關閉）時不註冊 `/api/v1/history`，Bind2 不查封存邊界、不輸出 MAM metadata、不啟用 catch-up；封存保留仍依程序角色執行（C2-15） |
| WP-659 | 只加資料庫測試，不改產品碼：MIX 與個人 MAM 在錨點前後刪除列時的前後分頁、存活與已刪除的游標、OFFSET 跳過、計數與索引；同時間戳的計數修剪依儲存 UUID 保留；legal hold 期間撤回個人與 MUC 訊息以 SQLSTATE 55000 失敗，MAM、HTTP 歷史與治理匯出保留原文，解除後重試成功並出現 tombstone（C2-09、C2-12） |
| WP-660 | `northstar-pubsub-postgres` 的 `vcard.rs` 只在 test-support 使用 `PgPool`；import 加上相同的 cfg，不啟用 test-support 的建置與 clippy 不再出現 unused import |
| WP-661 | 記錄階段 |

讀寫規則：

- 本地 MAM 讀取使用一個 `REPEATABLE READ READ ONLY` 交易，第一個語句檢查帳號 id、username、auth generation 與啟用狀態，再做
  房間或頻道授權與封存讀取；帳號失效回 auth／not-authorized。
- 聯邦 MIX MAM 使用 READ COMMITTED，第一個語句以 `FOR SHARE` 鎖定頻道列。所有改變授權或封存的 MIX 寫入者先以 `FOR UPDATE`
  鎖定同一列，因此較早提交的寫入可見，回覆批次入列前沒有寫入者能提交。不取 relation 鎖。
- 決定封存內容的政策事實（發布者身分、封存偏好、MUC logging）在寫入交易內由鎖定的列判斷，不使用交易前讀到的值。
- 持久 occupancy 的判斷只有一份 SQL（`northstar-room-postgres` 的 `cluster_muc/query.rs`），MAM 與叢集查詢共用。

穩定狀態下的 XML、回覆、錯誤條件、RSM 游標與鎖順序不變。

與審計的差異：C2-09 與 C2-12 沒有改程式，由 WP-659 的測試固定目前行為；C2-12 屬於良性競態，維持現狀。WP-660 不在審計範圍，是
S44 WP-650 留下的建置警告。

尚未處理：需要產品決策的 C2-08（MIX 個人副本的撤回）、C2-09（legal hold 與撤回的顯示）、C2-10（outbox 配額 fence）與 C2-13
（聯邦 MUC 的 MAM 投影格式），見已知問題的 `ARCH-MIX-TOMBSTONE`、`ARCH-LEGAL-HOLD-DISPLAY`、`ARCH-OUTBOX-QUOTA`、
`ARCH-MUC-MAM-PROJECTION`；C1 其餘 8 項（C1-05、C1-07–09、C1-12、C1-14–16）；其他上下文的語義退出審查。

新決定：

- MAM 關閉時不提供任何附屬介面：REST 歷史路由不註冊，Bind2 不輸出 MAM metadata、不啟用 catch-up（WP-658）。
- 鎖定的房間在到期前只對設定擁有者回應 MAM，其他人得到 item-not-found；隱藏房間的 NULL occupant-id 不外洩（WP-653）。
- 聯邦 MIX MAM 回覆超過 outbox 配額時整批回滾，不送 fallback IQ 也不喚醒 worker（WP-654）。
- 渲染所依據的政策在儲存時已改變：回滾、重讀並重試一次，再次不符回既有錯誤（WP-656）。

S45 後最大的生產檔仍是 `northstar-cluster` 的 `listener.rs`（1,492 行），最大的測試檔仍是 `stage4_replay/tests.rs`
（2,742 行）。workspace 測試由 3,528 個增為 3,576 個（ignored 由 329 個增為 351 個），原有名稱不變。Cargo.lock 仍是 485 個
套件，沒有新的 migration。

### 5.42 S46 盤點：C1 語義退出第二批與預先拆分（`1c7284470a549bca600a8386e0a02fbb49cabb77`）

S46 依[後續路線圖](next-steps-roadmap.zh-TW.md)（WP-662）執行 A 與 C 兩項：先把接近行數上限、之後的語義修改會碰到的檔案
依職責拆分（C），再修正 S44 C1 審計（WP-643）剩下的 8 項（A：C1-05、C1-07–09、C1-12、C1-14–16）。C1 的 16 項發現至此全部
關閉。

拆分（C）：

| WP | 內容 |
| --- | --- |
| WP-662 | 新增[後續路線圖](next-steps-roadmap.zh-TW.md)：維護性的驗收條件、已完成的階段、待辦總表（A–L）、各項說明、順序與並行、工作流程、驗證與教訓 |
| WP-663 | `northstar-pubsub-application` 的 `service.rs`（1,166 行）依命令拆出 `generic_publish.rs`、`generic_subscription.rs`、`generic_owner.rs`、`pep_commands.rs` 與 `render.rs`，只移動；父模組保留服務型別、建構與 admission，公開路徑不變 |
| WP-664 | `northstar-pubsub-postgres` 的 `pubsub.rs`（1,164 行）依角色拆出 `types.rs`、`renderer.rs`、`locked.rs` 與 `outbox_commands.rs`，只移動 |
| WP-665 | `northstar-message-application` 的 `direct_lifecycle.rs`（1,465 行）的內嵌測試模組原樣移到 `direct_lifecycle/tests.rs`，測試路徑不變 |
| WP-666 | `northstar-stream` 的 `protocol/sm.rs`（1,461 行）拆出 `sm/enable.rs` 與 `sm/resume.rs`，只移動；`check-migration-versions` 改從 `sm/resume.rs` 擷取範圍 |
| WP-667 | `northstar-bosh` 的 `lib.rs`（1,418 行）依角色拆出 `manager.rs`、`actor.rs`、`actor_output.rs` 與 `http.rs`，只移動；兩支門禁改以整個 crate 為生產模組 |
| WP-668 | `northstar-session-core` 的 `publication.rs`（1,417 行）拆出 `publication/credential.rs` 與 `credential_invocation.rs`，只移動；`check-execution-boundaries` 正規化 5 個 `pub(super)` 欄位限定詞後再檢查欄位形狀 |
| WP-669 | `northstar-cluster` 的 `listener.rs`（1,492 行，其中 `listen_once` 一個函式 1,460 行，無法只移動地拆分）依原順序抽成 `listener/` 下 8 個檔案的步驟函式；`ListenerStep<T>` 的 Continue、Return、StopFanout 讓迴圈在原位置繼續、回傳或中斷。`listen_once` 降為 268 行 |
| WP-670 | `northstar-muc-xmpp` 的 `muc/join.rs`（1,469 行，`muc_presence` 1,420 行）抽成 `muc/join/` 下的 10 個步驟函式，以 `JoinStep<T>` 回傳；`muc_presence` 降為 112 行 |
| WP-671 | `federated_muc/message.rs`（1,459 行）抽成 `federated_muc/message/` 下的 13 個步驟函式，以 `MessageStep<T>` 回傳；入口降為 145 行 |

步驟函式的拆分（WP-669–671）不重排、不複製任何語句；正規化空白、借用與步驟包裝後逐行比對，原函式的每一行依序出現在步驟中。

C1 第二批（A）：

| WP | 內容 |
| --- | --- |
| WP-672 | PubSub core（`lib.rs` 1,041 → 137 行）與 application（1,211 → 40 行）的 crate 根依宣告族拆為子模組並以 glob 轉出，只移動，平行的 WP 不必同改 crate 根 |
| WP-673 | 共用契約：core 的 `authority.rs`（`PubSubAddress`、`PubSubBareJid`、`PubSubNodeId`、`PubSubNodeName`，顯示值等於既有的正規化字串）與 `clock.rs`（`PubSubClock`、`PubSubIdSource`、系統／固定／遞增來源、`PreparedEventContext`、`PubSubTimeSources`）；application 的 `PubSubAdmissionKey` 與 `acquire_keys`，`compat_text` 等於呼叫點原本的字串，stripe 不變 |
| WP-674 | `northstar-db-it` 的 `pubsub::integration::lock_measure`：5 個 ignored 量測情境（項目、訂閱、集合圖、自動建立、presence 重播），每個階段輸出一行 `S46-MEASURE` JSON（延遲分位、取樣的鎖等待、`pg_stat_statements` 總計）；不在任何 CI 套件中，按需在獨立的資料庫逐一執行 |
| WP-675 | 一般 presence 重播（C1-05 的一般部分、C1-15）：先做明確的 admission，封鎖時停止且不刷新隱私租約，否則經 roster 擁有的路徑刷新；每頁最多 100 個候選，在一個 `REPEATABLE READ READ ONLY` 交易讀取封鎖、隱私、訂閱、節點政策、ACL 與最新項目。digest 入列在有界交易內重新驗證 SubID、狀態、到期、頻率與最新項目，過時的候選不送出 |
| WP-676 | PEP 最新項目重播（C1-05 的 PEP 部分）：明確重播、本地與聯邦 +notify 與 send-last 每頁（100 個擁有者，同一擁有者的節點不分頁）在一個唯讀快照讀取權威、節點設定與最新項目，沿用既有語句與上限，不取列鎖或 advisory 鎖；重播的 stanza id 與 send-last 的事件上下文來自注入的來源 |
| WP-677 | 訂閱命令（C1-07）：選項 SET 是型別化的稀疏修補，在節點與訂閱鎖下驗證並與鎖定的選項合併，空的有效修補不寫入也不產生事件；subscribe 在既有鎖順序下重讀節點、從屬與訂閱，再依 pending、active、closed 的先後判斷；unsubscribe 先檢查鎖定的租約再比對 SubID 回聲；租約到期以鎖後的 `clock_timestamp()` 判斷 |
| WP-678 | 一般寫入前提（C1-09）：發布在節點鎖後依序檢查身分、權限（Forbidden 優先）、完整的明確選項與 payload 政策，接受的項目使用鎖定的設定；撤回在鎖下重新檢查葉節點與持久化；擁有者命令先以一個唯讀快照預檢，寫入綁定預檢得到的節點 ID，節點被同名替換時回 item-not-found |
| WP-679 | PEP 發布與擁有者表單（C1-08）：core 的 `pep_form_policy.rs` 持有修補型別、兩組規則與特殊節點清單；交易前的早期拒絕與鎖下的判斷呼叫同一個函式，以鎖下的判斷為準；XMPP adapter 只解碼表單，回覆不變 |
| WP-680 | 頭像 presence 快取（C1-12）：`AvatarPresenceGate` 以 canonical bare JID 選 64 個 stripe 之一；刷新時鎖定擁有者的 stripe，重讀已提交的 avatar hash 再改寫快取，任何完成順序都收斂到最新提交的 hash；自身 presence 廣播從讀 hash 到寫快取持有同一 stripe。workflows 以資料庫測試固定 PEP 事件受眾的語義 |
| WP-682 | C1-14、C1-16 的其餘 application 與 XMPP 呼叫點：PEP 命令、digest 入列與 pending 解決改以型別化鍵 admission，刪除字串鍵的 `admit_mutation`；`PubSubEventRenderer` 綁定服務的時間來源；SubID、即時節點名稱、項目 ID、通知訊息 ID 與 digest 路由 ID 來自同一來源 |
| WP-683 | C1-16 的 PostgreSQL 與 workflow 部分：節點建立一個 `PubSubTimeSources`，交給 PubSub 服務、`PostgresPubSubRepository`（綁定它的 renderer）與 `PostgresProfileRepository`；PostgreSQL 變更路徑的 outbox 事件 ID 與 `set_subscriptions` 的備用 SubID 由 `PubSubMutationOutboxRenderer::new_event_id` 產生；PEP 直接狀態、PEP 受眾與 profile outbox 每個事件取一次 `prepare_event()` |
| WP-684 | 記錄階段 |

WP-681 不屬於 A 或 C：另一個工作階段在本階段期間先行推送（`ff0868fc`），修正 `northstar-http` 健康檢查測試的偶發失敗。fixture 以
`SO_REUSEPORT` 在 listener 的連接埠另綁一個不 listen 的 socket，保留到關閉檢查結束，平行的測試搶不到釋放的連接埠；斷言與測試
名稱不變。原本草擬為 WP-681–683 的 PubSub 工作包因此以 WP-682–684 提交。

讀寫規則：

- 重播與擁有者預檢是查詢：每頁（或每次預檢）一個 `REPEATABLE READ READ ONLY` 交易，不取列鎖或 advisory 鎖；頁大小有上限
  （一般重播 100 個候選、PEP 重播 100 個擁有者），翻頁依掃描的列而不是接受的列。
- 重播中有副作用的步驟是明確的命令：隱私租約刷新在 admission 中經 roster 的路徑執行；digest 入列在自己的有界交易內重新驗證
  快照中的身分、選項與項目（收件人 advisory、節點 `FOR KEY SHARE`、訂閱 `FOR SHARE`）。
- 交易前的讀取只當快速路徑：發布選項、payload 政策、PEP 表單規則、訂閱的 pending／active 判斷與租約到期都在鎖下以鎖定的列
  重新判斷，結果以鎖下為準。
- 型別化的 admission 鍵以 `compat_text` 映射到原本的字串，stripe 與競爭行為不變。
- 時間與產生的 ID 經 `PubSubTimeSources` 注入，一個節點只有一個來源；寫入權威仍用鎖後的 `clock_timestamp()`。持久列 ID、
  digest 列 ID、投遞 ID、租約 token 與 test-support 的 fixture SubID 維持隨機配置。
- PEP outbox 的受眾在接受時固定。投遞前重新檢查帳號、封鎖與隱私；安全敏感節點（OMEMO 與舊版 Axolotl 的裝置清單、bundle、
  prekey）的發布與最新項目另外重新評估目前的節點 ACL。規則寫在 [PubSub event outbox](../PUBSUB_EVENT_OUTBOX.md)。

穩定狀態下的 stanza 位元組、outbox 列、順序鍵、SubID、回覆、錯誤條件與鎖順序不變。

量測：WP-674 的情境，同一台機器上一次性的 PostgreSQL 17（`pg_stat_statements`），每個情境一個新 schema；「前」是 WP-674，
「後」是 WP-683。

| 情境 | 階段 | 並行 × 操作 | p50（ms） | p95（ms） | 估計鎖等待（ms） | 語句呼叫 | 列數 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| item_publish_and_retract_contention | publish_serial | 1 × 20 | 9.13 → 9.31 | 10.25 → 11.28 | 0 → 0 | 320 → 320 | 1,220 → 1,220 |
| item_publish_and_retract_contention | publish_concurrent | 16 × 80 | 82.63 → 81.93 | 85.51 → 86.73 | 5,552 → 5,628 | 1,280 → 1,280 | 4,880 → 4,880 |
| item_publish_and_retract_contention | retract_concurrent | 16 × 16 | 32.09 → 30.23 | 57.07 → 57.36 | 444 → 424 | 192 → 192 | 992 → 992 |
| subscription_contention | subscribe_concurrent | 32 × 32 | 212.20 → 219.57 | 411.06 → 427.07 | 6,392 → 6,518 | 605 → 605 | 383 → 383 |
| subscription_contention | options_concurrent | 32 × 32 | 23.36 → 22.14 | 39.80 → 37.86 | 680 → 640 | 195 → 224 | 129 → 160 |
| subscription_contention | unsubscribe_concurrent | 32 × 32 | 43.32 → 40.88 | 82.83 → 76.88 | 1,278 → 1,238 | 288 → 288 | 192 → 192 |
| collection_graph_contention | edges_concurrent | 16 × 32 | 95.38 → 93.27 | 143.25 → 141.32 | 2,712 → 2,694 | 672 → 672 | 560 → 560 |
| collection_graph_contention | edges_serial | 1 × 32 | 4.26 → 4.55 | 7.18 → 6.81 | 0 → 0 | 672 → 672 | 560 → 560 |
| auto_create_contention | same_name | 16 × 16 | 46.20 → 37.18 | 66.81 → 55.14 | 692 → 554 | 139 → 139 | 69 → 69 |
| auto_create_contention | distinct_names | 16 × 16 | 197.25 → 170.37 | 383.38 → 342.89 | 2,908 → 2,522 | 514 → 514 | 384 → 384 |
| presence_replay_reads | generic_replay_page | 1 × 20 | 87.97 → 57.83 | 95.47 → 59.58 | 0 → 0 | 6,020 → 6,122 | 8,000 → 8,040 |

兩個版本在同一時段交替各量兩輪（機器上同時有其他負載），上表是負載較低的第二輪。同一版本兩輪之間的差異（例如集合圖並行的
p50 在 95 與 139 ms 之間、訂閱並行在 209 與 272 ms 之間）大於前後版本的差異，因此項目、訂閱、集合圖與自動建立的延遲與鎖等待
視為不變；這些情境的語句數與列數相同，只有選項 SET 多了鎖下的重讀與合併（195 → 224 次呼叫）。presence 重播改為每頁一個唯讀
快照後，每頁的 p50 兩輪都較低（約 88 → 58–73 ms），多出的語句是每頁快照交易的開始與設定。

與審計的差異：C1-16 的審計只列出 application 與 XMPP 的呼叫點（WP-682）；PostgreSQL 與 workflow 的事件 ID 為了一致，也改由
注入的來源產生（WP-683）。C1-12 沒有採用持久修訂號（需要 migration），改以擁有者 stripe 加上鎖內重讀已提交的 hash。

尚未處理：B（C2 的 4 項產品決策）；D 起其他上下文的語義退出審計；`mix_repository/repository_impl.rs`（1,425 行）在 B 的
C2-08 動工前拆分。

新決定：

- 一般 presence 重播每頁最多 100 個候選、PEP 重播每頁 100 個擁有者，各一個唯讀快照（WP-673 記錄，WP-675、WP-676 實作）。
- 封鎖使 presence 重播停止，且不刷新隱私租約（WP-675）。
- 選項 SET 只寫入送出的欄位，空的有效修補不改變任何東西也不產生事件；沒有 SubID 回聲的 unsubscribe 移除目前的列，過時的
  回聲回 invalid-subid（WP-677）。
- 擁有者命令的節點在預檢後被同名替換時回 item-not-found，不作用在新節點上（WP-678）。
- 頭像快取以擁有者 stripe 與鎖內重讀收斂，不加 migration（WP-680）。

S46 後最大的生產檔是 `northstar-room-postgres` 的 `mix_repository/repository_impl.rs`（1,425 行），最大的測試檔仍是
`stage4_replay/tests.rs`（2,742 行）。workspace 測試由 3,576 個增為 3,656 個（ignored 由 351 個增為 380 個，其中 257 個在
`northstar-db-it`），原有名稱不變。Cargo.lock 仍是 485 個套件，沒有新的 migration。
### 5.43 S47 盤點：C2 產品決策（`31cf3328190894f1865eed1762ce133fbbe9a9d4`）

S47 依[後續路線圖](next-steps-roadmap.zh-TW.md)執行 B：S44 C2 審計（WP-644）中需要產品決策的 4 項。使用者的決定：C2-08 的個人
MIX 副本收斂到頻道撤回；C2-09 在 legal hold 期間撤回與審核也要成功，線上隱藏原文，原文仍是受治理的證據，匯出回傳原文與撤回
紀錄；C2-10 以交易內的 generation 列 fence；C2-13 本地與聯邦 MUC MAM 統一成一種投影，對端互通證據留在 `EXT-FEDERATION` 的
發布門禁。C2 的 15 項發現至此全部關閉。

| WP | 內容 |
| --- | --- |
| WP-685 | MIX repository port 依角色拆分：15 個 MIX-PAM 方法移到 `MixPamRepository`，19 個持久投遞方法（含個人封存 admission `archive_mix_message_once`）移到 `MixDeliveryRepository`；`MixRepository` 要求三者，泛型界限與呼叫點不變。PostgreSQL 的 `repository_impl.rs`（1,425 行）降為 967 行，另有 `pam_impl.rs` 與 `delivery_impl.rs`，方法本體逐字移動 |
| WP-686 | `northstar-operations-postgres` 的 `data_lifecycle.rs`（1,375 行）依角色拆出 `legal_hold.rs`、`held_record_export.rs` 與 `audit_export.rs`，只移動（33 項），公開路徑不變 |
| WP-687 | C2-08：migration 0159 的 `mix_source_retractions` 為每個頻道撤回保存永久、只插入的來源事實，每個目標一個主要行動。本地撤回在寫入頻道事件與投遞的交易內以排他的來源 advisory 鍵記錄事實，原文封存取共享鍵，事實之後才到的原文只保存 tombstone，重放摘要仍綁定原始 ingress；經驗證的遠端反射記錄事實，可以先於原文到達，不得把行動改綁到其他目標或行動者。archive-postgres 的 `personal_display` 在讀頁面的語句 join 主要事實，個人 MAM、HTTP 歷史與 PIE 投影同一個無內文 tombstone，不改寫儲存的副本；共用的 tombstone 渲染歸 message-core；S2S 入站只把宣稱的反射交給 MIX handler。5 個 DB 測試 |
| WP-688 | C2-10：migration 0160 的單列 `s2s_outbox_enqueue_generation`。`enqueue_s2s_outbox_with_id_in_transaction` 在計算列數、位元組與目標網域的同一語句以 `FOR NO KEY UPDATE` 鎖定該列，插入 outbox 列的語句推進 generation，快照早於並行 admission 的寫入者得到序列化錯誤。`admit_federated_room_stream` 接受 `FnMut` renderer，只在 `40001` 時回滾、確認 room guard 已釋放後整批重試一次，第二次衝突回 `OutboxRejected`，不送前綴也不喚醒；claim、完成、過期、續租與 SM ACK 不碰該列。DB 測試、重試規則的單元測試，以及 `s2s-db-wsl.sh` 中按需的鎖量測情境 |
| WP-689 | C2-13：room-core `stanza::mam_projection` 的 `project_muc_mam_message`（型別化的 `MucMamProjectionError`）取代 `mam_muc_stanza`，從封存列重建 groupchat 信封：沒有根 `to`，from 是 room/nick（審核行動用 bare room），一個以列 UUID 為值的 stanza-id、一個 room occupant-id，移除儲存的身分宣告，真實 JID 只在可見時放進 muc#user item；tombstone 與行動列只轉送驗證過的撤回控制。archive-core 的 `ArchiveRow` 帶 MUC 列的 metadata，由 `mam_query.rs` 的一份 MUC select 讀取；archive-xmpp 與 muc-xmpp 新的 `federated_muc/mam.rs` 都呼叫投影，格式錯誤的列使整頁回 `wait/internal-server-error`，聯邦串流不入列任何前綴 |
| WP-690 | C2-09：migration 0161 加入 `personal_archive_display_changes`、`muc_archive_display_changes`、`legal_hold_export_display_cutoffs` 與共用的 `archive_display_change_seq`（也為 `mix_source_retractions` 編號）。個人、MUC 作者與審核撤回在任何目標列鎖之前取封存關係 fence，在新的 READ COMMITTED 語句重讀 hold 與覆蓋層，受保留的列插入覆蓋層，未受保留的照舊替換；行動、投遞與喚醒一起提交，遇 `40P01`、`40001` 重試一次。讀取端在同一語句組合覆蓋層，報告證據拒絕覆蓋的列。legal hold 匯出改為 `northstar-legal-hold-chain-v3`：每筆保留原文並附 `display_change`，首頁經 `northstar_lock_legal_hold_export` 先對 `mix_source_retractions` 取 `SHARE`，再對封存表取 barrier 並凍結序列 cutoff；舊租約以 V2 完成。WP-659 的測試改為 `legal_hold_retractions_succeed_without_replacing_evidence`，`operations::hold_display_races` 加 4 個競態測試 |
| WP-691 | 記錄階段 |

讀寫規則：

- 來源事實與覆蓋層是只插入的事實，只隨基底封存列或匯出租約級聯刪除。讀取端在讀頁面的同一語句組合有效內容，優先序是
  MIX 來源 tombstone、個人覆蓋層、儲存的 stanza；儲存的副本不改寫，受保留的原文永不替換。
- 顯示與證據分開：線上歷史、MAM、HTTP、PIE 與聯邦串流顯示有效內容；legal hold 匯出、checksum 與保留使用原始資料。規則
  寫在[資料生命週期](../DATA_LIFECYCLE.md)。
- 鎖順序：撤回寫入者先取封存關係 fence，再鎖目標列；匯出首頁依序對 `mix_source_retractions`、`message_archive`、
  `muc_messages`、`offline_messages`、`abuse_report_evidence` 取 `SHARE`。
- runtime 角色對新表只有 `SELECT, INSERT`（outbox generation 是 `SELECT, UPDATE`）；需要表鎖時經 migration 擁有、在函式內
  檢查管理員的 `SECURITY DEFINER` capability，不擴大表權限。
- 序列化衝突只重試一次整個嘗試，第二次回既有的拒絕；聯邦 MUC MAM 的 renderer 可重複呼叫並產生相同位元組。

部署：migration 0159–0161 都是停機切換。停止所有伺服器程序（0161 另需等進行中的匯出請求結束），遷移、核對 exact grants、
證明 runtime 角色，只啟動新版；舊版的寫入者會繞過 fence 或讓受保留的撤回失敗，舊版的讀取者會顯示原文，所以沒有混版期，
也沒有滾動回退。三個 migration 只能前進，運維說明與發布檢查記錄在生產運維與發布檢查清單。

線上行為的改變（都是使用者的決定）：被頻道撤回的 MIX 副本在個人 MAM、HTTP 歷史與 PIE 顯示 tombstone；受保留的撤回與審核
成功；新的 legal hold 匯出是 V3；本地與聯邦 MUC MAM 的形狀相同。不受決策影響的 stanza、錯誤條件與鎖順序不變。

與審計的差異：C2-09 的審計列出「保全優先」與顯示覆蓋層兩個選項；使用者要求撤回必須成功，所以採用覆蓋層，並把匯出升級為
有新 domain 的 V3 雜湊鏈，讓證據與顯示變更一起受雜湊保護。C2-08 審計建議的持久來源 fence 以永久事實表加來源 advisory 鍵
實作，遠端副本只在經驗證的反射後收斂。WP-690 的撤回路徑不再以 `FOR SHARE` 鎖 `users` 列：只有 `SELECT` 的角色取不到
這個鎖（以 PostgreSQL 17 實測）；其他既有路徑是否有同樣的權限缺口，不屬於 C2，另案審查。

尚未處理：D 起其他上下文的語義退出審計；聯邦 MUC MAM 統一格式的對端互通（[聯邦矩陣](../LOCAL_VM_FEDERATION_MATRIX.md)的
F15，屬於 `EXT-FEDERATION`）；`northstar-http` 的 `maintenance_health` 測試在完整 workspace 執行時偶發「health listener
survived shutdown」，單獨執行都通過，另案處理。

新決定：

- MIX 頻道撤回收斂所有個人副本；來源事實永久保存，不被保留清理（WP-687）。
- legal hold 期間撤回與審核成功；解除 hold 不還原原文，之後由一般保留政策連同覆蓋層刪除，停用保留時原文可能無限期留存
  （WP-690）。
- legal hold 匯出的新格式是 `northstar-legal-hold-chain-v3`；稽核匯出仍是 v2（WP-690）。
- outbox 配額以交易內的 generation 列 fence（WP-688）。
- 本地與聯邦 MUC MAM 只有一個投影（WP-689）。

S47 後最大的生產檔是 `northstar-stream` 的 `local_routes/session_table.rs`（1,388 行），最大的測試檔仍是
`stage4_replay/tests.rs`（2,742 行）。workspace 測試由 3,656 個增為 3,687 個（ignored 由 380 個增為 395 個，其中 272 個在
`northstar-db-it`）。原有名稱只有兩個改變：WP-659 的測試因行為依決定改變而改名，WP-689 刪除 room-application 的
`muc_mam_payload_never_trusts_archived_identity_extensions`，由 room-core 投影的測試取代。Cargo.lock 仍是 485 個套件；
新增 migration 0159–0161，共 160 項。

### 5.44 S48 盤點：C3 語義退出（`e2df0ddfd5a39ab636e569425b96a2a56fb655b8`）

S48 依[後續路線圖](next-steps-roadmap.zh-TW.md)開始 D，room 上下文排第一。先唯讀審計（報告不入庫；審計報告標為 WP-694，
這個編號後來由 runtime 帳號列鎖的修正使用），分成 C3（MUC，19 項）與 C4（MIX，19 項）。S48 修正 C3，C4 由 S49 處理。
使用者決定了需要產品判斷的兩項：C3-09 鎖定房間的設定期限到時，房間連同仍在房內的建立者一起銷毀，維持現狀並修正文件；
C3-11 延遲的管理事件取提交時與投遞時較嚴格的真實 JID 政策。WP-695 先落地共用的確切路由型別，WP-696–701 平行開發，
WP-702、703 依序接在後面。C3 的 19 項發現至此全部關閉。WP-695–701 推送後，CI 的 PostgreSQL protocol integration
在 debug build 的 worker 執行緒 stack 溢位，由 WP-715 修正。S47 與 S48 之間另有 WP-692（`url` 2.5.9）、WP-693
（`northstar-http` 健康 fixture 的偶發失敗）與 WP-694（runtime 帳號列鎖 capability，migration 0162），內容見第 8 節。

| WP | 內容 |
| --- | --- |
| WP-695 | C3-05／06／07 的共用前提：room-core `occupancy::MucOccupantRoute`（暱稱、full JID、connection、occupancy epoch）對應本地路由表的確切身分，暱稱被後來的 occupant 重用時不會匹配。叢集 fan-out 信封第 2 版以 `target_route`（私訊）或 `audience`（房間）攜帶路由，每個信封最多 512 個；沒有版本的信封照舊以房間與暱稱查找 |
| WP-698 | C3-05：groupchat、作者撤回與審核撤回原本在提交後從名冊取即時受眾。`MucLiveAudienceRepository` 在同一 PostgreSQL 交易內 admission 並擷取該房間 incarnation 的 active 與 suspended occupancy（上限 10,000 個路由），回條把受眾綁到 fan-out permit，重放不帶受眾。叢集廣播只送目的節點的路由，每 512 個或接近簽章上限時分割；listener 只投遞到確切路由，拒絕格式錯誤的版本化信封。投遞仍是 best effort。C3-13：本地路徑先取 enabled-user capability，再取 namespace 29 與 room 列，與帳號刪除的使用者優先順序一致；本地行動者不存在、停用或無法解析時在任何房間鎖之前回 Unauthorized；聯邦路徑不取使用者鎖。6 個 DB 測試 |
| WP-699 | C3-09：鎖定房間到期、擁有者取消、協定 destroy、暫時房間刪除與系統 tombstone 回傳 `CommittedRoomRetirement`：退役房間的 UUID 與 incarnation，以及交易在鎖下撤銷的每個 occupancy 的確切路由與狀態碼。到期 worker、擁有者取消、SM 拆除與會話清理只移除並通知這些路由。暫時房間清理帶著離開的 incarnation，鎖定該房間與其 occupancy，只在仍為空時退役，不再以房間位址查找；沒有連線 fence 的舊 SM 拆除只經一個相符的 SM 會話解析房間。5 個 DB 測試 |
| WP-700 | C3-11：管理事件與 operation 一起記錄渲染事實（whois 政策、kick／ban 行動者暱稱）。renderer 只有在提交時的事實與投遞時的政策都允許時才揭露真實 JID，取不到收件者目前角色時以提交時的角色為準；升級前的列隱藏其他 occupant 的真實 JID，收件者在自己的 presence 仍看得到自己的 JID。C3-12：`reserve_item_exact` 取完整的目前 claim，回 Ready、Completed 或 Stale，過時的 claim 不到傳輸；completed 檢查改為純讀取。C3-19：`CapacityPlan` 在第一次插入前依升序鎖 outbox 容量分片；鎖定房間清掃、帳號刪除撤銷與租約過期在 room 與 occupancy 鎖之後取全部 64 個。7 個 DB 測試，使用一般角色的 fixture，加入 repository conformance |
| WP-701 | C3-02：探索、註冊 GET、擁有者 GET 與 ping 不再在讀取時寫入：純讀取回報資料庫的設定期限與型別化的「secret 不存在」狀態，擁有者 GET 對過期房間回 item-not-found、留給到期 worker 移除，self-ping 經 `refresh_muc_occupant_activity` 更新確切 occupancy；命令路徑保留 secret 的延遲初始化。C3-03／04：room disco#info／#items、註冊 GET、管理清單與擁有者表單在同一個無鎖的 REPEATABLE READ READ ONLY 快照讀可見性、保留、鏡像連結、名冊與請求者權威；S2S 管理請求者要證明已提交的確切 occupancy。C3-14：S2S 註冊提交後喚醒失敗仍回成功，由 worker 輪詢補上。C3-18：聯邦 ping 自己的 occupant JID 由該 JID 回覆並更新 occupancy，未加入的寄件者回 not-acceptable。occupant 定址的 IQ 在一個陳述式證明寄件者並把目標暱稱解析為一個確切路由，留在本節點。7 個 DB 測試 |
| WP-696 | C3-01：`MucJoinContinuityRepository` 提交 C2S 與聯邦 claim，回傳提交的角色、從屬、whois 政策、presence 與 occupant ID，以及在同一交易於 occupancy 列之後讀的主題、有界歷史與名冊；身分不符時在任何本地或 Redis 發布之前回內部錯誤。Argon2 留在房間鎖外，claim 前密碼雜湊已變更時回 auth/not-authorized；被拒的首次加入保留已提交的鎖定房間保留。C3-10：鎖下的 suspend 與 resume 要求確切的 occupancy、連線 generation、SM 會話，以及以資料庫時鐘判斷未過期的租約，過時的列不變。C3-17：PostgreSQL 權威開啟時一律執行 PostgreSQL 轉換，只有 Redis 投影跟隨叢集旗標。沒有有效 suspended 權威的 resume 以既有的 unavailable presence 與狀態碼 332 離開房間，不隱式重新加入。7 個 DB 測試 |
| WP-697 | C3-06：`MucAddressedDeliveryRepository` 在一個唯讀快照證明寄件者的確切 occupancy、房間的私訊政策與目標的確切路由，路由不見或被重用時丟棄。叢集私訊信封第 2 版保留 `target_nick` 並加上 `target_route`。C3-07：voice 請求信封加 `require_role: "moderator"`，送出與接收節點在投遞前各以一個無鎖查詢重驗 moderator，查詢失敗不投遞。C3-08：mediated 與 XEP-0249 直接邀請在 admission 交易內以鎖定的房間 revision 決定開放或授權投遞，在同一快照證明邀請者並讀兩邊的封鎖清單；每位受邀者各自提交，提交前不嘗試 spool、outbox 或即時路由。S2S 私訊、decline 與 voice 用同一套權威。8 個 DB 測試 |
| WP-702 | C3-15：room-core `clock.rs` 的 `MucClock`、`MucIdSource`（系統、固定與序列實作）、`MucTimeSources`，以及每個命令讀一次時鐘、取一次 ID 的 `MucRequestFacts`；節點組合讓 MUC 服務、協定 host、鎖定房間到期 worker 與 SM 拆除共用一個系統來源，協定測試用固定時鐘與序列 ID。鎖定房間的設定期限只由 PostgreSQL 判斷，在 room 列等待之後取 `clock_timestamp()`：涵蓋保留與首次加入、擁有者 GET／SET（含舊路徑）、聯邦 IQ 命令查找與 SM resume（過期時 fail closed）。新 port `MucRoomDeadlineRepository`、`MucRetirementIdentityRepository`。房間 secret 與 Argon2 salt 仍用 OS 亂數。3 個 DB 測試 |
| WP-703 | C3-16：room-core `muc_authority` 的 `MucOccupancyTransition`（Suspend、Resume、Rebind、Leave，拼寫不變）、`VerifiedMucActor` 與 `VerifiedMucPrincipal`，由 `MucActorAuthority::verified` 從 kernel 的 `CanonicalJid`、`OccupantNick`、`Role`、`Affiliation` 建立，`ClusterMucOccupancyTarget` 有檢查過的存取子。轉換函式取 enum，在 SQL 與 digest 綁 `as_str()`，未知轉換的執行期檢查因型別排除而刪除。`canonical_local_muc_room` 委派給新的 `local_muc_room_jid`（回傳 `MucRoomJid`，在 kernel parser 之前拒絕 resource）。序列化的結構保留字串欄位，信封、儲存的 JSON 與 digest 不變 |
| WP-715 | 推送 WP-695–701 後，CI 的 PostgreSQL protocol integration 在成員限定房間的 mediated 邀請中止了 debug server：`tokio-rt-worker` 的 stack 溢位。core dump 顯示 2 MiB 的 worker stack 上一條 2.09 MB 的呼叫鏈：WebSocket actor、協定分派（304 KB）、訊息投遞（703 KB）、MUC groupchat 分派（215 KB）、WP-697 重寫的邀請處理（180 KB）、邀請 repository 與叢集從屬交易，在 sqlx 內溢位。未最佳化的建置把一個 async 函式所有 await 的暫存放在同一個 frame。`main` 改為自建 multi-thread runtime，worker 與 blocking pool 執行緒各保留 8 MiB stack（虛擬保留，只提交用到的頁）；runtime 無法啟動時同樣經有界的 console 回報。架構門禁檢查兩者。CI 這個 job 的五個腳本在本機 loopback PostgreSQL 重現溢位，修正後通過 |
| WP-704 | 記錄階段 |

讀寫規則：

- MUC 命令的權威、受眾與渲染事實在同一 PostgreSQL 交易決定並提交；提交後的步驟（本地路由、Redis、叢集信封、outbox）
  只使用回條帶出的確切路由，不再以房間位址或暱稱重查名冊。路由不見或被重用時丟棄，不退回名冊。
- 查詢不寫入：探索、註冊 GET、擁有者 GET 與管理清單在一個 REPEATABLE READ READ ONLY 快照回答；只有命令路徑會延遲
  初始化 occupant-ID secret。
- 鎖順序：本地路徑依序取 enabled-user capability、namespace 29 advisory 鎖、room 列、occupancy 列，最後依升序取 outbox
  容量分片（清掃類取全部 64 個）；聯邦路徑不取使用者鎖。
- 時間與 ID：每個命令讀一次牆鐘、取一次 ID（`MucRequestFacts`）；鎖定房間的期限只由 PostgreSQL 在列等待之後的
  `clock_timestamp()` 判斷。可注入的 ID 來源只產生 operation 與事件 ID，房間 secret 與 Argon2 salt 一律用 OS 亂數。
- 型別：kernel 的 MUC 位址與角色型別只由 core 的檢查過的存取子產生，序列化與 SQL 邊界轉回相同字串；room-core 不啟用
  kernel 的 serde feature。
- 投遞仍是 best effort（`ARCH-CLU-VOLATILE`）：S48 讓受眾確切，不讓 groupchat 變成可靠投遞。

部署：沒有 migration，儲存格式、stanza 與狀態碼不變；runtime 執行緒的 stack 保留從 2 MiB 改為 8 MiB（WP-715），
只多占虛擬位址空間。舊節點不認識 `envelope_version`：它把第 2 版的房間信封當成舊格式，
投遞給本地名冊；私訊照 `target_nick` 投遞，也不重驗 voice 請求的 moderator；一個節點的受眾超過 512 個路由時，舊節點會對
每個分割的信封各投遞一次。新節點收到沒有版本的信封時走舊路徑。所以確切受眾要等全部節點升級後才成立，建議所有節點一起
升級；混版期間舊節點維持舊語義，而且可能重複投遞。

線上行為的改變：

- 延遲的管理事件取提交時與投遞時較嚴格的真實 JID 政策；升級前的待送列隱藏其他 occupant 的真實 JID（C3-11，使用者決定）。
- 鎖定房間的設定期限到時，房間連同其中的 occupant（包括建立者）一起銷毀，這是原本的行為；`PROGRAM_RESPONSIBILITIES` 原本
  寫成只清除空房間，已修正（C3-09，使用者決定）。
- SM resume 沒有有效的 suspended 權威時 fail closed：送出 unavailable presence 與狀態碼 332，客戶端要重新加入；PostgreSQL
  權威開啟時，單機模式也執行 PostgreSQL 轉換。
- 擁有者 GET 對過期的鎖定房間回 item-not-found，不再在讀取時刪除房間。
- S2S 管理請求者要證明已提交的確切 occupancy，過時或未加入的請求者回既有的 unauthorized。
- 聯邦 ping 自己的 occupant JID 由該 JID 回覆並更新 occupancy，未加入的寄件者回 not-acceptable，與 C2S 一致（XEP-0410）。
- S2S 註冊提交後喚醒失敗仍回成功。
- claim 之前密碼雜湊已變更的加入回 auth/not-authorized。

其他 stanza、錯誤條件、邀請 ID、spool 預設與 history 的上限、順序和篩選都不變。

與審計的差異：

- C3-16：審計建議 `matches_authenticated_scope` 改為 `verified(..).is_some()`。兩者不等價：檢查過的投影另外拒絕暱稱、角色
  或從屬欄位格式錯誤的輸入，範圍判斷接受，所以保留原本體；MUC 歷史的行動者位址 helper 也保留舊的接受範圍。SQL 與 digest
  的拼寫不變。
- C3-05／06：審計列出確切路由與 locator 查找兩種做法，採用前者：版本化信封帶確切路由，接收端不再查名冊。
- C3-12：S2S 的重複入列仍允許（叢集契約），只修正 completed 查詢中未受 fence 的保留。
- C3-01 保留被拒首次加入的鎖定房間保留；C3-08 邀請仍逐位受邀者提交，不改成全有或全無；C3-02 的 self-ping 仍更新租約，
  改為具名的活動命令。這些是審計列出、由架構決定的選項。
- 審計把 C3-09 的「維持現狀並改文件」與「保留建立者」並列，使用者選前者；C3-11 的兩個選項中使用者選較嚴格者。

尚未處理：C4（MIX）的 19 項由 S49 處理（WP-705 起）；debug build 的大 frame（訊息投遞 703 KB、協定分派 304 KB、
MUC groupchat 分派 215 KB、邀請處理 180 KB）是結構債，要把這些處理函式依分支拆成小函式；D 的其他上下文（message 起）；
第 2 版叢集信封沒有混版的自動化
測試；room-core 的序列化結構仍是字串欄位，要改成型別化欄位需要新的信封版本；聯邦 MUC MAM 的對端互通仍是
`EXT-FEDERATION` 的 F15。S47 記錄的 `maintenance_health` 偶發失敗已由 WP-693 修正。

新決定：

- 鎖定房間到期時銷毀房間與其中的 occupant，建立者也不例外（C3-09，WP-699）。
- 延遲的 MUC 管理事件以提交時與投遞時較嚴格者決定是否揭露真實 JID；升級前的待送列以較嚴格的方式渲染（C3-11，WP-700）。
- 叢集 MUC 投遞以確切 occupancy 路由為準，版本化信封不退回名冊（WP-695、697、698）。
- SM resume 沒有有效的 suspended 權威時 fail closed，不隱式重新加入（WP-696）。
- 鎖定房間的設定期限只由 PostgreSQL 的時鐘判斷（WP-702）。
- voice 請求帶真實 JID，送出與接收兩端在投遞前都重驗 moderator（WP-697）。

S48 後最大的生產檔仍是 `northstar-stream` 的 `local_routes/session_table.rs`（1,388 行），最大的測試檔仍是
`stage4_replay/tests.rs`（2,742 行）。workspace 測試由 3,687 個增為 3,777 個（ignored 由 395 個增為 438 個，其中
315 個在 `northstar-db-it`），原有名稱不變。新增的 43 個 ignored 資料庫測試中，36 個登記在 CI 執行的
`muc-db-wsl.sh`，7 個 render capacity 測試在 `repository-conformance-db-wsl.sh`。自建 schema 的 MUC 資料庫測試使用
`muc-db-wsl.sh` 會清理的前綴（`muc_lifecycle_test_`、`muc_invite_test_` 或 `muc_history_test_` 加 32 個十六進位字元）。
Cargo.lock 仍是 485 個套件；S48 沒有新 migration，連同 WP-694 的 0162 共 161 項。

### 5.45 S49 盤點：C4 語義退出（`d0e6af431bee732f1a134c636f9423eb6c1cb458`）

S49 修正 S48 審計的 C4（MIX，19 項），依審計的封包分工：WP-705 先只移動地把 MIX 協定與儲存的大檔拆成葉模組（P0），
WP-706 加入型別化的 MIX 位址與權威（P9，C4-18），之後 WP-707–714 各負責一個封包（P1–P8）平行開發，在一條鏈上依
WP-709、708、707、710–714 的順序接起來（WP-708 的 probe 回覆要用 WP-709 的 liveness API）。使用者決定了需要產品判斷的
兩項：C4-11 持久投遞綁定收件者的帳號 UUID，需要 migration 0163；C4-13 遠端 PAM 加入把邀請與 ANON 偏好完整轉送給遠端頻道。
C4 的 19 項發現至此全部關閉，room 上下文的語義退出完成。S48 推送後 CI 的多節點叢集測試失敗，由 WP-716 修正並併入本階段。
程式修改由 Codex CLI（`gpt-6.2-sol`）執行（第 6 節第 10 點）。

| WP | 內容 |
| --- | --- |
| WP-705 | P0：C4 的八個封包都會改同一批大型 MIX 檔，先把分支本體只移動到同一父模組的子模組。`northstar-mix-xmpp`：channel_iq 的成員、銷毀、偏好、建立與邀請，channel_pubsub 的存取與管理發布，session 的 PAM、名冊、presence 與 IQ relay，federation 的 disco、IQ 分派、PAM 完成、relay 結果與反射入口；IQ relay 到期與 presence 復原兩個 worker 從 `lib.rs` 移到 `workers/`。`northstar-room-postgres` 的 mix：頻道建立、探索與銷毀，參與者復原與成員，管理存取與表單，PAM 完成的讀取，presence 與訊息發布。父模組在舊路徑 re-export 每個移動的項目，呼叫端不變；陳述式、鎖、交易與 wire 輸出不變。架構門禁改在 MIX crate 的全部生產檔中找兩個 worker 的註冊，仍要求各恰好一個，模式、重要性、watchdog 與 drain 政策不變 |
| WP-706 | P9／C4-18：MIX 權威原本以字串傳遞，頻道 JID、參與者 ID、編碼的 relay JID 與 PAM 狀態在每個使用點各自解析。room-core 新增 `mix::authority`：`MixChannelAddress`、`MixChannelId`、`MixLocalParticipantId`、`MixRealJid`、`MixParticipantNick`、`MixStableParticipantId`、`MixParticipantId`、`MixRelayAddress`，以及 PAM 狀態、角色、JID 可見性、存取模型、撤回權、JID 可見性偏好、allow／block 與 PAM 操作的封閉 enum；每個 parser 只接受儲存字串與 wire 已使用的形式。room-application 與 mix-xmpp 既有的字串 helper 改為委派給這些型別，簽章、錯誤與輸出位元組不變 |
| WP-709 | P3／C4-04、C4-14 的 cutoff 部分：啟動時的 presence 清掃最多過期一頁，空頁就當作完成，被並行寫入者鎖住或在第一頁之後的列永遠顯示 presence；cutoff 取自程序時鐘，復原標記在交易開始時蓋章，開始於 cutoff 之前、寫入於其後的發布會被過期。`MixPresenceRecoveryRepository` 在唯讀快照取一個 PostgreSQL cutoff（`prepare_recovery`），保留 30 秒的 probe 視窗，每頁最多 128 列（`RECOVERY_PRESENCE_PAGE_CAP`）。每頁一個 READ COMMITTED 交易：生產者 fence、以 SKIP LOCKED 取過期的 presence 列、頻道共享鎖、寫 unavailable outbox，最後無鎖檢查是否還有剩餘；空頁但仍有剩餘時以 100 ms 到 1 s 的退避重試。明確的 available 發布在寫入時蓋標記；重新確保既有的確切 resource 只更新時間戳。等過 route gate 後重驗連線、capability generation、gate 身分、可用性、可路由性與帳號。`refresh_probe_presence_liveness` 保留明確的 payload，不建列也不入列。6 個 DB 測試 |
| WP-708 | P2／C4-03、C4-19：反射的 MIX 流量以多個陳述式讀帳號狀態、PAM 成員、訂閱與封鎖，期間提交的離開、重新加入或解除封鎖可能讓沒有任何單一狀態允許的反射通過；admission 失敗的反射原文仍可能封存與路由，新的儲存扇出到該位址的每個本地會話。`MixPamDeliveryRepository::pam_delivery_view` 以一個唯讀陳述式快照回答 presence、probe 與反射撤回的入口，不取列鎖或 advisory 鎖，送出或聯邦入列在讀取之後。`archive_verified_mix_reflection` 取型別化的頻道與收件者，在 READ COMMITTED 交易內取既有的來源共享 advisory 鎖、讀接收權威，再封存或去重，回傳 Denied、Conflict，或帶入准帳號 UUID 與 Stored／Replay 的 AdmittedOriginal；只有新的儲存在提交後扇出給該帳號有能力的本地會話，重放不扇出。反射的 presence 錯誤要求綁定的頻道、已加入且訂閱 presence 的啟用帳號、沒有頻道或網域封鎖、該帳號有能力的 resource，未綁定的錯誤被吸收。C4-04 的 probe 回覆部分接在 WP-709 之後：遠端已驗證 resource 對託管頻道送出的空 available presence 先呼叫 `refresh_probe_presence_liveness`，它改為回傳是否更新了該 resource 已知的 presence 列，已知的 payload 保留；沒有已知列時當作一般發布，從未發布過的參與者仍會出現。4 個 DB 測試 |
| WP-707 | P1／C4-01、C4-02、C4-13、C4-10 的成員部分：託管的 PAM 成員與訂閱是 Core 狀態在不同路徑寫入的第二份副本，直接的 Core 離開留下 PAM 列與名冊項目，Core 的訂閱變更不到 PAM 投影；名冊推送在提交後重讀最新的名冊變更，並行的 ban 與重新加入可能把版本配錯註記；查找與鎖之間被銷毀的頻道以 repository 錯誤失敗；遠端 PAM 加入丟掉邀請與 ANON 偏好。`MixPamProjectionRepository` 回傳 `CommittedMixChange<T>`：結果加上交易寫入的每個名冊列各一個 `CommittedMixRosterDelta`（帳號、版本、變更、註記）。加入、離開、訂閱與暱稱更新、銷毀、ban／ACL 與遠端 PAM 完成在既有的 READ COMMITTED 投遞交易內綁定已知的本地帳號與參與者 incarnation，鎖順序為投遞 fence、帳號 capability、頻道、參與者、PAM、名冊。每個改變 Core 訂閱的路徑都把同一組訂閱寫進 PAM 投影；直接的 Core 離開一併移除 PAM 列與名冊項目，重複清理成功且不增加版本；銷毀與 ban 在頻道之前依 UUID 升序鎖候選帳號。推送由 delta 渲染，提交後的重讀刪除。查找後遺失的頻道是型別化的 `HostedMixOutcome::MissingChannel`，對應既有的 item-not-found。遠端 PAM 加入以既有的 XEP-0369 語法轉送邀請與 ANON 表單，預期值放在不透明的請求 ID；結果漏掉請求的偏好時走格式錯誤結果的路徑，不提交成員或名冊變更。投影 port 不是 `MixRepository` 的 supertrait，由 MIX host port 同時要求兩者，避免測試替身的預設回退形成 trait 循環。7 個 DB 測試 |
| WP-710 | P4／C4-05、C4-08、C4-09、C4-14 的項目 ID 部分：偏好、資訊與設定表單在交易前與儲存狀態合併，兩個不相交的編輯會遺失其中之一，回覆可能報告未提交的值；設定在取頻道鎖之前檢查擁有權，期間被撤銷的擁有者仍可套用；預設值與無效數字由提交內容決定；資訊與設定的項目 ID 各自讀程序時鐘。`MixAdministrationRepository` 改取只帶提交欄位的 `PreferencePatch`、`InfoPatch`、`ConfigPatch`，在既有的已提交投遞 reconciliation 之後各以一個 READ COMMITTED 交易執行：投遞 advisory fence、可選的聯邦 IQ 鎖、頻道 FOR UPDATE，偏好再取參與者與偏好列。patch 合併進鎖定的狀態，回覆、投影與聯邦 journal 用提交的值。鎖定的 JID 可見性不再允許的偏好回 modify/not-acceptable 並保留原偏好；資訊依鎖定的列檢查提交的可見性；設定在鎖下授權目前的擁有者（auth/forbidden，不留副作用），保留預期 revision 衝突，格式錯誤或溢位的數字退回鎖定的值。room-core 新增 `MixClock`（系統與固定實作），`MixService` 每個命令以 `prepare_item_timestamp` 取一次，建立頻道的兩個初始項目共用同一個 ID，RFC 3339 格式不變。7 個 DB 測試 |
| WP-711 | P5／C4-06、C4-07、C4-12：託管頻道的 disco#info 與 #items 以多個陳述式讀設定、名稱、請求者的 admission 與角色以及 MUC 鏡像，並行的設定或角色變更可能得到一半舊一半新的回答；隱藏頻道與不存在的頻道回答不同，洩漏了隱藏頻道；建立在成功路徑內連結 MUC 鏡像，連結失敗讓已提交的建立失敗，等待中的連結可能接到同一 localpart 重建的頻道。`MixHostedDiscoRepository::hosted_disco` 以一個 SELECT 在陳述式快照讀型別化的 incarnation、探索設定與名稱、行動者的 admission 與角色以及 active 的 MUC 對應，不取鎖也不寫入；C2S info／items 與 S2S info 由這個 view 渲染，隱藏頻道與不存在的頻道回相同的 item-not-found。建立交易不變；`link_created_mix` 之後在自己的 READ COMMITTED 交易內連結：既有的 `FOR UPDATE OF c, r` 成對鎖、鎖後檢查共同擁有權、插入前鎖住既有的鏡像列，以建立的頻道 UUID fence。連結失敗只記錄，已提交的建立仍成功；過時的 UUID 不會連到替換的頻道。5 個 DB 測試 |
| WP-712 | P6／C4-17、C4-14 的經過時間部分：relay 的 MIX IQ 回覆或逾時 stanza 回程時依 JID 定址，可能到達替換的本地會話、同位址重建的頻道或替換的 PAM 成員；relay 等待檢查期間越過期限的回覆，若到期 worker 還沒 tick 仍可能勝出。room-core 新增 `RelayReturnAuthority` 與 `RelayReturnRoute`（帶帳號、驗證 generation 與連線的確切本地路由，或聯邦 full JID）、`RelayPamIncarnation`、`MixRelayMonotonic` 時鐘與 `ResponseTake`。`MixIqRelayIndex::take_response(id, expected, now)` 以 admission token 在共用的 30 秒單調期限上消費，回覆與到期 worker 恰好一個消費者，過時的回覆不能取用重用的 ID。託管 profile 快照另外回傳授權轉送的頻道 UUID，`MixRelayReturnRepository` 回答該頻道、PAM incarnation 與本地帳號是否仍為目前的，`deliver_return` 只在原本的確切連線入列。單純的離開或封鎖不重新授權、也不取消已 admission 的回覆；PAM incarnation、頻道 UUID、帳號或路由不同時，回覆與逾時都抑制。遲到但仍合格的回覆產生既有的 remote-server-timeout；聯邦回程仍定址到已驗證的 full JID，協定沒有連線 token。回程檢查是無鎖的獨立讀取；index 先取 admission mutex 再取 map 分片，await 期間不持有 guard。2 個 DB 測試 |
| WP-713 | P7／C4-10 的訊息部分、C4-11：一般 MIX 發布先以無鎖讀取渲染發布者身分，再在鎖下渲染一次，兩次可見性變更造成衝突，期間被銷毀的頻道以 repository 錯誤失敗；持久的本地投遞只記收件者位址，同名刪除後重建的帳號可能收到舊帳號的訊息。`MixPublicationRepository::publish_message` 從 READ COMMITTED admission 交易（投遞 fence、頻道 FOR UPDATE、意圖與發布者讀取、封存與 outbox 寫入）讀到的發布者事實同步渲染一次；鎖下頻道或發布者不見時回 Absent，對應 item-not-found。migration 0163 在 `mix_delivery_recipients` 與 `mix_delivery_dead_letters` 加 `recipient_local_user_id`，以 migration 當時存在的帳號回填本地收件者（C4-11，使用者決定）；投影把每個本地收件者綁到目前的帳號，沒有帳號的本地位址不建列，遠端收件者仍以位址為準。封存或路由之前，worker 與接收的叢集節點以無鎖的獨立讀取檢查 claim 的列的帳號仍存在、啟用並擁有選定的會話；不符或舊的 NULL 走既有的 account-unavailable dead letter。dead letter 與 requeue 保留原 UUID；叢集信封、claim token 與 ACK 不變。9 個 DB 測試 |
| WP-714 | P8／C4-15、C4-16：聯邦邀請請求在一個交易授權，拒絕的 journal 與入列在另一個交易，與第一次決定競爭的重試可能被重新授權或看到不同的答案；精確重試可能產生第二個 token，改變的 digest 依碰撞被發現的位置回不同的錯誤。`MixInvitationRepository::execute_mix_invitation` 取型別化的頻道位址、頻道 UUID、邀請者與受邀者，token 的熵在寫入前由 OS 準備（Debug 時遮蔽）。聯邦路徑維持預設的 READ COMMITTED：IQ 鍵 advisory 鎖、清理過期結果並查 digest、頻道列鎖、權威檢查、只在成功時清理 token 並插入雜湊、結果 journal，再取既有的 S2S outbox 鎖；拒絕不寫 token，拒絕與 S2S 回覆隨決定一起提交。本地路徑取相同的頻道與 token 鎖，不取 IQ fence、journal 或 outbox。`finalize_mix_iq` 為已持有 admission fence 的呼叫者記錄結果。精確重試回原本的 token、不產生新雜湊；改變的 digest 不論在分派前、fence 或 fallback admission 被發現，都回同一個 cancel/conflict。wire 方法仍是 get；token 格式、一小時 TTL、雜湊儲存、七天的結果保留與錯誤優先順序不變。5 個 DB 測試 |
| WP-716 | S48 推送後 CI 的多節點叢集 job 失敗：測試斷言一次明確的 room disco#items 讀取會在 3 秒內把已崩潰節點的成員從 Redis MUC 投影移除。WP-701 之後這個讀取只在一個 PostgreSQL 快照回答、什麼都不寫（包括 Redis），WP-695–701 那次 CI 通過只是剛好碰上 30 秒一次的叢集維護。測試保留讀取的檢查（回覆已不含該成員），改為最多等 45 秒讓維護完成：維護會續約本地的確切 occupant、掃描每個 active 房間，並移除節點與程序租約都已消失的成員。只改 `scripts/cluster-wsl.py` |
| WP-717 | 記錄階段 |

讀寫規則：

- MIX 命令的權威、名冊 delta 與 PAM 投影在同一個 READ COMMITTED 交易提交；推送、回覆與聯邦 journal 由回條帶出的 delta
  與提交的值渲染，不在提交後重讀。
- 鎖順序：投遞 advisory fence、（聯邦 IQ 才有的）IQ 鍵鎖、帳號 capability、頻道、參與者、PAM、名冊；銷毀與 ban 在頻道之前
  依 UUID 升序鎖候選帳號。presence 復原每頁依序取生產者 fence、SKIP LOCKED 的 presence 列、頻道共享鎖。
- 查詢不取鎖：託管探索、PAM 入口與 relay 回程的檢查以一個陳述式快照或無鎖的獨立讀取回答；PAM 資格是快照決定。
- 時間：presence 復原的 cutoff 由 PostgreSQL 取一次；管理項目的時間戳每個命令由 `MixClock` 取一次；relay 期限用單調時鐘，
  回覆與到期共用一個消費 token。
- 身分：持久的本地投遞綁定帳號 UUID，封存或路由前重驗帳號與會話；relay 回程只到原本的確切連線，聯邦回程以已驗證的
  full JID 定址。
- 型別：MIX 位址、參與者 ID 與 PAM 狀態由 room-core 的型別解析，SQL 與 wire 邊界轉回相同的字串。

部署：migration 0163 對 `mix_delivery_recipients` 與 `mix_delivery_dead_letters` 取 ACCESS EXCLUSIVE 鎖，回填改寫符合的列。
先停止 MIX 寫入者，migrate，升級所有節點，再恢復；舊 worker 會略過帳號檢查。叢集信封、stanza、儲存的編碼與封存位元組不變。

線上行為的改變：

- 刪除後以同名重建的帳號不再收到舊帳號的持久 MIX 投遞；migration 時沒有帳號的本地收件者列與帳號不符的 claim 走既有的
  account-unavailable dead letter（C4-11，使用者決定）。
- 遠端 PAM 加入把邀請與 ANON 偏好轉送給遠端頻道；結果漏掉請求的偏好時當作格式錯誤，不提交成員或名冊（C4-13，使用者決定）。
- 直接的 Core 離開一併移除 PAM 成員與名冊項目；Core 的訂閱變更同步到 PAM 投影。
- 管理表單只套用提交的欄位；鎖定的 JID 可見性不允許的偏好回 modify/not-acceptable；被撤銷擁有權的設定回 auth/forbidden。
- 隱藏的頻道對 C2S 探索回答與不存在的頻道相同的 item-not-found；MUC 鏡像連結失敗不再讓已提交的建立失敗。
- 查找與鎖之間被銷毀的頻道回 item-not-found，不再是內部錯誤。
- 反射的原文只有 admission 通過才封存與路由，只扇出到入准帳號有能力的會話；未綁定的反射 presence 錯誤被吸收。
- relay 的回覆與逾時只回到原本的確切連線；頻道、PAM incarnation、帳號或路由被替換時兩者都不送。
- 聯邦邀請的精確重試回原本的 token；拒絕不產生 token。
- 啟動時的 presence 復原清完所有過期列，包括被鎖住或在第一頁之後的列；空的 probe 回覆保留已知的 presence payload。

其他 stanza、錯誤條件、token 格式與 TTL、叢集信封與儲存格式都不變。

與審計的差異：

- C4-15：審計把邀請的 GET 列為改變狀態的命令（LAYER）。wire 方法維持 get，改以 IQ fence 讓授權、token、結果 journal 與
  S2S 回覆原子提交。
- C4-13：協定沒有邀請的回聲，伺服器無法驗證對端是否使用了 token，只能檢查結果是否保留請求的偏好。
- C4-12：審計列出原子 bridge 與分開連結兩種做法，採用後者：建立交易不變，連結在自己的交易以頻道 UUID fence，失敗只記錄。
- C4-03：PAM 資格是快照決定，讀取之後的離開或封鎖不撤銷已讀到的決定；C4-17：單純的離開或封鎖不取消已 admission 的
  回覆，只有 incarnation、頻道 UUID、帳號或路由不同時才抑制。這些是審計列出、由架構決定的選項。
- C4-18：依審計，型別作為前提落地，只在新 port 與擁有封包的呼叫端使用，不大量改名未觸及的 port。

尚未處理：room-postgres 的 `mix/channel.rs` 等字串 helper 還沒改用 WP-706 的型別；WP-705 為保持只移動而在抽出的函式
加上的 `clippy::needless_return`、`clippy::ptr_arg` 與 `clippy::too_many_arguments` 豁免要逐步移除（後者改成參數結構）；
WP-701 之後 `northstar-muc-xmpp` 的 `discovery` 模組已沒有呼叫者，可以刪除；S48 記錄的 debug build 大 frame 仍是結構債；
D 的下一個上下文是 message；MIX 聯邦的對端互通仍是 `EXT-FEDERATION`。

新決定：

- 持久的本地 MIX 投遞綁定收件者帳號 UUID，投遞前重驗（C4-11，WP-713，migration 0163）。
- 遠端 PAM 加入完整轉送邀請與 ANON 偏好（C4-13，WP-707）。
- PAM 投影是 Core 成員在同一交易寫入的投影，名冊推送由提交的 delta 渲染（WP-707）。
- 隱藏頻道與不存在的頻道對探索回答相同（WP-711）。
- MUC 鏡像連結是建立之後的 best effort，以頻道 UUID fence（WP-711）。
- relay 的回覆與逾時恰好一個消費者，回程只到確切的原連線（WP-712）。

S49 後最大的生產檔仍是 `northstar-stream` 的 `local_routes/session_table.rs`（1,388 行）；MIX 協定 crate 最大的生產檔由
`federation.rs` 的 1,036 行降為 `message.rs` 的 772 行，room-postgres 的 mix 模組由 `admin.rs` 的 789 行降為
`pam_completion.rs` 的 731 行；最大的測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。workspace 測試由 3,777 個增為
3,860 個（ignored 由 438 個增為 483 個，其中 360 個在 `northstar-db-it`）。原有名稱只有一個改變：WP-713 讓一般發布只渲染
一次，原本測兩次渲染的 `channel_archive_identity_is_rendered_once_more_and_second_mismatch_conflicts` 改測仍會重新渲染的
撤回路徑，名稱改為 `retraction_archive_identity_is_rendered_once_more_and_second_mismatch_conflicts`。新增 38 個單元測試與
45 個 ignored 資料庫測試，資料庫測試全部登記在 CI 執行的 `mix-family-db-wsl.sh`，並列入 `room-db-experiments.py` 的預期清單
（共 120 個）。Cargo.lock 仍是 485 個套件；新增 migration 0163，共 162 項。

### 5.46 S50 盤點：C5 語義退出（`f94a3dc69bc59d70f2bad0bb95ab80260baf4ae3`）

S50 依[後續路線圖](next-steps-roadmap.zh-TW.md)處理 D 的第二個上下文 message。先唯讀審計（WP-718，報告不入庫），
得到 C5 的 21 項發現與十個封包（P0–P9）。WP-722 先只移動地拆分訊息處理的大檔（P0），WP-723 單獨修正最嚴重的 C5-01，
WP-724 落地共用的行動者 fence 與事件來源（P1），之後 WP-725–733 各負責一個封包平行開發，在一條鏈上依 WP 編號接起來。
使用者決定了需要產品判斷的八項（C5-03、04、06、10、11、12／13、14、21）；C5-07、08、19 採審計的預設。C5 的 21 項發現
至此全部關閉。S49 與 S50 之間另有三個清理 WP（WP-719–721），內容見第 8 節。程式修改由 Codex CLI（`gpt-6.2-sol`）執行
（第 6 節第 10 點）。

| WP | 內容 |
| --- | --- |
| WP-718 | 唯讀審計 message 上下文（報告不入庫）：C5 的 21 項發現、十個封包與需要使用者決定的選項 |
| WP-722 | P0：後面的封包都會改同一批大型處理函式，先只移動。`northstar-message-xmpp` 的 C2S 訊息路徑拆成 `messaging/message_delivery/` 下的 rated admission、遠端路由、本地目標、持久提交、撤回、離線 fallback 與 Carbons 葉模組，邀請的前置檢查、授權與授予移到 `invitation_admission.rs`；聯邦入站路徑拆成 `federated_message/` 下的 route port、降級、收件者政策、持久提交、撤回與後續處理；`northstar-stream` 的 session table 把直接路由與 Carbons 選擇器移到 `local_routes/session_table/`。葉函式以參考取用處理函式的可變狀態，效果順序、SQL、wire 輸出與公開 API 不變。`check-abuse.mjs` 與 `check-federated-route-boundaries.mjs` 跟著移動的程式碼檢查 |
| WP-723 | C5-01：叢集 listener 以一個收件者帳號的 spool 列驗證持久的 C2S 契約後，才列舉目標 JID 目前的本地會話；期間帳號被刪除並以同名重建時，新帳號的會話不符合持久來源，listener 改走一般佇列，舊帳號的 stanza 可能送到新帳號並回報 live 接受。`fan_out_direct_delivery` 在隱私查詢、佇列與接受記錄之前略過帳號 UUID 與持久收件者不同的會話；沒有符合的會話時不回報 live 接受，spool 列留給重播。信封與 SQL 不變 |
| WP-724 | P1／C5-02、C5-17、C5-18 的型別部分：message-core 新增 `ActorGenerationFence` 與 `AuthenticatedMessageActor`（帳號、驗證 generation、連線、正規化的 full JID），`MessageSession::message_actor()` 由串流會話的已驗證帳號、路由連線與綁定的 full JID 建立；C2S 的個人訊息與撤回命令帶這個 fence，S2S 入口為 None。message-core 新增 `MessageEventSource`（`now`、`new_stanza_id`），處理葉模組的 11 個 stanza ID 與 delay 取樣改讀 host 的來源。這個 WP 只攜帶事實，由 WP-726、728、729 強制 |
| WP-725 | P2a／C5-21、C5-05、C5-06 的下限：叢集的 Live admission 以 `claim_id = message_id` 預留 spool 列，`from_durable` 因此拒絕每個遠端的 Live 主要投遞，訊息退回重播。新的 `DurableC2sReserved` 攜帶這個初始預留；帶預留契約或確切受眾的訊息 payload 使用 `protocol_version` 14，心跳、presence 與其他 payload 仍是 13。v13 listener 拒絕 v14 且不入列，送出端接受相關的零投遞回條並重新武裝預留，改走同帳號的重播。接收端以一個無鎖查詢讀 stanza 與目前的 claim，只在 claim 仍等於初始預留時提供投遞，socket fence 在寫出位元組前輪替它。message-application 新增 `ExactMessageRoute`（full JID、帳號、驗證 generation、連線、節點）與 `ExactMessageRoutePort`：本地入列在該 full JID 的會話換了帳號、generation 或連線時拒絕；遠端信封帶 `expected_connections`，listener 重驗。bare JID 的遠端主要投遞與本地一樣只取非負優先權。3 個 DB 測試 |
| WP-726 | P3／C5-02、C5-03、C5-04：C2S 行動者的帳號 UUID 與驗證 generation 在提交交易內檢查，過期、停用或刪除的行動者回既有的 unavailable-sender，不留任何投影。提交依序取既有的叢集權威、排序的帳號鎖，再讀封鎖並以一個陳述式取樣隱私選擇與規則、名冊、MAM 偏好與預設 spool 資格（`PRIVACY_DECISION_FACTS` 與 `ARCHIVE_ADMISSION_FACTS`），之後才寫身分、封存、spool 或 outbox；不增加隱私、名冊或封鎖政策的鎖。獨立的離線 fallback 在插入前以相同方式重驗行動者與預設政策。volatile 歷史仍在 live 路由之後 best effort 寫入，但用路由前取得的封存決定（C5-03，使用者決定）。`privacy_allows_session` 改為唯讀：一個快照、不續約租約、不取列或 advisory 鎖；已命名的 active 清單不見或過期時拒絕，直到連線重新選擇（C5-04，使用者決定）；`deployment-capacity-session-leases` 心跳為它續約的連線續約未過期的選擇。6 個 DB 測試 |
| WP-727 | P5／C5-08、C5-09：Bind2 只在收件者可見的確切 MAM 投影仍存在時才抑制 spool 列：在帳號、active 選擇與 spool fence 之後以 `FOR SHARE SKIP LOCKED` 取封存列，保留清理持有該列或沒有證據（暫時 spool、沒有收件者投影）時投遞 spool 副本，不再只信任歷史旗標（C5-08 的保守做法）。登入、優先權轉換、Bind2、SM resume 與叢集復原以確切路由開始重播，每次抑制或入列前重驗連線、驗證 generation、隱私選擇、封鎖與名冊政策；政策改變只釋放尚未轉交的後綴並重試，連線被替換時停止。等待佇列容量時不持有資料庫鎖。4 個 DB 測試 |
| WP-728 | P6／C5-10、C5-11、C5-12、C5-19，C5-17 的 tombstone 部分：本地撤回意圖屬於寄件者帳號 UUID。migration 0164 為 `personal_retraction_intents` 加 `sender_account_id`，只在外送請求或與收件者不同的擁有者證明寄件者時回填，並以兩個 partial unique index（帳號範圍與位址範圍）取代只看位址的身分（C5-11，使用者決定）；重建的帳號可以重用動作 ID，遠端重放保留位址範圍。行動者的驗證 generation 在寫入交易內鎖定。兩個擁有者的原文在一個快照鎖定（C5-19）；撤回只取消確切對應且沒有連線持有的 spool 列，與 tombstone 同交易，被進行中的投遞持有時等待後整個重試（C5-10，使用者決定）；成對的 tombstone 共用交易的 PostgreSQL 時間。帶明確 no-store 的撤回在 C2S、S2S 與元件路徑回 wait/service-unavailable，不留持久效果（C5-12，使用者決定）；零匹配的撤回維持 forward-only。10 個 DB 測試 |
| WP-729 | P7／C5-14、C5-15，Push 的 C5-02、C5-17：一個 PostgreSQL 快照提供 claim 的離線數、待處理 presence 數與合格訂閱；轉交在路由與叢集 fallback 之前重驗確切的 claim，過時的 claim 不進佇列也不算失敗。佇列接受是轉交邊界，不召回（C5-14，使用者決定）。Push 變更依序鎖帳號 advisory、訂閱、嘗試；過期嘗試的清理改為獨立的 `FOR UPDATE SKIP LOCKED` 有界批次。擁有者的啟用與停用在寫入交易內以 `northstar_lock_auth_generation` 檢查帳號與驗證 generation；請求合併、關聯到期與 claim 時間用交易的資料庫時間。6 個 DB 測試 |
| WP-730 | P8／C5-13、C5-20：message-core 新增 `processing_policy.rs`，以一個純函式分類訊息允許的效果（各方向的持久化、只能 volatile、只是訊號）；C2S 送往遠端網域或元件、S2S 本地投遞與 S2S 送往已設定元件的流量都使用它。送往元件的 S2S 訊息先通過共用的驗證與分類，不再走早期的通用 outbox。明確 no-store 只走 live 路由，沒有路由接受時回 wait/service-unavailable 且不寫入；只有喚醒能力的元件連線不接受 volatile 流量。錯誤 stanza 不進 S2S outbox；獨立的訊號（回條、chat marker 含舊名、chat state）只有在健康模式下帶明確 store 提示才進入。C2S 的 InProgress 與 Denied 速率決定對 `type='error'` 的輸入靜默丟棄。1 個 DB 測試 |
| WP-731 | P9／C5-16，XEP-0215 的 C5-17：`ExtDiscoService::list_services(ExtDiscoQuery)` 是唯讀查詢，不碰速率計數；`issue_credentials(ExtDiscoCommand, IssuanceTime)` 負責選擇器比對、拒絕順序、先帳號後 IP 的計費與憑證推導，回傳 `ExtDiscoIssuance` 或型別化的 `ExtDiscoRejection`。XMPP adapter 取樣一次時間：host 的 `MessageEventSource` 的牆鐘與一個單調時間點。wire 輸出與程序內計費不變 |
| WP-732 | P2b／C5-06：bare JID 的主要訊息送到帳號在所有叢集節點中優先權最高的非負 available resource（RFC 6121 8.5.2.1.1，使用者決定），不再是「先本地、再第一個遠端節點」。擁有節點把每個會話的路由 presence 發布到 Redis 的 `session_presence:<full JID>`（值為 `<連線 uuid>|<available 0/1>|<優先權>|<seq>`，TTL 同會話）；受保護的腳本只在 session 與 instance 鍵指向本節點與該連線時、且每連線的 seq 較新時寫入；確切續約延長它，拆除、維護釋放與過時擁有者接管刪除它；發布是 best effort（2 秒上限），不讓 presence stanza 失敗。擷取以一個 pipeline 的 GET 讀取（runtime 的 Redis ACL 已允許 GET，不需 MGET），只在記錄的連線與擷取的路由相符時採用。`primary_ranking.rs` 排序：已知 available 且非負者依優先權，同分本地優先，遠端依節點與 full JID；再來是 presence 未知的遠端；已知 unavailable 或負優先權者捨棄。每次遠端嘗試是指名一個連線的 v14 確切受眾，被拒時換下一個。S2S 仍是本節點優先：它的送出函式無法指定單一擷取的連線。3 個 ignored 真實 Redis 測試登記在 `muc-cluster-wsl.sh` |
| WP-733 | P4／C5-07：C2S 扇出在後續工作之前依連線擷取本地 Carbons 受眾；本地與叢集投遞在入列前一刻重驗該連線、它的 Carbons 啟用、適用時的 MUC 範圍，以及 XEP-0191 封鎖與 XEP-0016 隱私，查詢錯誤只略過該 resource。遠端副本以簽章的 v14 carbons-only 信封傳送（`carbons_only=true`、volatile 投遞、`expected_user_id`、`expected_auth_generation`、把每個擷取的 full JID 對應到連線 UUID 的 `expected_connections`，MUC 範圍另帶 `carbon_muc_room` 與 `carbon_muc_nick`），擁有節點只接受給這些連線，並在入列前檢查 Carbons 旗標；同 JID 的替換不在受眾內。不另做啟用狀態的 probe：每則訊息每個遠端 resource 多一次往返，仍與入列時的檢查競爭，而後者才是權威。v13 的拒絕或缺少確切 ACK 記錄並計入 Carbon 失敗，沒有舊版 fallback 或重試；Carbons 不進歷史、離線 spool 或叢集重試。2 個 DB 測試 |
| WP-734 | 記錄階段；新增 CI 執行的 `message-authority-db-wsl.sh`，登記 WP-725–733 的 32 個資料庫測試 |
| WP-735 | S50 推送後 CI 的多節點叢集 job 失敗：`cluster-wsl.py` 的 ACK probe 仍期望送往 full JID 的 volatile 訊息帶節點協定第 13 版。WP-725 起這類 payload 攜帶擷取的確切路由（`expected_connections`），使用確切訊息契約第 14 版。probe 改從 `delivery_contract.rs` 讀第 14 版，並檢查確切的目標連線；離線的 `test-cluster-ack-pause.py` 改用同一形狀，並拒絕第 13 版、缺少或不符的路由。只改測試腳本 |

讀寫規則：

- 行動者權威：C2S 命令帶 `ActorGenerationFence`，直接訊息、撤回與 Push 的擁有者變更都在寫入交易內檢查帳號與驗證
  generation；S2S 入口沒有本地行動者。
- 鎖順序：叢集權威、排序的帳號鎖，再以一個陳述式讀封鎖、隱私、名冊、MAM 偏好與 spool 資格，之後才寫投影；Push 為帳號
  advisory、訂閱、嘗試；撤回在一個快照鎖定兩個擁有者的原文，再取消沒有連線持有的 spool 列。
- 查詢不寫入：`privacy_allows_session` 唯讀，續約只由心跳與明確的會話生命週期做；ExtDisco 的列表不碰計數。
- 確切路由：投遞以擷取的 `ExactMessageRoute`（帳號、generation、連線）為準，本地入列與遠端 listener 都重驗；路由不見時
  spool 列留給同帳號的重播，不以 JID 重新解析。叢集訊息契約第 14 版攜帶初始預留與確切受眾。
- 重播：每次抑制或入列前重驗路由與政策；Bind2 只有在確切的 MAM 投影仍存在時才抑制，否則投遞。
- 轉交邊界：佇列接受即轉交，訊息、Push 與 Carbons 都不召回。
- 時間：stanza ID 與 delay 由 `MessageEventSource` 取樣；tombstone、Push 的窗口與到期用交易的資料庫時間。

部署：

- migration 0164 刪除舊版 binary 作為衝突目標的位址身分 index：先停止所有舊的伺服器程序，migrate，只啟動新版。
- 叢集訊息契約第 14 版：v13 節點拒絕 v14 的訊息 payload 且不入列，送出端退回同帳號的重播，所以混版期間跨節點的 Live
  投遞、確切受眾與遠端 Carbons 會退化（重播或計為 Carbon 失敗），不會送錯對象；所有節點一起升級。
- Redis 的 `session_presence:*` 鍵由新版節點寫入，runtime 的 Redis ACL 不需改變；舊節點不寫，排名把它們的 resource 當成
  presence 未知。
- S2S 的 bare JID 投遞仍是本節點優先；WP-726 的確切選擇只涵蓋本地的隱私選擇，遠端只提供可達性，由接收節點在入列前
  檢查自己的選擇。
- Push 的失敗計數不再包含過時的 claim；Bind2 在證據不足時多投遞而不是丟棄。

線上行為的改變：

- 只在另一個叢集節點上線的收件者即時收到訊息，不再等重播；bare JID 的主要訊息送到全叢集優先權最高的非負 resource
  （C5-06、C5-21，使用者決定）。
- 刪除後以同名重建的帳號不會收到舊帳號的持久訊息；被替換的連線、改變的 generation 或帳號不會收到原路由的投遞。
- 改密、管理員重設或停用之後，舊連線的訊息、撤回與 Push 變更回 unavailable，不留投影。
- 封鎖、隱私或名冊在提交前改變時，訊息依提交時的狀態拒絕；已選擇的 active 隱私清單不見或過期時拒絕，直到重新選擇
  （C5-04，使用者決定）。
- 撤回取消尚未被連線持有、確切對應的離線原文（C5-10，使用者決定）；帶 no-store 的撤回回 wait/service-unavailable
  （C5-12，使用者決定）；重建的帳號可以重用動作 ID（C5-11，使用者決定）。
- S2S 送往元件的訊息依共用政策處理：no-store 沒有 live 路由時回 wait/service-unavailable；獨立的訊號只有帶 store 提示
  才進 S2S outbox；錯誤 stanza 不進 outbox。
- Bind2 在 MAM 證據不見時投遞 spool 副本；重播中政策改變只釋放後綴。
- Carbons 只送到擷取時啟用且在入列時仍啟用的確切連線，遵守封鎖與 active 清單；晚綁定的 resource 不在受眾內。
- Push 的回應計數來自一個快照；過時的 claim 不送出。
- C2S 收到速率限制中的 `type='error'` 訊息時靜默丟棄。

其他 stanza、錯誤條件、儲存的編碼與 wire 格式都不變。

與審計的差異：

- C5-07：審計建議遠端的啟用狀態在擷取時以 probe 取樣。實作移除了 probe，只在擁有節點入列前檢查：probe 每則訊息每個遠端
  resource 多一次往返，仍與入列時的檢查競爭。
- C5-06：審計把排名列在版本化契約裡；實作分成 WP-725 的非負下限與 WP-732 的全叢集排名，排名的 presence 用 Redis 的
  受保護記錄，不改信封版本。S2S 維持本節點優先。
- C5-08：審計允許遷移持久的封存指標；實作沿用既有的 ID，以鎖下的確切投影證明，證據不足時投遞（審計的保守選項）。
- C5-14：轉交邊界定在佇列接受，沒有 schema 連結（審計的建議）。
- C5-18：依審計，型別作為前提落地（行動者、確切路由、處理政策），只在新 port 與擁有封包的呼叫端使用。

尚未處理：撤回的相容 operation ID 仍取程序的隨機來源（呼叫端沒有 host）；WP-726 的確切選擇不跨節點；
`clippy::too_many_arguments` 豁免改成參數結構；debug build 的大 frame 仍是結構債；D 的下一個上下文依 5.4 的順序；
聯邦的對端互通仍是 `EXT-FEDERATION`。

新決定：

- 叢集訊息契約第 14 版攜帶初始預留與確切受眾，混版時退回同帳號的重播，不降級語義（C5-21、C5-05，WP-725）。
- bare JID 的主要訊息依全叢集的優先權排序，presence 由受保護的 Redis 記錄提供（C5-06，WP-732）。
- 隱私查詢唯讀，遺失的 active 選擇 fail closed（C5-04，WP-726）。
- volatile 歷史以送出時準備的事實 best effort 寫入（C5-03，WP-726）。
- 撤回取消沒有連線持有的確切原文，本地意圖綁定寄件者帳號（C5-10、11，WP-728，migration 0164）。
- no-store 與 C2S 一致：撤回拒絕，訊息只走 live 路由（C5-12、13，WP-728、730）。
- 訊息、Push 與 Carbons 的轉交邊界是佇列接受，不召回（C5-14，WP-725、729、733）。

S50 後最大的生產檔是 `northstar-message-core` 的 `jingle.rs`（1,376 行）：WP-722 把 `northstar-stream` 的
`local_routes/session_table.rs` 由 1,388 行降為 702 行，message-xmpp 的 `message_delivery.rs` 由 1,284 行降為 676 行、
`federated_message.rs` 由 886 行降為 457 行；最大的測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。workspace 測試由
3,855 個（WP-719 刪除未使用 helper 的 5 個測試之後）增為 3,937 個（ignored 由 483 個增為 518 個，其中 392 個在
`northstar-db-it`），原有名稱全部保留。新增 47 個單元測試與 35 個 ignored 測試：32 個資料庫測試登記在 CI 執行的
`message-authority-db-wsl.sh`，3 個 Redis 測試在 `muc-cluster-wsl.sh`。Cargo.lock 仍是 485 個套件；新增 migration 0164，共 163 項。

### 5.47 S51 盤點：C6/C7 語義退出（`ac4c8c2e317ed743cf29d40f826d34c020a03c05`）

S51 依[後續路線圖](next-steps-roadmap.zh-TW.md)處理 D 的第三個上下文 roster／presence／privacy。先平行唯讀審計兩份
（WP-736 名冊與 presence，C6 的 22 項；WP-737 隱私與封鎖，C7 的 19 項；報告不入庫）。WP-738、739 先只移動地拆分之後
會被修改的大檔，WP-740–742 落地共用的型別、叢集確切控制契約第 15 版與唯讀的通訊政策讀取，之後 WP-743–759 各負責
一組發現平行開發，在一條鏈上接起來。使用者決定了需要產品判斷的八組（C6-01／C7-04、C6-12／C6-04、C6-14／C6-07、
C6-15、C7-03、C7-08、C7-12、C7-16），其他採審計的預設。C6 與 C7 的 41 項發現至此全部關閉。程式修改由 Codex CLI
（`gpt-6.2-sol`）執行（第 6 節第 10 點）。

| WP | 內容 |
| --- | --- |
| WP-736 | 唯讀審計 roster／presence 上下文（報告不入庫）：C6 的 22 項發現、封包與需要使用者決定的選項 |
| WP-737 | 唯讀審計隱私與封鎖（XEP-0016、XEP-0191，報告不入庫）：C7 的 19 項發現、封包與需要使用者決定的選項 |
| WP-738 | 只移動：roster-xmpp 的 `presence.rs` 拆成頭像、directed、訂閱路由、probe 路由、廣播（受眾、初始）與通知葉模組，`protocol_session.rs` 拆出名冊同步與 presence staging，`presence_delivery.rs` 拆成 directed、訂閱與 current，`federated_presence.rs` 拆成轉移、一般、重播、probe 與渲染，`roster.rs` 拆出渲染；roster-postgres 的 presence 拆成本地、入站與出站，persistence 拆出移除與 journal；cluster 的 node delivery、listener 的 presence 與 delivery、presence routing 的 probe，以及 stream dispatch 的 full-JID IQ 各拆出葉模組。從長函式移出的分支回傳 `ControlFlow`，保留原本的提前返回；公開入口與 re-export 不變，架構邊界檢查跟著讀新的子模組 |
| WP-739 | 只移動：roster-postgres 的隱私模組拆成查詢、清單命令、active 租約與決定，封鎖拆成變更與候選；roster-xmpp 的封鎖、隱私與 fanout 拆成查詢、變更、推送、presence、active 選擇、清單命令與 codec；cluster 的政策推送與封鎖 presence 送出端各成子模組。行為、SQL、鎖順序、wire 輸出與測試不變，只有產生的 tracing target 跟著模組路徑 |
| WP-740 | 契約：roster-core 新增 `RosterActor`（帳號 UUID、驗證 generation、連線、full JID）、`ExactPresenceRoute`（擷取的傳輸路由，不授權給之後持有同一 JID 的人）、`RosterVersion`、`SubscriptionAction`／`SubscriptionOrigin` 與提供時間和協定 ID 的 `RosterEventSource`；roster-application 的 `SystemRosterEvents`（UTC 時鐘、UUIDv4）；會話驗證並綁定後由 `SessionIdentity::roster_actor()` 提供行動者；xep-0016 的 `PrivacyListName` 與 `PrivacyMatcher`。呼叫端行為不變 |
| WP-741 | 契約：叢集確切控制契約第 15 版（`EXACT_CONTROL_DELIVERY_VERSION`）。`ExactControl` 攜帶種類、帳號、驗證 generation、預期連線對應、名冊版本、封鎖清單修訂、遠端對端網域、presence 的來源行動者與序號；presence 種類的來源必須等於 stanza 的 from，只有聯邦入站 presence 可以帶遠端對端。送出端拒絕與 stanza 不符的控制，listener 在直接投遞前驗證控制與名冊推送內容。心跳維持第 13 版 |
| WP-742 | 契約：roster-application 的 `CommunicationPolicyQuery` 與 `CommunicationDecision`（優先序 StaleAccount > OwnerBlocks > PeerBlocks > PrivacyDenies > Allow），以一次唯讀判斷取代分開讀帳號、封鎖與隱私，呼叫端保留各自的 wire 錯誤對應。roster-postgres 以一個陳述式把帳號 fence 與兩個方向的封鎖加進 `PRIVACY_DECISION_FACTS`，不取鎖、不續約選擇，預期的 active 清單不見或過期時拒絕。5 個 DB 測試 |
| WP-743 | C6-11、13、15、20：roster-core 以三個型別化的轉移表取代方向 helper，儲存的舊值不變，舊 helper 與生產碼的分歧以測試記錄。admission 檢查擷取的帳號與驗證 generation，聯邦入站攜帶已驗證的對端網域；本地自動核准與聯邦投遞用同一個政策判斷。聯邦的自動核准改回 subscribed（原為錯誤），撤銷確認回 unsubscribed；回覆與元件 stanza 在名冊交易內進 outbox，admission 失敗時狀態、journal、pending 與意圖一起回滾。移除已停用的本地聯絡人時兩個方向都結算，不經路由；只有 pending 的遠端移除仍回 item-not-found（C6-15，使用者決定）。6 個 DB 測試 |
| WP-744 | C6-01、02：每個要求名冊的資源有一個游標，在 GET 快照或下一個推送進入出站佇列時前進；已涵蓋的版本丟棄，進行中的重複合併；落在游標之後的 GET 回完整快照。出現缺口時以唯讀方式修補游標之後至多 512 個版本，需要每個版本都在且 MIX 註記與 GET 投影一致，否則經既有的重新同步路徑斷線並計數（C6-01，使用者決定）。提交的變更攜帶擁有者 UUID 與驗證 generation（儲存的位元組不變），本地與叢集轉交重驗身分、名冊興趣與擷取的連線。叢集每個目標節點一個 v15 `RosterPush`，拒絕舊版推送，沒有 bare JID fallback；擷取之後才綁定的資源由 GET 或 journal 復原。3 個 DB 測試 |
| WP-745 | C6-16、17、18：名冊與頭像讀取在提交 available、快取的 presence、caps 與優先權之前完成，讀取失敗時保留原狀態，提交後的扇出失敗計數。每次提交的廣播帶程序內單調的 epoch，同一 full JID 重新綁定不會重設順序；CSI 只在同一個確切來源連線內比較序號，probe 回覆、狀態與 directed presence 用各自的槽。bare 重播與 SM 快取還原渲染擁有者的權威頭像 hash，讀取失敗時省略，明確的空照片保留；SM 未確認的位元組不變。2 個 DB 測試 |
| WP-746 | C6-19：服務通知的 claim 30 秒後到期，等待中的送出可能在另一個資源重新 claim 之後才繼續。`ServiceMessageRepository`（claim、admit、complete）的每個 claim 帶 WP-740 的 `RosterActor`；operations-postgres 的 claim 檢查路由的帳號與驗證 generation，一個 admission 陳述式以資料庫時鐘（`statement_timestamp`，重新 claim 也用它）檢查 claim token、到期、帳號啟用與 generation。通知預留擷取連線的佇列位置、執行 admission、重驗確切的本地路由後同步入列；檢查失敗不送出，claim 可重試。完成仍綁定 token，佇列接受之後當機仍是至少一次。4 個 DB 測試 |
| WP-747 | C6-22：MIX 的 share-presence 變更持有 PAM 名冊項目並等名冊版本，同時 C2S 名冊 SET 持有該使用者的列並等同一項目；偏好回覆在提交後重查帳號，可能讓已提交的寫入回失敗。偏好寫入在 MIX admission fence 下先以 `northstar_lock_user_rows_update` 依 UUID 順序鎖託管的 PAM 帳號，再鎖頻道與名冊列，與其他 MIX 成員路徑及 C2S 名冊 SET 同順序；成員集合在頻道鎖下重讀，必須與鎖定的帳號一致。推送由提交的 delta 渲染（不含停用的帳號，它們的持久名冊鏡像仍會改變），不再查帳號。3 個 DB 測試 |
| WP-748 | C6-21、C7-14：名冊、隱私與封鎖清單推送、服務通知、caps 關聯與叢集控制的 UUID 與時鐘改由注入的來源產生：名冊推送與移除 presence 的 ID 來自 `SessionIdentity::roster_events`，stream 新增 `CapsEventSource`（單調時間、協定 ID），叢集簽章信封的時間戳與控制請求 ID 來自事件來源。生產仍是 UUIDv4 與既有的 ID 形式，TTL、信封格式、簽章與傳輸 nonce 不變；聯邦 outbox token 與 SM 租約 token 維持原樣（它們的 port 沒有 ID 來源，資料庫時間仍是租約權威） |
| WP-749 | C7-04：migration 0165 新增每帳號的封鎖清單修訂計數與 journal，封鎖與解除封鎖在同一交易寫入實際改變的樣式並推進修訂；既有清單從修訂 0 開始，保留最近 10,000 個修訂，刪除帳號時一併刪除（C7-04，使用者決定）。GET 在一個快照之前把確切資源標為有興趣；live 資源的游標在下一個修訂進入出站佇列後才前進，通知只喚醒觀察者，30 秒的 reconciliation 與缺口重新同步修復遺失。遠端封鎖與隱私推送使用擷取的 v15 路由，沒有 bare JID fallback，拒絕舊版政策控制。5 個 DB 測試 |
| WP-750 | C7-05、06、08、13：`PolicyCommandRepository` 接受已驗證的 `RosterActor` 並回 `ActorOutcome`，帳號不見、停用或 generation 改變時回 not-authorized，item-not-found 與 resource-constraint 的意義不變。具名 GET 以一個陳述式讀擁有者、清單與排序的項目；總覽以一個陳述式讀名稱、預設與請求者未過期的選擇。預設清單的選擇、拒絕與移除先鎖一次擁有者列（`northstar_lock_user_rows_update`，與會話預留的 key-share 鎖衝突），再讀其他所有 live 租約與它們的有效清單；保留中與 SM 暫停的租約也算，因為儲存層無法證明資源已發布（C7-08，使用者決定的保守拒絕）。不取會話 advisory 或租約鎖。7 個 DB 測試 |
| WP-751 | C7-03、07、15：active 清單的選擇與拒絕以確切的 `RosterActor` 提交（驗證 generation 鎖、會話 advisory、live 綁定檢查），同交易更新 SM 儲存的選擇器，SM 衝突對應到清單使用中。容量維護在一個交易內續約 live 租約與這些連線既有且未過期的選擇；舊的刷新入口改為 no-op，政策讀取不再延長租約（C7-03，使用者決定）；斷線中或不可路由的會話不續約。容量租約的 reaper 之後以有界批次刪除過期的選擇，過期的列即使連線仍在也不授權。移除隱私清單在列鎖下清除過期列，SM resume 的外鍵對應到衝突；唯讀的 SM 政策查詢在一個 repeatable-read 快照內執行，SM 狀態不見時 fail closed。5 個 DB 測試 |
| WP-752 | C6-03、04、05、12，C7-09、10：`BroadcastQuery` 與 `ProbeQuery` 在一個唯讀的 repeatable-read 快照內解出名冊方向、pending ask、帳號啟用、雙向封鎖與連線隱私，每批至多 128 個，不取列鎖或 advisory 鎖。`ProbeDecision` 選擇 Silent、Unsubscribed、Unavailable 或 Available，並指向確切的擁有者與收件者；轉交檢查帳號、驗證 generation 與連線，directed 回覆重驗擷取的授權。第一次 available 與核准後的重播在等待之前擷取受眾，產生重播時檢查目前的權威。叢集的 `CurrentPresenceReplay`、`AvailablePresence`、`ProbeResponse` 與 `UnavailablePresence` 使用 v15 確切控制，listener 拒絕舊的重播、probe 與訂閱形式；遠端重播請求的失敗經遙測 port 計數。5 個 DB 測試 |
| WP-753 | C6-06，C7-10、17：`ResourceCommunicationPolicyReader` 在一個唯讀快照讀擷取資源的名冊授權、帳號 generation、封鎖與 active 或預設隱私；同帳號與 directed 授權滿足可見性，擁有者封鎖自己不算。full-JID 的請求、未關聯的回應，以及伺服器或快取代 full JID 的回答都依資源政策；請求另需可見性，被拒或過時的請求回 service-unavailable，結果與錯誤丟棄。伺服器管理、送往網域的請求、已關聯的 caps 與 Push 回覆、名冊與政策推送、驗證過的 return-control 維持豁免（C7-17 的審計預設）。S2S 入站 IQ 與叢集確切 IQ 用同一判斷，遠端資源由擁有節點在確切連線 fence 下決定，快取的 caps 回答與入列在轉交時重驗擷取的路由；一般訊息、叢集投遞與 Carbons 每個收件路由一個政策快照。4 個 DB 測試 |
| WP-754 | C6-12、C7-09：ingress 擷取收件者的確切路由，交給每個擁有節點一個 v15 控制：一般與已提交的訂閱 presence 用 `FederatedInboundPresence`，重播與 probe 用帶已驗證 `remote_peer` 的 `CurrentPresenceReplay` 與 `ProbeResponse`。擁有節點在投遞前重驗帳號、驗證 generation、連線與收件者目前的政策；bare 目標送到 available 資源，full 目標只送擷取的資源。subscribe 送到 available 資源，live 投遞與重播以持久化的請求去重；subscribed、unsubscribe 與 unsubscribed 送到要求過名冊的資源。probe 由擁有節點回答自己的資源，ingress 至多送一個 unavailable，未授權的請求者收到 unsubscribed，被封鎖的請求者沒有回覆。訂閱的後續 presence 也在擁有節點執行：current presence 帶權威的頭像 hash（WP-745），撤銷後的 unavailable 進聯邦 outbox，取代 WP-743 只在 ingress 的 volatile 送出。S2S 入站 presence 的寄件網域與已驗證對端不同時丟棄；聯邦 MUC 廣播 presence 維持原路徑。3 個 DB 測試 |
| WP-755 | C6-08、09、10，C7-03、16 的重播部分：待處理訂閱的重播依帳號、驗證 generation 與連線讀收件者的持久選擇器，略過停用的本地請求者，使用 kernel 的評估器與嚴格的封鎖比對，選擇不見或過期時 fail closed。預留佇列容量後在新的快照重驗請求身分、請求者、儲存的 stanza 與政策，再檢查確切路由後同步入列。stream 的一個 gate 以資源的 availability epoch、請求來源、請求者與持久化的建立時間（微秒）為鍵，本地 subscribe 投遞、確認的重試與重播共用；取消後的新請求得到新鍵。名冊重試在名冊列鎖下比對觀察到的時間戳、journal 版本與 pending 建立時間，回 Stale、Local 或 FederatedQueued，重送最小的 subscribe（C6-09 的審計預設）。5 個 DB 測試 |
| WP-756 | C6-07、14，C7-03、07：本地 directed 授權記錄定址範圍與每個接受資源的 full JID、帳號、驗證 generation、連線與節點，聯邦與元件維持位址範圍。live 清理在路由靜止之後、清除 active 清單租約之前擷取受眾，SM 拆除在拆除 claim 下擷取；一次讀取名冊方向、兩個封鎖事實與隱私，發布使用這些判斷，終止查詢不取列鎖或 advisory 鎖。已知的拒絕在清理預算或 SM 租約內重試一次，缺少叢集 ACK 時退回 presence 刷新（C6-14／C6-07，使用者決定）。叢集的 `DirectedPresence`、`UnavailablePresence` 與 `TeardownUnavailable` 使用 v15 確切收件者 fence，listener 拒絕舊的模糊 full-JID 信封。4 個 DB 測試 |
| WP-757 | C7-01、02、18，C7-16 的嚴格候選：封鎖與解除封鎖經行動者 fence 的交易提交（帳號啟用、驗證 generation；使用者、名冊、再 seed-0 的鎖順序），回傳排序的實際 delta、每個聯絡人前後的覆蓋、政策判斷與擷取的來源及收件路由；空 delta 不讀名冊，WP-749 的 journal 在提交前寫入。封鎖只在新覆蓋了原本可見的對象時送 unavailable（包含一般政策會壓下的既有 directed 授權）；解除封鎖只在覆蓋結束、反向封鎖與雙方隱私都允許時恢復 current presence，轉交重驗政策與路由，因此重新封鎖或被替換的連線不會收到。xep-0191 的 domain/resource 樣式只符合該 domain-only JID（C7-16，使用者決定）。fanout 以至多 1,024 個項目的有序切片規劃，一個轉交失敗不中斷後面的項目；叢集的 v15 `BlockingPresence` 以至多 64 個為一片，接收端拒絕只有旗標的控制，沒有 bare fallback。8 個 DB 測試 |
| WP-758 | C7-11，C7-17 的 room 部分，C7-03 的 MUC 部分：room-application 的 `RoomDeliveryPolicyReader` 以一個唯讀陳述式把一批查詢（擷取的帳號與路由、可見的對象、可選的真實對象、stanza 種類）判為 Allow、PrivacyDenies、Blocked 或 StaleRoute，預期的 active 清單過期或不見時 fail closed。MUC 加入與重新加入省略被拒對象的 presence 與歷史，保留 self-presence、狀態碼、主題與錯誤；匿名房間的真實對象比對只在內部；拒絕邀請檢查房間與真實寄件者，離線儲存依收件者的預設清單。MIX 的 live 與持久頻道副本套用確切資源的隱私，遠端 relay 在一個 repeatable-read 快照讀 PAM 成員與政策；管理與 return-control IQ 豁免，直接邀請沿用 `CommunicationPolicyReader`。wire 與 ledger 不變。6 個 DB 測試 |
| WP-759 | C7-12、19，C7-03 與 C7-16 的 PubSub／Profile 部分：`NotificationAdmission` 為 Service 或 PepPublisher 來源授權一個 `NotificationRecipient`（full JID、帳號、驗證 generation、連線、active 清單），回 Accepted、Suppressed 或 Retry；收件者的預設清單只在資源沒有 active 選擇時適用（C7-12，使用者決定）。PubSub outbox、PEP 重播與最後項目的 port 用一個聯合的封鎖與隱私 admission；presence 重播的 port 改讀 `CommunicationPolicyReader`，不再刷新租約，過期或不見的選擇 fail closed（取消 S46 的 PubSub 例外，C7-03）。Profile 的 `OwnerPrivacyPolicy` 載入評估對象相關的所有名冊事實並重用 kernel 評估器，訂閱資格仍由受眾決定。最後的轉交指向擷取的確切路由，本地與叢集的自我投遞同一規則。4 個 DB 測試；presence 重播的測試名稱不變，改為斷言不刷新租約 |
| WP-760 | 記錄階段；新增 CI 執行的 `roster-presence-db-wsl.sh`，登記 S51 的 79 個資料庫測試；stateful 資料庫 lane 的接續與取消夾具涵蓋 7 個套件 |
| WP-763 | 完成：修正 S51 推送後的 CI 失敗：終止 presence 只擷取最終受眾讀取會採用的本地路由（可用的訂閱者與本帳號路由，以及 directed 授權的確切連線），每次斷線不再把整個 session 表送進 SQL，production envelope 的殘留記憶體回到基準；`roster-presence-db-wsl.sh` 記錄並刪除 MUC harness 自建的 schema | 見 `git log --grep '\[WP-763\]'` |

讀寫規則：

- 行動者權威：名冊、隱私與封鎖命令、active 選擇、服務通知的 claim 與 MIX 偏好都以 `RosterActor`（帳號、驗證
  generation、連線、full JID）在寫入交易內檢查；聯邦入站沒有本地行動者，攜帶已驗證的對端網域。
- 鎖順序：使用者列（`northstar_lock_user_rows_update`）在名冊列之前，封鎖再接 seed-0；MIX 偏好依 UUID 順序先鎖 PAM
  帳號，再鎖頻道與名冊；預設隱私清單的拓撲檢查只鎖擁有者列一次；active 選擇依序取驗證 generation 鎖、會話 advisory、
  live 綁定。
- 查詢不寫入：`CommunicationPolicyReader`、`ResourceCommunicationPolicyReader`、`RoomDeliveryPolicyReader`、廣播與 probe
  查詢、終止受眾查詢都是唯讀快照，不取鎖、不續約。只有容量維護的心跳續約 active 選擇，容量租約的 reaper 刪除過期的
  選擇；過期或不見的選擇 fail closed。
- 確切路由：投遞以擷取的 `ExactPresenceRoute` 為準。跨節點的名冊推送、政策推送與 presence 使用 v15 `ExactControl`，
  接收端重驗帳號、generation 與連線，拒絕舊的只有旗標的形式，沒有 bare JID fallback；擷取之後才綁定的資源由 GET、
  journal、reconciliation 或 presence 刷新復原。
- 順序：名冊推送以每資源游標與至多 512 個版本的修補排序，修補不了就重新同步；封鎖清單以修訂 journal 排序，30 秒的
  reconciliation 修復遺失；presence 廣播帶程序內單調的 epoch，CSI 只比較同一連線的序號。
- 轉交邊界：佇列接受即轉交；服務通知是至少一次，終止 presence 對已知的拒絕重試一次。
- 時間與 ID：名冊、隱私與封鎖推送、服務通知、caps 與叢集控制的 ID 與時鐘由注入的來源產生；claim 的到期用資料庫時鐘。

部署：

- migration 0165 新增封鎖清單的修訂與 journal。舊版程序改 `blocked_jids` 時不推進修訂，已連線的資源要到下一次完整的
  封鎖清單請求才看到；先排空所有舊的封鎖清單寫入者（停止舊的伺服器程序），migrate，再只啟動新版。runtime 對兩個新表
  的權限記在 [資料庫角色](../DATABASE_ROLES.md)，沒有新的 routine。
- 叢集確切控制契約第 15 版：名冊推送、封鎖與隱私推送、presence（directed、available、unavailable、拆除、重播、probe
  回覆、聯邦入站）與封鎖 presence 都使用 v15。v13／v14 節點拒絕 v15 控制，新版 listener 拒絕舊的形式，沒有 bare JID
  fallback；混版期間跨節點的這些更新會遺失，直到客戶端以 GET、journal、reconciliation 或 presence 刷新復原，所以所有
  節點一起升級。WP-754 的控制要求接收端先部署。心跳仍是第 13 版，訊息 payload 仍是第 14 版。
- active 選擇的續約只在容量維護的心跳，`deployment-capacity-lease-reaper` 選出的節點另外刪除過期的選擇；不需要新的
  worker、設定或 Redis ACL。

線上行為的改變：

- 名冊推送依版本順序到達每個資源，不會比它最後一次 GET 舊；缺口以 journal 修補，修補不了就重新同步（C6-01，使用者
  決定）。資源帶著比它已收到的推送還舊的版本 GET 時回完整名冊（RFC 6121 允許），新資源仍得到空結果與 journal 推送。封鎖清單推送依修訂順序，遺失會在 30 秒內修復（C7-04，使用者決定）。
- 聯邦的自動核准回 subscribed（原為錯誤），撤銷確認回 unsubscribed；回覆與名冊狀態原子提交。移除已停用的本地聯絡人
  時兩個方向都結算；只有 pending 的遠端移除仍回 item-not-found（C6-15，使用者決定）。
- 只在另一個叢集節點上線的收件者也收到聯邦 presence、probe 回覆與訂閱通知（C6-12，使用者決定）；被封鎖的 probe
  請求者沒有回覆；寄件網域與已驗證對端不符的 S2S presence 被丟棄。
- full-JID IQ 與代 full JID 的 caps 回答遵守名冊授權、封鎖與隱私：被拒的請求回 service-unavailable，結果與錯誤丟棄。
- 封鎖只在新覆蓋了原本可見的對象時送 unavailable，解除封鎖只在雙方政策都允許時恢復 current presence；domain/resource
  的封鎖只符合該 domain-only JID（C7-16，使用者決定）。
- 政策讀取不再續約過期的 active 隱私選擇，即使連線仍在也 fail closed（C7-03，使用者決定）；預設清單的選擇、拒絕與
  移除考慮所有節點的 live 租約（C7-08，使用者決定）；改密、重設或停用之後，舊連線的隱私與封鎖命令回 not-authorized。
- PEP 通知以接收資源的 active 清單決定，沒有 active 選擇時才用預設清單（C7-12，使用者決定）。
- MUC 加入時省略被拒對象的 presence 與歷史，保留 self-presence、狀態碼與主題；MIX 頻道副本套用接收資源的隱私。
- 終止與 directed unavailable 送到會話結束前擷取的受眾，已知的拒絕重試一次（C6-14／C6-07，使用者決定）；directed
  授權不再由同一 JID 的替換連線繼承。
- 服務通知只送到 claim 時的確切連線，停用或改密之後不送。
- MIX 的 share-presence 變更與同一項目的名冊 SET 不再死結。

其他 stanza、錯誤條件、儲存的編碼與 wire 格式都不變。

與審計的差異：

- C6-11：審計的預設是撤銷後的 unavailable 走 volatile。WP-743 先照此實作；WP-754 把訂閱的後續 presence 移到擁有節點，
  擁有節點不一定持有到對端的已驗證路由，所以 unavailable 改進聯邦 outbox，WP-743 只在 ingress 的 volatile 送出刪除。
- C6-16–18 與 C6-12：WP-745 的權威頭像 hash 原本在 ingress 渲染聯邦 current replay；WP-754 之後改在擁有節點的回覆中
  渲染，每次回覆讀一次 hash，接鏈時合併。
- C6-12：除了攜帶已驗證的對端，S2S 入站 presence 的寄件網域與已驗證對端不同時直接丟棄（審計未要求）。
- C7-08：使用者選擇「只算已發布的資源」，但儲存層沒有發布的事實；實作依同一決定的「無法判斷時保守拒絕」，保留中與
  SM 暫停的 live 租約也算。共用的 admission fence 是擁有者列鎖與會話預留的 key-share 鎖之間的衝突。
- C7-17：依審計的預設保留伺服器管理與 return-control 的豁免；快取代 full JID 的回答與使用者 relay 改受資源政策約束。

尚未處理：叢集確切 IQ 的信封不帶請求者的帳號與連線 fence，擁有節點只能以位址判斷 directed 授權；WP-755 的待處理訂閱
gate 鍵不跨節點，跨節點的投遞與重播仍可能各送一次；撤回的相容 operation ID 仍取程序的隨機來源；WP-726 的確切選擇
不跨節點；`clippy::too_many_arguments` 豁免改成參數結構；debug build 的大 frame 仍是結構債；D 的下一個上下文是 auth；
E 可以開始；聯邦的對端互通仍是 `EXT-FEDERATION`。

新決定：

- 叢集確切控制契約第 15 版：名冊、政策與 presence 控制攜帶確切路由，拒絕舊形式，沒有 bare JID fallback（C6-12／C6-04，
  WP-741 與各送出端）。
- 名冊推送用每資源游標與既有 journal 修補；封鎖清單有持久的修訂 journal（C6-01／C7-04，WP-744、749，migration 0165）。
- 終止 presence 擷取受眾，已知拒絕在目前的租約內重試一次，不新增資料表，當機靠刷新（C6-14／C6-07，WP-756）。
- 封鎖範圍嚴格比對 domain/resource，SQL 端與 scalar 比對一致（C7-16，WP-757）。
- 過期的 active 選擇不復活，政策讀取不續約，取消 S46 的 PubSub 例外（C7-03，WP-751、759）。
- 預設清單的拓撲以所有 live 租約保守判斷（C7-08，WP-750）。
- PEP 的預設清單是沒有 active 選擇時的後備，不是帳號層的否決（C7-12，WP-759）。
- 只有 pending 的遠端移除維持 item-not-found，停用聯絡人的鏡像照樣結算（C6-15，WP-743）。

S51 後最大的生產檔仍是 `northstar-message-core` 的 `jingle.rs`（1,376 行）。roster-xmpp 的 `presence.rs` 由 837 行降為
212 行、`presence_delivery.rs` 由 536 行降為 23 行、`federated_presence.rs` 由 444 行降為 136 行、`fanout.rs` 由 801 行
降為 425 行，roster-postgres 的 `privacy.rs` 由 803 行降為 181 行、`roster/presence.rs` 由 957 行降為 61 行；最大的
測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。workspace 測試由 3,937 個增為 4,131 個（ignored 由 518 個增為 597 個，
其中 471 個在 `northstar-db-it`），原有名稱全部保留。新增 115 個單元測試與 79 個 ignored 資料庫測試，登記在 CI 執行的
`roster-presence-db-wsl.sh`。Cargo.lock 仍是 485 個套件；新增 migration 0165，共 164 項。

### 5.48 S52 盤點：C8/C9 語義退出（`f278fce7d861b526cc34b22cf844faa88c7c772e`）

S52 依[後續路線圖](next-steps-roadmap.zh-TW.md)處理 D 的第四個上下文 auth。先平行唯讀審計兩份（WP-761 認證與工作階段
權威，C8 的 20 項；WP-762 帳號生命週期，C9 的 21 項；報告不入庫）。WP-765、766 先只移動地拆分之後會被修改的帳號生命
週期、註冊、認證與 OMEMO 恢復大檔，之後 WP-767–803 各負責一組發現，依序疊在一條鏈上，分批驗證後推送。使用者決定了需要
產品判斷的七項（C9-02、C9-03、C9-08、C9-11、C9-16、C8-14、C8-15），其他採審計的預設。C8 與 C9 的 41 項發現至此關閉；
C8-16、C8-17 與 C9-18 完成 auth 上下文內的部分，跨到 session／傳輸的部分延後（見「與審計的差異」）。Codex 額度用盡且 agy
不可用，程式修改由架構負責人直接實作（第 6 節第 11 點）。

| WP | 內容 |
| --- | --- |
| WP-761 | 唯讀審計認證與工作階段權威（SASL、SASL2／FAST、Bind2、passkey、REST 登入，報告不入庫）：C8 的 20 項發現、封包與需要使用者決定的選項 |
| WP-762 | 唯讀審計帳號生命週期（註冊、邀請、改密、停用、刪除、OMEMO 恢復，報告不入庫）：C9 的 21 項發現、封包與需要使用者決定的選項 |
| WP-765 | 只移動地把 `account_lifecycle.rs` 拆成密碼、quiesce、刪除投影、登入 epoch 發佈與註冊葉模組，`account_repository.rs` 拆出 XMPP 與 HTTP 註冊葉模組；介面、SQL 與行為不變 |
| WP-766 | 只移動地把 `authentication.rs` 拆出憑證發佈、FAST 提交與 Bind2 葉模組，`omemo_recovery.rs` 拆成寫入、終結、讀取、清理與測試葉模組；介面、SQL 與行為不變 |
| WP-767 | C9-02／C9-08：migration 0166 以相同簽章重建三個帳號生命週期能力：刪除開始後兩種管理傳輸都拒絕重新啟用（REST 409、XEP-0133 `pending_deletion`），自助刪除在管理閘鎖下保留最後一位啟用中的管理員（XMPP `not-allowed`，一次性證明不消耗），並清除已重新啟用帳號殘留的刪除意圖；新增以 migrator 憑證執行的 `xmpp-server admin promote` 緊急提升 |
| WP-768 | C9-20：鎖定待設定的 MUC 房間只對保留它的本地帳號（`muc_rooms.owner_id`）加上完整 JID 可見；刪除建立者後 `owner_id` 清空，期限前以同一位址重建的帳號在 disco#info／items、擁有者表單與本地 MUC MAM 都看不到該房間。可見性判斷移入 `room/locked_visibility.rs` 葉模組，聯邦保留維持遠端完整 JID 加期限 |
| WP-769 | C9-05：帳號權限閘鎖（`northstar_auth_postgres::users::lock_account_authority_gate_in_tx`）成為所有帳號權限命令的第一把鎖：REST 帳號狀態變更以 `AdminMutationStore::start_account_authority` 在驗證管理員工作階段前取得閘鎖，XEP-0133 批次、新增、重設密碼與管理員替換在命令 claim 前取得（刪除仍先取上傳 ledger）；全系統順序為上傳 ledger → 閘鎖 → claim／工作階段 → UUID 排序帳號列，不需 migration |
| WP-770 | C9-01：密碼變更（XEP-0077 `change_password_guarded_v2` 與 REST `/api/v1/me/password`）在交易內讀回 capability 寫入的 `auth_generation`，作為獨佔 cutoff 交給 `AccountGenerationTeardownSequence`：本地路由、SM 與跨節點 fence 只撤銷 cutoff 以下的工作階段，提交期間以新密碼登入的工作階段保留。`PasswordChangeOutcome::Changed` 與 `DisconnectedAccount` 帶出 cutoff；舊的全帳號 `AccountSessionTeardown` 埠與 `account_teardown_context` 移除，全帳號 teardown 只留給刪除，不需 migration |
| WP-771 | C9-03：本地位址持有的 MIX owner／administrator 角色綁定確切帳號（`mix_channel_roles.local_user_id`，`ON DELETE CASCADE`），唯一寫入點為 `northstar_room_postgres::mix::role_authority::grant_mix_channel_role_tx`；同位址重建的帳號不繼承角色，名單列出無帳號的本地位址即拒絕；遠端主體、ban 與 allow 名單維持按位址。刪除交易以 `freeze_mix_channels_owned_by_account_in_tx` 凍結失去最後 owner 的頻道（`mix_channels.owner_frozen_at`）：不接受新參與者、訊息、allow 項目、資訊或頭像變更，離開、讀取、ban 與撤回頭像仍可；啟用中的本地伺服器管理員以設定表單指派 owner 解除凍結。migration 0167 只遷移可驗證的授權 |
| WP-772 | C9-06：migration 0168 新增 `pep_subscriptions.subscriber_user_id`（`users` 外鍵 `ON DELETE CASCADE`，部分索引），本地帳號的 PEP 訂閱綁定確切帳號，刪除帳號即移除；舊列不綁定，由 `pep_subscription_is_current!` 統一判斷（已綁定、遠端網域、或本地位址帳號建立不晚於訂閱），套用於訂閱者清單、可用資源重播、明確重播頁、caps 重播、PEP／profile outbox 與訂閱配額；`subscribe_pep_node` 重用目前列、綁定舊列、替換前一個帳號的列；新增 `pubsub::integration::pep_incarnation` 測試 |
| WP-773 | C9-21：註冊邀請屬於部署而非建立者：降級、停用或刪除建立者都不使邀請失效（刪除只清空 `invitation_tokens.created_by`），同一位址重建的管理員也不會成為建立者；新增 `auth::invitation_issuer` 資料庫測試，`PRODUCTION_OPERATIONS.md` 要求管理員離職或遭入侵時明確列出並撤銷其邀請，程式碼不變 |
| WP-774 | C9-19：`ensure_bootstrap_admin_account` 在兩種 cfg 都經 `northstar_user_create_bootstrap_admin` 能力建立首位管理員，能力因 users 非空而拒絕時重讀帳號：同設定的並行節點觀察到已提交的贏家（`BootstrapAdminOutcome::Current`）而不讓啟動失敗；其他名稱或同名非管理員仍失敗。新增 `auth::bootstrap_admin` 兩個 schema 隔離測試，不需 migration |
| WP-775 | C9-10／C9-11：migration 0169 新增 `public_registration_admissions`（每筆公開註冊一列、無 `users` 外鍵，刪除帳號不退額度，管理員與 bootstrap 建立的帳號不計），以相同簽章重建並重新釘選 `northstar_user_register`：在註冊小時鎖下刪除逾一小時的紀錄、以紀錄數判斷上限並寫入新列；邀請在列鎖取得後以 `clock_timestamp()` 判斷到期。HTTP 預檢改讀紀錄表（runtime 僅 `SELECT`）；新增 `auth::registration_admissions` 兩個 schema 隔離測試 |
| WP-776 | C9-09：節點快取的註冊關閉位元只用於表單、IBR 流程清單與功能宣告；提交只受靜態相依鎖否決，HTTP 在取得冪等租約後、XMPP 在驗證 PoW 前於交易內讀 `admin_runtime_settings.registration_closed`（缺列視為關閉）。`HttpRegistrationAvailability` 不再持有快取旗標；串流主機新增 `registration_is_locked()`；更新應用、串流與資料庫測試 |
| WP-777 | C9-12：HTTP 註冊在 PoW 標記提交後遇到可自行解除的拒絕（關閉、每小時上限、帳號容量、密碼工作過載）時，以 `yield_idempotency_lease_in_tx` 讓出租約而非刪除，同一請求重試保留標記、不需新證明；其他請求不能借用已消耗的證明，被接手的舊 worker 被租約 token 隔離。已持標記的重試在預檢遇到關閉或上限時同樣讓出；`refusal_keeps_proof_marker` 分類可解除與終局拒絕。新增 `transient_refusal` 資料庫測試，不需 migration |
| WP-778 | C9-13／C9-14：OMEMO 恢復來源輪詢以單一 CTE 取樣一次資料庫時間，同時判斷輪詢能力與轉移期限，不再混用節點 `Utc::now()`，且不寫入、不續期。`observed_recovery_state`（`OmemoRecoveryTransfer::observed_state`）統一輪詢與已驗證讀取的狀態：期限已過的進行中轉移、以及在期限當下或之後提交的撤銷（清理工作、變更的就地過期、prepare 的批次清掃、對未清掃過期列的明確撤銷）一律讀作 `expired`，只有期限前的撤銷讀作 `revoked`；能力保留期依原因決定（過期：期限後一天；撤銷：撤銷後一天）。新增 `omemo_recovery::tests::expiry` 資料庫測試，不需 migration |
| WP-779 | C9-15：OMEMO 恢復 consume 的完全相同重試在高水位檢查前以歷史收據回應（`ConsumeOmemoRecovery::Replay`），較新世代已 consume 後仍可解析，不配置世代、不撤銷任何憑證，也不代表該轉移為目前權威（以恢復權威查詢目前狀態）；在型別、consume 分支與 `OMEMO_DEVICE_TRANSFER.md` 明文化，新增 `omemo_recovery::tests::historical_replay` 資料庫測試，行為與程式碼路徑不變 |
| WP-780 | C9-16：例行改密碼與停用保留 passkey 與未消費的 OMEMO 轉移（停用期間不可使用，重新啟用即恢復）；新增明確的入侵撤銷 `POST /api/v1/admin/users/{id}/revoke_credentials`，遷移 0170 的僅 runtime `SECURITY DEFINER` 能力 `northstar_user_revoke_compromised_credentials_api` 在帳號權威閘門下於同一交易推進憑證世代（API/FAST/串流恢復失效）、刪除 passkey 與待決儀式、撤銷未消費轉移並將其輪詢能力縮短至 24 小時，回傳 202 與舊世代的會話清理作業；密碼、啟用/管理旗標、已消費轉移與高水位不變，不可針對自身帳號；能力清單、授權清單、啟動驗證、版本門禁、角色 CI、遷移帳本與文件同步，新增 `operations::account_admin_repository::compromise` 資料庫測試 |
| WP-781 | C9-07：XEP-0077 刪除的客戶端路徑與恢復 worker 共用同一個請求租約：客戶端路徑先以 `claim_account_deletion_job` 租下自己的請求（worker 已持有時回報 `FinalizeAccountDeletion::Pending`，仍回覆刪除成功，由持有者完成），每個終結者在持久 SM 拆除前以 `renew_account_deletion_job` 續約（過期租約不復活），最終 SERIALIZABLE 交易在帳號列之後 `FOR UPDATE` 鎖住請求並要求目前租約（`LeasedDeletion::LeaseLost` 則回滾）；暫停超過租約的終結者不拆除、不刪除、不發刪除後通知，worker 對此計入租約遺失而不釋放。客戶端失敗時以租約釋放交還 worker。不保留完成收據：已刪除帳號無法再驗證重試。新增 `auth::account_deletion::deletion_finalization_requires_a_current_lease` 資料庫測試與 auth-xmpp 單元測試 |
| WP-782 | C9-04（第一部分）：帳號刪除對遠端聯絡人的 `unsubscribe`/`unsubscribed` 由刪除交易本身寫入持久 S2S outbox（新增 workflows `AccountDeletionFederation`，XEP-0077 與管理員批次刪除共用 `delete_user_with_roster_locked_in_transaction`），提交後喚醒 outbox；本機網域與 MUC/upload/PubSub 託管網域不聯邦，對端 outbox 配額已滿時丟棄該取消而不阻擋刪除。移除 auth-xmpp 提交後的聯邦傳送埠；兩個 repository 未設定刪除聯邦時拒絕刪除。新增 `auth::account_deletion::federation` 兩個資料庫測試與 workflows/auth-xmpp 單元測試。本機聯絡人的精確收件者扇出留待 WP-783 |
| WP-783 | C9-04（第二部分）：刪除交易在 SERIALIZABLE 列鎖下為每個本機聯絡人擷取 roster-core `DeletedAccountFanout`（聯絡人精確的帳號 id 與驗證世代、應得的 `SubscriptionCancellation` 與已提交的反向 roster 變更），XEP-0077 終結者提交後經 roster-xmpp `DeletedAccountDelivery` 以精確的 roster 移除 presence 路徑投遞（本節點依隱私選擇投遞給該世代的可用資源，其他節點以 `SubscriptionPresence` 精確控制），每個聯絡人先取消後推送 roster（RFC 6121 順序）；在同一位址重建的帳號不會收到舊帳號的取消。叢集接收端在 owner 已不存在時，僅於刪除的 id 與位址皆未被重用、收件者為擷取時的已啟用世代且類型為 `unsubscribe`/`unsubscribed` 時接受（`deleted_owner_cancellation_is_current`）。root 以 `RemovalPresenceRoutes` 取代 `ServerNode` 的移除 presence 路由實作，移除不精確的 `ClusterNodeDelivery::send_account_removal_presence`。新增 roster-core/roster-xmpp/auth-xmpp 單元測試與 `roster::presence_service::a_deleted_owners_cancellation_is_current_until_its_address_is_reused` 資料庫測試；管理員批次刪除的扇出投遞留待 WP-784 |
| WP-784 | C9-04（第三部分）：XEP-0133 批次刪除由 workflows `mutate_admin_accounts_federated` 回傳 `AdminAccountBatch`（結果與每個已刪帳號的 `DeletedAccountFanout`，排除同一批次刪除的聯絡人），operations-application `AccountMutationOutcome::Applied` 攜帶這些扇出（新增 roster-core 依賴），operations-xmpp 在提交後、回覆命令結果前經新的 `command_deliver_deleted_accounts` 主機埠投遞；root 以與 XEP-0077 相同的 `DeletedAccountDelivery` 實作，因此管理員刪除也精確送出取消 presence 與反向 roster 推送。新增 `auth::account_deletion::federation::an_administrator_batch_owes_its_fanout_only_to_surviving_contacts` 資料庫測試並納入 `sm-db-wsl.sh` |
| WP-785 | C8-01／C8-04：登入 epoch 發佈（workflows `publish_user_agent_login_epoch_in_transaction`）先以 `northstar_lock_user_rows_update` 鎖帳號並比對世代，再鎖 stage，與第二階段 staging 及帳號刪除的 cascade 同序，不再與刪除死鎖；只在 stage epoch 高於持久值時寫入（條件式 upsert），較晚登入已發佈後才到的較早 stage 不發佈、綁定回滾（`ExpiredCredentials`），不會拿到勝者的 epoch。串流 `auth_publication::supersession::superseded_locally` 在啟用前拒絕低於本節點同裝置路由已安裝 epoch 的發佈；只在其他節點觀察到的較新 epoch 由 session authority sweep 收斂。新增 `authentication_tests::epoch_order` 兩個資料庫測試 |
| WP-786 | C8-02：`AuthenticationFence` 移入 auth-core（auth-application 再匯出），`BindingPublication` 帶第二階段確認的 `auth_generation`，行內 SM 續連的收據以 `CredentialCommitReceipt::resumed` 攜帶 `resumed_authority`；`requires_publication()`／`bound_authority()` 取代各處「無 stage 也無 binding 即免 SQL」的判斷，只有未綁定的延續免 SQL。第三階段發佈在沒有裝置 stage 時先以 `northstar_lock_auth_generation` 重驗帳號，期間改密碼、停用或重建帳號即 `ExpiredCredentials`；串流驗證收據權威與路由的使用者及世代一致，觀察投影納入續連權威。新增 `authentication_tests::continuation_fence` 兩個資料庫測試 |
| WP-787 | C8-03：FAST 終結不再先鎖 token 再把帳號鎖升級為 UPDATE。auth-core 新增 `VerifiedFastToken`（token id、裝置、驗證時是否在 `new` 槽，Debug 遮蔽 id），`FastAuthenticationSuccess`、`FastCommitPlan`、串流 `Sasl2Context` 與 postgres `AuthenticatedFastToken` 改用它；`finalize_fast_token_in_transaction` 依「`northstar_lock_auth_generation` SHARE → 裝置 advisory 閘 → 指定 user/device/id 的 token 列」順序上鎖，不再從 token 列探查帳號；發行與驗證同樣在帳號 SHARE 之後取得同一裝置閘。新增 `auth::fast::lock_order` 三個資料庫測試（兩個憑證階段互不等待帳號鎖、同裝置於閘上序列化而他裝置不受影響、改密碼／停用時終結先等帳號且未鎖 token） |
| WP-788 | C8-05／C8-18：auth-application 新增 `attempt_disposition::AttemptDisposition`（`IdentityMismatch`、`ProofFailure`、`CredentialsExpired`、`IntegrityFailure`、`BackendFailure`、`Authenticated`），`of_password`／`of_fast` 保留既有預算（密碼機制的過期／重放仍是證明失敗；FAST 過期或世代過舊回 `credentials-expired` 且不計費），只有 `IdentityMismatch` 與 `ProofFailure` 計入登入濫用預算。串流在 SASL1 與 SASL2 都於限流檢查後、呼叫 `authenticate_plain`／`complete_scram`／`authenticate_external` 之前比對串流 `from`，不符即清除密碼、計費一次並回 `not-authorized`；`complete_sasl2` 的比對保留為失敗即關閉的防線。FAST 的 authcid 不符改為限流檢查後計費，拒絕分支統一經 `of_fast`。串流測試替身可選擇記錄憑證與濫用埠呼叫，新增 `protocol::tests::attempt_disposition` 五個單元測試 |
| WP-789 | C8-12：授權掃描的帳號狀態與裝置 epoch 改由一個陳述式讀取（auth-postgres `session_authority_rows` 以 `UNION ALL` 取代 `auth_states_for_users` 與 `user_agent_login_epochs` 兩次讀取），session-application `SessionAuthoritySweepRepository::authority_projection` 回傳單一 `SessionAuthorityProjection`，`SessionAuthoritySweepService::stale_sessions` 依同一快照為每個工作階段給出 `StaleAuthority::{Credential, ReplacedDevice}`（憑證變更優先），無工作階段時不讀取；叢集維護以一個迴圈取消精確路由，讀取失敗則整輪不取消、下輪重試。架構閘門改禁止維護直接呼叫新函式。服務單元測試三個，新增 `auth::authority_sweep` 兩個資料庫測試（單一投影的分類、同一交易的停用與裝置取代一起可見或都不可見） |
| WP-790 | C8-08：FAST 成功回覆遺失時不回滾任何效果，並寫入文件與測試。db-it 新增 `auth::fast::lost_reply` 四個 DB 測試，各在一個提交點切斷交換後以客戶端身分重試：證明後（計數器維持已用，同計數器為 `Replayed`、較大計數器成功且槽位不變）；升級後（出示的 token 成為 `current` 可續用，被取代的 token 回 `Invalid`）；明確失效後（token 維持撤銷，重試得 `CredentialsExpired` 須改用密碼）；替換簽發後（未收到的替換留在唯一 `new` 槽，`current` 照常驗證，下一次簽發覆寫該槽）。`fast_pool`／`fast_account`／`fast_slots` 移到 `auth::fast` 供 `lock_order` 共用；`auth-admin-db-wsl.sh` 的 fast 範圍登記新測試；`docs/SASL2_FAST_BIND2_EVIDENCE.md` 刻意邊界新增遺失回覆一條。 |
| WP-791 | C8-13：Bind2 的 MAM 中繼資料改在綁定提交後讀取。stream `complete_sasl2` 不再於 inline resume 前預檢 `bind2_archive_boundaries`；綁定（`bind_resource_sasl2_internal`）提交後才由新的 `bind2_archive_metadata` 在可重複讀快照中重查帳號 fence 並取邊界，因此 `<bound>` 不會描述早於綁定的歸檔；inline resume 成功時完全不讀；提交後讀取失敗（帳號已變更、完整性或後端失敗）改為關閉串流而非回報 SASL 失敗（憑證效果已持久）。測試替身新增 `archive_fault` 與 `archive boundaries` 事件，`protocol::tests::bind2_metadata` 驗證失敗讀取關閉串流、resume 不讀未用的 Bind2 中繼資料，既有 Bind2 測試確認讀取發生在 `bind finalized` 之後。ARCHITECTURE、`docs/SASL2_FAST_BIND2_EVIDENCE.md` 與 CHANGELOG 同步。 |
| WP-792 | C8-19：passkey 管理的密碼步驟改為只驗證。auth-postgres `prepare_login` 改委派私有 `prepare_password_login(..., scram_profile: Option<(u32, bool)>)`，新增 `verify_login_password`（回傳 `VerifiedPassword { user_id, auth_generation }`），沿用登入的工作量准入、未知帳號 dummy Argon2、畸形 verifier 完整性錯誤與秘密清除，但不產生 salt、不推導 SCRAM。`PasskeyRepository::verify_password` 去掉 iterations／SHA-1 參數，`PasskeyConfig` 移除只為此存在的 `scram_iterations`／`scram_sha1_enabled`（server 組裝與 HTTP 測試替身同步）。db-it 新增 `auth::passkeys::password_step` DB 測試：可升級帳號上正確／錯誤密碼、過期 generation、未知帳號與停用帳號都不改帳號列，畸形 verifier 回錯誤；登記於 `authentication-service-db-wsl.sh` 與 room-db 清單（130）。 |
| WP-793 | C8-06：REST 登入的歷史重播不再重做密碼驗證。`PostgresHttpLoginRepository::login` 在 `IdempotencyAcquire::Replay` 的保留交易提交後立即回傳重播；取得階段即是授權點（儲存的指紋涵蓋含密碼的請求本文，且記錄的確切 session 仍存活），之後的 abuse 准入與 Argon2 只對新租約執行，`lease` 不再是 `Option`。原本重播在 `prepare_login` 之後回傳且不看驗證結果，只會多出過載／後端錯誤。db-it 新增 `auth::login_replay` DB 測試：完成登入後損壞儲存的 verifier，重播仍回相同 status／headers／body 且不計 verifier 失敗；換密碼即 `IdempotencyConflict`；登出後 `ReplayInvalidated` 且不另發 session；登記於 `auth-admin-db-wsl.sh` api-control 範圍。 |
| WP-794 | C8-09：同密碼的 SCRAM 升級計畫不再互撞。`PreparedScramUpgrade` 記錄其設定檔 `profile: (iterations, SHA-1 enabled)`；`apply_prepared_login_in_tx` 在有升級計畫時先以既有 capability `northstar_lock_user_rows_update` 取得與登入 capability 相同的帳號排他鎖（generation／啟用檢查），再以密碼雜湊 CAS 讀取已提交的 verifier（`CommittedScram`），用 `scram_upgrade_targets` 重算：若已不需升級或目標與計畫不同（另一登入已發布、或計畫會低於提高後的 floor），丟棄計畫改走無升級的 touch，登入照常成功；密碼／generation／狀態已變則回 `false`。不需 migration。單元測試覆蓋兩個家族與 SHA-1 開／關；db-it `login_publication_preserves_each_scram_family_across_rolling_configuration` 改為：較弱與等價計畫都成功且不替換已發布素材、SHA-1 關閉節點提高 SHA-256 後低於 floor 的計畫被丟棄仍成功、密碼變更後的舊計畫回 `false` 且不寫入。 |
| WP-795 | C8-07：passkey 挑戰只在其選項所依據的憑證快照仍是最新時發出。auth-application 新增 `CredentialRevision { id, revision }` 與 `ChallengeIssue { Issued(Uuid), Stale, Refused }`；`PasskeyRepository::challenge` 多帶排序後的憑證快照並回傳 `ChallengeIssue`。`register_start`／`login_start` 共用私有 `issue_challenge`：每次重新讀取憑證、建立快照、在鎖外準備 WebAuthn 選項後發出；`Stale` 時重來，最多 `CHALLENGE_ATTEMPTS = 3` 次後回 `Busy`，`Refused` 直接回 `Busy`。auth-postgres `challenge` 在同一 READ COMMITTED 交易中先呼叫 `northstar_passkey_challenge`（帳號 `FOR SHARE`，與註冊／移除的 `FOR UPDATE` 互斥），再重讀 `(id, revision)` 集合比對快照，不符則回滾回 `Stale`；比對後才提交的 accept 依 C8-10 語意線性化在發出之後。不需 migration。單元測試 `challenge_issue_tests` 覆蓋重讀重試、有界 `Busy`、`Refused` 不重試與快照排序；db-it `auth::passkeys::issue_fence::a_challenge_is_issued_only_while_its_credential_snapshot_is_current` 覆蓋註冊後的空快照、accept 推進 revision 後的舊快照、與 generation 改變的 `Refused`。 |
| WP-796 | C8-10／C8-11／C8-14／C8-15 依決策落地。C8-14：SASL2 的 FAST 機制改以偏好順序宣告 `HT-SHA-256-EXPR` → `HT-SHA-256-ENDP` → `HT-SHA-256-NONE`（stream `authentication_feature_xml`），三者都保留；stream 單元測試 `fast_advertisement::fast_advertises_the_exporter_binding_first` 覆蓋四種 channel-binding 組合。ARCHITECTURE 寫明只有 EXPORTER 把證明綁到連線，ENDPOINT／NONE 的證明在每條連線相同且不涵蓋 `count`，外洩的證明可在 token 輪替或到期前重播，為無 exporter 的瀏覽器保留；XEP_MATRIX XEP-0484 同步。C8-15：寫明 C2S EXTERNAL 認證的是憑證上的 bare JID 而非帳號 incarnation，同位址重建的帳號會被仍受信任的憑證認證，停用位址須撤銷憑證。C8-10／C8-11：寫明 passkey 挑戰在驗證前消耗一次，TTL 限制消耗而非完成，失敗或中斷的 finish 需新儀式；credential revision 已被另一儀式推進的 finish 一律拒絕、不合併計數器（既有 `ceremonies_are_single_use_and_key_removal_fences_sessions` 已覆蓋過期與舊 revision）。不需 migration。 |
| WP-797 | C8-20：abuse 的「目前需求」改名為推進命令，不再偽裝成讀取。`AbuseGuard::current_requirement`／`current_requirement_persistent`／`current_requirement_decision`、`AbusePersistence::current_requirement`、abuse-postgres `actor_state::current_requirement` 與 `transaction::current_requirement_in_tx` 一律改為 `advance_requirement*`，並寫明它們建立缺少的 actor 列、套用衰減、跨 abuse 金鑰輪替承接狀態並持久化，只授權呼叫它的那次嘗試。`SaslLoginAbuseRepository::advance_requirement`；`SaslLoginAbuseService::is_limited` 改為回傳型別化 `LoginAdmission { Admitted, Limited }` 的 `admit`，stream `sasl_login_is_limited` 改為 `admit_sasl_login`。SQL、鎖、單一請求結果與外部輸出不變；不新增觀察用的唯讀埠。單元測試 `login::tests::each_admission_advances_the_actor_state_exactly_once`；既有 stream `attempt_disposition` 與 db-it abuse 測試沿用新名稱。 |
| WP-798 | C8-17（核心部分）：auth-core 新增 `entropy` 模組，`CredentialEntropy`（`fill`）與唯一的正式來源 `OsEntropy`（作業系統 CSPRNG）。`hash_password_with`、`generate_scram_salt_with`、`new_session_token_with` 接受來源，原函式簽章不變並改由 `OsEntropy` 取值；`ScramSha256Mechanism::with_nonce_entropy` 在交換開始前由來源設定 server nonce；`alphanumeric` 以拒絕取樣保持 62 字元字母表的均勻分布，`random_uuid` 由來源建立 v4 UUID。線路格式、長度與分布不變；adapter 仍呼叫無來源的函式，SQL 擁有的識別碼、序號與期限仍留在 SQL。單元測試 `entropy::tests` 以遞增來源固定 token、Argon2／SCRAM 鹽的排列與 SCRAM nonce，並驗證被拒位元組會跳過、UUID 為 v4。不需 migration。 |
| WP-799 | C9-17：auth-core `entropy` 新增 `LifecycleEntropy`（`account_id`、`invitation`→`NewInvitation{id,token}`、`deletion_claim`），以 `CredentialEntropy` 為來源、預設 `OsEntropy`，`Debug` 不顯示 token。`PreparedRegistration` 帶 `account_id`，由 `prepare_registration`／`prepare_registration_with_reservation` 從呼叫者的來源取值，`create_user_with_invitation_in_tx` 不再自行產生；`PostgresAccountRepository::with_lifecycle_entropy` 供註冊與刪除 lease nonce 使用（`claim_account_deletion_job_with`／`claim_account_deletion_jobs_with`，原函式改由預設來源委派），`PostgresInvitationAdminRepository::with_lifecycle_entropy` 供邀請 id 與 token，重播請求不取值。啟動管理員帳號 id 仍於內部產生。單元測試 `entropy::tests` 固定三種用途的取值順序與格式、`users::registration::tests` 驗證帳號 id 來自來源且無效使用者名稱不取值；DB 測試以記錄來源驗證邀請 id／token、XMPP 註冊帳號 id 與刪除 lease nonce 皆為 repository 的取值，且邀請重播不再取值。線路格式不變，不需 migration。 |
| WP-800 | C8-16（passkey port）：auth-core `api_session` 新增定寬的 `BearerDigest`（bearer token 的 SHA-256，`of`／`as_bytes`，`Debug` 隱藏位元組），`token_hash` 改由它產生、輸出不變。auth-application 新增 `PasskeyCeremony::{Registration{session},Login}`（`registration(token)`、`kind()` 回傳既有儲存名稱 `register`／`login`、`session()`），`PasskeyRepository::challenge`／`consume` 以它取代 `kind: &str` 與 `session_hash: Option<&[u8]>`：註冊挑戰必定綁定請求 session，登入挑戰必定不綁定。Postgres adapter 在邊界轉回既有 SQL 參數，capability 與 db-it 呼叫的 SQL helper 不變。單元測試驗證 digest 等於既有 token hash 且 `Debug` 不洩漏、各 ceremony 的儲存名稱與 session 綁定，及註冊重試傳入的是請求 session 的 digest。線路與持久化編碼不變，不需 migration。 |
| WP-801 | C9-18（teardown cutoff 與刪除忙碌結果）：auth-application `account_teardown` 新增 `GenerationCutoff::{Below(i64),AccountRemoved}`（`wire_generation()` 將帳號已刪除轉為既有的 `i64::MAX`），`AccountTeardownEffects::teardown_cutoff`／`notify_generation_teardown` 與 `AccountGenerationService::teardown_cutoff` 改用它，不再以哨兵值表示帳號消失；node adapter 只在送往叢集時轉回線路值。刪除路徑的 upload 容量 NOWAIT 鎖 55P03 改為 `LeasedDeletion::CapacityBusy` → `DeleteQuiesced::CapacityBusy` → `FinalizeAccountDeletion::CapacityBusy`，client 路徑與 recovery worker 都釋放 lease（worker 照舊計為失敗回合），stream 以純函式 `unfinished_deletion_condition` 對應 `resource-constraint`，不再比對錯誤文字；test-support 新增 `delete_user_with_roster_outcome`。單元測試涵蓋 cutoff 與線路值、各刪除結果的 XEP-0077 條件、client 與 worker 在容量忙碌時不刪除並釋放 lease；upload DB 測試改驗型別化結果。管理員刪除路徑與線路錯誤不變，不需 migration。 |
| WP-802 | C8-16（FAST port）：auth-core `fast` 新增 `FastMechanism::{HtSha256Endp,HtSha256Expr,HtSha256None}`（`ALL`、`parse`、`as_str`、`channel_binding_name`、`Display`）與 `FastTokenSlot::{Current,New}`（`from_stored`、`as_str`）；`is_fast_mechanism`／`fast_channel_binding_name` 改由型別實作、結果不變。`FastTokenIssue.mechanism`、`FastProofRequest.mechanism` 改為 `FastMechanism`，`VerifiedFastToken.was_new` 改為 `slot: FastTokenSlot`，`ChannelBindings::for_fast_mechanism` 接受型別。stream 在 SASL2 請求解析時把 `request-token` 解析為型別，FAST 認證入口只解析一次機制並傳入，可用性檢查與綁定位元組都以型別比對。Postgres adapter 讀列時解析 slot，未知 slot 與通道綁定不符同樣以完整性失敗拒絕；SQL helper 與 db-it 呼叫的文字參數不變。單元測試驗證機制名稱往返且與宣告清單一致、slot 往返、各機制取用自己的綁定位元組。線路與持久化編碼不變，不需 migration。其餘的 C8-16 項目（型別化的帳號名稱／JID）延後到之後的階段。 |
| WP-803 | C8-17（auth adapter）：auth-core `entropy` 新增 `IssuanceEntropy`（`fast_token`→`NewFastToken{id,nonce}`、`api_session`→`NewApiSession{id,token}`、`epoch_stage`），以 `CredentialEntropy` 為來源、預設 `OsEntropy`，`Debug` 不顯示 nonce 與 token。`issue_fast_token_in_transaction`、`commit_fast_state_in_transaction`、`create_api_session_in_tx` 與 `stage_login_epoch_in_transaction_observed` 接受呼叫者的來源，不再在 adapter 內呼叫 `Uuid::new_v4`、`thread_rng` 或 `new_session_token`；只供測試的包裝函式傳入預設來源。`PostgresAuthenticationRepository`、`PostgresSmRepository`、`PostgresPasskeyRepository` 與 `PostgresHttpLoginRepository` 新增 `with_issuance_entropy`；passkey 登入以 `FastMechanism::HtSha256None` 命名機制。auth-postgres 不再依賴 `rand`（Cargo.lock 只少一條依賴邊）。單元測試固定三種用途的取值順序、格式與新鮮度，`Debug` 不洩漏秘密；DB 測試以記錄來源驗證 FAST 待用 token 的 id、nonce 與推導出的 token、REST 登入的 session id 與 token、epoch stage 的 operation id 都是呼叫者的取值，且登入重播不再取值。線路與持久化格式不變，不需 migration。Bind2 的資源 id 與串流的認證時間仍在原處取值，延後到 session／傳輸的階段。 |
| WP-804 | 記錄階段；S52 的資料庫測試登記在既有的認證、帳號管理、SM、repository conformance、MUC、MIX、PubSub 與 MAM runner，角色邊界檢查涵蓋 migration 0169、0170 |

讀寫規則：

- 帳號權威閘：所有帳號權限命令先取帳號權威閘（`lock_account_authority_gate_in_tx`）。全系統順序為上傳 ledger → 閘鎖
  → claim／工作階段 → UUID 排序的帳號列；自助刪除在閘鎖下保留最後一位啟用中的管理員。
- 認證的鎖順序：登入 epoch 發佈先鎖帳號列、比對世代，再鎖 stage，與第二階段 staging 及刪除的 cascade 同序。FAST 的每
  個寫入者（發行、證明、終結）依 `northstar_lock_auth_generation` SHARE → 每裝置 advisory 閘 → token 列，終結只處理證
  明選中的確切 token，不升級帳號鎖。SCRAM 升級在帳號排他鎖下對已提交的 verifier 重算；passkey 挑戰以帳號 `FOR SHARE`
  與註冊、移除的 `FOR UPDATE` 互斥。
- 世代 fence：改密碼的 teardown 只撤銷 cutoff（`GenerationCutoff::Below`）以下的工作階段，刪除用
  `GenerationCutoff::AccountRemoved`；發佈只安裝比持久值新的 epoch；沒有裝置 stage 的延續在發佈時重驗帳號世代；授權
  掃描以一個快照讀帳號狀態與裝置 epoch。
- 帳號 incarnation：MIX 的本地 owner／administrator 角色、本地 PEP 訂閱、鎖定待設定的 MUC 房間與刪除的本地扇出都綁定
  確切帳號，同位址重建的帳號不繼承。C2S EXTERNAL 認證憑證上的位址、註冊邀請屬於部署，兩者刻意維持按位址（C8-15、
  C9-21）。
- 刪除：XEP-0077 的客戶端路徑與恢復 worker 共用請求租約，最終的 SERIALIZABLE 交易要求目前租約；遠端取消在刪除交易
  內寫入 S2S outbox，本地扇出擷取確切收件者，先取消再推送名冊；上傳容量忙碌是型別化的結果，不刪除並交還租約。
  開始刪除後不能重新啟用。
- 註冊：公開註冊計入獨立的 admission ledger，刪除帳號不退額度；提交以交易內讀到的設定判斷，節點快取只用於表單與
  功能宣告；可自行解除的拒絕讓出冪等租約，保留 PoW 標記。
- 嘗試處置：每個 SASL 結果分類為 `AttemptDisposition`，只有身分不符與證明失敗計入登入濫用預算；串流身分在驗證密碼
  前比對。abuse 的需求是推進命令（`advance_requirement`），只授權呼叫它的那次嘗試。
- 時間與 entropy：OMEMO 恢復以一次資料庫時間判斷輪詢與期限；核心憑證素材（鹽、SCRAM nonce、bearer token）、帳號
  生命週期的識別碼（帳號 id、邀請、刪除租約 nonce）與認證發出的憑證（FAST token 的 id 與 nonce、API session、登入
  epoch stage）由注入的 `CredentialEntropy` 取值（`LifecycleEntropy`、`IssuanceEntropy` 依用途命名），正式來源只有
  `OsEntropy`；SQL 擁有的期限與序號留在 SQL。
- 型別：passkey ceremony 與 bearer digest、FAST 機制與 token 槽、teardown cutoff、刪除結果在 port 上型別化，線路與
  持久化編碼不變。

部署：

- migration 0166–0170，依序套用；每個 migration 都讓仍在執行的舊程序繼續運作，套用後再啟動新版，不需要排空。
  0166 以相同簽章重建帳號生命週期能力，並清掉已重新啟用帳號殘留的刪除意圖；0167 只保留能對應到目前帳號的本地 MIX
  角色，其他刪除並凍結失去 owner 的頻道，套用後列出 `owner_frozen_at` 不為空的頻道，由伺服器管理員指派 owner；0168
  新增 PEP 訂閱的帳號綁定，舊列不綁定；0169 新增公開註冊的 admission ledger（以最近一小時的 `user.register` 稽核
  紀錄播種）並重建 `northstar_user_register`；0170 新增入侵撤銷能力，runtime 要有其 `EXECUTE` 權限。權限記在
  [資料庫角色](../DATABASE_ROLES.md)，步驟記在 [發佈檢查清單](../RELEASE_CHECKLIST.md)。
- 新的運維入口：`POST /api/v1/admin/users/{id}/revoke_credentials`（入侵撤銷）與以 migrator 憑證執行的
  `xmpp-server admin promote USERNAME`（沒有可用管理員時的緊急提升），見 [生產運維](../PRODUCTION_OPERATIONS.md)。
- 叢集契約、Redis、worker 與設定都不變；同一份 bootstrap 管理員設定的節點可以同時首次啟動。

線上行為的改變：

- 開始刪除的帳號不能再啟用（REST 409、XEP-0133 拒絕，C9-02 使用者決定）；最後一位啟用中的管理員不能自刪
  （`not-allowed`，C9-08 使用者決定）。
- 同位址重建的帳號不繼承舊帳號的 MIX 角色、PEP 訂閱與鎖定房間的可見性；只有一位 owner 的頻道在 owner 刪除後凍結，
  由伺服器管理員指派新 owner（C9-03 使用者決定）。
- 改密碼只結束改密前的工作階段，提交期間以新密碼登入的保留；例行改密與停用保留 passkey 與未消費的 OMEMO 轉移，入侵時
  另以撤銷端點清除（C9-16 使用者決定）。
- 每小時的註冊上限計算公開註冊而非目前帳號數（C9-11 使用者決定）；重新開放註冊立即在每個節點生效；HTTP 註冊在可自行
  解除的拒絕之後可用同一個冪等鍵重試，不需新的 PoW；等待中過期的邀請被拒。
- XEP-0077 刪除只在持有租約時完成；刪除帳號的 `unsubscribe`／`unsubscribed` 由刪除交易寫入 outbox，本地聯絡人只在
  確切的 incarnation 收到，管理員刪除也送出。
- 與串流 `from` 不同的登入在驗證密碼前拒絕並計費；較晚登入已發佈的裝置不再啟用較早的 epoch；認證與成功回覆之間的改
  密、停用或重建讓無裝置的綁定被拒。
- 過期的 OMEMO 恢復轉移一律回 `expired`；Bind2 的 MAM 中繼資料在綁定提交後讀取，讀取失敗時關閉串流。
- REST 登入的重播不再驗證密碼；passkey 挑戰在憑證改變時重新準備，持續改變則回忙碌；同密碼的並行登入不再因 SCRAM
  升級互撞；FAST 機制依 EXPORTER、ENDPOINT、NONE 的順序宣告（C8-14 使用者決定）。

其他 stanza、錯誤條件、儲存的編碼與 wire 格式都不變。

與審計的差異：

- C8-16：審計要求在跨 port 的地方型別化名稱、JID、FAST 嘗試與槽、ceremony 與 digest。WP-800–802 完成 passkey、
  bearer digest、FAST 機制與槽；帳號名稱與 JID 字串在 port DTO 上仍是文字，與串流共用，延後到 session／傳輸的階段。
- C8-17：審計要求把 entropy 與時鐘注入到準備邊界。WP-798、799、803 完成核心憑證素材、帳號生命週期與 auth adapter 發出
  的憑證；Bind2 的資源 id、串流的認證時間、管理員新增帳號與 bootstrap 管理員的帳號 id 仍在原處取值，延後。
- C9-18：審計列出 port 上的權威與錯誤型別。WP-801 型別化 teardown cutoff 與刪除的容量忙碌結果，WP-770、781、786 的
  型別涵蓋改密 cutoff、刪除租約與延續的權威；帳號 incarnation 與範圍的 newtype、認證與恢復世代的區分、verifier bundle
  與 PHC 編碼的區分延後到 session／傳輸的階段。過時的 XMPP 密碼仍回內部錯誤（審計的預設）。
- C9-04：審計只要求擷取刪除扇出的受眾；實作另外把遠端取消移進刪除交易的 outbox（WP-782），並補上管理員刪除原本
  不送的扇出（WP-784）。
- C9-15、C9-21、C8-10、C8-11、C8-15：依審計維持現狀，以文件與測試固定語義，程式碼不變。

尚未處理：C8-16 的名稱與 JID 型別、C8-17 的串流識別碼與時鐘、C9-18 的 incarnation 與世代型別（見上）；聯邦與 MIX
聯邦的壓力測試在 dev 上失敗，需要重現與二分；叢集確切 IQ 的信封仍不帶請求者的帳號與連線 fence；
`clippy::too_many_arguments` 豁免改成參數結構；D 的下一個上下文是 session／傳輸（D1）；聯邦的對端互通仍是
`EXT-FEDERATION`。

新決定：

- 開始刪除即不可逆，自助刪除保留最後一位管理員，另有 migrator 的緊急提升（C9-02、C9-08，WP-767，migration 0166）。
- 本地 MIX 角色綁定帳號，失去 owner 的頻道凍結待指派（C9-03，WP-771，migration 0167）。
- 例行改密與停用保留 passkey 與 OMEMO 轉移，入侵撤銷是獨立的管理命令（C9-16，WP-780，migration 0170）。
- 註冊上限以獨立的 admission ledger 計算（C9-11，WP-775，migration 0169）。
- EXTERNAL 維持按位址信任，停用位址須撤銷憑證（C8-15，WP-796）。
- FAST 優先宣告 exporter，三種機制都保留（C8-14，WP-796）。

S52 後最大的生產檔仍是 `northstar-message-core` 的 `jingle.rs`（1,376 行）。workflows 的 `account_lifecycle.rs` 由
1,065 行降為 353 行、`account_repository.rs` 由 639 行降為 233 行，auth-postgres 的 `authentication.rs` 由 958 行降為
518 行、`omemo_recovery.rs` 由 1,085 行降為 228 行；最大的測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。workspace
測試由 4,135 個（S51 記錄的 4,131 個與 WP-763 新增的 4 個）增為 4,245 個（ignored 由 597 個增為 640 個，其中 508 個在
`northstar-db-it`），原有名稱只有兩個改變：WP-776 讓註冊提交以提交的設定判斷，
`http_availability_shares_the_original_flag` 改寫為 `submissions_take_only_the_dependency_lock_from_the_cache`；
WP-789 讓授權掃描以一個快照決定，分開的三種授權情形改由
`one_projection_fences_missing_disabled_and_replaced_authorities` 涵蓋。新增 67 個單元測試與 43 個 ignored 資料庫
測試，登記在 CI 執行的既有 runner。Cargo.lock 仍是 485 個套件（auth-postgres 不再依賴 `rand`）；新增 migration 0166–0170，共 169 項。

### 5.49 S53 盤點：D1 session／傳輸語義退出（`be4bc87637b88713dc9cd559510b173fdddbfed6`）

S53 依[後續路線圖](next-steps-roadmap.zh-TW.md)處理 D 的第五個上下文 session／傳輸（D1）。先平行唯讀審計兩份（WP-806
工作階段生命週期，C10 的 15 項；WP-807 用戶端傳輸，C11 的 10 項；報告不入庫）。WP-809、814 先只移動地拆分之後會被修改
的 SM resume 與 c2s 根模組，之後 WP-810–832 各負責一組發現，依序疊在一條鏈上，分批驗證後推送。使用者決定了需要產品判斷
的五項（C10-03、C10-06、C11-02、C11-03、C11-04），其他採審計的預設。C10 與 C11 的 25 項發現至此關閉：C10-15 是審計
認定的良性多次讀取，以文件固定、程式碼不變。S52 延後的 C8-16、C8-17、C9-18 在 session 的部分由 C10-08、C10-05、
C10-14 完成（見「與審計的差異」）。另有四個維護 WP：WP-805 修正 tracing 擷取的 flake，WP-808 修正自 S51 起失敗的聯邦
壓力測試，WP-823 讓 SM 資料庫套件的兩組情境各用自己的 schema，WP-824 把被撤回的 pin-project-lite 換成 0.2.19。Codex
額度用盡且 agy 不可用，程式修改由架構負責人直接實作（第 6 節第 11 點）。

| WP | 內容 |
| --- | --- |
| WP-805 | 直接延續的 tracing 擷取測試先安裝一次全域 no-op subscriber（與 WP-365 的串流擷取相同），沒有 subscriber 的執行緒不再讓 callsite 快取 `never` 而吃掉擷取的警告；生產碼與斷言不變 |
| WP-806 | 唯讀審計工作階段生命週期（SM 啟用、暫停、恢復、teardown、CSI、路由續約、隱私 fence，報告不入庫）：C10 的 15 項發現、封包與需要使用者決定的選項，並評估 S52 延後的 C8-16、C8-17、C9-18 |
| WP-807 | 唯讀審計用戶端傳輸（TCP、Direct TLS、STARTTLS、WebSocket、BOSH 的 accept、寫入、關閉、逾時與 admission，報告不入庫）：C11 的 10 項發現、封包與需要使用者決定的選項 |
| WP-808 | 房間投遞政策的陳述式把 SM 擁有者改成純量子查詢，planner 的估計由約 4,880 萬列降到約 1,000 列，不再每次呼叫都以 JIT 編譯；自 WP-758 起 2×50 聯邦與 MIX 聯邦壓力測試在 4 核上由 73–76 秒變成 116–120 秒並出現 frame budget 逾時，修正後恢復。db-it 測試確認新 migrate 的 schema 上計畫成本低於 PostgreSQL 預設的 `jit_above_cost`，接到 roster-presence runner；結果不變 |
| WP-809 | 只移動地把 `protocol/sm/resume.rs`（1,216 行）拆出 `sm/claim_wait.rs`（claim 期限內的等待與路由接管）與 `sm/muc_replay.rs`（MUC 重播後綴與 332 失敗 stanza），`validated_sm_session_key` 移到 `sm.rs`；`check-move-only` 前後都是 37 項 |
| WP-810 | C10-02：resume 在 MUC 還原與重播後綴之後的六個提早返回都會回滾：快照複製預留、快照與 claim 縮減移入 `stage_resumed_snapshot`，失敗時與旁邊的 payload 失敗一樣回滾；checkpoint 之後排入離線重播或封存恢復認證失敗時，從 post-action 槽取回計畫並以快照為準中止 |
| WP-811 | C10-01：`suspend-sm` 清理步驟逾時或失敗且恢復佇列接受時，清理記為 `SuspensionDisposition::Pending`，不發佈 unavailable、不釋放確切的 live 租約，交給重試；沒有任何嘗試提交時，過期的 SM teardown 以持久狀態發佈終止 presence，租約回收器移除過期租約；佇列拒絕的暫停維持終止並撤銷 |
| WP-812 | C10-03（使用者決定）：暫停時把 XEP-0352 延遲佇列依合併後的順序倒入 XEP-0198 未確認 FIFO 再取快照，每個 stanza 像已記錄的一樣計入 outbound h、stanza 與位元組上限、快照上限與容量租約；第一個放不下的 stanza 停止倒入，其餘捨棄（與以前全部捨棄相同） |
| WP-813 | C10-04：SM 建立先以 `northstar_lock_auth_generation`（FOR SHARE）開交易再預留租約，與綁定路徑同序，進行中的憑證變更讓建立等待後以「durable SM authorization changed」失敗。C10-06（使用者決定）：migration 0171 新增 runtime 專用、唯讀的 `northstar_session_check_live_binding(uuid,uuid,text)`，在 full-JID advisory lock 下 share-lock 確切的租約列並回傳是否仍有效；隱私選擇改呼叫它，不再借用綁定發佈能力 |
| WP-814 | 只移動地把 `northstar-c2s/src/lib.rs`（1,344 行）拆成 `native.rs`（TCP、Direct TLS、`drive_io`、`send`）與 `websocket.rs`（RFC 7395 開關元素、有界的 live 與終止寫入），根模組保留共用常數與 policy 並 re-export 原有的公開路徑；`check-move-only` 前後都是 49 項，只有可見性改變 |
| WP-815 | C11-01：TCP 與 Direct TLS 的 listener 經 `northstar_runtime::accept::accept_or_back_off` 分類 accept 錯誤：單一連線的錯誤略過，EMFILE、ENFILE、ENOBUFS、ENOMEM 退避 1 秒並撤下 admission readiness，其他錯誤才停止 listener（runtime 直接依賴已鎖定的 libc 0.2.189）。C11-10：`drive_io` 每輪先檢查撤銷、關機與 backpressure，live 寫入經 `tcp_send_live` 在寫 socket 前輪詢；被撤銷的串流一律禁止恢復。C11-09：STARTTLS 在 `<starttls/>` 時才讀 TLS 快照，協商期間輪替的憑證會被使用 |
| WP-816 | C11-07：`StreamErrorCondition` 列出 RFC 6120 第 4.9.3 節的 25 個條件，`stream_error` 接受列舉；framing 失敗經 `framing_error_condition` 對應，xml-framing 不再含 XMPP 詞彙；federation-core 的第二份對照表改為委派。行為不變，六處原本要求 `unexpected-request`（串流命名空間沒有）的地方一直送 `undefined-condition`，現在直接寫明 |
| WP-817 | C11-07：`BoshCondition` 列出 XEP-0124 第 17.2 節的 13 個終止條件，`ResponseEnd` 描述一個請求的回應如何結束（`Continue`、`StreamError`、`Terminated`、`Terminal`）；body 解析、restart 與形狀檢查回傳型別，串流的 `parse_bosh_frame` 回傳 `BoshFrameRejection`。唯一的 wire 變更：actor admission 因容量失敗時由 XEP-0124 未定義的 `resource-constraint` 改為 `policy-violation` |
| WP-818 | C11-06：傳輸改用一個時鐘（`transport_clock::Instant` 即 Tokio 的 Instant，`sleep_until` 接受 `Option`，沒有期限時永不完成）與一個 entropy 來源（`TransportEntropy`，正式來源 `OsEntropy`）；TCP、WebSocket 與 BOSH 的期限不再混用 std 與 Tokio 的時鐘，也不再以 now + 86,400 秒代替缺少的期限；BOSH manager 的 session id、MAC 金鑰與投遞 id 由注入的來源取值，不再依賴 `rand` |
| WP-819 | C10-09：SM 建立請求與 `create_sm_session` 移除沒人讀的 `max_per_account`、`max_global`，`finalize_binding_live_session_in_transaction` 移除被丟棄的 `lease_seconds`；設定的上限仍經容量設定到達資料庫 |
| WP-820 | C10-07：`SM_IP_BINDING` 在載入設定時解析一次為 `SmIpPolicy`，resume 的 claim 直接攜帶它；移除 claim 之後重複的裝置檢查與釋放（`northstar_sm_claim` 已在同一陳述式拒絕）。C10-12：`revoke_before_generation`、`revoke_all`、`revoke_user` 共用一個 drain，一個 teardown 失敗不再讓同批其他 claim 留到租約過期。C10-10：路由續約越過單一失敗，連續三次失敗才提早結束 |
| WP-821 | C11-03（使用者決定）：BOSH 以 WebSocket 的來源白名單（`PUBLIC_URL` 的來源與 `WEBSOCKET_ALLOWED_ORIGINS`）判斷 `Origin`：被拒的來源在讀 body 前以 `policy-violation` 終止，preflight 回 403；回應帶 `Vary: Origin`，只有被接受的來源才出現在 `Access-Control-Allow-Origin`；沒有 `Origin` 的原生用戶端不受影響 |
| WP-822 | C11-04（使用者決定）：`ClientAdmission` 依 `AdmissionKey` 計數：IPv4 位址、正規化回 IPv4 的 IPv4-mapped 位址，或 IPv6 位址在設定前綴長度的網段；`CONNECTIONS_PER_IP_IPV6_PREFIX`（32–128，預設 64，128 即逐位址計數）；TCP、WebSocket 與 BOSH 都經過它 |
| WP-823 | `scripts/sm-db-wsl.sh` 不帶參數時依序在各自新建的隔離 schema 執行 store 與 service 兩組，避免 store 組留下的帳號與租約占用 service 組的容量分片（CI 的「persisted shard 12」）；測試與順序不變 |
| WP-824 | crates.io 撤回 pin-project-lite 0.2.10–0.2.18，RustSec 與 cargo-deny 對被撤回的版本失敗；Cargo.lock 升到 0.2.19（使用者批准），manifest 不變 |
| WP-825 | C11-02（使用者決定）：`TerminationReason`（`Replaced`、`CredentialRevoked`、`AccountRemoved`、`PolicyRevoked`、`Shutdown`）對應 RFC 6120 的 `conflict`、`not-authorized`、`policy-violation`、`system-shutdown`；protocol session、local route 與傳輸共用的 `TerminationCause` 記錄第一個原因，各撤銷者記錄自己的原因，`LocalSessionFence` 也各有原因（durable SM teardown 為 `CredentialRevoked`）。TCP 在寫入之間被撤銷或關機時送 stream error 與 `</stream:stream>`，WebSocket 送 stream error、`<close/>` 與 close frame，BOSH 送 `policy-violation`、`system-shutdown` 或帶 stream error 的 `remote-stream-error`；可恢復性不變 |
| WP-826 | C10-05：`SessionEntropy`（建立在 `CredentialEntropy` 之上，每個用途一個方法）提供連線 id、伺服器指派的資源、XEP-0198 恢復 bearer 與 SM 列、resume claim、teardown 租約的 id；SM 的 claim 期限、resume 重試、teardown presence 與終止 presence 受眾的期限改用 Tokio 的 Instant。C10-13：快照大小無法估算的 SM 啟用先重設半建好的 SM 狀態再回 `resource-constraint` |
| WP-827 | C10-11：終止 unavailable 早已由 `capture_terminal_presence` 的單一快照授權，移除沒有生產呼叫者的 `allows_unavailable` 與它每個聯絡人最多四次讀取的三個 port；行為不變 |
| WP-828 | C11-08：`TransportLimits` 讓運維設定 TLS 握手、認證前與認證後的閒置期限（`C2S_TLS_HANDSHAKE_TIMEOUT_SECONDS` 1–120 預設 15、`C2S_NEGOTIATION_IDLE_TIMEOUT_SECONDS` 5–600 預設 15、`C2S_IDLE_TIMEOUT_SECONDS` 30–86,400 預設 300），閒置值也是 XEP-0478 宣告的 `idle-seconds`；寫入期限、WebSocket 終止寫入、frame budget 與 BOSH 後端 budget 維持固定 |
| WP-829 | C10-08：SM 擁有者狀態（`SmOwnerState`）、teardown 範圍（`SmTeardownScope`，各範圍只帶自己讀的參數，`take_sm_teardown_scope` 不再需要 `too_many_arguments`）、teardown 名冊提示的訂閱狀態與 live-session 能力的結果各解碼一次；SQL 文字不變，未知的拼寫是錯誤 |
| WP-830 | C10-08：`AccountAddress`（由儲存的帳號名與本地網域組成一次）與 `ClusterNodeId`（1–128 個 ASCII 字母、數字、`.`、`_`、`-`）在 session port 上取代字串；移除沒有呼叫者的 `SessionBindCommand` 與只為 `actor_bare_jid` 存在的 adapter |
| WP-831 | C11-05：frame budget 在 SM checkpoint 期間用完時回傳 `FrameFailure::CheckpointTimedOut`；dispatcher 在 checkpoint 前把回覆暫存在 session，TCP 與 WebSocket 送出回覆後以 `connection-timeout` 關閉、不禁止恢復，BOSH 以帶回覆與 `connection-timeout` 的 `remote-stream-error` 結束該請求並跳過禁止恢復 |
| WP-832 | C10-14：auth-core 的 `AuthGeneration`（Copy、有序、由 i64 轉換、serde transparent）在 session port 上取代裸 i64：staged route、resume 終結、憑證呼叫、清理帳號、SM 建立與暫停、每個 `SmRepository` 世代參數、授權掃描快照、重播路由與恢復權威、終止 presence 的路由與擁有者；directed grant 的 JSON 拼寫不變。移除沒有呼叫者、還帶密碼雜湊的 `SessionRepository` port |
| WP-833 | 記錄階段；S53 的資料庫測試登記在既有的 SM、roster-presence 與角色邊界 runner，角色邊界檢查涵蓋 migration 0171 |

讀寫規則：

- SM 生命週期：SM 建立與綁定一樣先取 `northstar_lock_auth_generation` 再預留租約；隱私選擇的 liveness fence 是唯讀的
  `northstar_session_check_live_binding`，不寫租約。暫停的結果是 `SuspensionDisposition`：`Pending` 的暫停把租約與
  presence 留給恢復重試；resume 在 MUC 還原之後的任何失敗都回滾到暫停狀態；CSI 的延遲 stanza 在暫停時倒入未確認
  FIFO，受同一組上限約束。
- 批次的 teardown 與續約：撤銷 drain 與路由續約越過單一失敗，最後回報第一個失敗；續約連續三次失敗才提早結束。
- 終止原因：撤銷者先記錄 `TerminationReason` 再取消路由，第一個原因勝出，沒有記錄原因的取消讀作 `PolicyRevoked`；
  撤銷一律禁止恢復，只有程序關機保留可恢復性；SM checkpoint 逾時送出已計入 h 的回覆並保留可恢復性。
- 傳輸：accept 錯誤依範圍分類，資源耗盡時退避並撤下 readiness；TCP 的 live 寫入在寫 socket 前檢查撤銷、關機與
  backpressure；STARTTLS 在升級時讀 TLS 快照；BOSH 與 WebSocket 共用來源白名單；每 IP admission 以 IPv4 位址或
  IPv6 網段計數。
- 時間與 entropy：傳輸與 SM 的期限都在 Tokio 的時鐘上，沒有期限就不設 timer；連線 id、資源、恢復 bearer、SM 與
  BOSH 的識別碼由注入的 `SessionEntropy`、`TransportEntropy` 取值，正式來源只有作業系統的 CSPRNG；SQL 擁有的期限
  留在 SQL。
- 型別：stream 與 BOSH 條件、終止原因、SM 擁有者狀態與 teardown 範圍、帳號位址、叢集節點 id 與認證世代在 port 上
  型別化，wire 與持久化編碼不變。

部署：

- migration 0171 新增唯讀的 `northstar_session_check_live_binding`，runtime 要有其 `EXECUTE` 權限；舊程序在套用後
  繼續運作，不需要排空。權限記在[資料庫角色](../DATABASE_ROLES.md)，步驟記在[發佈檢查清單](../RELEASE_CHECKLIST.md)。
- 新設定：`CONNECTIONS_PER_IP_IPV6_PREFIX`、`C2S_TLS_HANDSHAKE_TIMEOUT_SECONDS`、`C2S_NEGOTIATION_IDLE_TIMEOUT_SECONDS`、
  `C2S_IDLE_TIMEOUT_SECONDS`，預設值與以前相同（IPv6 由逐位址改為 /64）；BOSH 的跨來源請求改用
  `WEBSOCKET_ALLOWED_ORIGINS`，部署在其他來源的 BOSH 網頁用戶端要把來源加入白名單。見[生產運維](../PRODUCTION_OPERATIONS.md)。
- 叢集契約、Redis 與 worker 都不變。

線上行為的改變：

- 被撤銷的工作階段在 TCP、WebSocket 與 BOSH 上都說明原因：被取代為 `conflict`，改密、停用、刪除帳號為
  `not-authorized`，管理員踢除與緊急斷線為 `policy-violation`，程序關機與節點 fence 為 `system-shutdown`；BOSH
  對被取代或失去授權的工作階段回帶 stream error 的 `remote-stream-error`（C11-02 使用者決定）。
- 未列入白名單的來源不能再從瀏覽器驅動 BOSH（C11-03 使用者決定）；同一 IPv6 /64 的連線共用每 IP 上限，IPv4-mapped
  位址與其 IPv4 位址共用（C11-04 使用者決定）。
- 非活躍後暫停再恢復的用戶端會收到暫停前延遲的 presence 等 stanza（C10-03 使用者決定）。
- SM checkpoint 逾時的 stanza 仍收到回覆，串流以 `connection-timeout` 關閉並可恢復，不再是 `internal-server-error`
  且禁止恢復。
- BOSH actor 因容量拒絕時回 `policy-violation`（原為 XEP-0124 未定義的 `resource-constraint`）。
- 暫停步驟逾時時聯絡人不再先看到 unavailable；accept 的暫時錯誤不再停止節點；被撤銷的 TCP 串流不再寫出排隊的項目；
  STARTTLS 使用協商期間輪替的憑證。

其他 stanza、錯誤條件、儲存的編碼與 wire 格式都不變。

與審計的差異：

- C10-05：審計要求注入工作階段的時鐘與識別碼。WP-826 完成連線 id、資源、恢復 bearer 與 SM 的識別碼與期限；MIX 投遞被
  SM 佇列接手時的租約 token 留在 MIX 投遞租約協定內，MUC 暫停的 operation id 與 IBR 成功 id 仍在原處取值；沒有另設時鐘
  型別，Tokio 的時鐘就是工作階段時鐘。
- C10-08：審計列出 session port 上的字串權威。WP-829、830 型別化擁有者狀態、teardown 範圍、訂閱狀態、live-session
  結果、帳號位址與節點 id；認證 DTO 上的帳號名稱與 JID 仍與 auth 共用文字。
- C10-14：WP-832 型別化 session port 上的世代；auth-core 的憑證紀錄（staged login epoch、binding publication、
  authentication fence、FAST plan）與串流的 local route table 仍用 i64，在 session port 轉換；C9-18 的 verifier 區分與
  恢復世代留在 auth。
- C10-11：審計建議批次化終止 presence 的受眾；批次的陳述式早已存在，WP-827 只移除無人呼叫的逐聯絡人路徑。
- C11-08：審計列出所有固定期限；WP-828 只讓描述用戶端的三個期限可設定，保護伺服器自身順序的期限維持固定。
- C11-02：撤銷原因的 `CredentialRevoked` 也涵蓋 durable SM teardown 的 fence（XEP-0077 刪除在刪除帳號前執行它），
  所以刪除帳號時有 SM 的兄弟串流讀到 `not-authorized`。
- C10-15：依審計維持現狀，以文件固定語義，程式碼不變。

尚未處理：auth-core 憑證紀錄與串流 local route 的 i64 世代、認證 DTO 的帳號名稱與 JID（見上）；s2s 與元件 listener
改用 `accept_or_back_off`、s2s 的條件型別化屬於聯邦審計；叢集確切 IQ 的信封仍不帶請求者的帳號與連線 fence；
`clippy::too_many_arguments` 豁免改成參數結構；runtime 資料庫連線池是否關閉 JIT 待使用者決定；D 的下一個上下文
依 5.4 的順序；聯邦的對端互通仍是 `EXT-FEDERATION`。

新決定：

- CSI 的延遲佇列在暫停時併入 SM 未確認 FIFO（C10-03，WP-812）。
- 隱私選擇的 liveness fence 是唯讀的新能力（C10-06，WP-813，migration 0171）。
- 撤銷與關機依原因送出對應的 stream error（C11-02，WP-825）。
- BOSH 使用 WebSocket 的來源白名單（C11-03，WP-821）。
- 每 IP admission 的 IPv6 依 /64 聚合，可設定前綴（C11-04，WP-822）。

S53 後最大的生產檔是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行，S52 為 1,363 行），`jingle.rs` 仍是
1,376 行。c2s 的 `lib.rs` 由 1,344 行降為 169 行（`native.rs` 892 行、`websocket.rs` 583 行），SM 的 `resume.rs` 由
1,216 行降為 1,082 行（`claim_wait.rs` 131 行、`muc_replay.rs` 54 行）；最大的測試檔仍是 `stage4_replay/tests.rs`
（2,742 行）。workspace 測試由 4,245 個增為 4,290 個（ignored 由 640 個增為 643 個，其中 509 個在 `northstar-db-it`）。
原有名稱有 10 個不再存在，都隨行為或介面的改變改寫或移除：WP-811 的 pending 暫停把
`unowned_or_suspended_cleanup_never_polls_the_exact_database_release` 改寫為
`unowned_suspended_or_pending_cleanup_never_polls_the_exact_database_release`；WP-817 型別化條件後不再有未受信任的
條件字串，`terminal_xml_escapes_untrusted_conditions` 改由 `every_terminal_condition_ends_the_session_with_its_name`
涵蓋；WP-820 移除 claim 之後重複的裝置檢查與單一失敗即停的續約，三個測試改由
`resume_claims_carry_the_configured_bindings_to_the_repository` 與續約的兩個新測試涵蓋；WP-821 把
`cors_is_scoped_and_cache_safe` 改寫為來源白名單的 `preflight_grants_only_an_admitted_origin` 與
`http_names_only_an_admitted_origin_and_refuses_the_others`；WP-827、830 移除沒有生產呼叫者的程式碼與它們的四個測試
（`sm_teardown_presence` 的三個與 `session_bind_command_validation`）。新增 52 個單元測試與 3 個 ignored 資料庫測試，
資料庫測試登記在 CI 執行的既有 runner。Cargo.lock 仍是 485 個套件（pin-project-lite 升到 0.2.19，runtime 直接依賴
已鎖定的 libc，bosh 不再依賴 `rand`，auth-core 依賴已鎖定的 serde）；新增 migration 0171，共 170 項。

### 5.50 S54 盤點：聯邦語義退出（`56fa4d2e8612008014f3525efbde81a5470308ac`）

S54 依[後續路線圖](next-steps-roadmap.zh-TW.md)處理 D 的第六個上下文 federation。架構負責人先唯讀審計兩部分（C12 聯邦
權威：outbox 的 admission、claim、租約、過期與退回、registry、政策與元件狀態，7 項；C13 S2S 傳輸：入站與出站串流、
TLS、DNS、dialback、SM 與恢復、元件線格式，5 項；報告不入庫，不另編 WP）。使用者授權架構負責人自行選擇各項的建議方案
（2026-12-07），選擇記在下方的「新決定」。WP-834–845 各負責一組發現，依序疊在一條鏈上；WP-846 是維護，WP-847 完成
S53 留給聯邦階段的 S2S 與元件 listener 的 accept 分類。C12 與 C13 的 12 項發現至此關閉：C13-05 的無 type IQ 早已由
入站驗證拒絕，程式碼不變（見「與審計的差異」）。Codex 額度用盡且 agy 不可用，程式修改由架構負責人直接實作（第 6 節
第 11 點）。

| WP | 內容 |
| --- | --- |
| WP-834 | C12-02、C12-03：outbox 的過期只刪除沒有 live 租約的列；已寫出 stanza 的租約擁有者經 `fail_s2s_outbox` 的 `Expired` 處置自己退回一次，不再既投遞又退回。claim 的 FIFO、路由恢復的 head 與恢復喚醒都把未過期或仍被租用的前一列視為阻擋，後繼不會在前一列寫出期間並行寫出。新的資料庫測試涵蓋租用中的過期 head 阻擋 claim、恢復 head 與喚醒、不被清除、擁有者的 `Expired` 處置與租約失效後的清除，登記在 `s2s-db-wsl.sh` |
| WP-835 | C13-03：S2S SM 先套用有效的確認，再只對仍待確認的 stanza 執行 15 秒期限；以前遲到的確認被拒絕，串流關閉後 `retry_unacknowledged` 重送對端已處理的 stanza。`complete_acknowledged` 對失去的 fence 回傳 `Ok(false)`，佇列記警告後前進（該列由另一個 worker 擁有，對端已處理），資料庫錯誤仍保留項目給重試 |
| WP-836 | C13-02：RFC 6120 第 8.3.1 節的守衛放在所有 S2S 回覆都經過的 `reply_within_peer_limit`：回覆錯誤 stanza 的錯誤被丟棄，兩台伺服器不再互相回錯誤 |
| WP-837 | C13-05：XEP-0220 的一次性驗證連線讀到結果後寫出 `</stream:stream>` 並關閉 TLS（close_notify），盡力而為並受 I/O 期限約束；以前直接丟棄連線 |
| WP-838 | C13-04：`northstar-xml-builder` 的 `StanzaErrorType` 與 `StanzaErrorCondition`（RFC 6120 第 8.3.2、8.3.3 節）取代聯邦 builder 的字串與執行期白名單：`s2s_stanza_error`、`s2s_iq_error`、`component_stanza_error`、`component_iq_error`、`delivery_failure_stanza`、outbox 退回與 dialback 退回條件；federation-core 的私有條件表移除，共用驗證器回傳的名稱在聯邦邊界轉換一次，未定義的名稱仍是 `undefined-condition`。唯一的 wire 變更：`s2s_iq_error` 使用條件的 RFC 建議 type（例如 `bad-request` 為 `modify`、`not-authorized` 為 `auth`），不再一律 `cancel` |
| WP-839 | C12-01、C12-06：federation-core 定義 admission 契約。`FederationAdmission` 帶目標網域、stanza、選擇性的退回位址與 `FederationStanzaIdentity`：`ServerAssigned`（列 id 成為 stanza-id，與以前相同）、`Preassigned`（保留寄件權威自己的 stanza-id 並移除其他聲稱該網域的 id，缺少時才以列 id 補上）、`Unstamped`（移除聲稱寄件網域的 id，不加新的）；`FederationAdmissionOutcome` 是 `Admitted` 或帶 `QuotaExceeded`、`Invalid`、`Unavailable` 的 `Rejected`。`FederationOutboxAdmission::admit` 是進入 outbox 的唯一途徑，`FederationRoute::send` 移除。MUC 與 MIX 的扇出以 `Preassigned` admission，MIX 的錯誤回覆以 `Unstamped`；元件 relay、用戶端 IQ 路由與 MIX IQ relay 對配額拒絕回 `resource-constraint`、對無效 stanza 回 `bad-request` |
| WP-840 | C12-04：outbox 放棄的 stanza 不再直接寫入剛好排空它的節點的 session table。`OutboxBounce`（目標網域與用戶端命名空間的錯誤）交給 `S2sHost::route_outbox_bounce`，節點以 `northstar_s2s::inbound::route_outbox_bounce` 在新的 `OutboxBounce` 權威下把它當作來自目標網域的錯誤交給一般的入站 router：本地使用者經確切、叢集與離線路由收到，設定的元件經自己的路由收到；房間、頻道與其他服務不通知，router 對退回的回答被丟棄；island 模式與聯邦實體政策不適用，只接受 stanza 錯誤。移除 `LocalBounce` trait 與節點的 `LocalSessions` adapter |
| WP-841 | C12-05：`northstar_s2s::outbox_worker::serve` 每秒輪詢並在每次喚醒時排空 outbox，直到取消。聯邦啟用時執行 `dispatch_due_outbox`，停用時執行新的 `expire_due_outbox`（刪除沒有 live 租約的過期列並退回給寄件者），`dispatch_due_outbox` 也先呼叫它，過期只有一個實作。main.rs 把它登記為 `federation outbox` 服務任務，意外結束與 S2S listener 一樣是程序失敗；`inbound::serve` 不再接收喚醒通道。架構門禁的服務任務清單、[程式責任](../PROGRAM_RESPONSIBILITIES.md)與 runtime 實驗目錄列出新任務 |
| WP-842 | C13-01：沒有協商 XEP-0288 bidi 的入站串流上的回覆改以 `Unstamped` admission 送往對端網域，經我方的出站串流離開；被拒絕時記 debug 後丟棄。bidi 串流仍在原處寫回覆（受對端的 stanza 上限約束）。兩條路徑共用 `answers_an_error_with_an_error` |
| WP-843 | C12-07：federation-core 擁有 `OutboxFailureDisposition`，application 重新匯出、`fail_s2s_outbox` 回傳它，移除 PostgreSQL crate 的 `S2sFailureDisposition` 與兩者間的轉譯；S2S edge 以 `classify_hosted_domain` 分類一次目標，出站來源網域檢查用 `hosted_s2s_domain`（upload 仍排除）；`same_dialback_domain` 由 `wire::same_s2s_domain` 取代。行為不變 |
| WP-844 | C12-07：只移動地把 XEP-0487 host-meta 擷取的 HTTP/1.x 回應解析、chunked 解碼與 HTTPS 重新導向解析由 federation application 的 `endpoint.rs` 移到 `northstar-s2s` 的 `dns/https.rs`（含兩個測試）；host-meta 的大小上限、文件解析、RFC 2782 排序與快取 admission 留在 application |
| WP-845 | C12-07：host-meta 文件快取、負面快取與兩個有界 admission 由程序全域的 `OnceLock` 改為 `northstar_s2s::dns::HostMetaCache`；`FederationDnsContext` 帶它的參照，節點的聯邦模組每個節點擁有一個並經 `federation_dns_context` 借出。探索、過期、過時 fallback 與 admission 上限不變 |
| WP-846 | 維護：`northstar_postgres::pool::runtime_connect_options` 在 runtime 連線池的啟動選項加上 `jit=off` 並保留 URL 原有的選項；migrator、maintenance、runtime-control 與工具連線池不變。新的 ignored 測試確認工作階段回報 `jit=off` 並保留 URL 的 `search_path`，`postgres-pool-db-wsl.sh` 以確切名稱執行兩個連線池測試 |
| WP-847 | S53 的延續：S2S、S2S Direct TLS 與外部元件 listener 改經 `accept_or_back_off`（退避 1 秒）：單一連線的錯誤略過，資源耗盡時退避並撤下 admission readiness，只有 listening socket 失敗才停止 listener；元件 listener 經正常的結束路徑回傳該失敗，中止並等待 connect 模式的 supervisor |
| WP-848 | 記錄階段；S54 的資料庫測試登記在既有的 `s2s-db-wsl.sh` 與 `postgres-pool-db-wsl.sh` |

讀寫規則：

- outbox 租約：仍有 live 租約的過期列屬於租約擁有者，由它以 `Expired` 處置結束並退回一次；過期清除只刪除沒有 live
  租約的列。同一網域的前一列在未過期或仍被租用時阻擋後繼，claim、恢復 head 與恢復喚醒一致。
- admission：進入 outbox 只有 `FederationOutboxAdmission::admit`，呼叫者明確選擇 stanza 識別：個人訊息與 workflow
  effect 為 `ServerAssigned`，房間與頻道的扇出為 `Preassigned`，錯誤回覆為 `Unstamped`；結果型別化，呼叫者依拒絕
  原因選擇錯誤條件。
- 退回：outbox 的退回是來自目標網域、在 `OutboxBounce` 權威下的 stanza 錯誤，只送到本地使用者（確切、叢集與離線
  路由）與設定的元件，不受 island 模式與聯邦實體政策影響。
- S2S 回覆：只有協商 bidi 的入站串流在原處寫回覆，其他回覆經 outbox 由出站串流送出；不以錯誤回覆錯誤，守衛只有一個。
  SM 的有效確認先套用再檢查期限；失去 fence 的列屬於另一個 worker，佇列前進。
- 所有權：outbox 只由 `federation outbox` 服務任務排空（聯邦停用時只過期與退回）；host-meta 快取屬於節點；HTTP framing
  在 S2S edge；託管網域分類、outbox 處置與 stanza 錯誤條件各只有一個定義；runtime 連線池的工作階段關閉 JIT。

部署：

- 沒有 migration（仍到 0171），叢集契約、Redis、設定與資料庫權限都不變；`jit` 是工作階段可以設定的參數，runtime
  角色不需要新權限。
- 新的服務任務 `federation outbox`：它意外結束時與其他服務任務一樣讓程序失敗。
- 混版期間舊節點的過期清除仍不看租約，退回仍只寫到本機 session；C12-02 與 C12-04 的修正在全部節點升級後才完整。

線上行為的改變：

- 遠端房客收到的 MUC 房間與 MIX 頻道副本帶房間或頻道自己的封存 stanza-id，不再是每個網域不同的 outbox 列 id
  （C12-01）；MIX 的錯誤回覆與經 outbox 的 S2S 回覆不帶寄件網域的 stanza-id。
- 沒有協商 bidi 的對端從我方的出站串流收到回覆，不再在它自己的出站串流上收到（RFC 6120 第 4.2 節）。
- 寄件者在叢集的其他節點或離線時也收到 outbox 的退回；房間、頻道與服務不收到退回（以前也沒有 session 能收）。
- S2S IQ 錯誤使用條件的 RFC 建議 type；元件 relay、用戶端 IQ 路由與 MIX IQ relay 對配額拒絕回 `resource-constraint`
  （元件 relay 以前回 `remote-server-timeout`），對無效 stanza 回 `bad-request`。
- 遲到的確認不再造成重複投遞；正在寫出的過期 stanza 不再既投遞又退回，後繼也不會越過它。
- 不再以錯誤回覆錯誤 stanza；dialback 驗證連線正常關閉；accept 的暫時錯誤不再停止 S2S 或元件 listener。
- 聯邦被政策停用時（例如只用元件），過期的 outbox 列仍會過期並退回給寄件者。

其他 stanza、錯誤條件、儲存的編碼與 wire 格式都不變。

與審計的差異：

- C12-04：決定是經一般的 router 投遞退回，包括房間與離線政策。WP-840 送到本地使用者（確切、叢集與離線路由）與設定
  的元件；房間、頻道與其他服務不通知，它們經自己的過期得知遠端房客不可達。MUC 與 MIX 的扇出本來就不帶退回位址；MUC
  邀請與拒絕以房間為退回位址，這些退回被丟棄，與以前（房間沒有 session）相同。
- C12-05：決定是由聯邦模組擁有獨立的 worker。WP-841 的 worker 在 `northstar-s2s`，由 main.rs 作為受監督的服務任務
  啟動，與 S2S listener 同一個監督者。
- C12-07：決定是 host-meta 快取成為聯邦 runtime 擁有的值；WP-845 由節點的聯邦模組擁有，型別在 S2S edge 的 `dns`
  模組。託管網域的單一來源是 federation-core 的 `classify_hosted_domain`，S2S 的 `hosted_s2s_domain` 委派給它。
- C13-05：無 type 的 IQ 在入站核心驗證（`validate_client_stanza`）就以 `bad-request` 拒絕，`route_inbound_iq` 的
  `get` 預設不可達，程式碼不變；只實作驗證連線的正常關閉（WP-837）。
- S53 留給聯邦階段的 S2S 條件型別化由 WP-838 完成（stanza 錯誤；stream error 已在 WP-816 共用），S2S 與元件
  listener 的 accept 分類由 WP-847 完成。

尚未處理：聯邦的對端互通仍是 `EXT-FEDERATION`，房間副本的 stanza-id、單向串流經出站送出的回覆與 IQ 錯誤 type 要以
固定版本的 Prosody 與 ejabberd 驗證；房間與頻道不會因退回得知遠端房客不可達；auth-core 憑證紀錄與串流 local route
的 i64 世代、認證 DTO 的帳號名稱與 JID（5.49）；叢集確切 IQ 的信封仍不帶請求者的帳號與連線 fence；
`clippy::too_many_arguments` 豁免改成參數結構；D 的下一個上下文依 5.4 的順序是 upload。

新決定（使用者授權架構負責人選擇，2026-12-07）：

- outbox 的 stanza 識別在 admission 時明確指定，房間與頻道保留自己的封存 id（C12-01，WP-839）。
- 過期與 FIFO 依租約判斷，租約擁有者自己結束過期列（C12-02、C12-03，WP-834）。
- 退回經本地 router，只送到使用者與元件（C12-04，WP-840）。
- outbox 由獨立的受監督任務排空（C12-05，WP-841）。
- 未協商 bidi 的回覆經 outbox（C13-01，WP-842）。
- runtime 連線池關閉 PostgreSQL JIT（S53 待決，WP-846）。

S54 後最大的生產檔仍是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行），`jingle.rs` 仍是 1,376 行。federation
application 的 `endpoint.rs` 由 726 行降為 523 行（`northstar-s2s` 的 `dns/https.rs` 215 行），S2S 的 `outbound.rs` 由
789 行增為 815 行、`inbound/session.rs` 由 668 行增為 716 行；最大的測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。
workspace 測試由 4,290 個增為 4,305 個（ignored 由 643 個增為 645 個，其中 509 個在 `northstar-db-it`）。
WP-835 把 `acknowledgement_requires_fenced_delete` 改名為
`acknowledgement_reports_a_lost_fence_without_failing`，WP-838 把 federated PEP 拒絕的對應測試由 `..._to_cancel_...`
改名為 `..._to_auth_...`，兩者都是行為本身改了；兩個 host-meta HTTP 測試隨 WP-844 由 federation application 移到
`northstar-s2s`，名稱不變。
新增 13 個單元與整合測試，以及 2 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的既有 runner。Cargo.lock 仍是 485 個
套件，沒有新的 migration（共 170 項）。

### 5.51 S55 盤點：上傳語義退出（`15951325b797d6e13d87446bbde2129ce0dd0c20`）

S55 依[後續路線圖](next-steps-roadmap.zh-TW.md)處理 D 的第七個上下文 upload。架構負責人先唯讀審計兩部分（C14 上傳寫入
權威：slot 預留、bearer claim、租約與續約、stage 交接、PUT edge 與下載，7 項；C15 上傳清理：storage job、清理佇列、S3
版本、legal hold 與配額，3 項；報告不入庫，不另編 WP）。使用者授權架構負責人自行選擇各項的建議方案（2026-12-07），
選擇記在下方的「新決定」。WP-849–852 各負責一組發現，依序疊在一條鏈上；WP-853 補文件並記錄階段。C14 與 C15 的 10 項
發現至此關閉：C14-06、C15-02、C15-03 只寫入文件（見「與審計的差異」）。Codex 額度用盡且 agy 不可用，程式修改由架構
負責人直接實作（第 6 節第 11 點）。

| WP | 內容 |
| --- | --- |
| WP-849 | C14-01、C14-02：migration 0172 取代 `northstar_upload_reserve_slot` 與 `northstar_upload_claim_slot`（簽章與權限不變）。預留在既有的 NOWAIT 擁有者列鎖下讀 `is_disabled`，停用（含刪除靜止中）的擁有者以型別化的 `northstar_upload_reserve_owner_inactive` 拒絕；NOWAIT 衝突在 savepoint 釋放 ledger 後以 `55P03` 重新拋出，不再併入配額的 false。claim 拒絕寫入停用擁有者的 slot，已提交上傳的重播不帶新位元組、不變。兩者重新綁定安裝 schema 的 search_path 並驗證。預留 port 回傳 `UploadReservationOutcome`（`Reserved`、`NotAdmitted`、`Busy`、`OwnerInactive`），`UploadSlotAdmission` 增加 `Busy` 與 `OwnerInactive`；XEP-0363 對停用回 `forbidden`（`auth`）、對忙碌仍回 `resource-constraint`（`wait`）並分開記錄。新的資料庫測試涵蓋停用擁有者的預留、待寫 slot 的 claim、已提交的重播與重新啟用，登記在 `upload-db-wsl.sh`；擁有者列爭用的測試改為期待 `55P03`；遷移版本門禁固定 0172 的片段 |
| WP-850 | C14-03：收到整個本體後的 `record_upload_stage` 與 `release_upload_claim` 對 `55P03` 最多重試 6 次，抖動的指數退避合計不到一秒，與租約續約同形；每次都是新的語句，等待時不持有鎖，其他錯誤與最後一次衝突照原樣回傳。重試判斷不再只限測試，adapter 以一般依賴使用 tokio 的計時器 |
| WP-851 | C14-04：續約放棄（爭用重試用盡或資料庫錯誤）時，PUT 先盡力釋放 claim 再回一秒後重試；已失去的租約不屬於自己，釋放會忽略。C14-05：儲存後端不符改在讀本體前檢查，釋放 claim 後照舊回 500。C14-07：GET 的 `Cache-Control` 由 `public` 改為 `private, max-age=<剩餘時間>, immutable`；GET 測試固定新值 |
| WP-852 | C15-01：S3 的 attempt key `objects/{id}/{attempt}` 只在記錄 stage 時得知版本；釋放、接手與 `writing` slot 的刪除或過期都以沒有版本的清理排入。精確版本模式的 `abort` 沒有版本時以 HEAD 解析該 key 的當前版本並精確刪除，不存在時回報沒有移除（既有的 300 秒缺席靜默期仍會抓到晚到的完成），HEAD 沒有供應商版本時仍拒絕；qualified-unversioned 模式不變。清理 worker 對 key 正是自己 attempt key 且沒有記錄版本的 S3 tombstone 改走 attempt 清理（`unrecorded_s3_attempt`），不再 key-only 刪除。S3 測試改名並涵蓋缺席與無版本，worker 測試涵蓋只有這種 tombstone 走 attempt 清理 |
| WP-853 | C14-06、C15-02、C15-03 寫入[上傳儲存](../UPLOAD_STORAGE.md)；已知問題新增 `ARCH-UPLOAD-WRITE-AUTHORITY` 並收窄 `PROVIDER-S3`；記錄階段 |

讀寫規則：

- 擁有者狀態：停用與刪除靜止都更新擁有者列；預留在 NOWAIT 擁有者列鎖下讀它，claim 在寫入前檢查它。停用的擁有者不會
  得到新的 slot 或新的位元組，已提交上傳的重播不變；重新啟用後待寫的 slot 在 PUT 視窗內可再寫。
- 預留結果：配額或容量不足、資料庫忙碌與擁有者停用是不同的型別化結果，呼叫者依結果選擇 stanza 錯誤條件；NOWAIT 衝突
  一律在 savepoint 釋放鎖之後回報。
- 交接：收到本體後的 stage 記錄與 claim 釋放對容量 ledger 的衝突有界重試；PUT 在放棄寫入時釋放自己的 claim；後端在讀
  本體前比對。
- 清理：S3 attempt key 只由一次 claim 寫入，資料庫先 fence 該 attempt 再排入清理，因此沒有記錄版本時以 HEAD 解析並精確
  刪除；精確版本模式不以 key-only DELETE 清理。
- 快取：上傳的下載只允許請求的用戶端快取；共享快取由營運方在 edge 明確設定並負責刪除時清除。

部署：

- migration 0172（共 171 項）只取代兩個既有的 storage 能力，簽章、exact grants 與 Redis、叢集契約、設定都不變。
- 混版期間舊節點把型別化的停用拒絕與 `55P03` 當作預留錯誤，回 `internal-server-error`，不是 `forbidden` 或
  `resource-constraint`；全部節點一起升級。

線上行為的改變：

- 停用或刪除中的帳號請求 slot 收到 `forbidden`（`auth`），以前得到 slot；對先前取得的 slot 的 PUT 收到 401（與錯誤
  token 相同），以前寫入成功；已提交上傳的重送仍被接受。
- 資料庫忙碌時的 slot 請求仍回 `resource-constraint`，但記錄為忙碌而不是配額用盡。
- 收到整個本體後遇到一次容量鎖衝突不再回 503 並讓用戶端重送整個檔案；續約放棄時一秒後的重試可以重新取得 slot，不必
  等租約過期；後端不符在讀本體前就拒絕。
- 下載回應是 `private`，共享快取不再在擁有者刪除後繼續提供檔案。
- 版本化 S3 上被中斷的上傳（用戶端中止、長度不符、過期、接手）被清除並釋放容量，以前約 13 小時後 dead-letter。

其他 stanza、錯誤條件、儲存的編碼與 wire 格式都不變。

與審計的差異：

- C14-06：claim 的 `acquired` 列帶 claim 前的物件 key 與版本，並以 `retry_after_seconds` 表示剩餘的 PUT 視窗。edge 由
  回傳的 claim 自行推導 attempt 的 key，`northstar_upload_record_stage` 重新驗證，這些欄位沒有權威；接受現狀，只寫入文件。
- C15-02：legal hold 只凍結訊息與封存狀態，上傳 slot 仍會過期、仍可由擁有者刪除；需要在 hold 下保存上傳的部署以供應商
  的保留設定處理。只寫入文件與已知問題。
- C15-03：配額計入刪除中與已過期未清除的 slot，位元組與清理債務在 worker 確認移除前是真實的；只寫入文件。

尚未處理：無版本供應商與未完成 multipart 的資格仍是 `PROVIDER-S3`；auth-core 憑證紀錄與串流 local route 的 i64 世代、
認證 DTO 的帳號名稱與 JID（5.49）；叢集確切 IQ 的信封仍不帶請求者的帳號與連線 fence；`clippy::too_many_arguments`
豁免改成參數結構；D 的下一個上下文依 5.4 的順序是 abuse 與 operations。

新決定（使用者授權架構負責人選擇，2026-12-07）：

- 停用的擁有者不能預留或寫入，已提交的重播不變（C14-01，WP-849）。
- 預留的爭用是獨立的忙碌結果，不是配額用盡（C14-02，WP-849）。
- 收到本體後的交接對 `55P03` 有界重試（C14-03，WP-850）；續約放棄時釋放 claim、讀本體前檢查後端（C14-04、05，WP-851）。
- 下載只允許私有快取（C14-07，WP-851）。
- S3 沒有記錄版本的 attempt 以 HEAD 解析後精確刪除（C15-01，WP-852）。

S55 後最大的生產檔仍是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行）。upload 的 `s3.rs` 由 1,175 行增為
1,208 行、`worker.rs` 由 1,207 行增為 1,231 行、HTTP edge 的 `upload.rs` 由 808 行增為 821 行、upload-xmpp 的 `lib.rs`
由 219 行增為 298 行；最大的測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。workspace 測試由 4,305 個增為 4,308 個
（ignored 由 645 個增為 646 個，其中 509 個在 `northstar-db-it`）。WP-852 把
`versionless_attempt_cleanup_remains_pending_after_late_appearance` 改名為
`unrecorded_attempt_cleanup_waits_for_absence_and_refuses_unversioned_objects`，是行為本身改了（缺席的 attempt 不再是
錯誤）。新增 3 個單元測試與 1 個 ignored 資料庫測試，資料庫測試登記在 CI 執行的既有 `upload-db-wsl.sh`。Cargo.lock 仍是
485 個套件（upload-xmpp 以 dev 依賴使用已鎖定的 tokio），新增 migration 0172，共 171 項。

### 5.52 S56 盤點：反濫用與營運語義退出（`106b562cc0288ba43eff64f58d226e2af2bc771c`）

S56 依[後續路線圖](next-steps-roadmap.zh-TW.md)處理 D 的第八個上下文 abuse 與 operations。架構負責人先唯讀審計兩部分
（C16 反濫用：actor 狀態的鎖、首次使用的列、PoW 挑戰的消耗與金鑰部署，4 項；C17 營運：API 冪等的容量鎖、審核清除、
服務訊息的認領、審核時間與申訴，5 項；報告不入庫，不另編 WP）。使用者授權架構負責人自行選擇各項的建議方案
（2026-12-07），選擇記在下方的「新決定」。WP-855–859 各負責一組發現，依序疊在一條鏈上；WP-860 補文件並記錄階段。
C16 與 C17 的 9 項發現至此關閉：C16-03、C16-04、C17-05 只寫入文件（見「與審計的差異」）。Codex 額度用盡且 agy 不可用，
程式修改由架構負責人直接實作（第 6 節第 11 點）。

| WP | 內容 |
| --- | --- |
| WP-855 | C16-01：actor 狀態以 advisory try-lock 與 `FOR UPDATE NOWAIT` 取得，失敗與 `55P03` 都成為 `AbuseStateBusy`，以前只有訊息路徑分類它，挑戰簽發、註冊、登入、改密、檢舉、申訴與管理挑戰回 HTTP 500，XEP-0389、XEP-0077 的註冊、改密與受保護的靜止回 `internal-server-error`。HTTP 的 `from_internal` 與 `Internal` 回應共用 `retryable_internal_message`，反濫用忙碌與 PostgreSQL 爭用回 503 `service_unavailable` 並記警告；串流的 `account_backend_failure` 對忙碌回 `resource-constraint`（`wait`），其他仍是 `internal-server-error`；`is_abuse_state_busy` 讀整條錯誤鏈。單元測試涵蓋 HTTP 的兩條路徑與 XEP-0077 註冊的回答 |
| WP-856 | C16-02：`lock_db_states` 與挑戰簽發在鎖定後比對要求的鍵，清理在首次插入與鎖定之間刪掉的列重新插入並再鎖一次，仍缺少時是錯誤而不是靜默遺失；簽發視窗改以一個 UNNEST 語句建立並蓋 `clock_timestamp()` |
| WP-857 | C17-02、C17-04：審核清除改為同一交易內的兩個語句，先 `FOR UPDATE SKIP LOCKED` 鎖候選，再以新語句重新檢查資格並刪除，共用一個字面巨集的資格條件；資料庫測試新增「候選在申訴提交前選出，重新檢查後保留」。審核更新的 `resolved_at` 與 `updated_at` 改用 `clock_timestamp()` |
| WP-858 | C17-03：歡迎訊息的 ledger 列以 `ON CONFLICT DO NOTHING RETURNING TRUE` 認領，兩次首次登入的輸家等待贏家的索引項後看到已認領，不再因唯一鍵中止交易並丟失 MOTD 認領；MOTD ledger 清理的子查詢加上 `FOR UPDATE SKIP LOCKED`。新的資料庫測試以 barrier 同時啟動八次首次登入，全部成功且恰好一次認領歡迎訊息，登記在 `roster-presence-db-wsl.sh` |
| WP-859 | C17-01：檢舉與申訴、管理員變更與保留政策改為兩階段 admission。保留交易授權後以 `reserve_idempotency_in_tx` 保留記錄（5 秒租約 `IDEMPOTENCY_RESERVATION_LEASE_SECONDS`）並提交；業務交易再授權（管理員在此先取帳號權威閘鎖），以 `resume_reserved_idempotency_lease_in_tx` 只憑 lease token 把租約續到請求的完整租約；被重試接手時回 in-progress、一秒後重試。共用的兩步在 workflows 的 `idempotency_reservation.rs`。保留不再在持有容量列時等待記錄鎖：`lock_existing_records` 以 `SKIP LOCKED` 加 MVCC 計數，記錄被其他交易持有時回進行中（一秒後重試）。沒有提交回應的變更以 lease token 釋放保留（`settle`），不留冪等記錄；已提交防濫用標記的記錄只讓出租約 |
| WP-860 | C16-03、C16-04、C17-01、C17-02、C17-05 寫入[反濫用與審核](../ABUSE_AND_MODERATION_PRODUCTION_AUDIT.md)；已知問題新增 `ARCH-ABUSE-OPERATIONS-AUTHORITY`；記錄階段 |

讀寫規則：

- 反濫用狀態：actor 狀態只以 try-lock 與 NOWAIT 取得，忙碌是可重試的結果，不是伺服器錯誤；首次使用的列在鎖定時必須全部
  存在，缺少的重建一次。
- API 冪等：除了登入、註冊與改密的短交易，凡是業務交易會做驗證、鎖證據或執行管理命令的變更，都先在獨立的短交易保留並提交，
  業務交易以 lease token 續約；持有叢集容量列時不等待任何其他交易的記錄鎖。
- 清除：資格只在已取得列鎖之後的語句中判斷；未被更新的列不會被 PostgreSQL 重新檢查。
- 時間：審核、清除與反濫用的決策都用 `clock_timestamp()`。

部署：

- 沒有 migration、設定、Redis 或叢集契約的變更。混版期間舊節點仍在業務交易內保留冪等記錄，全部節點升級後容量列才不再被長交易
  持有；新節點保留的記錄舊節點照常處理。

線上行為的改變：

- 反濫用狀態忙碌時，HTTP 回 503 `service_unavailable`，XMPP 的註冊、改密與受保護的靜止回 `resource-constraint`（`wait`），
  以前是 500 與 `internal-server-error`。
- 檢舉、申訴、管理員變更或保留政策執行期間，叢集其他的登入、註冊與改密不再收到忙碌。這些請求沒有提交回應時（業務失敗、
  輸入無效或再授權失敗）釋放保留、不留冪等記錄，與以前整個交易回滾相同，以同一個 `Idempotency-Key` 修正後的重試立即被
  接受；只有程序在兩個交易之間停止或釋放失敗時才留下 5 秒的保留租約，重試在租約過期後接手。proof 的消耗在業務交易內，
  仍隨回滾恢復。
- 以同一個 `Idempotency-Key` 重試時，若原請求的交易仍持有記錄，立即回 409 進行中（`Retry-After: 1`），不再等待原請求
  結束後重播；登入、註冊與改密的重試也一樣。
- 清除選擇期間提交的申訴或報告範圍的 legal hold 會保留案件；同一帳號同時的兩次首次登入都成功。

其他 stanza、錯誤條件、儲存的編碼與 wire 格式都不變。

與審計的差異：

- C17-01：審計建議沿用登入的 `resume_idempotency_lease_fence_in_tx`。該 fence 要求租約未過期，業務交易等待連線超過 5 秒
  就會失敗；改為新的 `resume_reserved_idempotency_lease_in_tx`，只憑 lease token 判斷並續約，重試只能在保留租約過期後於
  記錄的列鎖下更換 token。另外把保留時對既有記錄的阻塞鎖改為 `SKIP LOCKED`（審計未要求），被持有的記錄回進行中，否則重試仍會在
  持有容量列時等待正在執行的業務交易。
- C17-01：審計沒有處理拆成兩個交易後的失敗：保留已提交，失敗的請求會留下記錄，以同一個 key 修正後的重試在記錄過期前收到
  指紋衝突。沒有提交回應的變更改以 lease token 刪除自己的保留（`idempotency_reservation::settle`），已提交防濫用標記的
  記錄只讓出租約，維持失敗不留痕的契約。
- C17-01：TLS 重新載入、緊急斷線與註冊開關的 SQL 能力在同一個短交易內保留並完成，交易內沒有其他工作，維持不變。
- C16-03：過早或過期的證明照樣消耗挑戰，維持一次挑戰一次嘗試、不洩漏時間；只寫入文件。
- C16-04：寫入者不在交易內重讀金鑰部署階段，舊節點由 5 秒輪詢的 `abuse-key-deployment-authority` worker 取消，期間的寫入
  在最短重疊期內仍可驗證；只寫入文件。
- C17-05：申訴的決定只改申訴，撤銷處分是另外的管理操作；只寫入文件。

尚未處理：auth-core 憑證紀錄與串流 local route 的 i64 世代、認證 DTO 的帳號名稱與 JID（5.49）；叢集確切 IQ 的信封仍不帶
請求者的帳號與連線 fence；`clippy::too_many_arguments` 豁免改成參數結構；`northstar-operations-postgres` 的 `api_control.rs` 因兩階段保留長到
1,458 行，接近上限，下一次修改前先只移動地拆出 idempotency 模組；D 依 5.4 的順序已全部完成，下一步是 E
（`northstar-workflows` 的範圍審查）。

新決定（使用者授權架構負責人選擇，2026-12-07）：

- 反濫用狀態的忙碌是可重試的結果：HTTP 503、XMPP `wait`（C16-01，WP-855）。
- 首次使用的列被清理後重建並重新上鎖（C16-02，WP-856）。
- 會做長工作的變更以兩階段冪等保留，保留不等待記錄鎖（C17-01，WP-859）。
- 審核清除鎖後重新檢查（C17-02，WP-857）；歡迎訊息冪等認領、MOTD 清理不阻塞（C17-03，WP-858）。

S56 後最大的生產檔是 `northstar-operations-postgres` 的 `api_control.rs`，由 1,363 行增為 1,458 行（兩階段保留），
超過 `northstar-session-postgres` 的 `capacity.rs`（1,391 行）；審核清除的 `reports.rs` 由 663 行增為 732 行，
`northstar-workflows` 新增 138 行的 `idempotency_reservation.rs`；最大的測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。
workspace 測試由 4,308 個增為 4,311 個（ignored 由 646 個增為 647 個，其中 510 個在 `northstar-db-it`），原有名稱全部保留。
新增 2 個單元測試（HTTP 的忙碌回應、XMPP 註冊的忙碌回應）與 1 個 ignored 資料庫測試（同帳號的並發首次登入），資料庫測試
登記在 CI 執行的既有 `roster-presence-db-wsl.sh`；既有的審核清除資料庫測試加一個斷言（申訴提交前選中的候選，刪除時重新檢查而不刪）。
WP-859 改寫一個既有資料庫測試的斷言以符合不等待被持有的記錄（重試立即回進行中），名稱不變。
Cargo.lock 仍是 485 個套件，沒有 migration，共 171 項。

### 5.53 S57 盤點：`northstar-workflows` 範圍審查（`733ccff51d360357d3e8ca390c76bbe8ac4f1967`）

S57 依[後續路線圖](next-steps-roadmap.zh-TW.md) 5.5 處理 E。規則：一個模組在一個交易內只碰一個上下文的資料表，就移回該
上下文的 `-postgres` crate；真正跨上下文的模組，只有在拆分後增量編譯或依賴扇入有改善時，才依業務群組拆成數個 workflow
crate。S56 的兩階段保留讓 `api_control.rs` 長到 1,458 行，先只移動地拆分。Codex 額度用盡且 agy 不可用，修改由架構負責人
直接實作（第 6 節第 11 點）。WP-861–865 依序疊在一條鏈上；WP-866 記錄階段。

| WP | 內容 |
| --- | --- |
| WP-861 | `northstar-operations-postgres` 的 `api_control.rs` 依角色只移動地拆成三個子模組：`acquire.rs`（改密重播的唯讀查詢、以請求的租約取得、兩階段保留與已有記錄時的回答）、`lease.rs`（續約、防濫用標記、釋放與讓出、綁定工作階段與行動者、完成回應與過期清理）、`codec.rs`（請求與重播標頭的驗證、密封的重播信封）。金鑰環、記錄型別與 test-support 的 impl 留在父模組，父模組以原路徑轉出全部公開項目；codec 的 7 個函式改為 `pub(super)`，只移動檢查的 69 個項目通過 |
| WP-862 | `account_deletion.rs`（帳號刪除請求的收尾租約：取得、續約與釋放）只讀寫 auth 擁有的 `account_deletion_requests` 與 `users`，原樣移到 `northstar_auth_postgres::account_deletion`；workflows 的帳號 repository 與資料庫測試改由新路徑呼叫，不留相容轉出，模組註解以 crate 路徑指名要求租約的 workflows 函式 |
| WP-863 | WP-859 的 `idempotency_reservation.rs`（提交保留、在業務交易內續約、沒有提交回應時釋放）只使用 `northstar-operations-postgres` 的冪等儲存與 operations-core 的型別，移到 `northstar_operations_postgres::idempotency_reservation`，7 個 `pub(crate)` 項目改為 `pub`；舉報、保留政策與管理變更的 repository 改由新路徑呼叫 |
| WP-864 | `IDEMPOTENCY_RESERVATION_LEASE_SECONDS` 的註解仍說保留租約限制業務交易失敗回滾後重試的等待；WP-859 起每個 `reserve_idempotency_in_tx` 的呼叫者都經 `settle` 在沒有提交回應時釋放保留，註解改為只有程序在兩個交易之間停止或釋放失敗時才有作用 |
| WP-865 | S56 推送後 CI 的 RustSec 與 cargo-deny 因 2026-12-06 的兩個公告失敗：RUSTSEC-2026-0650（含原始值標記的輸入繞過 128 層巢狀上限，解析 `Value` 時可 stack overflow）與 RUSTSEC-2026-0649（從 `Map` 反序列化的 `RawValue` 未驗證）。workspace 經依賴啟用 `raw_value`，伺服器解析用戶端 JSON；`Cargo.lock` 與 fuzz 的 lock 把 serde_json 由 1.0.151 升到修補版 1.0.157（使用者同意，2026-12-08），依賴版本不變，manifest 不變；CHANGELOG 記錄 |
| WP-866 | 記錄盤點、量測與維持一個 crate 的決定；目標架構第 4.5 節補上盤點；記錄階段 |

盤點：S56 後 `northstar-workflows` 有 56 個頂層模組（54 個生產模組、2 個測試模組），以每個模組匯入的上下文 crate 與 SQL
直接引用的資料表判斷它碰了哪些上下文。只碰一個上下文的只有 `account_deletion`（auth）與 `idempotency_reservation`
（operations），已移出。另有 8 個模組只匯入一個上下文的 crate，實際仍跨上下文，留在 workflows：

- `abuse_effects`：金鑰退役時計算 message 與 room 資料表中的引用，清理過期的離線准入。
- `retention`：依 operations 的保留政策與 legal hold 清除封存、離線訊息、MUC 訊息與 SM 暫存。
- `metrics_snapshot_repository`：在一個唯讀快照中讀 operations、聯邦 outbox 與 session 容量的資料表。
- `pep_roster`：PEP 的交易內讀 `users` 與名冊。
- `privacy`：名冊的隱私清單加上 session 的 SQL 函式。
- `sm_teardown_repository`：以 workflows 的 `sm` 模組實作 session 的 teardown port，`sm` 在同一交易處理 SM 暫存與 room
  的 MIX 投遞資料。
- `operation_admin_repository`、`report_moderation_repository`：經 `AdminMutationStore` 在同一交易內以 auth 授權。

其餘 44 個生產模組都匯入兩個以上上下文的 crate。若要拆分，52 個生產模組依業務分成六群：

| 群組 | 模組 | 個數 |
| --- | --- | --- |
| 帳號與認證 | `account_lifecycle`、`account_repository`、`authentication_effects`、`http_login_repository`、`password_change_repository`、`identity_migration`、`session_authority_sweep_repository`、`abuse_effects` | 8 |
| 管理與營運 | `account_admin_repository`、`admin_accounts`、`admin_command_repository`、`admin_dispatch_repository`、`admin_mutations`、`api_pages`、`api_queries`、`background_housekeeping_repository`、`governance_repository`、`invitation_admin_repository`、`maintenance_repository`、`metrics_snapshot_repository`、`operation_admin_repository`、`operation_muc_destroy_repository`、`readiness_repository`、`report_moderation_repository`、`report_repository`、`retention`、`retention_policy_repository`、`upload_admin_repository` | 20 |
| 訊息與封存 | `message_admission_port`、`message_policy`、`message_repository`、`personal_history`、`retraction_repository`、`push_repository`、`mam_repository`、`mam_room`、`mix_archive` | 9 |
| room | `room_effects`、`muc_delivery_repository`、`sm_teardown_muc_repository` | 3 |
| PubSub、profile 與名冊 | `pubsub_repository`、`profile`、`pep_roster`、`roster`、`presence_repository`、`privacy` | 6 |
| session 與 SM | `sm`、`sm_repository`、`sm_suspension`、`sm_teardown_repository`、`sm_teardown_presence_repository`、`authority_listener` | 6 |

群組之間互相呼叫：帳號 repository 呼叫名冊與帳號生命週期，管理命令呼叫帳號生命週期與名冊，MUC 投遞與 SM repository
呼叫隱私與 SM，`pep_roster` 呼叫身分 migration 與名冊。拆成數個 crate 需要先抽出共用的基礎 workflow crate。

扇入與扇出：生產程式中依賴 `northstar-workflows` 的只有根 crate `northstar-server`；`northstar-s2s`、`northstar-db-it`、
`northstar-data-tools` 與根 crate 的測試以 dev 依賴（`test-support`）使用它。它本身依賴 42 個 workspace crate（各上下文的
core、application 與 `-postgres`，以及部分平台與 kernel crate）。

量測（dev profile，共用 target，`cargo build --timings --bin northstar-server`，每種修改一次，修改後還原）：

| 修改 | workflows | 其他重建的 crate | `northstar-server` binary | 總時間 |
| --- | --- | --- | --- | --- |
| 只 touch workflows 的 `lib.rs` | 0.86 s | 無 | 3.25 s | 4.4 s |
| workflows 新增一個公開函式 | 1.20 s | 無 | 3.66 s | 5.1 s |
| workflows 一個函式本體（`pubsub_repository/pubsub_ports.rs` 的字串） | 1.08 s | 無 | 17.98 s | 19.3 s |
| `northstar-pubsub-postgres` 一個函式本體（`outbox.rs` 的字串） | 1.21 s | pubsub-postgres 0.42 s | 18.05 s | 19.8 s |
| `cargo clean -p northstar-workflows` 後重建 workflows | 7.40 s | | | |

全量重建 workflows 的 7.40 秒與 `northstar-room-postgres`（7.61 秒）相近，不是建置的瓶頸。

決定：維持一個 crate，不拆。

- 函式本體修改約 19 秒，其中 workflows 只佔 1.1–1.2 秒，約 18 秒是 `northstar-server` binary 的 codegen 與連結；拆成數個
  workflow crate 最多省下那 1 秒的一部分，binary 的成本不變。
- 生產扇入只有根 crate，拆分不會讓任何下游少重建。
- 群組之間互相呼叫，拆分要再抽出共用的基礎 crate，增加 manifest、層級規則與目錄的維護成本。

依路線圖 5.5「拆分前後量測，沒有改善就不拆」。增量建置的主要成本在 binary；若要縮短，下一步是量測 binary 的 codegen 與
連結各佔多少，而不是拆分 workflows。

讀寫規則：

- `northstar-workflows` 只放跨上下文的交易與 port 組合；新模組若只碰一個上下文，放在該上下文的 `-postgres` crate。
- 判斷時同時看匯入的上下文 crate 與 SQL 直接引用的資料表：只匯入一個上下文 crate 的模組仍可能跨上下文（上面的 8 個）。

部署：沒有 migration、設定、wire、儲存格式或叢集契約的變更；除了 serde_json 的修補（WP-865）之外線上行為不變。

尚未處理：auth-core 憑證紀錄與串流 local route 的 i64 世代、認證 DTO 的帳號名稱與 JID（5.49）；叢集確切 IQ 的信封仍不帶
請求者的帳號與連線 fence；`clippy::too_many_arguments` 豁免改成參數結構。下一階段是 F（服務能力收斂，`ARCH-SVC`），
I 可隨時插入。

S57 後最大的生產檔是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行），其次是 `northstar-message-core` 的
`jingle.rs`（1,376 行）；`api_control.rs` 由 1,458 行降為 438 行，子模組 `acquire.rs` 571 行（含 WP-864 的註解）、
`lease.rs` 327 行、`codec.rs` 163 行。`northstar-workflows` 由 56 個模組、38,841 行減為 54 個模組、38,520 行；
`northstar-auth-postgres` 新增 201 行的 `account_deletion.rs`，`northstar-operations-postgres` 新增 135 行的
`idempotency_reservation.rs`；最大的測試檔仍是 `stage4_replay/tests.rs`（2,742 行）。workspace 測試 4,311 個（ignored
647 個，其中 510 個在 `northstar-db-it`），沒有新增或改名的測試。Cargo.lock 仍是 485 個套件（serde_json 1.0.157），沒有 migration，
共 171 項。

### 5.54 S58 盤點：服務能力收斂（`46fe51a800f7aab06971ba0b0a8ed14219bc399a`）

S58 依[後續路線圖](next-steps-roadmap.zh-TW.md) 5.6 處理 F。規則：組合根的每個 worker 與傳輸入口只接收它呼叫的能力；
port trait 只宣告有生產呼叫者的方法，以門禁鎖住。Codex 額度用盡且 agy 不可用，修改由架構負責人直接實作（第 6 節第 11
點）。WP-867–871 依序疊在一條鏈上；WP-872 記錄階段。

| WP | 內容 |
| --- | --- |
| WP-867 | Redis pub/sub listener 是唯一把整個 `ServerNode` 捕獲進受監督閉包的 worker，每次重啟都複製節點並重新呼叫 `cluster_listener_runtime`，重建分派表。改為在受監督前組好一次 `ClusterListenerRuntime`，重啟的 listener 借用同一個 `Arc`，`listen_once` 改收參考；閉包與接收迴圈都不再持有應用狀態 |
| WP-868 | roster 上下文中沒有生產呼叫者的 port 方法：`PresenceSession` 7 個、`PrivacySession` 的 `privacy_has_remote_resources` 與 `privacy_list_active_locally`、`RosterSessionHost` 背後的 8 個節點方法、`PresenceDeliveryHost` 3 個、`PolicyCommandRepository::read_blocklist`、`RosterFanoutRoutes::fanout_sessions`；連帶刪除只服務它們的 presence 投遞函式、叢集廣播與節點路由 helper、session table helper。被刪 helper 的測試改為一個 poisoned lock 下 `privacy_active_snapshot` 的測試；封鎖清單在撤銷中讀同一帳號快照的資料庫測試改讀生產路徑 `blocklist_snapshot` |
| WP-869 | room、message、upload 與 pubsub：`MessageHost` 的直接邀請房間與 affiliation 查詢（直接邀請由 `MessageService::admit_direct_invitation` 在一個交易內准入）、`MucHost::deliver_to_muc_occupant_unchecked` 與其 stream 入口、`MucHandlers::authorized_muc_occupant`（handler 直接呼叫同名的自由函式）、`MucDeliveryRepository::suspended_privacy_denies`（房間投遞政策自己讀 SM 的隱私快照）、`UploadSessionHost` 的 `upload_enabled` 與 `upload_local_domain`（stream 的 session host 已 gate XEP-0363）、`PubSubSubscriptionQueryRepository::is_subscribed`（授權讀 `node_authorization_facts`）、`MixPresenceRecoveryPort::expire_unrefreshed` 與其背後以 cutoff 過期的整條路徑（復原以 `expire_recovery_presence_page` 分頁過期）。MIX producer conformance 的資料庫測試與架構門禁的 producer 對應改指分頁過期 |
| WP-870 | s2s、stream 與復原：`InboundHost` 的 `allows_presence`、`privacy_allows_iq`、`route_s2s_iq_response_to_remote_resource` 與叢集的 IQ 回應路由；只服務 `allows_presence` 的 `FederatedRosterAuthorizationService`、其 PostgreSQL repository 與 roster 模組存取器（架構門禁、runtime 實驗目錄與其自測的 identity 數、程式責任表同步移除）；`SessionRoutesHost::route_client_iq_to_remote_resource` 與叢集入口；`RecoveryReplayStore::recovery_authority`、應用層的 `RecoveryReplayAuthority`、其授權 port 與 PostgreSQL 包裝。入站 probe 由名冊的 probe 決定授權；入站 IQ（含回應）由套用隱私清單的 `authorize_iq_resource` 授權，用戶端與入站 IQ 都經擷取的確切路由（`capture_remote_iq_route`、`remote_iq_handoff`）到其他節點；復原 guard 由離線投遞的 authority 在鎖帳號列時取得，單獨取得 guard 的 PostgreSQL helper 只留給列鎖測試 |
| WP-871 | 新門禁 `scripts/check-port-methods.mjs`：根 crate、上下文與 edge crate 生產碼宣告的 trait，每個方法都要有生產呼叫者（方法呼叫、路徑呼叫或函式值）；測試檔、`cfg(test)` 與 `test-support` 的項目和它們宣告的模組、同名轉送的 trait 實作都不算呼叫者；kernel crate 不掃描；以名稱比對，不比對型別。審閱過的例外只有 `AuthenticationRepository::publish_credential_commit`（資料庫測試直接驅動的 SQL 控制入口，生產經 `publish_credential_commit_observed`），例外取得生產呼叫者或不再對應宣告的方法時門禁失敗。自測 `scripts/test-port-methods.mjs` 10 項；CI、release preflight、發行清單與腳本說明執行它。架構門禁另禁止 worker 組合中 clone 或 downgrade `ServerNode`，並要求叢集 worker 只組一次 listener runtime |
| WP-872 | 記錄盤點；關閉已知問題 `ARCH-SVC`；目標架構、執行計劃與路線圖的狀態；記錄階段 |

盤點（組合根的入口與它們拿到的能力）：

- 受監督的 worker：`src/node/workers/` 的 14 個 worker（abuse、session、upload、maintenance、operations、cluster）在 `start`
  時由 `&Arc<ServerNode>` 組出窄的 context，只把 context 移進受監督閉包；`construction.rs` 啟動的 PubSub 事件 outbox、MUC
  outbox、鎖定房間過期與 runtime control 更新也一樣。S57 後唯一的例外是 Redis pub/sub listener（WP-867）。
- 傳輸入口：`main.rs` 把節點交給以 host trait 為界的泛型入口：C2S 的 TCP 與 XMPPS（`C2sHost`）、S2S 的 inbound、TLS 與
  federation outbox（`S2sHost`）、外部元件（`ComponentHost`）、HTTP 與網頁管理（`HttpHost`），WebSocket 與 BOSH 經
  `xmpp_transport_routes` 也一樣；edge crate 只能呼叫 trait 方法。durable operation worker 與 metrics 只拿各自的 runtime
  與 context。
- 會話清理：`SessionCleanupService` 由 `compose_session_cleanup` 組出的 `SessionCleanupAdapters` 與 `SessionCleanupLocal`
  驅動，不持有節點；已知問題寫的「建構時接收 `Arc<ServerNode>`」已過時。
- port：S57 後的掃描列出 28 個沒有生產呼叫者或只有測試呼叫的 trait 方法；WP-868–870 刪除它們，以及因此失去呼叫者的
  方法與 helper。門禁上線時只剩上面的一個審閱例外。

讀寫規則：

- 新增 port 方法時同時加入生產呼叫者；只給測試用的入口放在 `cfg(test)` 或 `test-support` 之後，或列入門禁的審閱例外並
  寫明原因。
- worker 在啟動時組好 context，受監督閉包與重啟只持有 context；傳輸入口以 host trait 為界，不讀節點的欄位。

部署：沒有 migration、設定、wire、儲存格式或叢集契約的變更；刪除的都是沒有生產呼叫者的程式，線上行為不變。

尚未處理：門禁以名稱比對，不證明每個實作都被呼叫；auth-core 憑證紀錄與串流 local route 的 i64 世代、認證 DTO 的帳號名稱
與 JID（5.49）；叢集確切 IQ 的信封仍不帶請求者的帳號與連線 fence；`clippy::too_many_arguments` 豁免改成參數結構。零公開
欄位與窄能力不等於資料庫角色已分權，那是 G（`ARCH-DB-ROLE`），下一階段（S59）；I 可隨時插入。

S58 在 `src`、`crates` 與 `tools` 新增 96 行、刪除 1,306 行，刪除 `northstar-roster-application` 的 `s2s_roster_authorization.rs`
與 `northstar-roster-postgres` 的 `federated_roster.rs`；新門禁與自測共 399 行。最大的生產檔仍是 `northstar-session-postgres`
的 `capacity.rs`（1,391 行），其次是 `northstar-message-core` 的 `jingle.rs`（1,376 行）。workspace 測試 4,306 個（ignored
647 個，其中 510 個在 `northstar-db-it`），刪除 6 個測試（聯邦名冊授權服務的 2 個、`privacy_list_active_locally` 的 4 個），新增 1 個 poisoned lock 下的 `privacy_active_snapshot` 測試，其餘名稱保留。Cargo.lock 仍是 485 個套件，沒有 migration，共 171 項。

### 5.55 S59 盤點：資料庫角色分權，認證第一片（`40d584fdb632a9f8a63f8b06f190f864d4f21680`）

S59 依[後續路線圖](next-steps-roadmap.zh-TW.md) 5.7 開始 G，先處理認證領域中最敏感的兩張 bearer 憑證表。規則：runtime
對一張表只保留它不加鎖讀取所需的權限；寫入與加鎖讀取都經 typed capability，由函式在任意 runtime SQL 下也強制不變式；
函式進入 canonical manifest，由 migrator 持有並 pin schema。使用者授權架構負責人選擇方案（第 6 節第 11 點），Codex
額度用盡且 agy 不可用，修改由架構負責人直接實作。WP-873–875 依序疊在一條鏈上；WP-876 記錄階段。

| WP | 內容 |
| --- | --- |
| WP-873 | migration 0173 的 6 個函式：`northstar_fast_issue`、`northstar_fast_candidates`、`northstar_fast_advance`、`northstar_fast_finalize` 先以 SHARE 鎖住預期世代且啟用中的帳號，再取裝置的 FAST advisory gate，最後鎖 token 列，與原本 Rust adapter 的鎖序相同。token 與強認證壽命限 1–3650 天；強認證鏈只能從同一帳號、裝置與世代上已帶有同一條鏈的 token 複製；replay 計數器只前進；收尾依鎖住列上的 slot 晉升；只有安裝新的 pending token 才清除撤銷。`northstar_fast_revoke_account` 撤銷一個帳號的全部 token，`northstar_fast_cleanup` 每次最多刪 10000 列。runtime 失去 `fast_tokens` 的全部權限。FAST lock-order 測試改等待 `pg_stat_activity` 看得到的收尾呼叫 |
| WP-874 | `check-runtime-row-locks.py` 加入寫入門禁：生產 SQL 的 `INSERT`、`UPDATE`、`DELETE`、`TRUNCATE`、`MERGE`，目標在 runtime manifest 中沒有該權限、不是 manifest 關聯、屬於其他 schema 或在執行期組出時失敗，暫存表除外。10 個以 migrator 連線或執行身分遷移的模組列出確切的寫入與原因，列出的寫入消失或新增寫入都失敗。先前直接寫入已唯讀的表能通過編譯與擁有者角色的資料庫測試，只在角色 CI 或生產失敗 |
| WP-875 | migration 0174 的 5 個函式：`northstar_api_session_create` 以 SHARE 鎖住預期世代且啟用中的帳號，依帳號序列化，刪除過期 session 並保留最新 31 個，再插入 32 位元組摘要，壽命 1–8760 小時取資料庫時鐘，同一次呼叫寫入 `user.session.login` 稽核列（passkey 登入沒有 HTTP 請求 id，也會寫入）；`northstar_api_session_hold` 在呼叫端已鎖帳號後以 `FOR SHARE` 或改密用的 `FOR UPDATE` 鎖一個有效 bearer；`northstar_api_session_logout` 維持 users → api_sessions 鎖序，沒有稽核請求 id 就拒絕；帳號撤銷與過期清理補齊。runtime 只保留 `api_sessions` 的 `SELECT`；角色 CI 自己的 runtime session 也改由建立函式產生 |
| WP-876 | 記錄盤點；已知問題 `ARCH-DB-ROLE` 的進度；目標架構、執行計劃與路線圖的狀態；記錄階段 |

盤點（認證領域中 runtime 可寫的表，只看生產 SQL）：

- `fast_tokens`：原本 runtime 有 SELECT／INSERT／UPDATE／DELETE，讀取全部是加鎖讀取，因此 runtime 失去全部權限（WP-873）。
- `api_sessions`：原本 runtime 有 SELECT／INSERT／UPDATE／DELETE；不加鎖的擁有者查找、bearer 解析與登入 replay 檢查仍
  直接讀取，因此只保留 `SELECT`（WP-875）。
- 其餘留給 G 的後續階段：`user_agent_login_epochs` 與其序列、階段表，`account_deletion_requests`，`invitation_tokens`，
  `omemo_recovery_*`。`admin promote` 的 break-glass 以 migrator 連線，不受影響；`test-support` 的項目在資料庫測試中以
  schema 擁有者執行。

讀寫規則：

- 新的生產 SQL 寫入 runtime 唯讀的表時寫門禁失敗，改為新增 typed capability；加鎖讀取同樣經函式。函式的不變式要在
  任意 runtime SQL 下成立，不能依賴 Rust adapter 的檢查。
- 函式不能驗證密碼、passkey 或 HMAC 證明：被攻陷的 runtime 仍可為目前世代的啟用帳號簽發憑證，但不能復活已撤銷的
  token、重設計數器、延長強認證鏈、延長或轉移 session、超過 session 上限、不留稽核地建立 session，或為停用、已輪替
  的帳號寫入。
- 鎖等待測試比對 `pg_stat_activity.query` 時要用頂層陳述式，也就是函式呼叫的文字。

部署：migration 0173、0174 只新增函式，grant reconciliation 收回 runtime 的表權限；舊節點直接讀寫這兩張表，在 grant
reconciliation 後 FAST 驗證與 REST 登入、登出、改密以 `insufficient_privilege` 失敗，因此全部節點一起升級。每次建立
session 都寫入稽核列，包括 passkey 登入。

尚未處理：認證領域其餘的表（上面的清單）、訊息、MUC／PubSub 與上傳的分權依 5.7 的順序；角色邊界只在 CI 驗證（本機的
資料庫測試以 schema 擁有者執行）；command URL 與 runtime URL 仍在同一 OS 程序。

S59 在 `src`、`crates` 與 `tools` 新增 881 行、刪除 315 行，新增 `northstar-db-it` 的 `auth/fast/capabilities.rs` 與
`auth/api_sessions.rs`；兩個 migration 共 545 行。最大的生產檔仍是 `northstar-session-postgres` 的 `capacity.rs`（1,391
行）。workspace 測試 4,314 個（ignored 655 個，其中 518 個在 `northstar-db-it`），新增 8 個資料庫測試，其餘名稱保留。
Cargo.lock 仍是 485 個套件，migration 到 `0174`，共 173 項。

### 5.56 S60 盤點：資料庫角色分權，認證第二片（`806dd7b8ce43cb47c963601a6a9771402536e1b3`）

S60 接續 5.55，處理認證領域中 runtime 仍可寫的另外三組表；規則同 5.55。使用者授權架構負責人選擇方案（第 6 節第 11
點），Codex 額度用盡且 agy 不可用，修改由架構負責人直接實作。WP-877–879 依序疊在一條鏈上；WP-880 記錄階段。OMEMO
復原的三張表（`omemo_recovery_*`）寫入點最多，留給下一片（S61）。

| WP | 內容 |
| --- | --- |
| WP-877 | migration 0175 的 3 個函式：`northstar_login_epoch_stage` 以 SHARE 鎖住預期世代且啟用中的帳號，從已發布的 epoch 推進裝置的配置序列，把暫存列記在連線與操作圍欄下，壽命 1–3600 秒取資料庫時鐘；`northstar_login_epoch_publish` 先以 UPDATE 鎖帳號並比對世代，再鎖住連線仍持有有效租約（呼叫端允許時也可以是 binding claim）的未過期暫存列，只往上發布 epoch 並消耗暫存列，輸給同裝置較晚登入的暫存列不發布；`northstar_login_epoch_stage_cleanup` 每次最多刪 10000 列。runtime 只保留 `user_agent_login_epochs` 的 `SELECT`，序列與暫存表沒有權限 |
| WP-878 | migration 0176 的 5 個函式：單筆與到期批次（最多 128 筆，跳過已鎖的列）的租約只取租約空閒的請求，壽命 30–3600 秒，每次領取都計一次嘗試；續約只延長仍有效的租約，不復活過期的租約；釋放只接受 1–128 個非控制字元的錯誤碼，請求在 `2^attempts` 秒後（夾在 2–1024）再度到期，由鎖住的列計算，Rust 的重試計算刪除；hold 在最終刪除中、帳號列之後鎖住呼叫端目前的租約。沒有函式新增或刪除請求：quiesce 的 capability 建立，帳號刪除的 cascade 移除。runtime 只保留 `account_deletion_requests` 的 `SELECT` |
| WP-879 | migration 0177 的 3 個函式：`northstar_invitation_create` 接受 32 位元組摘要、1–128 個不含控制字元與雙向覆寫字元的標籤、1–100000 的使用上限與 1–8760 小時的可選期限，只在 actor 是啟用中的管理員時以 SHARE 鎖住它，連同稽核列寫入邀請；`northstar_invitation_revoke` 取同一個管理員鎖再鎖邀請列，`revoked_at` 最多設一次，結果（含 `not_found`）都寫入稽核列；`northstar_invitation_hold_active` 只在邀請仍可用於註冊時以 SHARE 鎖住，讓 idempotent 建立的 replay 與並行撤銷序列化。runtime 只保留 `invitation_tokens` 的 `SELECT`；註冊原本就經自己的 definer 使用邀請 |
| WP-880 | 記錄盤點；已知問題 `ARCH-DB-ROLE` 的進度；目標架構、執行計劃與路線圖的狀態；記錄階段 |

盤點（5.55 留下的認證表）：

- `user_agent_login_epochs`、`user_agent_login_epoch_sequences`、`user_agent_login_epoch_stages`：原本 runtime 有全部 DML；
  替換投影仍不加鎖地讀取已發布的 epoch，因此只保留 `user_agent_login_epochs` 的 `SELECT`（WP-877）。
- `account_deletion_requests`：原本 runtime 有全部 DML；不加鎖的待刪除檢查仍直接讀取，因此只保留 `SELECT`（WP-878）。
- `invitation_tokens`：原本 runtime 有全部 DML；列表、指標與 replay 期限仍直接讀取，因此只保留 `SELECT`（WP-879）。
- 留給 S61：`omemo_recovery_counters`、`omemo_recovery_transfers`、`omemo_recovery_poll_capabilities`，寫入分散在
  `northstar-auth-postgres` 的 `omemo_recovery` 模組（寫入、終止、清理與輪詢）。

讀寫規則（補充 5.55）：

- 延遲、租約與期限由函式從資料庫時鐘與鎖住的列推導，不接受呼叫端傳入的時間點；呼叫端只能在函式的上下界內選擇長度。
- 函式只在 actor 仍符合條件時寫入：登入 epoch 要求啟用中的帳號與預期世代，邀請要求啟用中的管理員；它們不能驗證認證
  證明或 bearer，呼叫端負責。
- 刪除請求的生命週期由 quiesce 與 cascade 擁有，租約函式不新增也不刪除；`check-migration-versions.sh` 的 0176 區塊
  禁止這兩種寫入，0177 區塊禁止改寫使用次數、上限或清除撤銷。

部署：migration 0175–0177 只新增函式，grant reconciliation 收回 runtime 的表權限；舊節點直接讀寫這些表，在 grant
reconciliation 後帶 user-agent id 的 SASL2 登入、帳號刪除收尾與邀請管理以 `insufficient_privilege` 失敗，因此全部節點
一起升級；待刪除的請求保留在資料庫中，由升級後的節點完成。

尚未處理：OMEMO 復原（S61）；之後依 5.7 的順序處理訊息、MUC／PubSub 與上傳；角色邊界只在 CI 驗證（本機的資料庫測試
以 schema 擁有者執行）；command URL 與 runtime URL 仍在同一 OS 程序。

S60 在 `src`、`crates` 與 `tools` 新增 1,224 行、刪除 256 行，新增 `northstar-db-it` 的 `auth/login_epochs.rs`、
`auth/account_deletion/capabilities.rs` 與 `operations/invitation_capabilities.rs`；三個 migration 共 552 行。最大的
生產檔仍是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行）。workspace 測試 4,323 個（ignored 664 個，其中
527 個在 `northstar-db-it`），新增 9 個資料庫測試，其餘名稱保留。Cargo.lock 仍是 485 個套件，migration 到 `0177`，共
176 項。

### 5.57 S61 盤點：資料庫角色分權，認證第三片（`2be1ae66`）

S61 接續 5.56，處理認證領域中 runtime 最後仍可寫的 OMEMO 復原三張表；規則同 5.55。使用者授權架構負責人選擇方案（第 6
節第 11 點），Codex 額度用盡且 agy 不可用，修改由架構負責人直接實作。WP-881 是唯一的實作 WP；WP-882 記錄階段。

| WP | 內容 |
| --- | --- |
| WP-881 | migration 0178 的 5 個函式：`northstar_omemo_recovery_prepare`、`_seal`、`_consume`、`_revoke` 先以 UPDATE 鎖住預期世代且啟用中的帳號，再鎖住以摘要比對、未過期的 API session（呼叫端授權已持有兩把鎖，再取一次不會等待），任一不在就回傳 `NULL` 且不寫入；準備以轉移 UUID 的前 8 位元組取 advisory lock，讓同一 UUID 的重試序列化，每個帳號最多一個進行中的轉移，世代最多配發一次，終止歷史壓縮到最新 63 列；封存只綁定一次 32 位元組的封包摘要；消費先鎖計數器再鎖轉移，檢查已消費的高水位，並在同一個陳述式內呼叫既有的世代、FAST、API session 與 SM capability，完全相同的重試只回放、不重複拆除；清理以 1–10000 的單一預算刪除過期的輪詢 capability、撤銷過期的進行中轉移、刪除 30 天前的終止轉移，跳過已鎖的列。每個變更都在函式內寫入稽核列；只有摘要進入資料庫。Rust 端保留授權與承諾計算，改以結果字串對應原本的列舉 |
| WP-882 | 記錄盤點；已知問題 `ARCH-DB-ROLE` 的進度；目標架構、執行計劃與路線圖的狀態；記錄階段 |

盤點（5.56 留下的認證表）：

- `omemo_recovery_counters`、`omemo_recovery_transfers`、`omemo_recovery_poll_capabilities`：原本 runtime 有全部 DML；
  權威讀取、轉移讀取與來源端輪詢仍直接讀取，因此只保留 `SELECT`（WP-881）。
- 認證領域的可變表至此都只經 typed capability 寫入與加鎖；`users`、command session 與 session authority 在 S59 之前已
  完成。

讀寫規則（補充 5.56）：

- 需要 bearer 的變更由函式自己比對 session 摘要與預期世代，不只依賴呼叫端的授權；呼叫端仍先授權，再交給函式決定。
- 一個 capability 可以在同一交易內呼叫其他既有的 capability（消費呼叫世代、FAST、API session 與 SM 的函式），讓授權
  邊界的拆除與轉移的終止一起提交，不另開放表權限。
- 函式只回傳結果字串；呼叫端在同一交易內以 `SELECT` 讀回函式決定的列（函式已鎖住該列或排序它的計數器）。

部署：migration 0178 只新增函式，grant reconciliation 收回 runtime 的表權限；舊節點直接讀寫這些表，在 grant
reconciliation 後 OMEMO 復原請求與保留期清理中的復原步驟以 `insufficient_privilege` 失敗，因此全部節點一起升級；來源端
輪詢不受影響。

尚未處理：依 5.7 的順序處理訊息、MUC／PubSub 與上傳；角色邊界只在 CI 驗證（本機的資料庫測試以 schema 擁有者執行）；
command URL 與 runtime URL 仍在同一 OS 程序。

S61 在 `src`、`crates` 與 `tools` 新增 839 行、刪除 474 行，新增 `northstar-db-it` 的
`auth/omemo_recovery_capabilities.rs`；migration 共 570 行。最大的生產檔仍是 `northstar-session-postgres` 的
`capacity.rs`（1,391 行）。workspace 測試 4,327 個（ignored 668 個，其中 531 個在 `northstar-db-it`），新增
4 個資料庫測試，其餘名稱保留。Cargo.lock 仍是 485 個套件，migration 到 `0178`，共 177 項。

### 5.58 S62 盤點：資料庫角色分權，訊息第一片（`ad5aa155`）

S62 依 5.7 的順序進入訊息領域，先處理 runtime 仍可寫、且不在熱路徑大量寫入的推播註冊與封存偏好；規則同 5.55。使用者授權
架構負責人選擇方案（第 6 節第 11 點），Codex 額度用盡且 agy 不可用，修改由架構負責人直接實作。WP-883、WP-884 是實作
WP；WP-885 補強門禁；WP-886 記錄階段。

| WP | 內容 |
| --- | --- |
| WP-883 | migration 0179 的 7 個函式：`northstar_push_enable` 以預期世代 `FOR SHARE` 鎖住啟用中的帳號、取帳號的推播 advisory lock，在同一個函式內執行每分鐘 30 次的啟用上限與每帳號 16 個註冊的配額，結果是 `enabled`、`account-unavailable`、`rate-limited` 或 `quota-exceeded`；`_disable_owned` 以預期世代停用、`_disable_for_account` 供服務端以帳號 `KEY SHARE` 停用；`_expire_attempts` 以 1–1024 的預算刪除過期關聯並跳過已鎖的列；`_claim` 在一個陳述式內計數離線訊息與待處理訂閱（兩者共用快照），對每個到期註冊配發 `gen_random_uuid()` 關聯並把下次通知推遲 15 秒；`_mark_unroutable` 與 `_complete` 依同樣的鎖序結算，只有註冊的服務能完成，永久錯誤刪除註冊。所有時間取自 `pg_catalog.now()`，交接檢查也是，session 無法遮蔽推播時鐘。Rust 端刪除 `push/settlement.rs`，改以結果字串對應原本的列舉 |
| WP-884 | migration 0180 的 `northstar_mam_preferences_replace`：拒絕未知的預設政策、超過 500 個 JID、空的／`NULL`／超長的 JID、巢狀陣列與重複的 JID，以名稱與世代 `FOR SHARE` 鎖住啟用中的帳號後，在一個陳述式內取代預設政策與兩份清單。原本的 adapter 直接對 `users` 取 `FOR SHARE`，runtime 沒有 `users` 的 `UPDATE`，在 reconciled grants 下每次偏好變更都以 SQLSTATE 42501 失敗；函式以 migration 擁有者取得同一把鎖，帳號變更仍會等待已准入的取代 |
| WP-885 | `check-runtime-row-locks.py` 把格式字串的 `{NAME}` 換成同模組（或同 crate 唯一）的 `const NAME: &str`，把同一個 `concat!` 的字面值合併成一個陳述式；仍無法歸屬關聯、或指向 manifest 未列的關聯的鎖一律失敗且不能豁免。abuse 金鑰部署的讀取改為格式化具名常數；自我測試改用固定的合成 manifest |
| WP-886 | 記錄盤點；已知問題 `ARCH-DB-ROLE` 的進度；目標架構、執行計劃與路線圖的狀態；記錄階段 |

盤點（訊息領域）：

- `push_subscriptions`、`push_delivery_attempts`：原本 runtime 有全部 DML；交接檢查與測試清單仍直接讀取，因此只保留
  `SELECT`；`push_enable_rate_limits` 只由函式讀寫，runtime 沒有權限（WP-883）。
- `mam_preferences`、`mam_preference_jids`：封存准入與偏好查詢仍直接讀取，只保留 `SELECT`（WP-884）。
- 門禁的缺口：`format!("{CONST} FOR SHARE")` 與 `concat!` 拆開的鎖子句原本逐一字面值掃描、解析不到關聯而被放過；
  `lock_mam_account` 就是這樣在 runtime 鎖住 `users`（WP-885 起失敗）。
- 訊息領域其餘的可變表（離線佇列、個人封存、遞送准入與 SM 恢復佇列）位於熱路徑，留待下一片。

讀寫規則（補充 5.57）：

- 計數與快照必須在同一個陳述式內取得；PL/pgSQL 的每個陳述式各取一次快照。
- 函式以固定的 `search_path` 讀取 `pg_catalog.now()`；runtime 端與時間相關的讀取也明確寫 `pg_catalog.now()`。
- 鎖子句與其 `FROM` 必須能被門禁靜態歸屬：同一個字面值、同一個 `concat!`，或格式化具名常數。

部署：migration 0179、0180 只新增函式，grant reconciliation 收回 runtime 的表權限；舊節點直接讀寫這些表，在 grant
reconciliation 後推播註冊、推播結算與封存偏好變更以 `insufficient_privilege` 失敗，因此全部節點一起升級。

尚未處理：依 5.7 的順序處理訊息領域其餘的表、MUC／PubSub 與上傳；角色邊界只在 CI 驗證（本機的資料庫測試以 schema
擁有者執行）；command URL 與 runtime URL 仍在同一 OS 程序。

S62 在 `src`、`crates` 與 `tools` 新增 937 行、刪除 427 行，新增 `northstar-db-it` 的
`message/push_capabilities.rs` 與 `archive/mam_preference_capabilities.rs`，刪除 `push/settlement.rs`；migration 共
546 行。最大的生產檔仍是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行）。workspace 測試 4,333 個
（ignored 674 個，其中 537 個在 `northstar-db-it`），新增 6 個資料庫測試，其餘名稱保留。Cargo.lock 仍是 485
個套件，migration 到 `0180`，共 179 項。

### 5.59 S63 盤點：資料庫角色分權，訊息第二片（`c32dcb5d`）

S63 依 5.7 的順序處理訊息領域熱路徑上的遞送所有權：離線重播租約、XEP-0198 恢復佇列與 BOSH 回應圍欄。這三張表只記錄
誰擁有一則遞送，寫入已集中在 session adapter 與 workflows store，移到 typed capability 不改變熱路徑的交易形狀。離線
佇列、個人封存與遞送准入的表帶有 invoker 權限的刪除觸發器，個人撤回與管理服務訊息也寫入這些表，必須先處理觸發器，
留到 S64；規則同 5.55。使用者授權架構負責人選擇方案（第 6 節第 11 點），Codex 額度用盡且 agy 不可用，修改由架構負責人
直接實作。WP-887–889 是實作 WP；WP-890 記錄階段。

| WP | 內容 |
| --- | --- |
| WP-887 | migration 0181 的 3 個函式：`northstar_offline_replay_lease_acquire` 只在資源租約依資料庫時鐘過期後接手，否則回報資料庫自己的到期時間與等待毫秒；`_renew` 只延長未過期的確切擁有者；`_release` 只刪除確切擁有者；租約限 75–300 秒、資源 1–1023 位元組。runtime 失去 `offline_replay_leases` 的全部權限，adapter 每個操作只呼叫一次函式，取代原本的插入、衝突讀取與重試迴圈 |
| WP-888 | migration 0182 的 2 個函式：`northstar_sm_queue_append_suspended` 經 `northstar_sm_lock_suspended` 鎖住暫停且未過期的 session，每個 volatile 來源只保留一個 stanza（同來源同內容的重試冪等，內容不同則拒絕），在呼叫端的上限與 16,384 個、64 MiB 的硬上限內追加，並經 `northstar_sm_advance_suspended` 推進 outbound 計數；`_replace` 接受 6 個等長陣列，拒絕巢狀或不等長的陣列、格式錯誤的來源與超過上限的佇列，只有目前擁有 session 的連線能整段取代。workflows store 對每次取代傳入擁有的連線，不再逐列鎖住佇列 |
| WP-889 | migration 0183 的 6 個函式，都先鎖離線訊息再鎖圍欄：`northstar_bosh_fence_bind` 只消費確切的重播 claim，拒絕 XEP-0198 佇列擁有的訊息與其他 session 或 RID 的有效圍欄，同一回應則續期，滿 5 分鐘回報 `aged`；`_lock_session` 依訊息排序鎖住並列出 session 的圍欄；`_renew` 只延長有效且未滿 5 分鐘的圍欄；`_acknowledge` 只為擁有的 session、不早於圍欄的 RID 與有效的圍欄消費訊息；`_release` 刪除 session 的圍欄；`_expire` 一次最多交還帳號的 256 個過期圍欄，跳過已鎖的訊息。session adapter 與離線重播的 claim 改呼叫函式 |
| WP-890 | 記錄盤點；已知問題 `ARCH-DB-ROLE` 的進度；目標架構、執行計劃與路線圖的狀態；記錄階段 |

盤點（訊息領域的遞送所有權）：

- `offline_replay_leases`：只由重播租約使用，runtime 沒有權限（WP-887）。
- `sm_resume_stanzas`：恢復、遞送檢查與 MIX 收件只讀取，保留 `SELECT`；每個寫入者都已經由 authority 函式持有 session
  列鎖，佇列列不再逐列加鎖（WP-888）。
- `bosh_delivery_fences`：每個 session 512 則與兩個未確認回應的上限、以及所有權檢查仍由伺服器程序讀取，保留
  `SELECT`；runtime 不能寫入也不能鎖住圍欄（WP-889）。
- 仍由 runtime 寫入：`mix_bosh_delivery_fences` 與 runtime 仍寫入的 `mix_delivery_recipients` 共用交易；
  `offline_messages`、`message_archive`、`offline_message_admissions`（含容量表）與 `personal_message_admissions` 帶有
  invoker 權限的刪除觸發器；`personal_retraction_*` 與 `admin_service_message_deliveries`。migration 0114 的
  `northstar_sm_lock_suspended`、`northstar_sm_advance_suspended` 已沒有 runtime 呼叫端，runtime 仍有 `EXECUTE`。

讀寫規則（補充 5.58）：

- 同一列的多個時間欄位取自同一個時間點（一個變數），表的 CHECK 才精確成立；`clock_timestamp()` 每次呼叫都不同。
- 多參數的 `unnest(a, b, …)` 不能加 schema；definer 內以 `ROWS FROM (pg_catalog.unnest(a), …) WITH ORDINALITY` 展開。
- authority 函式已持有的列鎖可以序列化從屬表的寫入者，從屬列不必逐列加鎖；函式仍以擁有者條件重新檢查。

部署：migration 0181–0183 只新增函式，grant reconciliation 收回 runtime 的表權限；舊節點直接寫入這些表，在 grant
reconciliation 後離線重播、串流管理的啟用與暫停恢復，以及 BOSH 的離線訊息遞送以 `insufficient_privilege` 失敗，因此
全部節點一起升級。

尚未處理：S64 處理離線佇列、個人封存、遞送准入（含容量）、個人撤回與管理服務訊息，先把 invoker 觸發器改為 definer，
收回 0114 未使用的 runtime `EXECUTE`，並把 MIX 回應圍欄與 MIX 收件表一起移入；之後依 5.7 的順序處理 MUC／PubSub 與
上傳；角色邊界只在 CI 驗證（本機的資料庫測試以 schema 擁有者執行）；command URL 與 runtime URL 仍在同一 OS 程序。

S63 在 `src`、`crates` 與 `tools` 新增 1,207 行、刪除 345 行，新增 `northstar-db-it` 的
`session/replay_lease_capabilities.rs`、`session/sm_queue_capabilities.rs` 與 `session/bosh_fence_capabilities.rs`；
migration 共 620 行。最大的生產檔仍是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行）。workspace 測試 4,340 個
（ignored 681 個，其中 544 個在 `northstar-db-it`），新增 7 個資料庫測試，其餘名稱保留。Cargo.lock
仍是 485 個套件，migration 到 `0183`，共 182 項。

### 5.60 S64 盤點：資料庫角色分權，訊息第三片（`45030175`）

S64 依 5.7 的順序處理訊息領域的身分准入：離線訊息與個人訊息的身分准入帳本，以及管理服務訊息的遞送紀錄。准入帳本由五個
invoker 權限的觸發器維護，刪除離線訊息、封存訊息或聯邦 outbox 列時釋放或分離准入；runtime 失去帳本的寫入權後，這些
觸發器會以刪除者的權限失敗，所以先把觸發器改為私有 definer。S63 的 CI 量到續期後的離線重播租約多出一微秒，同一階段修正。
離線佇列與個人封存本身、個人撤回與 MIX 回應圍欄留到 S65；規則同 5.55。使用者授權架構負責人選擇方案（第 6 節第 11 點），
Codex 額度用盡且 agy 不可用，修改由架構負責人直接實作。WP-891–895 是實作 WP；WP-896 記錄階段。

| WP | 內容 |
| --- | --- |
| WP-891 | migration 0184 把 5 個准入帳本觸發器函式（離線准入的容量釋放與離線訊息分離，個人准入的封存、遞送與聯邦 outbox 分離）改為 schema 擁有者的私有 `SECURITY DEFINER`，pin search path，沒有任何登入的 `EXECUTE`；啟動驗證要求它們維持私有 |
| WP-892 | migration 0185 的 3 個函式：`northstar_offline_admission_lock` 先移除該身分已過期且不再指向離線訊息的准入，再回傳鎖住的有效准入；`_reserve` 只為確實排給該收件者的離線訊息准入身分，每個收件者最多 4,096 個、每個容量分片最多 32,768 個，有效期為保留天數加一天；`_expire` 一次最多移除 1,000 個過期且已分離的准入。runtime 對 `offline_message_admissions` 只保留 `SELECT`，對容量表沒有權限 |
| WP-893 | migration 0186 取代 0181 的 `northstar_offline_replay_lease_renew` 本體，續期時間、新到期時間與存活檢查取自同一次時鐘讀取，修正 S63 CI 把 300 秒的續期量成 300.000001 秒 |
| WP-894 | migration 0187 的 4 個函式：`northstar_personal_admission_claim` 只准入帶有 keyed 認證碼與至少一個持久投影的身分，衝突時回傳鎖住的原列，由伺服器逐欄比對是否為重播；`_upgrade_legacy` 只在提出確切的舊摘要時換成 keyed 證據；`_release_account` 只在帳號已為自助刪除靜止、或同一交易內有效的管理員 delete-user claim 已為此帳號發出清理時，移除該 bare JID 的准入；`_expire` 一次最多移除 10,000 個沒有投影且遞送結束超過 720 小時的准入。封存 repository、帳號刪除與保留期改呼叫函式，runtime 只保留 `SELECT` |
| WP-895 | migration 0188 的 2 個函式：`northstar_admin_service_messages_claim` 只為啟用且認證世代相符的帳號租用歡迎訊息（每個帳號一次）與每日訊息（每個版本每天一次），租約 30 秒，並清除最多 1,000 筆結束超過 90 天的每日訊息紀錄；`_complete` 只在確切的租約下標記完成。runtime 對 `admin_service_message_deliveries` 只保留 `SELECT` |
| WP-896 | 記錄盤點；已知問題 `ARCH-DB-ROLE` 的進度；目標架構、執行計劃與路線圖的狀態；記錄階段 |

盤點（訊息領域的身分准入）：

- `offline_message_admissions`：防濫用金鑰輪替的圍欄讀取，保留 `SELECT`；`offline_message_admission_capacity`：runtime
  沒有權限（WP-892）。
- `personal_message_admissions`：撤回目標查詢、金鑰輪替圍欄與離線重播授權讀取，保留 `SELECT`（WP-894）。
- `admin_service_message_deliveries`：排入前確認租約仍有效，保留 `SELECT`（WP-895）。
- 准入帳本的 5 個觸發器函式：私有 definer，沒有登入能直接呼叫（WP-891）。
- 仍由 runtime 寫入：`offline_messages`、`message_archive` 與 `personal_retraction_*`；`mix_bosh_delivery_fences` 與
  `mix_delivery_recipients`。migration 0114 的 `northstar_sm_lock_suspended`、`northstar_sm_advance_suspended` 已沒有
  runtime 呼叫端，runtime 仍有 `EXECUTE`；收回需要新的 catalog health 版本。

讀寫規則（補充 5.59）：

- 維護 runtime 不能寫入之帳本的觸發器函式必須是私有 definer（沒有 `EXECUTE`），否則觸發器以刪除者的權限執行而失敗。
- `RETURNS TABLE` 的輸出欄名不能與表的欄名相同（plpgsql 會產生歧義），Rust 端以別名還原；`RETURN QUERY` 要求型別
  完全相符，`VARCHAR` 欄位要轉成 `TEXT`。
- 要與 Rust `Duration::days` 一致的間隔寫成小時（例如 `INTERVAL '720 hours'`），不受 session 時區的日光節約影響。
- 呼叫端提供的截止時間只能縮小保留範圍：函式取呼叫端與資料庫下限中較早的時間。
- 釋放帳號資料的函式綁定刪除授權：自助刪除要求帳號已靜止，管理員刪除要求有效的 claim 與同一交易內已發出的清理效果。

部署：migration 0184、0186 不改權限，不需協調重啟；0185、0187、0188 只新增函式，grant reconciliation 收回 runtime
的表權限。舊節點直接寫入這些表，在 grant reconciliation 後無法排入或接受帶身分的訊息、無法刪除帳號、無法清除遞送
紀錄（`insufficient_privilege`），也停止遞送服務訊息，因此全部節點一起升級。

尚未處理：S65 處理離線佇列與個人封存本身與個人撤回，收回 0114 未使用的 runtime `EXECUTE`，並把 MIX 回應圍欄與 MIX
收件表一起移入；之後依 5.7 的順序處理 MUC／PubSub 與上傳；角色邊界只在 CI 驗證（本機的資料庫測試以 schema 擁有者
執行）；command URL 與 runtime URL 仍在同一 OS 程序。

S64 在 `src`、`crates` 與 `tools` 新增 1,668 行、刪除 384 行，新增 `northstar-db-it` 的
`message/offline_admission_capabilities.rs`、`message/personal_admission_capabilities.rs` 與
`operations/service_message_capabilities.rs`；migration 共 813 行。最大的生產檔仍是 `northstar-session-postgres` 的
`capacity.rs`（1,391 行）。workspace 測試 4,351 個（ignored 692 個，其中 555 個在 `northstar-db-it`），新增 11 個
資料庫測試，其餘名稱保留。Cargo.lock 仍是 485 個套件，migration 到 `0188`，共 187 項。

### 5.61 S65 盤點：資料庫角色分權，訊息第四片（`ac9c79d2`）

S65 依 5.7 的順序完成訊息領域：個人撤回的重播證據、MIX 遞送收件與其 BOSH 回應圍欄、離線佇列與個人封存本身。S64 已把
准入帳本的觸發器改為私有 definer，這些表的刪除不再需要 runtime 擁有帳本的寫入權。MIX 收件表與 MIX 回應圍欄一起移，
因為每個圍欄寫入者都在同一交易內鎖住並改寫確切的收件租約。同一階段收回 migration 0114 已無呼叫端的 runtime
`EXECUTE`，並補回 runtime 失去表寫入權後無法再取得的整表鎖。規則同 5.55。使用者授權由 Claude（雲端工作階段）實作，
直接推送 dev，沒有 WP 標記；WP-897–903 是事後歸屬的實作 WP，WP-904 記錄階段（S65、S66 一起記錄）。

| WP | 內容 |
| --- | --- |
| WP-897 | migration 0194 的 8 個函式（`eeafbfd`）：`northstar_personal_retraction_intent_record` 要求 keyed 語義與擁有者證據，只有要求本地遞送時才要求 keyed C2S 證據，並保留表預設的 30 天重播期；`_intent_lock` 與 `_projections_lock` 是確切重播比對的加鎖讀取；`_intent_upgrade_legacy` 只取代完整的舊摘要形狀；`_projections_record` 為一個 intent 寫入一次投影計畫（最多兩個擁有者），C2S 遞送與 S2S 投影各只綁定一次且只在 intent 要求時；`_intents_expire` 一次最多移除 10,000 個重播期已過、沒有遞送或 outbox 列仍擁有的 intent。runtime 對 `personal_retraction_intents`、`personal_retraction_action_projections` 只保留 `SELECT` |
| WP-898 | migration 0196 的 18 個函式（`ec2f5ba`）：收件列只能以收件者排序權威最新配發的序號建立；租約只由持有確切 token 的呼叫端變更、最長 300 秒，輪替一定換新 token；重試只把已存的嘗試次數加一、低於終止上限 20 並有界退避，延後最多 30 秒；BOSH 圍欄只為租約有效的收件建立、保留第一個回應綁定，只由擁有的 session 與 token 或過期後移除。每個函式就是原本的一個陳述式，收件列仍先於圍欄加鎖。runtime 對 `mix_delivery_recipients`、`mix_bosh_delivery_fences` 只保留 `SELECT` |
| WP-899 | migration 0197 的 19 個函式（`41e1625`）：儲存、收件者過期、live 預留、claim 分頁（每頁最多 256 列）、claim 續期與釋放、4 個加鎖讀取、確認、完成、設定 claim、移除已 claim 的列、撤回、管理員清空與兩個保留期清理。claim 最長 300 秒，只在確切的擁有者與 claim 下移動；撤回與過期不移除 live claim、XEP-0198 佇列、BOSH 圍欄或有效 legal hold 仍擁有的列；批次有界並跳過其他 worker 持有的列，錯誤參數以 `22023` 拒絕。runtime 對 `offline_messages` 只保留 `SELECT`；PIE 匯入與 RFC 7622 身分遷移仍以 migrator 寫入 |
| WP-900 | migration 0198 的 12 個函式（`8d329c2`）：儲存個人訊息與 MIX 來源副本（每個來源身分最多一次）、撤回顯示的取代（只取代沒有顯示覆蓋層、未被持有且仍是呼叫端讀到之 stanza 的原文）、legal hold 與舉報證據的加鎖讀取（舉報證據限 1–20 項，先驗證再加鎖）、MAM 證明、撤回的加鎖讀取與保留期清理（不移除有效 legal hold 擁有的列）。runtime 對 `message_archive` 只保留 `SELECT`；同一提交修正 `check-migration-versions.sh` 裡 0196、0197 的檢查被放進 0195 迴圈而從未執行 |
| WP-901 | migration 0199（`1e88f2e`）以私有 definer 重新發佈 0157 的 session capability catalog：`northstar_sm_lock_suspended`、`northstar_sm_advance_suspended`、`northstar_sm_expire_before_generation` 只由 0182 的恢復佇列與 0178 的 OMEMO 復原以 migrator 呼叫，grant reconciliation 不再授予 runtime `EXECUTE`，殘留的 grant 讓啟動健康檢查失敗；catalog 的其餘位元組不變，由 `check-migration-versions.sh` 檢查 |
| WP-902 | migration 0200 的 6 個函式（`ac9c79d`）：PostgreSQL 的 `LOCK TABLE ... ROW EXCLUSIVE` 需要寫入權，`SHARE` 以上需要 `UPDATE`、`DELETE` 或 `TRUNCATE`，0197、0198 之後 legal hold 建立、持有紀錄匯出、撤回圍欄、管理員清空離線佇列與封存顯示變更在 reconciled grants 下以 `42501` 失敗（稽核匯出對 `audit_log` 的 `SHARE` 更早就失敗）。每個函式只取一張表的一種鎖，鎖屬於呼叫端的交易，呼叫端維持原本的鎖順序 |
| WP-903 | 門禁：grant reconciliation、角色稽核的 command 集合與啟動角色認證改從 canonical manifest 讀取 runtime、storage 與 command 分區，刪除約 1,100 行手寫副本（`c281daf`、`6d7993c`）；角色邊界 CI 修正三個探測（離線訊息 fixture 缺 `encrypted` 欄、同一陳述式的快照看不到函式的刪除、fixture 帳號殘留讓 bootstrap admin 探測拒絕，`55b9062`）；維護就緒 fixture 改為收回清理函式的 `EXECUTE`（`5e23652`）；新的資料庫回歸測試登記到 CI suite（`6d91ab2`） |
| WP-904 | 記錄 S65、S66 的盤點；路線圖的現況、已完成任務、待辦總表與 G 的狀態；記錄階段 |

盤點（訊息領域）：

- `personal_retraction_intents`、`personal_retraction_action_projections`：重播比對、離線重播授權與防濫用圍欄讀取，
  保留 `SELECT`（WP-897）。
- `mix_delivery_recipients`、`mix_bosh_delivery_fences`：佇列、傳輸所有權與投影讀取，保留 `SELECT`（WP-898）。
- `offline_messages`：配額、重播探測與投影讀取，保留 `SELECT`（WP-899）。
- `message_archive`：MAM 查詢、配額與投影讀取，保留 `SELECT`（WP-900）。
- migration 0114 的 3 個暫停 session 輔助函式：私有 definer，runtime 沒有 `EXECUTE`（WP-901）。
- 訊息領域的可變表都只經 typed capability 寫入與加鎖。

讀寫規則（補充 5.60）：

- 收回表的寫入權也收回 `ROW EXCLUSIVE` 以上的整表鎖；需要整表鎖的呼叫端改呼叫只取那一個鎖的 definer 函式。
- 驗證 volatile 函式的效果要另起一個陳述式，同一陳述式的快照早於函式造成的變更。
- 角色邊界 CI 建立的 fixture 帳號要在 bootstrap admin 探測前刪除（該探測要求 `users` 為空）。
- workload 的 `EXECUTE` 集合只從 canonical manifest 讀取，不再手寫副本。

部署：0194、0196–0198、0200 只新增函式，grant reconciliation 收回 runtime 的表權限；0199 只改 catalog。舊節點直接寫入
這些表，在 grant reconciliation 後無法撤回、遞送 MIX、排入或重播離線訊息、封存個人訊息（`insufficient_privilege`），
因此全部節點一起升級。

尚未處理：架構負責人審查 0194–0200 後指出三處仍等於直接 DML：保留期清理採用呼叫端的 cutoff（傳 `infinity` 可刪光未被
持有的列）、`northstar_offline_messages_clear()` 與 0200 的三個 `*_lock_table_share()` 沒有管理員權威檢查、runtime 仍能直接
插入 `personal_archive_display_changes`；下一階段以一個往前修的 migration 收緊。之後依 5.7 的順序處理 MUC、PubSub／PEP、
其餘 MIX 表、名冊／presence／隱私。

S65 在 `src`、`crates` 與 `tools` 新增 1,879 行、刪除 1,603 行（`c281daf` 刪除約 1,100 行手寫的權限副本），新增
`northstar-db-it` 的 `room/mix_delivery_capabilities.rs`、`message/offline_message_capabilities.rs` 與
`message/personal_archive_capabilities.rs`；migration 共 2,712 行。

### 5.62 S66 盤點：審計修正（`c08e7eb3`）

S66 記錄 2026-12-11 到 12-14 使用者委託的全面審計中，S65 以外推送到 dev 的修正：資源配額與公平性、認證、協定正確性、
資料庫的索引與熱路徑、營運、刪除沒有生產呼叫者的程式與 Stage 4 工具，以及 CI 與測試門禁。每項修正各自帶回歸測試並在
CI 全綠後才推下一項；migration 0189–0193、0195 屬於這一階段，0190–0192 只新增或刪除索引。使用者授權由 Claude（雲端
工作階段）實作並直接推送 dev，沒有 WP 標記；WP-905–911 是事後歸屬的 WP。

| WP | 內容 |
| --- | --- |
| WP-905 | 資源配額與公平性：上傳、OMEMO 輪詢、認證與其餘的每 IP 限額改以用戶端網段計算（`c143acf`、`382605e`）；管理 REST 的 body 池獨立並以網段計算（`b26acd4`）；每個收件者的待處理訂閱請求設上限，滿時從最重的網域淘汰（`5454316`、`dcbe753`）；名冊預設上限 1,000 個聯絡人（`5bfed09`）；S2S outbox 依網域限制位元組與反射錯誤的大小，並保留一半給本地寄件者（`12c8085`、`f9deaca`）；每個遠端網域各自的重播與恢復份額（`ab3279c`）；MIX IQ relay 的每請求者、每網域與每遠端伺服器預算，S2S 恢復依註冊名稱、OMEMO 輪詢依 IPv6 /48 與 /32 設限（`8c1c48f`、`5ae3b60`）；PubSub 項目序列化大小上限（`108a453`）；MAM 分頁筆數上限，已知時略過索引計數（`0719892`、`2159f8c`） |
| WP-906 | 認證：FAST 拒絕與帳號是否存在無關、資料庫往返次數相同，要求 replay count，要求密碼的拒絕不計入限額（`ac3f288`、`824d312`、`a8c27d9`、`ccd0856`）；SASL2 的每個失敗都以 SASL2 命名空間回答（`107d979`）；密碼以 PRECIS OpaqueString 準備，舊帳號的 PLAIN 登入不再每次改寫 SCRAM（`b9b3d2d`、`6ad96b1`） |
| WP-907 | 協定正確性：MUC 暱稱以 PRECIS Nickname 比較，並以 RFC 8266 比較鍵建立唯一性（`e6917c2`；migration 0195 為 `muc_affiliations`、`muc_external_affiliations`、`cluster_muc_occupancies` 加 SHA-256 比較鍵，`4db1e57`）；接受沒有 `to` 的 XEP-0461 回覆（`84289b6`）；附件無效時保留 OMEMO 訊息本文（`d1b048c`）；改為白名單存取模型時結束並通知失去存取的訂閱（`b4cf9be`、`6d038e2`）；房間與 MIX 的 MAM 封鎖清單只在看得到真實 JID 時套用並限制計數，關閉 MIX 封存的封鎖清單 oracle（`4b65e28`、`e64dc6b`）；實體參照以線性時間掃描（`c1a1a4e`）；用戶端離開後停止讀取下載（`9da5471`）；刪除遞送 claim 已過期的撤回離線副本（`4ec6a3d`）；格式錯誤的 MIX 請求與聯邦 MIX relay 請求回答 `bad-request`，不再讓串流失敗（`5185cc8`、`a74493c`）；稽核匯出的接續支援次微秒的過濾條件（`32a4e4e`） |
| WP-908 | 資料庫索引與熱路徑：服務訊息的 claim 經部分索引清除舊遞送紀錄（migration 0189，`8c26925`）；為缺少參照端索引的外鍵加索引（migration 0190，`9160d6a`）；刪除重複其他訊息表索引的 6 個索引（migration 0191，`d19a206`）；為 PEP 配額計數的 bare 訂閱者 JID 加索引（migration 0192，`248fc7c`）；S2S outbox 用量改由觸發器維護的計數器，不再在全域鎖下掃描 outbox（migration 0193，`94492d5`）；封存列在取得鎖之後與寫入時才蓋時間戳（`0124d3d`、`c22973c`）；遞送完成時喚醒 S2S outbox dispatcher（`90a5a9c`） |
| WP-909 | 營運：XEP-0133 的重新啟動與關閉走優雅關閉路徑並以不同結束碼區分，console 擁有者對應重新啟動的結束碼，內建 Compose 改用 `restart: on-failure`（`4869925`、`bb30ac0`、`a363ede`）；行程被搶佔的時間不再算進 worker 的靜默看門狗，修正壓力測試中 critical worker 被誤判為卡住而結束行程（`84f8f53`） |
| WP-910 | 刪除沒有生產呼叫者的程式：未使用的 XEP-0198 狀態機與佇列（`180357e`）、web surface 計劃中未讀取的靜態資產目錄（`46d7f42`）、listener 中永遠無法到達的可執行 MUC 控制處理器（`2473641`）、寫死的記憶體 MUC 權威模式（`03b21c3`，刪除約 5,000 行）、沒有呼叫者的 MUC port 方法與服務路徑（`3298714`、`5f7cdfb`）；退役 Stage 4 的已存設定檔與受控准入工具（約 64,000 行，標籤 `archive/stage4-evidence-2026-12-12` 保留原狀，`b74904f`、`616105b`）；用戶端訊息遞送與聯邦 MUC 的 IQ、群聊、邀請與 presence 處理器拆成階段（`ead8162`、`a4064bc`） |
| WP-911 | CI 與測試：沒有 suite 腳本執行的 ignored 測試讓 CI 失敗（`3477478`），新測試登記到所屬 suite 與房間實驗清單（`b654940`、`8d31894`、`ad8dc1d`、`8b6ee0d`）；serde 升到 1.0.230 取代被撤回的 1.0.229，外部依賴版本取自 workspace，fuzz workspace 保留自己的版本（`a5c3ce2`、`08813d5`、`5d9453e`）；文件不再手寫 migration 數量（`4405c59`），記錄 0189、0190（`f80a994`、`b52d85d`）；聯邦壓力測試標註第一個失敗的 worker、最先列出結束的 fixture 行程並記錄 critical worker 的監督警告（`981d9fa`、`35c9cff`、`6510080`、`c08e7eb`），XEP-0487 fixture 無法啟動時列出占用 443 埠的 listener（`558aa97`） |

S66 在 `src`、`crates` 與 `tools` 新增 11,530 行、刪除 16,225 行（全部檔案刪除 76,998 行，主要是 Stage 4 工具）；
migration 共 444 行。最大的生產檔仍是 `northstar-session-postgres` 的 `capacity.rs`（1,391 行）。workspace 測試 4,400 個
（ignored 718 個，其中 579 個在 `northstar-db-it`）。Cargo.lock 仍是 485 個套件，migration 到 `0200`。

### 5.63 S67 盤點：訊息能力收緊（migration 0201）

S67 依架構負責人的指示，以一個往前修的 migration 收緊 S65 留下的三處寬鬆能力，不改已推送的 migration 0197、0198 與 0200。
使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-912 | migration 0201：個人封存與離線佇列的 4 個保存函式把呼叫者的截止時間夾在資料庫時鐘前一天、把政策時鐘夾在資料庫時鐘，無限大或未來的截止時間不再刪除一天內的列；`northstar_offline_message_expire_recipient` 只接受 0–36500 天的預設值，原本負值會把截止時間推到未來而清空收件者的佇列。`northstar_offline_messages_clear` 與 3 個 `SHARE` 屏障改為接受行為者，在函式內確認是啟用中的管理員，否則回 `FALSE` 且不加鎖、不刪除；舊的無參數簽章 DROP，3 個 `ROW EXCLUSIVE` 屏障不變。`northstar_personal_archive_apply_display` 取代 `lock_original` 與 `replace_display`：鎖住原始列後在新的陳述式重新檢查 stanza、既有覆蓋層與法律保全，保全中寫入覆蓋層（`overlay`），否則改寫 stanza（`replaced`），不符回 `missing`，無效輸入回 NULL；runtime 對 `personal_archive_display_changes` 只保留 `SELECT`，MUC 覆蓋層隨 MUC 切片處理。Rust 呼叫端改傳管理員 ID，非管理員清空離線佇列回 403。角色 CI 驗證無限大截止時間不刪除一小時前的列、非管理員回 `FALSE` 且沒有鎖、runtime 直接插入覆蓋層得 `insufficient_privilege`；db-it 新增 3 個測試並登記到 repository conformance suite，保存測試改以管理員清空 |

### 5.64 S68 盤點：MUC 第一片（migration 0202）

S68 依架構負責人的順序做 G 的 MUC 第一片：8 張表、一個 migration。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-913 | migration 0202：`muc_rooms`、`muc_affiliations`、`muc_external_affiliations`、`muc_messages`、`muc_origin_admissions`、`muc_retention_policies`、`muc_archive_display_changes` 與 `api_muc_destroy_intents` 的寫入與加鎖讀取改經 40 個 capability，其中 `northstar_muc_origin_digest` 是私有輔助函式，其餘 39 個只授予 runtime；runtime 對 8 張表只保留 `SELECT`。房間保留同一個陳述式寫入房間與唯一的擁有者列，同名的存活房間回 `FALSE`，聯邦建立者的設定租約必須屬於同一個 bare JID；affiliation 的設定、移除、暱稱登記與邀請只接受一種主體，outcast 不能登記暱稱；MUC 封存的兩個保存函式比照 0201 把截止時間夾在資料庫時鐘；MUC 封存的 `SHARE` 屏障只對啟用中的管理員生效，保存政策只接受啟用中的管理員或房間擁有者，擁有者只能縮短；API 銷毀意圖只能為同一交易中 pending 的 `admin.muc_destroy` 操作與存活房間寫入；撤回與管理員刪訊改由 `northstar_muc_archive_apply_retraction` 鎖住原始列後在新的陳述式決定改寫或寫入覆蓋層。叢集的管理員批次仍保留 outcast 的保留暱稱（`OutcastNick::Keep`），單節點路徑清除。角色 CI 驗證 40 個函式的 ACL、8 張表的直接寫入、列鎖與 `ROW EXCLUSIVE` 表鎖都得 `insufficient_privilege`，並在 `BEGIN … ROLLBACK` 內走過房間、affiliation、封存、屏障、保存政策、銷毀意圖與銷毀；db-it 新增 6 個測試並登記到 repository conformance suite；`check-runtime-row-locks.py` 登記身分遷移的豁免 |

### 5.65 S69 盤點：叢集 MUC 第二片之一（migration 0203）

S69 依架構負責人的順序做 G 的叢集 MUC 第二片。`cluster_muc_*` 拆成兩個 migration：0203 是操作日誌與 outbox 一族的 7 張表，0204 是 `cluster_muc_occupancies`。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-914 | migration 0203：`cluster_muc_operations`、`cluster_muc_event_outbox`、`cluster_muc_event_delivery_items`、`cluster_muc_event_dead_letters`、`cluster_muc_outbox_capacity`、`cluster_muc_room_outbox_capacity` 與 `cluster_muc_dead_letter_capacity` 的寫入與加鎖讀取改經 15 個 capability，其中 `northstar_cluster_muc_dead_letter_capacity_lock`、`northstar_cluster_muc_outbox_lock_claim` 與 `northstar_cluster_muc_outbox_move_to_dead_letters` 是私有輔助函式，其餘 12 個只授予 runtime；runtime 對 7 張表只保留 `SELECT`。操作日誌只接受房間目前化身已配置的事件序號，且 event id 必須等於 operation id；outbox 只接受摘要等於 payload 的 SHA-256、分片等於遞送 id 首位元組的低 6 位元、並對得上同一個操作與事件的列；ack、續約、重試、項目保留與完成都要求目前有效的 claim token 與租約，續約與項目也核對收件者的化身、連線與交接版本；移入死信依 outbox 分片、房間、死信分片的順序加鎖；過期移轉與死信清理的批次夾在 1–1000。容量表仍由 0089 的 definer 觸發器維護。角色 CI 驗證 15 個函式的 ACL、7 張表的直接寫入、列鎖與表鎖都得 `insufficient_privilege`，並在 `BEGIN … ROLLBACK` 內走過記錄、入列、claim、續約、項目、重試、ack、死信與清理；db-it 新增 3 個任意 runtime 呼叫端測試並登記到 repository conformance suite，MUC suite 新增叢集管理員批次把有保留暱稱的本地與聯邦成員設為 outcast 後兩張 affiliation 表都清掉暱稱的回歸測試（77d74f2 之前會失敗） |

### 5.66 S70 盤點：叢集 MUC 第二片之二（migration 0204、0205）

S70 完成 G 的叢集 MUC 第二片，MUC 的表全部改經 capability。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-915 | migration 0204：`cluster_muc_occupancies` 的寫入與加鎖讀取改經 21 個 capability，其中 `northstar_cluster_muc_occupancy_durable_affiliation` 是私有輔助函式，其餘 20 個只授予 runtime；runtime 對這張表只保留 `SELECT`。加入房間只接受存活且同化身、同設定版本的房間、小於房間下一個已配置 epoch 的 occupancy epoch、等於本地或聯邦持久 affiliation 的 affiliation（不得是 outcast，members-only 房間不得是 `none`）、房間旗標允許的角色、啟用中的設定（鎖定中的設定只限擁有者）、尚有容量且同一 full JID 沒有存活列；續約、presence 更新、SM 關聯、suspend、resume、rebind、leave 與改暱稱都要求精確的那一列與擁有節點，過期要求租約已過；affiliation 與設定的更新從持久列讀取旗標與 affiliation；整房撤銷要求存活化身的 `destroy` 或 `locked_expiry` 操作紀錄。保留暱稱衝突與本地 bare JID 是否屬於帳號仍在 runtime 檢查（`KNOWN_ISSUES` 的 `ARCH-DB-ROLE`）。Rust 的 22 處寫入與 19 處鎖改經 `cluster_muc/occupancy_authority.rs`。角色 CI 驗證 21 個函式的 ACL、直接寫入、列鎖與表鎖都得 `insufficient_privilege`，並在 `BEGIN … ROLLBACK` 內走過加入、續約、鎖定、affiliation、整房撤銷與角色；db-it 新增 3 個任意 runtime 呼叫端測試並登記到 repository conformance suite |
| WP-916 | migration 0205（審查後往前修）：`northstar_cluster_muc_occupancy_join` 改以 `FOR UPDATE` 鎖住 `muc_rooms` 再計算容量，兩個未經 `northstar_muc_room_lock_authority` 的並行加入不再都能佔到最後一個位置；`northstar_cluster_muc_occupancy_apply_configuration` 比照 `set_affiliation`，把持久 affiliation 為 outcast、或 members-only 房間中沒有 affiliation 的房客改為 `revoked`、角色 `none`，租約與結束時間設為現在。兩個函式以 `CREATE OR REPLACE` 取代並重新 pin。db-it 新增 2 個測試（未提交的加入持有房間鎖時第二個加入等到 `lock_timeout`；設定套用撤銷 outcast 與沒有 affiliation 的房客），修正前都會失敗 |

### 5.67 S71 盤點：PubSub／PEP 第一片（migration 0206、0207）

S71 開始 G 的 PubSub／PEP，分三片：0206 是 PEP 的三張表，0208 是 PubSub 核心 7 張表，0209 是 PubSub 事件 outbox 一族 5 張表；0207 依 0206 的審查往前修。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-917 | migration 0206：`pep_nodes`、`pep_items`、`pep_subscriptions` 的寫入與加鎖讀取改經 16 個 capability，全部只授予 runtime；runtime 對這三張表只保留 `SELECT`。建立、重新設定節點、發布或取代項目與建立、綁定訂閱都要求擁有者帳號存在且未停用；重新設定後的項目只保留新設定允許的數量（不保存項目時全部刪除）；發布只在保存項目的節點寫入，並修剪到節點的項目上限；訂閱只能綁定到 localpart 等於帳號名稱且未停用的本地帳號，且只綁定尚未綁定的列；每個節點最多 10,000 個訂閱；依名冊取消訂閱只刪名冊已不再允許的訂閱。每個帳號的節點配額、儲存配額與節點的存取判斷仍在 runtime 檢查（`KNOWN_ISSUES` 的 `ARCH-DB-ROLE`）。身分遷移與 PIE 匯入維持 migrator 角色的語句。Rust 的 19 處寫入與 20 處鎖改經這些函式（`pep.rs`、`pep_ports.rs`、`pubsub_repository.rs`、`pubsub_outbox.rs`、`profile.rs`、`roster.rs`）。角色 CI 驗證 16 個函式的 ACL，三張表的直接寫入、列鎖與表鎖都得 `insufficient_privilege`，並在 `BEGIN … ROLLBACK` 內走過節點、項目、訂閱與刪除；db-it 新增 3 個任意 runtime 呼叫端測試並登記到 repository conformance suite |
| WP-918 | migration 0207（審查後往前修）：`northstar_pep_subscription_insert` 驗證輸入後、取任何列鎖之前，自己取節點的 audience advisory lock（`hashtextextended('<owner>:<node>', 5)`），兩個未經 runtime 加鎖的並行插入不再都數到 9,999 後一起插入；runtime 的正常路徑已持有同一把鎖（可重入），鎖順序不變；不改成節點的 `FOR UPDATE`，因為發布路徑先持節點 `FOR SHARE` 再取 audience 鎖，升級會造成死結。綁定本地帳號只比對 localpart、不比對網域，記入 `KNOWN_ISSUES` 的 `ARCH-DB-ROLE`。db-it 測試：連線 A 插入未提交時，連線 B 對同節點插入會等到 `lock_timeout`。 |

### 5.68 S72 盤點：反濫用第一片（migration 0208）

S72 把 G 的反濫用與稽核表分片：0208 是檢舉、證據與申訴三張表，之後依序是 actor 狀態與 PoW 挑戰、訊息准入、金鑰部署與 `audit_log`。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev；migration 編號在推送時取下一個連號。

| WP | 內容 |
| --- | --- |
| WP-950 | migration 0208：`abuse_reports`、`abuse_report_evidence`、`abuse_appeals` 的寫入與加鎖讀取改經 11 個 capability，其中 8 個授予 runtime，資格判斷、身分遷移的整表鎖與 JID 改寫 3 個是私有函式；runtime 對這三張表只保留 `SELECT`。建立檢舉要求啟用中的檢舉者，以 `FOR SHARE` 鎖住檢舉者仍看得到（未撤回、未被個人顯示覆蓋層隱藏）的封存列，證據的 SHA-256、來源、client message id 與時間由封存列推導；申訴要求啟用中的原檢舉者、已決定的檢舉且尚無申訴；審核要求啟用中的管理員，依原有的狀態轉移規則並為 `updated`、`not_found`、`invalid_transition` 都寫稽核列；清除保留兩個陳述式；法律保留與保留記錄匯出改用證據的 `SHARE` 屏障、列鎖與 key share capability。解析 stanza、證據與被檢舉 JID 的關聯與 client message id 的比對仍在 runtime。db-it 新增 4 個測試（含清除與申訴互等鎖的測試）。 |
| WP-951 | migration 0218：`abuse_actor_states`、`abuse_pow_challenges`、`abuse_challenge_issue_windows` 的寫入與加鎖讀取改經 9 個 capability，其中 8 個授予 runtime，檢查本交易是否持有 actor 鎖的 `northstar_abuse_actor_state_lock_held` 是私有函式；runtime 對這三張表只保留 `SELECT`。鎖定 actor 狀態依鍵的順序以 advisory try-lock 取得，爭用時拋出 `55P03`，runtime 對應為可重試的忙碌；首次使用的列在插入與列鎖之間被清理刪除時重建並重新上鎖；持久化只寫入本交易持有鎖的列且序號不倒退。發放預留與挑戰插入都在 capability 內取得與 runtime 相同的容量 advisory lock，以 `FOR UPDATE` 鎖住發放視窗後判斷每個視窗與全域 50,000 個挑戰的上限；消費一次刪除並回傳挑戰；三個清理 capability 刪除過期挑戰、過期視窗與過期狀態。0218 也依 0208 審查讓清除候選先以狀態與結案時間過濾、資格判斷改為 `VOLATILE`，兩個清除 capability 只接受 0 或 30–36500 天的保存上限。要求、衰減、懲罰與金鑰輪替、每個 actor 與 IP 的發放上限與清理時間範圍仍在 runtime。db-it 新增 6 個測試（含爭用為可重試忙碌、首次使用的重新上鎖、容量鎖等待與 50,000 個挑戰上限）。 |
| WP-952 | migration 0222：`abuse_message_admissions` 與 `abuse_message_admission_capacity` 的寫入與加鎖讀取改經 7 個 capability，其中 6 個授予 runtime，檢查本交易是否持有准入鍵鎖的 `northstar_abuse_message_admission_lock_held` 是私有函式；runtime 對這兩張表只保留 `SELECT`。開始准入依候選鍵取與 runtime 相同的 advisory lock（鍵的前 8 個位元組），刪除過期候選列並以 `FOR UPDATE` 鎖住其餘列；回收要求同帳號、同 payload 且租約已過期的待處理列，接受要求同 payload 與租約 token，預留要求該鍵沒有列。預留在計數前取每個帳號的 advisory lock，再以 4,096 個上限判斷，並以與 runtime 相同的條件 `UPDATE` 移動分片計數（上限 32,768）；租約 60 秒、待處理 30 分鐘與接受後 6 小時由資料庫設定；清理 capability 分批刪除過期列，刪除 trigger 歸還分片名額。驗證工作量證明、actor 狀態與候選鍵、payload 摘要、租約 token 的選擇仍在 runtime。db-it 新增 5 個測試（含准入鍵鎖等待、每帳號計數的並行序列化與兩個上限）。 |
| WP-953 | migration 0223：`abuse_key_deployments` 與 `abuse_key_deployment_history` 的寫入與加鎖讀取改經 5 個 capability，全部授予 runtime；runtime 對這兩張表只保留 `SELECT`。每個 capability 先取 runtime 原本為整個 reconciliation 取的部署 advisory lock（4741070036074865761）：鎖定 capability 以 `FOR UPDATE` 回傳該網域的列；初始化只在沒有列時寫入，階段與時間由設定的金鑰與資料庫時鐘推導；開始重疊要求前一 epoch 的穩定列且其目前金鑰即新的前一金鑰；封存要求本 epoch 與這組金鑰的重疊列；結束要求退役列、期限已過，且在同一把鎖下前一金鑰在挑戰、訊息准入、離線准入、個人訊息、撤回意圖與 MIX 業務意圖中的有效參照都為 0。歷史 trigger 與刪除防護改以 migrator 身分執行。選擇哪個轉換、回報參照數與傳入最小重疊秒數仍在 runtime。db-it 新增 3 個測試（含部署鎖等待與並行初始化只有一個成功）。 |
| WP-954 | migration 0224：runtime 對 `audit_log` 的 25 處直接 `INSERT` 改經 `northstar_audit_log_append(uuid,text,text,jsonb,uuid,uuid)`，授予 runtime；runtime 對 `audit_log` 只保留 `SELECT`。無效動作名稱（非小寫點分、超過 128 字元）或 details 不是 JSON 物件時回 NULL，否則寫入一列並回 TRUE；id、`created_at`（交易開始時間）與 `ip_address` 由欄位預設值決定。`INSERT` 取與原本相同的 `ROW EXCLUSIVE` 表鎖，與 0201 稽核匯出 `SHARE` 屏障的互相等待不變。Rust 呼叫端以 `northstar_postgres::audit_log_appended` 把 NULL 轉成錯誤，交易不會在缺少稽核列時提交。事件內容仍由 runtime 決定。角色 CI 證明 runtime 不能直接 `INSERT`、`UPDATE`、`DELETE` 或鎖定 `audit_log`；db-it 新增 3 個測試（含與匯出屏障雙向的鎖等待與並行寫入）。 |
### 5.69 S73 盤點：保存政策、legal hold、治理匯出租約、API 冪等與操作日誌、管理執行設定、叢集金鑰與節點實例、部署容量（migration 0209、0210、0213、0216、0227、0229、0232）

S73 與其他領域平行進行 G 的治理、legal hold、保存政策與 API 冪等表，分片進行：0209 是帳號保存政策、legal hold 與六張目標表，之後是治理匯出租約與 legal hold 匯出顯示截止點、API 冪等兩張表、API 操作日誌三張表。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-960 | migration 0209：`user_retention_policies`、`legal_holds`、`legal_hold_personal_archives`、`legal_hold_muc_archives`、`legal_hold_offline_messages`、`legal_hold_report_evidence`、`legal_hold_scopes` 與 `legal_hold_offline_snapshots` 的寫入改經 2 個 capability，只授予 runtime；runtime 對這八張表只保留 `SELECT`。`northstar_user_retention_policy_apply` 以 `FOR KEY SHARE` 依 id 順序鎖住兩個帳號、以 `FOR UPDATE` 鎖住既有政策，只允許本人或管理員修改，非管理員不能延長，回傳舊值供 runtime 的稽核紀錄使用。`northstar_legal_hold_create` 依目標種類取 `SHARE` 屏障，並以 runtime 原本呼叫的屏障、列鎖與 key share capability（含 0208 的 `northstar_abuse_report_evidence_lock_table_share`、`_lock_record` 與 `northstar_abuse_report_key_share`）依相同順序加鎖，以 `FOR SHARE` 重查啟用中的管理員，所有目標一次寫入或全部不寫；同一 request id 回 `conflict`。無效輸入回 `NULL` 或空集合，權限與前置條件失敗回具名結果。天數上下限、hold 文字與目標格式檢查與 `audit_log` 稽核紀錄留在 runtime（capability 會再檢查一次）；標題超過 256 字元現在回無效輸入。角色 CI 檢查精確 ACL、拒絕直接寫入、列鎖與 `LOCK TABLE`，並以 runtime 身分走過兩個 capability；5 個 db-it 測試涵蓋權限、全有或全無、鎖等待與單一贏家。 |
| WP-961 | migration 0210：`governance_export_leases` 與 `legal_hold_export_display_cutoffs` 的寫入與加鎖改經 4 個 capability，只授予 runtime；runtime 對兩張表只保留 `SELECT`。`northstar_audit_export_lease_open` 先取初次匯出的 advisory lock 再呼叫 `northstar_audit_log_lock_table_share`；`northstar_legal_hold_export_lease_open` 只對未釋放的 hold，依原順序呼叫 0201、0202、0208 的 `SHARE` 屏障，連同顯示截止點寫入租約；快照時間、高水位、截止點與到期時間都由資料庫決定。`northstar_governance_export_lease_lock` 以 `FOR UPDATE` 鎖租約、`northstar_governance_export_lease_complete` 完成租約，都只限開啟它的啟用中管理員。游標與篩選條件的比對及 `audit_log` 稽核紀錄留在 runtime；清理仍用 `northstar_purge_governance_export_leases`。依 0209 的審查，0210 以 `CREATE OR REPLACE` 取代 `northstar_user_retention_policy_apply`：讀舊值前先取以帳號為鍵的 advisory lock，修正帳號尚無政策列時 `FOR UPDATE` 鎖不到列、非管理員的較晚提交蓋掉管理員同時設定的值。角色 CI 以 runtime 身分走過四個 capability；4 個 db-it 測試涵蓋權限、開啟租約等待寫入者、完成租約的單一贏家與保存政策的鎖等待。 |
| WP-962 | migration 0213：`api_idempotency_records` 與 `api_idempotency_capacity` 的寫入與加鎖改經 12 個 capability，只授予 runtime；runtime 對兩張表只保留 `SELECT`。`northstar_api_idempotency_admit` 以 `FOR UPDATE SKIP LOCKED` 取容量單列，忙碌時回 `busy` 不等待，清除該範圍與主體的過期紀錄，以 `FOR UPDATE SKIP LOCKED` 鎖該範圍的紀錄（被他人持有時回 `in_progress`），並在同一把容量鎖下計數與插入；每主體 32/128 與全叢集 100000 的上限固定在函式裡。租約接手、回放換鑰、續租、反濫用標記、讓出、放棄、綁定 session 與 actor、完成與有界清除各有一個 capability，准入後的寫入都比對 lease token。keyed hash、回放加密、指紋等的常數時間比較、邀請與登入回放檢查與改密回放查詢留在 runtime。新增 4 個 db-it 測試（含容量鎖、完成競爭的鎖等待與 SKIP LOCKED 不等待） |
| WP-963 | migration 0216：`api_operation_journal`、`api_operation_kinds` 與 `api_operation_targets` 的寫入與加鎖改經 27 個 capability，只授予 runtime；runtime 對三張表只保留 `SELECT`。`northstar_api_operation_enqueue` 只在冪等保留列仍為 started、lease token、request id 與 actor 都相符時插入，授權政策取自種類登記表；`northstar_api_operation_claim` 與 `northstar_api_operation_target_claim` 以 `FOR UPDATE SKIP LOCKED` 選一列並在資料庫裡產生 lease token，只有一個贏家且不等待，租期限制在 5 到 300 秒；續租、不可回頭點、成功、失敗、重試、取消與對應的目標版本都在鎖住的列上比對 worker 與 lease token；過期與撤權以 `FOR UPDATE SKIP LOCKED` 選列並在鎖下重查，撤權以 `FOR SHARE` 重讀 actor；人工對帳先 `FOR UPDATE` 鎖操作、以 `FOR SHARE` 確認啟用中的管理員，只有一個贏家。各種操作的 payload 結構、目標識別鍵、憑證掃描、證據備註檢查、重試退避、批次大小與稽核紀錄仍在 runtime。只在 migrator 連線池執行的 `session_identity.rs` 保留對 `api_operation_journal` 的 `ACCESS EXCLUSIVE` 鎖，`scripts/check-runtime-row-locks.py` 只為該模組記一個精確計數。角色 CI 檢查 27 個 pinned definer、三張表只讀，拒絕直接寫入、列鎖與 LOCK TABLE；4 個 db-it 測試涵蓋無效輸入與 token 圍欄、並行認領只有一個贏家且不等待被持有的列、對帳等待操作鎖後只有一個贏家、撤權跳過被持有的操作。 |
| WP-964 | migration 0227：`admin_runtime_settings` 的寫入改經 2 個 capability，只授予 runtime；runtime 只保留 `SELECT`。`northstar_admin_runtime_settings_initialize` 在啟動時只插入缺少的 `island_mode` 與 `registration_closed`，部署要求註冊保持關閉時才把既有的註冊設定改為關閉，不需要管理員；`northstar_admin_runtime_setting_set` 只接受這兩個鍵與 `rest` 來源，先取每個設定的 advisory lock，再以 `FOR SHARE` 確認啟用中且授權世代相符的管理員，同一個呼叫內更新設定並寫入 `admin.runtime_setting.set` 稽核列，否則回傳 FALSE 不做任何變更。鍵的白名單仍在 Rust 先檢查一次。角色 CI 檢查 2 個 pinned definer、表只讀，拒絕直接寫入、列鎖與 LOCK TABLE；2 個 db-it 測試涵蓋停用或非管理員、過期世代與無效輸入不變更、稽核列，以及變更等待同一設定的鎖。 |
| WP-965 | migration 0229：`cluster_key_deployments`、`cluster_key_deployment_history`、`cluster_node_instances` 與 `cluster_node_instance_history` 的寫入與列鎖改經 6 個 capability，只授予 runtime；runtime 只保留 `SELECT`。金鑰對帳與實例認領先取叢集金鑰 advisory lock，再以 `FOR UPDATE` 鎖金鑰列與實例列；prepare、activate、retire 的世代規則、peer allowlist 只能 prepare、retire 的存活實例與 20 秒寬限、90 到 3600 秒租約、存活租約不能被接管都由資料庫強制；認領與釋放在同一個呼叫內寫入實例紀錄，兩張紀錄表只能追加；direct commit 與 recovery 的屏障改呼叫兩個鎖定 capability，鎖住的列不變。金鑰與指紋仍由部署設定傳入。角色 CI 檢查 6 個 pinned definer、四張表只讀，拒絕直接寫入、列鎖與 LOCK TABLE；3 個 db-it 測試涵蓋無效輸入、世代規則、peer 限制、接管拒絕、紀錄只能追加、認領等待 advisory lock、單一贏家，以及金鑰輪替等待 direct commit 屏障。 |
| WP-966 | migration 0232：`deployment_capacity_limits`、`deployment_capacity_shards`、`deployment_capacity_allocations` 與 `deployment_account_capacity` 的寫入與列鎖改經 1 個 capability，只授予 runtime；runtime 只保留 `SELECT`。啟動對帳整段在 `northstar_deployment_capacity_reconcile` 內執行：先取啟動 advisory lock 與 0114 的對帳表鎖（`SHARE ROW EXCLUSIVE`，會擋住 runtime 的建立與刪除），再清除未被 resume 保留的過期租約、以 `FOR UPDATE` 鎖上限列、檢查 epoch 規則（bootstrap 採用 1、不倒退、同 epoch 同設定、變更只能加 1）、拒絕低於實際用量的上限與放不下既有用量的分片預算，刪除孤兒配置、補齊缺少的配置但不重新雜湊既有位置，並重建分片預算與帳號計數；受保護 SM 綁定的分片與擁有者只依已知的移除精確調整；拒絕時先回滾這次呼叫的全部寫入再回傳原因。epoch 與上限仍由部署設定傳入。角色 CI 檢查 pinned definer、四張表只讀，拒絕直接寫入、列鎖與 LOCK TABLE；2 個 db-it 測試涵蓋無效輸入、epoch 規則、用量與每帳號檢查、拒絕時全部回滾、修復與受保護投影的增減，以及計數等待與 runtime 建立相同的表鎖。 |

### 5.70 S74 盤點：MIX 第一片（migration 0211）

S74 開始 G 的 MIX，分多片：0211 是頻道一族 6 張表（頻道、角色、允許與封鎖清單、邀請、MUC 鏡像）；之後依序是參與者與身分、`mix_events`、投遞與叢集圍欄、PAM。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-930 | migration 0211：`mix_channels`、`mix_channel_roles`、`mix_allowed`、`mix_banned`、`mix_invitations`、`mix_muc_mirrors` 的寫入與加鎖讀取改經 12 個 runtime capability（`northstar_mix_channel_lock`、`northstar_mix_channel_create`、`northstar_mix_channel_set_info`、`northstar_mix_channel_configure`、`northstar_mix_channel_destroy`、`northstar_mix_channels_freeze_for_account_deletion`、`northstar_mix_access_entry_put`、`northstar_mix_access_entry_remove`、`northstar_mix_invitation_issue`、`northstar_mix_invitation_consume`、`northstar_mix_muc_mirror_link`、`northstar_mix_muc_mirrors_reconcile`）與 2 個私有輔助函式（`northstar_mix_bare_jid_valid`、`northstar_mix_channel_role_grant`）；runtime 對這 6 張表只保留 `SELECT`。每個變更都以 `FOR UPDATE` 鎖住頻道列，在鎖內重驗 runtime 先做的 revision、凍結狀態與擁有者／管理員角色；建立頻道在計數之前取與 runtime 相同的建立者 advisory lock（`hashtextextended(<creator>, 0)`），本地建立者與本地角色地址只綁到存在的帳號；設定至少保留一位擁有者、同一地址不得兼任兩種角色，只有擁有者、或為凍結頻道指派擁有者的啟用中本地伺服器管理員能改；凍結的頻道只能封鎖，不能允許、解封、消費邀請或改資訊；邀請只能由其邀請者與受邀者在白名單頻道消費一次，受邀者（或其網域）被封鎖時拒絕；凍結已刪除帳號的頻道沿用 0187 `northstar_personal_admissions_release_account` 的刪除授權；MUC 鏡像要求 actor 同時擁有兩邊。資訊與設定欄位的格式驗證、邀請 JID 與加入者的比對、聯邦變更守衛、JID 可見度與偏好判斷，以及 0202 的 MUC 配對選擇仍在 runtime（`KNOWN_ISSUES` 的 `ARCH-DB-ROLE`）。身分遷移維持 migrator 角色的語句。Rust 的 18 處頻道鎖與全部寫入改經這些函式（`access.rs`、`forms.rs`、`create.rs`、`destroy.rs`、`role_authority.rs`、`invitation.rs`、`membership.rs`、`mix_muc.rs` 等），帳號刪除投影改用新的凍結函式。角色 CI 驗證 14 個函式的 ACL，6 張表的直接寫入、列鎖與表鎖都得 `insufficient_privilege`，並在 `BEGIN … ROLLBACK` 內以 runtime 走過每個函式。db-it 5 個測試，含同一建立者並行建立會等到 `lock_timeout`，以及設定會等待未提交的清單變更與共享頻道鎖。 |

### 5.71 S75 盤點：MIX 第二片（migration 0214）

S75 接續 G 的 MIX：0214 是參與者一族 5 張表（參與者身分、參與者、訂閱、偏好、已登記暱稱），並依 0211 的審查以 fix-forward 取代頻道設定函式。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-931 | migration 0214：`mix_participant_identities`、`mix_participants`、`mix_subscriptions`、`mix_participant_preferences`、`mix_registered_nicks` 的寫入與加鎖讀取改經 9 個 runtime capability（`northstar_mix_participant_join`、`northstar_mix_participant_lock`、`northstar_mix_participants_lock`、`northstar_mix_participant_set_nick`、`northstar_mix_registered_nick_put`、`northstar_mix_participant_preferences_put`、`northstar_mix_subscriptions_change`、`northstar_mix_participant_leave`、`northstar_mix_banned_participants_remove`）與 2 個私有輔助函式（`northstar_mix_participant_preference_valid`、`northstar_mix_subscription_nodes_valid`）；runtime 對這 5 張表只保留 `SELECT`。加入頻道在計算 `max_participants` 之前取與 runtime 相同的頻道 advisory lock（`hashtextextended(<channel id>, 0)`）並以 `FOR UPDATE` 鎖住頻道列，在鎖內重驗 JID 可見度、必填與已登記暱稱、暱稱衝突、地址或網域封鎖、白名單或角色與凍結狀態，新參與者的角色由 `mix_channel_roles` 推導；改暱稱與登記暱稱取與 runtime 相同的 `mix-actor:`、`mix-nick:` advisory lock 並在鎖內檢查衝突；偏好要符合頻道的 JID 可見度，訂閱只接受 MIX 節點且不得同時訂閱與退訂同一節點；封鎖時移除參與者要求已存在的封鎖條目，只刪它涵蓋的地址。0214 也以 `CREATE OR REPLACE` 取代 0211 的 `northstar_mix_channel_configure`：新的本地擁有者或管理員帳號在檢查後被刪除、角色授予回傳 FALSE 時以 `40001` 失敗（0211 審查第 1 點）；`requested_max_channels` 由呼叫端傳入的 residual 併入 `KNOWN_ISSUES` 的部署上限一句（審查第 2 點）。欄位格式、聯邦守衛、PAM 帳號與邀請的處理，以及加入與離開後的事件、名冊與投遞仍在 runtime。Rust 的加入、離開、改暱稱、登記暱稱、偏好、訂閱、封鎖移除與發佈者投影的參與者鎖改經這些函式（`membership.rs`、`participant/membership.rs`、`nick_preference.rs`、`admin/access.rs`、`projection.rs`）。`check-runtime-row-locks.py` 為 migrator 專用的 `mix_identity.rs` 精確加入這三張表各 1 句表鎖與改寫。角色 CI 驗證 12 個函式與 5 張表的 ACL，直接寫入得 `insufficient_privilege`，並在 `BEGIN … ROLLBACK` 內以 runtime 走過每個函式。db-it 4 個測試，含並行加入在計數前等到 `lock_timeout`、之後頻道已滿，改暱稱與登記暱稱等待頻道鎖與暱稱鎖，以及設定在授予前帳號消失時以 `40001` 失敗。 |

### 5.72 S76 盤點：PubSub 核心第一片（migration 0215）

S76 依使用者 2026-12-16 的分工更新調整範圍：本任務只負責 PubSub 核心 7 張表、事件 outbox 5 張表，以及叢集金鑰部署、節點實例、容量、執行期設定與 S2S outbox；MIX、名冊／presence／封鎖／隱私、abuse／稽核與治理／法律保全／保留／API 冪等由並行任務處理。migration 編號改為先到先得，所以本片在 0210（治理匯出租約）、0211（MIX 第一片）、0212（名冊與 presence）、0213（API 冪等）與 0214（MIX 第二片）之後取得 0215。PubSub 核心超過約 40 個函式，拆成兩片：本片是節點、項目、collection 邊與重新導向，下一片是 affiliations、subscriptions 與 digest queue，事件 outbox 順延。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-919 | migration 0215：`pubsub_nodes`、`pubsub_items`、`pubsub_collection_members` 與 `pubsub_node_redirects` 的寫入與加鎖讀取改經 15 個 capability，其中 `northstar_pubsub_account_deletion_authorized` 是私有輔助函式，其餘 14 個只授予 runtime；runtime 對這四張表只保留 `SELECT`。以 count 或上限判斷的檢查都在 capability 內取得與 runtime 相同的鎖：建立節點取建立者的節點配額 advisory lock（`hashtextextended(<creator>, 0)`），名稱已存在或配額已滿得 `FALSE`，並寫入建立者的 owner affiliation；發佈依 runtime 的順序取儲存配額 advisory lock（`hashtextextended(<creator>, 1)`）、collection graph lock 與節點的 `FOR UPDATE`，檢查發佈模型、payload 大小與儲存配額，並裁到 `max_items`；關聯子節點要求子節點的擁有者與 collection 的關聯政策，`children_max`、循環與深度由邊的觸發器在 graph lock 與父節點 `FOR UPDATE` 下強制。設定、清空、刪除與撤回要求擁有者（撤回自己的項目只要求發佈權限）；釋放已刪除帳號的節點要求刪除前置條件或有效的管理員 claim。沒有新增 row-lock 門禁豁免：`FOR KEY SHARE` 只留在 `northstar_pubsub_node_key_share_lock`，pin block 涵蓋全部 15 個簽名；身分遷移既有的 migrator 條目多記三個語句。Rust 的節點、項目與 collection 寫入改經這些函式（`node.rs`、`item.rs`、`collection.rs`、`locked.rs` 與帳號刪除的 `delete_projection.rs`），訂閱與 affiliation 的 `FOR UPDATE` 改為 `FOR UPDATE OF s`，不再鎖住節點列。節點數量與儲存配額的上限由呼叫端傳入（`KNOWN_ISSUES` 的 `ARCH-DB-ROLE`）。角色 CI 驗證 15 個函式的 ACL，四張表的直接寫入、列鎖與表鎖都得 `insufficient_privilege`，在 `BEGIN … ROLLBACK` 內走過全部函式，原本以 runtime DML 驗證的 collection 子節點上限改經 capability；db-it 新增 7 個測試並登記到 repository conformance suite（任意呼叫端的輸入、權限與上限，以及節點配額、儲存配額與 graph lock 的 `lock_timeout`） |

### 5.73 S77 盤點：MIX 第三片（migration 0220）

S77 接續 G 的 MIX：0220 是頻道事件 `mix_events`，並依 0214 的審查以 fix-forward 取代改暱稱函式。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-932 | migration 0220：`mix_events` 的寫入與加鎖讀取改經 10 個 runtime capability（`northstar_mix_event_store`、`northstar_mix_event_remove`、`northstar_mix_presence_remove`、`northstar_mix_presence_item_remove`、`northstar_mix_presence_retract`、`northstar_mix_presence_touch`、`northstar_mix_presence_lock`、`northstar_mix_presence_expire`、`northstar_mix_message_lock`、`northstar_mix_message_tombstone`），runtime 只保留 `SELECT`；每個改動事件的函式先以 `FOR UPDATE` 鎖住頻道列再修剪或檢查，presence 只作用於該參與者自己的項目，訊息撤回在鎖內重驗撤回規則；取代 `northstar_mix_participant_set_nick`，依 mix-actor → mix-nick → 頻道的順序取鎖，拒絕他人已登記的暱稱並在頻道要求時只接受自己的登記暱稱；`mix_identity.rs` 與 `remaining_identity.rs` 的 migrator 專用計數各加 `mix_events` 的表鎖與改寫各 1 句；角色 CI 與 db-it 有負向、鎖等待與 SKIP LOCKED 測試 |

### 5.74 S78 盤點：PubSub 核心第二片（migration 0228）

S78 依使用者 2026-12-16 的範圍調整完成本任務的 PubSub 核心：本片是 `pubsub_affiliations`、`pubsub_subscriptions` 與 `pubsub_digest_queue`，完成後停下；事件 outbox 5 張表、`s2s_outbox` 與 `s2s_outbox_enqueue_generation` 改由名冊任務處理，叢集金鑰部署、節點實例、容量與執行期設定改由治理任務處理。編號先到先得，0221（名冊）、0222–0224（abuse）與 0225（事件 outbox）、0226（S2S outbox）與 0227（執行期設定）之後取得 0228。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-920 | migration 0228：`pubsub_affiliations`、`pubsub_subscriptions` 與 `pubsub_digest_queue` 的寫入與加鎖讀取改經 18 個 capability，其中 `northstar_pubsub_digest_within_limits` 是私有輔助函式，其餘 17 個只授予 runtime；runtime 對這三張表只保留 `SELECT`。以 count 或上限判斷的檢查都在 capability 內取得與 runtime 相同的鎖：訂閱取訂閱 advisory lock（`hashtextextended(<bare JID>, 2)`）後計算該帳號所有資源的有效訂閱，runtime 原本以完整 JID 為鍵，同一帳號的兩個資源可同時通過上限，現在兩邊都以 bare JID 為鍵；擁有者變更訂閱的節點 10,000 個上限、最後一位擁有者規則與所有 affiliation 與訂閱變更都在節點列 `FOR UPDATE` 下檢查；三條 digest 入列路徑都取收件者 advisory lock（`hashtextextended(<subscriber JID>, 3)`）再檢查每收件者 10,000 列與 64 MiB、每節點 1,000 列與 16 MiB 的上限。訂閱、修改選項與取消訂閱只能作用於請求者自己的 JID，並在資料庫內重驗存取模型與選項政策；待審訂閱只有擁有者能核准或拒絕，outcast 與 publish-only 不能被訂閱，降為 outcast、publish-only 或失去白名單資格時一併刪除其訂閱與 digest；claim、釋放與確認只作用於已被 claim 的 digest。帳號刪除的訂閱釋放要求刪除前置條件或有效的管理員 claim，並先鎖住該帳號擁有的節點，再刪除沒有擁有者的節點。定義者函式不使用暫存表。沒有新增 row-lock 門禁豁免：共享鎖只留在 digest 入列的資格檢查與節點的 `FOR KEY SHARE`，pin block 涵蓋全部 18 個簽名；身分遷移既有的 migrator 條目多記三個表鎖語句。Rust 的 affiliation、訂閱、選項、白名單收緊、過期清理、digest 與帳號刪除改經這些函式（`affiliation.rs`、`subscription.rs`、`subscription_patch.rs`、`node.rs`、`digest.rs`、`locked.rs`、`subscription_cleanup.rs` 與 `delete_projection.rs`）。每帳號訂閱上限、本機網域與 digest 快照的收件者與內容由呼叫端傳入（`KNOWN_ISSUES` 的 `ARCH-DB-ROLE`）。角色 CI 驗證 18 個函式的 ACL，三張表的直接寫入、列鎖與表鎖都得 `insufficient_privilege`，在 `BEGIN … ROLLBACK` 內走過全部函式；db-it 新增 8 個測試並登記到 repository conformance suite（任意呼叫端的輸入、權限與上限，以及 bare JID 訂閱鎖、節點列鎖與收件者鎖的 `lock_timeout`），兩個以影子暫存表測試的案例改用真實資料表 |

### 5.75 S79 盤點：MIX 第四片（migration 0230）

S79 接續 G 的 MIX：0230 是投遞佇列的五張表。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-934 | migration 0230：`mix_delivery_events`、`mix_delivery_recipient_sequences`、`mix_delivery_capacity`、`mix_delivery_dead_letters` 與 `mix_cluster_delivery_fences` 的寫入與加鎖讀取改經 12 個 runtime capability（`northstar_mix_delivery_event_insert`、`northstar_mix_delivery_sequences_allocate`、`northstar_mix_delivery_capacity_reserve`、`northstar_mix_delivery_dead_letter_move`、`northstar_mix_delivery_dead_letter_requeue`、`northstar_mix_delivery_events_prune`、`northstar_mix_delivery_sequences_prune`、`northstar_mix_cluster_fence_lock`、`northstar_mix_cluster_fence_consume`、`northstar_mix_cluster_fence_remove_expired`、`northstar_mix_cluster_fence_create`、`northstar_mix_cluster_fence_release`），runtime 只保留 `SELECT`；事件插入、序號配發與容量預留先取得與 runtime 相同的 producer admission advisory lock，容量預留在鎖內折算釋放日誌、加總帳本並判斷 100,000 列與 268,435,456 位元組的上限；死信重新排入在寫入前預留容量，容量不足時不寫入任何東西；事件與序號清理只在 READ COMMITTED 執行，以 SKIP LOCKED 鎖候選、再以新快照重驗後刪除；交接圍欄的建立與消費要求收件者仍持有的租約 token；`check-migration-versions.sh` 的 0126 不變量改為要求 Rust 呼叫這些 capability，並在 0230 內檢查原本的 SKIP LOCKED、`ON CONFLICT` 與排序片段；兩個 GC 快照競爭測試改為把 migration 後的 capability 本體複製到測試 schema 後經 view 的閘門執行；角色 CI 與 db-it 有負向、advisory lock 等待、圍欄列鎖等待與容量拒絕不寫入測試 |

### 5.76 S80 盤點：MIX 第四片之二（migration 0231）

S80 接續 S79：0231 是 MIX 的重放與來源撤回三張表。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-935 | migration 0231：`mix_business_intents`、`mix_federated_iq_results` 與 `mix_source_retractions` 的寫入與加鎖讀取改經 7 個 runtime capability（`northstar_mix_business_intent_lock`、`northstar_mix_business_intent_admit`、`northstar_mix_business_intents_prune`、`northstar_mix_federated_iq_result_lock`、`northstar_mix_federated_iq_result_insert`、`northstar_mix_federated_iq_results_prune`、`northstar_mix_source_retraction_record`），runtime 只保留 `SELECT`；business intent 的准入要求頻道存在、先刪除同鍵已過期的承諾，衝突時回傳以 `FOR SHARE` 鎖住的既有承諾；聯邦 IQ 結果的查詢與寫入都取得 runtime 原本的每鍵交易 advisory lock；來源撤回事實只在本交易持有目標與動作兩把排他來源鎖時寫入；兩個清理函式每次最多 2,048 列並以 SKIP LOCKED 跳過被鎖住的列；角色 CI 把 `mix_source_retractions` 的 runtime 權限從可附加改為唯讀，db-it 有負向、准入等待、聯邦結果鍵鎖等待與來源鎖要求的測試 |

### 5.77 S81 盤點：MIX 第五片之一（migration 0233）

S81 接續 S80：0233 是 MIX PAM 的成員投影與訂閱兩張表。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-936 | migration 0233：`mix_pam_memberships` 與 `mix_pam_subscriptions` 的寫入與加鎖讀取改經 10 個 runtime capability（`northstar_mix_pam_membership_lock`、`northstar_mix_pam_membership_begin_join`、`northstar_mix_pam_membership_begin_leave`、`northstar_mix_pam_membership_complete`、`northstar_mix_pam_membership_rollback`、`northstar_mix_pam_membership_join_local`、`northstar_mix_pam_memberships_set_nick`、`northstar_mix_pam_subscriptions_mirror`、`northstar_mix_pam_memberships_remove_departed`、`northstar_mix_pam_memberships_remove_for_destroy`）；加入與離開在帳號容量鎖與每成員 advisory lock 下開始，完成與回滾只經帶有請求 id 的待處理 PAM 操作；同步更新 manifest、ledger、role CI、db-it（含並行加入與列鎖等待）與 ARCH-DB-ROLE 列 |

### 5.78 S82 盤點：MIX 第五片之二（migration 0234）

S82 接續 S81：0234 是 MIX PAM 操作日誌，之後本任務列出的 MIX 表全部改經 capability。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-937 | migration 0234：`mix_pam_operations` 的更新與加鎖讀取改經 11 個 runtime capability（`northstar_mix_pam_operation_replay_lock`、`northstar_mix_pam_operation_lock`、`northstar_mix_pam_operation_finish`、`northstar_mix_pam_operations_lock_expired`、`northstar_mix_pam_operation_mark_reconciliation`、`northstar_mix_pam_results_expire`、`northstar_mix_pam_results_claim`、`northstar_mix_pam_result_renew`、`northstar_mix_pam_result_acknowledge`、`northstar_mix_pam_result_defer`、`northstar_mix_pam_result_retry`）；操作只在成員已解決後轉為 terminal，過期限才進入對帳，結果租約固定 90 秒，重試以已儲存次數計數並在第 20 次轉入死信；同步更新 manifest、ledger、role CI、db-it（含並行認領與列鎖等待）與 ARCH-DB-ROLE 列 |

### 5.79 S83 盤點：XML 構造的審計範圍（`ARCH-XML`）

S83 是路線圖 I（5.9）。`check-outbound-xml-construction.mjs` 原本只掃描基線列出的 34 個模組，基線為零只代表那些模組沒有 XML 形狀的字面值；離線管理工具 `pie.rs`、kernel 的 XEP 函式庫與多個 edge 檔都不在範圍內。本片先盤點範圍外仍自行拼接或序列化 XML 的生產程式，能改用既有結構化邊界的直接改，其餘納入門禁並對保留的專用序列化器加不變式與惡意輸入回歸測試。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-970 | 盤點與遷移：下表的「改用邊界」各列改由 `northstar-xml-builder` 的 `XmlElement`（kernel 的 0313、0357 改用 crate 內既有的 `XmlElement`）產生；`northstar_xml_builder::stream` 新增 `stream_close`、`starttls_proceed`、`starttls_failure`、`starttls_unexpected_request` 與 `XML_DECLARATION_UTF8`；`escape::{xml_escape, attr_escape}` 與五個 kernel crate 的跳脫函式把 XML 1.0 不允許的字元換成 U+FFFD，屬性值的 tab、換行與 CR 寫成字元參照；kernel 私有 builder 的元素與屬性名稱以 QName 斷言 |
| WP-970 | 門禁：生產範圍擴大到 `src/` 與 `crates/**/src/` 的全部生產檔（1,142 個基線外檔案），未列入 `OUTSIDE_BASELINE` 的檔案預算為 0，列入的每檔有上限與理由；偵測新增插值名稱與命名空間（`<{name}`、`</{name}>`、` xmlns='{ns}'`）、單獨的標籤標點（`"<"`、`"</"`）與 `push('<')`；遮蔽 `cfg(test)` 與 `test-support` 的模組、函式、impl 與 trait，並以名稱（`tests.rs`、`*_tests.rs`）與 `mod` 宣告上的 cfg 排除測試檔；基線模組內 5 個已審閱的解析端或改寫字面值以檔案加字面值列在 `REVIEWED_TEXT_REWRITES`；`test-outbound-xml-construction.mjs` 新增 6 個測試，其中一個確認沒有一般依賴開啟 `test-support` feature |
| WP-970 | 專用序列化器的不變式與回歸測試：輸出必須是單一 well-formed 元素，名稱與命名空間等於呼叫端選定或輸入解析得到的值，屬性值與文字在解析後與輸入相同（XML 1.0 不允許的字元成為 U+FFFD），惡意值（`]]>`、`<`、`&`、兩種引號、控制字元、代理碼位的有損解碼、超長輸入）不能增加元素或屬性。測試：`northstar-xml-builder/src/hostile_input_tests.rs`、`northstar-data-tools/src/pie/serializer_tests.rs`、五個 kernel crate 的 `xml_hostile_tests.rs`（0060 另測 `serialize_pubsub_item`）、0313 的 `reassert_keeps_self_closing_children_and_hostile_ids_well_formed`、`northstar-http` 的 host-meta 測試 |

測試找到並修正的缺陷：

- `pie.rs` 的 `node_to_xml` 把屬性值裡的 tab、換行與 CR 原樣寫出，重新解析時被屬性值正規化成空白（匯入的私人 XML、vCard、PEP 等內容會靜默改變）。
- 0313 的 `reassert_archive_stanza_id` 以 `find("/>")` 判斷根元素是否自閉合，根元素下只要有自閉合的子元素（例如 chat state）就產生 ill-formed 的 XML；目前沒有生產呼叫端。
- 五個 kernel crate 與 `escape` 模組的跳脫函式會原樣寫出 XML 1.0 不允許的控制字元，輸出無法解析。

盤點（基線 `0` 表示改後納入 0 預算；Rust 字串無法含代理碼位，以下「跳脫」指改後的方式）：

| 檔案 | 用途 | 輸入來源 | 跳脫與邊界 | 處置 |
| --- | --- | --- | --- | --- |
| `northstar-data-tools/src/pie/export_data.rs` | PIE 匯出檔 | 資料庫：帳號、名冊、群組、節點、訂閱、已存 stanza 與 payload | `XmlElement`；串流容器用 `open()`／`close()`；已存內容先經單一根元素與大小檢查，再以 `ValidatedXmlFragment` 嵌入（拒絕註解、PI、DTD） | 改用邊界，0 |
| `northstar-data-tools/src/pie.rs`（`pep_node_form`） | PEP 節點設定表單 | 資料庫 | `XmlElement` | 改用邊界 |
| `northstar-data-tools/src/pie.rs`（`node_to_xml`） | 匯入時把解析後的元素序列化存入資料庫 | 操作者提供的 PIE 檔（roxmltree 解析） | 名稱與命名空間取自解析結果；值用 `escape` 模組；每個元素寫出自己的命名空間 | 保留，3，`pie/serializer_tests.rs` |
| `northstar-c2s/src/native.rs`、`tcp_action.rs` | STARTTLS proceed、串流結束標籤 | 無 | `stream::starttls_proceed`、`stream::stream_close` | 改用邊界，0 |
| `northstar-c2s/src/websocket_action.rs`、`northstar-bosh/src/action.rs` | 不支援 STARTTLS 的失敗回應 | 無 | `stream::starttls_unexpected_request` | 改用邊界，0 |
| `northstar-s2s/src/util.rs` | 串流錯誤後的結束標籤 | 無 | `stream::stream_close` | 改用邊界，0 |
| `northstar-stream/src/protocol/dispatch.rs` | STARTTLS failure | 無 | `stream::starttls_failure` | 改用邊界，0 |
| `northstar-stream/src/protocol/iq_routes.rs` | MUC unique 名稱 | 伺服器產生的 UUID | `XmlElement` 文字 | 改用邊界，0 |
| `northstar-stream/src/replay.rs` | 待處理訂閱的 presence | 資料庫與工作階段的 JID | `XmlElement` 屬性（原本 `attr_escape`） | 改用邊界，0 |
| `northstar-operations-xmpp/src/operation_runtime.rs` | 管理員 headline 訊息 | 設定的網域、管理 API 的訊息文字 | `XmlElement`（原本文字也用屬性跳脫） | 改用邊界，0 |
| `northstar-workflows/src/identity_migration/remaining_identity.rs` | 身分遷移重寫 MIX 允許／封鎖項目的 payload | 資料庫的 JID 樣式 | `XmlElement` 文字 | 改用邊界，0 |
| `northstar-auth-core/src/channel_binding.rs` | SASL channel-binding 串流特性 | 無（只看設定的綁定種類） | `XmlElement` | 改用邊界，0 |
| `northstar-http/src/system.rs`（host-meta） | XEP-0156 XRD | 設定與請求 Host 推得的 WebSocket／BOSH URL | `XmlElement` 屬性與 `XML_DECLARATION_UTF8` | 改用邊界；檔內剩靜態 API 文件 HTML，1 |
| `northstar-xep-0191/src/builder.rs` | 封鎖清單 payload | JID | `XmlElement`（原本自有跳脫） | 改用邊界，0 |
| `northstar-xep-0198/src/wire.rs`、`error.rs` | SM 的 enable、enabled、resume、resumed、a、failed、handled-count-too-high | previd、location、計數 | `XmlElement`（原本自有 `escape_attr`） | 改用邊界；`build_r` 是靜態常數，1 |
| `northstar-xep-0359/src/builder.rs` | origin-id、stanza-id、referenced-stanza | 已驗證的 id、JID | `XmlElement`（原本自有跳脫） | 改用邊界，0 |
| `northstar-xep-0357/src/builder.rs`、`error.rs` | push IQ 結果與錯誤 | 請求的 id 與 JID；錯誤條件是靜態名稱 | crate 內 `XmlElement` | 改用邊界，0 |
| `northstar-xep-0313/src/builder.rs` | MAM fin、延伸表單、stanza-id 重新宣告 | RSM 游標；已解析的 stanza | fin 用 crate 內 `XmlElement`；延伸表單是靜態常數；`reassert_archive_stanza_id` 是解析後的文字插入 | 保留，3，已加回歸測試 |
| `northstar-xep-0045`、`0059`、`0060`、`0313`、`0357` 的 `src/xml.rs` | crate 私有 builder | 名稱是字面值；值來自協定輸入 | crate 跳脫（已補控制字元與屬性空白）；名稱 QName 斷言 | 保留，2–3，`xml_hostile_tests.rs` |
| `northstar-xep-0060/src/parser.rs` | `serialize_pubsub_item` 存入的 item；Atom 解析包裝 | 發布者的 payload（已解析） | `validate_qname`、命名空間追蹤、crate 跳脫、`MAX_ITEM_XML_BYTES` | 保留，4，`xml_hostile_tests.rs` |
| `northstar-xml-builder/src/lib.rs`、`rewrite.rs`、`stream.rs` | 結構化邊界本身 | 呼叫端 | `XmlElement`、`ValidatedXmlFragment`、已審閱的改寫；`rewrite.rs` 後續加入以解析範圍改寫起始標籤與搬移元素的輔助函式 | 保留，4／1／1，`hostile_input_tests.rs`、`rewrite/scoped_tests.rs` |
| `northstar-xml-framing/src/lib.rs` | 串流解析與分框 | 網路輸入 | 解析器 | 保留，3 |
| `northstar-pubsub-application/src/private_storage.rs`、`profile.rs` | 把舊書籤的 extensions 帶到新書籤；替換 vCard 的 `PHOTO` | 已存與新寫入的 XML | 後續改為在解析得到的元素範圍內插入（`append_validated_child_to_range`），extensions 以 `element_for_context` 帶上繼承的命名空間宣告 | 改用解析範圍，0；`private_storage/bookmark_extension_hostile_tests.rs`、`profile/vcard_photo_hostile_tests.rs` |
| `northstar-federation-core/src/wire.rs`、`dialback.rs` | 補回收到的串流前綴綁定與結束標籤以便解析；根元素命名空間改寫 | 網路輸入；目標命名空間是常數 | 解析端；不外發新標記 | 保留，5／3 |
| `northstar-xep-0085`、`0184`、`0199`、`0333`、`0352` | chat state、receipt request、ping、markable、CSI 常數 | 無 | 靜態常數 | 保留，1–5 |
| `northstar-xep-0115/src/canonical.rs` | XEP-0115 驗證字串（以 `<` 分隔欄位） | 已解析的 disco | 不是 XML | 保留，4 |
| `northstar-pubsub-postgres/src/pubsub/disco.rs` | SQL 比較運算子 | 無 | 不是 XML | 保留，1 |
| 診斷字串：`northstar-auth-core` 的 `api_session.rs`、`entropy/issuance.rs`、`entropy/lifecycle.rs`，`northstar-upload-storage`，`profile_identity.rs`，XEP `0059/error.rs`、`0092`、`0115/wire.rs`、`0202`、`0215`、`0308`、`0313/parser.rs`、`0357` 的 `subscription.rs`、`summary.rs`、`wire.rs`、`0380`、`0444`、`0461`、`northstar-xep-core` | 錯誤訊息、Debug 與遮蔽字串 | — | 不輸出 XML | 保留，依檔 1–7 |
| 基線模組內：`northstar-pubsub-xmpp` 的 `events.rs`、`pubsub.rs` | 移除已存 item 根元素的 PubSub 預設命名空間宣告 | 已存 item | 後續改為只改解析得到的頂層元素起始標籤（`remove_default_namespace_declarations`） | 移出 `REVIEWED_TEXT_REWRITES`；`events/hostile_input_tests.rs` |
| 基線模組內：`northstar-s2s` 的 `inbound/negotiation.rs`、`outbound/transport.rs` | 補回收到的串流與 dialback 前綴綁定以便解析 | 收到的串流 | 解析端文字改寫 | `REVIEWED_TEXT_REWRITES`（3 條） |
| 測試專用：`sm_owner/test_support.rs`、`auth_publication/fixture.rs`、`mix_service/foreground.rs` 與 `outbox.rs` 的 fixture、`muc_service/discussion.rs` 的 fixture、`northstar-bosh` 的 `stage4` 支援、`replay_repository.rs` 的測試 fixture | 測試資料 | — | `test-support` feature，沒有一般依賴開啟 | 門禁遮蔽；`EXCLUDED_CHILD_MODULES` 因此清空 |

門禁仍是靜態啟發式：它只看字串字面值、插值樣式與 `push('<')`，看不到以其他方式組字串（例如 `write!` 寫入不含標籤的片段、逐字元或巨集產生）、`#[path]` 指向的檔案、`tools/` 與 `fuzz/`，也不檢查 `XmlElement` 的使用是否正確（例如把未驗證的字串當成 fragment）。`current=0` 與每檔上限是回歸門檻，不是 XML 語義或注入安全的證明；上面的回歸測試只證明所列函式在所列輸入下的不變式。

#### 5.79.1 WP-970 後續：已存內容的文字改寫

`KNOWN_ISSUES` 的 `ARCH-XML` 記錄的三項殘留在本節處理。四處改寫都改為先解析、再依解析結果的範圍動作；新邏輯集中在 `northstar-xml-builder` 的 `rewrite` 模組，沒有新增外部套件。使用者授權由 Claude（雲端工作階段）審計後直接實作並推送 dev。

| WP | 內容 |
| --- | --- |
| WP-970 | `rewrite::remove_default_namespace_declarations`：對指定的已解析元素，以 `parse_root_opening` 讀取其起始標籤（屬性值內的 `>` 不會提早結束），只在解析器確認該元素自己宣告的預設命名空間等於目標時移除 `xmlns`；文字、CDATA、註解、屬性值與子元素不會被改。`rewrite::element_for_context`：複製元素的原始位元組，並在起始標籤補上它從祖先繼承、而目的地沒有提供的命名空間宣告（目的地有預設命名空間而元素沒有時補 `xmlns=''`）。測試：`rewrite/scoped_tests.rs` |
| WP-970 | `northstar-pubsub-xmpp`：`event_item_xml` 回傳 `Result`，與 `strip_pubsub_item_root_namespaces` 共用 `strip_top_level_pubsub_namespaces`，只處理頂層元素自己的宣告；無法通過 `ValidatedXmlFragment` 的已存內容回報錯誤而不再以文字改寫。測試：`events/hostile_input_tests.rs`（文字與屬性值內含相同字串、子元素有同一宣告、自閉合根、雙引號、屬性值內的 `>`） |
| WP-970 | `northstar-pubsub-application`：`preserve_bookmark_extensions` 只取舊 conference 的直接子元素 extensions，以 `element_for_context` 帶上命名空間後插入新 conference 的解析範圍；新 item 已有 extensions、沒有書籤 conference 或插入後無法解析時保持不變。`replace_vcard_temp_photo` 以根元素的解析範圍插入 `PHOTO`，自閉合根保留原屬性與前綴，根的預設命名空間不是 `vcard-temp` 時 `PHOTO` 自帶宣告。測試：`private_storage/bookmark_extension_hostile_tests.rs`、`profile/vcard_photo_hostile_tests.rs`（CDATA、註解、屬性值與文字內含結束標籤字串、自閉合根、多個同名子元素、前綴根） |
| WP-970 | 門禁：`private_storage.rs`、`profile.rs` 移出 `OUTSIDE_BASELINE`（上限 1 → 0）；`REVIEWED_TEXT_REWRITES` 刪除 `events.rs`、`pubsub.rs` 兩條（5 → 3），並新增檢查：條目的字面值已不在該檔生產程式中即失敗；`test-outbound-xml-construction.mjs` 新增對應測試（21 個） |

審計找到並修正的缺陷：

- `event_item_xml` 以 `replacen` 刪除整段文字中第一個 `` xmlns='…pubsub'``：根元素沒有該宣告時會改掉屬性值、文字或子元素的宣告，雙引號的根宣告則留著。
- `strip_pubsub_item_root_namespaces` 以第一個 `>` 當作起始標籤結尾（屬性值可含 `>`），並在起始標籤內做文字替換，屬性值含相同字串時會被改。
- `preserve_bookmark_extensions` 以 `rfind("</conference>")` 找插入點：由舊版書籤轉換、沒有 nick 與 password 的新 item 是自閉合的 `<conference/>`，舊的 extensions 會被靜默丟棄；extensions 以任意深度搜尋；只複製位元組範圍，依賴祖先前綴宣告的 extensions 搬過去後無法解析。
- `replace_vcard_temp_photo` 以整份文件的 `rfind("</")` 找插入點：根元素之後的註解或 PI 含 `</` 時 `PHOTO` 寫進註解；前綴根（`<v:vCard>`）下插入的 `PHOTO` 不在 `vcard-temp` 命名空間。

門禁的限制不變：`rewrite.rs` 新函式組出的屬性片段不含 `<`，門禁看不到，正確性由上述單元測試約束；上限下降只代表這些檔案不再有門禁能辨識的字面值，不是安全證明。

### 5.80 S84 盤點：管理員 actor 綁定第一片（migration 0236）

S84 處理 `ARCH-DB-ROLE` 的殘留：0201、0202、0209、0210 的管理員或擁有者限定 capability 只比對呼叫端傳入的 actor，被入侵的 runtime 能讀到管理員 UUID 而冒用。使用者授權由 Claude（雲端工作階段）盤點並直接推送 dev。

盤點：由 REST 進入、只比對 actor 的有 16 個（本片 10 個，其餘為邀請、審核、runtime 設定與兩個手動對帳）；只比對 bearer 摘要的 REST capability 3 個（摘要 runtime 讀得到）；沒有 runtime 呼叫端的管理員 `SHARE` 屏障 5 個；XEP-0133 的 runtime capability 已綁定命令 session 的 claim token；C2S 使用者操作與內部工作器沒有 bearer。

| WP | 內容 |
| --- | --- |
| WP-971 | migration 0236：新增私有的 `northstar_api_session_bind_actor(uuid,text,bool)`（只接受 64 個英數字元，以 SHA-256 雜湊 bearer，`FOR KEY SHARE` 鎖住啟用中、必要時為管理員的 actor，再 `FOR SHARE` 鎖住屬於該 actor 且未過期的 session）；刪除並以尾端 bearer 參數重建 `northstar_legal_hold_create`、`northstar_release_legal_hold`、`northstar_lock_legal_hold_export`、`northstar_governance_export_lease_lock`、`northstar_audit_export_lease_open`、`northstar_legal_hold_export_lease_open`、`northstar_governance_export_lease_complete`、`northstar_offline_messages_clear`、`northstar_muc_retention_policy_apply`、`northstar_user_retention_policy_apply`，函式本體除了 session 檢查不變；Rust 呼叫端傳入 `ApiReadAuthority.session_token`；db-it 測試偽 bearer、儲存的摘要、他人的 bearer、過期 session、停用與撤除的管理員，以及登出與撤除管理員的並發 |

### 5.81 S85 盤點：管理員 actor 綁定第二片（migration 0237）

S85 接著 S84 處理其餘由 REST 管理 API 進入的 capability，並把 5 個沒有 runtime 呼叫端的管理員 `SHARE` 屏障改為私有。使用者授權由 Claude（雲端工作階段）盤點並直接推送 dev。

本片之後，REST 管理 API 進入的管理員 capability 都要求呼叫端自己的 bearer。TLS 重載、緊急斷線與註冊開關三個 REST 管理命令的 admit、rekey、commit 雖然也只比對 bearer 摘要，但它們屬於 `command` 工作負載，runtime 無法執行。帳號擁有者自己的 REST 操作仍以摘要授權，見 `ARCH-DB-ROLE`。

| WP | 內容 |
| --- | --- |
| WP-972 | migration 0237：刪除並重建 `northstar_invitation_create`、`northstar_invitation_revoke`、`northstar_abuse_moderation_update`、`northstar_admin_runtime_setting_set`、`northstar_api_operation_reconcile`、`northstar_api_operation_target_reconcile`、`northstar_user_set_status_api`、`northstar_user_revoke_compromised_credentials_api`、`northstar_upload_retry_dead_letter`。前六個加上尾端 bearer 參數並呼叫 0236 的 `northstar_api_session_bind_actor`；後三個原本比對 bearer 的 SHA-256 摘要（runtime 讀得到 `api_sessions.token_hash`），改為在同一位置收 bearer 並在函式內雜湊，原本的 users → api_sessions 列鎖不變，格式不符的 bearer 視為未授權。函式本體除了 session 檢查不變。capability manifest 把 `northstar_personal_archive_lock_table_share`、`northstar_offline_messages_lock_table_share`、`northstar_audit_log_lock_table_share`、`northstar_muc_archive_lock_table_share`、`northstar_abuse_report_evidence_lock_table_share` 改為 `private`，精確 grant reconciliation 收回 runtime 的 `EXECUTE`。Rust 呼叫端傳入 `ApiReadAuthority.session_token`；db-it 對九個 capability 測試偽 bearer、儲存的摘要、他人的 bearer、過期 session、成員與停用的管理員，並測試兩種綁定方式與並發登出 |

### 5.82 S86 盤點：帳號擁有者 actor 綁定（migration 0238）

S86 接著 S85 處理帳號擁有者自己的 REST 操作，並處理 bearer 以 SQL 參數送進資料庫後的語句日誌風險。使用者授權由 Claude（雲端工作階段）盤點並直接推送 dev。

盤點以 runtime 分區中本體引用 `api_sessions` 的 definer 為範圍：仍以摘要授權、runtime 可執行的只剩這十個帳號擁有者 capability。`northstar_api_session_logout` 保留摘要（只結束 session，runtime 本來就能以 `northstar_api_session_revoke_account` 結束某帳號的全部 session）；`northstar_user_change_password_stream` 走 C2S，沒有 bearer；TLS 重載、緊急斷線與註冊開關屬於 `command` 工作負載；`northstar_upload_delete_owned` 屬於 `storage`。本片之後，由 REST 進入的 capability 都要求呼叫端自己的 bearer；XEP-0133、C2S 與工作器的 actor 仍由呼叫端提供，見 `ARCH-DB-ROLE`。

| WP | 內容 |
| --- | --- |
| WP-973 | migration 0238：刪除並重建 `northstar_user_change_password_api`、`northstar_user_consume_recovery_generation`、`northstar_passkey_challenge`、`northstar_passkey_register`、`northstar_passkey_remove`、`northstar_api_session_hold`、`northstar_omemo_recovery_prepare`、`northstar_omemo_recovery_seal`、`northstar_omemo_recovery_consume`、`northstar_omemo_recovery_revoke`，在原本收摘要的位置改收 bearer（64 個英數字元，否則回原本的拒絕值），在函式內以 SHA-256 雜湊；列鎖與鎖順序不變，passkey 登入挑戰仍不帶 bearer，註冊挑戰仍儲存摘要供 `northstar_passkey_consume` 比對。Rust 的 `hold_api_session`、改密、passkey 與 OMEMO 復原改傳 bearer，`PasskeyCeremony::Registration` 改帶 bearer（Debug 不輸出）。角色授權腳本與初始化腳本在 `RESET ALL` 後為 runtime 角色設 `log_parameter_max_length=0`、`log_parameter_max_length_on_error=0`，權限不足（控制角色不是 superuser）時改為 `WARNING`；runtime 啟動的目錄 attestation、角色稽核與授權前置檢查接受 runtime 角色恰好帶這兩項或沒有設定。角色 CI 驗證 runtime 連線的兩個值為 0、runtime 不能自行調高，並以非 superuser 的控制角色執行同一段設定確認只發警告、不留部分設定。db-it 新增 `operations::owner_session_binding` 兩個測試：十個 capability 對偽 bearer、寫成 bearer 的摘要、截短的 bearer、他人的 bearer、交叉帳號、過期 session 與停用帳號都拒絕，本人的 bearer 都通過；三個 capability 與並發登出互相等待或被拒 |

### 5.83 S87 盤點：認證授權隔離與串流憑證（migration 0239–0240）

S87 處理 S86 之後發現的缺口：在「runtime 帳號可執行任意 SQL」的威脅模型下，runtime 仍能不經資料庫可驗證的證明就建立任何帳號的 API session（0174，token 摘要由呼叫端選擇）、寫入 FAST token（0173）、只憑帳號 id 與 generation 改寫任何帳號的密碼與 SCRAM 驗證值（0108 的 `northstar_user_change_password_stream`），或在登入時換掉 SCRAM 驗證值（0108 的 `northstar_user_apply_login`），所以 0236–0238 的 bearer 綁定只多了一個留下稽核列的步驟。設計見[認證授權連線池與串流憑證設計](auth-authority.zh-TW.md)。使用者授權由 Claude（雲端工作階段）盤點並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-974 | 文件先如實寫出四條發憑證路徑與 0236–0238 實際提供的保證，再推送設計文件：逐一判定每個發出或改變認證材料的 capability，並評估由資料庫驗證 SCRAM 證明（可行，但 PLAIN、FAST、passkey 與 REST 密碼登入仍靠授權，列為後續）。migration 0239 新增 `northstar_auth` 登入（沒有任何關聯權限，連線上限 16，伺服器以 `AUTH_DATABASE_URL_FILE` 另開每節點最多 4 條連線並在啟動時驗證）與 manifest 的 `auth` 分區：`northstar_auth_grant_issue` 發出綁定用途、帳號、generation 與材料 SHA-256 的一次性授權（60 秒，每帳號最多 64 張，不取 `users` 列鎖、沒有外鍵），`northstar_api_session_create`、`northstar_fast_issue` 與 `northstar_user_apply_login` 刪除舊簽章，寫入前先在同一陳述式內刪除並核對相符的授權；`northstar_user_change_password_stream` 沒有生產呼叫端，整個移到 `auth` 分區。migration 0240 新增 `stream_credentials`：資源綁定或 XEP-0198 恢復後由 auth 連線池記錄隨機憑證的摘要，以 `deployment_session_leases` 的租約為主鍵並串聯刪除；憑證只在租約存在且未過期、連線與 full JID 不變、帳號啟用且 generation 不變時有效，斷線時 runtime 只能刪除。`northstar_admin_command_create_session` 要求該憑證並記下租約與摘要，`northstar_admin_command_lock_claim` 改為私有 definer，在憑證失效時拒絕 claim 並對租約與憑證列加共享鎖。角色 CI 證明 runtime 不能發授權、建立 session、發 FAST token、改密，也不能發出或讀取串流憑證；db-it 測試偽造、他人、過期、改密、停用與並發斷線 |

本片之後，只有 SQL 權限的 runtime 取不到能登入的憑證，XEP-0133 的指令 session 也要求活的串流憑證；持有 auth 連線 URL 的攻擊者不在此邊界內，與 `northstar_commands` 相同。C2S 的其他操作與內部工作器的 actor 仍由呼叫端提供；帳號註冊的邀請要求、每小時上限與邀請摘要仍由呼叫端傳入（註冊關閉由資料庫判斷，S89 更正），見 `ARCH-DB-ROLE`。

### 5.84 S88 盤點：API 操作日誌的 actor 綁定（migration 0241）

S88 是[認證授權設計](auth-authority.zh-TW.md)第 10 章的第一片。盤點結果：0216 的工作器 capability（認領、續租、不可逆點、成功、失敗、重試、取消確認、撤權、過期）與 0202 的 `northstar_muc_destroy_intent_record` 本來就不收 actor，只從日誌列讀 `actor_subject_id` 與 `actor_auth_generation`；採信呼叫端的是寫出那一列的 `northstar_api_operation_enqueue`（actor 與 generation 都由呼叫端傳入，只核對呼叫端自己建立的冪等保留列），以及完全不檢查 `canceled_by` 的兩個取消。生產程式只有 REST 管理 API 一個入列點，沒有沒有使用者的系統入列。使用者授權由 Claude（雲端工作階段）盤點並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-978 | 先推送設計（第 10 章）。migration 0241 刪除並重建 `northstar_api_operation_enqueue`（拿掉 generation 參數，尾端收 bearer）、`northstar_api_operation_cancel_pending` 與 `northstar_api_operation_cancel_request`（以 actor 加 bearer 取代 `canceled_by`）：三者都先呼叫 0236 的私有 `northstar_api_session_bind_actor` 證明啟用中的管理員（`FOR KEY SHARE` 鎖 actor、`FOR SHARE` 鎖該 bearer 的有效 session，持有到交易結束），入列寫入資料庫讀到的 generation，取消寫入證明過的 actor；其餘本體與 0216 相同。Rust 的 `EnqueueOperation` 以 bearer 取代 generation，REST 入列與取消傳入 `AdminMutationAdmission` 的 session token。角色 CI 證明 runtime 以偽 bearer、寫成 bearer 的摘要、過期 session、他人或成員的 bearer 都寫不出日誌列也取消不了操作，本人的 bearer 入列時 actor 與 generation 來自資料庫；db-it 新增 `operations::operation_actor_binding` 兩個測試：偽造、摘要、截短、他人、成員、停用、過期與重放保留列都被拒，並發登出與入列互相等待或被拒 |

本片之後，工作器讀到的日誌 actor 都經過資料庫證明；升級前入列的操作在期限內仍帶原本的 actor，target 的鍵與 payload 仍由 runtime 計算。C2S 其他操作的 actor 由並行任務以串流憑證綁定；註冊的邀請要求、每小時上限與邀請摘要仍由呼叫端傳入（第 10 章的第二片），見 `ARCH-DB-ROLE`。

### 5.85 S89 盤點：註冊的授權與政策（migration 0242）

S89 是[認證授權設計](auth-authority.zh-TW.md)第 10 章的第二片。盤點更正：`northstar_user_register` 自 0125 起自己以 `FOR SHARE` 讀 `registration_closed`，0169 保留，所以 5.83 所說「註冊關閉時仍可由 runtime 建立」並不成立；實際採信呼叫端的是是否需要邀請（程序設定 `INVITATION_REQUIRED`）、每小時上限（`REGISTRATION_RATE_PER_HOUR`）與邀請摘要（runtime 讀得到 `invitation_tokens.token_hash`），驗證值也不需要任何證明。入口是 HTTP 註冊與 XEP-0077 帶內註冊；管理員建立帳號走 `command` 的 claim，bootstrap 管理員不變。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-978 | migration 0242 新增單列的 `registration_policy`（需要邀請、每小時上限；以需要邀請、每小時 20 個的保守值建立，runtime 只有 `SELECT`），只有 `auth` 分區的 `northstar_registration_policy_apply` 能修改並寫稽核列，節點啟動時經 auth 連線池套用設定；`auth_issuance_grants` 新增 `registration` 用途，`auth` 分區的 `northstar_auth_registration_grant_issue` 對新帳號 id 與使用者名稱發出綁定使用者名稱、密碼雜湊與 SCRAM 驗證值摘要（私有的 `northstar_registration_material_digest`，Rust 的 `registration_digest` 計算相同位元組）的一次性授權，以不加鎖的讀取拒絕已存在的 id、名稱或已關閉的註冊，最多 256 張；`northstar_user_register` 刪除舊簽章，不再收兩個政策參數，改收邀請原文並在資料庫內雜湊，在關閉、上限、名稱與邀請檢查之後、取得帳號容量之前消費授權，不符時回 `grant_rejected`。Rust 的 `AuthIssuer` 新增註冊授權與套用政策，`WorkflowAccountRepository` 帶 auth issuer。角色 CI 證明 runtime 不能改政策、不能發註冊授權，在需要邀請時以摘要當邀請、沒有授權、偽造或他人的授權、驗證值不符與重放都寫不出帳號；db-it 新增 `auth::registration_grants` 兩個測試（偽造、過期、他人、改名、驗證值不符、重放，政策的邀請要求與上限、稽核列，以及 Rust 與 SQL 摘要一致） |

本片之後，只有 SQL 權限的 runtime 不能自行建立帳號，也不能放寬註冊政策或以讀得到的邀請摘要兌換邀請；持有 auth 連線 URL 的攻擊者仍可，與 0239 相同。HTTP 註冊在交易前的提早檢查仍用程序設定，只決定是否先回錯誤。

### 5.86 S90 盤點：C2S MUC actor 綁定串流憑證（migration 0243）

S90 是[認證授權設計](auth-authority.zh-TW.md)第 11 章（C2S actor 綁定串流憑證）的第 2 片，第 1 片是設計本身。盤點更正：0202 的 MUC 變更函式（affiliation、設定、主題、銷毀、暱稱登記）根本不帶 actor，授權全在 Rust，只有事後寫入的操作日誌 `northstar_cluster_muc_operation_record` 記下 actor 而且沒有人核對；所以只綁日誌函式擋不住直接呼叫變更函式。另外「actor 是否本地」由 runtime 傳入的網域決定，說 actor 是遠端就能跳過證明。C2S 的 MUC 變更都在持有串流的節點、同一個 `ProtocolSession` 裡執行，沒有轉到房間所在節點的路徑，憑證不離開該節點。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-979 | migration 0243 新增 migrator 寫入的單列 `deployment_xmpp_domain`（`migrate_for_domain` 每次啟動以 `record_hosted_domain` 寫入，沒有網域時一律拒絕），私有的 `northstar_stream_credential_actor` 以 `FOR KEY SHARE` 依序鎖租約、憑證與帳號後回傳證明的 actor；runtime 的 `northstar_muc_actor_authorize(room, actor_full_jid, credential)` 在取房間鎖之前把本交易的 actor 記進 `muc_transaction_authorities`（鍵為交易 id、房間與來源，deferred constraint trigger 在提交時刪除，runtime 沒有表權限）：本機網域的 JID 必須帶該 JID 自己串流的有效憑證，其他網域的 JID 記為遠端且不得帶憑證。0202–0204 的 20 個變更與鎖輔助函式以 `CREATE OR REPLACE` 改寫、簽章不變，依記錄的 actor 的持久 affiliation（第一次檢查時快照，擁有者在批次中降級自己仍能完成）與存活的 occupancy 角色判斷 XEP-0045 的最低權限，不符時以 `42501` 中止整個交易；本地建立房間與本地加入必須是證明過的串流本身；過期的初始設定、空的臨時房間與擁有者的設定鎖記錄系統授權，管理員已鎖的銷毀意圖記錄管理員授權，日誌的 `system`／`admin_control` 操作需要其中之一。0240 的 `northstar_stream_credential_bind_actor` 與 `northstar_admin_command_lock_claim` 改為 `FOR KEY SHARE`，租約續期不再等待執行中的指令，釋放、XEP-0198 轉移、撤銷與重發仍會等待。Rust 從 `ProtocolSession::stream_credential` 取得憑證，以不實作 `Serialize`、`Debug` 只印 `MucActorCredential(..)` 的 `MucActorCredential` 傳到 room-postgres；單機舊路徑的 `MucActorProof` 同樣帶憑證，`delete_muc_room` 與 `MucRetirement::Destroy` 因沒有呼叫端而移除。db-it 新增 `room::muc_actor_binding` 兩個測試（有效憑證；偽造、別的帳號、別的串流、沒有憑證；遠端帶憑證；提交後授權列消失；斷線、過期租約、改密與停用後的舊憑證；沒有記錄網域；以別人的憑證建立房間、成員把自己升為擁有者、只帶擁有者 JID 都被拒），角色 CI 證明 runtime 只帶 actor 時被拒、讀寫不到授權表與網域表、不能執行 6 個私有輔助函式 |

本片之後，只有 SQL 權限的 runtime 不能再以本地帳號的名義改 MUC 房間的 affiliation、設定、主題、角色或銷毀房間；遠端 actor 仍採信 S2S 層，但只限非本機網域且照樣核對該遠端 JID 自己的 affiliation 與角色。PubSub／PEP、MIX 與檢舉建立仍採信呼叫端的 actor，依第 11 章 11.10 的順序在後續片處理（PubSub／PEP 見 5.87）。

### 5.87 S91 盤點：C2S PEP 與 PubSub actor 綁定串流憑證（migration 0244）

S91 是[認證授權設計](auth-authority.zh-TW.md)第 11 章的第 3 片。盤點更正：0206 的 PEP 刪除、清空與撤回項目連擁有者是否存在都不檢查；0206 綁定本地訂閱者只比對 JID 的 localpart，不比對網域；0215、0228、0235 的 PubSub 只比對呼叫端傳入的 bare JID 與 affiliation 列，runtime 讀得到每個 JID。和 MUC 不同，PEP 與 PubSub 的變更函式本身就帶 actor（擁有者 UUID 或 requester JID），所以直接換簽章、在函式內核對憑證，不需要 MUC 那種交易內授權表。C2S 的 PEP 與 PubSub 變更都在持有串流的節點執行，憑證不離開該節點；S2S 進來的請求不帶憑證。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-980 | migration 0244 以 `DROP FUNCTION` 移除 24 個舊簽章（PEP 10 個、PubSub 14 個），以相同本體加上尾端的 `presented_credential text` 重建，在原本的參數檢查之後呼叫 4 個私有輔助函式之一：`northstar_pep_owner_require` 要求擁有者帳號的存活串流憑證；`northstar_pep_subscriber_require` 要求本地訂閱者自己的憑證（帳號與 bare JID 都相符），沒有本地帳號的訂閱只接受非本機網域且不帶憑證；`northstar_pep_subscription_actor_require` 讓擁有者或訂閱者移除訂閱，遠端訂閱者不帶憑證；`northstar_stream_jid_require` 要求本機網域的 PubSub actor 帶該 bare JID 的串流憑證，其他網域不得帶，沒有記錄網域時一律拒絕。拒絕以 `42501` 中止整個交易。投遞、重播、名冊連動的取消、帳號釋放、鎖輔助函式與工作器不綁定（設計 11.3）。Rust 新增 pubsub-core 的 `PubSubActorCredential`（`Arc<Zeroizing<String>>`，不實作 `Serialize`，`Debug` 只印 `PubSubActorCredential(..)`），`PubSubAccount` 帶本串流的憑證，PubSub 寫入與指令帶 `actor_credential`；C2S 只在 `set` 與授權回應時向 `ProtocolSession` 取憑證，S2S 傳 `None`。db-it 新增 `pubsub::actor_binding` 四個測試（偽造、別的帳號、沒有憑證、過期租約、斷線、改密、停用；同帳號的另一個串流；擁有者與訂閱者各自移除訂閱；遠端 actor 帶憑證被拒；沒有記錄網域時本機與遠端都被拒），既有 PubSub 能力測試改用非本機網域的 actor，PEP 測試與整合測試改發真的串流憑證；角色 CI 證明 runtime 只帶擁有者 UUID 或 JID、帶偽造憑證、替別的 bare JID 訂閱都被拒，證明過的本機 actor 能建立、發佈、刪除節點，4 個私有輔助函式不能執行 |

本片之後，只有 SQL 權限的 runtime 不能再以本地帳號的名義改 PEP 節點、項目與訂閱，也不能以本機網域的 JID 改 PubSub 節點、項目、affiliation 與訂閱；0206 以 localpart 綁定訂閱的缺口一併關閉。仍未涵蓋：本機網域的子網域（MUC、PubSub 元件）被視為遠端；S2S 進來的 actor 仍採信 S2S 層（第 11 章 11.7）。MIX 與檢舉建立依 11.10 的順序在後續片處理（MIX 見 5.88）。

### 5.88 S92 盤點：C2S MIX actor 綁定串流憑證（migration 0245）

S92 是[認證授權設計](auth-authority.zh-TW.md)第 11 章的第 4 片。盤點更正：0214 的加入、離開、改暱稱與登記暱稱完全不檢查本地帳號，runtime 傳什麼 JID 就以什麼 JID 加入；0214 的偏好與訂閱變更只帶參與者 UUID，資料庫不知道是誰要求的；0233 的 MIX-PAM 開始加入與離開只比對 requester 的 localpart 與帳號名稱，不比對網域；0233 的 `pam_memberships_remove_for_destroy` 單獨呼叫時能以任何擁有者 JID 移除投影。和 PEP、PubSub 一樣，MIX 的變更函式本身帶 actor，所以直接換簽章、在函式內核對憑證。C2S 的 MIX 變更都在持有串流的節點執行（設計 11.4），憑證不離開該節點；聯邦進來的請求不帶憑證。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-981 | migration 0245 以 `DROP FUNCTION` 移除 18 個舊簽章（頻道 7 個、參與者 6 個、撤回 1 個、MIX-PAM 4 個），以相同本體加上尾端的 `presented_credential text` 重建，在原本的參數檢查之後核對憑證：帶 actor JID 的 13 個呼叫 0244 的 `northstar_stream_jid_require`（本機網域要該 bare JID 的存活串流，其他網域不得帶憑證）；偏好與訂閱呼叫新的私有函式 `northstar_mix_participant_require`，以參與者的 JID 核對；MIX-PAM 的開始加入、開始離開與本地加入呼叫新的私有函式 `northstar_stream_account_require`，要求該帳號的存活串流、有 requester 時 bare JID 也要相符。拒絕以 `42501` 中止整個交易。訊息與 presence 的扇出、遞送、事件儲存、衍生投影、帳號刪除的凍結、邀請消費、MUC 鏡像配對、PAM 完成與回滾、工作器與鎖不綁定（設計 11.3）。Rust 以 room-core 的 `MixActorCredential`（即 MUC 的憑證型別，`Debug` 只印遮蔽內容、不實作 `Serialize`）往下傳：`MixRepository` 與 `MixAdministrationRepository` 的變更方法加上尾端參數，加入、MIX-PAM、撤回、存取清單與邀請的請求結構加上 `actor_credential` 欄位；`MixSession::mix_actor_credential` 向 `ProtocolSession` 取憑證，`try_mix_iq` 只在 `set` 時取、`try_mix_message` 只在撤回時取，一般訊息完全不經過；聯邦路徑傳 `None`。db-it 新增 `room::mix_actor_binding` 三個測試（偽造、別的帳號、沒有憑證、過期租約、斷線、改密、停用；同帳號的另一個串流；擁有者的串流不能替別人加入、離開或改訂閱；遠端 actor 帶憑證被拒；MIX-PAM 以同帳號但不同 bare JID 的串流被拒），既有 MIX 測試記錄一個沒有 fixture 使用的本機網域，讓 `example.test` 的 actor 以遠端身分不帶憑證，帶 MIX-PAM 加入的測試改記錄實際網域並發真的串流憑證；角色 CI 證明 runtime 只帶 JID、帶偽造或別的 bare JID 的憑證、遠端 actor 帶憑證、MIX-PAM 不帶憑證或替別的 bare JID 加入都被拒，證明過的本機 actor 能建立與銷毀頻道，2 個私有輔助函式不能執行 |

本片之後，只有 SQL 權限的 runtime 不能再以本機網域的 JID 建立、設定或銷毀 MIX 頻道、改存取清單、發邀請、加入、離開、改暱稱或撤回訊息，不能替別的參與者改偏好與訂閱，也不能替別的帳號開始 MIX-PAM 加入或離開。0214 的 `no_account` 分支對本機 actor 已不會發生（有憑證就表示帳號存在且未停用），保留作為防禦。仍未涵蓋：本機網域的子網域被視為遠端；聯邦進來的 actor 仍採信 S2S 層（11.5）。檢舉與申訴建立依 11.10 在下一片改綁 REST bearer（見 5.89）。

### 5.89 S93 盤點：檢舉與申訴建立綁定 REST bearer（migration 0246）

S93 是[認證授權設計](auth-authority.zh-TW.md)第 11 章的第 5 片，也是最後一片。盤點更正：`northstar_abuse_report_create` 與 `northstar_abuse_appeal_create`（0208）沒有 C2S 入口（Northstar 沒有實作 XEP-0377），只從 REST 的 `POST /api/v1/reports` 與申訴路由進入；0236–0238 把其他 REST capability 綁到呼叫端的 bearer 時漏掉了這兩個，函式只確認傳入的 UUID 是啟用中的帳號，KNOWN_ISSUES 把它列在 C2S 是誤植。`northstar_abuse_report_evidence_lock_record` 與 `northstar_abuse_report_key_share` 在 manifest 仍屬 runtime，但 runtime 沒有呼叫端，只有 legal hold 的 capability 在 SQL 內呼叫。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-982 | migration 0246 以 `DROP FUNCTION` 移除兩個舊簽章，以相同本體加上尾端的 `presented_bearer text` 重建，把啟用帳號的檢查換成 0236 的私有函式 `northstar_api_session_bind_actor(actor, bearer, FALSE)`：以 `FOR KEY SHARE` 鎖住啟用中的帳號、以 `FOR SHARE` 鎖住 bearer 的 SHA-256 對得上的未過期 session，兩把鎖持有到交易結束；REST 交易在准入時已取同樣的鎖，所以鎖順序不變。沒帶 bearer、偽造、別的帳號的 bearer、過期或已撤銷的 session 都回 `FALSE`，和帳號停用時一樣。兩個列鎖函式在 manifest 改為 `private`，grant reconciliation 收回 runtime 的 `EXECUTE`，本體不變。Rust 的 `create_report_in_tx`、`create_appeal_in_tx`（與測試用的同名包裝）加上 `session_token` 參數，報告與申訴的 workflow 傳入准入時的 `authority.session_token`；bearer 只當 SQL 參數，不進日誌。db-it 新增 `abuse::report_capabilities::abuse_reports_and_appeals_need_the_actors_own_api_session`（沒帶、偽造、別的帳號、過期與刪除的 session 都不寫入，本人的 bearer 照常建立），既有的檢舉、保全與 MIX 撤回測試改帶檢舉者的 bearer。角色 CI 證明舊簽章已不存在、runtime 只帶帳號 UUID 或帶不屬於該帳號的 bearer 時檔案不會建立，而本人的 bearer 能建立檢舉與申訴，並證明兩個列鎖函式 runtime 不能執行。靜態檢查新增 0246 的 manifest、版本與角色界線門禁。 |

本片之後，只有 SQL 權限的 runtime 不能再以任何帳號的名義建立檢舉或申訴，除非它持有該帳號仍有效的 bearer；第 11 章列出的 C2S 與 REST 使用者操作都已綁定證明。仍未涵蓋：證據的寄件者與內文快照、證據是否屬於被檢舉的 JID 仍由 runtime 從封存 stanza 解析（0208）；將來加入 XEP-0377 時，C2S 入口改用串流憑證；S2S 與元件進來的 actor 仍採信 S2S 層（11.5）。

### 5.90 S94 盤點：本機網域判定折疊網域的寫法（migration 0247）

S94 修正 S90–S92 共用的本機網域判定。盤點：0243–0245 的遠端 actor 分支（MUC 的 `northstar_muc_actor_authorize`、`northstar_muc_room_reserve` 的遠端擁有者、`northstar_cluster_muc_occupancy_join` 的 federated occupancy，0244 的 `northstar_stream_jid_require`、`northstar_pep_subscriber_require`、`northstar_pep_subscription_actor_require`，以及經 `northstar_stream_jid_require` 的 PubSub 與 MIX capability）都以 `northstar_jid_is_hosted` 決定，沒有其他以網域放行遠端 actor 的分支；但 0243 的函式以字串直接比對網域，被入侵的 runtime 能把本機帳號寫成 `victim@EXAMPLE.COM`、全形或結尾多一個點的網域，資料庫當成遠端 actor 而不要求憑證，用這個 JID 以 federated 身分加入開放的 MUC 房間或 MIX 頻道，正規化 JID 的客戶端會看成本人。Rust 端儲存與傳入的網域是 `northstar-xmpp-types` 的 `prepare_domainpart`：IDNA／UTS #46 嚴格模式、小寫 U-label、去掉一個結尾的句點（含 `。`、`．`、`｡`）；S2S、元件、MUC、MIX 的入站路徑都以 `CanonicalJid` 重建 actor，不會把原樣的遠端 JID 傳進資料庫。資料庫沒有 IDNA，無法把 A-label 或大小寫不同的非 ASCII 字母正規化。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-983 | migration 0247 以 `DROP FUNCTION` 移除 0243 的 `northstar_jid_is_hosted(text)`，以相同簽章重建：依 RFC 7622 在第一個 `/` 與其前第一個 `@` 切出網域，以 `lower(normalize(網域, NFKC))`、把 `。` 視為句點並去掉一個結尾句點後與本機網域比對，相同就算本機（呼叫端因此要求憑證，且憑證證明的 JID 必須與傳入的完全相同，localpart 大小寫不同也被拒）；不同時，網域必須是資料庫看得出的 Rust 正規形式，否則回傳 NULL，所有呼叫端都把 NULL 當成拒絕。新的私有函式 `northstar_xmpp_domain_canonical` 檢查 NFC、沒有空的 label、第 3–4 字元不是 `--`（排除 A-label）、每個碼位都在 `northstar_xmpp_domain_code_points()` 之內；IP 位址只接受 PostgreSQL 自己的正規文字，IPv6 zone 一律拒絕。碼位表是 Cargo.lock 的 idna 在七種 label 情境中保持不變的碼位，與 Unicode 15.0 取交集（PostgreSQL 16 的正規化表是 15.0，較新的字元資料庫無法正規化，一律拒絕），共 142,386 個碼位、1,272 個區間；IDNA 會映射、忽略或拒絕的字元都不在表內，所以本機網域的任何其他寫法若折疊不回本機網域，也必定被判為非正規而拒絕。資料庫編碼必須是 UTF8：其他編碼（例如 `initdb --no-locale` 未指定編碼時的 `SQL_ASCII`）讀不了函式裡的 `U+3002` 字面值，migration 套用失敗；migration 註解裡非 UTF8 時拒絕非 ASCII 網域的分支因此不會執行。第一次 CI 的災難復原演練就因此失敗（它的 `initdb` 用 `--no-locale`），演練改以 `--encoding UTF8` 建立叢集，與正式環境的 PostgreSQL 映像相同。對全部碼位做的離線驗證（每個碼位放在 label 中間與 TLD 結尾）：沒有任何非正規輸入通過正規檢查，本機網域的變體沒有一個被判為遠端。db-it 新增 `room::hosted_domain_fold` 三個測試：大小寫、全形、結尾句點與 `。`、軟連字號、A-label、localpart 大小寫等變體都不被當成遠端，且不帶憑證、帶受害者的憑證都無法通過 MUC 授權、`northstar_stream_jid_require` 與兩個 PEP 檢查，也不能以 federated 擁有者保留房間；正規的遠端網域（含 IDN、IPv4、IPv6）照常不帶憑證通過；資料庫中呼叫 `northstar_jid_is_hosted` 的函式正好是上列六個；碼位表的每個碼位都經 `prepare_domainpart` 確認保持不變，idna 升版改變對應時這個測試會失敗。角色 CI 證明 runtime 以這些變體做 MUC 授權、以 federated 擁有者保留房間或訂閱 PubSub 都被拒，正規的遠端 actor 照常通過，兩個私有輔助函式不能執行。 |

本片之後，只有 SQL 權限的 runtime 不能再以本機網域的另一種寫法把本機帳號當成遠端 actor。仍未涵蓋：遠端 actor 本身仍採信 S2S 層（11.5，階段 2 起以對端網域憑證取代）；本機網域的子網域（MUC、PubSub、MIX 服務）仍視為遠端；Unicode 16 以後的字元在 PostgreSQL 升級並重新產生碼位表之前一律拒絕。

### 5.91 S95 盤點：S2S 與元件的對端網域憑證、MUC 遠端分支（migration 0248）

S95 實作認證授權設計第 12 章的第一片。盤點：遠端 actor 的 MUC 分支（`northstar_muc_actor_authorize` 的遠端分支、`northstar_muc_room_reserve` 的聯邦擁有者、`northstar_cluster_muc_occupancy_join` 的 federated occupancy）在 0247 之後只確認 actor 不是本機網域，actor 本身仍採信 runtime；入站 S2S 與元件的連線登記只在記憶體，沒有資料庫租約；聯邦 MUC 的變更在接收的節點上執行，`InboundRouteAuthority::{Federation, Component}` 帶著連線的 `connection_id`；XEP-0198 的 S2S 恢復時擁有者保留原本的 `connection_id`。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-984 | migration 0248 新增 `federation_peer_leases`（每條入站 S2S 或元件連線一列：種類、節點、憑證的 SHA-256 摘要、租約期限）與 `federation_peer_domains`（連線驗證過的網域與方式），兩張表都沒有任何 workload 的表權限。auth 登入的 `northstar_peer_credential_issue` 在連線完成 dialback、SASL EXTERNAL、XEP-0114 握手或 XEP-0225 bind 後建立租約與第一個網域，`northstar_peer_credential_add_domain` 加後續網域；網域必須 `northstar_jid_is_hosted(網域) = FALSE`，本機網域的任何寫法都進不來；存活租約上的重新簽發要求相同種類、相同節點且網域已驗證，並換掉摘要。runtime 只有 `northstar_peer_leases_renew`（只延長本節點、未過期的租約）、`northstar_peer_credential_release`、`northstar_peer_domain_release` 與 `northstar_peer_leases_reap`。私有的 `northstar_peer_credential_domains` 以 `FOR KEY SHARE` 鎖住租約與網域列直到交易結束，`northstar_remote_actor_connection` 回傳證明 actor 網域的連線。三個 MUC 函式以相同簽章重建：憑證參數對本機 actor 是串流憑證、對遠端 actor 是對端憑證，遠端授權記錄 `'remote'` 與連線，聯邦建房要求同一交易內同一擁有者的 `'remote'` 授權，聯邦 occupancy 要求連線相同且 `requested_authenticated_domain` 等於 actor 的網域。Rust：`northstar-auth-postgres` 新增 `PeerCredentialAuthority`（auth 連線池簽發、runtime 續約與釋放）；`S2sHost` 新增三個鉤子，入站 S2S、XEP-0114 雙向與 XEP-0225 bind／unbind 呼叫；節點的 `PeerCredentialTable` 以連線鎖序列化簽發、加網域、釋放與續約，所以記憶體裡的憑證永遠是資料庫最後記錄的那個，斷線時等簽發完成再釋放；新的 `federation-peer-leases` 工作器每輪續約、對續約失敗或簽發失敗的連線重新簽發（不關閉連線）並清除過期租約；`MucHost::federated_muc_peer_credential` 以連線查表，聯邦 MUC 的所有變更路徑與聯邦建房都帶上憑證，occupancy 的每次加入都經授權。db-it 新增 `room::peer_credentials` 五個測試：偽造的、別條連線的、該連線沒驗證過的網域、釋放後、解除網域後、過期後的憑證都被拒；本機網域的五種寫法不能簽發或加入；種類與方式不符、節點不同、長度與期限越界都被拒；元件的握手與 bind 網域各自可證明、unbind 只結束該網域；聯邦建房沒有、偽造或別的網域的憑證都失敗。`room::muc_actor_binding` 與 `room::hosted_domain_fold` 改為遠端 actor 不帶憑證被拒、帶對端憑證通過；資料庫中呼叫 `northstar_jid_is_hosted` 的函式改為 MUC 授權、兩個對端證明、`northstar_stream_jid_require` 與兩個 PEP 檢查。角色 CI 證明 10 個新函式的 EXECUTE 正好分給 auth（簽發兩個）、runtime（四個）或沒有人（四個私有），兩張表沒有 workload 權限；auth 簽發的憑證讓 runtime 只能證明該網域的遠端 actor，不帶、偽造、別的網域、本機帳號與釋放後都被拒，本機網域的寫法不能簽發；runtime 不能簽發、加網域、讀租約或呼叫私有證明，auth 不能續約。 |

本片之後，只有 SQL 權限的 runtime 不能再以任意遠端 JID 在 MUC 中行動：遠端 actor 必須出自 auth 登入記錄過、仍存活的對端連線。仍未涵蓋：PubSub、PEP 與 MIX 的遠端分支（S96）；連線驗證了哪個網域仍由節點的 S2S 層判斷，被入侵的節點仍能替自己的連線宣稱任何非本機網域；設計 12.4 的兩處實作差異（恢復不重新簽發、續約失敗不關閉連線）已更新到設計文件。

### 5.92 S96 盤點：PubSub、PEP 與 MIX 的遠端分支（migration 0249）

S96 實作認證授權設計第 12 章的第二片。盤點：PubSub、PEP 與 MIX 的 capability 都經四個私有證明函式決定 actor：`northstar_stream_jid_require`（PubSub 的變更、PEP 擁有者、MIX 的頻道、參與者、邀請、撤回與 MIX-PAM 的銷毀移除）、`northstar_mix_participant_require`（以參與者 UUID 指定的 MIX 變更）、`northstar_pep_subscriber_require` 與 `northstar_pep_subscription_actor_require`（PEP 訂閱的建立、綁定與刪除），四者在 0244、0245 對遠端 actor 都不要求憑證。Rust 的遠端入口：S2S 的 PubSub IQ（`handle_pubsub_request`）、聯邦 PEP 訂閱（`federated_pep_subscription`）、聯邦 MIX IQ（`dispatch_channel_iq`）與聯邦 MIX 訊息（`process_channel_message`，遠端參與者的撤回會走 `northstar_mix_message_tombstone`），全部在接收的節點上同步執行，`connection_id` 在 `route_inbound_for_connection` 與 `route_inbound_component` 都已知。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-985 | migration 0249 以 `CREATE OR REPLACE` 重建四個私有證明函式，簽章與所有 capability 的簽章都不變：遠端 actor 要 `northstar_remote_actor_connection(actor, 憑證)` 找到驗證過該網域的存活連線；未知參與者帶憑證時，憑證必須證明一條串流或一條存活的對端連線；PEP 訂閱的刪除不帶憑證一律拒絕。Rust：`route_inbound_mix`、`route_inbound_iq` 與 `InboundPepRequest` 帶上 `connection_id`，`InboundHost::federated_mix_iq`／`federated_mix_message`／`handle_pubsub_request` 多一個連線參數；節點以 `PeerCredentialTable` 查出該連線的憑證，轉成 `PubSubActorCredential` 或 `MixActorCredential` 傳給 `pubsub::handle_request`、`federated_pep_subscription`（`PepSubscriptionActor` 新增 `peer_credential`，`credential()` 依有無本機帳號選串流或對端憑證）、`federated_mix_iq` 與 `federated_mix_message`。db-it 新增 `room::peer_credentials::remote_pubsub_pep_and_mix_actors_need_their_peer_credential`：三個證明函式對沒有、偽造、別條連線的、未驗證網域、本機帳號、釋放後與過期的憑證都拒絕，未知參與者的偽造憑證也拒絕；`room::hosted_domain_fold` 改為遠端 actor 不帶憑證被 `northstar_stream_jid_require` 拒絕、帶對端憑證通過，呼叫 `northstar_jid_is_hosted` 的函式剩 MUC 授權、兩個對端證明與 `northstar_stream_jid_require`；PEP 的 incarnation 測試以對端憑證訂閱遠端訂閱者；PubSub 與 MIX 的 fixture 原本讓遠端 actor 不帶憑證（92 個測試），改為出示 `support::remote_peer()`：一條驗證過各個遠端測試網域的共用對端連線，記錄本機網域與每次 migrate 時重新簽發。角色 CI 證明 runtime 只帶遠端 JID、帶偽造或別的網域的憑證、連線釋放後都不能以遠端 actor 訂閱 PubSub，帶 auth 登入簽發的憑證才能；角色 CI 既有的 PubSub 與 MIX walk 中 `@remote.invalid` 的 actor 改為出示 auth 登入替 remote.invalid 簽發的對端憑證（`issue_ci_remote_peer`）。第一次推送的 CI 顯示 MIX 聯邦 runtime 失敗：遠端的 MIX 回應走 XEP-0288 bidi 的出站連線送回，S95 只替入站連線簽發，這條連線沒有憑證，資料庫以 42501 拒絕後連線被關閉；修正為出站連線協商 bidi 時替目標網域簽發，連線結束時釋放。 |

本片之後，認證授權設計 11.3 與 12.5 列為綁定的 capability 都要求資料庫證明過的 actor，路線圖的 G 標為完成。殘餘記在 `ARCH-DB-ROLE`：stanza 內容（訊息本文、PubSub payload、表單）由 runtime 驗證；聯邦政策、允許與封鎖清單、元件的 `allowed_domains` 在 runtime；入站 S2S 是否通過驗證仍由節點判斷，持有 auth 連線秘密的節點程序仍能替自己的連線宣稱非本機網域；12.6 與 11.3 的不綁定列（群組訊息、presence、遞送、扇出、工作器、MIX-PAM 的完成與回滾、聯邦 presence 與名冊）維持採信呼叫端。

### 5.93 S97 盤點：叢集故障競態的單機證據（路線圖 H 第一部分）

S97 替 `ARCH-CLU` 與 `ARCH-CLU-DEGRADE` 的宣稱補上單機可重現的證據。盤點（[叢集故障證據](cluster-fault-evidence.zh-TW.md)）：直訊提交的轉換閘與准入矩陣只有不連資料庫的單元測試；fence 只有直接呼叫函式的測試，`message::commit_authorization` 用的是假叢集；COMMIT 結果未知只以假的 future 測過，整個 repo 沒有用到 `pg_cancel_backend` 或 `pg_terminate_backend`；`durable_direct_only` 從未在執行期跑過（`cluster-wsl.sh` 只跑 `fail_closed`）；撤銷 worker 本身、它的 2 秒預算與關鍵 worker 停機都沒有測試，只有 `fence_all` 與 SQL 層的佇列測試。需要隔離 VM 的故障矩陣屬於 K 的 `EXT-CLUSTER`，不在本階段。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-986 | 新增 `docs/architecture/cluster-fault-evidence.zh-TW.md`：逐條列出兩項的宣稱（D1–D8、C1–C7）、實作位置、原有證據、本階段新增的測試與狀態，以及仍需 VM 或兩個真實程序的項目。 |
| WP-987 | `northstar-cluster` 新增 `test-support` 功能（`ClusterHealthFixture`：真實的健康狀態機與直訊提交閘、綁定確切程序權威的 `ClusterAdmission`、撤銷權威，不連 Redis；注入 Redis 命令失敗，並依維護流程開始調和、重建 listener 世代、完成調和）。db-it 新增 `cluster` 模組的 7 個測試：同一網域的兩個實例共用一個隔離 schema，真實准入經組合根相同的綁定接到 `PostgresMessageRepository`，撤銷 worker 以節點相同的登記方式（`Critical`、10 秒）受監督；故障來自注入點、`pg_cancel_backend`／`pg_terminate_backend`、持鎖交易與在 `COMMIT` 前後切斷連線的本機 wire proxy，等待都由 `pg_blocking_pids` 或 `pg_stat_activity` 證明。`scripts/cluster-fault-db-wsl.sh` 在 `abuse-delivery` 分片逐一執行，失敗時保留完整輸出與 `pg_stat_activity`。COMMIT 回覆遺失的測試找到一個延遲：已提交的列保留最初的 live 預留（60 秒），replay 領不到，喚醒的節點判定佇列不空後延後 300 秒；C2S 的 prepared 路徑、相容路徑與 S2S 入站在結果未知時對訊息自己的預留呼叫 `rearm_unrouted_live_direct`，沒有列時不寫任何喚醒。`direct_continuation_tests` 改為 COMMIT 回覆遺失時期待一次確切的 rearm。 |
| WP-988 | `src/node/peer_credentials.rs`：`domain_released` 在 `release_domain` 失敗時只丟掉憑證，下一輪續約在租約仍存活時重新簽發，0248 的簽發只換摘要，被 unbind 的網域仍證明得了。連線改為記住尚未成功釋放的網域，續約輪或之後的 bind 重新簽發前先重試釋放，全部成功之前不簽發；同一網域再次 bind 時移出清單。新增 `PeerCredentialPort`，單元測試以 0248 的語義建模並注入釋放失敗（3 個）。 |
| WP-989 | 文件：`KNOWN_ISSUES` 的兩項寫明單機證據與仍需 VM 的部分（不關閉），本節、路線圖 S97 與 H 列、目標架構、CHANGELOG。 |

本階段之後仍沒有證據的：兩個真實程序在 `durable_direct_only` 下的 Redis 故障與跨程序恢復重播、直訊喚醒迴圈的 1 秒輪詢本身、10 秒 watchdog 由真實故障觸發、NOTIFY 連線中斷，以及 K 的 `EXT-CLUSTER` 全部項目。撤銷 worker 逾時後放棄的 ACK 仍會在鎖釋放後於後端完成；因為撤銷先於 ACK，這是安全的，測試把它固定下來。

### 5.94 S98 盤點：跨節點事件的可靠性與 MUC groupchat 補洞（路線圖 H 第二部分，第 1 片，migration 0250）

S98 開始 `ARCH-CLU-VOLATILE`。盤點（[叢集跨節點事件的可靠性](cluster-reliability.zh-TW.md) 第 2 節）：一般 MUC groupchat 在准入交易內寫入封存並擷取確切受眾，提交後以 fire-and-forget 的 `MucBroadcast` 信封送到各節點，Redis 遺失信封時收件節點沒有任何偵測，房客只能靠重新加入或 MAM 查詢看到；加入的歷史投影與之後擷取受眾的准入在房間授權鎖上排序，但兩者之間沒有可比對的位置。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-990 | 新增 `docs/architecture/cluster-reliability.zh-TW.md`：傳輸原語、逐類事件的持久性、遺失時使用者看到什麼與收斂方式；依已決定的分類原則寫出四片設計與決定 D1–D17、不承諾的事與殘留。 |
| WP-991 | migration 0250 新增 `muc_groupchat_sequences`（每房間一個計數）與 `muc_groupchat_ledger`（序號與封存列 id，不存內容），兩表都不對任何角色開放；五個 runtime capability：`northstar_muc_groupchat_sequence_allocate`（准入交易內分配序號，只接受同一房間、本交易剛寫入、種類為 discussion、retraction 或 moderation 的封存列，並把房間的紀錄修剪到 10,000 列）、`_observe`（加入交易內以 share 鎖讀序號）、`_heads`（一次最多 256 個房間）、`northstar_muc_groupchat_repair_read`（一次最多 256 個序號，只回傳沒被撤回或顯示變更的封存 stanza）與 `northstar_muc_groupchat_ledger_reap`（每次最多刪 5,000 列超過 15 分鐘的紀錄）。Rust：`LiveAudience` 改為帶 `GroupchatSequence` 的結構，兩個 discussion 准入與即時撤回在擷取受眾前分配序號；`MucJoinProjection` 帶加入時的序號；第 2 版信封加上 `groupchat` 欄；`northstar-room-core` 的 `MucGroupchatCursors` 為每個本地房客路由（房間、暱稱、full JID、連線、occupancy epoch）記錄 `delivered_through` 與其上最多 512 個已送序號，即時投遞（本機與 listener）先問游標；加入流程在路由可投遞前登記游標，其他路由在第一個序號時建立；`room-application` 的 `groupchat_repair::repair_round` 清掉不存在的路由、批次讀取房間序號、對連續兩輪落後同一目標的路由讀取一次封存並依序補送（`set_to` 加 XEP-0203 `<delay/>`）；叢集節點的 `muc-groupchat-repair` worker 每 2 秒一輪、每 30 輪清理紀錄，計數器輸出為 `xmpp_cluster_muc_groupchat_{repaired,unrecoverable,duplicates_dropped,gaps_skipped}_total`。db-it 新增 `room::groupchat_sequence` 的 3 個測試：遺失的撤回從封存補送一次並帶 `<delay/>`、遺失的未封存訊息計為不可補送、晚到的即時信封被當成重複丟掉；回滾不留空號、加入等待未提交的分配後才讀到序號；每房間 10,000 列的修剪、讀取的上限（資料庫也拒絕超過 256 個房間）與分批清理。`room::muc_join_continuity` 斷言加入投影帶上序號。角色 CI 證明 runtime 能走完五個 capability、不能直接讀寫兩張表，capability manifest、migration 版本檢查、角色邊界檢查、worker 清冊與 MUC 測試清單同步更新。 |

本片之後，一般 MUC groupchat 的即時扇出遺失時會在幾秒內從封存補送，同一個連線最多收到一次（由節點記憶體內的游標判斷，節點重啟後游標重建）。殘留記在設計文件第 7 節：沒有封存的 groupchat（關閉 logging 的房間）只偵測不補送；跨節點 SM resume 的暫停空窗與沒有經加入流程登記游標的路由在第一個序號之前的遺失不會被偵測；落後超過 15 分鐘的序號讀不到，計為不可補送。

### 5.95 S99 盤點：名冊推送與訂閱請求的對帳（路線圖 H 第二部分，第 2 片，migration 0251）

S99 實作設計 4.2。盤點：跨節點的名冊推送與訂閱請求都是 request／ACK 的 Redis 信封，背後的名冊 journal 與待處理請求列已經持久。資源的 `RosterSyncGate` 只在下一則推送到達、版本不連續時才從 journal 補洞，之後沒有推送就一直停在舊版本；訂閱請求只在資源上線時重播，上線期間遺失的請求要到下次登入才看到。叢集對端送來的即時請求沒有待處理列的建立時間，所以每次上線的已送集合認不出它。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-992 | migration 0251 新增 runtime capability `northstar_roster_reconcile_heads(uuid[],int8[])`：一次最多 512 個帳號，帶各自的認證世代，回傳認證世代相符且未停用帳號的 `roster_version`，以及建立至少 60 秒（資料庫時鐘）的本機與聯邦待處理請求的筆數、最新建立時間與截止點，不回傳請求內容。Rust：`northstar-roster-core` 的 `RosterSyncGate::reconcile` 比較讀到的版本與游標，第一次落後只記下、下一輪仍落後就進入既有的修補 flush，`next_flush_batch` 在沒有緩衝推送時也依目標版本補洞，每批最多 512 個版本；`northstar-stream` 的每次上線已送集合加上即時鍵（請求者 bare JID 與 stanza `id`）與上一次處理的摘要，`deliver_pending_subscription` 依路徑記錄或比對即時鍵，叢集 listener 投遞 `SubscriptionPresence` 的 subscribe 時以 `deliver_live_subscription_request` 在同一把鎖內投遞並記錄；待處理請求重播抽成共用函式，新增只重播截止點以前請求的 `replay_aged_pending_subscriptions`，`ReplayTarget::with_pending_route` 讓節點層的呼叫端指定確切路由；`northstar-roster-application` 新增 `RosterReconcileRepository`，`northstar-roster-postgres` 實作；`northstar-cluster` 新增 `roster_reconcile` worker（每 30 秒、同時最多 8 個重播，經資源的 post-action 執行），計數器 `xmpp_cluster_roster_reconcile_repairs_total` 與 `xmpp_cluster_subscription_reconcile_replays_total`。單元測試涵蓋 gate 的兩輪判斷、長落後分批補完、flush 進行中不動，以及即時鍵的記錄與跳過。db-it 新增 `session::roster_reconcile` 的 4 個測試：遺失的訂閱請求在變舊後重播一次、同一摘要不再讀取、新的上線再送一次；即時送達的請求不再重播給同一個連線、沒收到的資源會收到；名冊游標落後兩輪後排定從 journal 補到最新版本、過期認證世代的資源不讀取；讀取的上限（資料庫也拒絕超過 512 個帳號與長度不符的陣列）、未滿 60 秒的請求不計入、停用帳號不回傳。角色 CI 證明 runtime 可以呼叫且只有 runtime 可以呼叫、超過 512 個帳號以 22023 拒絕；capability manifest、migration 版本檢查、角色邊界檢查、worker 清冊與名冊 presence 測試清單同步更新。 |

本片之後，名冊推送遺失時資源約 30 到 90 秒內從 journal 補到最新版本；訂閱請求遺失時，已上線的資源在請求建立約 60 到 90 秒後收到重播，同一個連線不會收到兩次。subscribed、unsubscribe、unsubscribed 通知本身仍不補送（殘留 R5），沒有 `id` 或重複使用 `id` 的第二次請求見殘留 R7。

### 5.96 S100 盤點：MUC 私訊、voice 請求與拒絕邀請的 outbox（路線圖 H 第二部分，第 3 片，migration 0252）

S100 實作設計 4.3。盤點：私訊、voice 請求與拒絕邀請都經 `send_addressed`／`publish` 送到一個確切路由；目標在本節點時直接投遞，在其他節點時以 fire-and-forget 的信封送到房間的每個節點，只有擁有該路由的節點投遞。三者都沒有封存或其他持久來源，Redis 遺失信封就沒有任何偵測；邀請本身另有確認與離線保存，不在本片。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-993 | migration 0252 新增 `cluster_muc_private_outbox`（每個跨節點投遞一列：確切路由、目標節點、stanza、真實寄件者、120 秒期限、嘗試次數與下次嘗試時間）與 `cluster_muc_private_receivers`（會確認的節點與續約期限），兩表都不對任何角色開放；`cluster_muc_occupancies(occupant_incarnation)` 加索引；五個 runtime capability：`northstar_muc_private_outbox_enqueue`（路由必須是另一個節點的 active 或 suspended occupancy、該節點在接收者清單上、全叢集 20,000 列與每節點 5,000 列以內，才插入並回傳目標節點）、`_ack`（每次最多 256 列、只確認送到呼叫節點的列）、`_claim`（每次最多 256 列、`SKIP LOCKED`、退避 2、4、8、16 秒）、`_reap`（每次最多 5,000 列過期的列）與 `northstar_muc_private_receiver_renew`。Rust：`room-application` 新增 `MucPrivateOutboxRepository`，`room-postgres` 實作；節點的 `publish_muc_cluster_private_message` 與聯邦版本先嘗試 outbox，收下時只以 `ClusterManager::send_muc_private_to_node` 把帶 `outbox_id` 的信封送到目標節點，不收時照舊；`northstar-cluster` 的 listener 把私訊投遞拆成 `deliver_private`，回傳已投遞、已丟棄（路由不在、角色不符、重複）或重試（佇列滿、讀 moderator 失敗），前兩者放進確認佇列；新增 `muc_private_outbox` 模組：每條連線記住最近 256 個、120 秒內的 outbox id，確認佇列上限 4,096；`muc-private-outbox` worker 每秒批次確認並重送到期的列，每 30 秒續約接收者並清理過期列；計數器 `xmpp_cluster_muc_private_{resent,expired,duplicates_dropped}_total`。單元測試涵蓋每條連線的上限與確認佇列的上限。db-it 新增 `room::private_outbox` 的 2 個測試：接收者未註冊、路由在本節點時不進 outbox；遺失的投遞到期後被認領重送並退避，同一條連線第二次收到時當成重複並確認，只有目標節點能確認且只能確認一次，確認後不再重送；路由不是現行 occupancy、目標節點未續約、每節點 5,000 列已滿時不收，過期的列不再認領並分批清理，認領與確認的上限（資料庫也拒絕超過 256 個 id）。角色 CI 證明 runtime 能走完五個 capability、不能直接讀寫兩張表；capability manifest、migration 版本檢查、角色邊界檢查、worker 清冊與 MUC 測試清單同步更新。 |

本片之後，跨節點的私訊、voice 請求與拒絕邀請在 Redis 遺失信封時，於 120 秒內重送，同一條連線最多收到一次。殘留記在設計文件第 7 節（R8）：已交給連線佇列之後才遺失的、outbox 不收時與 120 秒內仍未送達的投遞不會再送。

### 5.97 S101 盤點：幽靈上線以工作階段租約收斂（路線圖 H 第二部分，第 4 片，migration 0253）

S101 實作設計 4.6，H 的第二部分完成。盤點：一般上線與離線廣播以確切控制（`AvailablePresence`、`UnavailablePresence`、`TeardownUnavailable` 等，帶來源的 account、連線與 full JID）送到每個收件路由，presence 內容刻意不持久；離線遺失時聯絡人一直顯示上線。工作階段是否存在已記在 `deployment_session_leases`（full JID 唯一，SM resume 換連線時保留租約，暫停中的可恢復工作階段仍持有租約）。使用者授權由 Claude（雲端工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-994 | migration 0253 新增 runtime capability `northstar_session_leases_alive(text[])`：一次最多 2,048 個 full JID，只回傳仍有未過期租約的 full JID，不回傳帳號、連線或時間。Rust：`northstar-stream` 新增 `local_routes::remote_presence::RemotePresenceWatch`（每資源最多 1,000 個聯絡人；新的上線歸零、離線移除、連續兩輪不在就回傳並移除），`OnlineSession` 新增 `remote_presence`；叢集 listener 在帶來源的確切 presence 交給連線佇列後記錄或移除聯絡人；`northstar-session-application` 新增 `SessionLivenessRepository`，`northstar-session-postgres` 實作；`northstar-cluster` 新增 `presence_liveness` worker（每 60 秒），對連續兩輪沒有租約的聯絡人送出合成的 `<presence type='unavailable'/>`，計數器 `xmpp_cluster_presence_ghosts_cleared_total`。單元測試涵蓋兩輪判斷、新上線歸零、離線移除與每資源上限。db-it 新增 `session::presence_liveness` 的 2 個測試：沒有租約與租約已過期的聯絡人在第二輪送出一次離線，仍有租約的保留，登出後的聯絡人兩輪後送出、之後不再重送，新上線讓計數重來；讀取的上限（資料庫也拒絕超過 2,048 個）與只回傳存活的 full JID。角色 CI 證明 runtime 可以呼叫且只有 runtime 可以呼叫、超過 2,048 個以 22023 拒絕；capability manifest、migration 版本檢查、角色邊界檢查、worker 清冊與名冊 presence 測試清單同步更新。 |

本片之後，經叢集傳來的同網域聯絡人離線廣播遺失時，最長約三分鐘內顯示離線。H 的第二部分的最終分類見設計文件第 8 節；殘留記在第 7 節（R1–R9）與 `ARCH-CLU-VOLATILE`。

### 5.98 S102 盤點：PubSub 與 PEP 通知的收件資源（路線圖 H，殘留 R3）

S102 處理[叢集跨節點事件的可靠性](cluster-reliability.zh-TW.md)的殘留 R3，設計與決定見該文件 4.8（D23–D27）。盤點：`notification_delivery.rs` 的 `route_service_message` 與 PEP 的 `route_message` 在本機有任一資源接受時不送遠端，本機沒有時遠端節點依序嘗試、第一個接受的就停；`route_children` 帶 show 清單（presence-based 與 digest）時只看本機資源，叢集中只有剛好由持有該資源的節點認領 outbox 列才送得到。送到 bare JID 時本機與遠端都交給每個可路由資源，包括尚未送出 initial presence 與優先權為負的，與一般 C2S headline（RFC 6121 8.5.2.1.1）不同。Duet 額度用完，本片由 Claude（本機工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-995 | `northstar-pubsub-xmpp`：新增 `fan_out_to_remote_nodes`，對 `remote_nodes` 列出的每個節點各送一次、不因接受而停，某個節點失敗而另一個已接受時只記錄警告；`route_service_message`、`route_children`（含 show 清單的分支）與 PEP `route_message` 都在本機投遞後再分送遠端，結算沿用 `notification_requires_retry`（任一接受即確認，只有政策抑制時終結，其餘重試）；新增 `bare_recipient_eligible`，送到 bare JID 時只交給可用且優先權非負的資源。`PubSubNotificationPorts::send_pubsub_notification` 多一個 show 清單參數。`northstar-cluster`：`send_pubsub_notification` 對 bare JID 設 `available_nonnegative_only`，並在信封加上 `pubsub_show_values`（只在有 show 清單時），寄件端與收件端都只接受 XEP-0060 的 6 個狀態值、PubSub 事件、volatile 契約、非 Carbons、非確切控制；收件節點只把這類通知經通知政策的路徑交給 `<show/>` 在清單內的資源。`northstar-session-core` 的 `SessionShowState` 新增 `is_show_value` 與 `matches_show_values`，PubSub 與叢集共用。單元測試：PubSub 8 個（本機接受後仍送每個遠端節點、bare JID 跳過未上線與負優先權的資源、沒有符合資源時重試、full JID 不看 presence、show 清單隨遠端分送、遠端只回重試時重試、遠端政策抑制時終結、本機政策抑制時仍送遠端），叢集 listener 2 個（show 清單的解析與拒絕、依狀態過濾）。 |

本片之後，收件者的資源分散在多個節點時每個節點都會收到 PubSub 與 PEP 通知，presence-based 與 digest 的通知不再要等持有資源的節點剛好認領 outbox 列。不需 migration，叢集協定版本仍是 13；同一版本內滾動更新時，舊節點不認得 `pubsub_show_values`，會把 presence-based 通知交給它的全部資源（D27）。

### 5.99 S103 盤點：兩個真實程序的故障證據（路線圖 H 第三部分）

S103 補上[叢集故障證據](cluster-fault-evidence.zh-TW.md)第 5 節列為缺口的兩個真實程序證據，結果記在同文件第 6 節。盤點：`scripts/cluster-wsl.sh` 已在 CI 的 `heavy-runtime-envelope` 啟動兩個 `northstar-server` 程序、一個 Redis（經夾具的 TLS 前端 `scripts/test-redis-tls-unix-relay.py`）與一個 PostgreSQL，但只跑 `fail_closed`，也沒有辦法讓一則信封在 Redis 與收件節點之間遺失；S98–S101 的補送只有 db-it 與單元測試。groupchat 的 volatile 扇出與 MUC 私訊 outbox 只發布、不等 ACK，名冊推送、訂閱請求與 presence 的確切控制要等收件節點的簽章 ACK，逾時（2 秒）會令寄件節點記錄控制面失敗。故障一律在程序外注入；不新增程序內掛鉤。本片由 Claude（本機工作階段）實作並直接推送 dev；本機以既有的 `target/ci-tools` Redis 8.0.6 與 loopback PostgreSQL 17 跑完整的 `cluster-wsl.sh`。

| WP | 內容 |
| --- | --- |
| WP-996 | `scripts/test-redis-tls-unix-relay.py` 新增 `--drop-control <dir>`：Redis 往用戶端的方向逐個 RESP 值轉送（不是 RESP 時改為原樣轉送），驅動程式以原子改名放入 `<name>.rule`（頻道、1–4 個必須出現的字串、次數），前端回報 `.armed`／`.rejected`，丟掉符合的 Pub/Sub 訊息後回報 `.dropped`；自測涵蓋拆在多次讀取的值、巢狀陣列、RESP3 push、其他頻道與用完的規則不受影響、格式錯誤的規則被拒。`scripts/cluster-wsl.sh` 讓節點使用的必要 mTLS 前端開啟這個目錄，節點的失敗策略改由變數決定；在既有的 `run` 與 `faults` 之間執行新的 `scripts/cluster-reliability-wsl.py refill`，`faults` 之後以 `durable_direct_only` 重啟兩個程序並執行 `degraded`。`refill`：第一段遺失 groupchat 與 MUC 私訊，兩個節點都保持健康、`xmpp_cluster_degraded_transitions_total` 不變，收件節點從封存補送 groupchat（帶 `<delay/>`）、outbox 重送私訊；第二段同時遺失名冊推送、訂閱請求與 unavailable presence，寄件節點的降級計數增加後恢復，收件節點分別由名冊 journal、待處理請求與工作階段租約收斂；每種補送晚於遺失、3 秒內不重複，對應的計數器增加。`degraded`：Redis `SIGSTOP` 後兩個節點進入 `durable_direct_only`、readiness 503，volatile 與 full JID 的 chat 被拒且不入離線佇列，bare chat 只進離線佇列；終止兩個程序的 LISTEN 連線後恢復 Redis，這則 chat 送到另一個程序上收件人原本的連線一次，離線佇列清空，兩個程序重建 LISTEN。 |

本片之後 H 的程式面完成：單機故障競態（S97）、跨節點可靠事件（S98–S102）與兩個真實程序的證據（S103）都在 CI 執行。非對稱分區、split-brain、滾動升級、managed failover、RPO／RTO 與規模負載需要隔離 VM，屬於路線圖 K 的 `EXT-CLUSTER`；在那之前 `ARCH-CLU`、`ARCH-CLU-DEGRADE` 保持開放，多節點模式維持 `Experimental`。

### 5.100 S104：移除兩個 RustSec 例外（路線圖 J）

盤點：`.cargo/audit.toml` 忽略 RUSTSEC-2026-0459、0543、0542，`deny.toml` 有 0543 與 0542 的例外。crates.io 的 sparse index 顯示 SQLx 0.9.1 的 `sqlx-sqlite` 允許 `libsqlite3-sys` `<0.41`（0.9.0 為 `<0.38`），`object_store` 0.14.3 移除 humantime，但 chrono 仍是必要依賴。上游變更中與本專案相關的：SQLx 0.9.1 對不符合 `<版本>_<描述>.sql` 的 migration 檔名報錯（`migrations/` 全部符合），並修正 `PgListener::try_recv`、在 `BEGIN` 被取消時回滾、未 LISTEN 的連線忽略通知等 PostgreSQL 行為；`object_store` 0.14.3 的 MSRV 升到 1.95（工具鏈 1.97.1），S3 list 改為依 HTTP 狀態對應錯誤（`northstar-upload-storage` 不呼叫 list，只比對 get／head／delete 的 `NotFound`）。使用者在 2026-12-23 批准版本與下載。本片由 Claude（本機工作階段）實作並直接推送 dev。

| WP | 內容 |
| --- | --- |
| WP-997 | 工作區最低版本 `sqlx = "0.9.1"`、`object_store = "0.14.3"`。Cargo.lock：sqlx、sqlx-core、sqlx-macros、sqlx-macros-core、sqlx-mysql、sqlx-postgres、sqlx-sqlite 由 0.9.0 升到 0.9.1，`libsqlite3-sys` 0.30.1→0.40.0（只記在 lock、不連結），`object_store` 0.14.1→0.14.3，quick-xml 0.41.0→0.42.0，libc 0.2.189→0.2.192；新增 parking_lot 0.13.0、parking_lot_core 0.10.0、lock_api 0.5.0、base64 0.23.1（與既有版本並存，`multiple-versions = "warn"`），以及只在 Redox 或 Apple 平台編譯的 libredox 0.1.25、redox_syscall 0.9.5、objc2-core-foundation 0.3.2、objc2-system-configuration 0.3.2；移除 humantime。共 492 個套件。`.cargo/audit.toml` 只忽略 RUSTSEC-2026-0543，`deny.toml` 移除 0542 的例外；fuzz 工作區的 libc 對齊 0.2.192。本機驗證：fmt、workspace clippy（`-D warnings`）與 workspace 測試（3,782 個通過，912 個 ignored 由 CI 的專用腳本執行）。 |

### 5.101 S105：0.3 的使用者可用性

使用者在 2026-12-23 要求 0.3 是「幾乎能正常使用的版本」：CI 綠燈不夠，一般使用者要能註冊、加聯絡人、傳訊息、重新整理後繼續用。做法是在 loopback 上以接近發行包的目錄（執行檔、`.env`、`web/`、PostgreSQL 17）實際操作網頁端與隔離設定檔的 Gajim 2.6.0（系統已安裝的套件），把遇到的問題逐一修正；共記錄 54 項，其中會擋住使用者的是：Gajim 無法註冊、網頁重新整理後對話全部消失、讀過第一則訊息但沒有回覆的瀏覽器從此無法登入、首則訊息必須先比對指紋、網頁建立的群組只有擁有者能發言、網頁與 Gajim 無法互讀。本片由 Claude（本機工作階段）實作並直接推送 dev。新增 migration 0254；沒有相依套件或叢集協定變更。

| WP | 內容 |
| --- | --- |
| WP-998 | XEP-0077：接受客戶端把整張註冊表單（標題、說明、`required`、沒有值的選填欄位）送回，仍拒絕重複欄位、多值與外來元素；表單寫出密碼規則，拒絕時附說明文字。`PUBLIC_URL` 是純 HTTP 的 loopback 時，同一埠的其他 loopback 名稱也是允許的來源，被拒的 WebSocket 來源會記錄。Bind 2 重設連線不再讓 PostgreSQL 警告。 |
| WP-999 | OMEMO 的訊息金鑰只能用一次，封存因此不能重讀：解密後的訊息改存在瀏覽器的 IndexedDB，以同一設定檔中不可匯出的金鑰密封，設定中可關閉，移除裝置時清除。登入時補收離線期間的訊息、封存先取最新一頁、斷線以遞增間隔重連、訊息送往寫下它的對話、日期本地化。`web/omemo-sessions.js` 在解密時隔離工作階段，並修復既有的損壞紀錄（vendored libomemo 會弄壞同一裝置落敗的工作階段，之後該裝置登入被拒）。 |
| WP-1000 | 網頁建立的群組改為僅限成員、非匿名、持久的私人房間；加入邀請（直接與中介）、成員清單、移除成員、帳號書籤；聯絡人請求與邀請改為可接受或拒絕的卡片。 |
| WP-1001 | 首次使用即信任：裝置的第一把金鑰自動接受，直到該聯絡人有一個已驗證裝置；金鑰改變仍阻擋，已不信任者維持不信任。設定可修改密碼，補齊翻譯，登入頁可捲動。瀏覽器 E2E 腳本重新跑到最後。 |
| WP-1002 | 網頁端以同一個裝置同時公布 OMEMO 2 與 0.3（`eu.siacs.conversations.axolotl`），兩者的 prekey、工作階段、身分與信任分開存放；每個對方裝置以它公布的最新版本收件。`web/omemo-axolotl.js` 負責舊版線上格式，`web/omemo-encoding.js` 是兩版共用的嚴格讀取。舊版沒有經認證的寄件者、房間與時間，因此送達回條與信任訊息只在 OMEMO 2 中使用。改變的模組帶新網址，`check-web-auth` 要求每個模組只有一個網址。 |
| WP-1003 | REST 冪等租約：登入、註冊、改密碼遇到短暫鎖競爭後歸還租約，不再讓重試等 180 秒。 |
| WP-1004 | WebSocket 與 BOSH 送出的節沒有外層 stream 可繼承命名空間；邊界在送出時補上 `jabber:client`。 |
| WP-1005 | 靜態網頁檔一律 `Cache-Control: no-cache`，升級後不混用兩版檔案。 |
| WP-1006 | 房間封存的設定欄位由 `muc#roomconfig_enablelogging`（XEP-0045 的公開日誌）改為 `muc#roomconfig_enablearchiving`。Gajim 對自己建立的私人房間一律關閉前者，這些房間因此沒有封存，離線成員收不到訊息。設定表單的欄位都有標籤。 |
| WP-1007 | 給過註冊表單的串流，從第一張表單起最多有 300 秒可填寫（原本靜默 15 秒或連線 30 秒即以 `policy-violation` 關閉），再次索取不延長；期間對伺服器的 XEP-0199 ping 會得到回覆（Gajim 靜默約一分鐘後送出，原本以 `not-authorized` 關閉串流）。錯誤回覆中被清空的秘密欄位保留型別、標籤與 `required`，客戶端不再以明文顯示重填的密碼；所有 `text-private` 欄位與房間密碼都會清空。 |
| WP-1009 | 恢復的串流（XEP-0198）補上錯過的名冊變更。原本恢復後的名冊推送閘門不知道客戶端持有的版本，第一個名冊變更就以「強制重新同步」關閉連線，正在處理的要求（例如接受聯絡人）隨之遺失。migration 0254 在 SM 檢查點記錄串流已收到的名冊版本：只在送出佇列已空時更新，因此永遠是下限，客戶端可能重複收到推送但不會漏掉。恢復時閘門先關上，重播之後送出這個版本以來的變更，再放行即時推送；沒有記錄的版本（舊版留下的串流）送出目前整份名冊一次。欄位沒有授權，只能由兩個 capability 對確切的串流或 claim 存取。 |
| WP-1010 | 靜態網頁檔只在瀏覽器持有的時間與安裝的檔案完全相同時回覆 304。檔案服務原本接受任何較新的時間，因此安裝的檔案時間較早時（例如以原始碼目錄換成發行包），瀏覽器重新整理也一直停在舊頁面。 |
| WP-1011 | 網頁端：(1) vendored libomemo 寫出剛建立的工作階段時，鍵的順序與重新讀入後不同，本機狀態檢查把它當成不合規而拒絕，只讀過第一則訊息就離開的瀏覽器從此無法登入（0.2.0 也有）；現在比較內容而非順序。(2) 讀取伺服器公布的 `idle-seconds`（XEP-0478），靜默達三分之一時送出 `<r/>`，沒有回應就放棄連線並恢復；網路恢復或頁面重新可見時立即檢查。原本閒置五分鐘即被關閉且不能恢復，並離開所有群組。(3) 已驗證聯絡人的新裝置提示作出信任決定，不再顯示缺少金鑰。 |
| WP-1012 | [由 0.2.0 升級的說明](../UPGRADE_FROM_0.2.0.md)：先遷移、再執行 `reconcile-database-roles.sh --apply`（建立 `northstar_storage` 與 `northstar_auth` 並套用授權）。原本文件寫的相反順序在 0.2.0 的資料庫上會失敗；工具現在提示先執行遷移，維運手冊、角色文件與發行清單一併改正。 |
| WP-1013 | 靜態檢查：實驗目錄以一行原始碼定位的瀏覽器安全測試保持唯一；已收到名冊版本的測試移到 `protocol/tests/`，協定模組維持單一測試模組。 |
| WP-1014 | BOSH 重播測試以含命名空間的節填滿回應預算（WP-1004 之後缺少的命名空間會補上並計入）。 |
| WP-1015 | WP-1003 的資料庫測試列入 `auth-admin-db-wsl.sh`，CI 因此實際執行它。 |
| WP-1016 | 叢集：房間私訊的 outbox 列由收件人所在節點自己認領時，直接在本節點投遞並確認。原本 worker 呼叫只接受其他節點的發送函式，錯誤被忽略、嘗試次數照算；兩個 worker 都是每秒一輪，同一節點容易連續搶到。CI 的雙節點補送情境偶發失敗由此而來。 |
| WP-1017 | `northstar-c2s` 的寫入事件測試保留第二個 tracing 訂閱者：程序中只有一個時，`tracing` 只問第一個到達事件的執行緒，平行測試會把事件整個關掉（舊版 1,500 次中失敗 4 次）。 |
| WP-1008 | CHANGELOG、README、XEP 矩陣、客戶端矩陣、責任表與架構文件。 |

放寬的安全預設：WP-1001 之前網頁端在使用者比對指紋前不送出訊息，現在說謊的伺服器可以在第一次接觸時換掉金鑰而不被發現，直到使用者比對指紋；WP-999 之前瀏覽器不留解密後的內容，現在留在同一設定檔中（登出不清除，時間欄位未加密）。兩者寫在 README 與 CHANGELOG。

驗證：單元測試與 clippy、`scripts/web-e2e.cjs` 對本機伺服器完整執行、網頁檢查 14 項；以 0.2.0 的執行檔、網頁與兩個瀏覽器設定檔建立帳號、聯絡人、訊息、群組與上傳，升級後以舊帳號實際登入、互傳並由管理頁讀取，另以分離角色的 PostgreSQL 17 重做一次；Gajim 2.6.0 實際完成慢速註冊、錯誤後重填、一對一與群組雙向訊息、同帳號兩個裝置、離線補收與群組邀請。限制：只有一個原生客戶端、loopback 與自簽憑證，不取代 `EXT-CLIENT`；原生客戶端拒絕 `http://` 的上傳網址，檔案互傳需要 HTTPS；重新整理仍需重新輸入密碼（頁面離開即結束工作階段是既有決定）。

### 5.102 S106：0.3 發佈前的登入、邀請與架設

S105 之後檢視功能與安全，使用者決定先補四項再準備發佈：陌生人能把帳號鎖在門外、公開伺服器預設任何人可註冊、忘記密碼沒有辦法處理、架設說明不足以架起公開伺服器。本片由 Claude（本機工作階段）實作並直接推送 dev。新增 migration 0255；沒有相依套件或叢集協定變更。

| WP | 內容 |
| --- | --- |
| WP-1018 | 登入失敗改以「位址＋帳號」計數（每分鐘 5 次）。原本只以帳號計數，任何人重複輸入錯誤密碼就能讓擁有者登不進去；同一位址又能逐一嘗試許多帳號。另有兩個共用訊號：同一位址對所有帳號 20 次、同一帳號來自所有位址 50 次；帳號在 30 天內登入過的位址（`abuse_actor_states` 中以金鑰雜湊記錄）與 FAST token 只看自己的計數。等待期間的嘗試不檢查密碼，也不延長等待。每次拒絕寫一行日誌（target `northstar_login`：位址、帳號、機制、原因）。 |
| WP-1019 | `INVITATION_REQUIRED` 預設改為 `true`，Compose 的 `RUST_LOG` 預設改為 `info`。邀請碼要由管理頁建立，而管理頁在 Compose 下原本無法連到：`WEB_ADMIN_BIND` 不再限於 loopback，但非 loopback 時必須同時設定 `TRUSTED_PROXY_IPS` 與 `WEB_ADMIN_GATEWAY_TOKEN_FILE`，每個要求都要由該 proxy 帶 token 轉送；Compose 由 Caddy 帶上該 token 轉送，只發布在主機的 `127.0.0.1:8081`。 |
| WP-1020 | 管理員重設密碼：管理頁按鈕、`POST /api/v1/admin/users/{id}/password`（definer `northstar_user_reset_password_api`，migration 0255，綁定管理員 bearer，不能用於自己的帳號）與主機上的 `xmpp-server admin reset-password`（migrator 憑證）。同一筆交易撤銷所有工作階段、FAST token 與恢復 token；Passkey、裝置金鑰與訊息保留。沒有 Redis 的伺服器原本不會發現程序外的撤銷，已連線的串流繼續可用；新的受監督 worker `standalone-session-authority` 每 15 秒核對，與叢集維護共用同一個函式。 |
| WP-1021 | [安裝說明](../INSTALL.md)改寫為公開伺服器的完整步驟：DNS（含 SRV）、連接埠、憑證與自動續期、第一位管理員、邀請、未加密訊息的處理、忘記密碼、登入限制與 fail2ban。程序收到 `SIGHUP` 時重新載入憑證；`scripts/install-certificate.sh` 驗證後原地寫入掛載的檔案並通知伺服器，可作為 certbot 的 deploy hook；`scripts/check-deployment.sh` 由發行檢查分出，在主機上檢查設定、密鑰與憑證，不需要 Rust 或 Node。OpenSSL 4 的輸出格式使橢圓曲線憑證一律被拒，已修正。CI 的容器工作以 `scripts/compose-deployment-ci.py` 依說明架起整組服務，實際走過邀請、註冊、重設密碼與憑證更新。 |
| WP-1022 | CI 第一次照說明架設就找到兩個錯誤：複製 `.env.example` 之後，其中的 `LOG_DIR=logs` 會讓容器無法啟動（0.2.0 也有），Compose 現在固定使用容器內的路徑；管理頁的綁定規則原本在設定與 `northstar-web-surface` 各判斷一次，後者仍拒絕所有非 loopback 位址，現在只在後者判斷，並要求 proxy 與 token 兩者。 |
| WP-1023 | 準備 0.3.0：版本號、[0.3 摘要](../changelog/v0.3.md)、[發行說明](../releases/0.3.0.md)與 CHANGELOG 標題。發行包內的安裝說明是單獨附上的，連結改指向對應版本的原始碼；文件檢查依套件版本找出摘要與發行說明。這一步不發布任何東西。 |
| WP-1024 | 架設測試的憑證改為完整鏈：對 localhost 網域，伺服器以鏈中最後一張憑證為信任根，只給伺服器憑證就無法啟動。實際的憑證機構本來就提供完整鏈，產品行為不變。 |

剩餘限制：與擁有者共用同一公開位址的人仍能用完該位址對這個帳號的計數；沒有掛載 `ABUSE_STATE_HMAC_KEY` 的開發模式在重新啟動後忘記已知位址。Docker 預設把 IPv6 連線都轉成同一個內部位址，因此說明要求只有在 Docker 網路啟用 IPv6 時才發布 AAAA。

驗證：單元測試、clippy、資料庫角色邊界與 conformance 測試；本機伺服器上實際模擬陌生人猜密碼、噴灑多帳號與擁有者登入，確認有無邀請碼的 REST 與 XEP-0077 註冊、主機端重設密碼後串流中斷、`SIGHUP` 換證與不相符的憑證被拒；`scripts/web-e2e.cjs` 新增管理頁重設密碼的步驟並完整通過。

### 5.103 S107：0.3 的公開部署測試

使用者要求 0.3 發佈前「萬無一失」，並提供兩台公開主機。本片依[安裝說明](../INSTALL.md)在兩台主機上以公開憑證架設，再以原生用戶端、彼此聯邦、Prosody 13.0.4 與 ejabberd 24.12 實際操作，由 Claude（本機工作階段）修正找到的問題並直接推送 dev。新增 migration 0256；沒有相依套件或叢集協定變更。

這些問題都沒有被既有測試發現，原因各不相同：測試憑證同時帶兩種用途、聯邦測試的兩端都是 Northstar、整合測試以擁有 schema 的單一登入執行、測試用戶端會主動回報 `<a/>`。各項修正因此一併補上能重現該條件的測試。

| WP | 內容 |
| --- | --- |
| WP-1025 | C2S 的確認與閒置。伺服器從不送 `<r/>`，只在被詢問時才確認的用戶端會讓佇列累積到 512 則後被關閉，離線訊息每次登入都重送；安靜的用戶端 300 秒後被關閉。現在寫出 stanza 後詢問、同時最多一個未回答的詢問，佇列過半時暫停取用後續流量（`northstar-stream` 的 `sm/ack_request.rs`）；閒置過半時以 `<r/>` 或 XEP-0199 ping 探測（`northstar-c2s` 的 `PeerIdleTracker`），60 秒無回應才關閉。`SM_MAX_UNACKED_STANZAS` 預設 2048。 |
| WP-1026 | Windows 套件無法編譯（`northstar-runtime` 的 accept 錯誤碼只有 Unix 常數），發行試跑時才發現。改用 Winsock 錯誤碼，CI 的 `rust-build` 增加 Windows 目標的檢查。 |
| WP-1027 | 對離線者的送達回條與已讀標記原本被拒絕，寄件者每次收到錯誤。現在與一般訊息同樣存入離線佇列，不產生推播。 |
| WP-1028 | 聯絡人變更後的上線狀態（RFC 6121 3.1.5、3.2.1、3.3.3）：跨伺服器同意訂閱後送出目前狀態；撤回同意、取消訂閱與移除聯絡人後對失去權限的一方送出 unavailable。轉換的決定回傳需要撤回的方向（`northstar-roster-core`），送出由 `northstar-roster-xmpp` 的 `presence_delivery/withdrawal.rs` 負責；拒絕請求時不送任何狀態。 |
| WP-1029 | XMPP 用戶端改密碼在分離資料庫登入的部署一律失敗：0239 把 0108 的常式移給認證登入，runtime 仍直接呼叫。新的 `northstar_user_change_own_password`（migration 0256）要求帳號的串流憑證；`check-runtime-row-locks.py` 拒絕以 runtime 登入呼叫屬於其他登入的 capability。改密碼與刪除帳號會刪除自己串流的 XEP-0198 列，隨後的 checkpoint 失敗使用戶端收不到結果；會結束串流的回應不再寫 checkpoint。 |
| WP-1030 | 與其他伺服器軟體的聯邦。公開憑證機構現在只簽發 `serverAuth` 憑證，而 S2S 的 EXTERNAL 要求 `clientAuth`，因此從不成功；dialback 的回應若沿用串流開頭宣告的 `db` 前綴（Prosody、ejabberd）則解析失敗。兩者加起來，這些伺服器無法連入 Northstar。現在聯邦發起端的憑證可為任一用途（憑證鏈、期限、CRL 與網域比對不變，C2S 用戶端憑證仍要求 `clientAuth`），CRL 重新檢查使用同一規則；對方拒絕 EXTERNAL 時改用 dialback（對方如何認證本站由對方決定，對方的身分已在 TLS 驗證）；持有效憑證的對方仍可選 dialback，回呼照常完整執行；對方先以 EXTERNAL 認證才送出 `<db:verify/>` 時（ejabberd）也會回答。連不上的伺服器改為最多每 5 分鐘重試一次（原為 1 小時），重試次數上限配合七天的保存期。 |
| WP-1032 | 訊息額度。每帳號每分鐘 60 則，且輸入通知與已讀標記也計入；標準用戶端不會計算工作量證明，超出後每一則被拒絕的輸入通知都再加一級處罰，拒絕時間延長到數小時。現在缺少證明的訊息只拒絕、不處罰（`missing_proof_is_punished`），預設額度改為 240；帶有錯誤或重放證明的請求仍受處罰。 |
| WP-1033 | 由外部主機做的安全檢查。陌生人可由 SCRAM 的疊代次數分辨帳號是否存在：未知名稱的假回應從一組次數中挑選，而該組總是含 RFC 下限 4096 與資料庫的下限欄位，沒有帳號真正使用它。現在只由已儲存的驗證值與設定值挑選。伺服器本身的服務探索重複宣告 `urn:xmpp:http:upload:0`，但只有上傳服務會回應，現在只由上傳服務宣告；整合測試檢查每個服務沒有重複的 feature。 |
| WP-1034 | 以 Gajim、Dino、Profanity 在公開主機上實測的結果。libstrophe 把 `<enabled resume='false'/>` 當成可恢復而斷線，現在不可恢復時省略該屬性。桌面客戶端多半用舊式 SASL，預設的同裝置要求使它們永遠不能恢復工作階段；`SM_REQUIRE_SAME_DEVICE` 預設改為 `false`，但以 SASL2 報上裝置的登入仍只能恢復同一裝置的工作階段（`must_match_device`）。`SM_IP_BINDING` 預設改為 `none`，手機換網路後仍可恢復。上傳的下載網址以檔名結尾（`/uploads/{id}/{name}`），伺服器仍只看 ID。 |
| WP-1039 | 伺服器異常終止後立即回線。被強制終止的程序無法結束自己的連線，`deployment_session_leases` 與 `sm_resume_sessions` 的租約要等 120 秒：期間續傳會等到請求逾時而斷線，同一資源登入得到 `conflict`。沒有叢集時，核心程序是連線的唯一擁有者：啟動時在控制連線上取得 advisory lock（`claim_session_ownership`），接受連線前以 migration 0257 的 `northstar_session_end_abandoned_leases` 結束所有租約與未完成的接管，不刪除任何列，之後沿用原有的復原規則。叢集中失效節點的租約仍按時間到期。 |
| WP-1040 | 同一帳號以相同資源再次登入時，新連線取代舊連線（RFC 6120 7.7.2.2）。原本舊連線的網路已斷而伺服器尚未察覺時，新連線一直得到 `conflict`。現在伺服器以 `<conflict/>` 結束本程序內的舊連線，等它保存狀態（最多 3 秒）後再綁定；舊連線在其他叢集節點時維持原行為。 |
| WP-1041 | 聊天室所在的伺服器重啟後通知其他伺服器的成員。原本只有本地成員收到 332；遠端成員的席位在 90 秒後默默過期，應用程式仍顯示在聊天室內卻收不到任何訊息。沒有叢集時，核心程序啟動後以 migration 0257 的 `northstar_cluster_muc_occupancy_end_abandoned()` 結束無法續傳的席位（`end_abandoned_occupancies`），並經 S2S outbox 向遠端成員送出帶狀態 332 的 unavailable presence；可續傳的席位保留。叢集中失效節點的遠端成員仍在租約到期後離開，且不會收到通知。 |
| WP-1042 | 伺服器的 disco#info 只列出一次 `urn:xmpp:extdisco:2`，而且只在設定了 TURN／STUN 時列出。啟用 TURN 時重複的特徵使 XEP-0115 能力雜湊無效；由新增的整合測試檢查發現。 |
| WP-1043 | 伺服器恢復後立刻補送聯邦佇列。(1) 崩潰的程序持有的佇列認領原本要等 120 秒租約到期，該網域之後的訊息全部排在後面；沒有叢集時，核心程序啟動後以 migration 0257 的 `northstar_s2s_outbox_end_abandoned_claims()` 釋放。(2) 對方離線一段時間後，最舊的一筆可能還要等 300 秒才再試，對方恢復後加入聊天室，回應要 276 秒才到；現在對方一通過驗證，`retry_after_peer_returned` 就把該網域最舊一筆的下次嘗試提前到現在。 |
| WP-1044 | 遠端成員不再隨 S2S 連線離開聊天室。原本一條連線關閉（對方重啟、網路中斷，或對方不送保活訊號而閒置 300 秒，例如 Prosody），經它加入的成員全部以 333 移除，本人又收不到通知，應用程式仍顯示在聊天室內。現在席位屬於遠端伺服器而不是連線：同一網域的任何已驗證連線都可以更新、換暱稱或離開；期間的訊息留在 S2S outbox。席位在下列情況結束：成員離開；對方以錯誤回應表示收件人不存在（`delivery_error.rs`，條件與其他伺服器相同）；一筆訊息連續失敗 9 次（預設退避下約 15 分鐘，`federated_peer_unreachable`）；憑證被撤銷或外部元件斷線。被移除的成員本人也收到 333。真實連線測試：`federation-wsl.py` 的 `verify_room_occupancy_outlives_streams`。 |
| WP-1045 | 遠端資源的 presence 與能力不再綁定 S2S 連線。能力索引記住宣告上線的那條連線，經另一條連線送來的離線 presence 被當成過期而丟棄：對方伺服器重啟後（舊連線仍在 60 秒續傳視窗內），聯絡人一直顯示在線，聊天室的 332／333 通知也不見。現在同一網域的任何已驗證連線都有效。連線結束時也不再忘記該網域聯絡人的能力，否則他們收不到之後的 OMEMO 裝置與頭像事件；索引滿額時先淘汰連線已結束且最久未用的項目（`evict_oldest_ended`），撤銷憑證、元件斷線或對方連續 15 分鐘無法連上時才清除。 |
| WP-1046 | CI 執行 51529933678 暴露的測試問題：`muc-db-wsl.sh` 在一個 `cargo test` 裡給了兩個測試名（`test-room-db-experiments.py` 現在檢查）；`sessions_of_a_stopped_process…` 在共用 schema 裡受前一個測試留下的工作階段影響；`federation-wsl.py` 的換暱稱步驟在壓力下先收到訊息、後收到第二則 presence。產品程式沒有變更。 |
| WP-1047 | 公開主機實際重開機後 `xmpp` 容器停在 Exited (0)：Compose 用 `restart: on-failure`，伺服器正常結束，Docker 啟動時不再帶起它（a363ede2 造成的退步，未發佈過）。預設改為 `unless-stopped`，以 `XMPP_RESTART_POLICY` 可改回；部署測試在最後重啟 Docker 服務並要求服務自行恢復。 |
| WP-1048 | 登入補送離線訊息時，新訊息不再搶先。補送逐則確認資料庫所有權，即時訊息卻直接進入同一佇列。現在有離線副本的即時訊息在 `OutboundSender` 內等候補送結束（`outbound/live_hold.rs`），最多 5 秒，並以佇列容量與 2 MiB 為限，超過時照舊送出；資料列保留到傳輸端確認，補送已送出的同一則不再重送。沒有離線副本的節與 Bind 2 封存補抓不等候。 |
| WP-1050 | 限制遠端伺服器可佔用的聯邦資源。一則訊息最多 20 個聊天室邀請，超過即整則拒絕（本地與聯邦路徑）；outbox 准入帶 `OutboxBudget`，遠端引發的 MUC 投遞與邀請最多用一半容量並保留正常期限，MIX 回覆與 caps 查詢用回覆額度；caps 索引滿時不再拒絕 presence，先淘汰串流已結束者，再淘汰持有最多的網域；相同 caps 雜湊依序輪流查詢，不回應者排到最後。MIX 頻道訊息的持久投遞列不記錄發送者，仍用完整額度（KNOWN_ISSUES `MIX-PEER-BUDGET`）。 |
| WP-1049 | S2S 入站連線最多占總容量四分之三、單一位址八分之一，60 秒內須完成驗證；Dialback 驗證限時 30 秒、每位址 8 個；驗證前單一框架上限 64 KiB（提供 Dialback 的 features 仍宣告 1 MiB，因為 Dialback 對端不會再收到其他宣告）；本機故障不再使對端被視為無法連線；暫時性 Dialback 錯誤改為重試；連續三次 NXDOMAIN 即退回訊息 |
| WP-1051 | 限制遠端使用者建立聊天室：單一遠端使用者與本地帳號同上限，單一網域至多總數十分之一（不低於個人上限），全部遠端至多一半；超限回覆 `resource-constraint`，既有聊天室不受影響。建立者記在 `muc_rooms.remote_creator_jid`，轉讓不會釋出名額，成為擁有者也不佔名額（migration 0259） |
| WP-1052 | 登入的共用計數只計「已檢查且錯誤」的密碼。`AbuseCharge` 區分嘗試與失敗，帳號訊號只接受失敗，因此沒有解出工作量證明或憑空捏造證明的陌生人只消耗自己位址的額度；未計費的行為者不再寫入 `abuse_actor_states`（migration 0260）；管理頁不受帳號計數影響。Compose 的公開連接埠預設只發佈在 IPv4（`PUBLIC_BIND_ADDRESS`），因為 Docker 會把 IPv6 連線都改成同一個內部位址 |
| WP-1053 | 通行金鑰登入與註冊不再洩漏帳號是否存在，陌生人也無法以大量「開始登入」擋住帳號：登入挑戰每帳號保留最新 128 個並取代最舊的，新增金鑰的挑戰另計；沒有通行金鑰的名稱得到同形式的選項；註冊先判斷邀請再看名稱。資料庫只允許更新已存憑證的計數器與備份旗標，伺服器只用已存憑證驗證（migration 0261） |
| WP-1054 | 上傳不再使伺服器停止。啟動不再受上傳目錄檔案數（原上限 16,384）影響，維護工作在背景掃過一次並清除無主的暫存；儲存工作逾時或失敗只記錄、計數與告警，只有無法證明的權威才結束程序；上傳磁碟區保留 5 %（至多 1 GiB） |
| WP-1055 | 網頁端以封存中的 `muc#user` 位址認定群組訊息作者，即時訊息以到達當時的在場成員為準，已離開成員的訊息可以解密；伺服器在本地與聯邦路徑移除成員自行加入的作者元素與 `muc#user`（`northstar-room-core` 的 `stanza.rs`）；群組內私訊不再混入群組，送達回條與 OMEMO 自動回覆只給可看到上線狀態的聯絡人。 |
| WP-1065 | 網頁端提示新的 OMEMO 裝置。自己帳號在此瀏覽器之後新增的裝置，須經使用者確認才會收到加密訊息，並以不阻擋操作的通知顯示指紋與首次見到的日期；聯絡人的新裝置仍自動接受，但對話中每台裝置顯示一行提示；已有已驗證指紋的帳號維持原規則。已知裝置（`knownDevices`）保存在密封狀態中，舊版網頁檔案不接受含有它的狀態，因此降版後的瀏覽器須重新設定 |
| WP-1062 | 每個發佈者只能佔用事件佇列的一份。所有 PubSub 與 PEP 通知共用一個 outbox，單一帳號可用自己的離線位址塞滿它，使其他人的頭像、書籤與 OMEMO 裝置清單失敗約一小時。現在發佈者（節點建立者、PEP 帳號，或單一外部網域的全部使用者）跨發佈至多佔八分之一，一般 PubSub 合計至多一半；本站收件者沒有連線時，超過可恢復連線的時間加一分鐘即放棄；節點擁有者只能核准、變更與移除既有訂閱，並只能新增自己的位址；單一外部網域至多佔節點四分之一的訂閱名額，節點至多 10,000 個從屬關係（migration 0262） |
| WP-1063 | 外部伺服器的使用者預設不能建立 PubSub 節點與 MIX 頻道（`FEDERATED_CREATION_ENABLED`），因為額度以 bare JID 計算而外部網域可以憑空產生名稱。MIX 投遞帶上寄件者的真實位址，只用來比對收件者的封鎖清單，雙方都不會得知；從允許清單移除的人會離開頻道；每個頻道的允許與封鎖清單各至多 10,000 筆、未使用的邀請至多 1,000 個（migration 0263） |
| WP-1064 | 限制外部伺服器寄給本地帳號的訊息。`federated_message/allowance.rs` 在寫入任何資料前以有界的記憶體計數器檢查：一小時內全部陌生人合計 200 則與 8 MiB、單一網域的陌生人合計 2,000 則、每位聯絡人 3,600 則與 64 MiB；收據與狀態十則算一則；已加入的聊天室不受限。對帳號 bare JID 的 IQ 不再洩漏帳號是否存在；名冊變更紀錄每帳號低於 8 MiB（migration 0264） |
| WP-1066 | 升級說明補上「自行建置者要重建全部映像」；備份工具與資料庫版本不同時，拒絕訊息說明原因。由雙主機升級演練發現 |
| WP-1067 | 遠端 MIX 服務的回覆交給提出詢問的客戶端。原本 MIX 入口把所有來自遠端 MIX 網域的節都當成頻道流量，頻道查詢與歷史查詢因此沒有回覆，私訊與錯誤也會遺失。現在不屬於頻道流量的回覆與訊息改走一般收件路徑（`inbound/dispatch.rs` 的 `passes_on_to_account`、`federation.rs` 的 `answers_a_client`），並在 MIX 聯邦執行測試中查詢遠端服務與封存 |
| WP-1068 | 讀取其他伺服器的歷史時，結果頁只送給提出查詢的客戶端，不再存入個人封存，也不佔用外部訊息額度，另計每小時 36,000 則與 64 MiB（`message_policy.rs` 的 `is_archive_result`） |
| WP-1069 | 其他 Northstar 伺服器拒收訊息時，錯誤會送達傳送者。`s2s_stanza_error` 在 `<error>` 上多寫了 `jabber:server` 宣告，而 `stanza_namespace` 只轉換最外層元素，收件端因此把錯誤判為格式不符而丟棄。現在送出端不再多寫，收件端連同直接子元素一併轉換；兩台真實伺服器的執行測試會寄給不存在的帳號並等待錯誤。由雙主機測試發現 |
| WP-1070 | 遷移 0265：叢集的兩個節點不再領到同一筆 PubSub／PEP 通知。`northstar_pubsub_outbox_claim` 的租約條件只寫在排序用的子查詢裡，PostgreSQL 鎖到剛被別人更新的列時不會重驗子查詢；八個連線同時領取 3,000 筆，有約 1,000 筆被領兩次，修正後為零。其餘領取函式都已逐一核對，條件都在被鎖定的表上。由 CI 的並行測試偶發失敗追查而得 |
| WP-1071 | 獨立審查找到的共用額度問題（遷移 0266）。離線佇列：帶 `<store/>` 的回條以整則訊息計入額度；沒有共享狀態的外部寄件者至多使用收件者離線佇列的四分之一，本伺服器聊天室發出的邀請另有四分之一，判斷集中在 `northstar_offline_queue_admits`，三個寫入點共用。外部訊息額度：陌生人、PubSub 服務、別的伺服器的聊天室與封存頁改為「每個網域一份、所有網域合計一份」，已加入的聊天室與聯絡人的封存不計入合計。事件 outbox：訂閱者引發的最後一筆項目與訂閱通知記在訂閱者（外部則為其網域）名下，不再用掉發布者的份額；對方伺服器的佇列五次都滿、或網域政策不允許時丟棄通知。MIX 邀請：沒有角色的參與者每人至多 50 個、合計至多 750 個未使用的邀請，被頻道封鎖的人發出的邀請作廢 |
| WP-1072 | 網頁客戶端：第一次看到自己的裝置清單時沒有公鑰的舊裝置，不再永久保留「一開始就在」的信任；日後有人以同一編號發布公鑰時，要先由使用者確認 |
| WP-1073 | 記錄取捨 `BLOCK-HIDDEN-ADDRESS`：封鎖名單在隱藏位址的頻道裡仍以真實位址比對，已經懷疑某人的使用者可藉此驗證；保留，因為改掉會讓被封鎖的人經由匿名頻道繼續騷擾 |
| WP-1074 | 對 WP-1071 的獨立審查（遷移 0267）。資料庫不認得的新字元網域不再得到整個離線佇列，而是算作陌生人；只有本伺服器的聊天室與 PubSub 服務共用聊天室那一份，本網域下的其他名稱（例如閘道）可用整個佇列；被頻道封鎖者的邀請直接刪除，不再佔用名額。聯邦 outbox 的拒絕理由區分「整體已滿」與「該網域已滿」（`DomainQuotaExceeded`）：只有後者等待 30 秒後丟棄 PubSub 通知，整體已滿時保留全部重試；以通知的等待時間而非嘗試次數判斷，排在後面的通知不必各等一次 |
| WP-1075 | WP-1072 原本只對 OMEMO 0.3 生效：目前版本缺少公鑰時會丟出錯誤而不是回傳空值。現在兩個版本都把「確定沒有可用公鑰」與「沒有得到答案」分開，前者結束自己裝置的初始信任；從未有過公鑰的自己裝置也不再擋住傳送 |
| WP-1076 | 記錄限制 `STRANGER-DOMAINS`：外部網域的份額以完整名稱計算，持有多個網域的人可多次取得 |
| WP-1077 | 收件者剛上線的那一刻寄來的訊息不再留在離線佇列。收件目標在提交資料列之前選定；資源若在這段時間上線，它自己的補送已經讀過佇列，單機部署沒有任何喚醒，訊息要等下次登入才出現（本機重現率約 6%，叢集另有持久喚醒）。現在存入訊息的一方在提交後再找一次（`northstar-stream` 的 `replay/stored_message.rs`、埠 `offer_stored_message`）：直接訊息、聯邦訊息、聊天室邀請與婉拒。另外，Bind 2 客戶端第一次上線時也會收到綁定之後才存入的訊息；綁定當下已清除可從封存讀到的部分。叢集恢復的補送同樣交給 Bind 2 客戶端，不再直接刪除 |
| WP-1078 | 補送離線訊息途中斷線後重連，訊息不再卡住。舊連線領走的頁與補送租約要等 60 到 90 秒才過期，新登入已讀過佇列，之後沒有任何喚醒；本機重現時，中斷的 12 輪有 11 輪收不到。現在每個領取標記與租約先記在傳輸端（`northstar-session-application` 的 `replay/record.rs`）再送資料庫，連線收尾時一併釋放（`release_leftovers`）；新連線遇到仍被領走的訊息會在約 10 秒內重試四次。每分鐘的維護再查一次「收件者在線、佇列已送空、卻仍有可領訊息」並補送（`replay/waiting_messages.rs`），涵蓋伺服器被強制終止、XEP-0198 逾時而客戶端已用新工作階段回來等情形；開啟副本（XEP-0280）的資源只補它上線之前的訊息 |
| WP-1079 | 對 WP-1077 的獨立審查：聯邦撤回在提交後同樣再找一次資源；第一個資源太忙或佇列已滿時改找下一個；再找到的補送先擋住新訊息，順序不顛倒；待處理的訂閱請求不再因離線佇列讀取失敗而略過；加入聊天室的人在提交後立刻可收到訊息，不再等一次資料庫查詢 |
| WP-1080 | 客戶端重新啟動、以同一資源登入而沒有恢復舊串流時，舊串流逾時（預設 5 分鐘）的收尾會對聯絡人發「離線」、對聊天室成員發「已離開」，但新連線仍在線、仍在房內；舊串流手上未確認的訊息也要等到那時才放出。現在新連線第一次上線前就結束被它取代的串流（migration 0268 為 `northstar_sm_take_teardown` 新增 `replaced` 範圍，只有持有該 full JID 租約的連線能選到），聯絡人依序看到舊的離開、新的上線，訊息併入接著要補送的離線佇列。較晚的收尾另有兩道檢查：同一 full JID 已有可用的新連線時不通知訂閱者（只收過舊連線 directed presence 的人仍會收到），房間裡已有人使用同一暱稱時不宣告離開 |
| WP-1081 | 串流暫停（XEP-0198）期間，其他伺服器傳來、只給這個資源的內容（聊天室訊息與成員狀態、headline、錯誤、明示不儲存的訊息）以前會被退回，對方的聊天室可能因此把人移出。現在存進暫停串流的佇列，恢復後依序送達（migration 0268 新增 `northstar_sm_queue_append_resource`）；連線正在交接時最多等 1 秒，同一資源白等一次後 30 秒內不再等。聊天室內容只存給確實加入該房的客戶端。暫停時的 directed presence 以前存成空的，所以恢復後最終離線時不會通知其他伺服器的聊天室（留下殘影），房內訊息也被當成陌生人限量；現在一併保存 |
| WP-1082 | 交接時不再無聲遺失：(1) 換網路時舊連線往往還沒被發現斷掉，伺服器為了接手而結束舊連線，卻同時禁止恢復，所以這種恢復一律失敗；現在以新的結束原因 `Resumed` 區分，串流照常恢復。(2) 已排進傳送佇列但還沒寫出的即時內容，在連線結束時改為併入恢復佇列。(3) 聊天室訊息遇到正在交接的連線時等待新的持有者再送。(4) 佇列放不下時，以前丟棄內容而客戶端仍可恢復並以為沒有遺漏；現在結束該串流且不可恢復，客戶端重新登入並重新同步（`northstar_sm_queue_append_suspended` 在佇列已滿時同樣結束串流）。(5) TCP 連線每處理完一個輸入就寫出部分佇列，大量連續傳送的客戶端不會因自己的回音塞滿佇列。(6) 客戶端在舊連線的收尾完成前就恢復時，舊收尾不再碰新連線的緩衝（以 `resumed_by` 判定歸屬）：以前剛好在此刻到達的聊天室訊息會被清掉，或整個房間恢復失敗而被當成離開。(7) 聊天室投遞佇列的 ACK 因收件人剛恢復而失去租約時只略過該筆；以前整個工作者重啟，同批其他事件最多延遲 30 秒。(8) 聊天室訊息的收件人名單在提交時讀出，內含當時的連線；收件人恰在恢復時連線已換，以前就找不到人而無聲略過。現在以房客世代（occupancy epoch）找人，叢集的群聊游標也跨恢復沿用 |
| WP-1083 | 共用位址的訊息計數：`abuse_actor_states` 一列最多 4,096 個事件，寫入時先刪到 4,096 再加一，成為 4,097 而被資料庫拒絕。所以同一位址（公司、學校、VPN 出口）一分鐘內累計 4,096 則訊息、輸入狀態與已讀標記後，該位址所有人的訊息都以 `resource-constraint` 退回，直到流量下降。現在滿了就讓最舊的事件讓位（`add_db_events`）。同一批的第二個問題：狀態列正被另一節點或尚未歸還的連線鎖住時，訊息立刻被拒；現在最多等四次、合計 160 毫秒 |
| WP-1084 | 帳號有一個資源在線、另一個暫停（XEP-0198）時，暫停的那個恢復後不知道自己漏了什麼，因為每條投遞路徑只看有連線的資源。現在 `northstar-stream` 的 `away_streams.rs` 提供埠 `AwayStreams`，由 `src/node/adapters/suspended_streams.rs` 以 migration 0268 的 `northstar_sm_account_streams` 列出帳號的其他串流，並寫入它們的佇列：直接訊息與 Carbons、聯絡人的 presence（含對 probe 的回答）、名單與封鎖清單推送、PubSub／PEP 事件、另一資源的離線通知，以及傳給該資源的 IQ 答覆。反方向也補上：暫停期間才登入的聯絡人與自己的新裝置會看到暫停的資源仍在線。查詢列出「不屬於呼叫端已知連線」的串流，所以剛斷線、還沒標為暫停的連線不會兩邊都落空。另外，新登入的資源現在會收到帳號其他資源的 presence（RFC 6121 4.2.2），以前從未送出。未涵蓋的情形列在 `KNOWN_ISSUES.md` 的 SM-AWAY-SCOPE |
| WP-1085 | 臨時聊天室在最後一人離開時結束，但最後一人的租約過期（程序被強制終止、節點失聯）時沒有人做這件事，房間會永遠留著並占用名稱。鎖定聊天室的到期工作（`locked_room_expiry.rs`）現在每小時另外結束 24 小時內無人使用的臨時聊天室，每次最多 100 間；啟動後第一個小時不做，讓長時間停機後的客戶端先回到房間。每間在自己的房間鎖下再確認一次無人在場 |
| WP-1086 | 對 WP-1080 至 WP-1085 的兩份獨立審查與一次競態測試：(1) 佇列放不下會結束串流，所以陌生人（其他伺服器、不在名單、客戶端也沒有對他送過 presence）最多只能用到佇列的四分之一，超過就退回，串流保留（`northstar_sm_queue_append_resource` 多了寄件者參數）。(2) 兩個連線同時結束時，各自在收尾前等對方定案，雙雙逾時一秒而漏掉彼此的離線通知；收尾現在不等待，改在投遞時等。(3) 聊天室裡恢復時間已過、尚未清走的成員，讓該房每則訊息多等 0.5 秒；現在查一次就放棄。(4) 佇列已滿而結束的串流同時釋放資源名稱，客戶端可立即以同名資源登入，不再收到最長 60 秒的 `conflict`。(5) 另一裝置登入時不再把整份名單的 presence 重送給已在線與暫停中的裝置。(6) 已有新連線的資源不再同時從舊串流得到副本；聯邦訂閱通知只補給確實漏掉的連線。(7) 客戶端選用的隱私清單（XEP-0016）也適用於只存給該資源的訊息。(8) 無法確定串流是否結束時不再誤發離線通知。(9) 只有一人的臨時聊天室不會因為該客戶端重新啟動而消失。(10) 程序剛重啟時，等待舊串流定案的次數有總上限。(11) 再一次獨立審查：客戶端正在恢復時佇列剛好放滿，恢復現在會失敗，而不是帶著缺口繼續；釋放資源名稱時不等待鎖，因此不會與恢復互相死結；聯邦聊天室的 presence 與收尾的離線通知都套用暫停中裝置自己的隱私清單 |
| WP-1087 | CI 的 1,000 連線負載測試發現 WP-1084 讓記憶體峰值從 357 MiB 變成 805 MiB：連線結束時一律當作「曾經在線」，於是每個連線都列出同帳號的所有其他串流，一起結束時成平方成長。現在只有送過 presence 的連線才通知別人（`SessionCleanupPlan::seen`，RFC 6121 第 4.5 節本來就只要求可用的資源），同時結束的串流最多考慮 32 條。預設每帳號 64 個連線時影響小；負載測試用單一帳號開 1,000 個 |
| WP-1088 | 第二次發行試跑在主程式映像的檢查失敗：`COPY --chmod=0444` 自動建立的授權子目錄也是 0444，容器使用者 10001 讀不到第三方授權，而 `chmod 0755` 只涵蓋最上兩層。`Dockerfile` 與 `deploy/backup.Dockerfile` 現在修正 `/usr/share/licenses` 下的所有目錄；CI 的容器建置對三個映像執行發行流程用的 `release-image-check.py`，push 時就能發現。 |
| WP-1089 | 單機伺服器正常重啟時，連線中斷、之後恢復（XEP-0198）的客戶端仍在聊天室內，卻收不到期間的訊息，也不知道漏了：單機的節點代號每次啟動都不同，新程序只投遞給自己代號的房客，也不續約舊房客的租約。現在取得獨占鎖的程序在啟動時先以 migration 0269 的 `northstar_cluster_muc_occupancy_adopt_suspended` 接手仍可恢復的暫停房客，放回記憶體的房客表（`restore_suspended_occupants`），再結束其餘房客（`runtime/predecessor.rs`）；之後走既有的暫停投遞路徑。停機超過 90 秒的租約也適用。`scripts/room-restart-wsl.py` 在整合測試中驗證。叢集中單一節點重啟不在此範圍，見 `KNOWN_ISSUES.md` 的 SM-CLUSTER-RESTART |
| WP-1090 | CI 的 1,000 連線負載測試自 WP-1084 起變慢，在較慢的機器上超過 5 秒上限：每則訊息投遞後尋找帳號的暫停串流時，程式與 SQL 都以逐一比對排除已知連線，單一帳號有 1,000 條連線時各需約一百萬次比較，並多複製一次全部連線。現在 `message_carbons.rs` 用雜湊集合，只複製啟用 Carbons 的連線，migration 0270 讓 `northstar_sm_account_streams` 以 hash anti join 排除，結果不變。另外 `message-pow-wire-wsl.py` 等收件人確實上線後才送順序標記，修正偶發逾時 |
| WP-1091 | 三項只在較慢的 CI 機器上失敗的測試，期限與斷言都不變：(1) 兩伺服器互通的壓力測試中，較慢的配對建立帳號時，其他配對已經在跑完整流程，互搶處理器而超過 10 秒期限；現在所有配對先建好帳號，`listener-stress-phases.py` 的新階段 `accounts` 放行後才開始。(2) Repository 相符性測試的 `core` 與 `room` 分區隨測試增加而接近或超過 600 秒，現在另分出 `pubsub` 與 `session`，放在 `abuse-delivery` 分片。(3) 優先度投遞測試從三條獨立連線送出後沒有等待，訊息可能先於 Alice 的新優先度處理；現在先等伺服器公告兩個優先度 |
| WP-1092 | 另一台伺服器在確認遺失後重送的聊天室訊息，若用戶端沒有附 `origin-id`，會再存檔並再發給在場者一次：聊天室只以 `origin-id` 去重，沒有採用寄件伺服器加上的 XEP-0359 `stanza-id`，與一對一訊息不同（24 小時雙主機故障測試中 3,109 則有 4 則重複存檔）。現在沒有 `origin-id` 時，以已驗證網域指派的單一 `stanza-id` 摘要作為同一寄件者範圍內的名稱，走既有的 `muc_origin_admissions`，不需 migration；選取規則 `stanza_id_of_authenticated_domain` 移到 `northstar-xep-0359`，兩種訊息共用。對端沒有加編號，或指派了多個編號時，行為不變。`scripts/federation-wsl.py` 原樣重送寄件伺服器的 outbox 列驗證 |
| WP-1093 | 主機間斷線恢復後，仍在佇列中的聊天室訊息可能遺失：雙向（XEP-0288）串流上的錯誤回覆直接寫出，會超前 outbox 中送往同一網域、還在等待重試的訊息。寄件者若已離線，聊天室補送給他的訊息會被回以「此人不在」，聊天室先將他移出，再以 `not-acceptable` 拒絕他先前送出的訊息（24 小時雙主機故障測試中有 3 則未存檔）。現在 `message`、`presence` 的錯誤回覆遇到同網域佇列非空時（`reply_unless_queued`，入站與出站連線共用），改以既有的 `admit_peer_reply` 額度與效期排在其後；IQ 回覆與佇列為空時仍直接寫出。不需 migration。`scripts/federation-wsl.py` 扣住寄件伺服器的 outbox 列驗證 |
| WP-1058 | 以位元組限制一個客戶端可佔用的記憶體。傳輸佇列（`outbound/bounded_queue.rs`）除 512 則外最多 4 MiB，超過此大小的單一 stanza 仍可放進空佇列；XEP-0198 視窗關閉超過 5 分鐘即以可恢復方式關閉串流，不論對方是否送其他資料；MAM（個人、MUC、MIX）一頁最多 1 MiB、PEP／PubSub 項目回覆最多 4 MiB，由 PostgreSQL 以 `octet_length` 累計截斷，不載入其餘列，被截斷的 leaf 清單附 RSM 位置 |
| WP-1059 | 帳號的濫用額度涵蓋所有訊息。聊天室密碼改用獨立的 Argon2 閘門（2 個執行、共 64 個等待），錯誤密碼依房間與加入者（遠端另加網域）限次，計數器在記憶體內且有上限；客戶端的每個 `<message/>` 都計入額度並依每 16 KiB 計一單位，投遞回條使用獨立額度且不佔用去重紀錄；聊天室即時副本與封存副本一樣移除本網域的 `<stanza-id/>` |
| WP-1056 | 成員限定聊天室的自行登記。XEP-0045 的 `jabber:iq:register` 會立刻給予 `member`，而登記選項預設開啟，因此任何知道地址的本地或遠端帳號都能進入成員限定聊天室並讀取封存（0.2.0 也有）。現在 `cluster_muc/affiliation.rs` 與 migration 0258 的 `northstar_muc_authority_require` 只允許已是成員、管理員或擁有者的人在這種聊天室登記（變更保留暱稱）。隱藏或成員限定聊天室的 `disco#items` 只對有身分或在場的本地帳號列出在場者。 |
| WP-1057 | 單一 XML 元素的工作量。`roxmltree` 對每個宣告命名空間的元素複製並兩兩比對上層所有宣告，92 KB 的登入前元素需要 9.8 秒、236 KB 需要 38.9 秒 CPU。`northstar-xml-framing` 現在限制同時有效的命名空間宣告為 64 個，登入前的單一元素上限由 1 MiB 降為 64 KiB（`max_xmpp_frame_bytes`），並以 XEP-0478 宣告。 |
| WP-1060 | 憑證續期後重開機。`install-certificate.sh` 以 `docker compose kill --signal HUP` 通知伺服器，但 Docker 對自己送出的任何訊號都記為「手動停止」，`unless-stopped` 的容器之後不再隨 Docker 啟動（CI 部署測試在 WP-1047 之後發現，並在公開主機上重現）。改為在容器內執行 `kill -HUP 1`。 |
| WP-1061 | 使用 XEP-0198 的本地成員離開聊天室後，資料庫席位仍為 `active`：處理程式把 SM 工作階段編號交給離開轉換，而 migration 0204 的函式對帶編號的離開不做任何事，結果被當成 `Stale` 忽略。之後加入的人在 90 秒租約內仍看到已離開的人。由瀏覽器測試的新步驟發現；兩個呼叫處不再傳編號，`transition_cluster_muc_occupancy` 拒絕這種呼叫。 |
| WP-1038 | 重新連線後回到聊天室。伺服器重啟或連線遺失後，舊連線的佔位在 90 秒租約內仍然有效，同一完整 JID 以任何暱稱加入都得到 `conflict`；Gajim 換了一百多個暱稱後放棄，停在聊天室外。現在加入交易在檢查暱稱前，先結束同一主體、同一完整 JID 的舊佔位（`replace_earlier_occupancy`），並以 `leave` 事件通知其他人；加入者的連線已在同一交易證明該 JID 屬於它（0243／0248）。 |
| WP-1037 | 同時上傳多個檔案。容量帳只有一列，資料庫以 NOWAIT 拒絕競爭者（0131），但預約、認領、完成與刪除沒有重試，任何兩個同時的上傳就有一個得到 409／503，標準用戶端不會重送。整合測試的輔助函式會自行重試，因此沒有發現。現在 `contention.rs` 在不持有鎖與連線的情況下最多重試 5 秒；超過每位址並行數的上傳與下載最多等待 30 秒（全域 64 個等待位置）。儲存背景工作在 `buffer_unordered` 的迴圈主體內等待資料庫，其他工作因此停住卻握著只有 2 條的連線池，每輪卡 2 秒，上傳得到 500；歸還工作的呼叫已移入各工作自己的 future。新增 12 個檔案並行的資料庫測試，與 6 個檔案並行、不重試的整合檢查。 |
| WP-1036 | 跨伺服器的 PEP 事件。對方伺服器依 XEP-0115 向使用者的資源查詢想接收的事件，但完整 JID 的 IQ 要求請求者在名冊內，伺服器網域永遠不在，所以聯絡人的新 OMEMO 裝置或頭像不會通知到另一台伺服器。現在若使用者的 presence 已給予該網域的任何一個聯絡人，該網域本身也可以查詢（`PEER_SERVES_A_SUBSCRIBER`，與封鎖及隱私名單在同一快照判斷）。 |
| WP-1035 | 聊天室的可靠投遞：收件連線已結束且沒有可恢復的工作階段（第三次嘗試仍找不到），或收件人封鎖了發送者時，該項目直接完成，不再重試 16 次並留下失敗紀錄（`MucDelivery`）。 |
| WP-1031 | 測試補強：`separated-roles-postgres-ci.sh` 以 Compose 的初始化腳本建立正式角色，協定整合測試在 CI 另以這些登入執行一次；聯邦測試的 A 站改用只有 `serverAuth` 的憑證；架設測試加入訊息收發、改密碼與移除聯絡人。 |

## 6. 委派與驗收協議

角色：**架構負責人**撰寫 WP 規格、執行全部驗證並審閱差異；**程式修改**由 Antigravity CLI（`agy`）執行，S8–S13 改由 Codex CLI 執行（第 8 點），S14 起回到 agy（第 9 點），S31 的 WP-483 起 agy 額度用盡，再改由 Codex CLI 執行（第 10 點）。

1. 由 `dev` HEAD 建立獨立 git worktree（只含受追蹤檔案，不含 `.env` 等本機秘密）。
2. 以 `agy -p --mode accept-edits` 交付 WP 規格。agy 只能改檔，不執行 shell；不授予
   `--dangerously-skip-permissions`。規格須明寫「不得執行任何 shell 指令，只用檔案檢視與編輯
   工具」，否則新對話會先嘗試指令、被 headless 模式拒絕後不做任何修改。規格若留有詮釋空間，
   agy 會反覆推敲並改讀 `.git`、`package.json` 等檔案，越出 worktree 的讀取被拒後同樣不做修改
   （WP-15 初版只寫「在讀取上方加註解」即如此）；小範圍修改一律給逐字的原文與新文。
3. 架構負責人執行驗證：`cargo fmt --check`、受影響套件的 `cargo check`／`clippy -D warnings`
   （all-targets）、相關單元測試、CI 離線步驟，以及 R3 的只移動檢查。
   CI 離線步驟由 `node scripts/run-ci-offline.mjs` 執行：`ci.yml` 中不需外部服務的全部步驟
   （`web-static`、`rust-quality` 的驗證步驟、fuzz 目標前置檢查）逐字照 workflow 執行，只跳過需要
   root 的套件安裝與 `sudo` 測試並逐行列出；另加 `muc-cluster-wsl.sh` 在啟動 Redis 前的靜態契約。
   workflow 出現它不支援的寫法（`if`、`shell`、`${{ }}`、`|` 以外的區塊字串）時直接失敗，不會
   略過。這組步驟先在乾淨基準提交上全數通過，之後任何失敗都歸因於該 WP。
   只移動檢查由 `node scripts/check-move-only.mjs [--allow-doc] <base-rev> <module.rs>` 執行
   （`--after-rev <rev>` 可事後稽核已提交的拆分），以「項目」為單位：拆分前後的頂層項目多重集合
   必須相同。固有 impl 區塊（`impl 型別 { ... }`）展開為各成員，以「正規化後的 impl 標頭＋成員」
   為鍵，因此同一型別的方法可分散到不同子檔各自的 `impl` 區塊，標頭（含屬性與 where 子句）不同
   則判為不同；trait impl 無法拆開，維持整體比對。impl 標頭上的註解，以及檔尾、區塊尾只含註解的
   部分，也各自作為項目比較（WP-04）。比較時忽略 `use`、無本體的 `mod x;`、可見性修飾、字面值以外的空白與 rustfmt 重排
   產生的尾逗號。開頭的 `super::` 依實際模組深度換算（WP-05）：子目錄外深度 0、子目錄內深度 1，
   每層內嵌 `mod x { ... }` 再加 1；連續 k 個 `super::` 換算為「深度 − k」層，在被拆模組之上仍寫
   `super::`，等於被拆模組時寫 `self::`。因此子檔中的 `super::super::` 等同原本的 `super::`，單一的
   `super::` 等同原本的 `self::`；整個內嵌模組（如 `#[cfg(test)] mod tests { ... }`）搬成獨立檔案時
   模組深度不變，路徑原樣保留即判為相同。字串與字元字面值逐位元組比較，因此縮排變動不能改到多行
   字串內容；唯一的例外是非原始字串中行尾 `\` 續行後下一行開頭的空白，rustc 不把它算入字串值，
   比較前先刪去，續行隨搬移少一層縮排仍判為相同（WP-48a）。`include_str!` 路徑相對於所在檔案，檔案搬進子目錄時須改寫，會列為差異逐項審閱。被忽略的可見性
   修飾另以 `VISIBILITY:` 行列出供審閱，不影響結果。拆檔時 agy 逐字複製、不重排；`cargo fmt`
   由架構負責人執行（確定性格式化，不屬撰寫程式）。內嵌測試模組搬成獨立檔案、少一層縮排後，
   `cargo fmt` 可能改變寫法（WP-26 把 match 分支的 `=> { X }` 改成 `=> X,`）。WP-49 起只移動檢查
   把只含一個運算式的 match 分支區塊視同去掉區塊的寫法（區塊內有頂層 `;`、註解或開頭屬性，以及空
   區塊，照原樣比較），WP-26 以 `--after-rev` 重新稽核即為相同。其他格式化差異仍以 rustfmt 格式化
   逐字複製的原模組本體，與新檔逐位元組比對，相同即證明差異只來自格式化。
   內容不變的整檔搬移由架構負責人以 `git mv` 執行（檔案系統操作，與 `cargo fmt` 同樣不屬撰寫
   程式；agy 不執行 shell，重新輸出數千行檔案只會增加逐字複製的風險）；檔內須隨之修改的部分
   （`#[path]` 屬性、`include_str!` 相對路徑）仍交由 agy，再以 `git diff -M` 確認其餘內容不變（WP-32）。
4. agy 的檔案工具不受 worktree 限制（曾把修改寫進主 checkout）。規格一律寫明 worktree 的絕對
   路徑；每次 agy 執行前後，架構負責人以 `bash scripts/checkout-fingerprint.sh --exclude <該 worktree>`
   比對 `git worktree list` 列出的其他每個 checkout 的內容指紋（相對 HEAD 的 diff 與未追蹤檔內容
   雜湊），把越界修改移回 worktree 並還原原處。
5. 多步驟的拆檔，每一步開新的 agy 對話並給完整、獨立的規格，刪除範圍寫明行號。同一對話持續
   累積上下文時，單步可達 35 分鐘、170 萬 tokens，且會嘗試以 shell 刪除大段程式；新對話同樣
   規模的一步約 6 分鐘、25 萬 tokens（WP-22／23 的 15 步每步 1–4 分鐘、4–16 萬 tokens）。
   可見性清單需包含出現在 `pub(super)` 項目簽名中的型別與測試直接讀取的欄位（WP-21 漏列
   `FederatedRoomConfig`，由編譯錯誤回饋一輪修正）。規格中交給 `source-module.mjs` 的路徑必須是
   相對於 repository 的路徑（它拒絕絕對路徑；WP-13 初版因此每項檢查都失敗，由反例抓到）。
   agy 逐字複製時會在多行 SQL 字串的續行多加一格空白（WP-22 一次、WP-25 兩次），都由逐位元組的
   字面值比較抓到；規格須明寫字串內的行首空白一律照原樣，即使數目是奇數或看似沒對齊。要原樣保留的
   續行要寫明前導空白的格數，例如「`line N (13 leading spaces): VALUES(…)`」；寫成「`line N: <原文>`」時，
   agy 會把冒號後的分隔空白算進縮排（WP-71b 一個子檔的 35 行都多一格）。
   agy 也會順手做語義相同的「改善」（WP-26 把 `stanza.clone()` 改成 `&stanza`），由只移動檢查
   抓到；規格須明寫不得做任何改善，即使原寫法看似多餘。agy 也會漏抄片段（WP-30 搬移測試模組時
   漏掉一個斷言中的 `.is_err()`），同樣由只移動檢查抓到並以一輪回饋修正。
   門禁中逐字比對簽名或結構本體的期望，會因 R3 的可見性改寫而失敗（WP-26 的執行門禁兩處）。
   S1 盤點以反例模擬搬移時，須依 R3 加上可見性，才能事先找出這類期望，列入拆分 WP 的規格，連同
   自測中以原文作變異錨點的測試一起更新。
6. 失敗輸出回饋到同一個 agy 對話（`--conversation`）修正，最多三輪；仍失敗則縮小 WP 範圍。
7. 審閱通過後以 `[WP-xx]` 提交到 `dev`；推送後以該提交的完整 CI 為準，不沿用舊綠燈。
8. Codex（S8 起，2026-10-15）：程式修改改由 Codex CLI 執行，agy 暫停；第 1、3、4、7 點照舊，
   以下取代第 2、5、6 點中 agy 專屬的部分。
   - 呼叫：`codex exec --ignore-user-config -m gpt-6.1-sol -c approval_policy="never"
     -c sandbox_mode="workspace-write"`（唯讀提案用 `read-only`），並把
     `sandbox_workspace_write.exclude_slash_tmp`、`exclude_tmpdir_env_var` 設為 true、`network_access` 設為
     false。寫入只限該 worktree，不載入使用者設定中的 MCP 與外掛，沙箱擋下的指令直接失敗、不要求提權；
     不使用 `--dangerously-bypass-approvals-and-sandbox`。回饋以 `codex exec resume <session>` 在同一對話進行。
   - 平行：每個 WP 一個 worktree，最多 16 個同時執行。規格禁止執行 cargo（共用的 target 目錄會互相阻塞）；
     格式化、建置、測試與完整 CI 由架構負責人在整合分支依序執行，同一時間只跑一個完整 CI。執行前後的
     checkout 指紋比對（第 4 點）排除平行執行中的 worktree。
   - 拆分：設計先由唯讀提案取得（見 5.4），架構負責人審閱後寫成設計 JSON，再產生規格。規格要求 codex
     寫一支切割腳本，從 `git show <rev>:<file>` 依行號切出子檔與父檔，不手抄程式碼；之後只做三種修改
     （`super::` 多一層、R3 可見性、`include_str!` 多一個 `../`）與模組接線，並自行執行只移動檢查直到通過。
     規格附上每個範圍首末行的原文，codex 可據以核對行號。
   - 門禁解耦（WP-82）：codex 改寫讀取方式，並以暫時的 `zz_probe.rs` 子檔做反例：放入禁止片段時門禁須
     失敗，原樣搬入受檢項目時須通過，結束後還原。架構負責人在整合後抽樣重做反例。
   - 沙箱中 Node 的 `execFileSync('git')` 會因 stdin 而 EPERM；只移動檢查的 git 子行程在沙箱內失敗時，
     codex 改在記憶體中比較，結果仍由架構負責人在沙箱外重跑確認。
   - 盤點 `include_str!` 讀者時不得截斷搜尋輸出：WP-81c 的盤點以 `head` 截斷而漏看 `db/upload.rs` 的三個
     讀者，由單元測試抓到。
   - 整合後除了門禁本身，也要跑門禁的自測：WP-83t、83w 拆分後執行門禁仍通過，但自測的變異輔助已失效
     （WP-82h）；以檔案與行號綁定的豁免（對外 XML 門禁的 allowlist）隨拆分移動，列入拆分 WP 的規格。
   - 角色拆分（WP-84）：新子檔加入 `catalog/source-role-splits.json`。平行拆分各自修改同一份清單，整合時
     不套用 codex 對清單的修改，改由整合腳本依設計寫入該檔的條目。
   - 測試檔拆分（WP-92）：規格逐項列出各子檔的項目，子檔以 `use super::*;` 取得父測試模組的共用 helper 與
     匯入。完全不用父模組名稱的子檔不要這一行（`-D warnings` 下是 unused import，WP-92a 的
     `source_contract_tests.rs`）；只經子檔 glob 使用的父檔匯入不算未使用。`cargo fmt` 會把相鄰的 `mod`
     宣告依字母排序。
   - 層級搬移（S10）：codex 的沙箱中 `.git` 唯讀，整檔搬移由架構負責人在交付前以 `git mv` 執行，規格只要求改寫
     路徑。層級檢查必須沿模組樹判斷測試碼：原型只依檔名分類，把 `#[cfg(test)] mod saved_case;` 等宣告下的 4 個
     檔案算成生產碼（143 條對門禁的 139 條）。平行的搬移各自修改同一個父模組（WP-102、103 都改
     `platform/mod.rs`），整合時手動合併；每個 WP 整合後以 `--write` 重寫基線，確認只刪不增後併入該 WP 的提交。
   - 層級搬移（S11）：型別搬離以 glob 轉出的模組（`db/mod.rs` 的 `pub use x::*`、`cluster.rs` 的
     `worker_capabilities::*`）後，原檔改以私有 `use` 匯入，私有匯入不經 glob 轉出，所以 `crate::db::X` 形式的
     使用者都要改路徑；經 glob 匯入取得型別的檔案也要列入搜尋（WP-116 漏了兩個經 `services::sm::*` 取得
     `SmIpPolicy` 的檔案，由 clippy 抓到）。門禁以正規化原始碼字串比對的片段會綁定型別路徑：WP-111 改寫
     `TransportOwnershipSource` 的路徑後，`check-execution-boundaries.mjs` 的原生 MIX ACK 期望字串隨之更新並重跑
     門禁自測，因此改寫路徑的規格要求先搜尋 `scripts/` 中的舊路徑。多個 WP 修改同一組匯入時（`security/mod.rs`、
     readiness 的兩個檔案）依序 cherry-pick 並手動合併；有些條目要相關 WP 都整合後才消失（`services/readiness.rs`
     對 `db` 的引用在 WP-117、118 都整合後才去掉）。
   - 層級搬移（S12）：小 port 只定義下層實際呼叫的方法；trait 方法與 inherent 方法同名時，實作以
     `Type::method(self, …)` 委派，避免遞迴（WP-124、125）。繞過一個轉出點後，要檢查它是否還有使用者：WP-123 讓
     `xml_util` 直接引用 `northstar_xml_builder`，`xmpp::xml_builder` 對 `ValidatedXmlFragment` 的轉出因此沒有使用者，
     在 clippy `-D warnings` 下失敗，由架構負責人移除。兩個大範圍路徑改名（WP-121 的 `security::abuse`、WP-123 的
     `xmpp::xml_util`）修改同一批匯入行，整合時取一邊再套用另一邊的改名；`check-abuse.mjs` 的同一行被三個 WP 修改。
     測試名稱的路徑對應要涵蓋每個搬移的模組（WP-126 的 4 個測試漏列，由人工比對確認）。
   - 層級搬移（S13）：context 的定義與建構分開放：定義跟著使用者，`FromRef` 與建構子留在組合層，欄位改為
     `pub(crate)`。泛型服務要改持 trait object 時，在 port 擁有者加上 `impl<T: Port + ?Sized> Port for Arc<T>`，
     服務本身不必改（WP-134）。單一 WP 的減少數不一定等於整合後的減少數：基線以「檔案→層」計，檔案要等它所有具名的
     上層路徑都消失才離開基線，WP-132 單獨驗證時減少 0 條，接在 WP-131 之後減少 3 條；WP-135 單獨驗證時
     `services/session_cleanup.rs` 多出一條對 `xmpp` 的引用，WP-136 先整合把該檔移到 `state` 後消失，git 的改名偵測
     把 WP-135 對舊路徑的修改套到新路徑。所以「基線只刪不增」以依序整合的每一步為準，整合順序要讓搬檔的 WP 在前。
     驗證會先跑 `cargo fmt`，rustfmt 會把相鄰的 `mod` 宣告排序，平行的 WP 在 `state.rs`、`api/contexts.rs` 增刪
     `mod` 與匯入行時幾乎都會衝突，整合時取兩邊的聯集再格式化。WP-135 單獨驗證時通過 clippy，整合後 `state.rs` 的三個
     glob 轉出已沒有 `pub` 項目，`muc_resume` 的 glob 與兩個 workspace crate 型別的轉出失去最後的使用者，在 clippy
     `-D warnings` 下失敗；由架構負責人把 glob 改為 `pub(crate)`、刪除無人使用的轉出，`state` 的測試改為直接引用 crate。

9. agy（S14 起，2026-10-21）：程式修改回到 Antigravity CLI，預設模型 `gemini-3.8-flash-high`，小任務可用
   `claude-opus-5-5-high`；第 1–7 點照舊，第 8 點中與工具無關的經驗仍適用。
   - 機械搬移由架構負責人先做並提交：整檔以 `git mv` 移到新位置，`impl AppState` 建構子再以腳本依行號逐位元組
     切回 `state` 中原名的檔案；agy 只補匯入、可見性、路徑與門禁，不重新輸出搬移的程式碼。規格以 worktree 中的
     確切檔名與匯入清單交付，平行執行時各自一個 worktree，cargo 由架構負責人依序執行。
   - 層級搬移（S14）：S13 把即時路由表的操作留在 `state`（WP-135），S14 推翻這個決定：介面卡的 context 要呼叫它們，
     留在組合層會讓 context 也離不開組合層。這些函式只接路由表，移到 `xmpp::local_routes` 後 `state.rs` 以私有 glob
     匯入，`state` 的子模組經 `use super::*;` 照舊使用。worker 不再收 `Arc<AppState>`：組合根在 supervisor 的
     closure 內建構 context 或 runtime，重啟時每次重建，與原本在 worker 內建構相同。
   - agy 會補上規格漏列的匯入（WP-141 的 `anyhow::Context`），但搬移後失去使用者的匯入與 glob 轉出由 clippy 抓到：
     有的只在 bin 目標下未使用、在測試目標下仍被使用，所以兩個目標都要檢查，測試模組經 `super::` 取用的名稱
     （`state/session_key_tests.rs`）改為直接引用新路徑。父模組刪除 `use crate::state::AppState;` 後，經
     `use super::*;` 取得它的子模組（`cluster/workers.rs`）會失去該名稱：WP-142 先在子模組補上匯入，WP-144 再刪除。
   - 參數收窄（S15）：介面卡只讀少數設定或句柄時，改收那些值或一個介面卡定義、`state` 建構的小 context，
     比搬移定義更直接；`Copy` 的 context 只複製固定設定，解析器、TLS 素材等共享狀態仍以借用在原處讀取。規格除了
     列出呼叫端，也要搜尋門禁中被收窄函式原本使用的 accessor 名稱：WP-154 讓 `mix_muc.rs` 不再呼叫
     `.mix_service()`，架構門禁因此失敗，匯入它的三個門禁也一併失敗；由架構負責人把規則改為要求新的參數與呼叫，
     並以變異確認仍會拒絕。
   - crate 搬移（S17）：以 `current_exe()` 與 `--exact <模組路徑>` 重新執行自己的測試，模組搬走後選擇器要跟著改
     （WP-172 的 logging、WP-177 的 environment），否則子程序找不到測試而以成功結束；workspace 測試因此以
     `--no-fail-fast` 執行，避免第一個失敗的測試 binary 讓其餘 binary 不跑。多個 WP 同時進行：各自一個 worktree，
     搬移腳本與 agy 平行，cargo 工作經 flock 佇列依序執行；鏈上的 WP 以搬移後的測試名稱對應表串接比對。
   - 以 `#[path]` 讀根 crate 原始碼的程式（模糊測試、部分門禁）不在 workspace 的編譯範圍內，搬移改了它們引用的
     路徑時，workspace 全綠也看不出來；每個階段的驗證因此也編譯 `fuzz/` 的全部 target（S18）。
   - 即使只改一行，WP 也要跑全部門禁：WP-179 刪除的匯入是門禁要求的，dev 的 CI 直到 WP-186 才恢復（S19）。
   - 移出 crate 的測試若仍需要根 crate 的程式碼，留在根 crate；crate 以 `test-support` feature 提供測試需要的項目，
     只由根 crate 的 dev-dependencies 開啟。來源契約測試以 `#[cfg(test)]` 等文字定位時，cfg 改變要同步更新定位文字。
     建立門禁夾具的自我測試要涵蓋 crate 路徑：WP-201 新增的基線項目在 `crates/` 下，自我測試原本只為 `src/` 建立檔案（S19）。
   - 試跑也要跑全部門禁，不只 fmt、clippy 與測試：WP-202 的門禁失敗直到完整驗證才發現（S20）。
   - 搬移把轉出（`pub(crate) use`）改成一般匯入時，不再使用的名稱會被 `-D warnings` 擋下；搬移腳本要同時移除，
     並把根 crate 測試仍要用的私有函式改為公開（S20）。
   - 會話能力 trait 不以關聯型別要求具體 repository：協定層既不能引用 `db`（門禁預算為 0），也不能引用組合層的
     `state`，關聯型別還必須公開（E0446）。trait 方法回傳 `impl Trait`，具體綁定留在 `AppState`（S20）。
   - 大型處理器先由腳本移動或複製到新 crate 並提交（「base」），再請 agy 原地修改：不用重打數千行，差異可以忽略
     縮排逐行審查；多個 agy 工作從同一基底平行執行，`lib.rs` 與 `Cargo.toml` 由腳本重新產生，修改的檔案不重疊就
     沒有衝突（S21）。
   - 檔案搬走後，要同時找根 crate 中失去最後使用者的函式與匯入：它們只在 clippy 的 `-D warnings` 才出現，而且
     會排在前一批編譯錯誤之後（S21）。
   - 測試名稱與基線一致，只保證測試還在，不保證腳本選得到它：`cargo test` 的選擇器仍指向舊路徑時會跑 0 個測試，只有
     自帶計數檢查的套件才會失敗，而且要到 CI 才發現。搬移測試後要逐一比對 `scripts/` 中的選擇器（S21）。
   - 上下文介面卡不能命名別的上下文的 core，但它自己的 application crate 可以：application re-export 合約項目，
     介面卡經 application 取得，層級規則不必放寬（S22）。
   - 介面卡的交易碰到別人的資料表時，把那一步定義成接受開啟中交易的 port，由腳本沿呼叫鏈傳遞；呼叫位置不動，鎖順序
     與原子性就不變，之後只要把實作換成 `northstar-workflows`（S22）。
   - 搬移前先找欄位相同的型別副本與私有函式副本（`PresenceAccount`、`RemoteRemovalPolicy`、`child_text`）。為了避開
     依賴而複製的型別，在新邊界上會變成逐欄位轉換；合併比補轉換便宜（S22）。
   - 共用 helper 若只在根 crate，先以腳本下移到 kernel，再請 agy 搬處理器；否則每個 agy 工作都會各自複製一份
     （S22）。
   - `catalog/runtime-experiments.json` 的 `command` 也是選擇器：路徑失效會讓門禁失敗，但命令選不到測試時不會。
     搬移時要同時更新路徑、錨點與命令（S22）。
   - 根 crate 與 policy 各有一份相同欄位的型別時，要先合併再搬移。合併時保留會影響外部行為的那一份，包括錯誤文字
     （S23）。
   - 在 `#[cfg(test)]` 下的項目搬進新 crate 後，只對那個 crate 的測試生效。根 crate 測試要用的項目改用
     `cfg(any(test, feature = "test-support"))`，或由根 crate 自己提供（S23）。
   - 把門禁掃描的型別搬到公開的 core 後，原本「不得公開」的檢查會變成空檢查。要改寫成仍然成立的不變量，而不是只更新
     路徑（S23）。
   - Gemini 的內容過濾會拒絕這個上下文的詞彙，S23 全部用腳本完成，規模與 agy 相當，而且可以重放（S23）。
   - 共用的 `target` 會累積舊 worktree 的增量快取，S23 時 `target/debug/incremental` 佔 458G，把磁碟寫滿。階段之間要
     清理超過兩天未動的增量目錄（S23）。
   - 路徑搬走後，`db::NAME` 形式的負向規則會安靜地變成空檢查。每次搬移後要掃描全部 `scripts/`，把規則改成同時涵蓋新
     路徑（S24）。
   - 用 `#[cfg(not(test))]` 的分支在 `test-support` 開啟時會和測試分支一起編譯，要改成
     `#[cfg(not(any(test, feature = "test-support")))]`（S24）。
   - 有些門禁以位置解構讀到的來源陣列。擴充掃描範圍時要接在既有元素的字串上，不能加新元素（S24）。
   - 工作區會統一 feature，所以新 crate 漏掉的 feature 只有 `cargo test -p <crate>` 單獨編譯時才看得到（S24）。
   - 被 Stage 4 綁定的檔案只要有改動就要重新綁定。本機驗證現在會比對綁定，不再等 CI 才發現（S24）。
   - `fuzz/` 有自己的 workspace 與 lockfile。fuzz 依賴的 crate 新增依賴時要一起更新，否則只有 `--locked` 的 fuzz 檢查會失敗
     （S24）。
   - 官方資料庫腳本對 schema 前綴、角色與「一個測試一個 schema」都有要求。臨時執行時要照腳本設定，否則測試會拒絕執行或互相
     污染容量計數，看起來像程式碼失敗（S24）。
   - 搬移腳本刪掉 `#[cfg]` 底下的 `use` 時，屬性會留給下一個項目。`test-support` 的 feature 統一會蓋住這個生產建置錯誤，
     所以本機驗證現在會單獨跑一次不含測試的 `cargo check --workspace --lib --bins`（S25）。
   - 在另一個 crate 建構的結構體不能有 cfg 限定的欄位，feature 統一後兩邊看到的形狀不同（S25）。
   - `clippy -p` 只檢查列出的 package。改到的 crate 都要列上，否則 lint 錯誤要到完整驗證才出現（S25）。
   - 名稱對應規則要等對應的 WP 存在才加，提早加入會讓驗證回報假的名稱差異（S25）。
   - 門禁以字串比對的片段會被 rustfmt 換行，或被 `pub(crate)` 改成 `pub` 弄斷。搬移後掃描 `scripts/` 要連同這兩種變化
     一起比對（S25）。
   - 工作樹共用 `target` 時，cargo 以相對於 workspace 的路徑計算 path 依賴的雜湊，不同工作樹會共用產物，判斷新舊只看來源
     mtime。症狀是 E0432 找不到確實存在的項目。cargo 腳本要先 `touch` 全部受追蹤檔案（S26）。
   - 掃描原始碼的產生器要在 `git mv` 之前執行，否則只看得到留下的檔案（S26）。
   - 試跑的基底必須是真實、格式化過的 commit。搬移腳本的精確字串錨點假設 rustfmt 過的內容，未格式化的試跑 commit 會讓
     錨點失效（S26）。
   - 本機門禁清單沒有涵蓋 CI 的每一步。MUC 叢集的靜態合約（WP-289）與 `scripts/test-room-db-experiments.py` 都只在 CI
     失敗過。前者已加進本機門禁，後者要在推送前單獨執行（S26）。
   - `&Arc<H>` 不會解參考轉型成 `&impl Trait`，呼叫端要 `.as_ref()`。`impl` 方法改成自由函式後縮排少一層，測試中帶縮排的
     精確字串也要跟著改（S26）。
   - 外來 crate 的 enum，clippy `result_large_err` 以含判別值的完整大小計算；本地 enum 是加總變體欄位。型別一搬過
     crate 邊界就可能越過 128 位元組，大小其實沒變，用 `#[expect]` 註明原因（S27）。
   - 泛型型別的 `pub type` 別名可以用於 enum 變體路徑、結構字面值與模式，不能當 tuple struct 的建構函式（S27）。
   - 把門禁掃描的型別搬進公開的 core，「不可公開」的檢查會變成空檢查；負向 regex 指向舊路徑也一樣。搬移時要連檢查的
     意思一起搬（S27）。
   - 共用 `target` 在這個節奏下一天內就能長回 450G，`incremental` 全部不到一天，時間門檻刪不到東西；外部依賴的舊檔案還在
     用，`deps` 也不能按時間刪。要按 crate 保留最新幾組，只修剪工作區 crate（S27）。
   - 一串搬移腳本要由乾淨的基底整串重建，每個 WP 各跑 fmt、產生器與 stage4 重綁再提交，`Cargo.lock`、目錄與生成文件才會
     落在該 WP 的提交裡。後面的腳本看到的是前面腳本改過的原文，改寫規則要針對那份文字（S28）。
   - `catalog/runtime-experiments.json` 的預算錨點釘住常數的完整宣告；常數換了 crate，`pub(crate)` 與型別路徑都要跟著改（S28）。
   - CI 只跑測試，不檢查測試名稱守恆，也不檢查 `--bin rust-xmpp-server` 的篩選器是否還選得到測試。測試搬進 crate 後，這類
     篩選器跑 0 個測試仍回傳 0，要用 `selectors.py` 檢查（S28）。
   - CI 的資料庫腳本以 `cargo test -p <crate>` 單獨編譯一個套件，沒有 workspace 的 feature 統一。測試用到別的 crate 的
     `test-support` 時，該 crate 要在自己的 dev-dependencies 啟用它；workspace 測試會把缺口藏起來（S29）。
   - 門禁以完整宣告文字定位（`pub(crate) struct X`、`async fn x<A: ClusterAdapters>(`）。搬移改了可見性或泛型參數，門禁字串
     要一起改；只在搬入的 crate 以 `pub` 形式存在的字串可以機械改寫（S29）。
   - 以 `git grep` 改寫路徑時要排除 `recovery/`（帶雜湊的歷史快照）與 `scripts/fixtures`（S29）。
   - `wp48/gates.sh` 只跑 node 門禁。`scripts/cluster-wsl.py` 以 `Path` 拼出 `src/cluster.rs`，`git grep` 的路徑改寫找不到，
     它和它的故障觀測測試在 dev 上才失敗；`scripts/test-*.py` 也要在推送前跑（S29）。
   - 根 crate 以 `use northstar_cluster as cluster` 保留舊路徑時，`use crate::cluster::{self, ..}` 不再合法，要在搬移前改寫
     （S29）。
   - host trait 與固有方法同名時，固有方法優先；刪除固有的包裝函式後，同一個呼叫會在多個 host trait 之間變成歧義。外觀
     退役要逐一改寫呼叫，不能只刪包裝函式（S31）。
   - `use crate::cluster::{self, ..}` 匯入的名稱是路徑最後一段；改成 `northstar_cluster::{self, ..}` 時匯入的名稱跟著變，
     原本的 `cluster::` 路徑要一起改寫（S31）。
   - 搬移目錄時，`CODEOWNERS`、`CONTRIBUTING.md`、追溯文件的連結、`catalog/runtime-experiments.json` 的測試路徑與 Python
     實驗程式的選取規則都要一起盤點。文件門禁遇到第一個失效連結就停止，要反覆執行到全部通過（S31）。
   - 根 crate 刪除依賴後，外部 crate 的 feature 可能只剩 workspace 的 feature 統一在提供；要確認實際使用者自己宣告了
     相同的 feature（S31）。
   - 模組改為只在測試中編譯後，只為生產項目存在的 import 在測試建置中成為未使用；`-D warnings` 的 clippy 要包含測試
     目標才會發現（S32）。
   - 盤點報告的行範圍是記帳用的，不是刪除補丁：保留的檢查仍用到的宣告與 helper 要留下（S32）。
   - 門禁以完整呼叫文字定位（例如 `authority_probe.validate(&authority_identity)`）時，搬移後的簽章要配合字面值：
     參數改為以值傳入，字面值才不會變成 clippy 拒絕的 `&&`（S33）。
   - 介面卡的測試需要另一上下文應用層的型別時，由 edge 的 `test-support` 夾具建構，不加跨上下文依賴。某 crate 的
     `test-support` 暴露的項目若用到其他 crate 的 `test-support`，feature 要一併啟用；workspace 的 feature 統一會把
     缺口藏到下游單獨建置（S33）。
   - `readProductionModule` 不去除行內的 `#[cfg(test)] mod tests {}`。門禁以生產模組讀取的檔案，測試要放在外部
     `tests.rs`，不要在門禁中以字串切割遮掉測試（S33）。
   - 平行的 WP 改同一門禁的同一行（例如同一函式的參數列）時，串接會衝突；規格要指定合併後的形式（S33）。
   - 測試名稱對應的 sed `$a` 也會套用到 ignored 清單。新增測試要以存在於測試清單、不在 ignored 清單的名稱為錨點
     （`/^name$/a`）（S33）。
   - 門禁的原始碼走訪器不跟隨 `#[path]`：以 `#[path]` 引入的測試檔被當成生產碼掃描，測試中的字面 XML 觸發 outbound XML
     門禁。外部測試檔一律是 `parent/tests.rs`，在檔尾宣告 `#[cfg(test)] mod tests;`（S34）。
   - 測試 fake 在 trait impl 中寫 `async fn`，不寫回傳 `async` 區塊的 `fn`（clippy `manual_async_fn`）；`Ok` 型別沒有
     `Debug` 時不能 `unwrap_err`，改用 `let Err(e) = r else { panic!() }`；只有測試用到的 tokio feature 放在
     dev-dependencies（S34）。
   - 審計的行號只對應審計時的 commit。之後的 WP 移動了程式碼，規格要以名稱定位項目，行號只當線索（S34）。
   - 日誌 target 是運作合約：移動發出事件的程式碼時保留原 target，否則依 target 過濾日誌的 harness 會逾時（S35）。
   - 新增的 ignored 資料庫測試要有 CI harness 列在 `scripts/stateful-database-ci.sh`，否則 CI 永遠不跑。agent 寫的資料庫
     測試在合併前以拋棄式 PostgreSQL 在本機全部跑過：WP-573 首跑有 4 個失敗（讀錯表、CHECK 約束的時間競爭、誤解工作量
     公式）（S35）。
   - PostgreSQL 識別字上限 63 位元組，超過時只發 NOTICE 並截斷；隨機 schema 與角色名的前綴要算進長度（S35）。
   - 刪除門禁檢查由案例帳本驅動：agent 只讀不跑，逐段列出所附案例與帳本狀態；Claude 以 node 執行每支門禁與自測，並檢查
     刪除後沒有留下未使用的讀檔與宣告（S35）。
   - SQLx 0.9 拒絕以 `&format!(...)` 建的動態 SQL（E0277，要求稽核）。測試中動態建的 SQL 以
     `sqlx::AssertSqlSafe(format!(...))` 包住（S36）。
   - PostgreSQL 依欄位順序計算 DEFAULT，同一列的兩個 `clock_timestamp()` 讀到不同時間。斷言精確時間差的資料庫測試要在
     邊界值（例如最大 TTL）重複執行，偶發失敗可能是生產缺陷，不是測試不穩（S36）。
   - 容器中的 PostgreSQL 的 `inet_server_addr()` 不是 loopback，開發用的不安全角色覆寫會被拒絕。資料庫測試依伺服器位址
     分支斷言，並寫明 CI 只走哪一支（S36）。
   - tokio 暫停時間不推進 `std::time::Instant`。actor 持有以 `Instant` 計的期限時，測試先以 tokio 的 sleep 推進到同一
     期限，再 poll（S36）。
   - KEEP 要寫明缺什麼（依賴、測試 host、hook 或不可達的分支）。S35 的 43 個 KEEP 中 36 個只缺依賴或 BOSH 測試 host，
     T37 其實已有測試涵蓋；下一階段先重新分類，再寫測試（S36）。
   - 差分語料若以隨機邊界值為主，解析器多半只走錯誤路徑。生成的輸入要依目標解析器的格式成形、再少量變異，並統計每個
     解析器的成功與失敗數（S37）。
   - SQLx 的 `PgDatabaseError` 的 Display 附帶 PostgreSQL 原始碼行號，隨伺服器建置不同。凍結的資料庫結果記 SQLSTATE 與
     訊息（S37）。
   - `fuzz/` 是獨立的工作區，有自己的 Cargo.lock，CI 以 `--locked` 檢查。依賴改變後一併更新，新進的套件以
     `cargo update --precise` 對齊主 lock 的版本（S37）。
   - 共用 target 目錄時，cargo 的 `-C metadata` 與 fingerprint 以 workspace 相對路徑計算，dep-info 記的是套件根的相對路徑；
     另一個 worktree 剛建置過的同名 crate 會被當成最新，驗證跑到別的 WP 的程式碼（WP-646 首跑的 E0432）。驗證在整段期間
     持有 cargo 鎖，開始前 touch 本階段所有 WP 改過的檔案（S44）。
   - PubSub outbox 的事件依收件人分流（`{scope}|jid:{recipient}`），序號只在同一收件人內遞增；比較兩個事件序號的測試要把
     兩個事件送給同一個收件人（S44）。
   - `northstar-xml-builder` 的 `XmlElement` 以單引號序列化屬性；比對序列化結果的測試用 `by='...'`，或解析後再比較（S45）。
   - repository conformance 的資料庫測試要有 NOLOGIN 一般角色擁有的 `northstar_conformance_it_<hex>` schema，並設定
     `TEST_DATABASE_ROLE`（同 `scripts/repository-conformance-db-wsl.sh`）；只用 schema 前綴會在前綴斷言或 PoolTimedOut 失敗（S45）。
   - 登記在 room DB 實驗腳本（muc、mix、auth）的新測試，要同時更新 `scripts/room-db-experiments.py` 的 `EXPECTED_TESTS` 與
     `scripts/test-room-db-experiments.py` 的總數和缺漏數；兩個 WP 各自加測試時，合併後重新計算（S45）。
   - 只在 test 或 test-support 使用的 import 要加上相同的 cfg；只有對不啟用 test-support 的 crate 集合跑 clippy 時才會報
     unused import（WP-660）。
   - 同一階段平行的 WP 各自在 `northstar-db-it` 加測試時，測試是對階段基準的 API 寫的；另一個 WP 改了簽名（WP-653 的
     `MamLocalAuthority`／`MamRoomReadAuthority`、WP-654 移除 `authorized_mix_mam_page`），各 WP 單獨驗證都通過，整合後
     6 處無法編譯。整條鏈接好後先建置 `northstar-db-it` 的測試，修正併入新增該測試的 WP（S45）。
   - 單一 WP 的檢查不執行 ignored 資料庫測試；平行 WP 新增或改動的 DB 測試要在接鏈前各自跑過。S46 有兩個只在整條鏈上出現
     的失敗：一個 fixture 在不同節點重用同一個 SubID，撞上全域唯一索引 `idx_pubsub_subscriptions_subid`；WP-678 讓 payload
     政策在鎖下生效後，一個發布空項目的存取政策測試改得到 PayloadRequired（S46）。
   - 合併 DB 腳本的衝突後，檢查每個測試名稱的前一行都是執行器（`run_exact_ignored \`），否則 CI 會把測試名稱當成命令執行
     （S46）。
   - 驗證包裝執行的 `cargo fmt --all` 會改寫委派產生的程式碼；格式化結果併入該 WP 的提交（S46）。
   - 共用 target 的 touch 不只在整條鏈驗證前做，每個 WP 的單獨檢查之前也要做；本機以一個排他的包裝腳本執行全部 cargo（S46）。
   - 把交易前的檢查改為鎖下權威時，先找出依賴舊判斷順序的測試與 fixture（WP-678 有 5 個 DB 測試檔的 renderer fixture 要改成
     有效的 payload）。
   - 其他工作階段可能在階段期間推送到 `dev`，並使用尚未記錄的 WP 編號；推送前的 fetch 會發現。已推送的編號不改，未推送的
     順延，並把對方的 WP 記進本階段（S46 的 WP-681）。
   - 有些 DB 測試自己建 schema、不跑 migration（例如 `room::muc` 的邀請原子性測試）。WP-688 新增 outbox generation 表後，
     這個 fixture 只在整條鏈的 MUC 腳本上失敗。新增表或改動 SQL 時，搜尋所有手寫的 fixture；單一 WP 的 DB 檢查包含每個
     fixture 碰到改動 SQL 的 `*-db-wsl.sh`（S47）。
   - PostgreSQL 的 `FOR SHARE`、`FOR KEY SHARE` 需要 UPDATE 權限，`LOCK TABLE ... IN SHARE MODE` 需要 UPDATE、DELETE 或
     TRUNCATE；只有 `SELECT` 的 runtime 角色取不到。需要時以 migration 擁有、在函式內檢查呼叫者的 `SECURITY DEFINER`
     capability 取鎖，不擴大表權限（WP-690）。
   - 兩個 WP 改同一個讀取路徑（WP-687 的個人顯示投影與 WP-689 的 MUC metadata 都改 `mam_query.rs`）時，合併保留兩邊的
     分支，並由兩邊的測試共同驗證（S47）。
   - 委派寫的 DB 測試要在接鏈前實際執行，不能只看編譯：WP-690 的 4 個競態測試在整條鏈上才第一次執行，連續暴露三層 fixture
     錯誤；一個 WP 改變共用行為（匯出的隔離等級與雜湊格式）時，也要重跑其他 WP 依賴該行為的測試（S47）。
   - 每個 WP 單獨的檢查都通過，整條鏈仍可能失敗：S48 有三個 WP 改了共用行為（WP-699 退役函式的回傳型別、WP-696 的
     確切 SM 會話、WP-700 管理事件的 `render_policy` 與 `original_audience`），依賴舊行為的其他 WP 測試只在鏈上失敗，
     鏈重建了三次。接鏈後先跑整條鏈的 clippy（含 `northstar-db-it`）與全部受影響的 DB 套件；修正併入改變行為的 WP，
     再重放之後的提交（S48）。
   - 自建 schema 的 DB 測試要用該 DB 腳本會清理的前綴（`muc-db-wsl.sh` 只接受三個 MUC 前綴），規格要寫明（S48）。
   - 離線 CI 不跑 PostgreSQL protocol integration：S48 推送後 CI 才發現 debug build 的 worker stack 溢位（WP-715）。改動
     C2S、MUC 或 MIX 處理路徑的階段，推送前要在本機 loopback PostgreSQL 跑這個 job 的五個腳本；容器要用 host network，
     `inet_server_addr()` 才會是 loopback（S48）。
   - 多個平行 WP 各自在同一模組加 re-export 時，合併後同一項目可能被 `pub use` 兩次（E0252）：S49 的 WP-709、710、711
     都轉出 `MixChannelId`，鏈在 WP-707 之後重建一次。匯入清單要三方合併（結果 = 我方 −（基準 − 對方）＋（對方 − 基準）），
     接鏈後以腳本掃描變更檔中重複的 `use`（S49）。
   - 兩邊都只新增行的衝突不能整行去重：只有含識別字的行算重複，`};` 與空行屬於各自一側；WP-714 的衝突解決把
     `#[allow(unused_variables)]` 留在插入的 `mod` 行上，測試替身的 impl 因此在 clippy 報 139 個錯。解決後確認屬性仍附在原本
     的項目上（S49）。
   - 新 port 的預設方法若回退到 `MixRepository`，就不能再成為它的 supertrait，否則測試替身形成 trait 循環；由 host port 同時
     要求兩者（S49 的 WP-707）。
   - 讀取改為不寫入時，要搜尋依賴讀取副作用的測試，包括 `scripts/` 的叢集與整合腳本：WP-701 讓 room 讀取不碰 Redis 後，
     叢集測試只在碰上維護週期時通過，S48 推送後才失敗（WP-716）（S49）。
   - 平行的 WP 為同一個結構新增欄位時（WP-732 為 `ExactMessageRoute` 加 `priority` 與 `available`，WP-726 為
     `ValidatedPersonalMessage` 加 `policy`），其他 WP 新寫的 struct literal 要到接鏈後才編譯失敗；接鏈後在整個 workspace
     （包括 `tools/`）搜尋該型別的每個 literal，包括 `Some(Type {`、`&Type {` 與測試替身。S50 的兩次完整驗證各被一個漏掉的
     literal 擋下（Carbon 路由與 WP-730 的資料庫測試）。
   - 委派的程式碼可能在生產程式用了只列在 dev-dependencies 的 crate（WP-726 的 `futures::future::BoxFuture`、WP-733 的
     `tokio::join!`）：該 crate 自己的測試會通過，下游的 lib 建置才失敗。驗證要建置依賴它的 crate；能用 std 時改用 std
     （S50）。
   - 需要專用 schema 前綴與隔離角色的資料庫測試（`repository-conformance-db-wsl.sh` 登記的）要用它自己的 runner，一般的
     單一 schema 執行會在 fixture 斷言失敗（S50 的 WP-728）。
   - 新的 Redis 指令先對照 runtime 的 ACL：WP-732 的擷取原本用 MGET，部署時就要改 ACL，改成 pipeline 的 GET 後不需要
     （S50）。
   - 改變 wire 版本時，搜尋 `scripts/` 中比對 `protocol_version` 的夾具與載入它的離線 Python 測試：離線測試用合成的
     payload，只會跟著夾具一起錯；`cluster-wsl.py` 的 ACK probe 到 CI 的多節點 job 才失敗（S50 的 WP-735）。
   - 審計建議的機制若只增加成本、不提供權威（WP-733 的遠端 Carbons probe 與入列前的檢查競爭，而後者才是權威），由架構
     負責人移除，並在盤點的「與審計的差異」記錄（S50）。
   - 兩個平行 WP 為同一個函式加同一個參數時（WP-743 與 WP-754 都把已驗證的對端網域傳進聯邦 presence），三方合併只留一份並
     統一名稱。後一個 WP 的設計取代前一個的部分時（WP-743 只在 ingress 的 volatile unavailable、WP-745 在 ingress 渲染
     頭像），合併後把沒有呼叫者的 trait、impl 與函式一起刪掉，並在盤點的「與審計的差異」記錄（S51）。
   - 鏈上的修正以 `fixup!` 提交，再以 `git rebase --autosquash` 併入對應的 WP；併入前後的樹要相同（S51）。
   - 每個 WP 的單獨檢查只跑 `cargo check` 時，委派寫的測試中只有 clippy 會報的寫法（WP-752 的 `[x.clone()]`，Rust 1.97
     的 `cloned_ref_to_slice_refs`）與只在 workspace、DB 或 integration 測試才跑的斷言到整條鏈的驗證才發現：WP-749 漏改 migration
     ledger 的版本數，也沒把新表加進 workflows 自建 schema 的封鎖測試；WP-744 在有 `PartialEq` 的 `RosterChange` 加了讀取
     投影沒有的欄位，其他 crate 比較 journal 讀取與提交結果的斷言失敗；WP-760 把新 runner 登記進 stateful 資料庫 lane，
     lane 的接續與取消夾具仍寫死 6 個套件；WP-744 讓版本落在游標之後的 GET 回完整名冊，本機 integration 腳本仍假設同一
     資源拿到 delta。修正併回改變共用行為的 WP。新增 migration 的 WP 要搜尋寫死最新版本號的測試
     （`role_attestation/tests.rs`）與自建 schema 的測試，替共用型別加欄位的 WP 要搜尋整個 workspace 的相等斷言（S51）。
10. Codex（S31 的 WP-483 起，2026-11-16）：agy 額度用盡期間，程式修改改由 Codex CLI（`gpt-6.1-sol`，2026-11-19 起
    `gpt-6.2-sol`）執行，呼叫方式與
    限制同第 8 點，`model_reasoning_effort` 依任務難度選擇；第 1、3、4、7 點與第 9 點的機械搬移做法照舊。agy 恢復後回到
    第 9 點。
11. 直接實作（S52 起，2026-11-29）：Codex 額度用盡（至 2026-12-03）且 agy 仍不可用期間，使用者選擇由架構
    負責人直接修改程式；第 1、3、7 點照舊，機械搬移仍以 `check-move-only.mjs` 驗證。S51 首次推送後 CI 失敗的
    教訓（WP-763）：新增的 DB runner 在推送前必須以 CI 實際執行的腳本跑過一次（含其 trap 與清理），逐一執行
    測試的等價 harness 不能取代；production envelope 的記憶體比較在同一台機器上以 4 核（`taskset -c 0-3`，與 CI
    相同）分別跑基準與候選版本，全核的結果噪音過大，不能用來二分。

WP 規格固定包含：目標、允許修改的檔案、不得改變的語義（SQL、migration、鎖、交易、wire、
錯誤訊息、門禁強度）、不得觸碰的證據檔、退出檢查。

## 7. 與其他計劃的分工

| 文件 | 權威範圍 |
| --- | --- |
| 本文 | 檔案位置、模組邊界、行數預算、門禁定位方式、結構 WP 狀態 |
| [目標架構](target-architecture.zh-TW.md) | S16 起的目標 workspace 架構、層級與上下文邊界、全面重構的階段順序 |
| [模組化執行計劃](../MODULARIZATION_EXECUTION_PLAN.md) | 剩餘的語義邊界工作（C1、C2、R1–R3）、邊界規則與發布驗證門禁 |
| [重建帳本](experimental-rebuild-plan.zh-TW.md) | Stage 0–6 受控驗證；結構 WP 不改寫其證據，未來 record 須用新來源契約 |
| [已知問題](../KNOWN_ISSUES.md) | 產品限制與發布門禁 |

版本、資料庫遷移、XEP 支援、需求追溯與交接等其他狀態的權威文件，列在 `docs/README.md` 的
[狀態地圖](../README.md#status-map)。

結構搬動會使綁定舊路徑與雜湊的受控 record 合約失效；這只影響之後的新 record，已保存的
Stage 證據仍綁定其原提交。

## 8. WP 狀態

| WP | 狀態 | 提交 |
| --- | --- | --- |
| WP-01 | 完成（三輪回饋，測試夾具另以縮小範圍的 WP-01c 修正） | 見 `git log --grep '\[WP-01\]'` |
| WP-02 | 完成（三輪回饋） | 見 `git log --grep '\[WP-02\]'` |
| WP-11 | 完成（覆蓋由 40 檔增為 42 檔，無遺漏） | 見 `git log --grep '\[WP-11\]'` |
| WP-12 | 完成（三個失效的禁止／要求規則恢復作用） | 見 `git log --grep '\[WP-12\]'` |
| WP-21 | 完成：`federated_muc.rs` 7,326 行拆為 presence／message／iq／owner／admin／moderate／tests，父檔 843 行；74 個項目不變，可見性一輪回饋 | 見 `git log --grep '\[WP-21\]'` |
| WP-31 | 完成：`operation_runtime.rs` 測試移至 `operation_runtime/tests.rs`（47 個項目不變），catalog anchor 同步 | 見 `git log --grep '\[WP-31\]'` |
| BUG-01 | 完成：spawned heartbeat 以 drop guard 停止；移除 guard 時新測試失敗 | 見 `git log --grep '\[BUG-01\]'` |
| WP-13 | 完成：`muc-cluster-wsl.sh` 的 `db/cluster_muc.rs`、`cluster.rs` 靜態契約改以模組讀取；7 個反例全部如預期失敗 | 見 `git log --grep '\[WP-13\]'` |
| WP-22 | 完成：`db/pubsub.rs` 4,565 行拆為 node／subscription／affiliation／item／collection／disco／digest，父檔 1,161 行；109 個項目不變，以 `pub use self::子模組::*;` 轉出、可見性不動；agy 在 SQL 字面值內多加一個空白，由逐位元組字面值比較抓到並一輪修正 | 見 `git log --grep '\[WP-22\]'` |
| WP-23 | 完成：`db/cluster_muc.rs` 5,964 行拆為 query／session_route／outbox／room／moderation／admin_batch／affiliation／occupancy，父檔 1,090 行；121 個項目不變，唯一可見性變更為 `grant_cluster_muc_invitation_in_tx` 由 `pub(super)` 改為等價的 `pub(in crate::db)`。兩個 `include_str!` 自讀測試改讀 `MODULE_SOURCE`（其中一個禁止型斷言原本已靜默失效），並以反例確認 | 見 `git log --grep '\[WP-23\]'` |
| WP-03 | 完成：`scripts/check-move-only.mjs`、`scripts/run-ci-offline.mjs`、`scripts/checkout-fingerprint.sh`，兩組測試接入 CI `web-static`。新規則把子檔的單一 `super::` 視為原本的 `self::`，補上舊工具的盲點；以 `--after-rev` 重驗 WP-21／22／23／31，結果與當時一致。四輪回饋修正了路徑打錯時仍判通過、測試檔語法錯誤與 workflow 不支援寫法未直接失敗等問題 | 見 `git log --grep '\[WP-03\]'` |
| WP-14 | 完成：架構與執行門禁對 `xmpp/protocol/muc.rs` 改以模組讀取（遙測檢查讀含測試子檔的全模組）。反例顯示舊的單檔讀取漏看既有子檔 `muc/presence.rs` 中的 `state.cluster`；`saved_stage4.rs` 的 `state.metrics` 與 `muc/message.rs` 的重複 `muc_message` 本體均如預期失敗 | 見 `git log --grep '\[WP-14\]'` |
| WP-04 | 完成：只移動檢查把固有 impl 區塊展開為成員比對，trait impl 維持整體；impl 標頭註解與只含註解的結尾也納入比較。12 個新測試；以 `--after-rev` 重驗 WP-21／22／23 結果不變；兩輪回饋修正重構時被加倍的反斜線跳脫 | 見 `git log --grep '\[WP-04\]'` |
| WP-24 | 完成：`xmpp/protocol/muc.rs` 6,165 行拆為 admin／admin_batch／discussion／owner／moderate／register／groupchat／join，父檔 973 行，最大子檔 `join.rs` 1,438 行；兩個 `impl ProtocolSession` 區塊的方法分到各子檔自己的 impl 區塊，182 個項目不變、0 輪回饋。32 項可見性變更全部是維持原範圍的寫法；2,186 個測試名稱不變；6 個反例（`state.cluster`、`state.metrics`、`state.pool`、移除 MUC 階段、改動討論封套、原始 XML 字面值）放入新子檔均被門禁抓到。後續：`muc_presence`（1,384 行）、`muc_admin_set`（998 行）、`muc_owner_set`（645 行）、`muc_message`（614 行）是單一函式過長，屬邏輯重構，不在只移動範圍 | 見 `git log --grep '\[WP-24\]'` |
| WP-15 | 完成：架構與執行門禁對 `db/archive.rs` 改以模組讀取（`payload_value` 禁止檢查與個人 admission insert 計數讀含測試子檔的全模組）。5 個反例：測試子檔中的 `payload_value`、搬入子檔後改壞的 `impl Drop for FederatedMamRoomGuard`、搬入測試子檔的 `commit_mix_archive` 均以對應規則失敗；原樣搬入正式子檔的兩者仍通過。初版規格措辭含糊致 agy 未做修改，改為逐字原文／新文後一次完成 | 見 `git log --grep '\[WP-15\]'` |
| WP-05 | 完成：只移動檢查依實際模組深度（子目錄＋內嵌模組層數）換算開頭的 `super::`，整個內嵌模組搬成獨立檔案時不再誤判；深度 0 與 1 的結果與舊規則相同。6 個新測試；以 `--after-rev` 重驗 WP-21／22／23／24／31 結果不變；以 `db/archive.rs` 的 `history_identity_pg_tests` 試搬，新規則判為相同、舊規則判為不同 | 見 `git log --grep '\[WP-05\]'` |
| WP-25 | 完成：`db/archive.rs` 5,256 行拆為 personal_history／mix_archive／mam_query／mam_room／offline，三個內嵌測試模組改為獨立檔案（模組路徑與深度不變，依 WP-05 規則比對），父檔 306 行，最大正式子檔 `personal_history.rs` 843 行、測試檔 `history_identity_pg_tests.rs` 1,925 行。101 個項目不變；唯一的非搬移修改是自讀測試改讀 `MODULE_SOURCE`、migration 路徑多一層 `../`，另加守衛測試。35 項可見性變更全部是維持原範圍的寫法；測試名稱除新增守衛測試外不變。兩輪回饋修正 agy 在 SQL 字串內多加的空白；`MODULE_SOURCE` 依字母排列使順序相依的契約取錯片段，改為原檔順序。5 個反例（測試檔中的 `payload_value`、改壞房間鎖的釋放、改壞 MIX 封存提交、改壞精確重播比對、自清單移除子檔）均被抓到 | 見 `git log --grep '\[WP-25\]'` |
| WP-16 | 完成：架構門禁、執行門禁與 `test-mix-outbox-boundaries.mjs` 對 `xmpp/protocol/mix.rs` 改以模組讀取；執行門禁原本在第一個測試模組處截斷原始碼，模組讀取後子檔接在父檔之後會被一併截掉，改為逐一移除 `#[cfg(test)]` 模組。盤點時發現架構門禁對協議層 `state.pool`／`sqlx::`／`PgPool`／db 依賴的計數只讀 `src/xmpp/protocol/` 頂層檔案，`mix/`、`federated_muc/` 等子目錄的正式程式碼不在內（`muc/` 另有 WP-14 的模組檢查）；改為逐一讀取各頂層模組。門禁輸出與測試數不變。反例：`mix/forms.rs`、`federated_muc/owner.rs` 加入 `sqlx::` 修改前通過、修改後失敗；三個受檢函式搬入新子檔後通過，在子檔中改壞則失敗；宣告為 `#[cfg(test)]` 的子檔不算正式程式碼；子檔內的測試模組被移除 | 見 `git log --grep '\[WP-16\]'` |
| WP-26 | 完成：`xmpp/protocol/mix.rs` 7,647 行拆為 session／message／presence／channel_iq／channel_pubsub／channel_mam／iq_parse／payloads／federation／relay／local_delivery／channel_delivery／claimed，內嵌測試模組 `shared_claimed_delivery_policy_tests` 改為獨立檔案；父檔 296 行，保留命名空間常數、共用的網域輔助函式與兩個工作者註冊（`catalog/runtime-experiments.json` 的 `owner` 不變），最大子檔 `federation.rs` 997 行。361 個項目不變，118 項可見性變更全部是私有改為 `pub(super)`；2,187 個測試名稱不變。一輪回饋撤回 agy 把 `stanza.clone()` 改成 `&stanza` 的「改善」；`cargo fmt` 對搬出的測試檔重排 match 分支，以 rustfmt 格式化原模組本體逐位元組相同證明。執行門禁兩處逐字期望與兩個自測依 R3 可見性更新。6 個反例（`channel_delivery.rs` 的認領路由形狀、`message.rs` 的前景槽與 `sqlx::`、`presence.rs` 的路由 fence、`claimed.rs` 的認領 admission、`federation.rs` 的原始 XML）均被抓到。後續：只移動檢查正規化 rustfmt 的 match 分支寫法；`session.rs` 中 `push_mix_roster_update` 上方的文件註解描述的是投遞工作者（原檔即如此，屬內容修正） | 見 `git log --grep '\[WP-26\]'` |
| WP-17 | 完成：遷移、資料庫角色、架構與執行門禁對 `db/mix.rs` 改以模組讀取（遷移檢查對已在 WP-26 拆分的 `xmpp/protocol/mix.rs` 也改讀正式模組）。遷移檢查的四段 `sed` 相鄰範圍（ACK、admission fence 的四個函式、重試及其服務端）改為依宣告讀取項目，`migration-upgrade-wsl.sh` 因此要求 node。門禁輸出與自測數不變。盤點找到四個靜默缺口，修改前通過、修改後失敗：搬出的 ACK 函式中的禁止片段、搬出的 fence 函式中的 `pg_try_advisory_xact_lock`、測試子檔中的 `mix-pam-operation-capacity-v1`、子檔中未列入清單的 fenced producer。檢查要求的函式原樣搬入子檔後由失敗改為通過，在子檔中改壞或搬入測試子檔則失敗；子檔中的 repository 呼叫者與父檔同樣豁免，`mix/forms.rs` 中的仍會失敗 | 見 `git log --grep '\[WP-17\]'` |
| WP-18 | 完成：架構、執行、OMEMO、session 生命週期、子伺服器、遷移與資料庫角色門禁對 `state.rs` 改以模組讀取；`state.rs` 已有約九十個子檔，門禁原本只讀父檔。架構門禁的 14 處取第一次出現的擷取改為要求宣告唯一（擷取結果逐字元相同）；AppState 服務存取器若從全模組收集，會把子檔中 context 型別的同名存取器也算進來，改為只從 `impl AppState` 區塊收集。執行門禁的憑證轉發檢查改為逐一移除測試模組，不再在第一個測試模組處截斷。門禁輸出與自測數不變。盤點找到四個靜默缺口，修改前通過、修改後失敗：子檔中的 AppState 服務存取器、子檔中被禁止的 runtime control refresh 工作者、子檔中 OMEMO 輪詢視窗重複計數、子檔中第二個 MUC outbox 啟動。檢查要求的函式（含 `AppState::new`）原樣搬入子檔後由失敗改為通過，在子檔中改壞或搬入測試子檔則失敗；工作者註冊搬入子檔前後都失敗 | 見 `git log --grep '\[WP-18\]'` |
| WP-27 | 完成：`db/mix.rs` 8,619 行拆為 delivery_capacity／delivery_queue／delivery_transfer／delivery_settlement／intent／channel／membership／participant／publish／mam／projection／admin／nick_preference／jid_map_retract／pam_join／pam_completion，父檔 281 行，最大子檔 `admin.rs` 781 行。226 個項目不變；71 項可見性變更全部是維持原範圍的寫法（70 項私有改為 `pub(super)`，1 項 `pub(super)` 改為 `pub(in crate::db)`）；2,191 個測試名稱不變。兩輪回饋：agy 在 `delivery_queue.rs` 的 SQL 字串內多加的空白由驅動程式的自動回饋修正；`projection.rs` 沒有 `pub` 項目，其 glob 轉出依編譯器要求改為私有 `use`。途中 agy 用量額度耗盡，中斷的一步以只移動檢查確認已完成後才續接，驅動程式此後在 agy 回報錯誤時直接停止。8 個反例（`delivery_queue.rs` ACK 中的禁止片段、`delivery_capacity.rs` 的 fail-fast 鎖與 SKIP LOCKED 不變式、`delivery_settlement.rs` 的終端重試上限、`membership.rs` 直接寫 users、`publish.rs` 中未列入清單的 fenced producer、`delivery_queue.rs` 的認領 read-empty 區分、`channel.rs` 的原始 XML）均被抓到 | 見 `git log --grep '\[WP-27\]'` |
| WP-19 | 完成：架構與遷移門禁對 `cluster.rs` 改以模組讀取（含既有子檔 `listener.rs`、`pool.rs`）。架構門禁的 13 處取第一次出現的擷取改為要求宣告唯一（擷取結果逐字元相同），遷移檢查的 MIX 叢集所有權片段改讀正式模組。門禁輸出與自測數不變。盤點找到兩個靜默缺口，修改前通過、修改後失敗：`listener.rs` 中的 `state.pool`、子檔中第二個 `maintenance_once`。檢查要求的函式（叢集維護、Redis 維護權限、MUC outbox、失敗監督、帳號撤銷、pubsub listener、訊息契約解析）原樣搬入子檔後由失敗改為通過，在子檔中改壞或搬入測試子檔則失敗；遷移檢查要求的 `NodeDeliveryContract::DurableMix` 只出現在子檔時由失敗改為通過，只出現在測試子檔時仍失敗 | 見 `git log --grep '\[WP-19\]'` |
| WP-20 | 完成：架構門禁與 `check-abuse.mjs` 對 `config.rs` 改以模組讀取（含既有子檔 `environment.rs`）；架構門禁的 3 處取第一次出現的擷取改為要求宣告唯一（擷取結果逐字元相同）。門禁輸出與自測數不變。盤點找到兩個靜默缺口，修改前通過、修改後失敗：搬入子檔並加上 `Clone` 的 `Config`、`environment.rs` 中加上 `Clone` 的 `RawConfig`。檢查要求的項目（命令池模式、執行期連線預算、預設訊息突發量）原樣搬入子檔後由失敗改為通過，在子檔中改壞或搬入測試子檔則失敗。必要片段只出現在內嵌測試模組時修改前後都通過，留待 WP-30 把測試模組移為獨立檔案 | 見 `git log --grep '\[WP-20\]'` |
| WP-28 | 完成：`state.rs` 7,744 行拆出 runtime_control／omemo_poll_admission／upload_runtime／suspended_muc／muc_resume／local_muc／federation_policy／local_session／runtime_config／telemetry_accessors／runtime_contexts／service_accessors／construction／admission_guards／jid_text 十五個子模組，兩個內嵌測試模組 muc_membership_snapshot_tests、route_helper_tests 移為獨立測試檔；父檔 656 行（保留 `AppState` 結構與兩個 `.supervise(` 註冊），最大正式子檔 `construction.rs` 1,363 行。1,262 個項目不變；106 處可見性變更全部維持原範圍（1 項 `pub(super)` 改為 `pub(crate)`，其餘是私有項目、欄位或方法改為 `pub(super)`）；2,191 個測試名稱不變。session-cleanup observer 的註冊隨 `AppState::new` 搬入 `construction.rs`，`catalog/runtime-experiments.json` 的 `owner` 同步修改，門禁與自測不需修改。拆分後一輪回饋：`jid_text.rs` 未用到的 `use super::*;` 刪除，`construction` 的 glob 只有測試使用而改加 `#[cfg(test)]`。途中兩次中斷：agy 用量額度耗盡使 `local_muc` 一步只複製未移除，還原後重跑；驅動程式的旁寫檢查在 worktree 目錄為空時誤報，改用 `nullglob` 並以只移動檢查確認該步後續接。13 個反例均被抓到：`runtime_control.rs` 的控制健康錯誤保留與新增的 runtime control refresh 工作者、`local_session.rs` 的 SM resume Pending 路由精確擁有權與憑證轉發、`construction.rs` 的 XEP-0133 命令池角色驗證、OMEMO 恢復輪詢專用池與未登記的工作者、`omemo_poll_admission.rs` 的准入上限與輪詢視窗重複計數、`suspended_muc.rs` 的 MUC SM 關聯快照、`service_accessors.rs` 新增的 AppState 服務存取器、`local_muc.rs` 的第二個 MUC outbox 啟動、目錄中過期的 observer `owner` | 見 `git log --grep '\[WP-28\]'` |
| WP-29 | 完成：`cluster.rs` 8,553 行拆出 delivery_contract／node_delivery／health／publisher／authority／worker_capabilities／teardown／maintenance_redis／recovery_replay／routing／muc_occupancy／muc_fanout／workers／muc_outbox 十四個子模組，既有子檔 listener、pool 與四個測試檔不動；父檔 571 行（保留常數含 `NODE_PROTOCOL_VERSION`、`ClusterManager` 結構、建構與能力存取器、`start_muc_outbox_delivery`），最大新子檔 `muc_outbox.rs` 787 行。431 個項目不變；219 處可見性變更全部是私有項目、欄位或方法改為 `pub(super)`；2,191 個測試名稱不變。routing、muc_fanout 只含 `impl ClusterManager` 區塊，不設 glob。拆分後 clippy 一次通過，門禁、自測與 `catalog/runtime-experiments.json` 都不需修改。authority 一步的方法範圍在 `ClusterMaintenanceRedis` 也有同名方法，提示產生器改以所屬 impl 區塊篩選，事後確認只搬走 `ClusterManager` 的方法。途中兩次中斷：以 SIGSTOP 暫停驅動程式使背景包裝視為結束而終止進行中的 agy，以只移動檢查確認 node_delivery 一步未留下改動；重開機清掉暫存區與第一個 worktree，工具由對話記錄重建，worktree 改放 `/home/liu/XMPP-worktrees/` 後自 dev 重跑全部 14 步。13 個反例均被抓到：`delivery_contract.rs` 的入站訊息契約驗證埠、`muc_outbox.rs` 的 outbox 窄清理介面、MUC 事件與受眾的獨立讀取、收件人快照邊界與離線從屬投影、`workers.rs` 的 Redis 租約維護權限、MUC 佔用協調窄埠與未登記的工作者、`maintenance_redis.rs` 的 Redis 維護配接器與釋放權杖、`worker_capabilities.rs` 的 pubsub listener 傳輸能力新增簽章者、`delivery_contract.rs` 與 `node_delivery.rs` 中改名的 `NodeDeliveryContract::DurableMix`、`routing.rs` 新增的原始對外 XML | 見 `git log --grep '\[WP-29\]'` |
| WP-30 | 完成：`config.rs` 4,279 行拆出 raw／defaults／runtime_validation／domain_policy／components／web_origin／listeners／loading／parsing／secret_files 十個子模組，內嵌測試模組移為 `config/tests.rs`，既有子檔 environment 不動；父檔 292 行（保留連線預算常數與清單、命令池與儲存池模式解析、`Config` 結構、註冊／聯邦／外部路由／元件存取器與 `Deref`），最大正式子檔 `loading.rs`（`Config::from_env`）1,151 行。257 個項目不變；166 處可見性變更全部是私有項目、欄位或方法改為 `pub(super)`；2,191 個測試名稱不變。loading 只含 `impl Config` 區塊，不設 glob；`RawConfig` 的 serde `default = "…"` 經 `raw.rs` 的 `use super::*;` 與父檔私有的 defaults glob 解析。拆分後 clippy 一次通過，門禁與自測都不需修改。一輪回饋：搬移測試模組時 agy 漏掉 `host_meta_v2_advertises_only_bounded_public_literal_addresses` 一行斷言中的 `.is_err()`，由只移動檢查抓到，修正後測試主體與原檔逐位元組相同。7 個反例均被抓到：`raw.rs` 的 `RawConfig` 加上 `Clone`、`loading.rs` 刪去執行期連線預算檢查（含只在測試檔留下該呼叫）、`runtime_validation.rs` 放寬主連線池下限、`defaults.rs` 改動預設訊息突發量（含只在測試檔留下原值）、`loading.rs` 放寬訊息突發量的驗證範圍；兩個「只在測試檔」反例在 WP-20 時不會失敗，本 WP 補上。S2 的拆檔順序至此完成 | 見 `git log --grep '\[WP-30\]'` |
| WP-32 | 完成：`cluster_listener_continuation_tests.rs`、`cluster_muc_routing_tests.rs`、`cluster_tests.rs`、`cluster_direct_admission_tests.rs` 移入 `src/cluster/`（去掉 `cluster_` 前綴，與 `mod` 名稱一致），`abuse_tests.rs` 移為 `src/abuse/tests.rs`；架構負責人以 `git mv` 搬檔，agy 刪去五行 `#[path]`，並把 `abuse/tests.rs` 中離線去重 migration 的 `include_str!` 路徑多加一層 `../`。cluster 四檔為純改名，模組路徑不變，2,191 個測試名稱不變。門禁以正式模組讀取 `cluster.rs`，依 `#[cfg(test)] mod` 排除這些子檔，門禁與自測都不需修改；基線移除五個根目錄測試檔。4 個反例均被抓到：必要片段只留在 `cluster/tests.rs`（入站訊息契約驗證埠，架構門禁）、`cluster/direct_admission_tests.rs`（`NodeDeliveryContract::DurableMix`，遷移檢查）、`cluster/muc_routing_tests.rs`（離線從屬投影，MUC 叢集靜態契約），以及在 `src/` 重新放入測試檔（結構門禁） | 見 `git log --grep '\[WP-32\]'` |
| WP-41 | 完成：S4 第一包。`pie.rs`、`identity_audit.rs` 以 `git mv` 移入新的 `src/tools/`（純改名），`tools/mod.rs` 以 `pub(crate) mod` 宣告；`main.rs` 改為 `mod tools;`，以私有的 `use tools::{identity_audit, pie};` 保留舊路徑，呼叫端不變。agy 改寫資料庫角色門禁的 `pie_source`、`db/upload_tests.rs` 的 `include_str!`、基線的兩個超標條目（行數不變）與根目錄清單。2,191 個測試名稱只有 18 個 PIE／身分稽核測試多了 `tools::` 前綴。完整 CI 抓到盤點遺漏的文件連結（`TRACEABILITY.md` 指向舊的 `identity_audit.rs`），一輪回饋修正後，5.2 改以掃描全部連結補盤點其餘 S4 WP。4 個反例均被抓到：`tools/pie.rs` 改掉 migrator 連線字串的防護訊息、移除 PIE 連線池的 schema 固定（資料庫角色門禁）、在 `tools/pie.rs` 加一行（改名後的超標條目照常限制）、在 `src/` 放回 `pie.rs`（結構門禁） | 見 `git log --grep '\[WP-41\]'` |
| WP-42 | 完成：`abuse.rs` 連同 `abuse/`、`account_recovery.rs`、`crl.rs`、`ocsp.rs`、`password_work.rs`、`tls.rs` 以 `git mv` 移入新的 `src/security/`，`security/mod.rs` 以 `pub(crate) mod` 宣告，`main.rs` 的暫時轉出加上 `use security::{…};`。七個檔案中只有 `abuse/tests.rs` 有改動：migration 的 `include_str!` 多加一層 `../`，其餘都是純改名。agy 改寫 `check-abuse.mjs` 的兩處讀取、架構門禁的三處讀取、基線的兩個超標條目（行數不變）與六個根目錄條目，以及 `TRACEABILITY.md` 的 6 個連結。2,191 個測試名稱只有 55 個多了 `security::` 前綴。8 個反例都在新路徑被抓到：`abuse.rs` 接受資料庫交易、帳號刪除回復改名租約釋放（`check-abuse.mjs`）；`abuse.rs` 公開訊息准入、帳號刪除回復讀取 metrics、`tls.rs` 取得 `AppState`（架構門禁）；`tls.rs` 加一行、放回 `src/crl.rs`（結構門禁）；`TRACEABILITY.md` 的 TLS 連結改回舊路徑（文件一致性門禁） | 見 `git log --grep '\[WP-42\]'` |
| WP-43 | 完成：`config.rs` 連同 `config/`、`error.rs`、`logging.rs`、`metrics.rs` 以 `git mv` 移入新的 `src/platform/`，`platform/mod.rs` 以 `pub(crate) mod` 宣告，`main.rs` 的暫時轉出加上 `use platform::{…};`，`use config::Config;` 等呼叫端不變。agy 改寫 `check-abuse.mjs`（config、error）、架構門禁（config 以模組讀取）、`check-omemo.mjs`（metrics）與 `listener-readiness-stress-wsl.sh` 註解中的路徑、`config/environment.rs` 的 `.env.development.example` `include_str!`（多一層 `../`）、基線的四個根目錄條目，以及 7 個文件連結。2,191 個測試名稱只有 72 個多了 `platform::` 前綴。兩輪回饋：platform 單元測試失敗，查出 `config/environment.rs` 與 `logging.rs` 以 `--exact` 重新執行自身測試，路徑字串仍是舊模組，改為 `platform::…` 後 72 個測試全部通過；據此盤點出 WSL 腳本的 `--exact` 選取（見 5.2，WP-41c 修正）。第一次 agy 呼叫因 OAuth 網路錯誤沒有執行，重試後完成。8 個反例都在新路徑被抓到：`RawConfig`、`Config` 加上 `Clone`（架構門禁）；預設訊息突發量改為 61、`IdempotencyBusy` 改名（`check-abuse.mjs`）；OMEMO 輪詢指標改名（`check-omemo.mjs`）；放回 `src/error.rs`（結構門禁）；`TRACEABILITY.md` 與 `resource-bounds` 的 config 連結改回舊路徑（文件一致性門禁） | 見 `git log --grep '\[WP-43\]'` |
| WP-41c | 完成：修正 WP-41、WP-42 遺漏的 `--exact` 測試選取（盤點見 5.2）。`pie-db-wsl.sh`、`identity-audit-db-wsl.sh` 改選 `tools::…`；`runtime-tls-test-wsl.sh` 的 CRL 案例改選 `security::crl::tests::…`，並與前兩者一樣要求輸出「1 passed」。修正前 CRL 的 8 個案例在 CI 中都選不到測試卻通過，修正後 8 個案例都實際執行並通過。以 `cargo test <路徑> -- --ignored --exact --list` 確認三個選取各選到一個測試、舊路徑選到 0 個；把 CRL 選取改回舊路徑時腳本以「expected exactly one CRL fixture test」失敗。以變數組出模組路徑的選取經搜尋為 0 | 見 `git log --grep '\[WP-41c\]'` |
| WP-44 | 完成：`capacity_maintenance.rs`、`connection_actors.rs`、`operation_runtime.rs` 連同目錄、`retention.rs`、`subscription_cleanup.rs`、`subservers.rs` 連同目錄、`test_activation.rs`、`upload_worker.rs`、`workers.rs` 以 `git mv` 移入新的 `src/runtime/`，`runtime/mod.rs` 以 `pub(crate) mod` 宣告，`main.rs` 的暫時轉出加上 `use runtime::{…};`。agy 改寫架構門禁的 9 處路徑（含 `roleIdentity` 對 `subservers.rs` 的比對，它決定維護工作者的身分前綴）、`check-subserver-boundaries.mjs` 的 3 個檔案、`test-source-module.mjs` 的夾具路徑 3 處、`runtime-experiments.json` 的 path／owner 9 處、`db/upload_tests.rs` 的 `include_str!`、基線（兩個超標條目改名、行數不變，刪除 9 個根目錄條目）、6 個文件連結與 `retention-db-wsl.sh` 的 `--exact` 選取，一輪完成。2,191 個測試名稱只有 79 個多了 `runtime::` 前綴；新選取以 `--list` 確認選到 1 個測試。`test_activation.rs` 不再是根目錄檔，檔名造成的測試分類只影響行數上限。12 個反例都在新路徑被抓到：retention、upload_worker、capacity_maintenance 取得 `AppState`，operation_runtime 把 `execute_after_commit` 改為 `execute_before_commit`（架構門禁）；`roleIdentity` 改回舊路徑（工作者清單不符）；subservers 匯入 `AppState`、`RetentionContext` 多一個欄位（子伺服器門禁）；`WorkerRegistry` 改名（執行實驗目錄）；`run_one` 改名（source-module 自測）；`workers.rs` 加一行、放回 `src/retention.rs`（結構門禁）；retention 連結改回舊路徑（文件一致性門禁） | 見 `git log --grep '\[WP-44\]'` |
| WP-45 | 完成：`main.rs` 的服務任務監督移到新的 `src/runtime/service_tasks.rs`：`ServiceTaskExit`、`ServiceTaskDrainReport`、`spawn_service_task`、`unexpected_service_task_exit`、`await_shutdown_notifications`、`drain_service_tasks`、`panic_payload` 與兩個收束逾時常數，改為 `pub(crate)`（`panic_payload` 維持私有），常數改用匯入的 `Duration`；`run()` 中的 `spawn_service_task(` 呼叫點留在 `main.rs`，架構門禁的服務任務清單照舊讀取。`shutdown_notification_tests.rs` 以 `git mv` 移到 `runtime/service_tasks/`（純改名），原本的 `#[path]` 宣告改為一般子模組；`main.rs` 測試模組中測監督程式的 5 個測試與只供測試的 `unexpected_task_exit` 移到 `service_tasks.rs` 的 `tests` 模組。`main.rs` 由 1,413 行減為 1,175 行。架構師先以腳本從 `main.rs` 產生預期的 `service_tasks.rs` 與 `main.rs` 並以 rustfmt 確認，agy 一輪完成且兩檔與預期逐字相同。綁定只有 `runtime-experiments.json` 啟動族的預算來源（路徑與 anchor）與基線的一個根目錄條目。2,191 個測試名稱中 15 個換了路徑（10 個 `runtime::service_tasks::shutdown_notification_tests::…`、5 個 `runtime::service_tasks::tests::…`），全部通過。3 個反例都被抓到：收束逾時改為 16 秒（執行實驗目錄的 anchor）；放回根目錄測試檔（結構門禁）；`run()` 中一個服務任務改名（架構門禁的服務任務清單） | 見 `git log --grep '\[WP-45\]'` |
| WP-46 | 完成：`cluster_security.rs` 以 `git mv` 移為 `src/cluster/security.rs`（純改名，1,259 行），`cluster.rs` 以 `pub(crate) mod security;` 宣告；其餘子模組維持私有，這個模組另有 `platform/config` 與 `db/cluster_keys.rs` 使用，因此對 crate 可見。`main.rs` 的暫時轉出加上 `use cluster::security as cluster_security;`，呼叫端（大多在 `cluster/` 內）不變。檔案頂層沒有 `pub(super)`，`super::` 只出現在內嵌測試模組。agy 改寫 `runtime-experiments.json` cluster 族的 owner 與預算來源路徑、基線的根目錄條目與 `TRACEABILITY.md` 連結 1 處，一輪完成。2,191 個測試名稱中 5 個改為 `cluster::security::tests::…`，全部通過。4 個反例都被抓到：owner anchor 的模組說明改字、信封有效期改為 11 秒（執行實驗目錄）；放回根目錄檔（結構門禁）；連結改回舊路徑（文件一致性門禁） | 見 `git log --grep '\[WP-46\]'` |
| WP-47 | 完成：`components.rs`（2,638 行，超標）以 `git mv` 移為 `src/s2s/components.rs`，`outbound.rs`（806 行）、`transport_parsing.rs`、`mam_pubsub_parsing.rs` 移入 `src/xmpp/`，都是純改名；`s2s/mod.rs` 與 `xmpp/mod.rs` 以 `pub(crate) mod` 宣告，`main.rs` 的暫時轉出加上 `use s2s::components;` 與 `use xmpp::{mam_pubsub_parsing, outbound, transport_parsing};`。四個檔案頂層都沒有 `pub(super)`，`super::` 只出現在內嵌測試模組。agy 改寫架構門禁 2 處、對外 XML 門禁 1 處、執行門禁的 `outbound` 檔案路徑、parser fuzz 門禁與其自測各 1 處、`bosh_ws_framing.rs` 的 `#[path]`、基線（超標條目改名、行數不變，刪除 4 個根目錄條目）與 3 個文件連結；上表列的 `fuzz/Cargo.toml` 只指向 `fuzz_targets/`，不必改。三行模組宣告使超標的 `xmpp/mod.rs` 由 1,607 行增為 1,610 行，違反 R1；依 WP-30 的作法，把它的內嵌測試模組（15 個測試）移到 `xmpp/tests.rs`，`mod.rs` 減為 1,338 行、低於上限，基線刪除該條目。架構師先以腳本產生預期的兩個檔案並以 rustfmt 確認，agy 的後續修正與預期逐字相同；`xmpp::tests::…` 的測試名稱不變。2,191 個測試名稱中 33 個加上新前綴（`s2s::components::` 22、`xmpp::outbound::` 6、`xmpp::transport_parsing::` 3、`xmpp::mam_pubsub_parsing::` 2），全部通過。離線環境沒有 `libfuzzer-sys`，無法建置 fuzz 目標，`#[path]` 由 parser fuzz 門禁與其自測確認。8 個反例都被抓到：元件路由與 S2S 的託管網域判斷參數對調、元件遙測改名（架構門禁）；元件模組加入字串拼接的 XML（對外 XML 門禁）；`bosh_auth_control` 改為 `false`（執行門禁）；fuzz `#[path]` 改回舊路徑（parser fuzz 門禁）；`components.rs` 加一行、放回 `src/outbound.rs`（結構門禁）；連結改回舊路徑（文件一致性門禁） | 見 `git log --grep '\[WP-47\]'` |
| WP-48a | 完成，三個提交：WP-48 的路徑改寫會使十個超標檔變長（見 5.2），先把其中八個檔案的內嵌測試模組移為子檔，作法同 WP-30、WP-47：`bosh.rs`、`db/reports.rs`、`security/tls.rs`、`services/sm.rs`、`xmpp/protocol/messaging.rs`、`xmpp/protocol/sm.rs` 的 `tests`，`xmpp/protocol.rs` 的 `legacy_sasl_wire_tests`，`xmpp/protocol/misc.rs` 的 `legacy_tests`。父檔保留 `#[cfg(test)] mod <名稱>;`，本體少一層縮排，但 `services/sm` 測試中多行 SQL 字串的續行保留原縮排，字串內容不變；rustfmt 另把 42 個敘述合併成較少行。架構師以腳本與 rustfmt 產生預期檔，agy 產出的 16 個檔案逐位元組相同；`services/sm/tests.rs` 第一次留下 350 行未去縮排，經兩次定點修正。綁定兩處：`check-session-lifecycle-boundary.mjs` 改從 `legacy_sasl_wire_tests.rs` 讀取回歸測試 `drop_requires_local_quiesce(false, 1)`，`runtime-experiments.json` 的 session-regression 測試路徑改為 `services/sm/tests.rs`。只移動檢查把 `security/tls.rs` 的一個測試判為不同：行尾 `\` 續行的字串少一層縮排，但值不變。因此先以單獨提交讓檢查器比較前刪去續行開頭的空白（見 5.2），並補自測。2,191 個測試名稱不變。接著改寫這十個檔案與搬出的測試檔中 199 處舊路徑（`outbound` 157、`crl` 14、`abuse` 11 等），檔案中不再有舊路徑；`db/sm.rs`（48 處）與 `cluster/listener.rs` 以 `use crate::xmpp::outbound;` 匯入一次再寫 `outbound::X`，否則仍會變長，其餘檔案寫完整路徑。架構師以 WP-48 的 codemod 與 rustfmt 算出結果，寫成五份共 182 處的精確替換，agy 的結果逐位元組相同。基線只在最後一次調降，與 WP-48a 之前比較：仍超標的 `bosh.rs` 3,229→2,122、`security/tls.rs` 2,190→1,570、`xmpp/protocol.rs` 2,781→2,330、`xmpp/protocol/messaging.rs` 2,926→2,601、`db/sm.rs` 2,031→2,030、`cluster/listener.rs` 1,637→1,634；`db/reports.rs`、`services/sm.rs`、`xmpp/protocol/misc.rs`、`xmpp/protocol/sm.rs` 降到上限內，移出基線；結果與 `--update` 相同。途中 agy 1.3.3 不再提供原本的模型，改用 Gemini 3.8 Flash。9 個反例均被抓到：回歸測試改弱（session lifecycle 門禁）；錨點測試改名（執行實驗目錄）；以下四個由只移動檢查抓到：搬移後的斷言反轉、續行字串的內容改動、SQL 續行少一層縮排、刪掉一個搬移的測試；`bosh.rs`、`cluster/listener.rs` 各加一行，`services/sm.rs` 加到 1,501 行（結構門禁） | 見 `git log --grep '\[WP-48a\]'` |
| WP-48b | 完成：`src/db/` 36 個檔案與 `storage.rs`、`storage/s3.rs`、`stage4_replay.rs` 改用分層路徑，共 216 處（`crate::outbound` 126、`abuse` 44、`password_work` 14、`config` 8、`workers` 4 等，另有 `use crate::{…}` 群組中的項目），這些檔案中不再有舊路徑；超標檔都沒有變長，基線不變。架構師先在暫存副本以 WP-48 的 codemod 與 rustfmt 算出結果並跑過全部門禁，找出綁定 db 程式碼的門禁片段三處，在同一 WP 改寫：`check-abuse.mjs` 的註冊交易 CPU 許可參數型別、`check-execution-boundaries.mjs` 的 MIX 認領投影與 BOSH bind 擁有權，以及其自測中的 MIX 投影變異。agy 依 193 處精確替換產出，結果逐位元組相同。途中一份含 8 個 abuse／帳號儲存庫檔案的規格被 Gemini 的內容政策過濾拒收（秒退、未改任何檔案），改為逐檔送出後全部接受，之後的規格避免把這類檔案集中在同一份。2,191 個測試名稱不變。4 個反例均被抓到：註冊交易的 CPU 許可改為 `Option`（`check-abuse.mjs`）；MIX 認領投影的租約權杖換成常數、BOSH bind 不再複製成員收據、BOSH bind 改回舊路徑（執行門禁） | 見 `git log --grep '\[WP-48b\]'` |
| WP-48c | 完成：`src/state.rs` 與 `src/state/` 58 個檔案改用分層路徑，共 161 處（`crate::outbound` 34、`config` 18、`metrics` 15、`workers` 11、`operation_runtime` 10 等，另有 `use crate::{…}` 群組中的項目），這些檔案中不再有舊路徑；超標檔都沒有變長，基線不變。綁定 state 程式碼的門禁片段只有一處，在同一 WP 改寫：`check-architecture-boundaries.mjs` 要求執行期控制刷新工作者以 `crate::runtime::workers::WorkerCriticality::Critical` 與 `WorkerMode::Continuous` 受監督。agy 依 153 處精確替換產出，結果逐位元組相同。2,191 個測試名稱不變。3 個反例均被架構門禁抓到：刷新工作者改為 `Restartable`、看門狗改為固定 30 秒、改回舊路徑 | 見 `git log --grep '\[WP-48c\]'` |
| WP-48d | 完成：`src/xmpp/` 39 個檔案與 `src/bosh/` 6 個檔案改用分層路徑（`bosh.rs` 本身已在 WP-48a 處理），共 196 處（`crate::outbound` 129、`abuse` 22、`workers` 18、`password_work` 6 等，另有 `use crate::{…}` 群組中的項目），這些檔案中不再有舊路徑。`bosh/response_owner.rs` 的內容被 Stage 4 證據釘住（見 5.2），保留四處 `crate::outbound`；同一 WP 的第一個提交先恢復 WP-48b 改到的 `stage4_replay.rs`，並把 19 個被釘住檔案的 SHA-256 記錄為結構基線的 `pinned`，結構門禁比對內容，`--update` 保留這些項目，自測增加 4 個。超標檔都沒有變長，基線不變。`transport_parsing`、`mam_pubsub_parsing` 在此失去最後的呼叫端，未使用的 import 會讓 clippy 失敗，因此一併刪除 `main.rs` 中這兩個轉出；之後每個子 WP 刪除自己清空的轉出，其餘留給 WP-48g。綁定這些程式碼的門禁片段在同一 WP 改寫：架構門禁的 MIX 外送工作者監督參數（`crate::runtime::workers`），以及執行門禁的三處 `crate::xmpp::outbound` 片段（BOSH 啟用的第一個 `OutboundItem`、MIX 本地型別化移交的三個 `MixTransportCompletion` 分支、SM 記錄的 `DurableDeliverySuperseded` 判斷）與其自測中的對應變異。agy 依 196 處精確替換產出，結果逐位元組相同；完整 CI 因 `response_owner.rs` 的 Stage 4 歷史綁定測試失敗，架構師恢復該檔與執行門禁中它的來源欄位片段。第一個提交的 17 處替換由 agy 產出，自測檔結尾多一個空行，經一次定點修正後相同。2,191 個測試名稱不變。12 個反例均被抓到：MIX 外送工作者改為 `Critical` 或改回舊路徑（架構門禁）；三處片段各改回舊路徑、SM 記錄在任何檢查點錯誤後都還原（執行門禁）；`stage4_replay.rs` 改用分層路徑、`response_owner.rs` 改用分層路徑、`compact.rs` 與存檔夾具被改（結構門禁）；門禁不再比對雜湊、`--update` 丟掉 `pinned`（結構自測） | 見 `git log --grep '\[WP-48d\]'` |
| WP-48e | 完成：`src/services/` 26 個檔案與 `crates/edges/northstar-http/src/` 17 個檔案改用分層路徑，另加 `crate::abuse` 的最後一個呼叫端，共 171 處（`crate::outbound` 71、`abuse` 52、`error` 10、`config` 9、`workers` 8 等，另有 `use crate::{…}` 群組中的項目），這些檔案中不再有舊路徑；超標檔都沒有變長，基線不變；`error`、`password_work`、`abuse` 的轉出失去最後的呼叫端而刪除：services 與 api 改完後，`crate::abuse` 只剩 `s2s/inbound_tests.rs` 的一個測試使用，它只在 `cfg(test)` 編譯，`abuse` 轉出在二進位建置中成為未使用的 import，clippy 失敗；因此這一行提前在此改寫（原屬 WP-48f），並刪除 `abuse` 轉出，由架構師直接修改。舊的預期鏈只在 48d 與 48g 跑過 clippy，48e 的這個問題到 worktree 驗證才發現。執行門禁的原生 MIX 確認片段改為 `crate::xmpp::outbound`。`fuzz/fuzz_targets/rest_extractors.rs` 以 `#[path]` 引入 `crates/edges/northstar-http/src/extract.rs` 並提供 `AppError` 替身，`extract.rs` 改用 `crate::platform::error` 後，替身由 `mod error` 移入 `mod platform { pub mod error }`。fuzz crate 無法離線建置（缺 `libfuzzer-sys`），架構師以暫存 crate 搭配 `libfuzzer-sys` 的本地替身編譯同一檔案：新舊兩檔一致時通過，新 `extract.rs` 配舊替身時失敗。agy 依 153 處精確替換產出，結果逐位元組相同；規格依敏感詞數分組（每份約 24 個以內）以避開 Gemini 內容過濾。2,191 個測試名稱不變。3 個反例均被抓到：原生 MIX 確認改回舊路徑或不轉交請求（執行門禁）、fuzz 替身留在 `mod error`（fuzz 檢查） | 見 `git log --grep '\[WP-48e\]'` |
| WP-48f | 完成：其餘呼叫端改用分層路徑：`src/cluster.rs` 與 `src/cluster/` 12 個、`src/runtime/` 9 個、`src/s2s/` 8 個、`src/platform/` 與 `src/tools/` 各 2 個檔案，以及 `src/security/account_recovery.rs`，共 163 處（`crate::cluster_security` 55、`outbound` 40、`workers` 16、`config` 10 等，另有 `use crate::{…}` 群組中的項目）；除 `main.rs` 與兩個被 Stage 4 證據釘住的檔案（WP-48d）外，整個 crate 不再有舊路徑。超標檔都沒有變長，基線不變；`cluster_security`、`metrics`、`connection_actors`、`crl`、`ocsp`、`tls` 的轉出失去最後的呼叫端而刪除；`outbound` 的轉出留給那兩個檔案，其餘轉出只有 `main.rs` 自己使用。綁定這些程式碼的門禁片段在同一 WP 改寫：聯邦路由門禁的 S2S 直接路由 adapter 簽名（`crate::xmpp::outbound`）與其自測，以及子伺服器門禁的維護訂閱清理看門狗（樣式由可選的 `crate::` 改為可選的 `crate::runtime::`）與其自測。agy 依 154 處精確替換產出，結果逐位元組相同。2,191 個測試名稱不變。4 個反例均被抓到：adapter 改回舊路徑或改為借用 enqueue（聯邦路由門禁）；清理看門狗改回舊路徑或改為固定 5 秒（子伺服器門禁） | 見 `git log --grep '\[WP-48f\]'` |
| WP-48g | 完成：刪除 `main.rs` 剩下的 14 個舊路徑轉出（只有 `main.rs` 自己使用），`main.rs` 自身 43 處改用分層路徑（`platform::config::Config`、`runtime::subservers::run_maintenance`、`tools::pie::run` 等），此後舊路徑只剩 `crate::outbound` 仍可編譯：Stage 4 證據釘住內容的 `bosh/response_owner.rs` 與 `stage4_replay.rs` 還使用它（見 5.2），`main.rs` 保留 `use xmpp::outbound;` 並註明原因。結構門禁改為拒絕其他檔案使用 `crate::outbound`（直接寫或作為 `use crate::{…}` 群組的項目，註解除外），自測增加 2 個、擴充 1 個。讀取 `main.rs` 的門禁片段同步改寫：架構門禁的 `platform::logging::report_result(run().await)` 與工作者註冊表中的清理看門狗，以及子伺服器門禁的維護分派。架構門禁有兩條排除規則（caps 效果分派不得接收 `&Metrics`、帳號刪除復原不得持有 `Arc<Metrics>`）原本只接受可選的 `crate::metrics::` 前綴，自 WP-43 起有效的 `crate::platform::metrics::Metrics` 可以繞過，反例證實舊樣式抓不到；改為接受 `crate::`、`platform::`、`metrics::` 任意組合的前綴。agy 依 54 處精確替換產出，結果逐位元組相同。2,191 個測試名稱不變。8 個反例均被抓到：`main` 的結果回報改回舊路徑、清理看門狗改為固定 5 秒、caps 接收 `&crate::platform::metrics::Metrics`、復原持有 `Arc<crate::platform::metrics::Metrics>`（架構門禁）；維護分派改回舊路徑（子伺服器門禁）；其他檔案直接寫 `crate::outbound` 或在群組中寫 `outbound::…`（結構門禁）、門禁不再檢查群組項目（結構自測） | 見 `git log --grep '\[WP-48g\]'` |
| WP-49 | 完成，兩個提交，處理 S2–S4 留下的三個後續項目。`check-subserver-boundaries.mjs` 盤點結構欄位的正規表示式只接受 `pub` 與 `pub(crate)`，宣告為 `pub(super)` 或 `pub(in …)` 的欄位不列入盤點，新增欄位可繞過能力清單；改為接受任何 `pub(…)`，現有四個結構沒有這類欄位，結果不變，自測增加 2 個。`xmpp/protocol/mix/session.rs` 中 `push_mix_roster_update` 上方的註解描述的是 MIX 投遞工作者（從拆分前的 `mix.rs` 帶來），改為描述函式本身。`check-move-only.mjs` 把只含一個運算式的 match 分支區塊視同去掉區塊的寫法（rustfmt 隨縮排在兩者間切換，見第 6 節），有頂層 `;`、註解或開頭屬性的區塊與空區塊照原樣比較；WP-26 以 `--after-rev` 重新稽核由不同（1／1）變為相同，其他拆分 WP 的稽核結果不變，自測增加 1 個。agy 依 8 處精確替換產出，結果逐位元組相同；架構負責人審閱探針後在自測補 3 行守衛斷言（合法 Rust 的比較無法區分有無 `;` 守衛）。9 個反例都失敗：兩個受限可見性的新欄位（門禁）、舊正規表示式（自測）、不展開區塊（自測與 WP-26 稽核）、拿掉 `;`／註解／屬性／空區塊守衛（自測） | 見 `git log --grep '\[WP-49\]'` |
| WP-61 | 完成：`KNOWN_ISSUES.md` 開頭的遷移鏈敘述由 `0001`–`0156`／155 項改為 `0001`–`0158`／157 項。這句話在 9/29 的審計中已漂移過一次，因此文件一致性門禁改由 `migrations/` 推導範圍、數量與刻意缺號（現為 `0021`），忽略空白後逐字比對；新增 migration 或出現新缺號而沒有同步這句話時失敗。`README.md` 與 `docs/README.zh-TW.md` 的發行套件段落原寫「維護者發佈後提供」，改為已發佈（`v0.2.0` 於 2026-09-20 發佈），保留 tag workflow 先建草稿、審閱後才發佈的說明；發佈狀態無法離線驗證，不加門禁。agy 依 5 處精確替換產出，結果逐位元組相同；5 個反例（舊範圍、舊數量、缺少缺號、新增 migration 並同步四份操作文件的連結、移走一個 migration）都由新檢查抓到 | 見 `git log --grep '\[WP-61\]'` |
| WP-62 | 完成：`docs/HANDOFF.md` 停在 2026-09-29（等待是否重跑浸泡），以 `git mv` 移為 `docs/handoff/2026-09-29/HANDOFF.md`，開頭註明為歷史快照並連到現行交接，8 個相對連結多兩層 `../`。新的 `docs/HANDOFF.md` 只記錄不屬於其他權威文件的現況（分支與推送、本機 VM 實驗室、接手步驟），其餘只連結；VM 狀態（六台 shut off、沒有 `northstar*` user unit、私有證據沒有 9/29 之後的浸泡紀錄）於 2026-10-13 核對。`docs/README.md` 新增狀態地圖，列出九類狀態各自的權威文件（第 1 節第 5 項），`src/` 一列連到本文。文件一致性門禁要求狀態地圖存在並連結這九個權威來源，且現行交接連結狀態地圖。agy 依 10 處精確替換與 1 個新檔產出，結果逐位元組相同；6 個反例（缺少地圖標題、地圖缺交接或本文、migrations 連結移出地圖、交接不連結地圖、移動後的交接保留舊相對連結）都失敗 | 見 `git log --grep '\[WP-62\]'` |
| WP-63 | 完成：WP-48 留下只在內文提到的舊路徑（見 5.2）。15 份文件（`docs/` 6 份與 9 份 `crates/*/MIGRATION.md`）中 48 處根目錄模組路徑改為分層路徑（`cluster_security` 改為 `src/cluster/security.rs`）。`docs/architecture/resource-bounds.zh-TW.md` 的 23 個原始碼連結帶著審閱時的行號，搬移後已不對應；改為固定到審閱提交 `f1e4f83` 的 GitHub 永久連結（四個已搬移的檔案用該提交的舊路徑），並註明行號屬於該提交。文件一致性門禁新增第 4 節 R8：現行文件與 MIGRATION.md 寫出 26 個已移走模組的根目錄路徑（含 `../src/` 與目錄形式）時失敗；有日期的紀錄、`CHANGELOG.md`、本文與 `http(s)` 連結略過，摘要行加上通過的文件數。agy 依 5 份規格共 41 處精確替換產出（內容過濾器限制每份規格的敏感詞數，`northstar-abuse-policy` 另拆兩份）；`northstar-xep-0059/MIGRATION.md` 少了檔首 BOM，由架構負責人補回，其餘逐位元組相同（預期檔原本漏了該檔的 7 個 CR，以 agy 保留的原始位元組為準）。8 個探針：現行文件、MIGRATION.md、未連結的 `../src/` 形式與目錄形式的舊路徑都失敗；固定提交的連結、crate 內部路徑、有日期的交接與 `CHANGELOG.md` 都通過 | 見 `git log --grep '\[WP-63\]'` |
| WP-71a | 完成：`src/xmpp/` 13 個超標檔的 14 個頂層內嵌測試模組（195 個測試）移為子檔，例如 `frame_execution.rs` 移為 `frame_execution/tests.rs`；`saved_case.rs` 的兩個模組分別移為 `saved_case/route_observation_tests.rs` 與 `saved_case/replacement_gate_tests.rs`。原處只留 `#[cfg(test)] mod <模組>;`。13 個父檔由 31,375 行減為 21,654 行；子檔共 9,639 行，最大的 2,045 行，在測試上限內。基線刪除 6 個降到上限內的條目（`frame_execution.rs`、`auth_publication.rs`、`caps.rs`、`dispatch.rs`、`saved_stage4.rs`、`sm_owner.rs`），下修 7 個（如 `pep.rs` 由 3,884 減為 3,308）。`pep/tests.rs` 的 `include_str!` 改讀 `../pep.rs`；`catalog/runtime-experiments.json` 中 frame_execution 測試的錨點由 `mod tests {` 改為 `mod tests;`。架構負責人以腳本產生預期檔（去縮排、`cargo fmt`、修正相對路徑與錨點、基線 `--update`），每個模組一份規格，列出去縮排後被 rustfmt 重排的行。agy 依 15 份規格產出，`presence/tests.rs` 有兩處 `assert_eq!` 少了 `!`，由架構負責人補回，其餘逐位元組相同。2,191 個測試名稱不變。3 個反例都失敗：錨點改回 `mod tests {`（執行實驗門禁）、`presence.rs` 多一行（結構門禁）、`include_str!` 改回原路徑（無法編譯） | 見 `git log --grep '\[WP-71a\]'` |
| WP-71b | 完成：`src/db/` 14 個超標檔的 16 個頂層內嵌測試模組（95 個測試）移為子檔，例如 `roster.rs` 的 `blocking_match_tests` 移為 `roster/blocking_match_tests.rs`；`capacity.rs` 與 `cluster_keys.rs` 各有兩個模組。14 個父檔由 32,418 行減為 23,726 行；子檔共 8,626 行，最大的 1,439 行。基線刪除 6 個降到上限內的條目（`capacity.rs`、`cluster_keys.rs`、`data_lifecycle.rs`、`messaging.rs`、`profile.rs`、`s2s.rs`），下修 8 個（如 `roster.rs` 由 3,927 減為 2,480）。相對路徑多一個 `../` 的有 `api_operations/tests.rs` 的 `include!`，以及 `capacity`、`cluster_keys`、`data_lifecycle`、`replay` 子檔讀 migration、部署 grants SQL 與父檔的 8 個 `include_str!`（`replay.rs` 改讀 `../replay.rs`）。agy 依 17 份規格產出，3 個子檔有縮排差異，由架構負責人改回，其餘逐位元組相同。`api_operations/tests.rs` 的 35 行 SQL 續行都多一格：規格把要原樣保留的續行列成「`line N: 原文`」，agy 把冒號後的分隔空白算進縮排；m4 起改列為「`line N (K leading spaces): 去掉前導空白的文字`」，之後的 88 行續行都正確（第 6 節第 5 項）。`messaging/tests.rs` 與 `admin_commands/boundary_tests.rs` 各有 2 行多去掉 4 格。2,191 個測試名稱不變。3 個反例都失敗：`roster.rs` 多一行、刪除條目的 `cluster_keys.rs` 增為 1,505 行（結構門禁）、`include!` 改回原路徑（無法編譯） | 見 `git log --grep '\[WP-71b\]'` |
| WP-71c | 完成：其餘 18 個超標檔的 22 個頂層內嵌測試模組（241 個測試）移為子檔，分布在 `crates/edges/northstar-http/src/`、`src/runtime/`、`src/s2s/`、`src/services/`、`src/storage*`、`src/tools/` 與 `direct_replay.rs`。`services/muc.rs` 有四個模組，`direct_workflow.rs` 有兩個；`api/mod.rs` 的子檔是同一目錄的 `api/tests.rs`。18 個父檔由 38,553 行減為 27,011 行；子檔共 11,451 行，最大的 1,333 行。基線刪除 10 個降到上限內的條目，下修 8 個（如 `services/mix.rs` 由 3,616 減為 3,289）。`api/system/tests.rs` 的 8 個 `include_str!`／`include_bytes!` 路徑多一個 `../`；`catalog/runtime-experiments.json` 中 workers 測試錨點的路徑改為 `src/runtime/workers/tests.rs`。結構門禁新增 R1 的內嵌測試規則：`countInlineTestModules` 計算沒有縮排、屬性含 `#[cfg(test)]` 或 `#[cfg(all(test, …))]` 的 `mod 名稱 {`；基線中的超標生產檔含這類模組時失敗，釘住的檔案除外（`stage4_replay.rs` 與 `bosh/response_owner.rs` 各保留一個）。自測增加 2 個、擴充 1 個。agy 依 24 份規格產出，結果逐位元組相同。兩次網路中斷（m3、m9）由驅動程式停下後重跑；此後只有在 agy 沒有改動任何檔案時，驅動程式才自動重試。2,191 個測試名稱不變。6 個反例中 5 個失敗：workers 錨點改回原路徑（執行實驗門禁）；`services/mix.rs` 放回內嵌測試模組（基線同步調高，以排除行數規則），以及 `tools/pie.rs` 加入 `#[cfg(all(test, unix))] pub(crate) mod`（結構門禁）；計數改為不累加（自測）；`api/system/tests.rs` 的 `include_str!` 改回原路徑（無法編譯）。測試檔內的內嵌模組依設計不受限，該反例照常通過 | 見 `git log --grep '\[WP-71c\]'` |
| WP-81a | 完成：`db/pubsub_repository.rs` 3,513 行拆為 conversions／outbox_rendering／pubsub_ports／pubsub_outbox／pep_ports，父檔 655 行，最大子檔 `pep_ports.rs` 1,090 行；子檔只含 trait impl，父檔只宣告模組。69 個項目不變，沒有可見性變更 | 見 `git log --grep '\[WP-81a\]'` |
| WP-81b | 完成：`db/api_operations.rs` 2,106 行拆為 operation_queue／operation_leases／target_leases／reconciliation，父檔 381 行；以 `pub use self::子模組::*;` 轉出。74 個項目不變，9 項可見性變更 | 見 `git log --grep '\[WP-81b\]'` |
| WP-81c | 完成：`db/upload.rs` 1,657 行拆為 slots／lifecycle／capacity_audit／storage_jobs／deletion，父檔 212 行；59 個項目不變，7 項可見性變更。`upload_tests.rs` 三個以 `include_str!("upload.rs")` 切割函式的測試在拆分後失敗（盤點漏看，見第 6 節第 8 點），改讀 `MODULE_SOURCE`；`upload_tests.rs` 已超過測試檔上限，完整 CI 的結構門禁拒絕它變長，守衛測試因此放在新的 `upload/module_source_tests.rs` | 見 `git log --grep '\[WP-81c\]'` |
| WP-81d | 完成：`tools/identity_audit.rs` 1,932 行拆為 identity_findings／schema／semantic_findings／invariants，父檔 566 行；64 個項目不變，27 項可見性變更 | 見 `git log --grep '\[WP-81d\]'` |
| WP-81e | 完成：`xmpp/protocol/messaging/saved_case.rs` 1,980 行拆為 ports／native／runs，父檔 510 行；87 個項目不變，29 項可見性變更 | 見 `git log --grep '\[WP-81e\]'` |
| WP-81f | 完成：`direct_replay.rs` 1,726 行拆為 case／evidence／delivery_evidence，父檔 493 行；157 個項目不變，1 項可見性變更。WP-81a–f 由 codex 平行執行，各自通過只移動檢查；整合後 fmt、clippy、單元測試與完整 CI（15 項通過、2 項本機略過）通過，基線刪除 6 個條目 | 見 `git log --grep '\[WP-81f\]'` |
| WP-82a | 完成：架構門禁對 27 個拆分目標改讀正式模組；協議目錄的清點只對 6 個目標讀模組、其餘維持單檔；`listen_once` 改以 `rustItemBody` 擷取，abuse 的 admission 檢查改為遮蔽測試模組而非在第一個測試模組截斷，MIX permit 的錯誤訊息指出子檔與行號。codex 執行 168 次反例，全部如預期 | 見 `git log --grep '\[WP-82a\]'` |
| WP-82b | 完成：對外 XML 門禁的 `services/mix.rs` 由只讀單檔改為讀正式模組並排除既有子樹 `foreground`、`outbox`（仍有原始 XML），拆出的新子檔受零預算約束；新增自測 `test-outbound-xml-construction.mjs`（14 個案例）接入 CI | 見 `git log --grep '\[WP-82b\]'` |
| WP-82c | 完成：執行、admission、子伺服器、聯邦路由與 session 生命週期門禁對 14 處讀取改讀正式模組；SASL2 計時器檢查改以 `findRustItem` 擷取入口函式，執行門禁的認證檢查逐一移除測試模組（自測增加 3 個） | 見 `git log --grep '\[WP-82c\]'` |
| WP-82d | 完成：遷移版本、資料庫角色、MUC 叢集與能力清單門禁對 6 個目標改讀正式模組；能力清單的 SQL 安全掃描逐一檢查 `db/role_attestation` 的每個正式檔案並報出子檔路徑與行號，儲存與命令角色的認證改以宣告擷取，不再以標頭之間切割 | 見 `git log --grep '\[WP-82d\]'` |
| WP-82e | 完成：`check-abuse.mjs` 對 `security/abuse`、`protocol/messaging`、`db/users`、`xml_util` 改讀正式模組；users 的交易檢查改以宣告擷取。WP-82a–e 由 codex 平行執行；整合後架構負責人在 4 個目標放入反例子檔，門禁均失敗；全部門禁、自測與完整 CI 通過 | 見 `git log --grep '\[WP-82e\]'` |
| WP-82f | 完成：架構門禁的三個直接呼叫 db:: MIX 掃描，原只豁免 `db/mix_repository.rs` 單檔，改為豁免該模組的正式檔案（測試檔照舊受檢）；執行門禁的 `MucService<R>` 檢查改選含 `fn new` 的那個同標頭 impl 區塊（`bodyContaining`），沒有或多於一個都失敗。自測增加 3 個 | 見 `git log --grep '\[WP-82f\]'` |
| WP-82g | 完成：`catalog/source-role-splits.json` 列出 `xmpp/protocol.rs`、`api/mod.rs`、`bosh.rs` 拆出的角色子檔；`source-module.mjs` 新增 `roleSplitFiles`／`readRoleSplitFile`／`validateRoleSplits` 與 `--role-split`，結構門禁驗證清單（排序、子檔存在且為葉檔、父檔有非測試的 `mod` 宣告且依宣告順序）。架構、abuse、web-auth、OMEMO、對外 XML、執行、session 生命週期、遷移版本與 runtime experiments 門禁對這三檔的單檔讀取改讀「父檔＋所列子檔」。清單為空時十個門禁輸出逐字相同；把 `bosh/action.rs` 列為子檔並放入 `protocol.state` 時架構門禁失敗，清單損毀時遷移與結構門禁失敗 | 見 `git log --grep '\[WP-82g\]'` |
| WP-82h | 完成：WP-83t、83w 拆分後執行門禁本身仍通過，但兩個自測失敗：sasl2 的 `impl ProtocolSession` 在每個檔案各出現一次而無法唯一擷取，改取含 `payload.replace_envelope(` 的區塊；BOSH、SM 與 BOSH 回應的變異輔助在第一個 `#[cfg(test)] mod tests` 截斷，模組讀取時會把附在父檔 `mod tests;` 宣告之後的子檔一併截掉，改為只以行內 `mod tests { ... }` 為界（同時讓 WP-84c 後的 BOSH 變異仍有效）。拆分前後 609 個自測都通過 | 見 `git log --grep '\[WP-82h\]'` |
| WP-82i | 完成：只移動檢查以去掉 `.rs` 推導子目錄，`api/mod.rs` 因此在 `api/mod/` 找子檔、只比較父檔；改為讀 `mod.rs` 所在的目錄，工作樹走訪也不再重複列出父檔。新增的 CLI 測試 h2 把 `mod.rs` 父檔拆出同目錄子檔，不修正時失敗。由 WP-84b 的拆分發現 | 見 `git log --grep '\[WP-82i\]'` |
| WP-83a | 完成：`s2s/inbound.rs` 3,822 行拆為 negotiation／session／dispatch／presence／iq，父檔 948 行，最大子檔 `negotiation.rs` 724 行；77 個項目不變，48 項可見性變更。`s2s/inbound_tests.rs` 的原始碼讀取改讀 `MODULE_SOURCE`（R4） | 見 `git log --grep '\[WP-83a\]'` |
| WP-83b | 完成：`xmpp/protocol/pep.rs` 3,308 行拆為 publishing／notifications／node_management／payload_validation，父檔 814 行，最大子檔 `publishing.rs` 731 行；92 個項目不變，35 項可見性變更。模組內的 `pep/tests.rs` 改讀 `MODULE_SOURCE`，在只移動檢查中顯示為一個只改讀取行的項目 | 見 `git log --grep '\[WP-83b\]'` |
| WP-83c | 完成：`services/mix.rs` 3,289 行拆為 contracts／operations／payloads／wake，父檔 1,001 行，最大子檔 `contracts.rs` 968 行；268 個項目不變，13 項可見性變更 | 見 `git log --grep '\[WP-83c\]'` |
| WP-83d | 完成：`xmpp/protocol/pubsub.rs` 3,220 行拆為 entity／owner／forms，父檔 1,221 行，最大子檔 `entity.rs` 987 行；115 個項目不變，17 項可見性變更 | 見 `git log --grep '\[WP-83d\]'` |
| WP-83e | 完成：`db/muc.rs` 3,149 行拆為 membership／history／admin，父檔 1,121 行，最大子檔 `membership.rs` 781 行；89 個項目不變，14 項可見性變更。`db/cluster_muc_tests.rs` 的原始碼讀取改讀 `MODULE_SOURCE` | 見 `git log --grep '\[WP-83e\]'` |
| WP-83f | 完成：`db/users.rs` 2,828 行拆為 registration／authentication／api_sessions，父檔 1,265 行，最大子檔 `authentication.rs` 862 行；93 個項目不變，10 項可見性變更。`db/upload_tests.rs` 讀 `db/users.rs` 的測試改讀 `MODULE_SOURCE` | 見 `git log --grep '\[WP-83f\]'` |
| WP-83g | 完成：`xmpp/xml_util.rs` 2,697 行拆為 muc／message_validation／stanza_rewrite，父檔 1,216 行，最大子檔 `message_validation.rs` 847 行；117 個項目不變，32 項可見性變更 | 見 `git log --grep '\[WP-83g\]'` |
| WP-83h | 完成：`security/abuse.rs` 2,622 行拆為 key_management／persistence／challenges，父檔 916 行，最大子檔 `challenges.rs` 701 行；201 個項目不變，49 項可見性變更 | 見 `git log --grep '\[WP-83h\]'` |
| WP-83i | 完成：`db/roster.rs` 2,480 行拆為 persistence／presence／blocking，父檔 717 行，最大子檔 `presence.rs` 933 行；80 個項目不變，21 項可見性變更 | 見 `git log --grep '\[WP-83i\]'` |
| WP-83j | 完成：`db/replay.rs` 2,396 行拆為 presence_policy／offline_delivery／bosh_transport，父檔 717 行，最大子檔 `offline_delivery.rs` 872 行；56 個項目不變，17 項可見性變更。模組內的 `replay/bosh_ack_bound_schema_tests.rs` 改讀 `MODULE_SOURCE`，在只移動檢查中顯示為一個只改讀取行的項目 | 見 `git log --grep '\[WP-83j\]'` |
| WP-83k | 完成：`tools/pie.rs` 2,219 行拆為 export_data／import_loading／import_payloads，父檔 745 行，最大子檔 `import_payloads.rs` 606 行；124 個項目不變，35 項可見性變更。`db/upload_tests.rs` 讀 `tools/pie.rs` 的測試改讀 `MODULE_SOURCE` | 見 `git log --grep '\[WP-83k\]'` |
| WP-83l | 完成：`services/pubsub.rs` 2,214 行拆為 repository_access／outbox，父檔 1,226 行，最大子檔 `outbox.rs` 520 行；130 個項目不變，3 項可見性變更 | 見 `git log --grep '\[WP-83l\]'` |
| WP-83m | 完成：`s2s/components.rs` 2,049 行拆為 connections／session／wire，父檔 523 行，最大子檔 `session.rs` 601 行；107 個項目不變，41 項可見性變更 | 見 `git log --grep '\[WP-83m\]'` |
| WP-83n | 完成：`db/admin_commands.rs` 2,037 行拆為 accounts／command_sessions／runtime_control，父檔 910 行，最大子檔 `runtime_control.rs` 453 行；73 個項目不變，4 項可見性變更 | 見 `git log --grep '\[WP-83n\]'` |
| WP-83o | 完成：`xmpp/protocol/messaging.rs` 2,036 行拆為 message_delivery，父檔 601 行，子檔 1,445 行；144 個項目不變，沒有可見性變更 | 見 `git log --grep '\[WP-83o\]'` |
| WP-83p | 完成：`db/sm.rs` 2,030 行拆為 lifecycle／persistence，父檔 972 行，最大子檔 `persistence.rs` 716 行；60 個項目不變，15 項可見性變更 | 見 `git log --grep '\[WP-83p\]'` |
| WP-83q | 完成：`services/muc.rs` 1,846 行拆為 room_operations／cluster_operations，父檔 968 行，最大子檔 `room_operations.rs` 543 行；155 個項目不變，沒有可見性變更 | 見 `git log --grep '\[WP-83q\]'` |
| WP-83r | 完成：`xmpp/protocol/commands.rs` 1,754 行拆為 execution／forms，父檔 687 行，最大子檔 `execution.rs` 691 行；82 個項目不變，21 項可見性變更 | 見 `git log --grep '\[WP-83r\]'` |
| WP-83s | 完成：`s2s/outbound.rs` 1,731 行拆為 connection／transport，父檔 816 行，最大子檔 `connection.rs` 483 行；69 個項目不變，19 項可見性變更 | 見 `git log --grep '\[WP-83s\]'` |
| WP-83t | 完成：`db/mix_repository.rs` 1,727 行拆為 repository_impl，父檔 285 行，子檔 1,448 行；33 個項目不變，沒有可見性變更 | 見 `git log --grep '\[WP-83t\]'` |
| WP-83u | 完成：`xmpp/protocol/presence.rs` 1,705 行拆為 subscriptions／availability，父檔 860 行，最大子檔 `availability.rs` 533 行；39 個項目不變，22 項可見性變更 | 見 `git log --grep '\[WP-83u\]'` |
| WP-83v | 完成：`cluster/listener.rs` 1,634 行拆為 responses，父檔 1,473 行，子檔 173 行；14 個項目不變，12 項可見性變更；`listen_once` 是單一函式，整體留在父檔 | 見 `git log --grep '\[WP-83v\]'` |
| WP-83w | 完成：`xmpp/protocol/sasl2.rs` 1,609 行拆為 parsing／authentication，父檔 826 行，最大子檔 `parsing.rs` 481 行；64 個項目不變，18 項可見性變更。對外 XML 門禁以檔案、行號與值豁免的 `</stream:stream>` 字面值由第 627 行移到第 136 行，allowlist、門禁內的自檢與 `test-outbound-xml-construction.mjs` 一併更新 | 見 `git log --grep '\[WP-83w\]'` |
| WP-83x | 完成：`db/role_attestation.rs` 1,573 行拆為 manifests／catalog，父檔 592 行，最大子檔 `manifests.rs` 549 行；34 個項目不變，9 項可見性變更。搬移的項目都是私有，父檔以私有的 `use self::子模組::*;` 匯入、不轉出（`db/mod.rs` 只轉出公開項目） | 見 `git log --grep '\[WP-83x\]'` |
| WP-83y | 完成：`db/room.rs` 1,570 行拆為 occupancy／conversions，父檔 903 行，最大子檔 `conversions.rs` 535 行；51 個項目不變，8 項可見性變更 | 見 `git log --grep '\[WP-83y\]'` |
| WP-83z | 完成：`security/tls.rs` 1,570 行拆為 certificates／material，父檔 871 行，最大子檔 `certificates.rs` 451 行；102 個項目不變，30 項可見性變更。WP-83a–z 由 codex 分兩批平行執行（每批最多 16 個），各自通過只移動檢查；整合後 fmt、clippy、單元測試、全部門禁與完整 CI（15 項通過、2 項本機略過）通過，基線刪除 26 個條目 | 見 `git log --grep '\[WP-83z\]'` |
| WP-84a | 完成：`xmpp/protocol.rs` 2,330 行拆為 legacy_auth／session_transport／session_sm，父檔 1,034 行，最大子檔 `legacy_auth.rs` 629 行；整個 protocol 模組 1,936 個項目不變，32 項可見性變更。三個子檔列入 `catalog/source-role-splits.json`，以單檔讀取 `protocol.rs` 的門禁隨之讀到搬走的程式碼 | 見 `git log --grep '\[WP-84a\]'` |
| WP-84b | 完成：`api/mod.rs` 1,539 行拆出 route_composition（572 行），父檔 1,009 行；整個 api 模組 534 個項目不變，21 項可見性變更。`api/tests.rs` 與 `api/system/tests.rs` 改讀 `MODULE_SOURCE`，守衛測試 `module_source_lists_every_role_split_child` 比對角色拆分清單 | 見 `git log --grep '\[WP-84b\]'` |
| WP-84c | 完成：`bosh.rs` 2,122 行拆為 response_output／request_policy，父檔 1,409 行，最大子檔 `request_policy.rs` 442 行；380 個項目不變，36 項可見性變更，被釘住的 `bosh/response_owner.rs` 不動。WP-84a–c 由 codex 平行執行，清單條目由整合腳本寫入；整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過，基線刪除 3 個條目 | 見 `git log --grep '\[WP-84c\]'` |
| WP-91 | 完成：`check-move-only.mjs` 的 `normalizeItems` 接收檔案路徑，`include_str!`／`include_bytes!` 的第一個一般字串參數依所在檔案解析為儲存庫路徑後比對；raw／byte 字串、含跳脫的字串、`include!` 與其他字面值仍逐位元組比對。自測 32 項通過；CLI 測試要呼叫 git，codex 沙箱中無法執行，由架構負責人執行 | 見 `git log --grep '\[WP-91\]'` |
| WP-92a | 完成：`db/upload_tests.rs` 3,429 行拆為 capacity_authority／storage_jobs／capacity_admission／source_contracts 四個子測試模組（`db/upload_tests/*_tests.rs`，最大 1,146 行），父檔留匯入與共用的 `insert_user`（42 行）；23 個項目不變。12 個 `include_str!` 多一個 `../`、3 個 `super::module_source()` 多一層，由只移動檢查確認 | 見 `git log --grep '\[WP-92a\]'` |
| WP-92b | 完成：`db/pubsub_integration_tests.rs` 6,108 行拆為 8 個子測試模組（`db/pubsub_integration_tests/*_tests.rs`，最大 1,099 行），父檔留匯入與共用 helper（380 行）；48 個項目不變，`pubsub-db-wsl.sh` 的 27 個選擇器加上子模組。WP-91、92a、92b 整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過；去掉子模組一段後 2,199 個測試名稱與 254 個 ignored 測試不變；基線刪除 2 個條目，只剩被釘住的 3 個生產檔 | 見 `git log --grep '\[WP-92b\]'` |
| WP-93 | 完成：`pubsub-db-wsl.sh` 補上 collection_graph 的兩個資料庫測試（子節點擁有權與舊邊不外洩、子節點擁有者撤銷後的邊插入線性化），從此由 CI 的 PubSub 資料庫分片執行；腳本 40 個選擇器各恰好對應一個 ignored 測試 | 見 `git log --grep '\[WP-93\]'` |
| WP-101 | 完成：`catalog/source-layers.json` 以頂層模組定義五層（組合 4、介面卡 3、應用 2、平台 1、facade 0）與各層的 `may_use`，別名 `outbound`→`xmpp`；`scripts/check-layer-dependencies.mjs` 從 `src/main.rs` 沿 `mod` 宣告建立生產模組樹（測試專用 cfg 下的宣告連同子樹排除），去掉檔內測試碼後收集 `crate::` 路徑、use 群組、到達根的 `super::` 與 `pub(in crate::x)` 指向的頂層模組。基線 139 條（110 檔）；新違規、過期的基線項目、不在任何層的目標，以及 `may_use` 列出較高 rank 的 catalog 都失敗。門禁與 33 個自測接入 `web-static` | 見 `git log --grep '\[WP-101\]'` |
| WP-102 | 完成：`runtime/workers.rs`（含測試）與 `runtime/connection_actors.rs` 以 `git mv` 原樣移到 `platform/`；43 個檔案的 92 處路徑、架構門禁的 4 個樣式、`catalog/runtime-experiments.json` 的 3 個錨點與 `docs/PROGRAM_RESPONSIBILITIES.md` 的 2 處路徑隨之改寫；24 個測試的路徑由 `runtime::` 改為 `platform::`，其餘名稱不變。基線減少 18 條 | 見 `git log --grep '\[WP-102\]'` |
| WP-103 | 完成：`state/jid_text.rs` 以 `git mv` 原樣移到 `platform/jid_text.rs`；`state.rs` 改為私有匯入，`state/` 下的模組照舊經 `use super::*;` 取用；api、db、direct_replay、runtime 與 xmpp 的呼叫方改用 `crate::platform::jid_text`。基線減少 6 條 | 見 `git log --grep '\[WP-103\]'` |
| WP-104 | 完成：`SerializableMucOccupant`、`LocalMucOccupantIdentity` 與兩者間的轉換逐字移到 `services::muc::occupancy`，由 `services::muc` 轉出；`MucOccupant` 與兩個 `From<&MucOccupant>` 留在 `state/local_muc.rs`，29 個檔案改用 `crate::services::muc`。基線減少 11 條。WP-101–104 由 codex 平行執行，依序整合，每步以 `--write` 重寫基線且只刪不增；整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過，基線由 139 條降到 104 條（90 檔） | 見 `git log --grep '\[WP-104\]'` |
| WP-111 | 完成：`services` 的 19 個檔案與 `xmpp/protocol/sm_owner.rs` 共 73 處路徑改為直接引用 workspace crate 中的定義（`northstar_delivery_core` 的遞送型別與 `BoshResponseOwnership`、`northstar_xml_builder::XmlElement`、`northstar_message_core` 的直送模式、`northstar_xep_0016::PrivacyStanzaKind`、`northstar_session_core::JoinedMucMembership`）；`check-execution-boundaries.mjs` 的原生 MIX ACK 期望字串隨路徑更新。基線減少 12 條 | 見 `git log --grep '\[WP-111\]'` |
| WP-112 | 完成：`RetentionStore`、`RetentionRepository` 與 `SubscriptionCleanupRepository` 逐字由 `runtime` 移到新的 `services::maintenance_repositories`，`db` 照舊轉出 `RetentionStore`。基線減少 1 條 | 見 `git log --grep '\[WP-112\]'` |
| WP-113 | 完成：`ConflictPolicy`、`PieUser`、`PreparedUser` 與其下的名冊、離線訊息、私有 XML、出席、PEP、封存紀錄逐字由 `tools/pie.rs` 移到 `db/pie/model.rs`；`PieUser` 的兩個私有欄位改為 `pub(crate)`，工具的 `MODULE_SOURCE` 不變。基線減少 1 條 | 見 `git log --grep '\[WP-113\]'` |
| WP-114 | 完成：`s2s/dane.rs` 原樣、`s2s/lab_dnssec.rs` 只改匯入行，以 `git mv` 移到 `security/`；兩者共用的公開 IP 判斷移到新的 `security::address_scope`；11 個測試的路徑由 `s2s::` 改為 `security::`。基線減少 3 條 | 見 `git log --grep '\[WP-114\]'` |
| WP-115 | 完成：`xmpp/extensions.rs` 以 `git mv` 原樣移到 `platform/extensions.rs`，13 處路徑與 `docs/LIBRARY_SPLIT_LEDGER.md` 隨之改寫；3 個測試的路徑由 `xmpp::extensions` 改為 `platform::extensions`。基線減少 2 條 | 見 `git log --grep '\[WP-115\]'` |
| WP-116 | 完成：`SmIpPolicy` 逐字移到 `platform::config`，`db` 照舊轉出；10 個遞送佇列計數器與其讀取函式移到新的 `platform::delivery_counters`（PubSub 與 S2S 的 static 加上佇列前綴，MIX 的名稱與遞增敘述逐字不變）；`services::pubsub` 的三個准入計數 wrapper 刪除，指標登錄改呼叫 `northstar_pubsub_application`。基線減少 3 條 | 見 `git log --grep '\[WP-116\]'` |
| WP-117 | 完成：`cluster/security.rs` 以 `git mv` 移到 `security/cluster_bus.rs`，檔內只改兩處 `ExpectedClusterPeerKey` 路徑；四個叢集金鑰紀錄與 `ClusterReadinessAuthority` 逐字移到新的 `security::cluster_keys`；12 個檔案的 59 處 `cluster::security` 路徑、`catalog/runtime-experiments.json` 的 2 個路徑與 3 份文件隨之改寫；5 個測試的路徑由 `cluster::security` 改為 `security::cluster_bus`。基線減少 6 條 | 見 `git log --grep '\[WP-117\]'` |
| WP-118 | 完成：三個管理者 session 清理紀錄由 `db::admin_commands` 移到 `services::admin_session_cleanup_worker`，六個 abuse 紀錄移到新的 `security::abuse::records`，`ClusterMetricsSnapshot` 由 `cluster::health` 移到 `services::metrics_snapshot`，全部逐字搬移。基線減少 5 條。WP-111–118 由 codex 平行執行，依序整合，每步以 `--write` 重寫基線且只刪不增；整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過，基線由 104 條降到 71 條（68 檔） | 見 `git log --grep '\[WP-118\]'` |
| WP-121 | 完成：`security/abuse.rs` 與 4 個子模組以 `git mv` 移到 `services/`；77 個 Rust 檔中 166 行的路徑、兩個門禁與 3 份文件隨之改寫；`new_persistent_for_deployment` 改收 `Arc<dyn AbusePersistence>`，PostgreSQL 實作由 `state/construction.rs` 建立；架構門禁掃描 `src/services` 時略過 abuse 模組自己的檔案。32 個測試的路徑由 `security::abuse` 改為 `services::abuse`。基線減少 2 條 | 見 `git log --grep '\[WP-121\]'` |
| WP-122 | 完成：`security/account_recovery.rs` 以 `git mv` 原樣移到 `state/`；`main.rs`、XEP-0077 帳號刪除路徑、刪除復原 context 與兩個門禁改用新路徑。基線減少 2 條 | 見 `git log --grep '\[WP-122\]'` |
| WP-123 | 完成：`xmpp/xml_util.rs`（含 3 個子模組與 3 個測試檔）、`xmpp/stanza_validation.rs` 與 `xmpp/protocol/jingle.rs` 以 `git mv` 移到 `services/`；92 個 Rust 檔、語意 stanza fuzz target 與 5 個門禁改用新路徑，對外 XML 門禁的基線鍵改名、預算不變；`xmpp::xml_builder` 只再轉出 `XmlElement`。74 個測試的路徑由 `xmpp::` 改為 `services::`。基線減少 5 條 | 見 `git log --grep '\[WP-123\]'` |
| WP-124 | 完成：`services::mix` 新增 `MixClusterRouteLookup`，`outbox_lookup_cluster_nodes` 改收 `&impl MixClusterRouteLookup`，`ClusterMixRouteLookup` 實作時委派原有方法。基線減少 1 條 | 見 `git log --grep '\[WP-124\]'` |
| WP-125 | 完成：`ComponentRoute` 逐字移到 `services::federation_outbox`，新增 `ComponentWake`；`FederationOutboxService` 持有 `Arc<dyn ComponentWake>`，`ComponentRegistry` 實作時委派原有的 `wake_route`。基線減少 1 條 | 見 `git log --grep '\[WP-125\]'` |
| WP-126 | 完成：`services/standalone_muc_maintenance.rs` 以 `git mv` 原樣移到 `state/`；4 個測試的路徑由 `services::` 改為 `state::`。基線減少 1 條 | 見 `git log --grep '\[WP-126\]'` |
| WP-127 | 完成：6 個 context 模組由 `state/` 移到新的 `api/contexts/`，10 個服務綁定別名與 HTTP 政策的轉出移到 `api::contexts`，`state` 建構的欄位與建構子改為 `pub(crate)`；`ApiQueryContext` 經 `LocalPresenceDirectory` 讀取 session 與 MUC 占用者，`state::api_query_presence` 以原本的程式碼實作；`FromRef` 留在 `state.rs`，處理器與架構門禁改寫為 `crate::api::contexts`。4 個測試的路徑由 `state::http_policy` 改為 `api::contexts::http_policy`。基線減少 6 條 | 見 `git log --grep '\[WP-127\]'` |
| WP-128 | 完成：`ClusterListenerMessagePolicy`、`SessionTerminationEffect` 與 `ClusterMixCapability` 移到新的 `cluster::listener_policy`，政策的 `AppState` 建構子逐字留在 `state`；`privacy_allows_session` 改收 user id、connection id 與選定的隱私清單，監聽器先由 session 的鎖複製清單再呼叫。基線減少 2 條。WP-121–128 由 codex 平行執行，依序整合，每步以 `--write` 重寫基線且只刪不增；整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過，基線由 71 條降到 51 條（50 檔） | 見 `git log --grep '\[WP-128\]'` |
| WP-131 | 完成：12 個 context 模組由 `state/` 以 `git mv` 移到 `api/contexts/`，連同 `OmemoRecoveryPollContext`、`PasskeyService`、`UploadService` 別名；建構子與 `FromRef` 移到新的 `state/rest_endpoint_contexts.rs`，`state` 建構的欄位改為 `pub(crate)`；OMEMO 輪詢的准入常數與視窗函式移到 `api::contexts::omemo_poll`，`UploadAdmission` 與上傳守衛移到新的 `api::contexts::upload_admission`；架構與 OMEMO 門禁改讀新路徑。3 個測試的路徑由 `state::` 改為 `api::contexts::`。基線減少 2 條 | 見 `git log --grep '\[WP-131\]'` |
| WP-132 | 完成：新的 `api/contexts/account_teardown.rs` 定義兩個拆除 port 與 `AccountTeardownContext`、`AccountGenerationTeardownContext`；`AccountTeardownRuntime`、`AccountGenerationTeardownSequence` 實作 port 時以 `Type::method(self, …)` 委派，`FromRef` 改為建構 handle；三個處理器與路由組裝改收 handle，架構門禁要求 port 檔不提 `AppState` 與 `crate::state`。基線減少 3 條 | 見 `git log --grep '\[WP-132\]'` |
| WP-133 | 完成：`ReadinessContext` 逐字移到新的 `api/contexts/readiness.rs`；`state/metrics_context.rs` 以 `git mv` 移到 `api/contexts/metrics.rs`，MUC 占用探針改收 `Arc<dyn OccupancyCount>`，SM 指標改經 `SmRecoveryGauges`；新的 `state/metrics_context.rs` 保留 SM 探針與原 `from_state` 的建構。2 個測試的路徑由 `state::metrics_context` 改為 `api::contexts::metrics`。基線減少 1 條 | 見 `git log --grep '\[WP-133\]'` |
| WP-134 | 完成：`services::account_admin` 為 `RegistrationCache`、`AdminSessionLookup` 加上 `Arc<T>` 實作；兩個管理 context 別名移到 `api::contexts`，`state/construction.rs` 以 trait object 傳入本機快取與 session 查詢，`FromRef` 留在 `state.rs`。基線減少 2 條 | 見 `git log --grep '\[WP-134\]'` |
| WP-135 | 完成：新的 `xmpp/local_routes/{session,muc}.rs` 收下由 `state/local_session.rs`、`local_muc.rs`、`suspended_muc.rs`、`muc_resume.rs` 逐字剪出的紀錄型別與方法，`pub(super)` 改為 `pub(crate)`；`state.rs` 以一行私有匯入使用；其他 27 個檔案改用新路徑，經 `state` 轉出取得的 workspace crate 型別改為直接引用 crate；整合後由架構負責人收斂 `state.rs` 失去使用者的轉出。基線減少 10 條 | 見 `git log --grep '\[WP-135\]'` |
| WP-136 | 完成：`services/session_cleanup.rs` 與其測試以 `git mv` 移到 `state/`，`sm_suspension` 改以 `crate::services` 匯入；協議 actor 以 workspace crate 引用 `SessionCleanupAccount`；架構門禁與 runtime 實驗目錄改讀新路徑。6 個測試的路徑由 `services::session_cleanup` 改為 `state::session_cleanup`。基線減少 2 條。WP-131–136 由 codex 平行執行，依 131、132、133、134、136、135 的順序整合，每步以 `--write` 重寫基線且只刪不增；整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過，基線由 51 條降到 31 條（31 檔） | 見 `git log --grep '\[WP-136\]'` |
| WP-141 | 完成：新的 `xmpp/local_routes/{session_table,muc_table,suspended_muc}.rs` 逐位元組收下 `state/local_session.rs`、`local_muc.rs`、`suspended_muc.rs` 中只操作即時路由表的函式與快照紀錄，以及 `state/cluster_muc_projection.rs` 的 `local_cluster_muc_projection_snapshot_in`；`pub(super)` 改為 `pub(crate)`，`state.rs` 以私有 glob 匯入；`check-execution-boundaries.mjs` 改從 `session_table.rs` 讀兩個路由輔助函式，23 個變異自測隨之改指 `sessionTable`。基線不變 | 見 `git log --grep '\[WP-141\]'` |
| WP-142 | 完成：`state/muc_delivery.rs` 以 `git mv` 移到 `xmpp/muc_delivery.rs`，`state/cluster_muc_delivery_endpoints.rs`、`cluster_muc_outbox_worker.rs` 移到 `cluster/`，三個建構子切回 `state` 中原名的檔案；`start_muc_outbox_delivery` 改收 worker registry 與 context，`cluster.rs` 不再匯入 `AppState`；架構門禁改讀新檔。基線減少 2 條 | 見 `git log --grep '\[WP-142\]'` |
| WP-143 | 完成：`state/cluster_recovery_replay.rs`、`direct_spool_wake.rs`、`cluster_maintenance.rs` 連同內嵌測試以 `git mv` 移到 `cluster/{recovery_replay_wake,direct_spool_wake,maintenance_locals}.rs`，`ClusterMaintenanceContext` 移到 `cluster/maintenance_context.rs`，建構子留在 `state`；11 個測試的路徑由 `state::` 改為 `cluster::`。基線減少 1 條 | 見 `git log --grep '\[WP-143\]'` |
| WP-144 | 完成：四個監聽器 context 以 `git mv` 移到 `cluster/listener_{dispatch,mix_caps,blocking,sm_muc_teardown}.rs`，故障監督 context 移到 `cluster/failure_supervisor_context.rs`，`SmTeardownLocalEffects` 移到 `xmpp/local_routes/sm_teardown.rs`，建構子留在 `state`；`ClusterListenerRuntime::from_state` 改為 `state` 的 `cluster_listener_runtime()`，`run_pubsub_listener` 改收 runtime；架構門禁分別讀 dispatch 的邏輯與建構子。基線減少 1 條。WP-141–144 依序整合，每步以 `--write` 重寫基線且只刪不增；整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過，基線由 31 條降到 27 條（27 檔） | 見 `git log --grep '\[WP-144\]'` |
| WP-150 | 完成：記錄 S15 的階段、盤點（5.11）、委派經驗與 WP 狀態 | 見 `git log --grep '\[WP-150\]'` |
| WP-151 | 完成：`s2s/tls.rs` 的五個函式改收 `&TlsContext`，`s2s_client_config` 另收 `ocsp_staple_required`；`s2s/dns.rs` 新增 `FederationDnsContext`，八個函式改收它，`state/federation_dns.rs` 的 `federation_dns_context()` 建構；`s2s_dns_override` 移為 context 的私有方法。基線減少 2 條 | 見 `git log --grep '\[WP-151\]'` |
| WP-152 | 完成：`features` 改收 `S2sFeaturePolicy`，由 `state` 的 `s2s_feature_policy()` 建構；`verify_remote` 由架構負責人逐位元組移到 `s2s/outbound/dialback_verify.rs`，`parse_verify_response` 改為 `pub(crate)`，inbound 的呼叫不變。基線減少 1 條 | 見 `git log --grep '\[WP-152\]'` |
| WP-153 | 完成：`s2s/inbound/direct_route.rs` 以 `git mv` 移到 `state/s2s_direct_route.rs`，型別與欄位改為 `pub(crate)`；inbound 改由新路徑匯入並自 `MODULE_SOURCE` 移除；`check-federated-route-boundaries` 改讀新檔、要求 `state.rs` 註冊模組，兩個變異自測改指新行；`message-execution.md` 改用新路徑。基線減少 1 條 | 見 `git log --grep '\[WP-153\]'` |
| WP-154 | 完成：`maybe_link_local_mirror` 改收鏡像旗標、`&MixService<R>` 與本地網域，三個呼叫端傳入同樣的 `AppState` accessor；架構門禁對 `mix_muc.rs` 改為要求該參數與 `link_local_muc_mirror` 呼叫，仍拒絕 `db::link_mix_muc_by_localpart`。基線減少 1 條。WP-151–154 依序整合，每步以 `--write` 重寫基線且只刪不增；整合後 fmt、clippy、單元測試、全部門禁與完整 CI 通過，基線由 27 條降到 22 條（22 檔） | 見 `git log --grep '\[WP-154\]'` |
| WP-160 | 完成：新增[目標架構](target-architecture.zh-TW.md)，定義層級、上下文、目錄與 S16–S31 的階段 | 見 `git log --grep '\[WP-160\]'` |
| WP-161 | 完成：刪除 `services/*` 原型與只為它存在的 crate、工具、契約、目錄、部署檔、文件與 CI 步驟（清單見 5.12）；`architecture-validator` 移除路由目錄與執行期圖；ADR 0002–0007 標為 superseded | 見 `git log --grep '\[WP-161\]'` |
| WP-162 | 完成：56 個 crate 以 `git mv` 移入層級目錄，manifest、members、fuzz 與現行路徑隨之改寫；三個門禁改讀 workspace members；`test-experiment-contract.py` 的來源路徑跟著改並重新綁定 | 見 `git log --grep '\[WP-162\]'` |
| WP-163 | 完成：`catalog/crates.yaml` 3.0.0 記錄目錄推得的層級、上下文與角色；`architecture-validator` 拒絕違反 R10 的依賴與外部 crate，新增 7 個測試；`crate-policy.md` 改寫 | 見 `git log --grep '\[WP-163\]'` |
| WP-164 | 完成：基線移除 `pinned`，門禁移除釘選與 `crate::outbound` 規則；`main.rs` 移除 S4 shim；`response_owner.rs`、`stage4_replay.rs` 改用 `crate::xmpp::outbound`，內嵌測試移為子檔；historical75 lane 改用凍結副本 | 見 `git log --grep '\[WP-164\]'` |
| WP-165 | 完成：記錄 S16 的階段、盤點（5.12）、R10 與建置時間基準。WP-161–164 依序整合；整合後 fmt、clippy、workspace 測試（2,863 個）、全部門禁與完整 CI 通過 | 見 `git log --grep '\[WP-165\]'` |
| WP-166 | 完成：行程群組測試等到 PID 檔可解析才讀取（shell 先建立檔案再寫入 PID，慢的 runner 會讀到空字串） | 見 `git log --grep '\[WP-166\]'` |
| WP-167 | 完成：tokio 鎖定版本升到 1.53.3（RUSTSEC-2026-0386），只改 `Cargo.lock` 的 tokio 項目 | 見 `git log --grep '\[WP-167\]'` |
| WP-171 | 完成：刪除 `src/jid.rs`、`src/auth.rs`，呼叫端以腳本改為直接引用 crate；層級清單刪除 facade 層與過時的 `outbound` 別名 | 見 `git log --grep '\[WP-171\]'` |
| WP-172 | 完成：`northstar-runtime`（workers、connection_actors）與 `northstar-telemetry`（logging、metrics、delivery_counters、准入計量）；`test-support` feature；執行期實驗可指名套件 | 見 `git log --grep '\[WP-172\]'` |
| WP-173 | 完成：`northstar-security` 收下 `src/security` 的九個模組與設定的 `secret_files`；cluster bus 的測試金鑰放在 `test-support` 後面 | 見 `git log --grep '\[WP-173\]'` |
| WP-174 | 完成：`northstar-xep-catalog`；`jid_text` 拆入 `northstar-xmpp-types` 與 `northstar-xml-builder`；`AppError` 移到 `api::error` | 見 `git log --grep '\[WP-174\]'` |
| WP-175 | 完成：設定以 `subtle` 比對秘密，SCRAM 迭代次數上下限成為設定常數，驗證服務測試確認與 auth core 一致 | 見 `git log --grep '\[WP-175\]'` |
| WP-176 | 完成：`source-module.mjs` 讀 crate 根 `lib.rs` 與同目錄子模組，略過 `main.rs` 與 `bin/`；新增 1 個測試 | 見 `git log --grep '\[WP-176\]'` |
| WP-177 | 完成：`northstar-config` 收下設定模組；`src/platform/` 刪除；R9 刪除平台層；兩個門禁改讀 crate 根 | 見 `git log --grep '\[WP-177\]'` |
| WP-178 | 完成：記錄 S17 的階段、盤點（5.13）與建置時間；目標架構刪除 `northstar-object-store`、加入 `northstar-xep-catalog`。WP-171–177 依序整合；每步 fmt、clippy、workspace 測試、層級與全部門禁通過 | 見 `git log --grep '\[WP-178\]'` |
| WP-179 | 完成：模糊測試 `rest_extractors` 的 `AppError` 替身模組改名為 `api`，刪除 `semantic_stanza` 未使用的 `jid` 匯入；該匯入是門禁要求的，CI 改為門禁失敗（WP-186） | 見 `git log --grep '\[WP-179\]'` |
| WP-181 | 完成：edge crate `northstar-stream`：`IqRoute`、`IqRouter`、`IqHandler`；7 個測試 | 見 `git log --grep '\[WP-181\]'` |
| WP-182 | 完成：session 應用層的 `RemoteRoutePort`，`AppState` 以已驗證的 S2S 路由實作；訊息遞送不再呼叫 `crate::s2s` | 見 `git log --grep '\[WP-182\]'` |
| WP-183 | 完成：只依鍵或自身 XEP 路由開關的 41 個 IQ 分支改為路由；`iq_routes.rs` | 見 `git log --grep '\[WP-183\]'` |
| WP-184 | 完成：註冊、MUC unique、HTTP upload、PubSub owner 改為路由；閘門決定未准入請求的回應；match 刪除，共 48 條路由 | 見 `git log --grep '\[WP-184\]'` |
| WP-185 | 完成：記錄 S18 的階段與盤點（5.14）；S17 的 CI 失敗與驗證腳本加入模糊測試編譯。WP-181–184 依序接到 S17 之上；fmt、clippy、workspace 測試、層級、模糊測試與全部門禁通過 | 見 `git log --grep '\[WP-185\]'` |
| WP-186 | 完成：模糊測試覆蓋門禁的 crate 需求可以指定被納入的正式模組，`semantic_stanza` 改為要求 `stanza_validation.rs` 以 `northstar_xmpp_types::jid::` 引用 JID crate；新增 1 個變異測試；dev 的 CI 恢復通過 | 見 `git log --grep '\[WP-186\]'` |
| WP-191 | 完成：上傳槽服務、維護 port 與安全閘門移入 `northstar-upload-application` 的 `service`、`maintenance`、`safety` | 見 `git log --grep '\[WP-191\]'` |
| WP-192 | 完成：上下文 crate 名稱以 `-storage` 結尾者為介面卡；驗證器、目錄產生器、crate 政策與目標架構一致 | 見 `git log --grep '\[WP-192\]'` |
| WP-193 | 完成：`src/storage` 成為 `northstar-upload-storage`；離線儲存遷移需要 PostgreSQL 遷移紀錄，留在根 crate 的 `tools/storage_migration.rs` | 見 `git log --grep '\[WP-193\]'` |
| WP-194 | 完成：儲存 port 與 `GuardedUploadStore` 移入 `northstar_upload_application::store`；暫存物件改持有各儲存提供的 `StageCleanup` | 見 `git log --grep '\[WP-194\]'` |
| WP-195 | 完成：上傳維護 worker 移入 `northstar_upload_application::worker` | 見 `git log --grep '\[WP-195\]'` |
| WP-196 | 完成：platform crate `northstar-postgres` 內嵌 migration 集合，根 crate 轉出為 `db::MIGRATOR` | 見 `git log --grep '\[WP-196\]'` |
| WP-197 | 完成：`db/upload*` 與維護 repository 成為 `northstar-upload-postgres`；3 個跨上下文測試留在根 crate 的 `db/upload_account_tests.rs`；`test-support` feature | 見 `git log --grep '\[WP-197\]'` |
| WP-198 | 完成：離線遷移紀錄成為 `northstar_upload_postgres::migration` | 見 `git log --grep '\[WP-198\]'` |
| WP-199 | 完成：死信型別與查詢成為兩個 crate 的 `admin` 模組；交易時鐘移入 `northstar-postgres`；重試的 PostgreSQL 測試留在根 crate 的 `db/upload_admin_tests.rs` | 見 `git log --grep '\[WP-199\]'` |
| WP-200 | 完成：IQ 回應與 stanza 錯誤建構移入 `northstar_xml_builder::stanza`，`xml_util` 轉出 | 見 `git log --grep '\[WP-200\]'` |
| WP-201 | 完成：`northstar-upload-xmpp`：`UploadSlotSession` 與 `http_upload_slot`；槽限制成為 application 型別 `UploadSlotLimits`；outbound XML 門禁與其自我測試涵蓋新 crate | 見 `git log --grep '\[WP-201\]'` |
| WP-202 | 完成：`AppState` 的 8 個上傳欄位與啟動區塊成為 `src/state/upload_module.rs` 的 `UploadModule` | 見 `git log --grep '\[WP-202\]'` |
| WP-203 | 完成：記錄 S19 的階段與盤點（5.15），目標架構的 S19–S28 列改為 HTTP 端點留給 `northstar-http`。WP-191–202 依序接到 WP-186 之上；fmt、clippy、workspace 測試、層級、模糊測試與全部門禁通過 | 見 `git log --grep '\[WP-203\]'` |
| WP-210 | 完成：根元素改寫移入 `northstar_xml_builder::rewrite`，XEP-0359 權威改寫移入 `northstar_xep_0359::annotate`；`mam_extended_form` 改用 `northstar_xep_0313::build_extended_form`；頭像更新留在根 crate 的 `xml_util/avatar_update.rs` | 見 `git log --grep '\[WP-210\]'` |
| WP-211 | 完成：`MamService` 移入 `northstar_archive_application::service`；根 crate 直接引用 application 型別 | 見 `git log --grep '\[WP-211\]'` |
| WP-212 | 完成：個人封存、偏好與 MAM 查詢成為 `northstar-archive-postgres`；`test-support` feature；來源契約測試留在根 crate 的 `db/archive/source_contract_tests.rs` | 見 `git log --grep '\[WP-212\]'` |
| WP-213 | 完成：`northstar-archive-xmpp`：`MamSession`、`MamReply` 與 XEP-0313 處理函式；outbound XML 門禁涵蓋新 crate | 見 `git log --grep '\[WP-213\]'` |
| WP-214 | 完成：記錄 S20 的階段與盤點（5.16），目標架構的保存期限清理改屬 operations。WP-210–213 依序接到 WP-203 之上；fmt、clippy、workspace 測試、層級、模糊測試與全部門禁通過 | 見 `git log --grep '\[WP-214\]'` |
| WP-220 | 完成：`services/durable_outbox` 移入 `northstar_runtime::durable_outbox` | 見 `git log --grep '\[WP-220\]'` |
| WP-221 | 完成：`services/{pubsub,profile,private_storage}` 移入 `northstar-pubsub-application` 的 `service`、`profile`、`private_storage`；根 crate 的測試建構函式改為自由函式（孤兒規則） | 見 `git log --grep '\[WP-221\]'` |
| WP-222 | 完成：`northstar-pubsub-postgres`：`db/{pubsub,pubsub_outbox,pep,vcard,private}`、型別轉換與 PubSub outbox 渲染實作；跨名冊交易的部分留在根 crate（見 5.17） | 見 `git log --grep '\[WP-222\]'` |
| WP-223 | 完成：`valid_language_tag` 與 `contains_unsafe_bidi_controls` 移入 `northstar_xmpp_types::text` | 見 `git log --grep '\[WP-223\]'` |
| WP-224 | 完成：建立 `northstar-pubsub-xmpp`，PEP 載荷驗證移入 `payload`，`PubSubRepositories` 集中 16 個 port | 見 `git log --grep '\[WP-224\]'` |
| WP-225 | 完成：PubSub IQ 處理移入 `northstar_pubsub_xmpp::pubsub`，主機能力是 `PubSubHost`；投遞工作者留在根 crate；子伺服器邊界門禁同時讀 crate 模組 | 見 `git log --grep '\[WP-225\]'` |
| WP-226 | 完成：XEP-0049 私有 XML 與舊式書籤移入 `northstar_pubsub_xmpp::private_xml`，會話能力是 `PrivateXmlSession` | 見 `git log --grep '\[WP-226\]'` |
| WP-227 | 完成：XEP-0054 vcard-temp 移入 `northstar_pubsub_xmpp::vcard`，會話能力是 `VCardSession`；個人檔案項目事件移入 `events`；子樹 bidi 檢查離開 `xml_util` | 見 `git log --grep '\[WP-227\]'` |
| WP-228 | 完成：PEP 處理、事件分送與 send-last 投遞移入 `northstar_pubsub_xmpp::pep`：`PepSession`、`PepAudienceRouting`、`PepLastItemDelivery`（關聯型別 `CapsEpoch`）；根 crate 只留委派 | 見 `git log --grep '\[WP-228\]'` |
| WP-229 | 完成：`AppState` 以 `PubSubModule` 持有 PubSub、個人檔案與私有儲存服務，accessor 不變 | 見 `git log --grep '\[WP-229\]'` |
| WP-230 | 完成：記錄 S21 的階段與盤點（5.17），目標架構記錄 `users` 規則、跨名冊交易的去處，caps 改屬 session。WP-220–229 依序接到 WP-214 之上；fmt、clippy、workspace 測試、層級、模糊測試與全部門禁通過 | 見 `git log --grep '\[WP-230\]'` |
| WP-231 | 完成：`pubsub-outbox-db-wsl.sh` 改選 `northstar-pubsub-postgres` 的 `outbox::tests`；該測試在隔離 schema 的 PostgreSQL 上通過 | 見 `git log --grep '\[WP-231\]'` |
| WP-240 | 完成：`services/{blocking,privacy,presence,s2s_roster_authorization,roster}` 移入 `northstar-roster-application`；`RemoteRemovalPolicy` 由 re-export 的 `S2sOutboxPolicy` 取代；PostgreSQL 測試留在根 crate 的 `db::presence_service_tests` 與 `db::privacy_service_tests` | 見 `git log --grep '\[WP-240\]'` |
| WP-241 | 完成：`northstar-roster-postgres`；`RosterTransactionEffects` 取出 PEP 取消、S2S outbox 與 MIX 讀取，根 crate 的 `RootRosterEffects` 實作；`db/presence_repository.rs` 留在根 crate | 見 `git log --grep '\[WP-241\]'` |
| WP-242 | 完成：建立 `northstar-roster-xmpp` 與 `SessionIdentity` | 見 `git log --grep '\[WP-242\]'` |
| WP-243 | 完成：XEP-0191 處理移入 `northstar_roster_xmpp::blocking`，會話能力是 `BlockingSession`；推送迴圈與叢集路由留在根 crate | 見 `git log --grep '\[WP-243\]'` |
| WP-244 | 完成：XEP-0016 處理與全部測試移入 `northstar_roster_xmpp::privacy`，會話能力是 `PrivacySession` | 見 `git log --grep '\[WP-244\]'` |
| WP-245 | 完成：RFC 6121 名冊處理移入 `northstar_roster_xmpp::roster`，會話能力是 `RosterSession`，同步由 `RosterGetOutcome` 交回根 crate；目錄的 `RosterService` 路徑與測試命令更新 | 見 `git log --grep '\[WP-245\]'` |
| WP-246 | 完成：出席處理與 XEP-0153 移入 `northstar_roster_xmpp::presence`：`PresenceSession`、`PresenceGate`；節錯誤反射與 `child_text` 下移 kernel，`PresenceAccount` 合併為 core 型別 | 見 `git log --grep '\[WP-246\]'` |
| WP-247 | 完成：`AppState` 以 `RosterModule` 持有五個服務，accessor 不變 | 見 `git log --grep '\[WP-247\]'` |
| WP-248 | 完成：記錄 S22 的階段與盤點（5.18）與 4.5 的例子。WP-240–247 依序接到 WP-231 之上；fmt、clippy、workspace 測試、層級、模糊測試、本機 PostgreSQL 套件與全部門禁通過 | 見 `git log --grep '\[WP-248\]'` |
| WP-250 | 完成：`PowIntent`、`MessageAdmissionRequest`、`MessageDedupe*`、`ContentIdentityAuthenticator*` 併入 `northstar-abuse-policy`，保留根 crate 的錯誤文字與不可失敗的建構式；根 crate 的 `ContentIdentityPurpose` 移除 | 見 `git log --grep '\[WP-250\]'` |
| WP-251 | 完成：`AdmissionCommitObserver` 放在 core，`AdmissionWitness` 實作它；`AbusePersistence` 與介面卡改收 `&dyn AdmissionCommitObserver` | 見 `git log --grep '\[WP-251\]'` |
| WP-252 | 完成：建立 `northstar-abuse-application`；23 個純測試隨 guard 移動，9 個移到 `db::abuse_guard_tests`，經 `test-support` 取得內部項目；`ContentIdentityPurpose` 的掃描擴大到 `crates/contexts` | 見 `git log --grep '\[WP-252\]'` |
| WP-253 | 完成：建立 `northstar-abuse-postgres`；`AbuseEffects` 取出金鑰引用計數與過期離線准入清理，根 crate 的 `RootAbuseEffects` 實作；`commit_observed` 移入介面卡；`MessageAdmissionRepository` 留在根 crate，委派給固有方法；含資料庫的金鑰測試移到 `db::abuse_keys_tests` | 見 `git log --grep '\[WP-253\]'` |
| WP-254 | 完成：`AppState` 以 `AbuseModule` 持有五個欄位，accessor 不變 | 見 `git log --grep '\[WP-254\]'` |
| WP-255 | 完成：記錄 S23 的階段與盤點（5.19）與 4.5 的例子。WP-250–254 依序接到 WP-248 之上；fmt、clippy、workspace 測試、層級、模糊測試、本機 PostgreSQL 套件與全部門禁通過 | 見 `git log --grep '\[WP-255\]'` |
| WP-255a | 完成：重新綁定 WP-253 改過的 `scripts/test-experiment-contract.py`，修復 S23 第一次 CI 的 Web static 失敗 | 見 `git log --grep '\[WP-255a\]'` |
| WP-256 | 完成：建立 `northstar-operations-core`（`api_mutations`、`valid_administrative_text`）；`ApiPrincipal`、`ApiReadAuthority` 併入 `northstar-auth-core` | 見 `git log --grep '\[WP-256\]'` |
| WP-257 | 完成：憑證提交收據與 FAST 提交值進入 `northstar-auth-core`，結束值進入 `northstar-session-core` | 見 `git log --grep '\[WP-257\]'` |
| WP-258 | 完成：建立 `northstar-auth-application`（認證服務與發布事實）；碰資料庫的服務測試留在 `db::authentication_tests`，經 `test-support` 取得內部項目 | 見 `git log --grep '\[WP-258\]'` |
| WP-259 | 完成：八個帳號與登入模組移入 application；`ServiceContext<S>` 承接四個管理端上下文 | 見 `git log --grep '\[WP-259\]'` |
| WP-260 | 完成：建立 `northstar-auth-postgres`（`users`、API 工作階段、註冊、撤銷 outbox、世代清理）；與別的上下文同交易的步驟留在根 crate | 見 `git log --grep '\[WP-260\]'` |
| WP-261 | 完成：`fast`、`authentication`、`passkeys` 移入介面卡；`AuthenticationEffects` 取出三個跨上下文步驟，根 crate 的 `RootAuthenticationEffects` 實作 | 見 `git log --grep '\[WP-261\]'` |
| WP-262 | 完成：建立 `northstar-auth-xmpp`（`sasl2`、`ibr`）；`strict_xdata_submit` 進入 `northstar_xml_builder::xdata` 並回傳 `InvalidForm`；串流開頭解析與 `impl ProtocolSession` 留在根 crate | 見 `git log --grep '\[WP-262\]'` |
| WP-263 | 完成：`AppState` 以 `AuthModule` 持有九個服務，組合根只保留可能失敗的啟動步驟，accessor 不變 | 見 `git log --grep '\[WP-263\]'` |
| WP-264 | 完成：記錄 S24 的階段與盤點（5.20）與 4.5 的例子。WP-256–263 依序接到 WP-255a 之上；fmt、clippy、workspace 測試、層級、模糊測試、本機 PostgreSQL 套件與全部門禁通過 | 見 `git log --grep '\[WP-264\]'` |
| WP-265 | 完成：上傳死信值進入 `northstar-upload-core`，濫用金鑰身分進入 `northstar-abuse-policy`，API 登出命令併入 auth 的 application 與 postgres | 見 `git log --grep '\[WP-265\]'` |
| WP-266 | 完成：建立 `northstar-operations-application`；碰資料庫的服務測試留在根 crate 的 `db::admin_read_authorization_tests` | 見 `git log --grep '\[WP-266\]'` |
| WP-267 | 完成：建立 `northstar-operations-postgres`（`api_control`、`api_mutations`、`api_operations`、`reports`、`data_lifecycle`）；法律保留清單的交易移到 governance repository | 見 `git log --grep '\[WP-267\]'` |
| WP-268 | 完成：管理命令會話與執行期控制移入 `northstar-operations-postgres`；角色證明進入 `northstar-postgres`；`ServiceMessageDeliveryClaim` 進入 `northstar-roster-core` | 見 `git log --grep '\[WP-268\]'` |
| WP-269 | 完成：建立 `northstar-workflows`（`AdminMutationStore` 與六個 repository），驗證器與 crate 目錄加入 workflows 角色；`AdminMutationGate` 接上叢集健康 | 見 `git log --grep '\[WP-269\]'` |
| WP-270 | 完成：帳號生命週期、管理命令、保存政策、分頁與指標快照進入 workflows；操作工作者與圍欄 repository 進入 `northstar-operations-postgres`；`AccountDeletionEffects` 取出房間的一步 | 見 `git log --grep '\[WP-270\]'` |
| WP-271 | 完成：封存保存 worker 進入 `northstar_operations_application::retention_worker` | 見 `git log --grep '\[WP-271\]'` |
| WP-272 | 完成：建立 `northstar-operations-xmpp`；`CommandSession` 隔開處理器與 `ProtocolSession`，`AdminScramPolicy` 進入 application | 見 `git log --grep '\[WP-272\]'` |
| WP-273 | 完成：REST 查詢 repository 進入 `northstar_workflows::api_queries` | 見 `git log --grep '\[WP-273\]'` |
| WP-274 | 完成：`AppState` 以 `OperationsModule` 持有十五個服務，能力清單的門禁改列模組 | 見 `git log --grep '\[WP-274\]'` |
| WP-275 | 完成：`http_login_repository`、`password_change_repository`、`account_repository`、`account_deletion` 進入 workflows；`db/authentication_effects.rs` 因呼叫 `capacity` 留到 S29 | 見 `git log --grep '\[WP-275\]'` |
| WP-276 | 完成：記錄 S25 的階段與盤點（5.21）、4.1 的 workflows 角色、4.2 與 4.5。WP-265–275 依序接到 WP-264 之上；fmt、clippy、workspace 測試、層級、模糊測試、本機 PostgreSQL 套件與全部門禁通過 | 見 `git log --grep '\[WP-276\]'` |
| WP-280 | 完成：XEP-0045 與 XEP-0421 的節文輔助進入 `northstar_room_core::stanza` | 見 `git log --grep '\[WP-280\]'` |
| WP-281 | 完成：叢集 MUC outbox 與投遞服務、鎖定房間到期、MUC 投遞與 SM 拆除服務進入 `northstar-room-application` | 見 `git log --grep '\[WP-281\]'` |
| WP-282 | 完成：MUC 服務成為 `muc_service`；走 PostgreSQL 的測試留在根 crate 的 `db::muc_service_tests` | 見 `git log --grep '\[WP-282\]'` |
| WP-283 | 完成：MIX 內容金鑰環進入 `northstar-abuse-policy`，guard 改經建構函式 | 見 `git log --grep '\[WP-283\]'` |
| WP-284 | 完成：MIX 服務成為 `mix_service`，`FederationOutboxAdmission` 隨之移動；單獨建置時補上 `rand` 與 tokio 的 `test-util` | 見 `git log --grep '\[WP-284\]'` |
| WP-285 | 完成：建立 `northstar-room-postgres`（`room`、`muc`、`cluster_muc` 與九個小 repository），`RoomEffects` 接上別人資料表的步驟 | 見 `git log --grep '\[WP-285\]'` |
| WP-286 | 完成：`operation_muc_destroy_repository`、`sm_teardown_muc_repository` 進入 `northstar-workflows` | 見 `git log --grep '\[WP-286\]'` |
| WP-287 | 完成：`mix`、`mix_identity`、`mix_muc`、`mix_repository` 進入 `northstar-room-postgres`，`RoomEffects` 加入 MIX 的步驟 | 見 `git log --grep '\[WP-287\]'` |
| WP-288 | 完成：房間 MAM 授權與房間鎖進入 `northstar_room_postgres::mam_authorization`，分頁與邊界讀取留到 S27 | 見 `git log --grep '\[WP-288\]'` |
| WP-289 | 完成：MUC 叢集靜態合約改指新路徑，這一步加進本機門禁 | 見 `git log --grep '\[WP-289\]'` |
| WP-290 | 完成：MIX 的 IQ 關聯索引與命名空間進入 room-core，MAM 查詢解析進入 archive-core，節點投遞收據進入 delivery-core | 見 `git log --grep '\[WP-290\]'` |
| WP-291 | 完成：XEP-0408 鏡像輔助函式進入 `northstar_room_application::mix_muc` | 見 `git log --grep '\[WP-291\]'` |
| WP-292 | 完成：傳輸邊界的完成值進入 delivery-core，節文加密檢查進入 XML builder | 見 `git log --grep '\[WP-292\]'` |
| WP-293 | 完成：建立 `northstar-mix-xmpp`（`MixHost`、`MixSession`、`MixAction`），根 crate 保留 seam 與驅動真實會話的測試 | 見 `git log --grep '\[WP-293\]'` |
| WP-294 | 完成：`MucOccupant` 等房間記錄進入 room-core，disco 請求值進入 XML builder，離線限制進入 message-core | 見 `git log --grep '\[WP-294\]'` |
| WP-295 | 完成：訊息提示政策與 xdata 布林解析進入 XML builder，聯邦 MAM 記錄進入 archive-core | 見 `git log --grep '\[WP-295\]'` |
| WP-296 | 完成：建立 `northstar-muc-xmpp`（`MucHost`、`MucSession`、`MucAction`），`impl MucHost for AppState` 放在 `state/muc_host.rs` | 見 `git log --grep '\[WP-296\]'` |
| WP-297 | 完成：`AppState` 以 `RoomModule` 持有七個欄位，能力清單的門禁改列模組 | 見 `git log --grep '\[WP-297\]'` |
| WP-298 | 完成：`AccountDeletionEffects` 退役，`northstar-workflows` 直接呼叫 `northstar-room-postgres` | 見 `git log --grep '\[WP-298\]'` |
| WP-299 | 完成：記錄 S26 的階段與盤點（5.22）、4.5。WP-280–298 依序接到 WP-276 之上；fmt、clippy、workspace 測試、層級、模糊測試、本機 PostgreSQL 套件與全部門禁通過 | 見 `git log --grep '\[WP-299\]'` |
| WP-300 | 完成：Jingle 檢查進入 `northstar-message-core`，用戶端節文檢查進入 XML builder | 見 `git log --grep '\[WP-300\]'` |
| WP-301 | 完成：`services/xml_util` 退役，各部分歸入 message-core、XML builder 與 `northstar-abuse-policy`；根 crate 直接引用擁有者 | 見 `git log --grep '\[WP-301\]'` |
| WP-302 | 完成：准入合約與個人內容金鑰環進入 `northstar-abuse-policy`，租約欄位維持私有 | 見 `git log --grep '\[WP-302\]'` |
| WP-303 | 完成：Carbons、推播與直接 spool 喚醒服務進入 `northstar-message-application` | 見 `git log --grep '\[WP-303\]'` |
| WP-304 | 完成：訊息准入與 witness 進入 `northstar-message-application`，port 成為 `northstar-workflows` 的 newtype | 見 `git log --grep '\[WP-304\]'` |
| WP-305 | 完成：撤回服務進入 `northstar-message-application`，走真實封存的測試留在 `db::retraction_service_tests` | 見 `git log --grep '\[WP-305\]'` |
| WP-306 | 完成：線上路由合約對 `RouteItem` 泛型，根 crate 的佇列實作它 | 見 `git log --grep '\[WP-306\]'` |
| WP-307 | 完成：訊息服務、直接路由與直接流程進入 `northstar-message-application`，跑真實佇列的測試留在根 crate | 見 `git log --grep '\[WP-307\]'` |
| WP-308 | 完成：S2S outbox 模組成為 `northstar-federation-postgres` | 見 `git log --grep '\[WP-308\]'` |
| WP-309 | 完成：建立 `northstar-message-postgres`，`DirectCommitCluster` 接上叢集，advisory lock 進入 `northstar-postgres` | 見 `git log --grep '\[WP-309\]'` |
| WP-310 | 完成：個人歷史准入、撤回套用、訊息與推播 repository 進入 `northstar-workflows` | 見 `git log --grep '\[WP-310\]'` |
| WP-311 | 完成：MAM repository、房間封存讀取與 MIX 封存進入 `northstar-workflows`，根 crate 的 `db/archive.rs` 只剩測試 fixture | 見 `git log --grep '\[WP-311\]'` |
| WP-312 | 完成：建立 `northstar-message-xmpp`（`MessageHost`、`MessageSession`），撤回解析與投遞分類進入 message-core | 見 `git log --grep '\[WP-312\]'` |
| WP-313 | 完成：`AppState` 以 `MessageModule` 持有訊息上下文，內容金鑰環留在模組內 | 見 `git log --grep '\[WP-313\]'` |
| WP-314 | 完成：extdisco 歸入 message，`purge_expired_retraction_intents` 進入 `northstar-message-postgres` | 見 `git log --grep '\[WP-314\]'` |
| WP-315 | 完成：記錄 S27 的階段與盤點（5.23）、4.2、4.5。WP-300–314 依序接到 WP-299 之上；fmt、clippy、workspace 測試、層級、模糊測試、本機 PostgreSQL 套件與全部門禁通過 | 見 `git log --grep '\[WP-315\]'` |
| WP-316 | 完成：`docs/handoff/2026-11-02/` 記錄可獨立拆出的工作流與雲端工具包，保留給主線的路徑列在計劃書內 | 見 `git log --grep '\[WP-316\]'` |
| WP-317 | 完成：outbox 服務與 repository 進入 federation 的 application 與 postgres，`FederationRoute` 進入 core，`MixFederationPort` 退役 | 見 `git log --grep '\[WP-317\]'` |
| WP-318 | 完成：`db/s2s_tests.rs` 成為 `northstar_federation_postgres::db_tests`，`scripts/s2s-db-wsl.sh` 改為依套件執行 | 見 `git log --grep '\[WP-318\]'` |
| WP-319 | 完成：S2S 遙測格進入 `northstar_federation_application::telemetry` | 見 `git log --grep '\[WP-319\]'` |
| WP-320 | 完成：`FederationWritePolicy` 與 `RuntimeFederationPolicy` 離開根 crate，實體規則只留一份 | 見 `git log --grep '\[WP-320\]'` |
| WP-321 | 完成：S2S SM 的 wire 形式進入 `northstar_federation_core::sm`，`StreamManagement` 留到 S30 | 見 `git log --grep '\[WP-321\]'` |
| WP-322 | 完成：dialback 與 S2S 大小、閒置、I/O 限制進入 federation-core，包裝函式退役 | 見 `git log --grep '\[WP-322\]'` |
| WP-323 | 完成：串流開頭、命名空間與節錯誤進入 `northstar_federation_core::wire` | 見 `git log --grep '\[WP-323\]'` |
| WP-324 | 完成：路由表與會話句柄進入 `northstar_federation_application::registry`，連線恢復表成為獨立欄位 | 見 `git log --grep '\[WP-324\]'` |
| WP-325 | 完成：元件路由、遙測與 wire 形式進入 `northstar_federation_application::components`，socket 與監督迴圈留到 S30 | 見 `git log --grep '\[WP-325\]'` |
| WP-326 | 完成：端點型別、XEP-0487 解析與排序進入 `northstar_federation_application::endpoint`，解析器與 HTTPS 留到 S30 | 見 `git log --grep '\[WP-326\]'` |
| WP-327 | 完成：`AppState` 以 `FederationModule` 持有十六個聯邦欄位，門禁改檢查模組 | 見 `git log --grep '\[WP-327\]'` |
| WP-328 | 完成：記錄 S28 的階段與盤點（5.24）、4.2。WP-317–327 依序接到 WP-316 之上；fmt、clippy、workspace 測試、層級、模糊測試、本機 PostgreSQL 套件與全部門禁通過 | 見 `git log --grep '\[WP-328\]'` |
| WP-329 | 完成：`northstar_postgres::pool::options()` 關閉在交易中被釋放的連線，門禁禁止生產程式碼直接建立池 | 見 `git log --grep '\[WP-329\]'` |
| WP-330 | 完成：`direct_handoff` 與 `route_item` 由 message-application 進入 `northstar-message-core` | 見 `git log --grep '\[WP-330\]'` |
| WP-331 | 完成：會話維護服務進入 session-application，背景清理進入 operations-application | 見 `git log --grep '\[WP-331\]'` |
| WP-332 | 完成：`RootAccountRepository`、`RootAdminCommandRepository` 改名為 `Workflow*`，定義在各自的介面卡旁 | 見 `git log --grep '\[WP-332\]'` |
| WP-333 | 完成：第二輪雲端報告的回覆記入交接計劃書 | 見 `git log --grep '\[WP-333\]'` |
| WP-334 | 完成：憑證發佈事實進入 session-core，`AuthenticationResult` 進入 auth-core | 見 `git log --grep '\[WP-334\]'` |
| WP-335 | 完成：SM、暫停與重放服務進入 session-application，`src/services` 不再存在 | 見 `git log --grep '\[WP-335\]'` |
| WP-336 | 完成：`OutboundItem`、`OutboundSender` 進入 `northstar_stream::outbound`，房間的 port 實作移入 `-xmpp` crate | 見 `git log --grep '\[WP-336\]'` |
| WP-337 | 完成：post-action 監督與遙測進入 `northstar_session_application::post_actions` | 見 `git log --grep '\[WP-337\]'` |
| WP-338 | 完成：`RosterSyncGate` 進入 `northstar_roster_core::roster_sync` | 見 `git log --grep '\[WP-338\]'` |
| WP-339 | 完成：本機路由表與 `OnlineSession` 進入 `northstar_stream::local_routes` | 見 `git log --grep '\[WP-339\]'` |
| WP-340 | 完成：`northstar-session-postgres` 建立，取得只碰 session 資料表的 SQL | 見 `git log --grep '\[WP-340\]'` |
| WP-341 | 完成：XEP-0198 儲存與 SM、暫停、拆除 repository 進入 `northstar_workflows::sm` | 見 `git log --grep '\[WP-341\]'` |
| WP-342 | 完成：叢集會話路由與三個只讀路由或重放帳本的 repository 進入 session-postgres | 見 `git log --grep '\[WP-342\]'` |
| WP-343 | 完成：六個跨上下文介面卡進入 workflows，`Root*Effects` 改名 `Workflow*Effects` | 見 `git log --grep '\[WP-343\]'` |
| WP-344 | 完成：叢集 MUC 快照值進入 `northstar_room_core::cluster_muc`，room-postgres 的重複目標型別刪除 | 見 `git log --grep '\[WP-344\]'` |
| WP-345 | 完成：session-postgres 以 dev-dependency 為自己的測試啟用 session-application 的 test-support | 見 `git log --grep '\[WP-345\]'` |
| WP-346 | 完成：叢集經 session-application 的 `ClusterSessionStore` port 到達 PostgreSQL 權威，不再持有 `PgPool` | 見 `git log --grep '\[WP-346\]'` |
| WP-347 | 完成：叢集 context 對 `ClusterAdapters` 泛型，復原喚醒經 `RecoveryReplayStore` port | 見 `git log --grep '\[WP-347\]'` |
| WP-348 | 完成：叢集直接命名 xml-builder 與 xep-0016，`MAX_XMPP_FRAME_BYTES` 進入 `northstar-stream` | 見 `git log --grep '\[WP-348\]'` |
| WP-349 | 完成：離線重播驅動進入 `northstar_stream::replay` | 見 `git log --grep '\[WP-349\]'` |
| WP-350 | 完成：`MucDeliveryContext` 進入 `northstar_stream::muc_delivery`，對三個 port 泛型 | 見 `git log --grep '\[WP-350\]'` |
| WP-351 | 完成：頭像雜湊改寫與離線從屬變更通知進入 kernel 的 `northstar-xmpp-avatar`、`northstar-xep-0045` | 見 `git log --grep '\[WP-351\]'` |
| WP-352 | 完成：`src/cluster` 成為 `crates/edges/northstar-cluster`，驗證器允許 edge 使用 redis | 見 `git log --grep '\[WP-352\]'` |
| WP-353 | 完成：API 操作與認證資料庫測試、權威 LISTEN 迴圈進入 workflows，維護鎖進入 operations-postgres | 見 `git log --grep '\[WP-353\]'` |
| WP-354 | 完成：`AppState` 以 `SessionModule` 持有四個會話欄位 | 見 `git log --grep '\[WP-354\]'` |
| WP-355 | 完成：`scripts/cluster-wsl.py` 由 `northstar-cluster` 的 crate 根讀取叢集協定版本 | 見 `git log --grep '\[WP-355\]'` |
| WP-356 | 完成：記錄 S29 的階段與盤點（5.25）、4.2、4.3。WP-329–355 依序接到 WP-328 與雲端 WP-434 之上；fmt、clippy、workspace 測試、層級、模糊測試、搬移過的 PostgreSQL 套件、全部門禁與 Python 腳本測試通過 | 見 `git log --grep '\[WP-356\]'` |
| WP-360 | 完成：`xmpp/framing` 外觀退役，呼叫者直接用 `northstar_xml_framing` | 見 `git log --grep '\[WP-360\]'` |
| WP-361 | 完成：傳輸值進入 `northstar_stream::transport` | 見 `git log --grep '\[WP-361\]'` |
| WP-362 | 完成：frame 執行與認證發佈進入 `northstar-stream` | 見 `git log --grep '\[WP-362\]'` |
| WP-363 | 完成：`Action` 與恢復負載進入 `northstar_stream::transport` | 見 `git log --grep '\[WP-363\]'` |
| WP-364 | 完成：`StreamSession` 列出傳輸可向協定會話要求的操作 | 見 `git log --grep '\[WP-364\]'` |
| WP-365 | 完成：stream 的追蹤擷取不再把 callsite 快取為 `never` | 見 `git log --grep '\[WP-365\]'` |
| WP-366 | 完成：客戶端傳輸改經 `C2sHost`，不再持有 `AppState` | 見 `git log --grep '\[WP-366\]'` |
| WP-367 | 完成：BOSH 改經 `BoshHost` | 見 `git log --grep '\[WP-367\]'` |
| WP-368 | 完成：原生客戶端傳輸成為 `northstar-c2s` | 見 `git log --grep '\[WP-368\]'` |
| WP-369 | 完成：BOSH 連線管理器成為 `northstar-bosh` | 見 `git log --grep '\[WP-369\]'` |
| WP-370 | 完成：S2S 的端點探索、TLS 與串流 I/O 進入 `northstar-s2s` | 見 `git log --grep '\[WP-370\]'` |
| WP-371 | 完成：S2S 傳輸經 `S2sHost` port 執行 | 見 `git log --grep '\[WP-371\]'` |
| WP-372 | 完成：外部元件經 `ComponentHost` port 執行 | 見 `git log --grep '\[WP-372\]'` |
| WP-373 | 完成：S2S 傳輸與外部元件進入 `northstar-s2s` | 見 `git log --grep '\[WP-373\]'` |
| WP-374 | 完成：執行期腳本選取 `northstar_s2s` 日誌 target | 見 `git log --grep '\[WP-374\]'` |
| WP-375 | 完成：可重試的資料庫爭用由 `northstar-postgres` 分類，`AppError` 不再命名 sqlx | 見 `git log --grep '\[WP-375\]'` |
| WP-376 | 完成：叢集健康經 operations-application 的 port 讀取 | 見 `git log --grep '\[WP-376\]'` |
| WP-377 | 完成：REST repository 經 `HttpRepositories` trait 命名 | 見 `git log --grep '\[WP-377\]'` |
| WP-378 | 完成：REST 共用 helper 對查詢 context 泛型 | 見 `git log --grep '\[WP-378\]'` |
| WP-379 | 完成：REST handler 對 `HttpRepositories` 泛型 | 見 `git log --grep '\[WP-379\]'` |
| WP-380 | 完成：WebSocket 升級進入 `northstar-c2s` | 見 `git log --grep '\[WP-380\]'` |
| WP-381 | 完成：REST router 對 `HttpHost` 組合 | 見 `git log --grep '\[WP-381\]'` |
| WP-382 | 完成：登入濫用的 actor 由 auth-application 推導 | 見 `git log --grep '\[WP-382\]'` |
| WP-383 | 完成：REST API 成為 edge crate `northstar-http` | 見 `git log --grep '\[WP-383\]'` |
| WP-384 | 完成：XEP-0487 port 檔以夾具 uid 建立 | 見 `git log --grep '\[WP-384\]'` |
| WP-385 | 完成：SQLx 未連結的 SQLite 驅動帶來的 RUSTSEC-2026-0459 列入忽略 | 見 `git log --grep '\[WP-385\]'` |
| WP-386 | 完成：協定會話對 host 泛型 | 見 `git log --grep '\[WP-386\]'` |
| WP-387 | 完成：PubSub 會話處理器取得 host trait | 見 `git log --grep '\[WP-387\]'` |
| WP-388 | 完成：archive 會話處理器取得 host trait | 見 `git log --grep '\[WP-388\]'` |
| WP-389 | 完成：upload 會話處理器取得 host trait | 見 `git log --grep '\[WP-389\]'` |
| WP-390 | 完成：operations 會話處理器取得 host trait | 見 `git log --grep '\[WP-390\]'` |
| WP-391 | 完成：會話核心中只用節點 accessor 的一半對 host 泛型 | 見 `git log --grep '\[WP-391\]'` |
| WP-392 | 完成：被具體 helper 釘住的會話核心方法改為泛型 | 見 `git log --grep '\[WP-392\]'` |
| WP-393 | 完成：會話分派取得 host hook 與服務網域事實 | 見 `git log --grep '\[WP-393\]'` |
| WP-394 | 完成：會話清理與帳號刪除經 host 到達 | 見 `git log --grep '\[WP-394\]'` |
| WP-395 | 完成：傳輸的會話 port 對 host 泛型 | 見 `git log --grep '\[WP-395\]'` |
| WP-396 | 完成：roster 上下文的會話 glue 對 host 泛型 | 見 `git log --grep '\[WP-396\]'` |
| WP-397 | 完成：room 上下文的會話 glue 對 host 泛型 | 見 `git log --grep '\[WP-397\]'` |
| WP-398 | 完成：PubSub 會話 glue 對 host 泛型，節點端程式碼移出 | 見 `git log --grep '\[WP-398\]'` |
| WP-399 | 完成：message 上下文的會話 glue 對 host 泛型 | 見 `git log --grep '\[WP-399\]'` |
| WP-400 | 完成：presence glue 對 host 泛型 | 見 `git log --grep '\[WP-400\]'` |
| WP-401 | 完成：會話遙測檢視進入 session-application | 見 `git log --grep '\[WP-401\]'` |
| WP-402 | 完成：節點端的 caps 與 PEP 程式碼移出協定介面卡 | 見 `git log --grep '\[WP-402\]'` |
| WP-403 | 完成：會話政策與結果型別移到根 crate 之下 | 見 `git log --grep '\[WP-403\]'` |
| WP-404 | 完成：會話結束契約進入 `northstar-stream` | 見 `git log --grep '\[WP-404\]'` |
| WP-405 | 完成：恢復的 MUC 佔用經 session host 命名 | 見 `git log --grep '\[WP-405\]'` |
| WP-406 | 完成：會話的聯邦 outbox 經 `FederationRoute` 命名 | 見 `git log --grep '\[WP-406\]'` |
| WP-407 | 完成：`AppState` 預設型別參數與 xml_builder 外觀退役 | 見 `git log --grep '\[WP-407\]'` |
| WP-408 | 完成：hickory 升到 0.26.2，修正五個 RUSTSEC 公告 | 見 `git log --grep '\[WP-408\]'` |
| WP-409 | 完成：實驗室 DNSKEY 以限定名稱的 Hickory 信任錨接受 | 見 `git log --grep '\[WP-409\]'` |
| WP-410 | 完成：session host 的 repository 改為關聯型別 | 見 `git log --grep '\[WP-410\]'` |
| WP-411 | 完成：根 crate 的訊息 glue 經 session host hook 到達 | 見 `git log --grep '\[WP-411\]'` |
| WP-412 | 完成：根 crate 的會話 glue 改為處理器 trait | 見 `git log --grep '\[WP-412\]'` |
| WP-413 | 完成：協定會話核心進入 `northstar_stream::protocol` | 見 `git log --grep '\[WP-413\]'` |
| WP-414 | 完成：PubSub 會話 glue 進入 `northstar-pubsub-xmpp` | 見 `git log --grep '\[WP-414\]'` |
| WP-415 | 完成：archive、upload 與外部服務探索 glue 進入介面卡 | 見 `git log --grep '\[WP-415\]'` |
| WP-416 | 完成：roster、blocking、privacy glue 進入 roster-xmpp | 見 `git log --grep '\[WP-416\]'` |
| WP-417 | 完成：presence glue 經路由 hook 進入 roster-xmpp | 見 `git log --grep '\[WP-417\]'` |
| WP-418 | 完成：MUC 與 MIX 會話 glue 進入房間介面卡 | 見 `git log --grep '\[WP-418\]'` |
| WP-419 | 完成：只有 `northstar-stream` 使用的會話核心項目收窄可見性 | 見 `git log --grep '\[WP-419\]'` |
| WP-420 | 完成：聯邦訊息路由進入 message 介面卡 | 見 `git log --grep '\[WP-420\]'` |
| WP-421 | 完成：聯邦出席處理器進入 roster 介面卡 | 見 `git log --grep '\[WP-421\]'` |
| WP-422 | 完成：聯邦 PEP items 與訂閱分支進入 pubsub 介面卡 | 見 `git log --grep '\[WP-422\]'` |
| WP-423 | 完成：記錄 S30 的階段與盤點（5.26）、4.3。WP-360–422 依序接到 WP-356 之上；每個 WP 的 fmt、clippy、workspace 測試、層級、模糊測試、搬移過的 PostgreSQL 套件、全部門禁與 Python 腳本測試通過 | 見 `git log --grep '\[WP-423\]'` |
| WP-435 | 完成：SQLx 升到 0.9，動態 SQL 以 `sqlx::AssertSqlSafe` 標明，RUSTSEC-2023-0071 的忽略隨 rsa 移除。編號接在雲端 WP-424–434 之後 | 見 `git log --grep '\[WP-435\]'` |
| WP-470 | 完成：只服務叢集的路由方法進入 `northstar-cluster` | 見 `git log --grep '\[WP-470\]'` |
| WP-471 | 完成：出席、帳號與訊息的叢集路由進入 `northstar-cluster` | 見 `git log --grep '\[WP-471\]'` |
| WP-472 | 完成：出席扇出進入 `northstar-roster-xmpp` | 見 `git log --grep '\[WP-472\]'` |
| WP-473 | 完成：即時會話表成為 `LocalSessionTable` | 見 `git log --grep '\[WP-473\]'` |
| WP-474 | 完成：即時 MUC 佔用表成為 `LocalMucOccupantTable` | 見 `git log --grep '\[WP-474\]'` |
| WP-475 | 完成：叢集 MUC 佔用型別共用，恢復經 `MucService` | 見 `git log --grep '\[WP-475\]'` |
| WP-476 | 完成：暫停中的 MUC 端點轉換進入 `northstar-stream` | 見 `git log --grep '\[WP-476\]'` |
| WP-477 | 完成：MUC 佔用的 SM 恢復進入 `northstar-muc-xmpp` | 見 `git log --grep '\[WP-477\]'` |
| WP-478 | 完成：本機 MUC 驗證與關機通知離開 `AppState` | 見 `git log --grep '\[WP-478\]'` |
| WP-479 | 完成：SM 暫停與復原 worker 進入 `northstar-stream` | 見 `git log --grep '\[WP-479\]'` |
| WP-480 | 完成：quinn-proto 升到 0.11.19、quinn-udp 升到 0.5.16，修正 RustSec 公告 | 見 `git log --grep '\[WP-480\]'` |
| WP-481 | 完成：會話清理協調進入 `northstar-stream` | 見 `git log --grep '\[WP-481\]'` |
| WP-482 | 完成：PubSub 遞送 worker 進入 `northstar-pubsub-xmpp` | 見 `git log --grep '\[WP-482\]'` |
| WP-483 | 完成：standalone MUC 佔用維護進入 `northstar-cluster` | 見 `git log --grep '\[WP-483\]'` |
| WP-484 | 完成：部署容量租約維護進入 `northstar-stream` | 見 `git log --grep '\[WP-484\]'` |
| WP-485 | 完成：CAPS 效果分派經 port 進入 `northstar-stream` | 見 `git log --grep '\[WP-485\]'` |
| WP-486 | 完成：帳號刪除復原與拆除進入 `northstar-auth-xmpp` | 見 `git log --grep '\[WP-486\]'` |
| WP-488 | 完成：CAPS 觸發的 PEP 最後項目遞送進入 `northstar-pubsub-xmpp` | 見 `git log --grep '\[WP-488\]'` |
| WP-489 | 完成：鎖定 MUC 房間的到期進入 `northstar-muc-xmpp` | 見 `git log --grep '\[WP-489\]'` |
| WP-490 | 完成：政策檢查後的 PubSub 通知遞送進入 `northstar-pubsub-xmpp` | 見 `git log --grep '\[WP-490\]'` |
| WP-491 | 完成：SM 拆除效果與離線出席遞送進入 `northstar-stream` | 見 `git log --grep '\[WP-491\]'` |
| WP-492 | 完成：PubSub 訂閱清理進入 PubSub 上下文 | 見 `git log --grep '\[WP-492\]'` |
| WP-493 | 完成：S2S 入站分派與 IQ 路由進入 `northstar-s2s` | 見 `git log --grep '\[WP-493\]'` |
| WP-494 | 完成：服務探索進入串流協定 | 見 `git log --grep '\[WP-494\]'` |
| WP-495 | 完成：operation runtime 進入 `northstar-operations-xmpp` | 見 `git log --grep '\[WP-495\]'` |
| WP-496 | 完成：上傳儲存遷移工具進入 upload 上下文 | 見 `git log --grep '\[WP-496\]'` |
| WP-497 | 完成：用戶端 IQ 路由表進入串流協定 | 見 `git log --grep '\[WP-497\]'` |
| WP-498 | 完成：`AppState` 的執行期設定與遙測外觀退役 | 見 `git log --grep '\[WP-498\]'` |
| WP-499 | 完成：上下文模組擁有自己的服務 | 見 `git log --grep '\[WP-499\]'` |
| WP-500 | 完成：每個 worker 在註冊處組合 | 見 `git log --grep '\[WP-500\]'` |
| WP-501 | 完成：組合根改為 `src/node`，`AppState` 改名為 `ServerNode` | 見 `git log --grep '\[WP-501\]'` |
| WP-502 | 完成：資料庫整合測試進入 tooling crate `northstar-db-it` | 見 `git log --grep '\[WP-502\]'` |
| WP-503 | 完成：伺服器套件與二進位檔改名為 `northstar-server` | 見 `git log --grep '\[WP-503\]'` |
| WP-504 | 完成：根 crate 刪除組合根不再命名的依賴 | 見 `git log --grep '\[WP-504\]'` |
| WP-505 | 完成：根 crate 的層級目錄只列仍存在的模組 | 見 `git log --grep '\[WP-505\]'` |
| WP-506 | 完成：記錄 S31 的階段與盤點（5.27）、4.3、4.4、4.6。WP-470–505 依序接到 WP-435 之上，WP-487 保留未用；每個 WP 的 fmt、clippy、workspace 測試、層級、模糊測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試通過，離線 CI 在推送前通過 | 見 `git log --grep '\[WP-506\]'` |
| WP-507 | 完成：刪除 crate 圖或其他門禁已涵蓋的 14 段邊界檢查 | 見 `git log --grep '\[WP-507\]'` |
| WP-508 | 完成：`src/xmpp` 只在測試中編譯，窄遙測移為 `node/telemetry.rs` | 見 `git log --grep '\[WP-508\]'` |
| WP-509 | 完成：根 crate 的層級門禁（R9）退役 | 見 `git log --grep '\[WP-509\]'` |
| WP-510 | 完成：記錄 S32 的階段與盤點（5.28）、目標架構 4.7 與第 5 節。WP-507–509 依序接到 WP-506 之上；每個 WP 的 fmt、clippy、workspace 測試、模糊測試、全部門禁與 Python 腳本測試通過，離線 CI 在推送前通過 | 見 `git log --grep '\[WP-510\]'` |
| WP-511 | 完成：根 crate 的遙測葉節點移入 message、pubsub、room、roster 與 session 上下文 | 見 `git log --grep '\[WP-511\]'` |
| WP-512 | 完成：C2S 連線准入由 `northstar-stream` 的 `ClientAdmission` 擁有 | 見 `git log --grep '\[WP-512\]'` |
| WP-513 | 完成：啟動時的資料庫連線重試與 runtime control 專用連線移入 `northstar-postgres`、`northstar-operations-postgres` | 見 `git log --grep '\[WP-513\]'` |
| WP-514 | 完成：TLS 重新載入效果移入 operations 應用層 | 見 `git log --grep '\[WP-514\]'` |
| WP-515 | 完成：註冊開放狀態移入 auth 應用層 | 見 `git log --grep '\[WP-515\]'` |
| WP-516 | 完成：本機會話快照移入 stream 與 HTTP edge | 見 `git log --grep '\[WP-516\]'` |
| WP-517 | 完成：有效聯邦政策與元件憑證移出根 crate | 見 `git log --grep '\[WP-517\]'` |
| WP-518 | 完成：六個上下文的聯邦檢查改經同一個 `EffectiveFederationPolicy` | 見 `git log --grep '\[WP-518\]'` |
| WP-519 | 完成：MIX 能力圍欄移入 stream 的會話表 | 見 `git log --grep '\[WP-519\]'` |
| WP-520 | 完成：會話清理時的 MIX 出席撤回移入 `northstar-mix-xmpp` | 見 `git log --grep '\[WP-520\]'` |
| WP-521 | 完成：離開房間與佔用者投影移入 room 上下文 | 見 `git log --grep '\[WP-521\]'` |
| WP-522 | 完成：個人訊息的會話判斷移為 `OnlineSession` 的方法 | 見 `git log --grep '\[WP-522\]'` |
| WP-523 | 完成：推播路由移入 `northstar-message-xmpp` 與 stream | 見 `git log --grep '\[WP-523\]'` |
| WP-524 | 完成：SM 拆除改用 stream 的圍欄與精確撤銷，帳號拆除流程移入 auth 應用層 | 見 `git log --grep '\[WP-524\]'` |
| WP-525 | 完成：管理員出席與公告扇出移入 operations 應用層 | 見 `git log --grep '\[WP-525\]'` |
| WP-526 | 完成：已提交的名冊推送與移除出席移入 roster 介面卡 | 見 `git log --grep '\[WP-526\]'` |
| WP-527 | 完成：封鎖與隱私扇出、MIX 出席守衛與同帳號出席移入各上下文介面卡 | 見 `git log --grep '\[WP-527\]'` |
| WP-528 | 完成：PubSub 忙碌回應、服務探索後備、頭像出席與 PEP 篩選移入各上下文介面卡 | 見 `git log --grep '\[WP-528\]'` |
| WP-529 | 完成：runtime control 協調器移入 operations 應用層 | 見 `git log --grep '\[WP-529\]'` |
| WP-530 | 完成：反濫用金鑰權威輪詢與維護工作移入 operations 應用層 | 見 `git log --grep '\[WP-530\]'` |
| WP-531 | 完成：上傳啟動權威與暫存清理移入 upload 上下文 | 見 `git log --grep '\[WP-531\]'` |
| WP-532 | 完成：服務工作監督、測試就緒紀錄與容器健康探測移入 `northstar-runtime`、`northstar-http` | 見 `git log --grep '\[WP-532\]'` |
| WP-533 | 完成：維護子伺服器的私有健康監聽移入 `northstar-http` | 見 `git log --grep '\[WP-533\]'` |
| WP-534 | 完成：啟動秘密政策移入 `northstar-config` 與 `northstar-security` | 見 `git log --grep '\[WP-534\]'` |
| WP-535 | 完成：`SessionHost` 拆成 13 個關注點 trait | 見 `git log --grep '\[WP-535\]'` |
| WP-536 | 完成：stream 的本機會話測試夾具；補上 WP-526–528 的名冊扇出測試 | 見 `git log --grep '\[WP-536\]'` |
| WP-537 | 完成：記錄 S33 的階段與盤點（5.29）、目標架構 4.3、4.4、4.7 與第 5 節。WP-511–536 依相依關係接到 WP-510 之上（WP-536 在 WP-535 之前），分三條鏈；每條鏈累積驗證 fmt、clippy、workspace 測試、模糊測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試，離線 CI 在推送前通過 | 見 `git log --grep '\[WP-537\]'` |
| WP-540 | 完成：會話即時狀態移入 SessionModule | 見 `git log --grep '\[WP-540\]'` |
| WP-541 | 完成：程序生命週期狀態移入 RuntimeModule | 見 `git log --grep '\[WP-541\]'` |
| WP-542 | 完成：HTTP 探索與閘道憑證移入 HttpModule | 見 `git log --grep '\[WP-542\]'` |
| WP-543 | 完成：維護設定移入 `northstar-config` | 見 `git log --grep '\[WP-543\]'` |
| WP-544 | 完成：聯邦 DNS 解析器的建構移入 `northstar-security` | 見 `git log --grep '\[WP-544\]'` |
| WP-545 | 完成：推播守衛與 PubSub 位址後備移入上下文 | 見 `git log --grep '\[WP-545\]'` |
| WP-546 | 完成：叢集的發佈靜止後釋放與 MUC 探索順序移入擁有者 | 見 `git log --grep '\[WP-546\]'` |
| WP-547 | 完成：MIX 出席恢復、IQ 轉送路由與遠端節點排序移入 `northstar-mix-xmpp` | 見 `git log --grep '\[WP-547\]'` |
| WP-548 | 完成：caps 快照與隱私查詢移入 protocol-runtime 與 stream | 見 `git log --grep '\[WP-548\]'` |
| WP-549 | 完成：維護程序的所有權監控移入 operations 應用層 | 見 `git log --grep '\[WP-549\]'` |
| WP-550 | 完成：核心程序的關機監督移入 `northstar-runtime` | 見 `git log --grep '\[WP-550\]'` |
| WP-551 | 完成：上傳儲存的啟動與准入移入 upload-storage 與 HTTP | 見 `git log --grep '\[WP-551\]'` |
| WP-552 | 完成：叢集啟動權威序列移入 `ClusterManager` | 見 `git log --grep '\[WP-552\]'` |
| WP-553 | 完成：持久稽核與重啟恢復移入 operations 應用層 | 見 `git log --grep '\[WP-553\]'` |
| WP-554 | 完成：passkey 與邀請制判斷移入 `northstar-config` | 見 `git log --grep '\[WP-554\]'` |
| WP-555 | 完成：記錄 S34 的階段與盤點（5.30）、目標架構 4.4、4.7 與第 5 節。WP-540–554 接在 WP-537 之上成一條鏈，整條鏈驗證 fmt、clippy、workspace 測試、模糊測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試，離線 CI 在推送前通過 | 見 `git log --grep '\[WP-555\]'` |
| WP-556 | 完成：abuse 政策與准入的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-556\]'` |
| WP-557 | 完成：auth 服務與憑證收據的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-557\]'` |
| WP-558 | 完成：config、啟動與 OMEMO 指標的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-558\]'` |
| WP-559 | 完成：operations 與 PubSub 清理的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-559\]'` |
| WP-560 | 完成：會話發佈與 SM 所有權的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-560\]'` |
| WP-561 | 完成：caps 閘道等待者與飽和佇列的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-561\]'` |
| WP-562 | 完成：訊息准入與直接流程的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-562\]'` |
| WP-563 | 完成：message-xmpp 准入與聯邦路由的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-563\]'` |
| WP-564 | 完成：HTTP 健康、上傳、OMEMO 與 CSP 的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-564\]'` |
| WP-565 | 完成：delivery-core 提交與 MIX outbox 的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-565\]'` |
| WP-566 | 完成：BOSH 所有權與回應快取的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-566\]'` |
| WP-567 | 完成：C2S 原生寫入與會話入口的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-567\]'` |
| WP-568 | 完成：叢集 MUC 投遞、權威與名冊的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-568\]'` |
| WP-569 | 完成：MIX outbox worker 通道與已認領效果的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-569\]'` |
| WP-570 | 完成：MUC 討論信封與訊息階段的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-570\]'` |
| WP-571 | 完成：MIX 與 MUC 討論服務的門禁案例改為擁有者測試 | 見 `git log --grep '\[WP-571\]'` |
| WP-572 | 完成：`northstar-stream` 的 SM、重播、caps 與 inline 恢復案例改為擁有者測試，協議測試拆為三檔 | 見 `git log --grep '\[WP-572\]'` |
| WP-573 | 完成：PostgreSQL 介面卡的門禁案例改為 31 個 `northstar-db-it` 測試，新增資料庫 CI 套件 `repository-conformance-db-wsl.sh` | 見 `git log --grep '\[WP-573\]'` |
| WP-574 | 完成：架構門禁刪除被涵蓋的檢查，MIX outbox 自測退役 | 見 `git log --grep '\[WP-574\]'` |
| WP-575 | 完成：執行門禁刪除被涵蓋的檢查 | 見 `git log --grep '\[WP-575\]'` |
| WP-576 | 完成：abuse 與准入門禁刪除被涵蓋的檢查 | 見 `git log --grep '\[WP-576\]'` |
| WP-577 | 完成：subserver、會話生命週期、聯邦路由、OMEMO 與 CSP 門禁刪除被涵蓋的檢查 | 見 `git log --grep '\[WP-577\]'` |
| WP-578 | 完成：`northstar-runtime` 的關機事件恢復 `northstar_server` 日誌 target | 見 `git log --grep '\[WP-578\]'` |
| WP-579 | 完成：架構門禁的 worker 清單略過測試模組目錄 | 見 `git log --grep '\[WP-579\]'` |
| WP-580 | 完成：記錄 S35 的階段與盤點（5.31）、目標架構 4.7 與第 5 節。WP-556–579 接在 WP-578 之上成一條鏈，整條鏈驗證 fmt、clippy、workspace 測試、模糊測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試，新的資料庫套件以本機 PostgreSQL 執行，離線 CI 在推送前通過 | 見 `git log --grep '\[WP-580\]'` |
| WP-581 | 完成：`northstar-db-it` 加上 `northstar-delivery-core` dev 依賴，傳輸 ACK、SM 與 BOSH 收據改為 8 個資料庫測試 | 見 `git log --grep '\[WP-581\]'` |
| WP-582 | 完成：帳號刪除恢復的分派與 claim／release 在 `northstar-auth-xmpp` 中測試 | 見 `git log --grep '\[WP-582\]'` |
| WP-583 | 完成：`northstar-bosh` 的 actor 測試 host；轉交與回應路徑的測試 | 見 `git log --grep '\[WP-583\]'` |
| WP-584 | 完成：BOSH actor 的入口、發佈、啟用、續接與退出測試 | 見 `git log --grep '\[WP-584\]'` |
| WP-585 | 完成：frame 與 runtime control 啟動預算的數值測試 | 見 `git log --grep '\[WP-585\]'` |
| WP-586 | 完成：chrono 與 humantime 的 unmaintained 公告列為 RustSec 與 cargo-deny 例外，計劃遷移 | 見 `git log --grep '\[WP-586\]'` |
| WP-587 | 完成：`Config::from_variables`（`test-support`）：測試以明確變數表建構生產設定 | 見 `git log --grep '\[WP-587\]'` |
| WP-588 | 完成：runtime control 保留連線的資料庫測試（`northstar-db-it` 加上 `northstar-config`） | 見 `git log --grep '\[WP-588\]'` |
| WP-589 | 完成：MIX 傳輸圍欄的兩個 INSERT 只讀一次時鐘，到期時間由首次擁有時間起算 | 見 `git log --grep '\[WP-589\]'` |
| WP-590 | 完成：執行門禁刪除 4 個完整驗證器與 5 個被涵蓋的謂詞 | 見 `git log --grep '\[WP-590\]'` |
| WP-591 | 完成：架構門禁刪除被涵蓋的檢查 | 見 `git log --grep '\[WP-591\]'` |
| WP-592 | 完成：abuse 門禁刪除帳號刪除恢復的檢查 | 見 `git log --grep '\[WP-592\]'` |
| WP-593 | 完成：執行與會話生命週期門禁刪除 BOSH actor 的檢查 | 見 `git log --grep '\[WP-593\]'` |
| WP-594 | 完成：訊息 burst 的驗證範圍改以 `Config::from_variables` 測試，abuse 門禁刪除對應檢查 | 見 `git log --grep '\[WP-594\]'` |
| WP-595 | 完成：記錄 S36 的階段與盤點（5.32）、目標架構 4.7 與第 5 節（含 S37 時間型別遷移）。WP-581–594 接成一條鏈，整條鏈驗證 fmt、clippy、workspace 測試、模糊測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試，資料庫套件以本機 PostgreSQL 執行，離線 CI 在推送前通過 | 見 `git log --grep '\[WP-595\]'` |
| WP-597 | 完成：kernel crate `northstar-time`（chrono 0.4.45 相容，曆法用 `time`）、差分測試與 26,000 個凍結案例；crate 圖限制 `northstar-time` 的 sqlx 依賴與 `postgres` feature | 見 `git log --grep '\[WP-597\]'` |
| WP-598 | 完成：`northstar-db-it` 以真實 PostgreSQL 比對兩個程式庫的 SQLx 編解碼，435 筆結果凍結 | 見 `git log --grep '\[WP-598\]'` |
| WP-599 | 完成：55 個 manifest 與 202 個檔案由 chrono 換為 `northstar-time`；XEP 插件門禁允許 `northstar-time` | 見 `git log --grep '\[WP-599\]'` |
| WP-600 | 完成：凍結兩份證明並移除 chrono；crate 圖拒絕直接依賴 chrono；RustSec 例外的說明改寫 | 見 `git log --grep '\[WP-600\]'` |
| WP-601 | 完成：記錄 S37 的階段與盤點（5.33）、目標架構 4.1、4.7 與第 5 節。WP-597–600 接成一條鏈，整條鏈驗證 fmt、clippy、workspace 測試、模糊測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試，資料庫測試以本機 PostgreSQL 執行，離線 CI 在推送前通過 | 見 `git log --grep '\[WP-601\]'` |
| WP-602 | 完成：第三方聲明列出 `northstar-time` 移植自 chrono 0.4.45 與 SQLx 0.9.0 的程式碼；`Dockerfile` 與 `scripts/release-package.py` 帶上兩份授權檔 | 見 `git log --grep '\[WP-602\]'` |
| WP-603 | 完成：soak 測試輪詢 `/proc/<pid>/stat` 時把 `ProcessLookupError` 視同 `FileNotFoundError` | 見 `git log --grep '\[WP-603\]'` |
| WP-604 | 完成：`outbound` 移入 `northstar-session-application`，stream 以原路徑轉出；`northstar-session-postgres` 不再依賴 `northstar-stream` | 見 `git log --grep '\[WP-604\]'` |
| WP-605 | 完成：SASL2 與 IBR 的線路格式由 `northstar-auth-xmpp` 移入 `northstar_stream::wire` | 見 `git log --grep '\[WP-605\]'` |
| WP-606 | 完成：只有 `-xmpp` 介面卡可依賴 `northstar-stream`；刪除 stream 依賴 `auth-xmpp` 的例外 | 見 `git log --grep '\[WP-606\]'` |
| WP-607 | 完成：記錄 S38 的階段與盤點（5.34）、目標架構 4.1、4.3、4.7 與第 5 節。WP-604–606 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試、離線 CI | 見 `git log --grep '\[WP-607\]'` |
| WP-608 | 完成：刪除 5 個沒有使用者的 `foundation-*` crate；驗證器與 catalog 產生器移除 `foundation-`、`service-` 前綴規則 | 見 `git log --grep '\[WP-608\]'` |
| WP-609 | 完成：遷移政策、金鑰管理與資料庫不變式文件依現行程式碼改寫 | 見 `git log --grep '\[WP-609\]'` |
| WP-610 | 完成：移除 16 個沒有原始碼使用的依賴、`northstar-xep-0357` 的空 `serde` feature、`strip_serde.ps1` 與 `northstar-auth-core/Cargo.lock` | 見 `git log --grep '\[WP-610\]'` |
| WP-611 | 完成：記錄 S39 的階段與盤點（5.35）、目標架構 4.7 與第 5 節。WP-608–610 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試、離線 CI | 見 `git log --grep '\[WP-611\]'` |
| WP-612 | 完成：刪除 `db-bootstrap`、`restore-verifier`、`kafka-policy-generator`、它們的 catalog 與 CI 步驟；驗證器只產生編譯期 crate 圖 | 見 `git log --grep '\[WP-612\]'` |
| WP-613 | 完成：刪除沒有讀取者的 `key-classes.yaml`、`rpc-authorization.yaml`、`deploy/spire`、`deploy/otel-collector` 與 3 份微服務設計文件 | 見 `git log --grep '\[WP-613\]'` |
| WP-614 | 完成：記錄 S40 的階段與盤點（5.36）、目標架構 4.7 與第 5 節。WP-612–613 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試、離線 CI | 見 `git log --grep '\[WP-614\]'` |
| WP-615 | 完成：backup 映像檔補上 webauthn-rs、OpenSSL、chrono 與 SQLx 的授權檔，映像檔檢查與發佈測試涵蓋兩個映像檔；SQLx 註解改為 0.9 | 見 `git log --grep '\[WP-615\]'` |
| WP-616 | 完成：唯讀審計根 crate 的 358 個測試：分類、名稱對應、dev 依賴、可見性與要改的引用（審計報告不入庫） | 見 `git log --grep '\[WP-616\]'` |
| WP-617 | 完成：27 個直接訊息測試移入 `northstar-message-xmpp` | 見 `git log --grep '\[WP-617\]'` |
| WP-618 | 完成：MUC 與聯邦 MUC 測試移入 `northstar-muc-xmpp`，PostCommitPlan 測試移入 room 應用層，刪除一個重複測試；`northstar-archive-postgres` 以正式依賴啟用 `northstar-time` 的 postgres feature | 見 `git log --grep '\[WP-618\]'` |
| WP-619 | 完成：MIX 測試移入 `northstar-mix-xmpp`、room 應用層、room core 與 stream | 見 `git log --grep '\[WP-619\]'` |
| WP-620 | 完成：其餘 207 個測試移入 `northstar-test-harness` 的 `saved_replay` 目標；根 crate 刪除 4 個正式依賴與 22 個 dev 項目；腳本的品質指令加上 `--workspace` | 見 `git log --grep '\[WP-620\]'` |
| WP-621 | 完成：文件、CODEOWNERS 與 test-support 註解改指新位置；刪除空的 `northstar-auth-xmpp` test-support feature | 見 `git log --grep '\[WP-621\]'` |
| WP-622 | 完成：`test-ocsp-stapling.sh` 改從 `northstar-s2s` 執行出站 OCSP 測試 | 見 `git log --grep '\[WP-622\]'` |
| WP-623 | 完成：記錄 S41 的階段與盤點（5.37）、目標架構 4.6、4.7 與第 5 節。WP-615–622 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、測試本體比對、全部門禁與 Python 腳本測試、離線 CI | 見 `git log --grep '\[WP-623\]'` |
| WP-624 | 完成：唯讀審計架構與執行門禁的每一段（審計報告不入庫） | 見 `git log --grep '\[WP-624\]'` |
| WP-625 | 完成：唯讀審計其他 17 支讀 Rust 內容的門禁、結構門禁的範圍與兩份過時文件（審計報告不入庫） | 見 `git log --grep '\[WP-625\]'` |
| WP-626 | 完成：7 個 Drop、Clone、簽章與欄位型別探針，分屬 auth、BOSH、message 與 abuse 的 7 個 crate | 見 `git log --grep '\[WP-626\]'` |
| WP-627 | 完成：6 個擁有者測試：會話路由移除、MIX 重試喚醒、ReplayService 傳輸方法與三個 context 的欄位清單 | 見 `git log --grep '\[WP-627\]'` |
| WP-628 | 完成：pubsub 應用層與 delivery core 的兩個內嵌測試模組移為子檔 | 見 `git log --grep '\[WP-628\]'` |
| WP-629 | 完成：架構門禁刪除空轉、重複、已涵蓋與由 WP-626 取代的檢查（3,043 行減為 2,892 行） | 見 `git log --grep '\[WP-629\]'` |
| WP-630 | 完成：執行門禁刪除空轉的測試事實釘選、測試選擇驗證器與由 WP-626 取代的檢查，自測刪除 61 個案例 | 見 `git log --grep '\[WP-630\]'` |
| WP-631 | 完成：其他 9 支門禁刪除空轉、重複、已涵蓋與由 WP-626、WP-627 取代的檢查，自測刪除 18 個案例 | 見 `git log --grep '\[WP-631\]'` |
| WP-632 | 完成：結構門禁擴及 `crates/` 與 `tools/`，掃描根讀不到即失敗，基線加入 4 個既有超標檔 | 見 `git log --grep '\[WP-632\]'` |
| WP-633 | 完成：改寫 `MODULARIZATION_PROGRESS_REPORT.md` 與 `LIBRARY_SPLIT_LEDGER.md` | 見 `git log --grep '\[WP-633\]'` |
| WP-634 | 完成：記錄 S42 的階段與盤點（5.38）、R1 的範圍、目標架構 4.7 與第 5 節。WP-626–633 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、全部門禁與 Python 腳本測試、離線 CI | 見 `git log --grep '\[WP-634\]'` |
| WP-635 | 完成：唯讀審計重構前的執行計劃與引用它的文件、檢查（審計報告不入庫） | 見 `git log --grep '\[WP-635\]'` |
| WP-636 | 完成：`northstar-protocol-runtime` 的 `caps.rs` 依職責拆為 4 個子檔（1,574 行降為 458 行） | 見 `git log --grep '\[WP-636\]'` |
| WP-637 | 完成：`northstar-cluster` 的 `tests.rs` 依主題移為 7 個子模組（3,222 行降為 108 行），76 個測試依路徑改名 | 見 `git log --grep '\[WP-637\]'` |
| WP-638 | 完成：`saved_replay` 的 `stage4_replay.rs` 拆出 3 個子檔（4,521 行降為 2,420 行） | 見 `git log --grep '\[WP-638\]'` |
| WP-639 | 完成：`stage4_replay/compact.rs` 的支援程式碼移到 5 個子檔（3,431 行降為 2,459 行） | 見 `git log --grep '\[WP-639\]'` |
| WP-640 | 完成：清空結構門禁的超標基線 | 見 `git log --grep '\[WP-640\]'` |
| WP-641 | 完成：改寫 `docs/MODULARIZATION_EXECUTION_PLAN.md` 為現況指南（1,027 行減為 203 行），舊版以固定連結保留 | 見 `git log --grep '\[WP-641\]'` |
| WP-642 | 完成：記錄 S43 的階段與盤點（5.39）、R1、目標架構 4.7 與第 5 節。WP-636–641 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、測試名稱比對、全部門禁與 Python 腳本測試、離線 CI | 見 `git log --grep '\[WP-642\]'` |
| WP-643 | 完成：唯讀審計 C1 PubSub/PEP 的語義退出，16 項發現（審計報告不入庫） | 見 `git log --grep '\[WP-643\]'` |
| WP-644 | 完成：唯讀審計 C2 Archive/MAM 的語義退出，15 項發現（審計報告不入庫） | 見 `git log --grep '\[WP-644\]'` |
| WP-645 | 完成：`northstar-stream` 的 `protocol/misc.rs` 依職責拆為 3 個子檔（1,429 行降為 19 行） | 見 `git log --grep '\[WP-645\]'` |
| WP-646 | 完成：自動建立節點與發布在同一個交易，失敗整批回滾（C1-06） | 見 `git log --grep '\[WP-646\]'` |
| WP-647 | 完成：服務節點的項目與訂閱選項讀取由一個唯讀快照回答（C1-01、C1-02） | 見 `git log --grep '\[WP-647\]'` |
| WP-648 | 完成：服務節點的探索與以節點篩選的自身清單由一個唯讀快照回答（C1-04） | 見 `git log --grep '\[WP-648\]'` |
| WP-649 | 完成：PEP 讀取與探索由一個唯讀快照回答，明確建立 PEP 節點檢查帳號 generation（C1-03、C1-10） | 見 `git log --grep '\[WP-649\]'` |
| WP-650 | 完成：MIX 的 profile 轉送由一個唯讀快照讀取授權與 profile（C1-13） | 見 `git log --grep '\[WP-650\]'` |
| WP-651 | 完成：Private XML 讀取由一個唯讀快照回答，一般寫入檢查帳號 generation（C1-11、C1-10） | 見 `git log --grep '\[WP-651\]'` |
| WP-652 | 完成：記錄 S44 的階段與盤點（5.40）、目標架構 4.7 與第 5 節、執行計劃的 C1／C2 列與已知問題的 4 個新項目。WP-646–651 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、測試名稱比對、全部門禁與 Python 腳本測試、離線 CI，以及本機 PostgreSQL 上的 PubSub、MIX、room 與 workflows 資料庫測試 | 見 `git log --grep '\[WP-652\]'` |
| WP-653 | 完成：MUC MAM 在同一快照證明持久 occupancy、房間鎖定狀態與帳號權威，個人 MAM 檢查帳號（C2-01–03） | 見 `git log --grep '\[WP-653\]'` |
| WP-654 | 完成：MIX MAM 的本地與聯邦查詢各由一個權威快照回答，聯邦查詢在 mutation replay 之前分派（C2-04–06） | 見 `git log --grep '\[WP-654\]'` |
| WP-655 | 完成：個人歷史在寫入交易內取樣封存偏好與名冊事實（C2-07） | 見 `git log --grep '\[WP-655\]'` |
| WP-656 | 完成：MIX 發布者身分在儲存交易內核對，不符時回滾並重試一次（C2-11） | 見 `git log --grep '\[WP-656\]'` |
| WP-657 | 完成：MUC 討論是否封存由鎖定的 room 列決定（C2-14） | 見 `git log --grep '\[WP-657\]'` |
| WP-658 | 完成：MAM 關閉時不註冊 REST 歷史路由，Bind2 不輸出 MAM metadata、不啟用 catch-up（C2-15） | 見 `git log --grep '\[WP-658\]'` |
| WP-659 | 完成：以資料庫測試固定刪除與 legal hold 下的 MAM 分頁與撤回行為（C2-09、C2-12） | 見 `git log --grep '\[WP-659\]'` |
| WP-660 | 完成：vCard store 的測試專用 `PgPool` import 加上 cfg | 見 `git log --grep '\[WP-660\]'` |
| WP-661 | 完成：記錄 S45 的階段與盤點（5.41）、目標架構第 4、5 節、執行計劃的 C2 列與已知問題的 legal hold 項目。WP-653–660 接成一條鏈驗證：fmt、clippy、workspace 測試、受影響 crate 的單獨建置、測試名稱比對、全部門禁與 Python 腳本測試、離線 CI，以及本機 PostgreSQL 上的 MAM、MIX、MUC、retention、data lifecycle 與 conformance 資料庫測試 | 見 `git log --grep '\[WP-661\]'` |
| WP-662 | 完成：新增後續拆分與重構路線圖 `next-steps-roadmap.zh-TW.md` | 見 `git log --grep '\[WP-662\]'` |
| WP-663 | 完成：PubSub `service.rs` 依命令拆出 5 個子模組，只移動 | 見 `git log --grep '\[WP-663\]'` |
| WP-664 | 完成：PubSub PostgreSQL 的 `pubsub.rs` 依角色拆出 4 個子模組，只移動 | 見 `git log --grep '\[WP-664\]'` |
| WP-665 | 完成：`direct_lifecycle.rs` 的內嵌測試移到 `direct_lifecycle/tests.rs` | 見 `git log --grep '\[WP-665\]'` |
| WP-666 | 完成：XEP-0198 的 `sm.rs` 拆出 enable 與 resume，只移動 | 見 `git log --grep '\[WP-666\]'` |
| WP-667 | 完成：BOSH 的 crate 根依角色拆出 4 個同層模組，只移動 | 見 `git log --grep '\[WP-667\]'` |
| WP-668 | 完成：`publication.rs` 拆出憑證準備與憑證呼叫，只移動 | 見 `git log --grep '\[WP-668\]'` |
| WP-669 | 完成：叢集 `listen_once` 依原順序抽成步驟函式 | 見 `git log --grep '\[WP-669\]'` |
| WP-670 | 完成：MUC `muc_presence` 依原順序抽成步驟函式 | 見 `git log --grep '\[WP-670\]'` |
| WP-671 | 完成：聯邦 MUC 訊息處理依原順序抽成步驟函式 | 見 `git log --grep '\[WP-671\]'` |
| WP-672 | 完成：PubSub core 與 application 的 crate 根依宣告族拆分，只移動 | 見 `git log --grep '\[WP-672\]'` |
| WP-673 | 完成：型別化權威、注入的時鐘與 ID、型別化 admission 鍵的共用契約 | 見 `git log --grep '\[WP-673\]'` |
| WP-674 | 完成：按需的 PubSub 鎖與延遲量測情境 | 見 `git log --grep '\[WP-674\]'` |
| WP-675 | 完成：一般 presence 重播每頁一個唯讀快照，隱私租約刷新成為明確的 admission（C1-05、C1-15） | 見 `git log --grep '\[WP-675\]'` |
| WP-676 | 完成：PEP 最新項目重播每頁一個唯讀快照（C1-05） | 見 `git log --grep '\[WP-676\]'` |
| WP-677 | 完成：訂閱命令在訂閱鎖下決定，選項 SET 是稀疏修補（C1-07） | 見 `git log --grep '\[WP-677\]'` |
| WP-678 | 完成：發布政策與擁有者寫入以鎖定狀態為準（C1-09） | 見 `git log --grep '\[WP-678\]'` |
| WP-679 | 完成：PEP 發布與擁有者表單由一份 core 政策決定（C1-08） | 見 `git log --grep '\[WP-679\]'` |
| WP-680 | 完成：頭像 presence 快取依擁有者 fence（C1-12） | 見 `git log --grep '\[WP-680\]'` |
| WP-681 | 完成：`northstar-http` 健康檢查 fixture 保留連接埠，關閉檢查不再與平行測試競爭（另一個工作階段先行推送） | 見 `git log --grep '\[WP-681\]'` |
| WP-682 | 完成：其餘 PubSub 變更以型別化鍵 admission，application 與 XMPP 的 ID 來自注入的來源（C1-14、C1-16） | 見 `git log --grep '\[WP-682\]'` |
| WP-683 | 完成：PostgreSQL 與 workflow 的事件 ID 由服務的來源產生（C1-16） | 見 `git log --grep '\[WP-683\]'` |
| WP-684 | 完成：記錄 S46 的階段與盤點（5.42）、目標架構第 4、5 節、執行計劃的 C1 列、PubSub event outbox 的受眾規則與路線圖的狀態。C 的拆分先推送（`9dbf4a92`）；WP-672–683 在 WP-681 之前的基準上接成一條鏈驗證，接到 WP-681 之後重跑 `northstar-http` 的測試與文件檢查。鏈的驗證項目：fmt、clippy、受影響 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試、Stage 4 lanes、node 腳本測試、離線 CI，以及本機 PostgreSQL 上 `pubsub-db-wsl.sh` 登記的全部測試、PubSub PostgreSQL、workflows、roster、privacy 與 conformance 資料庫測試 | 見 `git log --grep '\[WP-684\]'` |
| WP-685 | 完成：MIX repository port 依角色拆出 `MixPamRepository` 與 `MixDeliveryRepository`，PostgreSQL 實作只移動地分檔 | 見 `git log --grep '\[WP-685\]'` |
| WP-686 | 完成：治理資料生命週期模組依角色拆出 legal hold、held-record 匯出與稽核匯出，只移動 | 見 `git log --grep '\[WP-686\]'` |
| WP-687 | 完成：MIX 個人副本以永久的來源撤回事實收斂到頻道撤回（C2-08，migration 0159） | 見 `git log --grep '\[WP-687\]'` |
| WP-688 | 完成：聯邦 MUC MAM 入列以交易內的 generation 列 fence outbox 配額（C2-10，migration 0160） | 見 `git log --grep '\[WP-688\]'` |
| WP-689 | 完成：本地與聯邦 MUC MAM 共用 room-core 的一個投影（C2-13） | 見 `git log --grep '\[WP-689\]'` |
| WP-690 | 完成：legal hold 期間撤回與審核經顯示覆蓋層成功，匯出改為 V3（C2-09，migration 0161） | 見 `git log --grep '\[WP-690\]'` |
| WP-691 | 完成：記錄 S47 的階段與盤點（5.43）、目標架構第 4、5 節、執行計劃的 C2 列、已知問題的 4 列與 `EXT-FEDERATION`、資料生命週期、OpenAPI、聯邦矩陣的 F15 與路線圖的狀態。WP-685–690 接成一條鏈驗證：fmt、clippy、受影響 23 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試、Stage 4 lanes、node 腳本測試、離線 CI，以及本機 PostgreSQL 上 MIX、MUC、MAM、聯邦、retention、operations API、abuse 與 PIE 的資料庫測試與 repository conformance。整條鏈的資料庫測試抓到 WP-690 新測試與 WP-687 一個測試的 fixture 錯誤（投遞的 MAM 旗標、缺 `jabber:client` 命名空間、匯出的隔離等級與 V2 雜湊），修正併入 WP-690 後重跑通過 | 見 `git log --grep '\[WP-691\]'` |
| WP-692 | 完成：`url` 鎖定版本升到 2.5.9（RUSTSEC-2026-0592），連帶 `form_urlencoded` 升到 1.2.3；fuzz 的 lock 對齊同一版本。S47 推送後的 CI 稽核因這個新公告失敗 | 見 `git log --grep '\[WP-692\]'` |
| WP-693 | 完成：`northstar-http` 的 `HealthFixture::stop` 在完整 workspace 執行時偶發「health listener survived shutdown」。同一個單元測試 binary 中的 `history_route_follows_effective_mam_profile` 會 spawn 子程序，子程序在 exec 之前持有所有描述子的複本，使已 drop 的 listener 仍在監聽；`crate::test_support` 的測試專用 fence 讓健康 fixture （共享）與 spawn 子程序的測試（排他）互斥，斷言不變。以壓力測試驗證：沒有 fence 時 52,152 次中 966 次連上已 drop 的 listener，有 fence 時為 0 | 見 `git log --grep '\[WP-693\]'` |
| WP-694 | 完成：執行期角色對 `users` 沒有 `UPDATE`，而 PostgreSQL 的列鎖需要它，原本直接鎖 `users` 的 44 個生產陳述式（26 個檔案）在正式角色下以 42501 失敗；migration 0162 加入三個固定強度的 `northstar_lock_user_rows_*(uuid[])` 能力並改寫所有呼叫點，新增 `check-runtime-row-locks.py` 靜態門禁，角色 CI 以正式執行期登入重播 51 個呼叫鎖能力的陳述式並以 NOWAIT 探測鎖強度 | 見 `git log --grep '\[WP-694\]'` |
| WP-695 | 完成：確切 MUC occupant 路由契約與叢集 fan-out 信封第 2 版（C3-05、06、07 的前提） | 見 `git log --grep '\[WP-695\]'` |
| WP-696 | 完成：加入以提交的權威渲染；SM suspend 與 resume 在鎖下驗證確切 occupancy、會話與租約，失敗時 fail closed；PostgreSQL 轉換不再依賴叢集旗標（C3-01、10、17） | 見 `git log --grep '\[WP-696\]'` |
| WP-697 | 完成：私訊、decline、voice 請求與邀請以確切路由和鎖定的房間 revision 投遞，voice 請求在兩端重驗 moderator（C3-06、07、08） | 見 `git log --grep '\[WP-697\]'` |
| WP-698 | 完成：groupchat 與撤回投遞給 admission 時提交的受眾；本地路徑先取使用者鎖（C3-05、13） | 見 `git log --grep '\[WP-698\]'` |
| WP-699 | 完成：房間退役回傳確切的路由與狀態碼，移除與通知只作用在這些路由（C3-09） | 見 `git log --grep '\[WP-699\]'` |
| WP-700 | 完成：延遲的管理事件以提交時的渲染事實與較嚴格的政策決定真實 JID；ordinal 保留取完整 claim；容量分片依升序鎖定（C3-11、12、19） | 見 `git log --grep '\[WP-700\]'` |
| WP-701 | 完成：房間讀取在一個唯讀快照回答且不寫入；S2S 管理請求者證明確切 occupancy；註冊的喚醒失敗不改回覆；聯邦 self-ping 與 C2S 一致（C3-02、03、04、14、18） | 見 `git log --grep '\[WP-701\]'` |
| WP-702 | 完成：MUC 命令注入時鐘與 ID，鎖定房間的設定期限由 PostgreSQL 判斷（C3-15） | 見 `git log --grep '\[WP-702\]'` |
| WP-703 | 完成：型別化的 occupancy 轉換與行動者權威（C3-16） | 見 `git log --grep '\[WP-703\]'` |
| WP-704 | 完成：記錄 S48 的階段與盤點（5.44）、目標架構第 4、5 節、執行計劃的 C3 列、已知問題的 `ARCH-MUC-EXACT-ROUTE`、程式職責表的 `locked-muc-expiry`、叢集文件的第 2 版信封、CHANGELOG 與路線圖的狀態，並補記 WP-693。WP-695–703 接成一條鏈驗證：fmt、clippy、受影響 20 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試、Stage 4 lanes、node 腳本測試、離線 CI，以及本機 PostgreSQL 上 MUC 的資料庫測試與 repository conformance。整條鏈的 clippy 與資料庫測試抓到三個跨 WP 的測試失敗（WP-699 的回傳型別、WP-696 的確切 SM 會話、WP-700 的渲染事實與原始受眾），修正併入 WP-700 與 WP-696 後重跑通過。推送後 CI 抓到的 stack 溢位由 WP-715 修正，之後在本機重跑該 job 的五個腳本通過 | 見 `git log --grep '\[WP-704\]'` |
| WP-715 | 完成：runtime worker 與 blocking pool 執行緒保留 8 MiB stack，修正 debug build 在 MUC 邀請路徑的溢位；架構門禁檢查 `main` 的回報與 stack 設定 | 見 `git log --grep '\[WP-715\]'` |
| WP-705 | 完成：MIX 協定與儲存的大檔只移動地拆成葉模組，兩個 MIX worker 移到 `workers/`（C4 的 P0） | 見 `git log --grep '\[WP-705\]'` |
| WP-706 | 完成：room-core 的型別化 MIX 位址、參與者 ID、relay 位址與 PAM 狀態，既有字串 helper 委派給它們（C4-18） | 見 `git log --grep '\[WP-706\]'` |
| WP-707 | 完成：PAM 投影與名冊 delta 跟 Core 成員同交易提交，推送由 delta 渲染；遠端 PAM 加入轉送邀請與 ANON 偏好（C4-01、02、10、13） | 見 `git log --grep '\[WP-707\]'` |
| WP-708 | 完成：反射流量以一個 PAM 快照 admission，只有新的儲存扇出給入准帳號；空的 probe 回覆更新已知 presence 的 liveness（C4-03、04、19） | 見 `git log --grep '\[WP-708\]'` |
| WP-709 | 完成：presence 復原以 PostgreSQL 的 cutoff 分頁清完，被鎖住的列以退避重試（C4-04、14） | 見 `git log --grep '\[WP-709\]'` |
| WP-710 | 完成：MIX 管理表單以稀疏 patch 在頻道鎖下合併並在鎖下授權擁有者；`MixClock` 每命令取一次項目時間戳（C4-05、08、09、14） | 見 `git log --grep '\[WP-710\]'` |
| WP-711 | 完成：託管探索在一個快照回答，隱藏與不存在的頻道相同；MUC 鏡像在建立之後以頻道 UUID fence 連結（C4-06、07、12） | 見 `git log --grep '\[WP-711\]'` |
| WP-712 | 完成：relay 的回覆與逾時只回到確切的原路由，以 admission token 與單調期限保證單一消費者（C4-14、17） | 見 `git log --grep '\[WP-712\]'` |
| WP-713 | 完成：一般 MIX 發布在鎖下只渲染一次；持久投遞綁定收件者帳號並在投遞前重驗（C4-10、11，migration 0163） | 見 `git log --grep '\[WP-713\]'` |
| WP-714 | 完成：聯邦邀請的授權、token、結果 journal 與 S2S 回覆原子提交，精確重試回原 token（C4-15、16） | 見 `git log --grep '\[WP-714\]'` |
| WP-716 | 完成：多節點叢集測試改等維護掃除已崩潰節點的 MUC 成員；WP-701 之後 room 讀取不再寫 Redis | 見 `git log --grep '\[WP-716\]'` |
| WP-717 | 完成：記錄 S49 的階段與盤點（5.45）、目標架構第 4、5 節、執行計劃的 C4 列、已知問題的 `ARCH-MIX-COMMITTED-AUTHORITY`、程式職責表的兩個 MIX worker、CHANGELOG 與路線圖的狀態。WP-705–714 接成一條鏈驗證：fmt、clippy、受影響 21 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試、Stage 4 lanes、node 腳本測試、離線 CI、本機 PostgreSQL 上 MIX、MUC、帳號與訊息的資料庫測試與 repository conformance，以及本機的 PostgreSQL protocol integration。接鏈抓到重複的 re-export、被移走的屬性與架構門禁的表單 producer 對應，修正併入對應的 WP | 見 `git log --grep '\[WP-717\]'` |
| WP-718 | 完成：唯讀審計 message 上下文，C5 的 21 項發現、十個封包與需要使用者決定的選項（報告不入庫） | 無（報告不入庫） |
| WP-719 | 完成：刪除 WP-701 後沒有呼叫者的 `northstar-muc-xmpp` discovery 模組與它的 5 個單元測試 | 見 `git log --grep '\[WP-719\]'` |
| WP-720 | 完成：移除 WP-705 為只移動而在 `northstar-mix-xmpp` 加的 `needless_return` 與 `ptr_arg` 豁免，修正被隱藏的寫法；`too_many_arguments` 留待參數結構 | 見 `git log --grep '\[WP-720\]'` |
| WP-721 | 完成：room-postgres 的 MIX 正規化委派給 room-core 的 `MixRealJid` 與 `MixChannelAddress`，儲存層不再與領域規則分歧 | 見 `git log --grep '\[WP-721\]'` |
| WP-722 | 完成：C2S 訊息、聯邦入站與 session table 的大檔只移動地拆成葉模組（C5 的 P0） | 見 `git log --grep '\[WP-722\]'` |
| WP-723 | 完成：叢集 listener 不把持久的 C2S 信封交給帳號 UUID 不同的會話，沒有相符會話時留給重播（C5-01） | 見 `git log --grep '\[WP-723\]'` |
| WP-724 | 完成：行動者 generation fence、已驗證的訊息行動者與注入的訊息事件來源（C5-02、17、18 的前提） | 見 `git log --grep '\[WP-724\]'` |
| WP-725 | 完成：叢集訊息契約第 14 版攜帶初始預留與確切受眾，本地與遠端都以確切路由入列（C5-05、06、21） | 見 `git log --grep '\[WP-725\]'` |
| WP-726 | 完成：直接訊息以一個政策快照在提交交易內授權，行動者 generation 在交易內檢查；隱私查詢唯讀（C5-02、03、04） | 見 `git log --grep '\[WP-726\]'` |
| WP-727 | 完成：重播在每次抑制或入列前重驗路由與政策，Bind2 以確切的 MAM 投影證明才抑制（C5-08、09） | 見 `git log --grep '\[WP-727\]'` |
| WP-728 | 完成：撤回意圖綁定寄件者帳號，兩個擁有者在一個快照鎖定，取消未被持有的原文，no-store 撤回拒絕（C5-10、11、12、17、19，migration 0164） | 見 `git log --grep '\[WP-728\]'` |
| WP-729 | 完成：Push claim 的計數與目標來自一個快照，轉交前重驗；帳號優先的鎖順序與擁有者 fence，時間用資料庫時鐘（C5-02、14、15、17） | 見 `git log --grep '\[WP-729\]'` |
| WP-730 | 完成：C2S、S2S 與元件共用一個訊息處理政策；no-store 只走 live 路由；速率限制中的錯誤訊息靜默丟棄（C5-13、20） | 見 `git log --grep '\[WP-730\]'` |
| WP-731 | 完成：ExtDisco 的唯讀列表與憑證命令型別化，時間取樣一次（C5-16、17） | 見 `git log --grep '\[WP-731\]'` |
| WP-732 | 完成：bare JID 主要訊息依全叢集優先權排序，presence 由受保護的 Redis 記錄提供（C5-06） | 見 `git log --grep '\[WP-732\]'` |
| WP-733 | 完成：Carbons 投遞到擷取的確切連線，入列前重驗啟用、封鎖與隱私，遠端以 v14 carbons-only 信封傳送（C5-07） | 見 `git log --grep '\[WP-733\]'` |
| WP-734 | 完成：記錄 S50 的階段與盤點（5.46）、目標架構第 4、5 節、執行計劃的 C5 列、已知問題的 `ARCH-MSG-EXACT-AUTHORITY`、架構與運維文件的第 14 版訊息契約、程式職責表、CHANGELOG 與路線圖的狀態；新增 CI 執行的 `message-authority-db-wsl.sh`。WP-725–733 接成一條鏈驗證：fmt、clippy、受影響 28 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試、Stage 4 lanes、node 腳本測試、離線 CI、本機 PostgreSQL 上的資料庫測試（新的 runner 以一個共用 schema 執行）與 repository conformance，以及本機的 PostgreSQL protocol integration。接鏈抓到 WP-728 與 WP-730 對元件 no-store 撤回的交會，以及漏加排名欄位的 Carbon 路由與漏加政策欄位的資料庫測試，修正併入對應的 WP；WP-728 的提交訊息補上 C5-12 與 C5-19 | 見 `git log --grep '\[WP-734\]'` |
| WP-735 | 完成：叢集測試的 ACK probe 改為檢查第 14 版的確切訊息契約與目標連線，離線的單元測試同步 | 見 `git log --grep '\[WP-735\]'` |
| WP-736 | 完成：唯讀審計 roster／presence 上下文，C6 的 22 項發現、封包與需要使用者決定的選項（報告不入庫） | 無（報告不入庫） |
| WP-737 | 完成：唯讀審計隱私與封鎖（XEP-0016、XEP-0191），C7 的 19 項發現、封包與需要使用者決定的選項（報告不入庫） | 無（報告不入庫） |
| WP-738 | 完成：名冊與 presence 處理的大檔只移動地拆成葉模組 | 見 `git log --grep '\[WP-738\]'` |
| WP-739 | 完成：隱私、封鎖與 fanout 處理的大檔只移動地拆成葉模組 | 見 `git log --grep '\[WP-739\]'` |
| WP-740 | 完成：共用的名冊行動者、確切 presence 路由、名冊版本、訂閱動作與事件來源，以及隱私清單名稱與比對器的型別 | 見 `git log --grep '\[WP-740\]'` |
| WP-741 | 完成：叢集確切控制契約第 15 版（種類、帳號、generation、預期連線、名冊版本、封鎖修訂、遠端對端、來源行動者） | 見 `git log --grep '\[WP-741\]'` |
| WP-742 | 完成：唯讀的通訊政策讀取，一個陳述式判斷帳號 fence、雙向封鎖與隱私 | 見 `git log --grep '\[WP-742\]'` |
| WP-743 | 完成：訂閱轉移型別化，聯邦回覆在名冊交易內進 outbox，移除停用的聯絡人時結算兩個方向（C6-11、13、15、20） | 見 `git log --grep '\[WP-743\]'` |
| WP-744 | 完成：名冊推送依每資源游標排序並修補缺口，叢集以 v15 送到確切收件者（C6-01、02） | 見 `git log --grep '\[WP-744\]'` |
| WP-745 | 完成：本地 available 在讀取完成後原子提交，重播帶權威頭像 hash，CSI 依連線比較（C6-16、17、18） | 見 `git log --grep '\[WP-745\]'` |
| WP-746 | 完成：服務通知的 claim 綁定行動者，轉交前以資料庫時鐘 admission 並重驗確切路由（C6-19） | 見 `git log --grep '\[WP-746\]'` |
| WP-747 | 完成：MIX 偏好寫入先依 UUID 順序鎖 PAM 帳號，推送由提交的 delta 渲染（C6-22） | 見 `git log --grep '\[WP-747\]'` |
| WP-748 | 完成：名冊與政策推送、服務通知、caps 與叢集控制的 ID 與時鐘改由注入的來源產生（C6-21、C7-14） | 見 `git log --grep '\[WP-748\]'` |
| WP-749 | 完成：封鎖清單修訂 journal，推送依修訂排序並以 reconciliation 修復（C7-04，migration 0165） | 見 `git log --grep '\[WP-749\]'` |
| WP-750 | 完成：隱私命令 fence 行動者，GET 一個陳述式，預設清單的拓撲涵蓋所有節點的 live 租約（C7-05、06、08、13） | 見 `git log --grep '\[WP-750\]'` |
| WP-751 | 完成：active 隱私選擇只由容量維護續約，選擇與拒絕 fence 行動者與 SM，過期的選擇由 reaper 刪除（C7-03、07、15） | 見 `git log --grep '\[WP-751\]'` |
| WP-752 | 完成：本地廣播、probe 與重播由唯讀快照決定，叢集以 v15 確切控制送出（C6-03、04、05、12，C7-09、10） | 見 `git log --grep '\[WP-752\]'` |
| WP-753 | 完成：full-JID IQ、caps 回答與 stanza 的資源可見性以一個快照決定，遠端資源由擁有節點決定（C6-06，C7-10、17） | 見 `git log --grep '\[WP-753\]'` |
| WP-754 | 完成：聯邦 presence、probe 與訂閱後續經擷取的擁有節點投遞，S2S 寄件網域必須等於已驗證對端（C6-12，C7-09） | 見 `git log --grep '\[WP-754\]'` |
| WP-755 | 完成：待處理訂閱的重播依資源政策 gate 並去重，重試在名冊列鎖下確認請求仍有效（C6-08、09、10） | 見 `git log --grep '\[WP-755\]'` |
| WP-756 | 完成：終止與 directed unavailable 擷取受眾，已知的拒絕重試一次，叢集以 v15 確切收件者送出（C6-07、14，C7-03、07） | 見 `git log --grep '\[WP-756\]'` |
| WP-757 | 完成：封鎖 presence 由提交的實際 delta 推導，domain/resource 嚴格比對，叢集以 v15 切片送出（C7-01、02、16、18） | 見 `git log --grep '\[WP-757\]'` |
| WP-758 | 完成：MUC 與 MIX 共用一個唯讀的房間投遞政策（C7-03、11、17） | 見 `git log --grep '\[WP-758\]'` |
| WP-759 | 完成：PubSub 與 PEP 通知依確切路由的封鎖與隱私 admission，預設清單只作後備，重播不刷新租約（C7-03、12、16、19） | 見 `git log --grep '\[WP-759\]'` |
| WP-760 | 完成：記錄 S51 的階段與盤點（5.47）、目標架構第 4、5 節、執行計劃的 C6／C7 列、已知問題的 `ARCH-ROSTER-EXACT-AUTHORITY`、叢集、架構與運維文件的第 15 版確切控制契約、程式職責表的容量租約 reaper、CHANGELOG 與路線圖的狀態；新增 CI 執行的 `roster-presence-db-wsl.sh`，stateful 資料庫 lane 的接續與取消夾具涵蓋 7 個套件。WP-743–759 接成一條鏈驗證：fmt、clippy、受影響 34 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試、Stage 4 lanes、node 腳本測試、離線 CI、本機 PostgreSQL 上的資料庫測試（新的 runner 以一個共用 schema 執行）與 repository conformance，以及本機的 PostgreSQL protocol integration。接鏈抓到重複的 `communication_policy` 模組與衝突的 `CommunicationPolicyReader` impl、WP-743 與 WP-754 對聯邦訂閱後續的重疊（保留 WP-743 的交易內回覆，路由與後續改由 WP-754 的擁有節點負責）、WP-745 與 WP-754 的頭像渲染位置、WP-749 漏改的 migration ledger 測試與自建 schema 的封鎖測試、WP-744 的 `owner_authority` 讓 journal 讀取的相等斷言失敗、落在游標之後的 GET 改回完整名冊而 integration 腳本仍期待 delta、MUC 加入事件至少一次送達而 WP-758 每次投遞讀取政策讓重送晚於下一個 IQ 結果，以及 WP-752 測試的 clippy 錯誤，修正併入對應的 WP | 見 `git log --grep '\[WP-760\]'` |
| WP-761 | 完成：唯讀審計認證與工作階段權威（SASL、SASL2／FAST、Bind2、passkey、REST 登入），C8 的 20 項發現、封包與需要使用者決定的選項（報告不入庫） | 無（報告不入庫） |
| WP-762 | 完成：唯讀審計帳號生命週期（註冊、邀請、改密、停用、刪除、OMEMO 恢復），C9 的 21 項發現、封包與需要使用者決定的選項（報告不入庫） | 無（報告不入庫） |
| WP-763 | 完成：修正 S51 推送後的 CI 失敗：終止 presence 只擷取最終受眾讀取會採用的本地路由 | 見 `git log --grep '\[WP-763\]'` |
| WP-765 | 完成：帳號生命週期與註冊的大檔只移動地拆成葉模組 | 見 `git log --grep '\[WP-765\]'` |
| WP-766 | 完成：認證與 OMEMO 恢復的大檔只移動地拆成葉模組 | 見 `git log --grep '\[WP-766\]'` |
| WP-767 | 完成：開始刪除後不能重新啟用，自助刪除保留最後一位管理員，migrator 的緊急提升（C9-02、08，migration 0166） | 見 `git log --grep '\[WP-767\]'` |
| WP-768 | 完成：鎖定待設定的 MUC 房間只對建立它的確切帳號可見（C9-20） | 見 `git log --grep '\[WP-768\]'` |
| WP-769 | 完成：帳號權威閘鎖是所有帳號權限命令的第一把鎖（C9-05） | 見 `git log --grep '\[WP-769\]'` |
| WP-770 | 完成：改密碼的 teardown 只撤銷提交世代以下的工作階段（C9-01） | 見 `git log --grep '\[WP-770\]'` |
| WP-771 | 完成：本地 MIX 角色綁定確切帳號，失去 owner 的頻道凍結待指派（C9-03，migration 0167） | 見 `git log --grep '\[WP-771\]'` |
| WP-772 | 完成：本地 PEP 訂閱綁定確切帳號（C9-06，migration 0168） | 見 `git log --grep '\[WP-772\]'` |
| WP-773 | 完成：註冊邀請屬於部署，以文件與測試固定（C9-21） | 見 `git log --grep '\[WP-773\]'` |
| WP-774 | 完成：並行啟動的節點觀察到已提交的 bootstrap 管理員（C9-19） | 見 `git log --grep '\[WP-774\]'` |
| WP-775 | 完成：公開註冊計入獨立的 admission ledger，邀請在列鎖後判斷到期（C9-10、11，migration 0169） | 見 `git log --grep '\[WP-775\]'` |
| WP-776 | 完成：註冊提交以交易內讀到的設定判斷（C9-09） | 見 `git log --grep '\[WP-776\]'` |
| WP-777 | 完成：可自行解除的註冊拒絕讓出冪等租約並保留 PoW 標記（C9-12） | 見 `git log --grep '\[WP-777\]'` |
| WP-778 | 完成：OMEMO 恢復的輪詢與期限以一次資料庫時間判斷（C9-13、14） | 見 `git log --grep '\[WP-778\]'` |
| WP-779 | 完成：OMEMO consume 的重播是歷史收據，以型別、文件與測試固定（C9-15） | 見 `git log --grep '\[WP-779\]'` |
| WP-780 | 完成：例行改密與停用保留 passkey 與 OMEMO 轉移，另設入侵撤銷端點（C9-16，migration 0170） | 見 `git log --grep '\[WP-780\]'` |
| WP-781 | 完成：帳號刪除只在持有目前請求租約時完成（C9-07） | 見 `git log --grep '\[WP-781\]'` |
| WP-782 | 完成：刪除的遠端取消在刪除交易內寫入 S2S outbox（C9-04） | 見 `git log --grep '\[WP-782\]'` |
| WP-783 | 完成：刪除的本地扇出送到擷取的確切帳號，先取消再推送名冊（C9-04） | 見 `git log --grep '\[WP-783\]'` |
| WP-784 | 完成：管理員刪除也送出本地扇出（C9-04） | 見 `git log --grep '\[WP-784\]'` |
| WP-785 | 完成：登入 epoch 發佈先鎖帳號，只安裝比持久值新的 epoch（C8-01、04） | 見 `git log --grep '\[WP-785\]'` |
| WP-786 | 完成：沒有裝置 stage 的延續在發佈時重驗帳號世代（C8-02） | 見 `git log --grep '\[WP-786\]'` |
| WP-787 | 完成：FAST 的寫入者共用一個鎖順序，終結不升級帳號鎖（C8-03） | 見 `git log --grep '\[WP-787\]'` |
| WP-788 | 完成：串流身分在驗證密碼前比對，每個 SASL 結果型別化為嘗試處置（C8-05、18） | 見 `git log --grep '\[WP-788\]'` |
| WP-789 | 完成：授權掃描以一個快照讀帳號狀態與裝置 epoch（C8-12） | 見 `git log --grep '\[WP-789\]'` |
| WP-790 | 完成：FAST 成功回覆遺失時保留的效果，以文件與測試固定（C8-08） | 見 `git log --grep '\[WP-790\]'` |
| WP-791 | 完成：Bind2 的 MAM 中繼資料在綁定提交後讀取（C8-13） | 見 `git log --grep '\[WP-791\]'` |
| WP-792 | 完成：passkey 的密碼步驟只驗證、不升級 SCRAM（C8-19） | 見 `git log --grep '\[WP-792\]'` |
| WP-793 | 完成：REST 登入的重播不再驗證密碼（C8-06） | 見 `git log --grep '\[WP-793\]'` |
| WP-794 | 完成：SCRAM 升級在帳號鎖下對已提交的 verifier 重算（C8-09） | 見 `git log --grep '\[WP-794\]'` |
| WP-795 | 完成：passkey 挑戰只依目前的憑證快照發出（C8-07） | 見 `git log --grep '\[WP-795\]'` |
| WP-796 | 完成：FAST 優先宣告 exporter，記錄 EXTERNAL 與其他信任決定（C8-10、11、14、15） | 見 `git log --grep '\[WP-796\]'` |
| WP-797 | 完成：abuse 的需求改名為推進命令（C8-20） | 見 `git log --grep '\[WP-797\]'` |
| WP-798 | 完成：核心憑證素材由注入的 `CredentialEntropy` 取值（C8-17） | 見 `git log --grep '\[WP-798\]'` |
| WP-799 | 完成：帳號生命週期的識別碼由注入的 `LifecycleEntropy` 取值（C9-17） | 見 `git log --grep '\[WP-799\]'` |
| WP-800 | 完成：passkey ceremony 與 bearer digest 在 port 上型別化（C8-16） | 見 `git log --grep '\[WP-800\]'` |
| WP-801 | 完成：teardown cutoff 與刪除的容量忙碌結果型別化（C9-18） | 見 `git log --grep '\[WP-801\]'` |
| WP-802 | 完成：FAST 機制與已驗證 token 的槽型別化（C8-16） | 見 `git log --grep '\[WP-802\]'` |
| WP-803 | 完成：FAST token、API session 與 epoch stage 的識別碼由注入的 `IssuanceEntropy` 取值（C8-17） | 見 `git log --grep '\[WP-803\]'` |
| WP-804 | 完成：記錄 S52 的階段與盤點（5.48）、目標架構第 4、5 節、執行計劃的 C8／C9 列、已知問題的 `ARCH-AUTH-ACCOUNT-AUTHORITY` 與路線圖的狀態。WP-765–798 分批驗證後推送，最後一批 WP-799–803 接成一條鏈驗證：fmt、clippy、受影響 14 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試、Stage 4 lanes、node 腳本測試、離線 CI、本機 PostgreSQL 上認證、SM、帳號管理、repository conformance、operations API、roster 與 upload 的資料庫測試，以及本機的 PostgreSQL protocol integration。接鏈抓到 WP-799 資料庫測試的 clippy 錯誤（`double_ended_iterator_last`），以及 WP-801 讓架構邊界檢查失敗的兩處：teardown 的順序檢查仍鎖著改名前的 `committed_generation`，刪除恢復的 busy 分支多了一次 `failed()` 計數（改與錯誤分支共用一個處理），修正併入對應的 WP | 見 `git log --grep '\[WP-804\]'` |
| WP-805 | 完成：直接延續的 tracing 擷取測試先安裝全域 no-op subscriber，callsite 快取不再吃掉擷取的警告 | 見 `git log --grep '\[WP-805\]'` |
| WP-806 | 完成：唯讀審計工作階段生命週期（C10 的 15 項，報告不入庫） | 見 `git log --grep '\[WP-806\]'` |
| WP-807 | 完成：唯讀審計用戶端傳輸（C11 的 10 項，報告不入庫） | 見 `git log --grep '\[WP-807\]'` |
| WP-808 | 完成：房間投遞政策的 SM 擁有者改為純量子查詢，計畫成本低於 `jit_above_cost`，聯邦壓力測試恢復 | 見 `git log --grep '\[WP-808\]'` |
| WP-809 | 完成：只移動地拆分 `protocol/sm/resume.rs`（`claim_wait.rs`、`muc_replay.rs`） | 見 `git log --grep '\[WP-809\]'` |
| WP-810 | 完成：resume 在 MUC 還原與重播後綴之後的失敗都回滾到暫停狀態（C10-02） | 見 `git log --grep '\[WP-810\]'` |
| WP-811 | 完成：暫停清理逾時或失敗時記為 `SuspensionDisposition::Pending`，租約與 presence 留給重試（C10-01） | 見 `git log --grep '\[WP-811\]'` |
| WP-812 | 完成：暫停時把 CSI 延遲佇列倒入 SM 未確認 FIFO（C10-03，使用者決定） | 見 `git log --grep '\[WP-812\]'` |
| WP-813 | 完成：SM 建立先取認證世代鎖（C10-04）；唯讀的 `northstar_session_check_live_binding`（C10-06，使用者決定，migration 0171） | 見 `git log --grep '\[WP-813\]'` |
| WP-814 | 完成：只移動地把 `northstar-c2s/src/lib.rs` 拆成 `native.rs` 與 `websocket.rs` | 見 `git log --grep '\[WP-814\]'` |
| WP-815 | 完成：accept 錯誤分類與退避（C11-01）、TCP 寫入前的撤銷與關機檢查（C11-10）、STARTTLS 在升級時讀憑證快照（C11-09） | 見 `git log --grep '\[WP-815\]'` |
| WP-816 | 完成：`StreamErrorCondition` 列出 RFC 6120 的 25 個條件（C11-07） | 見 `git log --grep '\[WP-816\]'` |
| WP-817 | 完成：`BoshCondition` 與 `ResponseEnd` 型別化 BOSH 的終止（C11-07） | 見 `git log --grep '\[WP-817\]'` |
| WP-818 | 完成：傳輸共用 Tokio 時鐘與注入的 `TransportEntropy`（C11-06） | 見 `git log --grep '\[WP-818\]'` |
| WP-819 | 完成：移除 SM 建立與綁定終結沒人讀的參數（C10-09） | 見 `git log --grep '\[WP-819\]'` |
| WP-820 | 完成：SM IP 政策解析一次（C10-07）、撤銷 drain 越過單一失敗（C10-12）、路由續約連續三次失敗才結束（C10-10） | 見 `git log --grep '\[WP-820\]'` |
| WP-821 | 完成：BOSH 使用 WebSocket 的來源白名單（C11-03，使用者決定） | 見 `git log --grep '\[WP-821\]'` |
| WP-822 | 完成：每 IP admission 以 IPv4 位址或 IPv6 網段計數（C11-04，使用者決定） | 見 `git log --grep '\[WP-822\]'` |
| WP-823 | 完成：`sm-db-wsl.sh` 的 store 與 service 兩組各用新建的隔離 schema | 見 `git log --grep '\[WP-823\]'` |
| WP-824 | 完成：Cargo.lock 的 pin-project-lite 升到 0.2.19（使用者批准） | 見 `git log --grep '\[WP-824\]'` |
| WP-825 | 完成：`TerminationReason` 與依原因送出的 stream error（C11-02，使用者決定） | 見 `git log --grep '\[WP-825\]'` |
| WP-826 | 完成：注入的 `SessionEntropy` 與 SM 期限的 Tokio 時鐘（C10-05）；快照估算失敗時重設 SM 狀態（C10-13） | 見 `git log --grep '\[WP-826\]'` |
| WP-827 | 完成：移除沒有生產呼叫者的 `allows_unavailable` 與它的三個 port（C10-11） | 見 `git log --grep '\[WP-827\]'` |
| WP-828 | 完成：`TransportLimits` 讓 TLS 握手、認證前與認證後的閒置期限可設定（C11-08） | 見 `git log --grep '\[WP-828\]'` |
| WP-829 | 完成：SM 擁有者狀態、teardown 範圍、訂閱狀態與 live-session 結果型別化（C10-08） | 見 `git log --grep '\[WP-829\]'` |
| WP-830 | 完成：`AccountAddress` 與 `ClusterNodeId` 在 session port 上取代字串（C10-08） | 見 `git log --grep '\[WP-830\]'` |
| WP-831 | 完成：checkpoint 逾時送出回覆並以 `connection-timeout` 關閉、保留可恢復性（C11-05） | 見 `git log --grep '\[WP-831\]'` |
| WP-832 | 完成：`AuthGeneration` 在 session port 上取代裸 i64（C10-14） | 見 `git log --grep '\[WP-832\]'` |
| WP-833 | 完成：記錄 S53 的階段與盤點（5.49）、目標架構第 4、5 節、執行計劃的 C10／C11 列、已知問題的 `ARCH-SESSION-TRANSPORT-AUTHORITY` 與路線圖的狀態。WP-805–815 先完成並驗證；WP-816–828 接成一條鏈，以兩次完整驗證通過後推送（CI 綠燈）；最後一批 WP-829–832 接成一條鏈驗證：fmt、clippy、受影響 15 個 crate 的單獨建置與測試、workspace 測試（4,290 個）與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、node 腳本測試、離線 CI、本機 PostgreSQL 上 10 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試。接鏈抓到 WP-826 讓對外 XML 門禁的行號錨點失效、WP-825 的 durable SM fence 讀作 `policy-violation`（XEP-0077 刪帳的兄弟串流改為 `not-authorized`）、WP-830 在 workflows 的 `&server_domain` 編譯錯誤、WP-832 的測試替身與執行邊界門禁的轉送字串，以及 WP-832 漏更新的 `fuzz/Cargo.lock`（離線 CI 不跑 fuzz 的 `--locked` 檢查），修正併入對應的 WP | 見 `git log --grep '\[WP-833\]'` |
| WP-834 | 完成：outbox 的過期只刪除沒有 live 租約的列，前一列在未過期或被租用時阻擋後繼（C12-02、C12-03） | 見 `git log --grep '\[WP-834\]'` |
| WP-835 | 完成：S2S SM 先套用遲到的有效確認，失去 fence 的確認不再中止整批（C13-03） | 見 `git log --grep '\[WP-835\]'` |
| WP-836 | 完成：所有 S2S 回覆共用一個守衛，不以錯誤回覆錯誤 stanza（C13-02） | 見 `git log --grep '\[WP-836\]'` |
| WP-837 | 完成：dialback 驗證連線寫出結束標籤並關閉 TLS（C13-05） | 見 `git log --grep '\[WP-837\]'` |
| WP-838 | 完成：`StanzaErrorType` 與 `StanzaErrorCondition` 取代聯邦 builder 的字串（C13-04） | 見 `git log --grep '\[WP-838\]'` |
| WP-839 | 完成：型別化的 admission 結果與明確的 stanza 識別（C12-01、C12-06） | 見 `git log --grep '\[WP-839\]'` |
| WP-840 | 完成：放棄的 stanza 經本地 router 退回給使用者與元件（C12-04） | 見 `git log --grep '\[WP-840\]'` |
| WP-841 | 完成：outbox 由受監督的 `federation outbox` 服務任務排空（C12-05） | 見 `git log --grep '\[WP-841\]'` |
| WP-842 | 完成：未協商 bidi 的 S2S 回覆經 outbox 由出站串流送出（C13-01） | 見 `git log --grep '\[WP-842\]'` |
| WP-843 | 完成：outbox 處置、託管網域與 S2S 網域比較只定義一次（C12-07） | 見 `git log --grep '\[WP-843\]'` |
| WP-844 | 完成：只移動地把 host-meta 的 HTTP framing 移到 S2S edge 的 `dns/https.rs`（C12-07） | 見 `git log --grep '\[WP-844\]'` |
| WP-845 | 完成：host-meta 快取由節點擁有（C12-07） | 見 `git log --grep '\[WP-845\]'` |
| WP-846 | 完成：runtime 連線池的工作階段關閉 PostgreSQL JIT | 見 `git log --grep '\[WP-846\]'` |
| WP-847 | 完成：S2S 與元件 listener 經 `accept_or_back_off` 分類 accept 錯誤 | 見 `git log --grep '\[WP-847\]'` |
| WP-848 | 完成：記錄 S54 的階段與盤點（5.50）、目標架構第 4、5 節、執行計劃的 C12／C13 列、已知問題的 `ARCH-FEDERATION-AUTHORITY` 與路線圖的狀態。WP-834–847 接成一條鏈驗證：fmt、clippy、受影響 18 個 crate 的單獨建置與測試、workspace 測試（4,305 個）與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 10 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試。接鏈抓到 WP-839 讓架構門禁的 MIX admission 呼叫式失效、WP-841 的服務任務清單與 runtime 實驗目錄、WP-843 的兩個匯入（未使用的 `prepare_domainpart` 與只在測試匯入的 `hosted_s2s_domain`），以及 WP-840 在 `tokio::select!` 內的兩個多餘借用（rustfmt 不格式化巨集內容，只有 clippy 抓到），修正併入對應的 WP；聯邦壓力測試另抓到 fixture 的 S2S 串流管理檢查仍在未協商 bidi 的串流上等回覆，fixture 改為確認該串流沒有 stanza 回來、等回覆經 outbox 送出，再在 bidi 串流上檢查計數、範圍與 Jingle 注入，併入 WP-842 | 見 `git log --grep '\[WP-848\]'` |
| WP-849 | 完成：migration 0172 讓預留與 claim 拒絕停用的擁有者，預留的爭用以 `55P03` 回報，預留結果型別化（C14-01、C14-02） | 見 `git log --grep '\[WP-849\]'` |
| WP-850 | 完成：收到本體後的 stage 記錄與 claim 釋放對 `55P03` 有界重試（C14-03） | 見 `git log --grep '\[WP-850\]'` |
| WP-851 | 完成：續約放棄時釋放 claim、讀本體前檢查後端、下載回應改為 `private`（C14-04、C14-05、C14-07） | 見 `git log --grep '\[WP-851\]'` |
| WP-852 | 完成：S3 沒有記錄版本的 attempt 以 HEAD 解析當前版本後精確刪除，清理 worker 對這種 tombstone 走 attempt 清理（C15-01） | 見 `git log --grep '\[WP-852\]'` |
| WP-853 | 完成：C14-06、C15-02、C15-03 寫入上傳儲存文件；記錄 S55 的階段與盤點（5.51）、目標架構第 4、5 節、執行計劃的 C14／C15 列、已知問題的 `ARCH-UPLOAD-WRITE-AUTHORITY` 與 `PROVIDER-S3`、CHANGELOG 與路線圖的狀態。WP-849–852 接成一條鏈驗證：fmt、clippy、受影響 8 個 crate 的單獨建置與測試、workspace 測試（4,308 個）與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 7 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試。接鏈抓到 WP-849 漏改 `role_attestation/tests.rs` 寫死的 ledger 版本（9.3 已記載的教訓）與 upload-xmpp 新增 tokio dev 依賴後的生成依賴圖，修正併入 WP-849 | 見 `git log --grep '\[WP-853\]'` |
| WP-854 | 完成：推送後 CI 的版本化 S3 儲存遷移工作（`scripts/test-storage-migration-wsl.sh`）以 MinIO 執行 ignored 的 `minio_exact_version_cleanup_preserves_newer_version_without_marker`，其中仍斷言沒有版本的 `abort` 會失敗，與 WP-852 的 HEAD 解析清理矛盾。改為斷言沒有版本的 `abort` 只精確刪除當前版本、不產生刪除標記，key 不存在時回報沒有移除。教訓：改 S3 語義時要搜尋只在 CI 以 MinIO 執行的 ignored 測試，本機沒有 MinIO 映像 | 見 `git log --grep '\[WP-854\]'` |
| WP-855 | 完成：反濫用狀態被持有在 HTTP 回 503 `service_unavailable`、在 XMPP 註冊與帳號操作回 `wait/resource-constraint`，記為警告（C16-01） | 見 `git log --grep '\[WP-855\]'` |
| WP-856 | 完成：首次使用的 actor 狀態列與挑戰發放視窗在插入與鎖定之間被清理刪除時重新建立並鎖定（C16-02） | 見 `git log --grep '\[WP-856\]'` |
| WP-857 | 完成：審核清除先 `FOR UPDATE SKIP LOCKED` 鎖定候選，再以第二個語句重新檢查資格並刪除；審核時間取 `clock_timestamp()`（C17-02、C17-04） | 見 `git log --grep '\[WP-857\]'` |
| WP-858 | 完成：首次登入的歡迎訊息以 `ON CONFLICT DO NOTHING` 認領一次，同帳號的並發首次登入不再失敗；MOTD 清理 `SKIP LOCKED`（C17-03） | 見 `git log --grep '\[WP-858\]'` |
| WP-859 | 完成：舉報、申訴、管理命令與保留政策的 `Idempotency-Key` 先在短交易提交 5 秒的保留，業務交易以 lease token 續約，被接手或記錄被他人持有時回進行中，不等待；沒有提交回應時釋放保留，不留冪等記錄（C17-01） | 見 `git log --grep '\[WP-859\]'` |
| WP-860 | 完成：C16-03、C16-04、C17-05 寫入反濫用與審核文件；記錄 S56 的階段與盤點（5.52）、目標架構第 4、5 節、執行計劃的 C16／C17 列、已知問題的 `ARCH-ABUSE-OPERATIONS-AUTHORITY`、CHANGELOG 與路線圖的狀態。WP-855–859 接成一條鏈驗證：fmt、clippy、受影響 8 個 crate 的單獨建置與測試、workspace 測試（4,311 個）與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 13 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試。接鏈的資料庫 runner 抓到兩類問題：`registration_commits_one_reservation_before_guard_and_rejects_before_password_preparation` 斷言重試等待被持有的記錄（現在立即回進行中），改寫斷言、名稱不變，並把被持有記錄的回應由忙碌改為進行中，與文件一致；`command_port_rolls_back_without_response_and_reauthorizes_replays` 與 `governance_ports_replay_before_cursor_validation_and_bound_exports_before_commit` 斷言失敗的請求不留冪等記錄與稽核，而兩階段後失敗的請求留下保留記錄，以同一個 key 修正後的重試會收到指紋衝突，因此改為沒有提交回應就以 lease token 釋放保留，兩個測試不變。修正併入 WP-859，之後整條鏈重跑通過 | 見 `git log --grep '\[WP-860\]'` |
| WP-861 | 完成：`northstar-operations-postgres` 的 `api_control.rs` 只移動地拆成 `acquire.rs`、`lease.rs`、`codec.rs`，父模組以原路徑轉出公開項目 | 見 `git log --grep '\[WP-861\]'` |
| WP-862 | 完成：帳號刪除的收尾租約由 `northstar-workflows` 移到 `northstar-auth-postgres`，不留相容轉出 | 見 `git log --grep '\[WP-862\]'` |
| WP-863 | 完成：兩階段冪等保留由 `northstar-workflows` 移到 `northstar-operations-postgres`，與冪等儲存同處 | 見 `git log --grep '\[WP-863\]'` |
| WP-864 | 完成：保留租約常數的註解改為只在程序停止或釋放失敗時有作用，連到 `settle` | 見 `git log --grep '\[WP-864\]'` |
| WP-865 | 完成：serde_json 升到 1.0.157，修補 RUSTSEC-2026-0649、0650，兩個 lockfile 對齊 | 見 `git log --grep '\[WP-865\]'` |
| WP-866 | 完成：記錄 S57 的盤點、量測與維持一個 crate 的決定（5.53）、目標架構第 4.5 節與第 5 節、執行計劃與路線圖的狀態。WP-861–865 接成一條鏈驗證：fmt、clippy、受影響 7 個 crate 的單獨建置與測試、workspace 測試（4,311 個）與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 11 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試 | 見 `git log --grep '\[WP-866\]'` |
| WP-867 | 完成：叢集 listener runtime 在受監督前只組一次，Redis pub/sub worker 不再捕獲 `ServerNode` | 見 `git log --grep '\[WP-867\]'` |
| WP-868 | 完成：刪除 roster 上下文沒有生產呼叫者的 port 方法與只服務它們的 helper | 見 `git log --grep '\[WP-868\]'` |
| WP-869 | 完成：刪除 room、message、upload 與 pubsub 沒有生產呼叫者的 port 方法與 MIX 的 cutoff 過期路徑 | 見 `git log --grep '\[WP-869\]'` |
| WP-870 | 完成：刪除 s2s、stream、SM 復原與聯邦名冊授權沒有生產呼叫者的 port 方法與服務 | 見 `git log --grep '\[WP-870\]'` |
| WP-871 | 完成：port 方法門禁與自測，接入 CI、release preflight 與發行清單；架構門禁禁止 worker 組合 clone 節點 | 見 `git log --grep '\[WP-871\]'` |
| WP-872 | 完成：記錄 S58 的盤點（5.54），關閉 `ARCH-SVC`，更新目標架構、執行計劃與路線圖的狀態。WP-867–871 接成一條鏈驗證：fmt、clippy、受影響 21 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、port 方法門禁、node 腳本測試、離線 CI、本機 PostgreSQL 上 17 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試 | 見 `git log --grep '\[WP-872\]'` |
| WP-873 | 完成：FAST token 的寫入與加鎖讀取改經 migration 0173 的 6 個 capability，runtime 失去 `fast_tokens` 的全部權限 | 見 `git log --grep '\[WP-873\]'` |
| WP-874 | 完成：runtime 寫入門禁，生產 SQL 不得寫入 runtime 在 manifest 中沒有該權限的關聯 | 見 `git log --grep '\[WP-874\]'` |
| WP-875 | 完成：REST API session 的寫入與加鎖讀取改經 migration 0174 的 5 個 capability，runtime 只保留 `api_sessions` 的 `SELECT` | 見 `git log --grep '\[WP-875\]'` |
| WP-876 | 完成：記錄 S59 的盤點（5.55）、`ARCH-DB-ROLE` 的進度，更新目標架構、執行計劃與路線圖的狀態。WP-873–875 接成一條鏈驗證：fmt、clippy、受影響 5 個 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 38 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試；角色邊界 CI 只在 CI 執行 | 見 `git log --grep '\[WP-876\]'` |
| WP-877 | 完成：XEP-0388 登入 epoch 的暫存、發布與清理改經 migration 0175 的 3 個 capability，runtime 只保留 `user_agent_login_epochs` 的 `SELECT` | 見 `git log --grep '\[WP-877\]'` |
| WP-878 | 完成：帳號刪除收尾的租約改經 migration 0176 的 5 個 capability，重試延遲由資料庫推導，runtime 只保留 `account_deletion_requests` 的 `SELECT` | 見 `git log --grep '\[WP-878\]'` |
| WP-879 | 完成：邀請的建立、撤銷與 replay 持有改經 migration 0177 的 3 個 capability，runtime 只保留 `invitation_tokens` 的 `SELECT` | 見 `git log --grep '\[WP-879\]'` |
| WP-880 | 完成：記錄 S60 的盤點（5.56）、`ARCH-DB-ROLE` 的進度，更新目標架構、執行計劃與路線圖的狀態。WP-877–879 接成一條鏈驗證：fmt、clippy、受影響 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 38 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試；角色邊界 CI 只在 CI 執行 | 見 `git log --grep '\[WP-880\]'` |
| WP-881 | 完成：OMEMO 復原的準備、封存、消費、撤銷與清理改經 migration 0178 的 5 個 capability，runtime 對三張復原表只保留 `SELECT` | 見 `git log --grep '\[WP-881\]'` |
| WP-882 | 完成：記錄 S61 的盤點（5.57）、`ARCH-DB-ROLE` 的進度，更新目標架構、執行計劃與路線圖的狀態。WP-881 驗證：fmt、clippy、受影響 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 38 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試；角色邊界 CI 只在 CI 執行 | 見 `git log --grep '\[WP-882\]'` |
| WP-883 | 完成：XEP-0357 推播註冊與結算改經 migration 0179 的 7 個 capability，runtime 對 `push_subscriptions`、`push_delivery_attempts` 只保留 `SELECT`、對 `push_enable_rate_limits` 沒有權限 | 見 `git log --grep '\[WP-883\]'` |
| WP-884 | 完成：XEP-0313 偏好的取代改經 migration 0180 的 capability，runtime 對兩張偏好表只保留 `SELECT`，修正偏好變更在 reconciled grants 下以 42501 失敗的錯誤 | 見 `git log --grep '\[WP-884\]'` |
| WP-885 | 完成：行鎖門禁解析格式字串常數與 `concat!`，無法歸屬或指向未知關聯的鎖一律失敗；自我測試改用合成 manifest | 見 `git log --grep '\[WP-885\]'` |
| WP-886 | 完成：記錄 S62 的盤點（5.58）、`ARCH-DB-ROLE` 的進度，更新目標架構、執行計劃與路線圖的狀態。WP-883–885 驗證：fmt、clippy、受影響 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上 38 個資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試；角色邊界 CI 只在 CI 執行 | 見 `git log --grep '\[WP-886\]'` |
| WP-887 | 完成：XEP-0160 離線重播租約改經 migration 0181 的 3 個 capability，runtime 失去 `offline_replay_leases` 的全部權限 | 見 `git log --grep '\[WP-887\]'` |
| WP-888 | 完成：XEP-0198 恢復佇列的暫停追加與整段取代改經 migration 0182 的 2 個 capability，runtime 對 `sm_resume_stanzas` 只保留 `SELECT` | 見 `git log --grep '\[WP-888\]'` |
| WP-889 | 完成：BOSH 回應圍欄的綁定、續期、確認、釋放與過期改經 migration 0183 的 6 個 capability，runtime 對 `bosh_delivery_fences` 只保留 `SELECT` | 見 `git log --grep '\[WP-889\]'` |
| WP-890 | 完成：記錄 S63 的盤點（5.59）、`ARCH-DB-ROLE` 的進度，更新目標架構、執行計劃與路線圖的狀態。WP-887–889 驗證：fmt、clippy、受影響 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上的資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試；角色邊界 CI 只在 CI 執行 | 見 `git log --grep '\[WP-890\]'` |
| WP-891 | 完成：准入帳本的 5 個觸發器函式改為 migration 0184 的私有 definer，runtime 失去帳本寫入權後刪除離線訊息、封存訊息與聯邦 outbox 列仍能釋放或分離准入 | 見 `git log --grep '\[WP-891\]'` |
| WP-892 | 完成：離線訊息的身分准入、查詢與過期改經 migration 0185 的 3 個 capability，runtime 對 `offline_message_admissions` 只保留 `SELECT`、對容量表沒有權限 | 見 `git log --grep '\[WP-892\]'` |
| WP-893 | 完成：離線重播租約的續期改經 migration 0186 在同一時間點計算，修正 S63 CI 的租約多出一微秒 | 見 `git log --grep '\[WP-893\]'` |
| WP-894 | 完成：個人訊息的身分准入、舊證據升級、帳號刪除釋放與過期改經 migration 0187 的 4 個 capability，runtime 對 `personal_message_admissions` 只保留 `SELECT` | 見 `git log --grep '\[WP-894\]'` |
| WP-895 | 完成：歡迎訊息與每日訊息的遞送租約與完成改經 migration 0188 的 2 個 capability，runtime 對 `admin_service_message_deliveries` 只保留 `SELECT` | 見 `git log --grep '\[WP-895\]'` |
| WP-896 | 完成：記錄 S64 的盤點（5.60）、`ARCH-DB-ROLE` 的進度，更新目標架構、執行計劃與路線圖的狀態。WP-891–895 驗證：fmt、clippy、受影響 crate 的單獨建置與測試、workspace 測試與名稱比對、全部門禁與 Python 腳本測試等於基準、Stage 4 lanes、fuzz 的 `--locked` 檢查、node 腳本測試、離線 CI、本機 PostgreSQL 上的資料庫 runner、5 個 PostgreSQL protocol integration 腳本，以及聯邦與 MIX 聯邦壓力測試；角色邊界 CI 只在 CI 執行 | 見 `git log --grep '\[WP-896\]'` |
| WP-897 | 完成：個人撤回的重播證據改經 migration 0194 的 8 個 capability，runtime 對兩張撤回表只保留 `SELECT` | `eeafbfd` |
| WP-898 | 完成：MIX 遞送收件與 BOSH 回應圍欄改經 migration 0196 的 18 個 capability，runtime 對兩張表只保留 `SELECT` | `ec2f5ba` |
| WP-899 | 完成：離線佇列改經 migration 0197 的 19 個 capability，runtime 對 `offline_messages` 只保留 `SELECT` | `41e1625` |
| WP-900 | 完成：個人封存改經 migration 0198 的 12 個 capability，runtime 對 `message_archive` 只保留 `SELECT` | `8d329c2` |
| WP-901 | 完成：migration 0199 把 0114 的 3 個暫停 session 輔助函式改為私有 definer，runtime 失去 `EXECUTE` | `1e88f2e` |
| WP-902 | 完成：migration 0200 的 6 個整表鎖 capability，恢復 reconciled grants 下的 legal hold、匯出、撤回圍欄、清空與顯示變更 | `ac9c79d` |
| WP-903 | 完成：workload 的 `EXECUTE` 集合改從 canonical manifest 讀取，修正角色邊界 CI 的三個探測與維護就緒 fixture，登記新的資料庫測試 | `c281daf`、`6d7993c`、`55b9062`、`5e23652`、`6d91ab2` |
| WP-904 | 完成：記錄 S65 的盤點（5.61）與 S66 的盤點（5.62），更新路線圖的現況、已完成任務、待辦總表與 G 的狀態 | 見本提交 |
| WP-905 | 完成：資源配額與公平性的 14 項修正 | 見 5.62 |
| WP-906 | 完成：認證的 7 項修正 | 見 5.62 |
| WP-907 | 完成：協定正確性的 14 項修正，含 migration 0195 的 MUC 暱稱比較鍵 | 見 5.62 |
| WP-908 | 完成：migration 0189–0193 的索引與熱路徑修正 | 見 5.62 |
| WP-909 | 完成：XEP-0133 的優雅關閉與 worker 看門狗的搶佔補償 | 見 5.62 |
| WP-910 | 完成：刪除沒有生產呼叫者的程式與 Stage 4 工具 | 見 5.62 |
| WP-911 | 完成：CI 與測試門禁 | 見 5.62 |
| WP-912 | 完成：訊息能力收緊（migration 0201） | 見 5.63 |
| WP-913 | 完成：MUC 第一片（migration 0202） | 見 5.64 |
| WP-914 | 完成：叢集 MUC 第二片之一（migration 0203） | 見 5.65 |
| WP-915 | 完成：叢集 MUC 第二片之二（migration 0204） | 見 5.66 |
| WP-916 | 完成：0204 審查修正（migration 0205） | 見 5.66 |
| WP-917 | 完成：PubSub／PEP 第一片（migration 0206） | 見 5.67 |
| WP-918 | 完成：0206 審查修正（migration 0207） | 見 5.67 |
| WP-950 | 完成：反濫用第一片（migration 0208） | 見 5.68 |
| WP-951 | 完成：反濫用第二片（migration 0218） | 見 5.68 |
| WP-952 | 完成：反濫用第三片（migration 0222） | 見 5.68 |
| WP-953 | 完成：反濫用第四片（migration 0223） | 見 5.68 |
| WP-954 | 完成：反濫用第五片（migration 0224，`audit_log`） | 見 5.68 |
| WP-960 | 完成：保存政策與 legal hold 第一片（migration 0209） | 見 5.69 |
| WP-961 | 完成：治理匯出租約與顯示截止點，保存政策寫入序列化（migration 0210） | 見 5.69 |
| WP-930 | 完成：MIX 第一片（migration 0211） | 見 5.70 |
| WP-931 | 完成：MIX 第二片（migration 0214） | 見 5.71 |
| WP-962 | 完成：API 冪等紀錄與准入容量（migration 0213） | 見 5.69 |
| WP-963 | 完成：API 操作日誌、種類與目標（migration 0216） | 見 5.69 |
| WP-964 | 完成：管理執行設定（migration 0227） | 見 5.69 |
| WP-965 | 完成：叢集金鑰部署與節點實例（migration 0229） | 見 5.69 |
| WP-966 | 完成：部署容量的上限、分片、配置與帳號計數（migration 0232） | 見 5.69 |
| WP-919 | 完成：PubSub 核心第一片（migration 0215） | 見 5.72 |
| WP-932 | 完成：MIX 第三片（migration 0220） | 見 5.73 |
| WP-920 | 完成：PubSub 核心第二片（migration 0228） | 見 5.74 |
| WP-934 | 完成：MIX 第四片（migration 0230） | 見 5.75 |
| WP-935 | 完成：MIX 第四片之二（migration 0231） | 見 5.76 |
| WP-936 | 完成：MIX 第五片之一（migration 0233） | 見 5.77 |
| WP-937 | 完成：MIX 第五片之二（migration 0234） | 見 5.78 |
| WP-970 | 完成：XML 構造的審計範圍（`ARCH-XML`）：盤點、遷移、門禁擴大與專用序列化器測試 | 見 5.79 |
| WP-971 | 完成：管理員 actor 綁定第一片（migration 0236） | 見 5.80 |
| WP-972 | 完成：管理員 actor 綁定第二片（migration 0237） | 見 5.81 |
| WP-973 | 完成：帳號擁有者 actor 綁定與 runtime 角色的參數記錄限制（migration 0238） | 見 5.82 |
