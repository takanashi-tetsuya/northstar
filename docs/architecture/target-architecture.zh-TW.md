# Northstar 目標架構與全面重構計劃

本文是 S16 起全面重構的權威藍圖：定義理想的 workspace 架構、各層與各上下文的邊界規則，以及從現況遷移過去的
階段順序。S0–S15 的紀錄、委派協議與驗收方式仍以[工程結構藍圖](engineering-structure.zh-TW.md)為準；
本文完成的階段同樣記錄在該文的 §5 與 §8。

## 1. 結論

Northstar 的部署形態維持現狀：一個二進位檔，以 core、maintenance 或 standalone 角色執行，共用 PostgreSQL
（見 [SUBSERVERS.md](../SUBSERVERS.md)）。改變的是原始碼的組織方式：

- **根 crate 解體**：S16 時的 `rust-xmpp-server`（`src/`，約 39.7 萬行）依限界上下文拆成多個 crate，最後只剩一個
  很薄的組合根 `northstar-server`。S31 完成：生產碼約 1.6 萬行，其餘是測試。
- **邊界交給編譯器**：重要的邊界必須是 crate 邊界，由 Cargo 依賴圖與可見性強制執行。以正則比對原始碼的門禁
  逐步退役，只保留型別系統表達不了的語義檢查，而且優先改寫成測試。
- **`AppState` 消失**：各上下文自己擁有服務與執行期狀態，組合根把它們接起來；不再有傳遍全系統的服務定位器。
- **會話核心與傳輸無關**：傳輸層只搬移位元組與 frame；串流協商與 stanza 分派在會話核心中完成；協定處理器只拿到
  窄的會話介面。

## 2. 現況診斷（`ff7f95c`）

| 問題 | 數據 |
| --- | --- |
| 邏輯集中在根 crate | `src/` 約 39.7 萬行：`db` 13.1 萬、`xmpp` 8.8 萬、`services` 5.9 萬、`state` 1.8 萬、`s2s` 1.6 萬、`cluster` 1.6 萬、`api` 1.3 萬、`stage4_replay` 1.1 萬、`bosh` 1.1 萬。60 個 workspace crate 合計 8.3 萬行，其中 core／application crate 多數不到 3 千行 |
| 組合根是服務定位器 | `AppState` 有 97 個欄位，包括約 40 個服務實例、即時路由表、快取、連線計數與設定；約 510 個方法分散在 96 個檔案；`xmpp` 用到其中 156 個。S15 後的 22 條分層基線另有 37 個檔案經 `use super::*;` 間接依賴它 |
| 會話物件過寬 | `ProtocolSession` 有 50 個欄位，TCP、TLS、WebSocket、BOSH 都直接操作它 |
| 協定處理器依賴傳輸 | `xmpp/protocol/messaging` 直接引用 `bosh` 與 `s2s` |
| 應用服務彼此纏繞 | `services` 內有循環：`sm`↔`authentication`、`profile`↔`pubsub`、`xml_util`↔`muc`；`xml_util`（2.7 千行）同時引用 `muc`、`abuse`、`jingle`、`stanza_validation`；`messaging`、`federation_outbox` 反向引用介面卡層 |
| 持久化按資料表而非上下文組織 | `db` 13.1 萬行（含測試）；SQL 全為執行期查詢（約 3,540 處 `sqlx::query*(`，無編譯期巨集），可以隨上下文搬動 |
| 邊界靠字面比對 | 36 支 check 腳本，`check-architecture-boundaries.mjs` 單檔 4,117 行，16 支直接讀 `src/` 路徑；每次結構調整都要修改門禁 |
| 行數預算被湊數 | 大量檔案落在 1,400–1,500 行；3 個超標檔與其 fixtures 被 Stage 4 證據以雜湊釘住 |
| 原型程式碼混在 workspace | `services/*` 的 15 個微服務原型（README 註明未整合、不可上線），以及只被它們使用的 `foundation-*` crate |

## 3. 設計原則

1. **邊界由編譯器執行。** 任何需要守住的依賴方向都要落在 crate 邊界上；檢查依賴圖的門禁只讀 `cargo metadata`，
   不讀原始碼文字。
2. **依限界上下文垂直切分。** 每個上下文擁有自己的領域規則、用例、持久化與協定映射；不再有橫跨全系統的
   `services`、`db` 桶子。
3. **依賴反轉，消費者擁有 port。** 應用層宣告它需要的 port（repository、通知、時鐘、其他上下文的查詢），介面卡
   實作，組合根綁定。跨上下文呼叫由呼叫方定義 port，提供方不被依賴，所以不會產生應用層循環。上下文之間只共享
   `-core` 中的值型別。
4. **唯一的組合根。** 只有 `northstar-server` 知道所有具體型別。
5. **會話核心與傳輸無關。** 協定處理器不得依賴任何傳輸 crate。
6. **行為不變、持續全綠。** 每個 WP 都保持 CI 綠燈；SQL、鎖、交易、wire 格式、錯誤訊息與門禁強度不變；
   測試依路徑對應後一一保留。語義上的改進（例如模組化計劃的 C1、C2）在新結構中另外進行。
7. **交易邊界原樣保留。** 持久化介面卡擁有交易；跨上下文、必須在同一交易內完成的流程放在明確的 workflow
   介面卡中並列入清單，不藏在協定程式碼裡。

## 4. 目標結構

### 4.1 層級

```mermaid
flowchart TB
  server[northstar-server<br/>組合根] --> edges
  server --> adapters
  server --> workflows
  edges[edges：stream、c2s、bosh、s2s、http、cluster] --> app
  adapters[上下文介面卡：-postgres、-xmpp] --> app
  workflows[workflows：跨上下文交易] --> app
  workflows --> adapters
  app[上下文 application：用例與 port] --> core
  core[上下文 core：純領域規則] --> kernel
  adapters --> platform
  edges --> platform
  platform[platform：config、runtime、telemetry、security、postgres] --> kernel
  kernel[kernel：xmpp-types、xml、xep-*]
```

| 層 | crate | 可以依賴 | 不可以依賴 |
| --- | --- | --- | --- |
| kernel | `northstar-xmpp-types`、`northstar-xml-builder`、`northstar-xml-framing`、`northstar-xep-core`、`northstar-xep-*`、`northstar-xep-catalog`（內建 XEP 的組裝與啟用）、`northstar-time`（chrono 相容的時間戳，曆法用 `time`） | kernel | 其他所有層；非同步執行期、SQL、網路 |
| platform | `northstar-config`、`northstar-runtime`（worker 與監督、關機、連線 actor）、`northstar-telemetry`、`northstar-security`（TLS 素材、DANE、位址範圍、金鑰）、`northstar-postgres`（連線池、migration、交易輔助、outbox 原語、角色證明、測試夾具） | kernel、platform | 任何上下文 |
| context core | `northstar-<ctx>-core` | kernel、其他上下文的 core（無循環） | 非同步執行期、SQL、網路、platform 的 IO 實作 |
| context application | `northstar-<ctx>-application` | 本上下文 core、kernel、其他上下文的 core、platform 的契約型別 | sqlx、axum、tokio 網路、任何介面卡與 edge |
| context adapter | `northstar-<ctx>-postgres`、`northstar-<ctx>-xmpp`（必要時 `-http`；物件儲存為 `-storage`） | 本上下文 application、任何 core、platform、kernel；`-xmpp` 另可依賴 `northstar-stream` | 其他上下文的介面卡；`-xmpp` 不可依賴 `-postgres` 與任何傳輸 |
| workflows | `northstar-workflows` | kernel、platform、任何 core、任何 application、任何 `-postgres` | `-xmpp`、`-http`、edge |
| edge | `northstar-stream`（會話核心）、`northstar-c2s`、`northstar-bosh`、`northstar-s2s`、`northstar-http`、`northstar-cluster` | application、core、platform、kernel；`stream` 以外的 edge 可依賴 `northstar-stream`；`northstar-cluster` 以 Redis pub/sub 作跨節點傳輸，edge 可依賴 redis | 上下文的 `-postgres`、sqlx |
| composition | `northstar-server`（bin） | 全部 | — |
| tooling | `tools/*`、測試支援 crate | 全部 | 不得成為執行期依賴 |

### 4.2 限界上下文

上下文名稱沿用既有 crate 的前綴。來源欄列出目前的主要位置；`state` 中屬於該上下文的執行期狀態與 accessor
一併移入。資料表隨存取它的上下文 `-postgres` crate 搬移，跨上下文且須在同一交易內的存取放在 `northstar-workflows`；
資料庫角色對各資料表的權限以 `deploy/postgres-init/lib/northstar-capability-manifest.sql` 為準。

| 上下文 | 職責 | 主要來源 |
| --- | --- | --- |
| `auth` | 帳號、SASL／SASL2／FAST、passkey、legacy auth、帳號註冊、密碼變更、登入挑戰 | `services/{authentication,account,account_admin,passkeys,password_change,http_login,challenge_issuance}`、`db/{users,account_repository,authentication,session_identity,jid_identity,fast}`、`xmpp/protocol/{sasl2,legacy_auth,ibr}`、`xmpp/auth_publication`；既有 `auth-core` |
| `session` | 即時會話、資源綁定、本節點路由表、SM、CSI、實體能力（caps）、會話清理、容量 | `xmpp/local_routes`、`state/{local_session,session_cleanup*}`、`services/{sm,sm_teardown,sm_capacity}`、`db/{sm,sm_repository,capacity}`、`xmpp/protocol/{sm,sm_owner,session_sm,session_transport,csi,caps}`；既有 `session-core`、`session-application`、`protocol-runtime`。S29 後只碰 session 資料表的 SQL 在 `northstar-session-postgres`，與別的上下文同交易的 SM 儲存在 `northstar-workflows`，transport 與叢集共用的路由表、outbound 與重播在 `northstar-stream` |
| `roster` | 名冊、出席訂閱與廣播、隱私清單、封鎖 | `services/{presence,privacy,blocking}`、`db/{roster,privacy}`、`xmpp/protocol/{roster,presence,privacy,blocking}`；既有 `roster-core`、`roster-application`、`presence-core` |
| `message` | 一對一訊息准入與遞送、Carbons、回執、離線佇列、撤回、Jingle 轉送、外部服務探索、推播 | `services/{messaging,message_admission,message_carbons,retractions,jingle,direct_spool_wake,extdisco}`、`db/{messaging,retractions,push}`、`xmpp/protocol/{messaging,retractions,extdisco}`；既有 `message-core`、`message-application`、`delivery-core`。`xmpp/{direct_delivery,outbound}` 建立在會話與傳輸上，S27 確認歸 session |
| `archive` | 個人 MAM 與其偏好 | `services/mam`、`db/archive`、`xmpp/protocol/mam`；既有 `archive-core`、`archive-application` |
| `room` | MUC、聯邦 MUC、MIX、MIX／MUC 鏡像、房間 MAM 視圖、鎖定房間到期 | `services/{muc,mix}`、`db/{muc,room,cluster_muc,mix,mix_repository,mix_identity}`、`xmpp/protocol/{muc,federated_muc,mix,mix_muc}`；既有 `room-core`、`room-application`。協定介面卡分為 `northstar-muc-xmpp` 與 `northstar-mix-xmpp` |
| `pubsub` | PubSub、PEP、個人檔案與 vCard、私有儲存 | `services/{pubsub,profile,private_storage}`、`db/{pubsub,pubsub_repository,pep,pubsub_outbox,profile,vcard,private}`、`xmpp/protocol/{pubsub,pep,vcard,private}`；既有 `pubsub-core`、`pubsub-application` |
| `upload` | HTTP 上傳槽、物件儲存、對帳與遷移 | `services/upload*`、`db/upload*`、`xmpp/protocol/upload`、`api/upload`、`storage`、`runtime/upload_worker`；既有 `upload-core`、`upload-application` |
| `federation` | S2S 政策、聯邦 outbox、dialback 金鑰、端點探索、元件憑證 | `services/federation_outbox`、`db/s2s`、`s2s` 中非連線的部分；既有 `federation-core`、`federation-application`。`-xmpp` 介面卡邊緣 crate 看不到，所以 `northstar-s2s` 要用的 wire 形式放在 core，命名平台型別的部分放在 application |
| `abuse` | 濫用政策、速率與風險、濫用金鑰 | `services/{abuse,login_abuse}`、`db/{abuse_keys,abuse_persistence_repository}`；既有 `abuse-policy` |
| `operations` | 管理命令、報告與審核、資料生命週期、保存政策與保存期限清理、治理、操作日誌、指標與就緒狀態 | `services/{admin_*,reports,report_moderation,retention_policy,operations,api_queries,api_mutations,readiness,metrics_snapshot}`、`db/{admin_commands,reports,data_lifecycle,retention,api_operations,api_control}`、`runtime/retention`、`xmpp/protocol/commands` |

`services/xml_util` 依內容拆回各上下文；只剩純 XML 工具的部分併入 kernel。

### 4.3 會話核心與傳輸

- `northstar-stream` 是會話核心：`protocol` 模組的 `ProtocolSession<H>` 負責串流協商（SASL、SASL2／FAST、legacy
  auth、IBR、資源綁定）、SM、CSI、caps 與 stanza 分派，對組合根實作的 `SessionHost` 泛型；PostgreSQL repository 是
  `SessionHost` 的關聯型別。S33 起 `SessionHost` 是 13 個關注點 trait 的聚合（身分、帳號、路由、caps、SM、MUC、出席
  政策、訊息效果、MIX ACK、PubSub 效果、分派、生命週期、遙測），以 blanket impl 自動實作；repository 是各關注點的
  關聯型別，只用到 host 參考的函式只約束它需要的關注點。SASL2（含 Bind2、FAST）與 IBR 的線路格式在
  `northstar_stream::wire`；每個會話的出站佇列 `OutboundSender` 屬於 session 上下文
  （`northstar_session_application::outbound`，stream 以原路徑轉出）。
- 每個上下文的 `-xmpp` crate 在 `protocol_session.rs` 為 `ProtocolSession<H>` 實作自己的處理器 trait，`H` 另受該上下文的
  host trait 約束（例如 `PubSubSessionHost`），組合根的 `ServerNode` 實作這些 host trait。核心需要上下文時呼叫取
  `&mut ProtocolSession<Self>` 的 host hook，由組合根以 `-xmpp` 的處理器填入。用戶端 IQ 路由表與服務探索在
  `northstar_stream::protocol::{iq_routes,discovery}`，對 `IqRouteHost` 泛型，組合根綁定各上下文的處理器。S2S 入站節
  同理：處理器在各 `-xmpp` crate 的 `federated_*` 模組，分派與 `<iq/>` 路由在 `northstar_s2s::inbound`，對
  `InboundHost` 泛型。
- `northstar-c2s`（TCP、STARTTLS、direct TLS、WebSocket）、`northstar-bosh`、`northstar-s2s` 只負責連線、
  frame 與背壓，再把 frame 交給 `northstar-stream`。
- `northstar-stream` 的 `test-support` feature 提供 SM 擁有權的記憶體 port 與 fixture
  （`protocol::sm_owner::test_support`），供傳輸 crate 的組合測試使用；傳輸只在 dev-dependency 開啟它。S33 起它也
  提供 `local_routes::session::test_online_session`，讓不能命名 session 應用層的上下文介面卡在測試中建構本機會話。
- `northstar-http` 以 axum 提供 REST、管理 API、上傳端點與 web surface，呼叫各上下文的 application。
- `northstar-cluster` 是跨節點的介面卡：實作 `session` 的遠端路由 port、`room` 的佔用投影 port 等，並執行
  叢集監聽與復原重播。它的 context 對 `ClusterAdapters` 介面卡家族泛型，由組合根綁定 PostgreSQL 這一族；權威資料
  經 session 的 `ClusterSessionStore`、`RecoveryReplayStore` port 到達。
- 協定處理器需要「送到某個 JID」時，一律經過 `session` 的路由 port；不再直接觸碰 BOSH 或 S2S（修正現在
  `messaging` 對 `bosh`、`s2s` 的依賴）。

### 4.4 組合根

`northstar-server`：載入設定，建構 platform（連線池、遙測、TLS 素材），建構各上下文模組，把跨上下文的
port 綁定到提供方，註冊 stanza 處理器，再依程序角色（core、maintenance、standalone）啟動 edge 與 worker，
並監督關機。即時狀態（路由表、MUC 佔用者、caps 快取、連線計數）歸屬於擁有它的上下文；`tools/` 的子命令留在
二進位檔中，呼叫各上下文的 application。

S31 後的實際版面（[工程結構藍圖](engineering-structure.zh-TW.md) 5.27）：`src/main.rs` 載入設定、處理子命令並依程序
角色啟動；`src/node.rs` 的 `ServerNode` 持有設定、平台控制代碼與各上下文模組，欄位私有；即時會話表與 caps 快取
等即時狀態仍由它持有，尚未歸到擁有的上下文。`src/node/` 下分為建構（`construction.rs`、`modules/`）、host trait
實作（`hosts/`）、跨上下文的 port 綁定（`adapters/`）與 worker 註冊（`workers/`）；`src/runtime/` 依程序角色啟動
edge 與子伺服器。服務定位器式的 accessor 已刪除，各上下文模組擁有並公開自己的服務。安裝的執行檔仍名為
`xmpp-server`。

S33 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.29）：連線准入、runtime control 協調器、服務工作監督、維護
健康監聽與啟動秘密政策已在擁有的 crate，`node/adapters` 大多只剩 port 綁定，仍含流程的是 MIX 出席恢復與 IQ 轉送。
`ServerNode` 仍持有即時會話表、caps 索引、叢集與 BOSH 管理器、連線准入與 runtime control 的狀態；`main.rs` 仍有關機
監督、維護所有權監控、啟動稽核序列與叢集 claim。這些由 S34 處理。

S34 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.30）：`ServerNode` 只持有設定、連線池、遙測、TLS、持久 outbox
准入、13 個上下文模組與叢集 edge 自己的 `ClusterManager`。即時會話表、caps 索引、連線准入、連線 actor 與 BOSH 管理器
在 SessionModule，程序生命週期狀態在 RuntimeModule，HTTP 探索與閘道憑證在 HttpModule。關機監督在 `northstar-runtime`，
維護程序的所有權監控、持久稽核與重啟恢復在 operations 應用層，叢集啟動權威在 `ClusterManager`，SQL 經 port 留在各
介面卡。組合根剩下的判斷都是綁定：HTTP 傳輸路由接到 C2S 與 BOSH 的處理器、worker 的註冊與啟動順序、選用元件的有無
與型別轉接。

### 4.5 持久化

- 單一 schema 與 `migrations/` 目錄保持不變，由 `northstar-postgres` 執行。
- 每個上下文的 `-postgres` crate 只寫自己資料表的 SQL，實作自己的 port。例外是 `users`：上下文介面卡可以讀取與鎖定（確認帳號仍啟用、固定授權世代），寫入屬於 `auth`，測試 fixture 可以插入。
- 必須在同一交易中跨上下文完成的流程（例如帳號刪除與拆除、MUC／MIX 鏡像連結），
  放在 `northstar-workflows`：它取得一個交易，依序呼叫各上下文 `-postgres` 的 `*_in(&mut tx)` 函式（現有程式
  已普遍使用這個形式），鎖順序與原本相同。已知的例子是 MUC／MIX 鏡像連結：`link_mix_muc_by_localpart` 在同一
  交易中確認同一擁有者後寫入兩邊的資料表。S20 與 S21 確認的例子還有：`PostgresMamRepository`（封存、房間政策與 S2S outbox），以及 `PostgresPubSubRepository`、`db/profile.rs`、`db/pep_roster.rs`（在 pubsub 交易中讀取名冊與隱私資料表）。S22 確認的例子：`RosterTransactionEffects`（名冊交易中取消 PEP 訂閱、寫入 S2S outbox、讀取 MIX 參與者），根 crate 的 `RootRosterEffects` 是它的暫時實作。S23 確認的例子：`AbuseEffects`（金鑰退役時計算其他上下文的引用、清理過期的離線准入），以及帳號、登入與檢舉交易中呼叫的 `northstar_abuse_postgres::transaction`。S24 確認的例子：`AuthenticationEffects`（憑證交易內發布登入 epoch、轉移存活會話、讀封存邊界）。S25 確認的例子：`northstar-workflows` 的帳號生命週期、管理命令、保存與 REST 查詢 repository，帳號刪除時撤銷房間帳號的一步也在其中。S26 確認的例子：`RoomEffects`（房間交易中寫入 S2S outbox、記錄名冊變更、讀封鎖清單、PEP 與 vCard、寫入 MIX 封存），根 crate 的 `RootRoomEffects` 是它的暫時實作；以及 `northstar-workflows` 的 `operation_muc_destroy_repository`（操作日誌、稽核與房間資料表同一交易）與 `sm_teardown_muc_repository`。S27 確認的例子：`message_repository`、`retraction_repository`、`push_repository`、`mam_repository` 都整筆進入 `northstar-workflows`，連同 SQL。完整清單在各上下文的階段中逐一確認，記錄在本節。S57 盤點全部模組（[工程結構藍圖](engineering-structure.zh-TW.md) 5.53）：只碰一個上下文的帳號刪除收尾租約與兩階段冪等保留移回 `northstar-auth-postgres` 與 `northstar-operations-postgres`；其餘 52 個生產模組都跨上下文，依業務分為帳號與認證、管理與營運、訊息與封存、room、PubSub／profile／名冊、session 與 SM 六群；量測增量編譯後維持一個 crate。

### 4.6 測試

- 單元測試隨程式碼移動。PostgreSQL 整合測試移到對應的 `-postgres` crate。端到端協定測試移到
  `northstar-server/tests`。需要完整 schema、edge 或叢集的資料庫整合測試在 S31 集中到 tooling crate
  `tools/northstar-db-it`：放進上下文 crate 會違反 4.1 的層級，dev-dependency 又會把受測 crate 編譯第二份。
- Stage 4 重播與 saved-case 夾具是只在測試編譯的程式碼，移到專用的測試支援 crate。依 2026-10-22 的決定，
  `catalog/source-structure-baseline.json` 的 `pinned` 解除；已保存的 Stage 4 證據仍綁定其原提交，之後若要產生
  新的 Stage 4 record，需重新產生來源契約。S31 時 Stage 4 harness 仍是根 crate 二進位檔中的 `#[cfg(test)]` 模組，
  凍結的 Stage 4 工具保留舊的套件名稱，它的 CI lane 使用合成 record。
  S41 把它們移出根 crate：saved-case 重播、Stage 4 擷取介面卡與 native/frame harness 是
  `northstar-test-harness` 的整合測試目標 `saved_replay`，模組結構與測試名稱不變；只測單一擁有者的協定測試移入
  該擁有者 crate。根 crate 的 `src/` 只剩組合根與它自己的測試。
- 測試延續檢查改為整個 workspace：`cargo test --workspace -- --list` 的名稱集合，經「舊路徑 → crate 與新路徑」
  的對應後必須與基準相同。

### 4.7 門禁

- 新的 crate 依賴圖門禁讀 `cargo metadata` 與 `catalog/crates.yaml` 的層級，拒絕違反 4.1 的依賴，並依層級限制
  外部依賴（例如 application 層不得依賴 `sqlx`、`axum`、`hickory-resolver`、`tokio-rustls`）。
- `catalog/source-layers.json`（R9）原定在 `src/` 消失時退役。`src/` 留作組合根，S32 後它的生產碼只剩組合一層，
  R9 因此退役（WP-509），層級只由 crate 圖執行。
- 讀原始碼文字的門禁逐支處理：邊界已由 crate 圖保證的直接刪除（例如「協定模組不得使用 `db::`」）；交易順序、
  outbox 等語義檢查改寫成擁有該行為的 crate 中的測試；在那之前，每個 WP 都列出它要更新的門禁。S32 盤點了
  `check-architecture-boundaries.mjs` 的 120 段，刪除 crate 圖或其他門禁已涵蓋的 14 段（WP-507）；其餘是語義與
  組合根接線檢查。S33 移動程式碼時只把這些檢查改指向擁有 crate 的檔案（8 個腳本與目錄檔），字面值、訊息與強度
  不變；改寫為測試再刪除改在 S34 進行。
- S34 唯讀審計了 28 支門禁腳本，其中 17 支讀 Rust 原始碼。`check-architecture-boundaries.mjs` 的 170 段中，21 段是基礎設施、41 段
  檢查組合根接線、57 段是結構規則（原始碼清單、匯入、欄位、文件同步，執行期測試表達不了），42 段可改寫為擁有 crate
  的行為測試，9 段已有測試涵蓋；`check-execution-boundaries.mjs` 的 353 處斷言中 284 處可改寫、5 處已涵蓋。結構與
  組合根接線檢查保留。可改寫的檢查分屬 24 個擁有者套件（含需要 PostgreSQL 的 `northstar-db-it`），S35 先補測試，再逐支
  門禁刪除被涵蓋的檢查與其自測。CI 以 `cargo test --all-targets` 執行、不跑 doctest，型別不可 Clone 的檢查因此以單元
  測試中的固有方法探針表達，不用 `compile_fail`。
- S35 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.31）：擁有者 crate 補上 154 個測試，其中 31 個是需要 PostgreSQL
  的 `northstar-db-it` 介面卡一致性測試，由新的資料庫 CI 套件執行；門禁刪除被涵蓋的 381 段檢查，讀 Rust 的 9 支門禁由
  9,084 行減為 6,854 行，MIX outbox 的自測整支退役。保留的是結構規則、組合根接線與 43 個 KEEP 案例：`northstar-db-it`
  缺少依賴的資料庫案例、需要 TransportHost fake 的 BOSH actor 案例與需要私有 hook 的分支；含這些案例的 4 個執行門禁
  完整驗證器整支保留。
- S36 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.32）：`northstar-db-it` 補上依賴後，S35 的 43 個 KEEP 中
  37 個有了測試（新增 33 個，9 個是資料庫測試），執行門禁的 4 個完整驗證器整支刪除，讀 Rust 的 9 支門禁減為 6,275 行。
  剩下 6 個 KEEP 需要生產碼提供 hook（私有的固定期限與連線池選項、持鎖時到不了的分支、沒有觀察點的呼叫次數），
  不為測試加 hook，留在門禁。
- S37 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.33）：crate 圖拒絕 workspace crate 以任何方式依賴 chrono，
  時間戳一律用 `northstar-time`；`northstar-time` 只能以 optional 依賴 `sqlx`，啟用其 `postgres` feature 的 crate 必須是
  可依賴 `sqlx` 的層級。XEP 插件門禁把 `northstar-time` 列為無能力的共享 crate。
- S38 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.34）：context 介面卡依賴 `northstar-stream` 限於 `-xmpp`，
  edge 不再依賴任何介面卡（刪除 stream 依賴 `northstar-auth-xmpp` 的例外）。
- S39 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.35）：platform 只有 6 個 `northstar-*` crate，S16 保留的
  `foundation-*` 全部刪除；驗證器只把 `northstar-` 開頭的套件視為專案 crate。manifest 只宣告原始碼使用的依賴。
- S40 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.36）：`tools/` 只剩架構驗證器、測試支援
  （`northstar-test-harness`）與資料庫整合測試（`northstar-db-it`）；`catalog/` 的每份目錄都由工具或檢查讀取，
  架構驗證器只產生編譯期 crate 圖。
- S41 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.37）：架構門禁的內容用途掃描改讀 `saved_replay` 的原始碼；
  `default-members` 只有根 crate，文件與腳本中的整體品質指令帶 `--workspace`，每個 crate 都能單獨建置與測試。
- S42 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.38）：再審計讀 Rust 原始碼的門禁，刪除空轉、重複與已有
  測試涵蓋的檢查，可改寫的 13 項改為擁有者 crate 的測試，門禁淨減 471 行。保留的是結構規則、組合根接線、SQL 與
  目錄、基礎設施與 S36 的 6 個 hook 案例。結構門禁的行數預算擴及 `crates/` 與 `tools/`。
- S43 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.39）：4 個既有超標檔只移動地拆分，結構門禁的基線沒有
  例外；執行計劃改寫為現況指南，只記錄仍開放的語義工作、邊界規則與發布驗證門禁。
- S44 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.40）：C1 的服務節點、PEP、Private XML 與 MIX profile 轉送
  的多事實查詢由一個唯讀快照回答，自動建立的發布是一個交易，PEP 建立與 Private XML 寫入檢查帳號 generation。C1 其餘 8 項與
  C2 的審計結果排入後續階段，需要產品決策的 4 項記錄在已知問題。
- S45 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.41）：MUC 與 MIX 的 MAM 讀取在同一快照證明 occupancy、
  頻道授權與帳號權威，聯邦 MIX MAM 以頻道列 fence 入列整批回覆；個人封存偏好、MIX 發布者身分與 MUC logging 都在寫入交易內由
  鎖定的列判斷；MAM 關閉時不提供附屬介面。C2 只剩需要產品決策的 4 項。
- S46 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.42）：接近行數上限的 9 個檔案依職責拆分，三個上千行的單一函式
  依原順序抽成步驟函式。PubSub 的 presence 與 PEP 重播每頁一個唯讀快照，訂閱、發布與擁有者命令以鎖定狀態為準，PEP 表單政策
  集中在 core，頭像快取依擁有者 fence，admission 使用型別化鍵，時間與事件 ID 由注入的來源產生。C1 的 16 項發現全部關閉。
- S47 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.43）：依使用者的產品決策實作 C2 剩下的 4 項。MIX 頻道撤回以
  永久的來源撤回事實收斂所有個人副本，讀取時在同一語句投影 tombstone；legal hold 期間撤回與審核成功，線上歷史經顯示覆蓋層
  顯示 tombstone，受保留的原文不變，匯出改為附帶顯示變更的 V3 雜湊鏈；聯邦 MUC MAM 入列以交易內的 generation 列 fence
  outbox 配額；本地與聯邦 MUC MAM 共用 room-core 的一個投影。C2 的 15 項發現全部關閉。
- S48 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.44）：MUC 命令的權威、受眾與渲染事實在同一交易決定，提交後只
  投遞到確切的 occupancy 路由，叢集 fan-out 信封第 2 版攜帶這些路由；房間讀取在一個唯讀快照回答且不寫入；房間退役回傳
  確切的效果；SM resume 在鎖下驗證確切的 occupancy 與租約，失敗時 fail closed；MUC 命令的時鐘與 ID 由注入的來源產生，
  鎖定房間的期限由 PostgreSQL 判斷；轉換與行動者權威使用 kernel 的型別。C3 的 19 項發現全部關閉，C4（MIX）在 S49。
- S49 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.45）：MIX 的 PAM 投影與名冊變更跟 Core 成員在同一交易提交，
  推送由提交的 delta 渲染；反射流量、託管探索與 relay 回程的檢查各以一個快照或無鎖讀取回答；管理表單以稀疏 patch 在頻道
  鎖下合併；presence 復原以資料庫時鐘的 cutoff 分頁清完；relay 的回覆與逾時只有一個消費者，只回到 admission 時的確切
  路由；持久投遞綁定收件者帳號；聯邦邀請的授權、token 與結果原子提交；MIX 位址與 PAM 狀態使用 room-core 的型別。C4 的
  19 項發現全部關閉，room 上下文完成。
- S50 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.46）：訊息投遞以擷取的確切路由（帳號、驗證 generation、
  連線）為準，叢集訊息契約第 14 版攜帶初始預留與確切受眾，混版時退回同帳號的重播；bare JID 的主要訊息依全叢集優先權排序；
  C2S 行動者的 generation 與封鎖、隱私、名冊、MAM 政策在提交交易內以一個快照檢查，隱私查詢唯讀；重播在每次抑制或入列前
  重驗，Bind2 以確切的 MAM 投影證明才抑制；撤回意圖綁定寄件者帳號，取消未被持有的原文；Push 的 claim 來自一個快照；
  C2S、S2S 與元件共用一個處理政策；Carbons 投遞到擷取並在入列前重驗的受眾；訊息的時間與 ID 由注入的來源產生。C5 的
  21 項發現全部關閉。
- S51 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.47）：跨節點的名冊推送、封鎖與隱私推送和 presence 以擷取的
  確切路由為準，叢集確切控制契約第 15 版拒絕舊的只有旗標的形式，沒有 bare JID fallback；名冊推送依每資源游標排序並以
  journal 修補，封鎖清單有持久的修訂 journal；訂閱轉移型別化，聯邦回覆在名冊交易內進 outbox；廣播、probe、重播與資源
  可見性由唯讀快照決定；隱私命令與 active 選擇 fence 行動者，政策讀取不續約；聯邦 presence 經擷取的擁有節點投遞；終止
  presence 用擷取的受眾；MUC、MIX 與 PubSub 共用唯讀的封鎖與隱私判斷；名冊與 caps 的時間與 ID 由注入的來源產生。C6 與
  C7 的 41 項發現全部關閉。
- S52 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.48）：所有帳號權限命令先取帳號權威閘鎖；開始刪除即不可逆，
  刪除只在持有目前請求租約時完成，遠端取消在刪除交易內進 outbox，本地扇出送到擷取的確切帳號；MIX 角色、PEP 訂閱與鎖定
  房間綁定確切帳號，同位址重建的帳號不繼承；改密的 teardown 以提交世代為 cutoff，入侵撤銷是獨立的命令；公開註冊計入
  獨立的 admission ledger，提交以交易內的設定判斷；登入 epoch 發佈先鎖帳號並只安裝較新的 epoch，沒有裝置 stage 的延續
  重驗世代；FAST 的寫入者共用一個鎖順序；SASL 結果型別化為嘗試處置；憑證素材、帳號生命週期與認證發出的識別碼由注入的
  entropy 取值。C8 與 C9 的 41 項發現關閉，跨到 session／傳輸的型別與時鐘併入 D1。
- S53 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.49）：SM 建立與綁定同樣先取認證世代鎖，隱私選擇的 liveness
  fence 是唯讀的資料庫能力；暫停失敗時把租約與 presence 留給重試，resume 在 MUC 還原之後的任何失敗都回滾；CSI 的延遲
  stanza 在暫停時倒入 SM 未確認 FIFO；撤銷者記錄型別化的終止原因，TCP、WebSocket 與 BOSH 依原因送出 RFC 6120 的
  stream error，撤銷一律禁止恢復；accept 錯誤依範圍分類並在資源耗盡時退避；BOSH 與 WebSocket 共用來源白名單，每 IP
  admission 以 IPv6 網段計數；傳輸與 SM 的期限在一個時鐘上，識別碼由注入的 entropy 取值；SM 擁有者狀態、teardown 範圍、
  帳號位址、叢集節點 id 與認證世代在 session port 上型別化。C10 與 C11 的 25 項發現關閉，D1 完成。
- S54 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.50）：outbox 的過期只刪除沒有 live 租約的列，前一列在未過期
  或被租用時阻擋後繼；admission 帶明確的 stanza 識別（伺服器指派、保留房間與頻道的封存 id、錯誤不加 id）並回傳型別化
  結果；放棄的 stanza 經本地 router 退回給使用者與元件；outbox 由受監督的 `federation outbox` 任務排空，聯邦停用時
  仍過期並退回；未協商 bidi 的回覆經 outbox 由出站串流送出，不以錯誤回覆錯誤，有效的 S2S 確認先套用；stanza 錯誤條件
  型別化；outbox 處置、託管網域與 host-meta 快取各只有一個擁有者，HTTP framing 在 S2S edge；S2S 與元件 listener 分類
  accept 錯誤；runtime 連線池關閉 JIT。C12 與 C13 的 12 項發現關閉，federation 完成。
- S55 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.51）：停用（含刪除靜止中）的擁有者不能預留 slot，也不能寫入
  先前取得的 slot，已提交上傳的重播不變；預留的結果型別化（已預留、配額或容量不足、資料庫忙碌、擁有者停用），XEP-0363
  依結果選擇錯誤條件；收到本體後的交接對容量 ledger 的衝突有界重試，放棄寫入時釋放 claim，後端在讀本體前比對；下載只
  允許私有快取；S3 沒有記錄版本的 attempt 以 HEAD 解析當前版本後精確刪除。C14 與 C15 的 10 項發現關閉，upload 完成。
- S56 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.52）：反濫用狀態被其他請求持有時，HTTP 回 503
  `service_unavailable`、XMPP 回 `wait/resource-constraint`，不當成伺服器錯誤；首次使用的狀態列在插入與鎖定之間被清理
  刪除時重新建立並鎖定。舉報、申訴、管理命令與保留政策先在短交易提交 `Idempotency-Key` 的保留，業務交易以 lease token
  續約，叢集的冪等容量列不再被長交易持有；審核清除先鎖定候選再重新檢查資格；首次登入的歡迎訊息只認領一次，MOTD 清理
  跳過被鎖的列；審核時間取 `clock_timestamp()`。C16 與 C17 的 9 項發現關閉，abuse 與 operations 完成，D 的上下文審計
  全部完成。
- S57 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.53）：`northstar-workflows` 只放跨上下文的交易，只碰一個上下文的
  帳號刪除收尾租約與兩階段冪等保留移回 auth 與 operations 的 `-postgres` crate；`api_control.rs` 依角色拆成取得、租約與
  編碼三個子模組。增量建置的主要成本在 `northstar-server` binary，拆分 workflows 沒有改善，因此維持一個 crate；E 完成。
- S58 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.54）：組合根的 worker 在啟動時組好窄的 context，受監督閉包與
  重啟只持有 context；傳輸入口是以 host trait 為界的泛型；port trait 只宣告有生產呼叫者的方法，由
  `check-port-methods.mjs` 執行。`ARCH-SVC` 關閉，F 完成；資料庫角色分權是 G。
- S59 後（[工程結構藍圖](engineering-structure.zh-TW.md) 5.55）：G 開始。認證的 bearer 憑證只經 typed capability 寫入與
  加鎖：runtime 對 `fast_tokens` 沒有權限，對 `api_sessions` 只有 `SELECT`；`check-runtime-row-locks.py` 禁止生產 SQL
  寫入 runtime 唯讀的表。其餘領域依路線圖 5.7 的順序進行。
- S60 後（5.56）：登入 epoch、帳號刪除租約與邀請也只經 typed capability 寫入與加鎖；認證領域剩下 OMEMO 復原。
- S61 後（5.57）：OMEMO 復原也只經 typed capability 寫入與加鎖，認證領域完成；下一個領域是訊息。
- S62 後（5.58）：推播註冊與封存偏好只經 typed capability 寫入與加鎖；訊息領域剩下熱路徑的離線佇列、個人封存與遞送准入。
- S63 後（5.59）：離線重播租約、XEP-0198 恢復佇列與 BOSH 回應圍欄也只經 typed capability 寫入；訊息領域剩下帶有刪除觸發器的離線佇列、個人封存與遞送准入。
- S64 後（5.60）：離線與個人訊息的身分准入及管理服務訊息的遞送也只經 typed capability 寫入，准入帳本的觸發器是私有 definer；訊息領域剩下離線佇列、個人封存與個人撤回。
- S65 後（5.61）：個人撤回、MIX 遞送收件者、離線佇列與個人封存也只經 typed capability 寫入與加鎖，訊息領域完成；下一個領域是 MUC。
- S67 後（5.63）：保留期清理不再刪除一天內的列，清空離線佇列與 `SHARE` 屏障只對管理員生效，runtime 對個人顯示覆蓋層只能讀；下一個領域是 MUC。
- S68 後（5.64）：MUC 第一片的 8 張表只經 typed capability 寫入與加鎖，MUC 封存的保存不再刪除一天內的列；MUC 剩下 7 張 `cluster_muc_*`。
- S69 後（5.65）：叢集 MUC 的操作日誌、outbox、遞送項目、死信與三張容量表只經 typed capability 寫入與加鎖；MUC 剩下 `cluster_muc_occupancies`（0204）。
- S70 後（5.66）：`cluster_muc_occupancies` 只經 typed capability 寫入與加鎖，MUC 的表全部完成。
- S71 後（5.67）：`pep_nodes`、`pep_items` 與 `pep_subscriptions` 只經 typed capability 寫入與加鎖；0207 依審查讓插入訂閱自己取節點的 audience advisory lock；下一片是 PubSub 核心 7 張表（0208），之後是事件 outbox 5 張表（0209）。
- S72 後（5.68）：`abuse_reports`、`abuse_report_evidence` 與 `abuse_appeals` 只經 typed capability 寫入與加鎖；反濫用剩下 actor 狀態與 PoW 挑戰、訊息准入、金鑰部署與 `audit_log`。
- S72 第二片後（5.68）：`abuse_actor_states`、`abuse_pow_challenges` 與 `abuse_challenge_issue_windows` 只經 typed capability 寫入與加鎖（migration 0218）；反濫用剩下訊息准入、金鑰部署與 `audit_log`。
- S72 第三片後（5.68）：`abuse_message_admissions` 與 `abuse_message_admission_capacity` 只經 typed capability 寫入與加鎖（migration 0222）；反濫用剩下金鑰部署與 `audit_log`。
- S72 第四片後（5.68）：`abuse_key_deployments` 與 `abuse_key_deployment_history` 只經 typed capability 寫入與加鎖（migration 0223）；反濫用剩下 `audit_log`。
- S72 第五片後（5.68）：`audit_log` 只經 typed capability 寫入（migration 0224），反濫用與稽核表全部完成。
- S73 後（5.69）：帳號保存政策、legal hold 與六張目標表，治理匯出租約與匯出顯示截止點，以及 API 冪等紀錄與准入容量，只經 typed capability 寫入；API 操作日誌接著分片。
- S74 後（5.70）：MIX 頻道一族 6 張表（頻道、角色、允許與封鎖清單、邀請、MUC 鏡像）只經 typed capability 寫入與加鎖；MIX 剩下參與者與身分、`mix_events`、投遞與 PAM。
- S75 後（5.71）：MIX 參與者一族 5 張表（參與者身分、參與者、訂閱、偏好、已登記暱稱）只經 typed capability 寫入與加鎖；MIX 剩下 `mix_events`、投遞與 PAM。
- S76 後（5.72）：PubSub 的節點、項目、collection 邊與重新導向只經 typed capability 寫入與加鎖，節點配額、儲存配額與子節點上限在 capability 內取得與 runtime 相同的鎖；下一片是 affiliations、subscriptions 與 digest queue，之後是事件 outbox。
- S77 後（5.73）：`mix_events` 只經 typed capability 寫入與加鎖，改暱稱遵守已登記暱稱；MIX 剩下投遞與 PAM。
- S78 後（5.74）：PubSub 的 affiliations、subscriptions 與 digest queue 只經 typed capability 寫入與加鎖，每帳號訂閱上限改以 bare JID 為鍵計數，節點訂閱上限、最後一位擁有者與 digest queue 上限在 capability 內取得與 runtime 相同的鎖；本任務的 PubSub 核心完成，事件 outbox 由並行任務處理。
- S79 後（5.75）：MIX 投遞佇列（事件、收件者序號、容量帳本、死信與遠端節點交接圍欄）只經 typed capability 寫入與加鎖，容量上限在 admission advisory lock 下由資料庫判斷。
- S80 後（5.76）：MIX 的 business intent 重放日誌、聯邦 IQ 結果日誌與來源撤回事實只經 typed capability 寫入與加鎖，聯邦結果在每鍵 advisory lock 下查詢與寫入，來源撤回要求兩把排他來源鎖。
- S81 後（5.77）：MIX PAM 成員投影與其訂閱列只經 typed capability 寫入與加鎖，加入與離開在帳號容量鎖與每成員 advisory lock 下開始，完成與回滾只經帶有請求 id 的待處理 PAM 操作。
- S82 後（5.78）：MIX PAM 操作日誌只經 typed capability 更新與加鎖，操作只在成員已解決後轉為 terminal，結果租約固定 90 秒，重試以已儲存次數計數；MIX 的表全部改經 capability。
- S84 後（5.80）：由 REST 進入的十個管理員與擁有者 capability 要求呼叫端自己的 API session bearer，資料庫以 SHA-256 摘要找到並鎖住該 session 與 actor，只知道管理員 UUID 不再足以冒用。
- S85 後（5.81）：其餘九個 REST 管理 capability 也要求呼叫端自己的 bearer，原本只比對摘要的三個改在函式內雜湊 bearer；沒有 runtime 呼叫端的 5 個管理員 `SHARE` 屏障改為私有，runtime 不能再以管理員 UUID 取得整表 `SHARE` 鎖。
- S86 後（5.82）：帳號擁有者自己的十個 REST capability（含每個 REST 變更都會取的 session hold）也要求呼叫端自己的 bearer，由 REST 進入的 capability 都不再接受摘要；runtime 角色以 `log_parameter_max_length=0` 執行，語句日誌不寫入 bearer。
- S87 後（5.83）：API session、FAST token 與登入時的 SCRAM 升級只在消費獨立 `northstar_auth` 登入發出的一次性授權後寫入，串流改密只有該登入能執行，只有 SQL 權限的 runtime 取不到能登入的憑證；XEP-0133 的指令 session 與 claim 要求 auth 登入發給該串流、仍然有效的串流憑證。
- S88 後（5.84）：API 操作日誌的列只能由證明過的管理員 bearer（或 `command` 分區）寫出，取消也記錄證明過的管理員；工作器的認領、不可逆點、撤權與房間銷毀意圖讀到的 actor 與 generation 都來自資料庫。
- S89 後（5.85）：帳號只能在消費 `northstar_auth` 登入發出、綁定帳號 id、名稱與驗證值摘要的一次性授權後建立；邀請要求與每小時上限是只有該登入能改的資料庫政策，邀請在資料庫內雜湊比對。
- S90 後（5.86）：C2S 的 MUC 變更只在同一交易內以串流憑證證明 actor 後執行，資料庫依該 actor 的持久 affiliation 與存活角色判斷 XEP-0045 的最低權限；「是否本機帳號」以 migrator 記錄的網域判斷，runtime 不能以遠端名義跳過證明。
- S91 後（5.87）：PEP 的變更只為帶著該帳號存活串流憑證的擁有者或本地訂閱者執行，PubSub 的變更只為帶著該 bare JID 串流憑證的本機 actor 執行；其他網域的 actor 不帶憑證，本機網域的子網域目前也視為遠端。
- S92 後（5.88）：MIX 頻道、存取清單、邀請、參與者、暱稱、偏好、訂閱與撤回的變更只為帶著該 bare JID 串流憑證的本機 actor 執行，以參與者 UUID 指定的變更要求該參與者自己的串流，MIX-PAM 成員變更要求該帳號對 requester bare JID 的串流；聯邦進來的請求不帶憑證。
- S93 後（5.89）：檢舉與申訴的建立只為帶著檢舉者自己有效 REST bearer 的呼叫執行；只被 legal hold 在 SQL 內呼叫的兩個檢舉列鎖改為私有。

## 5. 遷移順序

採用 strangler 方式：新結構與舊結構並存，一次搬一個完整的垂直切片，根 crate 逐步縮小，最後只剩組合根並更名為
`northstar-server`。順序依 §2 的相依圖決定：先處理沒有上游依賴的平台，再建立讓處理器能離開根 crate 的會話核心
介面，接著由葉到樞紐搬上下文。

| 階段 | 內容 | 退出條件 |
| --- | --- | --- |
| S16 地基 | 刪除 `services/*` 原型與只被它們使用的 crate、工具與 CI 步驟（逐項列表確認）；既有 crate 依 4.1 移入 `crates/{kernel,platform,contexts,edges}` 目錄（套件名稱不變）；建立 crate 依賴圖門禁與層級目錄；解除 Stage 4 釘選；記錄建置時間基準 | workspace 全綠；crate 圖門禁通過；根 crate 行數不變。已完成（WP-160–165，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.12） |
| S17 平台 | `src/platform`、`src/security`、`jid`、`auth` facade 移為 platform 與 kernel crate；`src/storage` 只服務上傳，隨 S19 移入 upload 上下文 | 根 crate 不再含平台程式碼。已完成（WP-171–178，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.13） |
| S18 會話核心介面 | 建立 `northstar-stream`：`StanzaHandler`、`SessionContext`、分派註冊表；根 crate 的分派改經註冊表，處理器暫時以轉接器包住；以 `session` 路由 port 切斷協定處理器對 `bosh`、`s2s` 的依賴 | 分派只經註冊表；協定處理器不再引用傳輸模組。已完成（WP-181–185，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.14）：IQ 只經路由表分派；會話能力由各上下文的 `-xmpp` crate 以窄 trait 定義，`StanzaHandler` 留到 S30 |
| S19–S28 上下文 | 依序搬移：`upload` → `archive` → `pubsub` → `roster` → `abuse` → `auth` → `operations` → `room` → `message` → `federation`。每個上下文：先定義 port 與模組結構、以它取代對應的 `AppState` accessor，再把 `services`、`db`、`xmpp/protocol` 中的程式碼移入各 crate，最後更新門禁並在組合根綁定。`api` 的端點依 4.3 屬於 `northstar-http`，於 S30 移出；端點使用的應用層型別隨上下文移動 | 該上下文的應用、持久化與協定程式碼不再出現在根 crate；`AppState` 只持有組合根建構的上下文模組。S19 upload 已完成（WP-191–203，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.15）；S20 archive 已完成（WP-210–214，見 5.16）；S21 pubsub 已完成（WP-220–231，見 5.17）；S22 roster 已完成（WP-240–248，見 5.18）；S23 abuse 已完成（WP-250–255，見 5.19）；S24 auth 已完成（WP-256–264，見 5.20）；S25 operations 已完成（WP-265–276，見 5.21），同交易的帳號流程已進入 `northstar-workflows`；S26 room 已完成（WP-280–299，見 5.22），房間的執行期路由與叢集投影留待 S29；S27 message 已完成（WP-300–315，見 5.23），重放與 outbound 留待 S29/S30；S28 federation 已完成（WP-317–328，見 5.24），入站節處理留待 S29 之後，連線與 DNS I/O 留待 S30 |
| S29 會話與叢集 | `session` 上下文與 `northstar-cluster` | 路由表、SM、叢集監聽離開根 crate。已完成（WP-329–356，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.25）：`ProtocolSession` 與 `state` 中把叢集、會話清理綁到 `AppState` 的接縫留待 S30、S31 |
| S30 傳輸 | `northstar-c2s`、`northstar-bosh`、`northstar-s2s`、`northstar-http`；`ProtocolSession` 拆解完畢 | 根 crate 只剩組合程式碼。已完成（WP-360–423，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.26）：`ProtocolSession` 在 `northstar-stream`，glue 與 S2S 入站處理器在各 `-xmpp` crate，處理器 trait 直接為 `ProtocolSession<H>` 實作，`StanzaHandler` 與 `SessionContext` 不再需要；`state` 的 host 實作與接縫、IQ 路由表、服務探索與 S2S 入站分派留待 S31 |
| S31 組合根 | 根 crate 更名為 `northstar-server`，`AppState` 刪除；R9 與其餘讀原始碼的邊界門禁退役；文件改寫 | `src/` 只有組合根；全部門禁與完整 CI 通過。已完成（WP-470–506，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.27）：根 crate 的流程進入各上下文與 edge，`AppState` 的 accessor 外觀刪除，組合根成為 `src/node` 的 `ServerNode`，資料庫整合測試進入 `northstar-db-it`，套件與二進位檔改名為 `northstar-server`；門禁退役改為 S32，MIX outbox 等仍含流程的介面卡、`runtime_control` 與 `ServerNode` 持有的即時狀態留在組合根 |
| S32 門禁退役 | 逐項核對 `check-architecture-boundaries.mjs` 等讀原始碼的門禁：邊界已由 crate 圖保證的刪除，交易順序、outbox 等語義檢查改寫為擁有該行為的 crate 中的測試；決定 R9 在只剩兩層的組合根是否保留 | 每支刪除的檢查都對應到 crate 圖規則或測試；全部門禁與完整 CI 通過。已完成（WP-507–510，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.28）：刪除 14 段由 crate 圖或其他門禁涵蓋的檢查，`src/xmpp` 只在測試中編譯，R9 退役；語義檢查的改寫隨 S33 進行 |
| S33 組合根收斂 | `node/adapters` 中仍含流程的介面卡移入 room、message、operations 上下文；`ServerNode` 的即時狀態移入擁有它的上下文模組；`SessionHost` 依關注點拆分；移動的程式碼對應的語義與接線檢查改寫為擁有 crate 的測試後從門禁刪除 | 組合根只剩建構、host 綁定與 worker 註冊；全部門禁與完整 CI 通過。已完成（WP-511–537，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.29）：審計 A1–A25 中組合根的流程移入各上下文、`northstar-runtime`、`northstar-http`、config 與 security，`SessionHost` 拆成 13 個關注點 trait；`ServerNode` 的即時狀態、ClusterModule、MIX 出席恢復與 IQ 轉送、`main.rs` 的關機監督與維護所有權監控留在組合根，門禁只改指向，改寫為測試改為 S34 |
| S34 組合根狀態與門禁改寫 | `ServerNode` 的即時狀態（會話表、caps 索引、連線准入、連線 actor、BOSH 管理器）移入 SessionModule，叢集管理器與路由移入 ClusterModule；MIX 出席恢復與 IQ 轉送移入 `northstar-mix-xmpp`；`main.rs` 的關機監督移入 `northstar-runtime`，維護所有權監控移入 operations，啟動稽核序列與叢集 claim 經啟動 port；移動過的程式碼對應的語義與接線檢查改寫為擁有 crate 的測試後從門禁刪除 | `ServerNode` 只持有上下文模組與平台控制代碼；組合根只剩建構、host 綁定與 worker 註冊；全部門禁與完整 CI 通過。已完成（WP-540–555，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.30）：會話即時狀態、程序生命週期狀態與 HTTP 探索各歸 SessionModule、RuntimeModule、HttpModule；MIX 出席恢復與 IQ 轉送、維護所有權監控、關機監督、上傳啟動、叢集啟動權威與持久稽核移入擁有者。ClusterModule 決定不做（`ClusterManager` 本身就是叢集 edge 的聚合）；門禁改寫為測試改為 S35 |
| S35 門禁改寫為測試 | 依 S34 的門禁審計，為 24 個擁有者套件（abuse、auth、config、postgres、telemetry、operations、pubsub、session、protocol-runtime、message、delivery-core、BOSH、C2S、cluster、HTTP、MIX、MUC、room、stream 與 `northstar-db-it`）補上行為測試，再逐支門禁刪除被涵蓋的檢查與對應的自測 | 每支刪除的檢查都對應到擁有 crate 的測試；結構規則與組合根接線檢查保留；全部門禁與完整 CI 通過。已完成（WP-556–580，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.31）：467 個審計案例有測試，門禁刪除 381 段被涵蓋的檢查；43 個 KEEP 案例與含它們的 4 個執行門禁完整驗證器留給 S36 |
| S36 門禁改寫收尾 | `northstar-db-it` 加上 `northstar-delivery-core`、`northstar-config`、`northstar-auth-xmpp` 的 dev 依賴，寫出 S35 因缺依賴而 KEEP 的資料庫案例；為 BOSH actor 案例建 TransportHost fake；執行門禁的 4 個完整驗證器拆成逐謂詞，刪除已涵蓋的部分 | 每支刪除的檢查都對應到測試；結構規則與組合根接線檢查保留；全部門禁與完整 CI 通過。已完成（WP-581–595，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.32）：43 個 KEEP 中 37 個有測試，執行門禁的 4 個完整驗證器所附案例全部有測試、整支刪除；WP-581 的測試發現並修正 MIX 傳輸圍欄的到期時間缺陷（WP-589）；6 個需要生產 hook 的 KEEP 留在門禁 |
| S37 時間型別遷移 | 工作區的時間戳由 chrono 改為新的 kernel crate `northstar-time`：以 chrono 0.4.45 的名稱與語義提供工作區用到的子集，曆法換算交給已在 Cargo.lock 中的 `time`，serde 與 SQLx 的 PostgreSQL 編解碼在 feature 之後；資料庫欄位、wire 格式與 JSON 表示不變 | 工作區 crate 不再直接依賴 chrono；測試名稱不變；全部門禁與完整 CI 通過。已完成（WP-597–601，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.33）：原計劃把 `DateTime<Utc>` 改為 `OffsetDateTime`，但兩者的文字、範圍、閏秒與溢位行為不同，改以相容 crate 做路徑替換；行為以 26,000 個 chrono 固定案例與 435 筆 PostgreSQL 結果凍結重播證明，crate 圖拒絕直接依賴 chrono。object_store 仍帶入 chrono 與 humantime，RUSTSEC-2026-0543、0542 的例外保留到上游移除 |
| S38 會話核心收窄 | S37 後的量測：crate 圖比 4.1 寬的兩處。每個會話的出站佇列移入 session 上下文，`northstar-session-postgres` 不再依賴 edge；SASL2 與 IBR 的線路格式移入 `northstar-stream`；crate 圖只允許 `-xmpp` 介面卡依賴 `northstar-stream` | crate 圖與 4.1 一致，edge 不依賴介面卡；測試名稱不變；全部門禁與完整 CI 通過。已完成（WP-604–607，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.34） |
| S39 依賴圖衛生 | S38 後的量測：刪除 S16 保留、已無使用者的 5 個 `foundation-*` crate，把仍描述它們的遷移政策、金鑰管理與資料庫不變式文件改寫為現行設計，移除 16 個沒有原始碼使用的依賴與兩個一次性產物 | workspace 沒有孤立 crate，現行文件不引用不存在的 crate；測試名稱不變（刪除的測試只屬於被刪的 crate）；全部門禁與完整 CI 通過。已完成（WP-608–611，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.35） |
| S40 微服務時代殘留清除 | S39 盤點列出的 S16 保留項目：刪除描述每服務一個資料庫、Kafka 主題、SPIFFE 身分與 OTLP 匯出的工具、catalog、部署說明與文件，以及架構驗證器的 data-access 圖 | 每份 catalog 都有讀取者，每個 CI 步驟都判定結果；測試名稱不變（刪除的測試只屬於被刪的工具）；全部門禁與完整 CI 通過。已完成（WP-612–614，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.36） |
| S41 根 crate 測試碼遷出 | S40 後的量測：根 crate 的 `src/` 約七成是只在測試中編譯的程式碼。只測單一擁有者的協定測試移入擁有者 crate，跨上下文的 saved-case 重播與 Stage 4 擷取介面卡移入 `northstar-test-harness` 的整合測試目標，根 crate 刪除只服務這些測試的依賴 | 根 crate 的 `src/` 只剩組合根與它自己的測試；測試名稱依路徑對應後不變（刪除 1 個重複測試）；每個受影響 crate 能單獨建置；全部門禁與完整 CI 通過。已完成（WP-615–623，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.37） |
| S42 門禁再審計 | S37–S41 移動程式碼後，讀 Rust 原始碼的門禁中有空轉、與 crate 圖或其他檢查重複、已有測試涵蓋的檢查；結構門禁只掃描根 crate 的 `src/`；兩份模組化文件仍寫舊路徑。先唯讀審計，再刪除檢查、改寫為擁有者測試、擴大結構門禁的範圍並改寫文件 | 刪除的行為與型別檢查都有擁有者測試或既有測試涵蓋；結構規則與組合根接線保留；workspace 測試原有名稱不變；全部門禁與完整 CI 通過。已完成（WP-624–634，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.38） |
| S43 執行計劃與超標檔 | 結構門禁擴大範圍後，基線記錄 4 個既有超標檔；執行計劃仍描述重構前的程式碼樹與排程。先唯讀審計計劃，同時只移動地拆分超標檔，再清空基線、改寫計劃 | 4 個檔案都在預算內，基線為空；拆分通過 move-only 檢查，測試只依路徑改名；計劃的 8.2 錨點與 README 狀態表的連結仍有效；全部門禁與完整 CI 通過。已完成（WP-635–642，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.39） |
| S44 C1 語義退出（第一批） | C1、C2 的結構搬移完成後，語義退出審查仍開放。先唯讀審計兩個上下文，再修正 C1 中並發讀寫可能回傳混合狀態、或以已撤銷的帳號身分寫入的路徑 | 每個修正的查詢都有並發與唯讀連線的資料庫測試；穩定狀態的 XML、錯誤條件與順序不變；全部門禁與完整 CI 通過。已完成（WP-643–652，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.40） |
| S45 C2 語義退出 | 修正 S44 C2 審計中不需產品決策的項目：MAM 讀取授權、查詢路由、寫入時的政策取樣與 MAM 關閉時的附屬介面，並以測試固定刪除與 legal hold 下的行為 | 每個修正都有並發與唯讀連線的資料庫測試；穩定狀態的 XML、錯誤條件與鎖順序不變；全部門禁與完整 CI 通過。已完成（WP-653–661，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.41） |
| S46 C1 語義退出（第二批）與預先拆分 | 依後續路線圖先拆分接近行數上限的檔案，再修正 S44 C1 審計剩下的 8 項：重播快照、訂閱命令、寫入前提、PEP 表單政策、頭像快取、型別化權威與注入的時鐘和 ID | 拆分通過只移動檢查或逐行比對；每個語義修正都有並發與唯讀連線的資料庫測試；穩定狀態的 stanza、outbox 列、錯誤條件與鎖順序不變；全部門禁與完整 CI 通過。已完成（WP-662–684，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.42） |
| S47 C2 產品決策 | 使用者決定 S44 C2 審計中需要產品決策的 4 項：C2-08 收斂、C2-09 讓撤回成功並保留證據、C2-10 交易內 generation 列、C2-13 統一投影。先只移動地拆分會被修改的 MIX repository port 與治理資料生命週期模組，再各以一個 WP 實作，新 migration 0159–0161 | 每個修正都有競態與回滾的資料庫測試；不受決策影響的穩定狀態 XML、錯誤條件與鎖順序不變；migration 有角色清單、運維說明與發布檢查；全部門禁與完整 CI 通過。已完成（WP-685–691，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.43） |
| S48 C3 語義退出 | 唯讀審計 room 上下文（C3 MUC、C4 MIX 各 19 項），先修正 C3：加入與 SM 連續性、即時受眾、定址投遞與邀請、房間退役、延遲事件的渲染、讀取快照、時鐘與 ID、型別化權威；C3-09、C3-11 依使用者的決定 | 每個修正都有競態或並發的資料庫測試；不受決定影響的穩定狀態 stanza、狀態碼、儲存格式與鎖順序不變；叢集信封以版本區分新舊格式；全部門禁與完整 CI 通過。已完成（WP-695–704，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.44） |
| S49 C4 語義退出 | 修正 S48 審計的 C4（MIX）19 項：先只移動地拆分 MIX 大檔並加入型別化位址，再平行修正 PAM 投影與名冊、反射 admission、presence 復原、管理表單、託管探索與鏡像、relay 回程、投遞身分與聯邦邀請；C4-11、C4-13 依使用者的決定 | 每個修正都有競態或並發的資料庫測試；不受決定影響的 stanza、叢集信封與儲存格式不變；migration 0163 在停止 MIX 寫入者後套用；全部門禁與完整 CI 通過。已完成（WP-705–714、717，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.45） |
| S50 C5 語義退出 | 唯讀審計 message 上下文（C5，21 項），先只移動地拆分訊息處理的大檔並落地行動者 fence 與事件來源，再平行修正叢集交接與確切路由、提交授權與唯讀隱私、重播權威、撤回生命週期、Push、處理政策、ExtDisco、全叢集優先權與 Carbons 受眾；C5-03、04、06、10、11、12／13、14、21 依使用者的決定 | 每個修正都有競態或並發的資料庫測試；不受決定影響的 stanza、錯誤條件與儲存格式不變；叢集訊息契約以版本區分，混版時退回重播；migration 0164 在停止舊程序後套用；全部門禁與完整 CI 通過。已完成（WP-718、722–735，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.46） |
| S51 C6/C7 語義退出 | 平行唯讀審計 roster／presence（C6，22 項）與隱私／封鎖（C7，19 項），先只移動地拆分名冊、presence、隱私與封鎖的大檔並落地行動者、確切路由、第 15 版控制契約與唯讀政策讀取，再平行修正訂閱轉移、名冊與封鎖清單推送的順序、presence 提交與 CSI、服務通知、MIX 偏好的鎖順序、注入的時間與 ID、隱私命令與租約、廣播與 probe、資源可見性、聯邦 presence、待處理訂閱、終止 presence、封鎖 presence、房間與 PubSub 的政策；C6-01／C7-04、C6-12／C6-04、C6-14／C6-07、C6-15、C7-03、08、12、16 依使用者的決定 | 每個修正都有競態或並發的資料庫測試；不受決定影響的 stanza、錯誤條件與儲存格式不變；叢集控制契約以版本區分，拒絕舊形式；migration 0165 在排空舊的封鎖清單寫入者後套用；全部門禁與完整 CI 通過。已完成（WP-736–760，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.47） |
| S52 C8/C9 語義退出 | 平行唯讀審計認證與工作階段權威（C8，20 項）與帳號生命週期（C9，21 項），先只移動地拆分帳號生命週期、註冊、認證與 OMEMO 恢復的大檔，再修正刪除的不可逆、租約、outbox 與確切扇出、帳號權威閘鎖、改密的世代 cutoff、MIX 角色、PEP 訂閱與鎖定房間的帳號綁定、註冊的 admission ledger 與提交的設定、OMEMO 恢復的期限、入侵撤銷、登入 epoch 發佈、延續的世代 fence、FAST 的鎖順序、嘗試處置、授權掃描的快照、Bind2 中繼資料、passkey 與 REST 登入、SCRAM 升級、注入的 entropy 與 port 型別；C9-02、03、08、11、16 與 C8-14、15 依使用者的決定 | 每個修正都有競態或並發的資料庫測試；不受決定影響的 stanza、錯誤條件與儲存格式不變；migration 0166–0170 依序套用、不需排空；全部門禁與完整 CI 通過。已完成（WP-761–804，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.48） |
| S53 C10/C11 語義退出 | 平行唯讀審計工作階段生命週期（C10，15 項）與用戶端傳輸（C11，10 項），先只移動地拆分 SM resume 與 c2s 根模組，再修正 resume 的回滾、暫停的 pending 處置、CSI 延遲佇列、SM 建立的世代鎖與唯讀的 live 綁定 fence、accept 錯誤、TCP 寫入前的撤銷檢查、stream 與 BOSH 條件、帶原因的終止、BOSH 來源、IPv6 admission、傳輸期限、checkpoint 逾時、注入的時鐘與 entropy、SM 擁有者狀態、帳號位址、叢集節點 id 與認證世代型別；C10-03、06 與 C11-02、03、04 依使用者的決定，C10-15 接受現狀 | 每個修正都有單元、並發或資料庫測試；不受決定影響的 stanza、錯誤條件與儲存格式不變；migration 0171 套用後舊程序可繼續運作；全部門禁與完整 CI 通過。已完成（WP-805–833，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.49） |
| S54 C12/C13 語義退出 | 唯讀審計聯邦權威（C12，7 項）與 S2S 傳輸（C13，5 項），修正 outbox 過期與 FIFO 的租約判斷、遲到的 S2S 確認、錯誤對錯誤的守衛、dialback 驗證連線的關閉、stanza 錯誤條件型別、admission 的 stanza 識別與結果、經本地 router 的退回、受監督的 outbox 任務、單向串流的回覆、單一的處置與託管網域、host-meta 的 HTTP framing 與快取擁有權，並完成 S53 留下的 S2S 與元件 listener 的 accept 分類；使用者授權架構負責人選擇各項方案，C13-05 的無 type IQ 由既有驗證處理；另讓 runtime 連線池關閉 JIT | 每個修正都有單元或資料庫測試；不受決定影響的 stanza、錯誤條件與儲存格式不變；沒有 migration；全部門禁與完整 CI 通過。已完成（WP-834–848，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.50） |
| S55 C14/C15 語義退出 | 唯讀審計上傳寫入權威（C14，7 項）與上傳清理（C15，3 項），修正停用擁有者的預留與寫入、預留爭用與配額的區分、收到本體後的交接重試、續約放棄時的 claim 釋放、後端比對的時機、下載的快取範圍與 S3 沒有記錄版本的 attempt 清理；使用者授權架構負責人選擇各項方案，C14-06、C15-02、C15-03 只寫入文件 | 每個修正都有單元或資料庫測試；不受決定影響的 stanza、錯誤條件與儲存格式不變；migration 0172 只取代兩個既有能力，全部節點一起升級；全部門禁與完整 CI 通過。已完成（WP-849–853，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.51） |
| S56 C16/C17 語義退出 | 唯讀審計防濫用（C16，4 項）與營運（C17，5 項），修正狀態忙碌的可重試回應、首次使用列的重新鎖定、審核清除的鎖後重新檢查、歡迎訊息的單次認領與 MOTD 清理、審核時間，以及舉報、申訴、管理命令與保留政策的兩階段冪等保留；使用者授權架構負責人選擇各項方案，C16-03、C16-04、C17-05 只寫入文件 | 每個修正都有單元或資料庫測試；不受決定影響的 stanza、錯誤條件與儲存格式不變；沒有 migration，混版期間舊節點照常處理新節點的保留；全部門禁與完整 CI 通過。已完成（WP-855–860，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.52） |
| S57 `northstar-workflows` 範圍審查（E） | 先只移動地拆分 `api_control.rs`，再盤點 `northstar-workflows` 每個模組碰到的上下文：只碰一個上下文的移回該上下文的 `-postgres` crate，跨上下文的模組量測拆分前後的增量編譯與依賴扇入，沒有改善就不拆 | 只移動檢查通過；沒有行為、wire、儲存或 migration 的變更；兩個模組移出，其餘 52 個生產模組確認跨上下文，量測後維持一個 crate；全部門禁與完整 CI 通過。已完成（WP-861–866，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.53） |
| S58 服務能力收斂（F） | 列出組合根中每個 worker 與傳輸入口拿到的能力，捕獲整個節點的入口改為只接收組好的 context；刪除沒有生產呼叫者的 port 方法，以門禁要求每個 port 方法都有生產呼叫者 | 沒有行為、wire、儲存或 migration 的變更；`ARCH-SVC` 關閉；全部門禁與完整 CI 通過。已完成（WP-867–872，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.54） |
| S59 資料庫角色分權：認證第一片（G） | 盤點認證領域中 runtime 可寫的表，先把 FAST token 與 REST API session 的寫入與加鎖讀取移到 typed capability，由函式在任意 runtime SQL 下強制世代、壽命、計數器、撤銷、上限與稽核；以寫入門禁禁止生產 SQL 寫入 runtime 唯讀的表 | migration 0173、0174 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；每個函式都有資料庫測試，角色 CI 驗證權限；全部門禁與完整 CI 通過。已完成（WP-873–876，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.55） |
| S60 資料庫角色分權：認證第二片（G） | 把登入 epoch、帳號刪除租約與邀請的寫入與加鎖讀取移到 typed capability，由函式在任意 runtime SQL 下強制世代、活路由、只升不降、租約歸屬、有界重試延遲、管理員身分與稽核 | migration 0175–0177 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；每個函式都有資料庫測試，角色 CI 驗證權限；全部門禁與完整 CI 通過。已完成（WP-877–880，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.56） |
| S61 資料庫角色分權：認證第三片（G） | 把 OMEMO 復原的寫入與加鎖讀取移到 typed capability，由函式在任意 runtime SQL 下強制預期世代與活的 API session、單一進行中轉移、單次配發、單次封存、單一消費者、已消費高水位、有界歷史與稽核 | migration 0178 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；每個函式都有資料庫測試，角色 CI 驗證權限；全部門禁與完整 CI 通過。已完成（WP-881–882，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.57） |
| S62 資料庫角色分權：訊息第一片（G） | 把推播註冊、推播結算與封存偏好的寫入與加鎖讀取移到 typed capability，由函式在任意 runtime SQL 下強制預期世代、啟用上限與配額、單一服務結算與有界的偏好清單；行鎖門禁能歸屬格式化與拆開的鎖 | migration 0179、0180 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；每個函式都有資料庫測試，角色 CI 驗證權限；全部門禁與完整 CI 通過。已完成（WP-883–886，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.58） |
| S63 資料庫角色分權：訊息第二片（G） | 把離線重播租約、XEP-0198 恢復佇列的寫入與 BOSH 回應圍欄移到 typed capability，由函式在任意 runtime SQL 下強制資料庫時鐘上的租約接手、確切擁有者、擁有連線的佇列取代、有界的佇列、確切的重播 claim 與 5 分鐘的圍欄上限 | migration 0181–0183 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；每個函式都有資料庫測試，角色 CI 驗證權限；全部門禁與完整 CI 通過。已完成（WP-887–890，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.59） |
| S64 資料庫角色分權：訊息第三片（G） | 先把准入帳本的觸發器改為私有 definer，再把離線與個人訊息的身分准入及管理服務訊息的遞送移到 typed capability，由函式在任意 runtime SQL 下強制確實排給收件者的離線訊息、每個收件者與分片的准入上限、keyed 證據與持久投影、只在帳號的刪除授權內釋放、不短於 720 小時的重播保留、啟用且世代相符的帳號與確切的遞送租約 | migration 0184、0186 不改權限；0185、0187、0188 只新增函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；每個函式都有資料庫測試，角色 CI 驗證權限；全部門禁與完整 CI 通過。已完成（WP-891–896，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.60） |
| S65 資料庫角色分權：訊息第四片（G） | 把個人撤回、MIX 遞送收件者與其 BOSH 回應圍欄、離線佇列與個人封存的寫入與加鎖讀取移到 typed capability，並以整表鎖 capability 恢復 legal hold、匯出與清空 | migration 0194、0196–0200 只新增或改寫函式，grant reconciliation 收回 runtime 的表權限，全部節點一起升級；每個函式都有資料庫測試，角色 CI 驗證權限；全部門禁與完整 CI 通過。已完成（WP-897–904，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.61） |
| S67 資料庫角色分權：訊息能力收緊（G） | 保留期清理的截止時間夾在資料庫時鐘，清空離線佇列與 `SHARE` 屏障只對啟用中的管理員生效，個人顯示覆蓋層併入單一 capability | migration 0201 往前修、DROP 舊簽章，grant reconciliation 收回 runtime 對 `personal_archive_display_changes` 的 `INSERT`，全部節點一起升級；角色 CI 與 db-it 有負向測試；全部門禁與完整 CI 通過。已完成（WP-912，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.63） |
| S68 資料庫角色分權：MUC 第一片（G） | 把房間、本地與外部 affiliation、MUC 封存、origin 准入、保存政策、MUC 顯示覆蓋層與 API 銷毀意圖的寫入與加鎖讀取移到 typed capability，由函式強制唯一的存活房間與擁有者、單一主體、outcast 不能登記暱稱、夾在資料庫時鐘的保存、只對管理員生效的 `SHARE` 屏障、擁有者只能縮短的保存政策與只為 pending 管理員操作寫入的銷毀意圖 | migration 0202 只新增函式，grant reconciliation 收回 runtime 對 8 張表的寫入權限，全部節點一起升級；角色 CI 與 db-it 有負向測試；全部門禁與完整 CI 通過。已完成（WP-913，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.64） |
| S69 資料庫角色分權：叢集 MUC 第二片之一（G） | 把叢集 MUC 的操作日誌、outbox、遞送項目、死信與三張容量表的寫入與加鎖讀取移到 typed capability，由函式強制已配置的事件序號、摘要與分片、有效的 claim token 與租約，以及移入死信的加鎖順序 | migration 0203 只新增函式，grant reconciliation 收回 runtime 對 7 張表的寫入權限，全部節點一起升級；角色 CI 與 db-it 有負向測試；全部門禁與完整 CI 通過。已完成（WP-914，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.65） |
| S70 資料庫角色分權：叢集 MUC 第二片之二（G） | 把叢集 MUC occupancy 的寫入與加鎖讀取移到 typed capability，由函式強制持久 affiliation、房間設定與容量、已配置的 occupancy epoch、精確列與擁有節點，以及整房撤銷所需的操作紀錄 | migration 0204 只新增函式，grant reconciliation 收回 runtime 對這張表的寫入權限，全部節點一起升級；0205 依審查讓加入鎖住房間再計算容量、設定套用撤銷 outcast；角色 CI 與 db-it 有負向測試；全部門禁與完整 CI 通過。已完成（WP-915、WP-916，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.66） |
| S71 資料庫角色分權：PubSub／PEP 第一片（G） | 把 PEP 節點、項目與訂閱的寫入與加鎖讀取移到 typed capability，由函式強制啟用中的擁有者、節點設定的保存與 `max_items` 裁剪、與 JID localpart 相符的綁定帳號、每個節點的訂閱上限，以及由名冊推導的訂閱撤銷 | migration 0206 只新增函式，0207 依審查讓插入訂閱自己取節點的 audience advisory lock，grant reconciliation 收回 runtime 對這三張表的寫入權限，全部節點一起升級；節點與儲存配額、存取判定仍在 runtime；角色 CI 與 db-it 有負向測試；全部門禁與完整 CI 通過。已完成（WP-917、WP-918，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.67） |
| S72 資料庫角色分權：反濫用第一片（G） | 把檢舉、證據與申訴的寫入與加鎖讀取移到 typed capability，由函式強制啟用中的檢舉者與申訴者、從檢舉者看得到的封存列推導證據、審核的狀態轉移與每次嘗試的稽核，以及兩個陳述式的清除 | migration 0208 只新增函式，grant reconciliation 收回 runtime 對這三張表的寫入權限，全部節點一起升級；解析 stanza 與證據和被檢舉 JID 的關聯仍在 runtime；角色 CI 與 db-it 有負向與鎖等待測試；全部門禁與資料庫測試通過 |
| S72 資料庫角色分權：反濫用第二片（G） | 把反濫用的 actor 狀態、PoW 挑戰與發放視窗的寫入與加鎖讀取移到 typed capability，由函式強制 actor 狀態的 try-lock 與可重試的忙碌、首次使用列的重新上鎖、只在持鎖時寫入且序號不倒退，以及在與 runtime 相同的容量鎖下判斷發放與全域挑戰上限 | migration 0218 只新增函式並取代兩個 0208 的清除函式，grant reconciliation 收回 runtime 對這三張表的寫入權限，全部節點一起升級；要求、懲罰、金鑰輪替、每個 actor 的上限與清理時間範圍仍在 runtime；清除的保存上限只接受 0 或 30 天以上；角色 CI 與 db-it 有負向、並行與鎖等待測試；全部門禁與完整 CI 通過。已完成（WP-951，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.68） |
| S72 資料庫角色分權：反濫用第三片（G） | 把訊息准入與分片容量計數的寫入與加鎖讀取移到 typed capability，由函式強制只在持有准入鍵鎖時寫入、回收與接受的租約與 payload 檢查，以及在資料庫自取的帳號鎖與分片列鎖下判斷每帳號與每分片上限 | migration 0222 只新增函式，grant reconciliation 收回 runtime 對這兩張表的寫入權限，全部節點一起升級；工作量證明、actor 狀態與候選鍵的選擇仍在 runtime；角色 CI 與 db-it 有負向、並行與鎖等待測試；全部門禁與完整 CI 通過。已完成（WP-952，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.68） |
| S72 資料庫角色分權：反濫用第四片（G） | 把反濫用金鑰部署權威與其歷史的寫入與加鎖讀取移到 typed capability，由函式在與 runtime 相同的部署鎖下強制初始化、開始重疊、封存與退役的前置條件，包括期限與前一金鑰的有效參照檢查 | migration 0223 只新增函式，grant reconciliation 收回 runtime 對這兩張表的寫入權限，全部節點一起升級；選擇轉換與最小重疊秒數仍在 runtime；角色 CI 與 db-it 有負向、並行與鎖等待測試；全部門禁與完整 CI 通過。已完成（WP-953，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.68） |
| S72 資料庫角色分權：反濫用第五片（G） | 把 runtime 對 `audit_log` 的寫入移到 typed capability，由函式檢查動作名稱與 details 的形狀，並由資料庫決定 id、時間與來源位址 | migration 0224 只新增函式，grant reconciliation 收回 runtime 對 `audit_log` 的 `INSERT`，全部節點一起升級；事件內容仍由 runtime 決定；角色 CI 證明 runtime 不能直接寫入或鎖定 `audit_log`，db-it 有負向、並行與鎖等待測試；全部門禁與完整 CI 通過。已完成（WP-954，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.68） |
| S73 資料庫角色分權：保存政策與 legal hold 第一片（G） | 把帳號保存政策、legal hold 與其六張目標表的寫入移到 typed capability，由函式強制本人或管理員才能修改保存政策、非管理員不能延長、啟用中的管理員才能建立 legal hold、對被保全列與範圍主體的加鎖，以及全部目標一次寫入 | migration 0209 只新增函式，grant reconciliation 收回 runtime 對這八張表的寫入權限，全部節點一起升級；天數上下限、文字與目標格式與稽核紀錄仍在 runtime；角色 CI 與 db-it 有負向、鎖等待與單一贏家測試；治理匯出租約與顯示截止點由 0210 移入（WP-961），API 冪等紀錄與准入容量由 0213 移入（WP-962），API 操作日誌、種類與目標由 0216 移入（WP-963），管理執行設定由 0227 移入（WP-964），叢集金鑰部署、節點實例租約與其只能追加的紀錄由 0229 移入（WP-965），部署容量的上限、分片、配置與帳號計數由 0232 移入（WP-966）；全部門禁與完整 CI 通過。已完成（WP-960，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.69） |
| S74 資料庫角色分權：MIX 第一片（G） | 把 MIX 頻道、角色、允許與封鎖清單、邀請與 MUC 鏡像的寫入與加鎖讀取移到 typed capability，由函式在頻道鎖內強制 revision、凍結狀態與角色、建立者配額、至少一位擁有者、一次性邀請與雙邊擁有者的鏡像 | migration 0211 只新增函式，grant reconciliation 收回 runtime 對這 6 張表的寫入權限，全部節點一起升級；actor 由呼叫端傳入，欄位驗證與聯邦守衛仍在 runtime；角色 CI 與 db-it 有負向與並行測試；全部門禁與完整 CI 通過。已完成（WP-930，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.70） |
| S75 資料庫角色分權：MIX 第二片（G） | 把 MIX 參與者、訂閱、偏好與已登記暱稱的寫入與加鎖讀取移到 typed capability，由函式在頻道鎖內強制人數上限、可見度、暱稱、封鎖、白名單與凍結狀態，並在暱稱鎖內檢查暱稱衝突 | migration 0214 新增函式並取代頻道設定函式，grant reconciliation 收回 runtime 對這 5 張表的寫入權限，全部節點一起升級；參與者 JID 由呼叫端傳入，欄位驗證與聯邦守衛仍在 runtime；角色 CI 與 db-it 有負向與並行測試；全部門禁與完整 CI 通過。已完成（WP-931，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.71） |
| S76 資料庫角色分權：PubSub 核心第一片（G） | 把 PubSub 節點、項目、collection 邊與重新導向的寫入與加鎖讀取移到 typed capability，由函式在 runtime 相同的鎖下強制節點與儲存配額、collection 子節點上限，以及發佈模型、payload 大小、`max_items` 裁剪、collection 擁有者與關聯政策 | migration 0215 只新增函式，grant reconciliation 收回 runtime 對這四張表的寫入權限，全部節點一起升級；配額上限仍由呼叫端傳入；角色 CI 與 db-it 有負向與 `lock_timeout` 測試；全部門禁與完整 CI 通過。已完成（WP-919，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.72） |
| S77 資料庫角色分權：MIX 第三片（G） | 把 MIX 頻道事件的寫入與加鎖讀取移到 typed capability，由函式在頻道列鎖內推導發布者、修剪訊息歷史與目前狀態項目、限制 presence 只作用於參與者自己的項目並重驗訊息撤回規則；改暱稱遵守已登記暱稱 | migration 0220 新增函式並取代改暱稱函式，grant reconciliation 收回 runtime 對 `mix_events` 的寫入權限，全部節點一起升級；發布的角色檢查、presence 取捨與 payload 仍在 runtime；角色 CI 與 db-it 有負向、鎖等待與 SKIP LOCKED 測試；全部門禁與完整 CI 通過 |
| S78 資料庫角色分權：PubSub 核心第二片（G） | 把 PubSub affiliations、subscriptions 與 digest queue 的寫入與加鎖讀取移到 typed capability，由函式只讓訂閱者替自己訂閱、只讓擁有者核准待審訂閱與變更 affiliation，並在 runtime 相同的鎖下強制每帳號與每節點訂閱上限、最後一位擁有者與 digest queue 上限 | migration 0228 只新增函式，grant reconciliation 收回 runtime 對這三張表的寫入權限，全部節點一起升級；每帳號訂閱上限、本機網域與 digest 快照的收件者與內容仍由呼叫端傳入；角色 CI 與 db-it 有負向與 `lock_timeout` 測試；全部門禁與 PubSub federation shard 在本機通過 |
| S79 資料庫角色分權：MIX 第四片（G） | 把 MIX 投遞佇列的寫入與加鎖讀取移到 typed capability，由函式在與 runtime 相同的 admission advisory lock 下加總容量並判斷上限、在寫入前為死信重新排入預留容量、以兩段式 SKIP LOCKED 清理事件與序號，並要求交接圍欄的建立與消費持有收件者租約 | migration 0230 只新增函式，grant reconciliation 收回 runtime 對五張投遞表的寫入權限，全部節點一起升級；容量增量、頻道位址、stanza 範本與 SM/BOSH 擁有權檢查仍在 runtime；角色 CI 與 db-it 有負向、advisory lock 等待、圍欄列鎖等待與快照競爭測試 |
| S80 資料庫角色分權：MIX 第四片之二（G） | 把 MIX business intent、聯邦 IQ 結果與來源撤回事實的寫入與加鎖讀取移到 typed capability，由函式要求頻道存在並以 `FOR SHARE` 回傳既有承諾、在 runtime 原本的每鍵 advisory lock 下查詢與寫入聯邦結果、只在持有兩把排他來源鎖時記錄撤回事實 | migration 0231 只新增函式，grant reconciliation 收回 runtime 對三張表的寫入權限（含 `mix_source_retractions` 原有的 `INSERT`），全部節點一起升級；actor、請求摘要、回應內容與來源鎖的取得仍在 runtime |
| S81 資料庫角色分權：MIX 第五片之一（G） | 把 MIX PAM 成員投影與其訂閱列的寫入與加鎖讀取移到 typed capability，由函式檢查請求者就是帳號本身、在帳號容量鎖與每成員 advisory lock 下開始加入或離開、只經帶有請求 id 的待處理 PAM 操作完成或回滾、本機頻道成員複製參與者的暱稱與節點 | migration 0233 只新增函式，grant reconciliation 收回 runtime 對兩張表的寫入權限，全部節點一起升級；操作日誌的先前狀態、節點驗證與暱稱準備仍在 runtime |
| S82 資料庫角色分權：MIX 第五片之二（G） | 把 MIX PAM 操作日誌的更新與加鎖讀取移到 typed capability，由函式要求成員已解決才轉為 terminal、過期限才進入對帳、固定 90 秒結果租約、以已儲存的重試次數計數並在第 20 次轉入死信 | migration 0234 只新增函式，grant reconciliation 收回 runtime 對此表的更新權限，全部節點一起升級；回應 XML 與摘要仍在 runtime |
| S84 資料庫角色分權：管理員 actor 綁定第一片（G） | 把 legal hold、治理匯出、清空離線佇列與 MUC／帳號保存政策的 capability 綁定到呼叫端的 REST API session bearer，並行的登出、停用或撤除管理員會等待或使呼叫被拒 | migration 0236 刪除舊簽章並重建，grant reconciliation 授予新簽章，全部節點一起升級；其餘 REST capability 與 5 個 `SHARE` 屏障留待下一片，XEP-0133、C2S 與工作器的 actor 仍由呼叫端傳入 |
| S85 資料庫角色分權：管理員 actor 綁定第二片（G） | 把邀請、審核、runtime 設定、手動對帳、帳號狀態、憑證撤銷與上傳死信重試的 capability 綁定到呼叫端的 REST API session bearer，5 個管理員 `SHARE` 屏障改為私有 | migration 0237 刪除舊簽章並重建，grant reconciliation 授予新簽章並收回屏障的 runtime 權限，全部節點一起升級；帳號擁有者的 REST 操作仍以摘要授權，XEP-0133、C2S 與工作器的 actor 仍由呼叫端傳入 |
| S86 資料庫角色分權：帳號擁有者 actor 綁定（G） | 把改密、復原世代、passkey、OMEMO 復原與 session hold 的 capability 綁定到呼叫端的 REST API session bearer，runtime 角色不在語句日誌記錄綁定參數 | migration 0238 刪除舊簽章並重建，grant reconciliation 授予新簽章，全部節點一起升級後執行一次角色 reconciliation；XEP-0133、C2S 與工作器的 actor 仍由呼叫端傳入 |
| S87 資料庫角色分權：認證授權隔離與串流憑證（G） | 把 API session、FAST token 與 SCRAM 升級的發出改為消費獨立 `northstar_auth` 登入的一次性授權，串流改密移到該登入，XEP-0133 指令 session 綁定該登入發給串流的憑證 | migration 0239、0240 刪除舊簽章並重建，營運先建立 `northstar_auth` 角色與 `auth_database_url`，全部節點一起停機升級後執行角色與授權 reconciliation；C2S 的其他操作與工作器的 actor 仍由呼叫端傳入 |
| S88 資料庫角色分權：API 操作日誌的 actor 綁定（G） | API 操作日誌的入列與兩個取消要求管理員自己的 bearer，資料庫寫入證明過的 actor 與 generation | migration 0241 刪除舊簽章並重建，grant reconciliation 授予新簽章，全部節點一起升級；C2S 的其他操作的 actor 與註冊的政策參數仍由呼叫端傳入 |
| S89 資料庫角色分權：註冊的授權與政策（G） | 註冊改為消費 `northstar_auth` 的一次性註冊授權，邀請要求與每小時上限移到只有該登入能改的 `registration_policy`，邀請在資料庫內雜湊 | migration 0242 刪除舊簽章並重建，政策以需要邀請的保守值建立，grant reconciliation 授予新簽章，全部節點一起升級，啟動時由 auth 連線池套用設定；C2S 的其他操作的 actor 仍由呼叫端傳入 |
| S90 資料庫角色分權：C2S MUC actor 綁定串流憑證（G） | MUC 的 affiliation、設定、主題、角色、撤回、銷毀、建立房間與本地加入要求同一交易內以串流憑證證明的 actor，本機網域由 migrator 記錄，0240 的輔助函式改為 `FOR KEY SHARE` | migration 0243 以 `CREATE OR REPLACE` 改寫、簽章不變，grant reconciliation 授予新的授權函式，全部節點一起升級（舊節點不證明 actor，變更會被拒）；PEP、PubSub、MIX 與檢舉建立的 actor 仍由呼叫端傳入 |
| S91 資料庫角色分權：C2S PEP 與 PubSub actor 綁定串流憑證（G） | PEP 的擁有者與本地訂閱者、PubSub 的本機 actor 要求自己的串流憑證，其他網域的 actor 不得帶憑證 | migration 0244 移除 24 個舊簽章並以尾端的憑證參數重建，grant reconciliation 授予新簽章，全部節點一起升級（舊節點以舊簽章呼叫會失敗）；MIX 與檢舉建立的 actor 仍由呼叫端傳入 |
| S92 資料庫角色分權：C2S MIX actor 綁定串流憑證（G） | MIX 的本機 actor、以參與者 UUID 指定的參與者與 MIX-PAM 的帳號要求自己的串流憑證，其他網域的 actor 不得帶憑證 | migration 0245 移除 18 個舊簽章並以尾端的憑證參數重建，grant reconciliation 授予新簽章，全部節點一起升級；檢舉與申訴建立仍採信呼叫端的帳號（S93 改綁 bearer） |
| S93 資料庫角色分權：檢舉與申訴建立綁定 REST bearer（G） | 檢舉與申訴的建立要求檢舉者自己的 REST bearer，兩個檢舉列鎖不再授予 runtime | migration 0246 移除兩個舊簽章並以尾端的 bearer 參數重建，grant reconciliation 授予新簽章並收回兩個列鎖，全部節點一起升級；證據快照仍由 runtime 從 stanza 解析 |
| S94 資料庫角色分權：本機網域判定折疊網域的寫法（G） | 大小寫、全形或結尾多一個點的本機網域仍算本機、要求串流憑證，資料庫看不出是正規形式的遠端網域一律拒絕 | migration 0247 以相同簽章重建私有的 `northstar_jid_is_hosted` 並新增兩個私有輔助函式，不需 grant 變更，可滾動升級（Rust 不變）；遠端 actor 本身仍採信 S2S 層 |
| S95 資料庫角色分權：S2S 與元件的對端網域憑證、MUC 遠端分支（G） | 入站 S2S 連線完成 dialback 或 SASL EXTERNAL、元件完成 XEP-0114 握手或 XEP-0225 bind 後，`northstar_auth` 登入替該連線簽發對端網域憑證（只存摘要，記錄驗證過的網域、連線與節點，斷線、解除 bind 或租約過期即失效）；遠端 MUC actor 的授權、聯邦建房與聯邦 occupancy 都要求這個憑證 | migration 0248 新增兩張表與十個函式並以相同簽章重建三個 MUC 函式，舊節點對遠端 actor 不帶憑證會被拒絕，全部節點一起升級；PubSub、PEP 與 MIX 的遠端分支在 S96 處理 |
| S96 資料庫角色分權：PubSub、PEP 與 MIX 的遠端分支（G 完成） | 遠端 PubSub、PEP 與 MIX actor 也要出示請求所經連線的對端網域憑證；設計 11.3 與 12.5 列為綁定的 capability 都要求資料庫證明過的 actor | migration 0249 以相同簽章重建四個私有證明函式，不需 grant 變更，舊節點對遠端 actor 不帶憑證會被拒，全部節點一起升級；殘餘（payload 驗證、聯邦政策、不綁定列）記在 `ARCH-DB-ROLE` |
| S97 叢集故障競態的單機證據（H 第一部分） | `ARCH-CLU` 與 `ARCH-CLU-DEGRADE` 的每條宣稱都對應到程式與測試（[叢集故障證據](cluster-fault-evidence.zh-TW.md)）；兩個程序實例共用一個 PostgreSQL，以注入點、後端取消與終止及在 COMMIT 前後切斷連線重現直訊提交與撤銷 worker 的故障競態 | 單機能證明的宣稱都有確定性的 db-it 測試並在 CI 執行；COMMIT 結果未知時不再遺留無人路由的 live 預留；需要隔離 VM 的項目留在 K 的 `EXT-CLUSTER`，兩項都不關閉 |
| S98 跨節點可靠事件：MUC groupchat 的序號與補洞（H 第二部分第 1 片） | 每種跨節點事件都有寫明的分類與收斂路徑（[叢集跨節點事件的可靠性](cluster-reliability.zh-TW.md)）；一般 MUC groupchat 遺失 Redis 信封時，收件節點在幾秒內從封存補送，同一個連線不會收到兩次 | migration 0250 新增每房間序號與只存序號和封存列 id 的事件紀錄（15 分鐘），五個 runtime capability 有上限；舊節點忽略信封的新欄位，可逐台升級；沒有封存的 groupchat 與游標建立前遺失的信封不補送 |
| S99 跨節點可靠事件：名冊推送與訂閱請求的對帳（H 第二部分第 2 片） | 遺失的名冊推送約 30 到 90 秒內從 journal 補上，已上線資源沒收到的訂閱請求在建立約 60 到 90 秒後重播，同一個連線不會收到兩次 | migration 0251 新增一個有上限的 runtime 讀取（每次 512 個帳號，不回傳請求內容），不需新表；可逐台升級；subscribed／unsubscribe 通知本身與沒有 `id` 的重複請求見殘留 |
| S100 跨節點可靠事件：MUC 私訊、voice 請求與拒絕邀請的 outbox（H 第二部分第 3 片） | 送到其他節點的私訊、voice 請求與拒絕邀請在 Redis 遺失時於 120 秒內重送，同一條連線最多收到一次 | migration 0252 新增有上限的 outbox 與接收者清單（不對任何角色開放）與五個 runtime capability；確認寫在 PostgreSQL，不改叢集信封版本，舊節點不收 outbox 投遞，可逐台升級；已交給連線之後遺失、outbox 不收與逾時的投遞見殘留 |
| S101 跨節點可靠事件：幽靈上線以工作階段租約收斂（H 第二部分完成） | 經叢集傳來的同網域聯絡人離線遺失時，最長約三分鐘內顯示離線；每種跨節點事件的最終分類寫在設計文件第 8 節 | migration 0253 新增一個有上限的 runtime 讀取（每次 2,048 個 full JID，只回傳存活的），presence 內容仍不持久；可逐台升級；聯邦聯絡人與其他殘留見 `ARCH-CLU-VOLATILE` |
| S102 PubSub 與 PEP 通知送到每個持有資源的節點（H，殘留 R3） | 收件者的資源分散在多個節點時每個節點都收到通知；送到 bare JID 時只交給可用且優先權非負的資源，presence-based 的 show 過濾也套用到其他節點 | 不需 migration，叢集協定版本不變；同一協定版本內滾動更新期間舊節點不套用 show 過濾；某個節點失敗而另一個已接受時不重試整列（設計 4.8 的 D26、D27） |
| S103 兩個真實程序的故障證據（H 第三部分） | CI 以兩個真實 `northstar-server` 程序證明：遺失的 groupchat、MUC 私訊、名冊推送、訂閱請求與 unavailable presence 都由收件節點補送且只送一次；`durable_direct_only` 下 Redis 停止時只有 bare chat 進入 spool，LISTEN 中斷也不影響，恢復後送到另一個程序上的原連線 | 只改測試夾具與驅動程式，產品程式不變；遺失在夾具的 Redis TLS 前端注入，官方建置不含測試掛鉤；需要隔離 VM 的項目仍屬於 K 的 `EXT-CLUSTER` |
| S104 移除兩個 RustSec 例外（J） | SQLx 0.9.1 與 `object_store` 0.14.3 讓 `cargo audit` 與 `cargo deny` 只剩 RUSTSEC-2026-0543（chrono）一個例外 | 版本由使用者批准；產品程式不變；chrono 在 `object_store` 移除之前仍是例外 |
| S105 0.3 的使用者可用性 | 網頁端與 Gajim 2.6.0 從註冊到群組都能實際使用；對話在重新整理後仍在 | 首次使用即信任與瀏覽器內的密封訊息紀錄放寬了兩個安全預設，已寫入 README；migration 0254 記錄可恢復串流已收到的名冊版本，可逐台升級；沒有相依套件或叢集協定變更；不取代 `EXT-CLIENT` |
| S106 0.3 發佈前的登入、邀請與架設 | 陌生人不能把帳號鎖在門外；忘記密碼可由管理員處理；依安裝說明能架起可用的公開伺服器，CI 每次都實際架設一次 | 新部署預設需要邀請碼；migration 0255 可逐台升級；管理頁可綁定非 loopback 位址，但必須設定受信任的 proxy 與 gateway token；沒有相依套件或叢集協定變更 |
| S107 0.3 的公開部署測試 | 依說明架設的公開伺服器能與 Prosody、ejabberd 互通；原生用戶端安靜時不斷線，改密碼與聯絡人變更的結果正確；協定整合測試也以正式的資料庫登入執行 | migration 0256 可逐台升級；S2S 接受只有 `serverAuth` 的憑證，C2S 用戶端憑證規則不變；沒有相依套件或叢集協定變更 |

與其他計劃的關係：模組化執行計劃的 C1（PubSub）與 C2（MAM）是語義上的重構，在對應上下文搬進新 crate 後於新
結構中進行；D1 由 S18 與 S30 吸收；R1–R3 不受影響。

## 6. 執行與驗收

沿用[工程結構藍圖](engineering-structure.zh-TW.md) §6 的協議：架構負責人撰寫規格、以腳本完成機械搬移並先提交、
依序執行 cargo；agy 只補匯入、可見性、port 接線與門禁；每個 WP 在獨立 worktree 中進行。每個階段的退出檢查：

- `cargo fmt --check`、`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`；
- 測試名稱依對應後與基準相同，`cargo test --workspace --all-targets --all-features --locked` 全部通過；
- crate 依賴圖門禁與其餘門禁通過；離線 CI 全部通過；
- 推送 dev 後 GitHub CI 全綠；根 crate 行數只減不增。

## 7. 風險與對策

| 風險 | 對策 |
| --- | --- |
| 搬移時改到交易或鎖順序 | SQL 與交易邊界逐字搬移；跨上下文交易集中在 `northstar-workflows` 並列入清單；保留既有並行與鎖順序測試 |
| 上下文之間出現循環 | 消費者擁有 port，上下文之間只共享 core 值型別；Cargo 本身拒絕 crate 循環 |
| 建置時間 | S16 記錄基準（[工程結構藍圖](engineering-structure.zh-TW.md) 5.12）；拆分後可平行與增量編譯，預期改善；每個階段比較一次 |
| 門禁大量修改 | 每個 WP 列出受影響門禁；邊界一旦由 crate 圖保證就刪除對應的字面檢查 |
| 文件與證據路徑失效 | 現行文件隨階段更新；`docs/evidence`、`docs/handoff`、`recovery` 是歷史紀錄，不改寫 |
| 規模過大、階段拖長 | 每個階段都可獨立上線；任何時點中止，系統都是全綠且結構比前一階段清楚 |
