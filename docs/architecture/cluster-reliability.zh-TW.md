# 叢集跨節點事件的可靠性（路線圖 H 第二部分，`ARCH-CLU-VOLATILE`）

狀態：盤點與設計（WP-990，2026-12-21）。分片的實作狀態以本文第 6 節、
[KNOWN_ISSUES](../KNOWN_ISSUES.md) 的 `ARCH-CLU-VOLATILE` 與
[工程結構藍圖](engineering-structure.zh-TW.md) 5.94 起的各節為準。

本文只談設定 `REDIS_URL` 的同網域叢集（[CLUSTERING](../CLUSTERING.md)，仍是 Experimental）。
單節點部署沒有跨節點的傳輸，下文的「遺失」都不會發生。

本文不承諾「叢集零遺失」或「精確一次」。Redis、TCP socket 與 PostgreSQL 之間沒有分散式交易，
寫入 socket 後、確認前的程序死亡仍可能造成重複；下文的「補送」是「偵測到遺失後自動再送一次」，
「不重複」只指同一條連線不會因補送而收到同一個事件兩次。

## 1. 傳輸原語

| 原語 | 行為 | 程式位置 |
| --- | --- | --- |
| Redis 簽章信封，不等確認 | `publish_signed` 送到目的節點的 `node:{id}` 頻道；沒有訂閱者時送出端記為控制平面失敗；信封 10 秒過期；收端不回 ACK | `northstar-cluster/src/publisher.rs:187` |
| Redis 簽章信封，請求／確認 | 帶 `request_id` 與 `ack_nonce`，送出端最多等 2 秒（`DELIVERY_ACK_TIMEOUT`）等相關的 `NodeDeliveryAck`；待確認上限 4,096 | `node_delivery.rs:595`、`publisher.rs:230`、`lib.rs:124,134` |
| PostgreSQL outbox 加輪詢 | 事件與受眾在業務交易內寫入，worker 依租約認領、確認後結算，失敗退避重試、過期轉死信 | `muc_outbox.rs`、PubSub `delivery.rs`、MIX `mix_outbox.rs` |
| PostgreSQL `LISTEN` | 一個專用 `PgListener` 聽 `northstar_sm_authority_v1`、`northstar_mix_delivery_v1`、`northstar_account_revocations`、`northstar_direct_spool_wake_v1`；重新連線的空窗喚醒所有消費者 | `northstar-workflows/src/authority_listener.rs:48` |

信封大小上限 2 MiB，對端最多 128 個節點。叢集確切契約：訊息第 14 版、每收件者控制第 15 版
（`ExactControl` 指名帳號、驗證 generation 與確切連線，收端重驗，不退回 bare JID）。

## 2. 盤點

「持久」欄說的是跨節點傳送之前 PostgreSQL 裡已有什麼；「收斂」欄是遺失後讓使用者看到正確狀態的路徑。

### 2.1 一對一訊息與信號

| 事件 | 傳輸 | 持久 | 遺失時使用者看到 | 收斂 |
| --- | --- | --- | --- | --- |
| 可儲存的 `chat`／`normal` 訊息（`DirectDelivery` + `DurableC2s`） | 請求／確認 | 先提交離線 spool 列，同交易寫入每個活節點一列的 `direct_spool_wake_outbox`（0155） | 延遲，不遺失 | wake outbox（NOTIFY + 1 秒輪詢）、bind／resume 重播、對帳後的重播；可封存的也進 MAM |
| 明確 `no-store` 與 volatile 訊息 | 請求／確認 | 無 | 訊息遺失；降級時寄件者收到 `wait/service-unavailable` | 無（寄件者選擇不儲存） |
| chat states（typing）、`<received/>`、chat markers | 請求／確認（signal-only，`Volatile`） | 無，不封存 | 「輸入中」卡住到下一個 chat state 或用戶端逾時；少一個送達／已讀標記 | 下一個 chat state；用戶端逾時 |
| Carbons 副本（XEP-0280，送出與收到） | 請求／確認；缺確認只計數 | 副本本身沒有；原訊息若可封存就在寄件者／收件者的 MAM | 另一台裝置線上時沒即時看到該訊息 | 該裝置的 MAM 查詢（見 4.4） |
| 確切 IQ 交接（送到另一節點的資源） | 請求／確認 | 無 | IQ 逾時 | 用戶端重試 |
| XEP-0357 Push 通知到另一節點的服務 JID | 請求／確認，第一個接受的節點即停 | 無 | 少一則推播 | 無 |

### 2.2 名冊、政策與 presence

| 事件 | 傳輸 | 持久 | 遺失時使用者看到 | 收斂 |
| --- | --- | --- | --- | --- |
| 名冊推送（`RosterPush`，帶 `roster_version`） | 請求／確認，失敗不重試 | 名冊變更與 `roster_change_log` journal 先提交 | 另一台裝置上的名冊項目過時 | 下一次推送發現版本缺口時以 journal 修補（`roster_sync.rs:211`）；否則只有用戶端帶 `ver` 重新取名冊或重新連線。**沒有週期性檢查**，最後一筆遺失的推送可以無限期過時 |
| 封鎖清單推送（`BlocklistPush`） | 請求／確認 | 封鎖清單修訂 journal（0165） | 封鎖清單過時 | 每個 session 30 秒一次的 journal 對帳（`fanout/pushes.rs:18`） |
| 隱私清單推送（`PrivacyPush`） | 請求／確認 | 清單在 PostgreSQL，沒有推送 journal | 用戶端快取的清單定義過時；伺服器端的執行已是最新 | 用戶端重新取清單 |
| 封鎖造成的 presence（`BlockingPresence`） | 請求／確認；listener 內的單收件者轉送不等確認 | 封鎖清單已提交；presence 不持久 | 被封鎖者仍看到上線（或解除封鎖者看到離線） | 使用者下一次 presence 廣播 |
| 訂閱 presence（subscribe、subscribed、unsubscribe、unsubscribed） | 請求／確認，結果被忽略 | `roster_items`（ask／subscription）、`roster_change_log`；subscribe 另寫 `pending_presence_subscriptions`（含完整 stanza） | subscribe：收件者這次登入期間看不到授權請求；其餘三種：通知遺失，但名冊狀態另經名冊推送 | 待處理請求在收件者下次 bind／上線時重送（`replay.rs:399`）；請求者的 ask 在其下次上線時重送 |
| 一般上線／離線廣播（`AvailablePresence`／`UnavailablePresence`） | 請求／確認，每個確切路由 | 不持久（Redis 的 `session_presence` 只用於排序，TTL 900 秒） | 聯絡人的狀態過時 | 來源的下一次廣播；聯絡人重新登入時 probe 得到 `CurrentPresenceReplay` |
| presence probe 與其回覆 | 請求／確認 | 無 | 登入後聯絡人顯示離線 | 來源的下一次廣播 |
| directed presence | 確切路徑請求／確認；舊路徑不等確認 | 無 | 收件者仍看到寄件者上線 | 下一個 directed presence |
| 工作階段結束時的 unavailable（`TeardownUnavailable`） | 請求／確認，程序內重試 2 次 | 受眾由一個 PostgreSQL 陳述式擷取；投遞不記錄 | 聯絡人看到「幽靈上線」 | 使用者下次登入後再登出、或聯絡人重新登入；**沒有有界的收斂** |
| 聯邦進來的 presence（`FederatedInboundPresence`） | 請求／確認 | 只有聯邦待處理訂閱（`federated_presence_pending`） | 遠端聯絡人狀態過時 | 遠端伺服器的下一次 presence |

### 2.3 MUC

| 事件 | 傳輸 | 持久 | 遺失時使用者看到 | 收斂 |
| --- | --- | --- | --- | --- |
| groupchat 訊息（`MucBroadcast`，第 2 版信封，每信封最多 512 個路由） | 不等確認 | 可封存時 `muc_messages` 一列；受眾在准入交易內擷取，但沒有每收件者紀錄 | 那個節點上的房客少一行訊息 | 只有用戶端自己查 MUC MAM 或重新加入取歷史 |
| 作者撤回（XEP-0424 經房間） | 不等確認（與 groupchat 同路徑） | 撤回列 | 其他節點的房客仍看到被撤回的訊息 | MUC MAM 顯示覆蓋層 |
| MUC 私訊、voice 請求、拒絕邀請（`MucPrivate`） | 不等確認，送到房間的每個活節點 | 無 | 私訊無聲消失 | 無 |
| 房內狀態變更 presence（`muc_presence`） | 不等確認 | occupancy 在 `cluster_muc_occupancies`；presence XML 不持久 | 房客的 show／status 過時 | 該房客的下一個 presence |
| 加入、離開、改暱稱、角色、踢出、affiliation、設定、主題、銷毀、審核撤回（`MucOperationWake` + `cluster_muc_*` outbox） | wake 不等確認；投遞來自每秒輪詢的 outbox | 操作、不可變受眾與 outbox 同交易提交（0094、0203） | 延遲 | outbox 重試（指數退避、7 天 TTL、30 天死信）；重複時帶相同事件 ID |
| 中介邀請 | 請求／確認 + 持久契約 | members-only 房間的成員授權與本機離線列同交易 | 延遲 | spool 重播 |
| 過期的 SM 工作階段仍在房內（`sm_muc_teardown`） | 請求／確認到每個房間節點 | SM teardown 租約 | 幽靈房客 | 租約重試 |

### 2.4 工作階段與帳號圍欄

| 事件 | 傳輸 | 持久 | 遺失時 | 收斂 |
| --- | --- | --- | --- | --- |
| 帳號撤銷（改密、停用、刪除） | 請求／確認 + `account_revocation_outbox`（每個節點程序一列，0144） | 是 | 舊登入短暫留著 | outbox（NOTIFY + 1 秒輪詢）＋30 秒 generation 掃描 |
| 指定連線的終止 | 請求／確認，帶結果 | 路由權威在 PostgreSQL | 操作者收到錯誤 | 操作者重試 |
| SM 工作階段 teardown | 請求／確認 | SM teardown 租約 | 工作階段多留一會 | 租約重試 |
| XEP-0388 user agent 取代 | 請求／確認 | 裝置 epoch | 舊裝置多留一會 | 30 秒維護掃描 |

### 2.5 PubSub、PEP 與 MIX

| 事件 | 傳輸 | 持久 | 遺失時 | 收斂 |
| --- | --- | --- | --- | --- |
| PubSub／PEP 事件通知 | 請求／確認 | `pubsub_event_outbox` 每收件者一列，在變更交易內 | 延遲 | outbox 重試、7 天 TTL、死信；本站收件者在任何節點都沒有連線時，超過可恢復連線的時間（預設六分鐘）後放棄 |
| MIX 投遞 | 請求／確認，確認要帶 socket／SM／BOSH 已接手的證明 | `mix_delivery_*` outbox | 延遲 | outbox 重試 |

觀察（盤點時不在本工作範圍）：PubSub 通知送到 bare JID 時，本機有任一資源接受就不送遠端節點，遠端節點中
第一個接受的就停止（`notification_delivery.rs:162`），所以分散在多節點的資源不一定都收到。這是投遞
語義，不是遺失；S102 依 4.8 修正。

## 3. 分類原則（已決定）

1. **使用者內容與持久狀態的變更**（groupchat 訊息、名冊推送、訂閱狀態變更、邀請等）：可靠送達，
   或能偵測遺失並自動補送。
2. **瞬態狀態**（一般 presence 廣播、chat states／typing、MUC presence）：基於隱私不持久化內容，維持
   best-effort，但寫清楚收斂路徑並確認真的會收斂。
3. **高扇出的事件**（MUC groupchat）：每個（房間, 節點）一個序號／游標，從既有的持久 archive 或事件紀錄
   補洞，不做每個收件人一列。低扇出、每收件人一份的事件再評估有界的收件人快照 outbox、穩定 ID 與 ACK。
4. **Carbons 與其他已在使用者 MAM 內的內容**：評估靠 MAM 同步是否足夠。

## 4. 設計與決定

### 4.1 MUC groupchat：每房間序號、每節點游標、從封存補洞

**做法。**

- 新表 `muc_groupchat_sequences(room_id, last_sequence)` 與事件紀錄 `muc_groupchat_ledger(room_id,
  sequence, message_id, created_at)`。准入交易在取得房間授權鎖之後、擷取受眾之前呼叫
  capability 分配下一個序號：序號列的列鎖持有到提交，所以同一房間的序號順序就是提交順序，回滾的交易
  不留下空號。紀錄只存序號與封存列的 id，不存內容；沒有封存的訊息（房間關閉 logging、`no-store`、
  不合封存條件）也分配序號，紀錄的 `message_id` 為空。分配函式只接受同一房間、本交易剛寫入的封存列
  （`xmin` 等於目前交易），所以 runtime 不能把別的訊息掛到序號上。
- 加入（與 SM resume 的接手）在同一交易內以 `FOR SHARE` 讀序號列，得到加入時的序號 J，與加入的歷史
  投影在同一個交易快照。序號列的鎖保證：J 之前提交的訊息若有擷取到這個房客，序號一定 ≤ J（由加入的
  歷史處理）；J 之後的訊息一定擷取到這個房客。
- 第 2 版 groupchat 信封加上 `groupchat` 欄（房間 id 與序號），只有本次准入分配了序號才帶。
- 每個節點為每個本地房客（房間、occupancy epoch；串流在另一條連線恢復後仍是同一個）保留一個游標：
  `delivered_through` 與其上的少量已送序號。即時投遞與補送都先問游標：已送過就丟掉。房客路由消失時
  游標一起移除；游標不寫入資料庫，節點重啟時房客本來就要重新加入。
- 節點的 `muc-groupchat-repair` worker 每 2 秒批次讀取本地有游標的房間的 `last_sequence`
  （每次最多 256 個房間）。某個路由落後同一個目標超過一次檢查（約 2 秒，讓亂序與在途的信封先到）
  就補洞：以 capability 讀取（房間, 序號區間）的紀錄與封存列，每次最多 256 個序號，依序對該路由投遞
  `set_to` 之後的封存 stanza，加上 XEP-0203 `<delay/>`（`stamp` 為封存時間、`from` 為房間），封鎖
  判斷與即時投遞相同。
- 沒有封存列（`message_id` 為空、已被保存期刪除、已被撤回或有顯示變更）的序號不補送，計入
  `xmpp_cluster_muc_groupchat_unrecoverable_total` 並推進游標。補送與丟掉的重複分別計入
  `xmpp_cluster_muc_groupchat_repaired_total` 與 `xmpp_cluster_muc_groupchat_duplicates_dropped_total`；
  游標之上的已送序號超過 512 個時直接跳過空洞並計入 `xmpp_cluster_muc_groupchat_gaps_skipped_total`。

**決定。**

- D1：序號放在獨立的表而不是 `muc_rooms`，避免把房間列從 `FOR SHARE` 升級成 `FOR UPDATE` 的死鎖
  （兩個持有房間 share 鎖的准入互相等待升級）。鎖順序固定為房間 → 序號列。
- D2：補送來源只用既有的 MUC 封存，不為沒有封存的訊息另存內容。關閉 logging 的房間是使用者的隱私選擇，
  這類訊息遺失時只能偵測與計數，不補送。
- D3：被撤回或審核過的訊息不補送原文。撤回本身也是一則序號：作者撤回與即時處理的審核撤回在准入
  交易內分配序號，遺失時從封存補送撤回 stanza；走持久 outbox 的管理事件照舊由 outbox 負責。
- D4：補送的訊息可能晚於後一則到達，所以加 `<delay/>` 讓用戶端依時間排序。
- D5：事件紀錄保留 15 分鐘，每個房間最多 10,000 列，清理 capability 每次最多刪 5,000 列。補洞讀不到
  的舊序號（紀錄已清理）視為不可補送並推進游標，所以落後超過保留期的路由不會卡住。
- D6：游標只在記憶體。只有本節點的加入流程以加入交易內的序號登記游標；其他方式出現的本地路由（例如
  從別的節點 SM resume 過來的路由）在收到第一個序號時才建立游標，起點是該序號減一。同一節點上的 resume
  沿用原來的游標（WP-1082），交接時亂序到達的較早序號不會被當成重複。暫停期間的訊息照舊由 SM 佇列
  負責；跨節點 resume 的暫停空窗與第一個收到的序號之前遺失的信封不會補送（殘留 R2、R6）。登記後
  30 秒內還沒成為本地路由的游標（加入失敗）會被清掉。
- D7：補洞每次批次讀取有上限，觸發條件是持續落後，所以一個慢節點不會讓資料庫在每個信封上做讀取。

### 4.2 名冊推送與訂閱請求：以既有持久狀態做週期性對帳

名冊與待處理訂閱請求本來就是持久狀態，而且有穩定的識別（名冊版本、請求者帳號），不需要另建 outbox。

**做法。**

- 叢集節點的 `roster-reconcile` worker 每 30 秒一輪：收集本地已要求名冊或已上線的資源，以 capability
  `northstar_roster_reconcile_heads` 批次讀取帳號（每次最多 512 個，帶各自的認證世代）的 `roster_version`
  與「建立至少 60 秒的待處理訂閱請求」摘要（筆數、最新的建立時間、資料庫時間的截止點）。認證世代不符或
  停用的帳號不回傳。
- 名冊：資源的 `RosterSyncGate` 比較讀到的版本與游標。第一次落後只記下（在途的推送多給一輪），下一輪
  仍落後就以既有的推送缺口修補路徑（同一個 repair scheduler）從 journal 補送到該版本，每批最多 512 個
  版本，超過時分批補完，不強迫重新同步；有 flush 進行中時不動。
- 訂閱請求：已上線的資源若摘要和本次上線已處理過的不同，就以既有的待處理請求重播（同樣的隱私與名冊
  政策檢查）只重播截止點以前建立的請求。每個資源在每次上線（availability epoch）記住已送出的請求：
  既有的（來源、請求者、建立時間）鍵，加上新的即時鍵（請求者 bare JID 與 stanza 的 `id`）。叢集對端
  送來的即時請求沒有建立時間，listener 在同一把鎖內投遞並記下即時鍵；重播遇到相同的即時鍵就跳過。

**決定。**

- D8：名冊與訂閱請求不採收件人 outbox：狀態本身就在 PostgreSQL，對帳只是比對版本與鍵；每個資源的
  記憶體只有版本游標、本次上線的已送鍵（即時鍵最多 512 個）與上一次處理的摘要，隨連線一起釋放。
  偵測集中在一個 worker 批次讀取，不是每個資源各自輪詢。
- D9：subscribed、unsubscribe、unsubscribed 的 presence 通知本身不補送：它們改變的名冊狀態（subscription
  與 ask）經名冊推送與上述對帳收斂，用戶端以名冊為準；通知本身遺失列為殘留 R5。
- D10：封鎖清單已有 30 秒對帳，不另做。隱私清單推送維持 best-effort：伺服器端的執行用的是資料庫中的
  清單，過時的只是用戶端快取的定義，用戶端重新取清單即收斂。
- D18：只重播建立至少 60 秒的請求。叢集信封在簽發後 10 秒過期、另容許 5 秒時鐘誤差，所以這時即時副本
  不是已經送到就是永遠不會到，重播不會和晚到的即時副本重複；截止點用資料庫時鐘，不受節點時鐘影響。
- D19：即時路徑只記錄即時鍵、從不因它跳過（同一個請求者可以用同一個 `id` 再請求一次）；只有重播會
  因即時鍵跳過。代價是殘留 R7。

### 4.3 MUC 私訊、voice 請求與拒絕邀請：有界的收件人 outbox

這是低扇出（一個收件路由）的使用者內容，沒有持久來源可補洞，所以採收件人快照 outbox。三者在程式裡走
同一條路（`send_addressed` 與 voice 請求的 `publish`），原本以 fire-and-forget 送到房間的每個節點。

**做法。**

- 新表 `cluster_muc_private_outbox`：穩定 id、房間、確切路由（暱稱、full JID、連線、occupant
  incarnation）、目標節點、是否需要 moderator、真實寄件者、stanza、建立時間、期限（建立後 120 秒）、
  嘗試次數與下次嘗試時間。新表 `cluster_muc_private_receivers` 記錄會確認 outbox 投遞的節點，每個節點
  的 worker 每 30 秒續約 90 秒。
- 寄件節點在路由證明之後呼叫 capability `northstar_muc_private_outbox_enqueue`：路由必須是
  `cluster_muc_occupancies` 裡 active 或 suspended 的確切 occupancy、屬於另一個節點、該節點仍在接收者
  清單上，且全叢集不超過 20,000 列、該目標節點不超過 5,000 列，才插入並回傳目標節點；之後只把帶
  `outbox_id` 的信封送到那個節點，不再送到房間的每個節點。任一條件不成立就照舊 fire-and-forget。
- 目標節點的 listener 投遞後、或確定路由已不存在、角色已不符時，把 id 放進確認佇列；worker 每秒以
  capability 批次確認（每次最多 256 列，只能確認送到本節點的列）。佇列滿了的資源不確認，等重送。
- 任一節點的 `muc-private-outbox` worker 每秒以 `SKIP LOCKED` 認領到期的列（每次最多 64 列），把信封
  重新送到目標節點，下次嘗試延後 2、4、8、16 秒，之後每 16 秒；過期的列不再認領，每 30 秒批次刪除並
  計數。
  認領到路由在本節點的列時不送信封，直接走 listener 的同一條投遞與確認路徑（WP-1016；節點不接受
  自己簽發的信封，原本這種認領只會白費一次嘗試，兩個節點時私訊可能一直送不到）。
- 目標節點以（連線、outbox id）記住最近送過的投遞（每條連線最多 256 個、120 秒），重送遇到相同的
  id 不再投遞，但仍確認。

**決定。**

- D11：私訊內容最多在 PostgreSQL 留 120 秒（或直到確認），比照一對一訊息的 spool；過期刪除不留紀錄。
- D12：只對路由證明時存在的確切路由投遞；房客離開或換連線後當成已處理並確認，不改投新路由。
- D13：本節點的目標不經 outbox（程序內投遞不會在傳輸中遺失）。
- D20：確認寫在 PostgreSQL，不走叢集回覆。這樣不需要改叢集信封的版本，也不必等候回覆；只有在
  接收者清單上的節點才會收到 outbox 投遞，所以還不認得 `outbox_id` 的舊節點不會被重送轟炸，它的
  房客維持原來的投遞方式，可以逐台升級。
- D21：outbox 不收（路由不在、目標節點不確認、outbox 已滿或資料庫錯誤）時退回原本的 fire-and-forget，
  不拒絕使用者的訊息。

### 4.4 Carbons：靠 MAM 同步

**結論：足夠，不另建機制。** 會產生 Carbons 的 `chat` 訊息，只要可儲存就已在使用者的個人 MAM，
而 XEP-0280 的用戶端本來就以 XEP-0313 在重新連線與捲動時補齊。遺失的副本只影響「另一台裝置線上時的
即時顯示」，下一次 MAM 查詢就會出現。不封存的副本（`no-store`、signal-only）本來就不應被保存。
不採 outbox 的理由：副本是同帳號的第二份投遞，另建 outbox 等於為每則訊息每台裝置各存一份，
違反第 3 節的低成本原則，又不比 MAM 多提供任何內容。

### 4.5 瞬態狀態：best-effort 與收斂路徑

| 事件 | 收斂路徑 | 是否確定收斂 |
| --- | --- | --- |
| 上線、離線、directed presence、probe 回覆 | 來源的下一次廣播；聯絡人重新登入時 probe | 來源仍上線時會；來源已離線的「幽靈上線」原本不會，由 4.6 補上 |
| chat states、送達與已讀標記 | 下一個 chat state；用戶端在一段時間沒有新狀態後自行清除 composing（用戶端行為，伺服器不保證） | 只靠用戶端；送達與已讀標記遺失不會補回 |
| MUC 狀態變更 presence | 該房客的下一個 presence；加入、離開與角色變更走持久 outbox | 會：成員組成一定收斂，只有 show／status 可能停在舊值直到下一次變更 |
| 封鎖造成的 presence | 使用者下一次廣播 | 會（使用者再次廣播時） |

### 4.6 幽靈上線：以工作階段租約收斂

離線廣播遺失時，聯絡人會一直看到上線，直到雙方之一重新登入。工作階段是否存在是持久狀態
（`deployment_session_leases`，每個存活或可恢復的工作階段一列，以 full JID 唯一），不必保存 presence
內容。

**做法。** 每個本地資源記住「最近從其他節點收到上線 presence」的聯絡人 full JID（每資源最多 1,000
個）：叢集 listener 把帶來源的確切 presence（上線、目前狀態重播、directed、probe 回覆）交給連線佇列後
記下，收到同一來源的離線（含工作階段結束與封鎖造成的離線）就移除，收到新的上線就把計數歸零。
`presence-liveness` worker 每 60 秒以 capability `northstar_session_leases_alive` 批次查詢這些 full JID
是否仍有未過期的租約（每次最多 2,048 個）；連續兩次查不到的，對該資源送出合成的
`<presence type='unavailable'/>` 並移除。

**決定。**

- D14：只看租約，不看 presence 內容；以 full JID 比對而不是連線 id，因為 SM resume 會換連線但保留
  租約；暫停中的 SM 工作階段仍持有租約，所以不會被誤判離線。
- D15：連續兩次查不到才合成離線，避開登入交接的短暫空窗；從遺失到收斂最長約三分鐘（租約過期最多
  120 秒，加上兩輪檢查）。
- D22：只追蹤經叢集傳來的同網域聯絡人；本節點的聯絡人在程序內投遞不會遺失，聯邦聯絡人沒有本地租約
  可查。

### 4.7 其他

- D16：`no-store` 與 volatile 訊息維持不持久：這是寄件者的選擇，降級時已拒絕而不是默默儲存。
- D17：確切 IQ 交接與 Push 維持現狀：IQ 由請求者逾時重試；Push 是提示，下一則訊息會再推。

### 4.8 PubSub 與 PEP 通知的收件資源（S102，殘留 R3）

**規範。**

- XEP-0060 的事件通知是 `type='headline'` 的訊息（本伺服器一律如此）。RFC 6121 8.5.2.1.1：送到 bare JID 的
  headline 交給**每個**可用（已送出 initial presence）且優先權非負的資源；8.5.3.1：送到 full JID 時交給該資源，
  與它的 presence 無關。
- presence-based delivery（訂閱選項 `pubsub#show-values`，或節點的 `presence_based_delivery`）只交給 `<show/>`
  在清單內的資源；不可用的資源一律不算。
- XEP-0163 的 PEP 通知依 `+notify` 的 entity capabilities 送到各自的 full JID（CAPS 過濾在 outbox 列產生時已
  完成）；明確的 PEP 訂閱照 XEP-0060，可以是 bare JID。

**修正前。**

| 路徑 | 單節點 | 叢集 |
| --- | --- | --- |
| `route_service_message`（一般通知、直接訊息） | 送給該 bare JID 的每個可路由資源，包括尚未送出 initial presence 與優先權為負的 | 本機有任一資源接受就不送遠端；本機沒有時，遠端節點依序嘗試，第一個接受的就停 |
| `route_children` 帶 show 清單（presence-based、digest） | 只看本機資源 | 完全不送遠端；本機沒有符合的資源時整列重試，直到剛好由持有該資源的節點認領 |
| PEP `route_message` | 同一般通知 | 同一般通知 |
| 收件節點的 listener | 把 bare JID 的通知交給本節點每個可路由資源 | — |

一般 C2S 的 headline（`message_delivery/local_targets.rs` 與 `send_to_node_available`）早已依 RFC 6121 只送可用且
優先權非負的資源；PubSub 與 PEP 沒有跟上。

**決定。**

- D23：每個持有收件者資源的節點都收到通知。寄件節點先投遞本機資源，再對 `remote_nodes` 列出的每個節點各送一次，
  不因本機或某個節點已接受就停；每個節點只投遞自己的資源，所以同一條連線不會收到兩次。
- D24：bare JID 的收件資源依 RFC 6121：本機只交給可用且優先權非負的資源；遠端節點以既有的
  `available_nonnegative_only` 要求同樣的條件。full JID 照舊交給該資源。沒有任何符合條件的資源時，outbox 列照舊
  重試到期限（7 天），所以使用者稍後上線仍會收到；只有優先權為負的資源時也是如此，期限到了轉死信。
- D25：presence-based 的通知帶著 show 清單送到遠端節點（信封欄位 `pubsub_show_values`，最多 6 個 XEP-0060 狀態
  值）。收件節點只在 PubSub 事件、volatile 契約、非 Carbons、非確切控制時接受這個欄位，否則整個信封視為格式錯誤；
  它只交給 `<show/>` 在清單內的資源，而且只經通知政策的路徑投遞。
- D26：結算規則不變：任一節點（含本機）接受就確認 outbox 列；全部只因政策抑制而沒有投遞時視為終結；其餘重試。
  某個節點失敗而另一個節點已接受時只記錄警告，不重試整列，否則已收到的連線會再收到一次；這與本機一個佇列已滿、
  另一個資源已接受時的既有行為相同。
- D27：不變更叢集協定版本。同一協定版本（13）內滾動更新時，舊版節點不認得 `pubsub_show_values`，會把
  presence-based 通知交給它的全部資源（不套用 show 過濾）；這只影響訂閱者的狀態偏好，不影響授權或隱私
  政策，全部節點更新後即恢復。

## 5. 不承諾的事

- 叢集零遺失、精確一次：寫入 socket 後、確認前的程序死亡可能重送；補送與即時投遞同時發生時，
  只保證同一條連線不收到兩次，不保證跨連線（例如 SM resume 前後兩條連線）不重複。
- 關閉 logging 的房間、`no-store` 訊息、超過紀錄保留期的落後，遺失只能偵測與計數。
- 名冊與訂閱的對帳、幽靈上線的收斂都有週期，不是即時。

## 6. 分片

每片一個 migration（推送前 fetch 確認編號），新函式遵守 `ARCH-DB-ROLE` 的慣例（`SECURITY DEFINER`、
固定 `search_path`、`REVOKE ... FROM PUBLIC`、capability manifest 與角色 CI 同步更新），並附資料庫或多節點
測試證明遺失後會補送、不重複遞送給同一個連線，以及上限與清理。

| 片 | 內容 | migration | 階段 | WP | 狀態 |
| --- | --- | --- | --- | --- | --- |
| 1 | MUC groupchat 每房間序號、每路由游標、從封存補洞（4.1） | 0250 | S98 | WP-991 | 完成 |
| 2 | 名冊與訂閱請求的週期性對帳（4.2） | 0251 | S99 | WP-992 | 完成 |
| 3 | MUC 私訊、voice 請求與拒絕邀請的收件人 outbox（4.3） | 0252 | S100 | WP-993 | 完成 |
| 4 | 幽靈上線以工作階段租約收斂（4.6） | 0253 | S101 | WP-994 | 完成 |
| 5 | PubSub 與 PEP 通知送到每個持有資源的節點，bare JID 依 RFC 6121（4.8） | — | S102 | WP-995 | 完成 |
| 6 | 兩個真實程序之間的遺失與補送證據（[叢集故障證據](cluster-fault-evidence.zh-TW.md)第 6 節） | — | S103 | WP-996 | 完成 |

## 7. 殘留

- R1：關閉 logging 的房間與不合封存條件的 groupchat 遺失時不補送（D2）。
- R2：跨節點 SM resume 的暫停空窗內遺失的 groupchat 信封不補送（D6）。
- R3：已由 S102 修正（4.8）。仍留下的：某個節點失敗而另一個節點已接受時，失敗節點的資源不會再收到（D26）；
  同一協定版本內滾動更新期間，舊版節點不套用 show 過濾（D27）。
- R4：隱私清單推送、chat states、Carbons 的即時副本、directed presence 維持 best-effort（D10、4.4、4.5）。
- R5：subscribed、unsubscribe、unsubscribed 的 presence 通知遺失時不補送，名冊狀態另經名冊推送收斂（D9）。
- R6：沒有經本節點加入流程登記游標的本地路由，在它收到第一個序號之前遺失的 groupchat 不會被偵測（D6）。
- R7：請求沒有 `id` 或重複使用同一個 `id` 時，同一個請求者在同一次上線期間先送達、被處理後又遺失的第二次請求，對帳會當成已送達而不重播，下次上線時才送到（D19）。對帳重播時若資源的佇列已滿，該請求要等摘要改變或下次上線才再送。
- R8：目標節點已交給連線佇列、確認之後才在連線上遺失的私訊（例如沒有 SM 的 socket 中斷）不會重送，與一對一的即時投遞相同；outbox 不收時（D21）與 120 秒內仍未送達時，該訊息遺失並計數。
- R9：幽靈上線只對經叢集傳來的同網域聯絡人收斂；聯邦聯絡人的離線遺失、SM resume 到另一個節點之前記下的聯絡人，以及以相同 full JID 重新連線但尚未廣播 presence 的聯絡人，仍維持舊的顯示直到下一次 presence。

## 8. 最終分類（S98–S102 之後）

| 事件 | 分類 | 遺失時 |
| --- | --- | --- |
| 可儲存的一對一訊息、PubSub／PEP 事件、MIX 投遞、MUC 管理操作、中介邀請、帳號撤銷 | 原本就可靠（持久 outbox 或 spool）；PubSub／PEP 自 S102 起送到每個持有資源的節點 | 重試或重播 |
| 一般 MUC groupchat 與撤回 | 可靠：每房間序號偵測遺失，從封存補送（S98） | 幾秒內補送；沒有封存的只計數（R1） |
| 名冊推送 | 可靠：週期對帳，從 journal 補送（S99） | 約 30 到 90 秒內補上 |
| 待處理訂閱請求 | 可靠：週期對帳，從待處理列重播（S99） | 建立約 60 到 90 秒後重送（R7） |
| MUC 私訊、voice 請求、拒絕邀請 | 可靠：有界 outbox、PostgreSQL 確認、重送（S100） | 120 秒內重送（R8） |
| Carbons 副本 | best-effort；內容靠使用者的 MAM 同步（4.4） | 用戶端以 MAM 補齊 |
| 一般上線、離線、directed presence、probe 回覆 | best-effort，不持久內容；幽靈上線以租約收斂（S101） | 下一次 presence；離線遺失最長約三分鐘收斂（R9） |
| subscribed、unsubscribe、unsubscribed 通知 | best-effort；名冊狀態經名冊推送與對帳收斂 | 通知本身不補（R5） |
| chat states、送達與已讀標記、MUC presence 與 typing | 刻意 best-effort，不持久 | 下一次狀態；MUC 成員組成經持久 outbox 收斂 |
| 隱私清單推送 | best-effort；伺服器以資料庫中的清單執行 | 用戶端重新取清單（R4） |
| 封鎖清單推送 | 原本就有 30 秒 journal 對帳 | 30 秒內補上 |
| no-store 與 volatile 訊息、確切 IQ 交接、Push 通知 | 刻意不持久 | 寄件者或用戶端重試 |

本設計不承諾叢集零遺失，也不承諾精確一次：每一種補送都有期限與上限，過了就計數並放棄；同一條連線不重複
的保證只在節點程序存活期間成立（游標與已送紀錄在記憶體中）。
