# 叢集故障競態的單機證據（路線圖 H 第一部分）

本文件逐條列出 `docs/KNOWN_ISSUES.md` 中 `ARCH-CLU` 與 `ARCH-CLU-DEGRADE` 的宣稱，標出每條宣稱由哪段程式實作、
目前有哪些測試能重現，以及哪些仍然只能在隔離 VM 證明。這是路線圖 5.8 H 的第一部分（S97，WP-986–989）；
跨節點可靠事件是 H 的第二部分，另行進行。第 6 節是 H 的第三部分（S103，WP-996）：兩個真實 `northstar-server`
程序之間的遺失、補送與降級重播。

範圍：只收「單機可重現」的證據，也就是在同一個 CI job 內，用一個 PostgreSQL、必要時一個 Redis，讓兩個程序
實例（同一網域的兩個已認領 `cluster_node_instances`）共用同一個隔離 schema。非對稱分區、split-brain、滾動升級、
schema expand/contract、managed failover 與 RPO／RTO 屬於路線圖 K 的 `EXT-CLUSTER`，不在這裡做，也不因為這裡的
測試而關閉。

## 1. 怎麼重現

- 套件：`scripts/cluster-fault-db-wsl.sh`，在 `stateful-database-integration` 的 `abuse-delivery` 分片以
  `cluster-faults` 執行，每個測試單獨跑（`--exact --test-threads=1`），失敗時保留完整輸出與當下的
  `pg_stat_activity`。
- 測試：`tools/northstar-db-it/src/cluster/`。
  - `fixture.rs`：建立隔離 schema，依啟動權威的順序調和金鑰部署並認領 `node-a`、`node-b` 兩個實例；
    以組合根相同的綁定（`src/node/adapters/cluster_direct_commit.rs`）把真實的 `ClusterAdmission` 接到
    `PostgresMessageRepository`；用一個記錄 `prepare`／`received` 的 observer 判斷 repository 走到 COMMIT 的
    哪一側。
  - `commit_cut_proxy.rs`：本機 PostgreSQL wire proxy。在下一個 simple-query `COMMIT` 處切斷連線：
    `BeforeServer` 不把 `COMMIT` 送到伺服器（後端讀到 EOF 後中止交易）；`AfterServer` 送出 `COMMIT`，丟掉
    `CommandComplete` 與 `ReadyForQuery` 再關閉用戶端。兩種情況用戶端看到的錯誤相同，只有資料庫知道結果。
- 故障注入點：
  - `northstar-cluster` 的 `test-support` 功能（`src/test_support.rs`）：真實的健康狀態機與直訊提交閘，
    不連 Redis。`redis_command_failed` 等同 Redis 命令失敗時的 `record_control_plane_failure`，`recover`
    依序做維護流程的開始調和、重建 listener 世代、完成調和。
  - 資料庫：持有 `direct_spool_wake_outbox` 的列鎖讓直訊交易停在 fence 之後、COMMIT 之前；
    `pg_cancel_backend`、`pg_terminate_backend`；`LOCK TABLE account_revocation_outbox`；對單列 `FOR UPDATE`。
- 確定性：所有等待都由資料庫證明（`pg_blocking_pids`、`pg_stat_activity`）或等待一個有上限的狀態條件，不靠
  `sleep` 碰運氣。唯一用到真實時間的是撤銷 worker 的 2 秒預算本身，測試持有鎖直到逾時發生，所以結果不受排程影響。

## 2. ARCH-CLU-DEGRADE

| # | 宣稱 | 實作 | 原有證據 | 本次新增 | 狀態 |
| --- | --- | --- | --- | --- | --- |
| D1 | `DirectCommitTurn` 在最後一次權限核對前取得節點內轉換閘，收到 COMMIT 結果才釋放；待發布的故障／復原轉換立即停止新准入，已提交訊息可降為僅 spool | `northstar-cluster/src/health.rs` 的 `begin_direct_commit_turn`、`DirectCommitTurn::finish`／`Drop`、`record_cluster_failure`、`request_state_locked` | 單元測試 `tests/direct_commit_recovery.rs`（無 PostgreSQL） | `health_transition_and_recovery_barrier_wait_for_a_fenced_direct_commit`：真實 fence 停在 COMMIT 前時注入 Redis 失敗，轉換待發布、新准入被拒、readiness 報錯、發布狀態不變；COMMIT 後回傳 `SpoolOnly`，狀態才變成 `durable_direct_only` | 單機已證 |
| D2 | C2S 與已驗證 S2S 的本地 durable 直訊在同一 PostgreSQL 交易內核對確切的叢集 key／instance fence | `northstar-session-postgres/src/cluster_keys.rs` 的 `fence_direct_message_authority_in_transaction`（0229 的 `FOR SHARE` 列鎖）；`northstar-workflows/src/personal_history.rs` 的 `admit_personal_history_inner` | `cluster_keys::tests::direct_message_fence_locks_exact_key_and_instance_through_commit`（直接呼叫 fence）；`message::commit_authorization` 用的是假叢集 | 上列測試經 `MessageApplication::commit_direct` 走真實准入與 fence；`cancelled_or_terminated_fenced_transaction_rolls_back_and_releases_its_fence` | 單機已證 |
| D3 | 取消中的 COMMIT／rollback 可能令呼叫端一時無法確定結果 | `northstar-message-application/src/direct_commit.rs`（`CommitCallEntered` → `Unknown`）、`messaging/direct_workflow.rs` 的 `commit_observed` 與 `continue_prepared_local_direct` | 單元測試用假的 COMMIT future | `connection_lost_before_commit_reached_postgres_is_unknown_and_rolled_back`、`reply_lost_after_commit_is_unknown_but_durable_and_another_node_claims_its_wake`：兩種切斷都得到 `Unknown`，前者沒有任何投影，後者訊息、准入與每個節點的喚醒都已提交、重試判為 `Replay`；`cancelled_or_terminated_…`：COMMIT 前的取消或終止得到確定的 `PreCommitFailure`、交易回滾、fence 列鎖立即釋放、轉換閘放行 | 單機已證；發現並修正 4.1 |
| D4 | `fail_closed` 拒絕新工作；`durable_direct_only` 只准許符合持久儲存條件的 bare `normal`/`chat` 進入收件人 spool | `health.rs` 的 `direct_mode`、`check_direct_eligibility`；`northstar-message-xmpp/src/messaging.rs` 的 `degraded_local_direct_eligible`、`federated_message/degraded.rs` | 單元測試（准入矩陣、資格規則）；`scripts/cluster-wsl.py faults` 以 Redis `SIGSTOP` 驗證兩個真實程序的 `fail_closed` | D1 測試：`durable_direct_only` 下 `Eligible` 直訊以 `SpoolOnly` 提交且沒有 live 保留，`LiveOnly` 在任何寫入前被拒；`cancelled_or_terminated_…`：`fail_closed` 下連可 spool 的直訊也被拒 | 單機已證；兩個真實程序：S103 已證（第 6 節） |
| D5 | 恢復健康後，PostgreSQL 以該節點的 key／instance 列鎖等待先前直訊交易，再取資料庫時鐘截止點 | `cluster_keys.rs` 的 `recovery_replay_cutoff_after_direct_commits`（`FOR UPDATE`、`lock_timeout 5s`）；`recovery_replay_wake.rs` 的 `barrier`；`workers.rs` 在 `ReconciliationOutcome::Complete` 後建立計畫 | `direct_message_fence_locks_exact_key_and_instance_through_commit` | D1 測試：截止點排在直訊交易的共享鎖之後，截止點晚於放行時間；有直訊 turn 時恢復回報延後，turn 結束後才完成；`cancelled_or_terminated_…`：被中止的交易不擋截止點 | 單機已證 |
| D6 | 再按本地精確連線分頁、有界併發及退避喚醒重播；ready 不代表重播完成 | `recovery_replay.rs` 的 `drive_recovery_replay_plan`（每頁 256、30 秒起指數退避、上限 300 秒）、`recovery_replay_wake.rs`（8 個併發） | 單元測試：`recovery_plan_advances_past_busy_first_page_and_rescans_only_when_incomplete`、`recovery_route_pages_are_bounded_and_lexically_contiguous`、`recovery_request_rejects_busy_global_capacity_without_marking_epoch` 等 | 無 | 單元已證；降級後重播到另一程序上的真實連線：S103 已證（第 6 節） |
| D7 | 每筆新入 spool 的本地直訊在同一交易記錄目標節點與收件人的持久喚醒修訂；目標節點領取，確認離線佇列清空才可核銷 | 0155 的 `northstar_record_direct_spool_wake`（對網域內每個存活實例 upsert）、`northstar_claim_direct_spool_wakes`、`northstar_ack_direct_spool_wake_if_empty`；`northstar-cluster/src/direct_spool_wake.rs` | `message::direct_spool_wake_repository::direct_spool_wake_commit_ack_takeover_and_cleanup_are_fenced`（SQL 層） | `reply_lost_…`：COMMIT 回覆遺失時，`node-b` 以輪詢領到喚醒，佇列仍有訊息時核銷被拒，清空後才核銷，`node-a` 的修訂不受影響 | 單機已證（repository 層） |
| D8 | 目標節點由 NOTIFY 或每秒輪詢領取 | `workers.rs` 的 `run_direct_spool_wake_loop`（1 秒 interval 與 `direct_spool_notify`）；`authority_listener.rs` 在重連時補一次喚醒 | SQL 層測試檢查 LISTEN payload | D7 的領取沒有任何通知 | 單機部分：輪詢迴圈本身未在測試中驅動；S103 在兩個真實程序中於 LISTEN 全部中斷時仍送達（第 6 節） |

## 3. ARCH-CLU

| # | 宣稱 | 實作 | 原有證據 | 本次新增 | 狀態 |
| --- | --- | --- | --- | --- | --- |
| C1 | 帳號停用、刪除或改密與逐程序撤銷佇列在同一 PostgreSQL 交易提交 | 0144 的 `users_account_revocation` 觸發器與 `northstar_record_account_revocation` | `auth::account_revocations::committed_revocations_survive_lost_wakes_and_stale_acknowledgements`（回滾的改密不留佇列） | `both_nodes_revoke_a_password_change_by_polling_without_notifications`：一次改密為兩個實例各留一列 | 單機已證 |
| C2 | 節點由 NOTIFY 喚醒並以 1 秒輪詢補漏 | `northstar-cluster/src/workers.rs` 的 `run_account_revocations` | SQL 層「遺失喚醒」測試 | 同上：兩個節點的 worker 都不收任何通知，只靠輪詢撤銷舊世代路由，未受影響的帳號保持可路由 | 單機已證 |
| C3 | 關閉舊路由後確認確切修訂號 | `northstar-auth-application/src/account_revocation_consumer.rs` 的 `consume_batch`；0144 的 `northstar_ack_account_revocations` | 消費者單元測試；SQL 層的過期 ACK 測試 | `blocked_revocation_ack_revokes_first_then_fences_every_route`：ACK 被擋時路由已以 `CredentialRevoked` 撤銷，修訂仍在佇列 | 單機已證；見 4.2 |
| C4 | 30 秒 generation sweep 保留為補充校驗 | `workers.rs` 的 `maintenance_once` → `stale_sessions`（`CLUSTER_MAINTENANCE_INTERVAL_SECONDS`） | `auth::authority_sweep` 兩個測試 | 無 | 單機已證（SQL 層） |
| C5 | 撤銷讀取或確認超時（2 秒）會關閉本機路由 | `run_account_revocations` 的 `timeout(2s)` → `record_failure`（`PostgreSqlAuthority`）→ `fence_all` | 只有 `fence_all` 的單元測試 | `unreadable_revocation_queue_fences_routes_then_stops_the_critical_worker`（讀取被擋）、`blocked_revocation_ack_…`（確認被擋）：逾時後所有本機路由以 `Shutdown` 關閉，叢集轉為 `SHUTDOWN_REQUIRED` | 單機已證 |
| C6 | 連續失敗或 10 秒 watchdog 超時會觸發關鍵 worker 停機 | `src/node/workers/cluster.rs` 以 `Critical`、10 秒心跳登記；`northstar-runtime/src/workers.rs` 的 `CONSECUTIVE_ERROR_THRESHOLD = 3` 與 watchdog | 通用的 runtime 單元測試（`critical_heartbeat_expiry_cancels_the_service` 等） | `unreadable_…`：真實 worker 以相同登記方式受監督，連續 3 次逾時後記錄關鍵失敗並取消服務 | 連續失敗：單機已證；watchdog：worker 內每個等待都受 2 秒預算約束，資料庫故障無法觸發，只有通用測試 |
| C7 | 非對稱分區、程序崩潰、短暫 authority cache 窗、持久撤銷佇列的規模 | — | `scripts/cluster-wsl.py faults` 涵蓋 SIGKILL 後的 TTL 接管 | 無 | 需要隔離 VM（K 的 `EXT-CLUSTER`） |

## 4. 發現與修正

### 4.1 COMMIT 回覆遺失後，線上收件人的訊息可能晚約 5 分鐘

COMMIT 的回覆遺失（`Unknown`）時，若交易其實已提交，離線列仍帶著它最初的 live 保留（`delivery_claim_id` 等於
訊息 ID，60 秒到期）。呼叫端不會路由，replay 在保留到期前也領不到這一列；喚醒的節點因此判定佇列不空，延後 300
秒才重試。結果是收件人在線也要等約 5 分鐘。`reply_lost_…` 測試先證明保留確實留在列上。

修正（WP-987）：C2S 的 prepared 路徑、相容路徑與 S2S 入站在 COMMIT 結果未知時，對訊息自己的保留做一次
`rearm_unrouted_live_direct`。釋放是比對 claim 的 CAS：交易已回滾時沒有列、不寫任何喚醒；交易已提交時釋放保留並
刷新每個節點的喚醒修訂，喚醒立即到期。測試證明兩種情況都成立。仍存在的窗口：COMMIT 已在伺服器的輸入緩衝區、
在釋放之後才落地，這時行為和修正前相同。

### 4.2 被逾時放棄的 ACK 仍會在後端完成

撤銷 worker 的 2 秒逾時只丟掉用戶端的 future，伺服器上等鎖的 `northstar_ack_account_revocations` 仍會在鎖釋放後
刪除確切修訂。這是安全的，因為路由在送出 ACK 之前已經撤銷；測試把這個行為固定下來。若日後改變撤銷與 ACK 的順序，
這個測試會失敗。

### 4.3 對端網域憑證在釋放失敗後仍證明被 unbind 的網域

不屬於叢集故障，但同屬這一階段（WP-988）：`src/node/peer_credentials.rs` 的 `domain_released` 在
`release_domain` 失敗時只丟掉憑證；下一輪續約在租約仍存活時重新簽發，0248 的 `northstar_peer_credential_issue`
只換摘要，被 unbind 的網域仍留在 `federation_peer_domains`。現在連線記住尚未成功釋放的網域，任何重新簽發前先重試
釋放，全部成功之前不簽發；同一網域再次 bind 時就不再釋放。

## 5. 仍需要隔離 VM 或兩個真實程序的項目

- 兩個真實 `northstar-server` 程序在 `durable_direct_only` 下的 Redis 故障、spool、恢復重播到另一程序上的真實連線：
  S103 補上（第 6 節）。
- 非對稱 Redis／PostgreSQL 分區、split-brain、滾動升級與 schema expand/contract、managed failover、RPO／RTO。
- 持久撤銷佇列與喚醒修訂在規模負載下的延遲、持續連線與隱私規則下的投遞。
- NOTIFY 連線本身的中斷與重連：S103 在 Redis 停止期間終止兩個程序的 LISTEN 連線，spool 的訊息仍在恢復後送達，
  兩個程序都重建 LISTEN（第 6 節）；重連期間遺失的撤銷通知只有單機證據（C2）。

這些都屬於路線圖 K 的 `EXT-CLUSTER`；在它們有證據之前，`ARCH-CLU` 與 `ARCH-CLU-DEGRADE` 保持開放，多節點模式
維持 `Experimental`。

## 6. 兩個真實程序的證據（S103）

`scripts/cluster-wsl.sh` 在 CI 的 `heavy-runtime-envelope` 啟動兩個 `northstar-server` 程序、一個 Redis 與一個
PostgreSQL；兩個程序經夾具自己的 TLS 前端（`scripts/test-redis-tls-unix-relay.py`）連 Redis。S103 把這個前端
加上可控的遺失：驅動程式以原子改名在私有目錄放入規則（頻道與必須出現的字串），前端在 Redis 已經算過訂閱者之後丟掉
下一則符合的 Pub/Sub 訊息並回報；寄件端看到的是一次正常的發布，收件節點永遠收不到。規則與 RESP 的拆框有自己的自測
（`--self-test`，含反向驗證）。新的驅動程式 `scripts/cluster-reliability-wsl.py` 有兩個情境：

| 情境 | 故障 | 證明 | 對應 |
| --- | --- | --- | --- |
| `refill` 第一段 | 遺失送到 node B 的一則 MUC groupchat 與一則 MUC 私訊（都不等 ACK） | 兩個節點都保持健康、`degraded_transitions` 不變；node B 從封存補送 groupchat（帶 `<delay/>`），私訊由 outbox 重送；各只收到一次，計數器增加 | 可靠性設計 4.1、4.3 |
| `refill` 第二段 | 遺失名冊推送、訂閱請求與 unavailable presence（都等 node B 的簽章 ACK） | node A 的 ACK 預算到期後失敗關閉並恢復；node B 自己從名冊 journal、待處理請求與工作階段租約收斂，三者都晚於遺失（不是即時投遞）、各只一次，計數器增加 | 4.2、4.6 |
| `degraded` | 兩個程序改用 `durable_direct_only`，Redis `SIGSTOP`，再終止兩個程序的 PostgreSQL LISTEN 連線 | 兩個節點進入 `durable_direct_only`、readiness 503；volatile 與 full JID 的 chat 被拒且不入 spool，bare chat 只進 spool；Redis 恢復後這則訊息送到另一個程序上收件人原本的連線，只一次，離線佇列清空，兩個程序重建 LISTEN | D4、D6–D8 |

規則：

- 每個等待都有上限，而且等的是可觀察的狀態：前端回報的 `.armed`／`.dropped`、`/readyz`、
  `xmpp_cluster_operational_state` 與 `xmpp_cluster_degraded_transitions_total`、資料庫的離線佇列與
  `pg_stat_activity`，以及用戶端收到的 stanza。只有「重複的補送不會在 3 秒內再出現」用固定的觀察窗。
- 補送與遺失分開證明：前端回報確實丟掉一則（不是沒送出），收件端的那則晚於遺失（groupchat 帶 `<delay/>`，
  私訊至少晚 1 秒，名冊、訂閱請求、unavailable presence 分別至少晚 10、30、20 秒），對應的計數器增加。
- 不在程序內注入故障：遺失在 TLS 前端、Redis 停止用 `SIGSTOP`、LISTEN 用 `pg_terminate_backend`，官方建置
  不含任何測試掛鉤。

這一節沒有改變第 2、3 節的分類：持久撤銷佇列的規模、非對稱分區與其他需要隔離 VM 的項目仍屬於 K 的
`EXT-CLUSTER`。
