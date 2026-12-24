# 認證授權連線池（`northstar_auth`）與串流憑證設計

狀態：設計（WP-974，2026-12-20）。階段 2 與階段 3 依本文實作，實作完成後的現況以
[DATABASE_ROLES](../DATABASE_ROLES.md) 與 [KNOWN_ISSUES](../KNOWN_ISSUES.md) 的
`ARCH-DB-ROLE` 為準。

## 1. 問題

`ARCH-DB-ROLE` 的威脅模型是「runtime 帳號可執行任意 SQL」，但攻擊者拿不到程序本身的
秘密（FAST 主金鑰、command 與 storage 的連線 URL）。在這個模型下，runtime 目前仍能不經
資料庫可驗證的證明就發出或改寫認證材料（詳見 DATABASE_ROLES 的
“Credentials the runtime can still issue”）：

| capability | 來源 | 攻擊者能做什麼 |
| --- | --- | --- |
| `northstar_api_session_create` | 0174 | 自選 bearer，替任何啟用中的帳號（含管理員）建立 REST session |
| `northstar_fast_issue` | 0173 | 寫入自選 nonce 與摘要的 FAST token 列；沒有 FAST 主金鑰時 token 不可用，但能蓋掉裝置的 `new` 槽位 |
| `northstar_user_change_password_stream` | 0108 | 只憑帳號 id 與 generation 把任何帳號的 Argon2 與 SCRAM 驗證值換成自選密碼的值 |
| `northstar_user_apply_login` | 0108 | 憑 runtime 讀得到的 Argon2 雜湊與 generation 換掉兩組 SCRAM 驗證值，不推進 generation、不寫稽核列 |

0236–0238 的 bearer 綁定只要求「該帳號有一個有效 session」，而 runtime 能自己建立
session，所以只多了一個留下稽核列的步驟。若串流憑證也由 runtime 發出，同樣無效。

## 2. 參照做法：`northstar_commands`

XEP-0133 的指令 session 由獨立的 PostgreSQL 帳號 `northstar_commands` 發出：

- 它有自己的 URL secret 檔（`command_database_url`）與 4 條連線的連線池，啟動時由
  `attest_admin_command_role` 驗證角色屬性與授權；
- canonical manifest 的 `command` 分區列出它能執行的函式，授權調和只把這些函式的
  `EXECUTE` 授給它，runtime 沒有；
- 它沒有任何表或序列的權限；
- runtime 只能「使用」它發出的東西（claim token），不能「發出」。

程序被完全攻陷時兩個 URL 都在同一個程序內，這超出「任意 runtime SQL」的邊界，維持現有的
表述。

## 3. 新角色與連線池

| 項目 | 設計 |
| --- | --- |
| 角色 | `northstar_auth`：`LOGIN`、`NOINHERIT`、非 superuser、非擁有者、沒有 `CREATE`／`TEMP`、`CONNECTION LIMIT 16`，與其他受保護角色之間沒有成員關係 |
| 權限 | 沒有任何表、序列或 schema 物件的權限（`USAGE ON SCHEMA public` 除外），只能執行 manifest `auth` 分區的函式 |
| 連線池 | 每個節點最多 4 條、最少 0 條，取得逾時與 command 連線池相同；啟動時在輔助連線池的期限內連線並驗證角色 |
| secret | 新的 `auth_database_url`（`AUTH_DATABASE_URL_FILE`，或開發用的 `AUTH_DATABASE_URL`）與 `northstar_auth_password`；`create-production-secrets.sh`、`release-preflight.sh`、compose、初始化與角色調和腳本一併支援 |
| 開發模式 | `DATABASE_ALLOW_UNSAFE_ROLE_FOR_DEVELOPMENT` 與 command 一樣共用主連線池，且不得設定 auth URL |
| manifest | `workload` 的 CHECK 加入 `auth`；授權調和、啟動 attestation、角色稽核與角色 CI 都把 `auth` 當成第五個 workload：只有 `auth` 角色能執行該分區，runtime、storage、command、backup 都不能 |

容量：每個節點 4 條，16 條的角色上限可容納 4 個節點，與 command 角色（每節點 4 條、上限 8）
一樣要求更大的部署另做容量規劃。PostgreSQL 的 `max_connections` 要再加上每節點 4 條。

## 4. 一次性簽發授權（issuance grant）

發憑證的 capability 都在 runtime 的大交易裡執行：REST 登入在同一個交易內推進冪等租約、
套用登入、建立 session、綁定冪等回應並寫入加密的 200 回應；SASL 的 FAST 狀態在同一個
交易內與叢集路由的租約一起驗證。把整個交易搬到 auth 連線池，就得讓 auth 角色也能執行冪等
與路由的 capability，而 manifest 規定每個函式只屬於一個 workload。因此不搬整個交易，而是
把「是否允許發出」這個決定搬到 auth 角色：

1. 程序先產生憑證材料（bearer、FAST nonce 與 token、SCRAM 驗證值），在 runtime 交易外
   或交易內用另一條 auth 連線呼叫 `auth` 分區的簽發函式，得到一個授權 id；
2. runtime 交易呼叫原本的 capability（簽章改為多帶授權 id），capability 在同一個陳述式內
   刪除並取回這張授權，核對用途、帳號、generation 與材料摘要都相符、尚未過期，才寫入憑證；
3. 授權只能用一次，60 秒過期；runtime 交易回滾時授權留在表中，下一次簽發時順便刪除已過期的授權。

`auth_issuance_grants` 由 migrator 擁有，runtime、storage、command、auth 都沒有表權限；
backup 照一般規則只有 `SELECT`（授權只活 60 秒，還原後已全部過期，不能再用）。欄位：`id`、`purpose`
（`api_session`、`fast_token`、`scram_upgrade`）、`user_id`、`auth_generation`、
`material_digest`（32 位元組）、`expires_at`、`created_at`。

鎖：簽發函式對帳號只做不加鎖的讀取（帳號存在、啟用、generation 相符），不取 `users` 的列鎖，
授權表也不設指向 `users` 的外鍵（外鍵會取 `FOR KEY SHARE`）。runtime 交易可能已用 `FOR UPDATE`
或 `FOR SHARE` 鎖住同一個帳號列，若簽發函式也要鎖，就會在兩條連線之間互等而 PostgreSQL 偵測
不到。簽發函式只取一個以帳號為鍵、runtime 從不取用的 advisory lock 來計算上限，刪除過期授權時
用 `SKIP LOCKED`，不會等正在消費授權的 runtime 交易。帳號狀態在消費時由原本的 capability 在
自己的鎖下重驗，簽發時的檢查只是提早拒絕。每個帳號最多 64 張未過期的授權，超過時拒絕，
避免被 auth 連線池的呼叫端灌爆。

材料摘要：

- `api_session`：bearer 的 SHA-256（即 `api_sessions.token_hash`）；
- `fast_token`：FAST token 的 SHA-256（即 `fast_tokens.token_hash`），token 由主金鑰、
  token id、帳號、裝置、機制與 nonce 推導，所以摘要已綁定裝置與 nonce；
- `scram_upgrade`：SCRAM 驗證值組的正規編碼（版本前綴，各欄位前加長度）的 SHA-256，Rust 與
  SQL 各實作一次，db-it 比對兩邊相同。

runtime 讀不到授權表，也拿不到授權 id 以外的材料：bearer 與 FAST token 只在程序記憶體裡，
材料摘要對上的授權只能寫入程序產生的那個憑證。

這屬於本任務要求的第三種判定「改成由資料庫驗證證明」：證明是 auth 角色簽發的一次性授權，
由資料庫在消費時驗證。舊簽章以 `DROP FUNCTION` 移除，runtime 對它們失去 `EXECUTE`；新簽章
在沒有授權時一律拒絕。

## 5. 逐一判定

判定：**搬**＝移到 `auth` 分區，runtime 失去 `EXECUTE`；**證明**＝runtime 保留 capability，
但必須消費 auth 角色簽發的授權或其他資料庫可驗證的證明；**留**＝留在 runtime。

| capability | 作用 | 判定 | 理由 |
| --- | --- | --- | --- |
| `northstar_api_session_create`（0174） | 建立 REST session | 證明（`api_session` 授權） | 在 REST 登入與 passkey 登入的大交易內，與冪等回應同時提交 |
| `northstar_fast_issue`（0173） | 寫入 FAST token | 證明（`fast_token` 授權） | 在 SASL 提交與 passkey 登入的交易內，與 token 輪替與路由租約同時提交 |
| `northstar_user_change_password_stream`（0108） | 串流改密 | 搬 | 移到 `auth` 分區。當時誤判為沒有生產呼叫端：XEP-0077 改密仍由 runtime 呼叫，分離角色的部署因此無法從用戶端改密，0256 補上 `northstar_user_change_own_password` |
| `northstar_user_apply_login`（0108） | 登入成功的圍欄與 SCRAM 驗證值升級 | 證明（`scram_upgrade` 授權） | 不帶 SCRAM 欄位時只更新 `last_login_at`，不需要授權；帶 SCRAM 欄位時必須消費授權 |
| `northstar_user_change_password_api`（0108／0238） | REST 改密 | 留 | 要求呼叫端自己的 bearer，而 bearer 只能經 `api_session` 授權建立 |
| `northstar_user_consume_recovery_generation`（0238） | 推進復原世代 | 留 | 同上，綁定 bearer |
| `northstar_passkey_challenge`／`register`／`remove`（0238） | passkey 註冊與移除 | 留 | 綁定 bearer |
| `northstar_passkey_consume`、`northstar_passkey_accept`（0145） | passkey 登入挑戰與簽章計數 | 留 | 不發出憑證；登入後的 session 與 FAST token 走上面的授權。`accept` 只更新簽章計數與備份旗標，憑證其他部分（含公鑰）與已儲存的不同就拒絕 |
| `northstar_omemo_recovery_prepare`／`seal`／`consume`／`revoke`（0238） | OMEMO 復原 | 留 | 綁定 bearer |
| `northstar_omemo_recovery_cleanup`（0178） | 清理 | 留 | 只刪除過期資料 |
| `northstar_login_epoch_stage`／`publish`／`stage_cleanup`（0175） | 登入 epoch | 留 | 記錄 user agent 的登入順序，不是能拿來登入的憑證 |
| `northstar_invitation_create`／`revoke`（0237） | 邀請 | 留 | 綁定管理員 bearer |
| `northstar_invitation_hold_active`（0177） | 邀請的鎖 | 留 | 不發出憑證 |
| `northstar_user_register`（0108／0125／0169）與邀請兌換 | 註冊新帳號 | 留（後續） | 只能建立新名稱的帳號，不能改寫既有帳號；註冊是否關閉由資料庫判斷，但邀請是否必要、每小時上限與邀請摘要仍由呼叫端傳入，驗證值也不需要證明。後續做法見第 10 章 |
| `northstar_user_create_bootstrap_admin`（0108） | 第一個管理員 | 留 | 只在 `users` 為空時成功 |
| `northstar_user_clear_scram_sha1`（0108） | 清除 SCRAM-SHA-1 | 留 | 只移除材料 |
| `northstar_api_session_hold`／`logout`／`revoke_account`／`cleanup`（0174） | session 的鎖與撤銷 | 留 | 只鎖住或結束 session |
| `northstar_fast_candidates`／`advance`／`finalize`／`revoke_account`／`cleanup`（0173） | FAST 驗證流程 | 留 | 不寫入新的 token 材料：推進計數、把 `new` 升為目前槽位或撤銷 |
| `northstar_user_set_status_api`、`northstar_user_revoke_compromised_credentials_api`（0237） | 停用與撤銷 | 留 | 綁定管理員 bearer，只撤銷 |
| `northstar_user_change_own_password`（0256） | 串流改自己的密碼（XEP-0077） | 留 | 必須出示該帳號仍存活串流的憑證（0240），否則 `42501`；寫入與撤銷沿用 0108 的函式 |
| `northstar_user_reset_password_api`（0255） | 管理員重設他人密碼 | 留 | 綁定管理員 bearer；拒絕自己的帳號與刪除中的帳號，同時撤銷該帳號的 session、FAST token 與恢復 token |
| `northstar_sm_create` 等 XEP-0198 capability（0114） | 恢復 token | 留 | `northstar_sm_claim` 要求已認證的帳號 id，恢復 token 不能單獨登入 |
| XEP-0133 的 runtime capability（`northstar_admin_command_create_user`、`reset_user_password` 等） | 管理指令 | 留（階段 3 綁定串流憑證） | 要求 `northstar_commands` 發出的 claim token；actor 由串流提供，階段 3 改為由串流憑證核對 |
| `northstar_api_idempotency_session_bind`（0213） | 把 session 綁到冪等回應 | 留 | 不發出憑證 |

`auth` 分區因此包含：簽發授權（並順便清掉過期授權）的 `northstar_auth_grant_issue`、搬過來的
`northstar_user_change_password_stream`，以及階段 3 的串流憑證簽發函式。消費授權的
`northstar_auth_grant_consume` 是 private，只能由 runtime 的 capability 在內部呼叫。

## 6. 角色 CI 要證明的事

- runtime 不能執行 `auth` 分區的任何函式（`42501`）；
- runtime 呼叫 `northstar_api_session_create` 時不論傳入什麼授權 id 都建立不了 session，
  也讀不到 `auth_issuance_grants`；
- runtime 呼叫 `northstar_fast_issue` 寫不進 FAST token；
- runtime 不能改密：`northstar_user_change_password_stream` 回 `42501`，
  `northstar_user_apply_login` 帶 SCRAM 欄位時被拒，`northstar_user_change_password_api`
  沒有 bearer 時被拒；
- auth 角色沒有任何表或序列的權限，只能執行 `auth` 分區；
- auth 角色簽發的授權能被 runtime 消費一次，第二次被拒；用途、帳號、generation 或摘要不符
  時被拒。

## 7. 串流憑證（階段 3）

串流在 SASL 或 FAST 認證成功、完成資源綁定後，或在 XEP-0198 恢復後，由 auth 連線池發出
一個 256 位元的隨機憑證：

- 只回傳一次，留在連線的記憶體裡，不寫入日誌或錯誤訊息；
- 資料庫只存 SHA-256 摘要，表 `stream_credentials`（migrator 擁有，runtime 沒有權限），
  主鍵是 `deployment_session_leases.lease_id`（`ON DELETE CASCADE`），另記錄
  `connection_id`、`full_jid`、`user_id` 與簽發時的 `auth_generation`；
- 簽發函式 `northstar_stream_credential_issue`（`auth` 分區）要求租約存在、未過期，且
  `connection_id`、`user_id`、`full_jid` 都與租約相符，帳號啟用且 generation 相符；同一個
  租約只保留最新一個憑證。它先以 `FOR KEY SHARE` 鎖租約列再寫憑證列，和租約釋放時串聯
  刪除的順序相同；
- 憑證材料由程序產生（與 bearer 相同的 64 字元格式），只把摘要交給 auth 連線池；
- 取代既有可恢復串流的綁定，在傳輸層確認前租約還不屬於新連線，簽發會被拒絕，這時改在
  第一次使用時簽發（實作在 migration 0240）。

驗證輔助函式 `northstar_stream_credential_bind_actor`（私有）在使用時核對：摘要相符、
租約仍存在且未過期、租約的 `connection_id` 與 `full_jid` 仍是簽發時的值、帳號仍啟用且
`auth_generation` 未變，並把租約列與憑證列鎖到交易結束（帳號列不鎖，見 11.6）。因此憑證在以下情況失效：

| 情況 | 機制 |
| --- | --- |
| 租約到期 | `lease_until` 已過 |
| 斷線 | 連線收尾時 runtime 呼叫 `northstar_stream_credential_revoke` 刪除該連線的憑證（只能刪、不能建）；租約被釋放或清除時憑證列也隨之刪除 |
| XEP-0198 恢復到新連線 | 租約的 `connection_id` 改變；新連線另外簽發 |
| 改密、停用、撤銷 | `auth_generation` 推進或帳號停用 |

XEP-0133：`northstar_admin_command_create_session`（`command` 分區）改為多收一個串流憑證，
資料庫核對憑證屬於該 actor、憑證的 `full_jid` 就是指令 session 的擁有者 JID，並把租約與
摘要記在指令 session 上。runtime 端不再逐一改簽章：所有 runtime 端 XEP-0133 capability，
以及其他採用管理員 claim 的 capability（離線佇列、MIX、PubSub、叢集 MUC 等），都經過同一個
`northstar_admin_command_lock_claim`。它改為私有 definer，在 claim 所屬指令 session 的憑證
已失效時拒絕，並對租約與憑證列加共享鎖。這樣同一個檢查涵蓋所有 claim 入口，claim token
本身也只能由帶著有效憑證建立的指令 session 取得。

C2S 的其他操作（MUC、MIX、PEP、PubSub、檢舉）與內部工作器不在本任務實作，後續做法：

- C2S：同一個串流憑證以私有輔助函式綁定 actor，各 capability 逐領域加上憑證參數，盤點與
  判定見第 11 章；
- 工作器：入列的 capability 要求 bearer，由資料庫把 actor 寫進日誌列，工作器 capability 只從
  日誌列讀 actor，設計見第 10 章。

## 8. 由資料庫驗證 SCRAM-SHA-256 證明的評估

做法：資料庫發出一次性 server nonce 並保存 client-first 訊息，客戶端送出 client-final 後由
資料庫計算 `ClientSignature = HMAC(StoredKey, AuthMessage)`，以 `ClientKey = ClientProof XOR
ClientSignature` 檢查 `SHA-256(ClientKey) = StoredKey`，再回傳 `ServerSignature`。

可行性：

- 計算上可行。PostgreSQL 內建 `sha256()`，HMAC 可用 SQL 組出（0108 的
  `northstar_admin_command_hmac` 已有先例），不需要 pgcrypto 或其他擴充，也不需要新的外部套件；
  驗證不需要 PBKDF2，只用到 StoredKey 與 ServerKey。
- `-PLUS` 的 channel binding 資料只有程序看得到 TLS，資料庫只能採信程序傳入的值；但它已在
  AuthMessage 裡，被 ClientProof 涵蓋。

效益與限制：

- 只有在 runtime 讀不到 StoredKey 與 ClientProof 時才有意義。runtime 目前對 `users` 有完整的
  `SELECT`，任意 SQL 讀得到 StoredKey；只要再看到一次真實交換的 ClientProof，就能算出
  ClientKey 並永久冒用（SCRAM 本身的性質）。任意 SQL 看不到串流內容，所以單靠 SQL 仍無法偽造
  證明，但這個保證要求把 SCRAM 欄位改為 runtime 不可讀，並把驗證整個搬進資料庫。
- 只涵蓋 SCRAM。PLAIN 與 REST 登入以 Argon2 驗證，PostgreSQL 沒有 Argon2；FAST 只存 token 的
  摘要，資料庫算不出 HMAC；passkey 需要在 SQL 裡驗 ECDSA 或 Ed25519 簽章。這些登入仍只能靠
  auth 角色的授權。
- 每次 SCRAM 登入多一次資料庫往返，並要保存交換狀態。

結論：可行，但在 PLAIN、FAST、passkey 與 REST 密碼登入仍存在時，邊界仍是 auth 角色的授權，
資料庫驗證 SCRAM 只多防住「auth 角色的連線 URL 外洩」對 SCRAM 帳號的影響。本任務不實作；
列為後續強化，前提是先把 `users` 的 SCRAM 與 Argon2 欄位改為 runtime 不可讀、只由 auth 連線池
讀取。

## 9. 升級

- 新 migration 建立授權表與函式、以 `DROP FUNCTION` 取代四個 capability 的舊簽章、把
  `northstar_user_change_password_stream` 移到 `auth` 分區；
- 營運先建立 `northstar_auth` 角色與 `auth_database_url`（角色調和腳本會建立角色），全部
  節點一起停機升級，舊節點呼叫被移除的簽章會以 `42883` 失敗；
- 授權調和把 `auth` 分區的 `EXECUTE` 授給新角色並收回 runtime 對舊簽章的權限；
- 新節點啟動時驗證 auth 角色，缺少 URL 的正式部署拒絕啟動。

## 10. 工作器 actor 與註冊的綁定（後續設計）

狀態：設計（2026-12-20）。0239、0240 之後，只有 SQL 權限的 runtime 取不到能登入的憑證：REST
capability 綁定 bearer（0236–0238），API session、FAST 與 SCRAM 升級要消費 auth 角色的授權
（0239），XEP-0133 綁定串流憑證（0240）。本章處理仍採信呼叫端的兩類：API 操作日誌的 actor，以及
帳號註冊的政策。C2S 其他操作的 actor 由另一個任務以串流憑證綁定，不在本章範圍。實作完成後的現況以
[DATABASE_ROLES](../DATABASE_ROLES.md) 與 [KNOWN_ISSUES](../KNOWN_ISSUES.md) 的 `ARCH-DB-ROLE` 為準。

### 10.1 API 操作日誌：盤點

`api_operation_journal` 的列只能由三個函式寫入：0216 的 `northstar_api_operation_enqueue`（runtime）
與 0153、0154 的 TLS 重載、緊急斷線指令（`command` 分區，runtime 不能執行）。生產程式只有一個入列
點：REST 管理 API 的 `admin_mutations::enqueue_operation_response_in_tx`，呼叫端都是已用
`authorize_admin_in_tx` 核對過 bearer 的管理員請求，類型如下。

| 類型 | 授權政策 | 入列的 REST 路由 | 另外寫入的列 |
| --- | --- | --- | --- |
| `admin.user_session_cleanup` | `committed_consequence` | 停用帳號、撤銷遭入侵帳號的憑證 | 無 |
| `admin.session_kick` | `reauthorize_until_effect` | 踢除 session | 無 |
| `admin.broadcast` | `reauthorize_until_effect` | 廣播 | 無 |
| `admin.muc_destroy` | `committed_consequence` | 銷毀房間 | `northstar_muc_destroy_intent_record` |
| `admin.island_converge` | `committed_consequence` | 孤島模式切換 | 無 |
| `admin.tls_reload`、`admin.panic_disconnect` | `reauthorize_until_effect` | TLS 重載、緊急斷線 | 由 `command` 分區自己寫入，比對 bearer 摘要 |

C2S、S2S、排程與清理都沒有入列點：排程工作只呼叫下表「只從列讀」的維護 capability，它們只把列推向
失敗或過期，不授權任何效果。

各 capability 的 actor 來源：

| capability（0216） | actor 來源 | 判定 |
| --- | --- | --- |
| `northstar_api_operation_enqueue` | 參數 `requested_actor` 與 `requested_generation`，只核對冪等保留列的 `request_actor_id`（也由呼叫端在 `northstar_api_idempotency_admit` 傳入） | **綁定**：改收 bearer，資料庫以 `northstar_api_session_bind_actor` 證明管理員，`actor_auth_generation` 由資料庫在鎖下讀出 |
| `northstar_api_operation_cancel_pending`、`northstar_api_operation_cancel_request` | 參數 `requested_canceled_by`，不檢查是否為管理員 | **綁定**：改收 bearer，`cancel_requested_by` 由資料庫寫入證明過的管理員；不改的話被入侵的 runtime 能以任意帳號名義取消任何未過不可逆點的操作 |
| `northstar_api_operation_claim`、`lease_renew`、`point_of_no_return_mark`、`succeed`、`fail`、`retry_schedule`、`cancel_acknowledge`、`cancel_finalize` | 列上的 `actor_subject_id` 與 `actor_auth_generation`；呼叫端只提供 worker id 與租約 token | 留：不收 actor |
| `northstar_api_operation_authorization_revoke`、`northstar_api_operations_reject_revoked`、`northstar_api_operations_expire_exhausted` | 列上的 actor | 留 |
| `northstar_api_operation_target_*`（enqueue、claim、lease、不可逆點、succeed、indeterminate、cancel） | 父操作列上的 actor | 留；target 的鍵與 payload 仍由呼叫端計算（見 10.3） |
| `northstar_api_operation_reconcile`、`northstar_api_operation_target_reconcile` | 0237 起收 bearer | 已綁定 |
| `northstar_api_operation_lock`、`lease_lock`、`target_parent_lock`、`target_lease_lock` | 只加鎖讀取 | 留 |
| `northstar_muc_destroy_intent_record`（0202） | 日誌列的 actor（啟用中的管理員、`admin.muc_destroy`、`pending`、target 相符） | 留：入列綁定後，日誌列的 actor 即證明過的管理員 |

結論：工作器 capability 本來就不收 actor，問題全在「誰能寫出一列」。只要入列由資料庫以 bearer 證明
actor，認領、不可逆點、撤權與 `northstar_muc_destroy_intent_record` 讀到的 actor 就是證明過的。

### 10.2 API 操作日誌：設計

新 migration：

- `DROP FUNCTION northstar_api_operation_enqueue(UUID, UUID, UUID, BIGINT, TEXT, TEXT, TEXT,
  SMALLINT, JSONB, INTEGER, BIGINT, UUID)`，新簽章把 `requested_generation` 換成尾端的
  `presented_bearer TEXT`：
  1. `northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE)` 失敗就回空集合；
     它以 `FOR KEY SHARE` 鎖住啟用中的管理員列、以 `FOR SHARE` 鎖住該管理員未過期的 session 列，
     兩把鎖持有到交易結束；
  2. `actor_auth_generation` 取自同一交易讀到的已提交 `users.auth_generation`，不再由呼叫端傳入。
     之後提交的改密、停用或撤銷會推進 generation，`reauthorize_until_effect` 的操作在認領與不可逆點
     被拒，與目前由 runtime 傳入 generation 的語意相同；runtime 在入列前仍以
     `northstar_lock_auth_generation` 核對它看到的 generation，兩者不一致時根本不會入列；
  3. 冪等保留列的 `request_actor_id` 必須等於證明過的 actor（同 0216），`actor_id` 與
     `actor_subject_id` 都寫入證明過的 actor。
- `DROP` 兩個 cancel 的舊簽章，新簽章把 `requested_canceled_by` 換成 `requested_actor` 加
  `presented_bearer`，先以同一個輔助函式證明管理員，再把它寫進 `cancel_requested_by`。
- 其他 0216 capability 不改簽章。
- Rust：`EnqueueOperation` 以 bearer 取代 `actor_auth_generation`，`admin_mutations` 從
  `AdminMutationAdmission.authority.session_token` 傳入；取消路徑同樣傳入 bearer。runtime 仍先以
  `authorize_admin_in_tx` 核對並取得一樣的鎖，資料庫的檢查是第二道且不可繞過。

沒有使用者的系統入列：目前沒有，`actor_subject_id NOT NULL` 維持不變。若日後需要（例如由排程觸發的
清理類型），不放寬 runtime 的入列 capability，而是二擇一：在提交觸發事實的那個 capability 內由資料庫
寫入日誌列，actor 取該 capability 已證明的 actor；或新增 `actor_origin` 欄（`api_session`、
`command`、`system`），`system` 列的 actor 為 `NULL`、只允許 kinds 表標記為系統類型且政策為
`committed_consequence` 的類型，且只能由 runtime 不能執行的分區寫入。兩者都要新的 migration 與
本章的更新。

升級：migration 不改既有列。升級前由舊程式入列、尚未完成的操作，其 actor 無法事後證明；操作的期限
是 24 小時（capability 上限 7 天），營運在升級前可先等操作清空，或接受這段期限內的殘留。文件與
`ARCH-DB-ROLE` 會寫明這一點。

### 10.3 仍由 runtime 決定的部分

- target 的鍵、序號與 payload 由工作器依操作的 payload 計算後經
  `northstar_api_operation_target_enqueue` 寫入，資料庫只確認父操作可以展開；被入侵的 runtime 能替
  一個證明過的操作加上不相干的 target。這是 payload 的信任問題而非 actor 的信任問題，比照 0216 的
  「payload schema 留在 runtime」。
- 每種類型的 payload schema 與效果（要踢哪個 session、廣播什麼內容）仍由 runtime 驗證；資料庫保證的
  是「誰要求」與「要求者是否仍有權限」。

### 10.4 註冊：盤點

`northstar_user_register`（0108，0125 改為 fail-closed，0169 加入公開註冊准入帳本）的判斷來源：

| 判斷 | 目前來源 | 被入侵的 runtime 能做什麼 |
| --- | --- | --- |
| 註冊是否關閉 | 資料庫 `admin_runtime_settings.registration_closed`，函式以 `FOR SHARE` 讀；只有管理員（0227 以 bearer、0156 的 `command` 分區）能開啟，啟動種子只能關閉 | 無法在關閉時註冊 |
| 是否需要邀請 | 程序設定 `INVITATION_REQUIRED`（經 web capability plan 解析），以參數 `invitation_required` 傳入 | 傳 `FALSE`，在只限邀請時建立帳號 |
| 每小時上限 | 程序設定 `REGISTRATION_RATE_PER_HOUR`，以參數 `registration_rate_per_hour` 傳入（1..1,000,000） | 傳 `1000000`，等於沒有上限 |
| 邀請 | 參數 `requested_invitation_hash`，與 `invitation_tokens.token_hash` 比對 | runtime 讀得到 `token_hash`，不知道邀請原文也能兌換 |
| 驗證值 | 呼叫端計算的 Argon2 雜湊與 SCRAM 驗證值 | 以自選密碼建立帳號 |

入口：HTTP 註冊（`http_registration`）與 XEP-0077 帶內註冊（`account_repository::registration`），
都經過 `create_user_with_invitation_in_tx`。管理員建立帳號（XEP-0133 的 `create_user`）走 `command`
的 claim，bootstrap 管理員只在 `users` 為空時成功，兩者都不在本章範圍。

「被入侵的 runtime 能在註冊關閉時建立帳號」並不成立（engineering-structure 5.83 的說法，於註冊分片更正）：
0125 起函式自己以 `FOR SHARE` 讀 `registration_closed`，0169 保留這個檢查。實際的缺口是上表的邀請
要求、每小時上限與邀請摘要，以及驗證值不需要任何證明。

### 10.5 註冊：設計

**政策搬進資料庫。** 新表 `registration_policy`（單列，migrator 擁有，runtime 只有 `SELECT`）：
`singleton BOOLEAN PRIMARY KEY CHECK (singleton)`、`invitation_required BOOLEAN`、
`rate_per_hour INTEGER CHECK (rate_per_hour BETWEEN 1 AND 1000000)`、`revision`、`updated_at`。
migration 以 fail-closed 的值建立這一列（`invitation_required = TRUE`、`rate_per_hour = 20`，即
目前的預設上限）。`auth` 分區新增 `northstar_registration_policy_apply(invitation_required,
rate_per_hour)`：節點啟動時經 auth 連線池以程序設定套用，值改變時推進 `revision` 並寫入
`registration.policy.apply` 稽核列。理由：

- 「只限邀請」與上限是部署設定，不是管理員在執行期切換的開關，所以不併進
  `admin_runtime_settings`（布林鍵值表，開啟需要管理員）；
- 寫入權在 auth 角色，只有 SQL 權限的 runtime 改不了；持有程序秘密者本來就能發出註冊授權，
  邊界與 0239 相同；
- 多節點要用同一份設定；最後啟動的節點決定生效值，啟動時記錄是否改變了資料庫的值。
  `registration_closed` 維持原狀（管理員控制，啟動種子只能關閉）。

**一次性註冊授權。** `auth_issuance_grants.purpose` 的 CHECK 加入 `registration`。`auth` 分區新增
`northstar_auth_registration_grant_issue(requested_account UUID, requested_username TEXT,
requested_digest BYTEA)`：

- `user_id` 為程序預先產生的新帳號 id，`auth_generation` 為 0（新帳號的初始值），授權表本來就沒有
  外鍵，可以指向尚不存在的帳號；
- 簽發時以不加鎖的讀取提早拒絕：帳號 id 或使用者名稱已存在、`registration_closed` 為真；
- 以 `northstar.auth-grant:registration` advisory lock 計數，全部帳號共用最多 256 張未過期的註冊
  授權，60 秒過期、只能用一次，與 0239 相同。

材料摘要（Rust 與 SQL 各實作一次，db-it 比對兩邊相同）：

```text
sha256( "northstar/registration/v1"
        || len(username) || username            -- UTF-8，len 為 int4 大端
        || len(password_hash) || password_hash  -- Argon2 PHC 字串
        || scram-verifiers/v1 的編碼（0239 定義，含可選的 SCRAM-SHA-1） )
```

**新的 `northstar_user_register`。** `DROP` 舊的 15 參數簽章，新簽章移除 `invitation_required`
與 `registration_rate_per_hour`，把 `requested_invitation_hash BYTEA` 換成
`requested_invitation_token TEXT`，尾端加 `issuance_grant UUID`：

1. 輸入檢查與 `registration_closed`（`FOR SHARE`）同現狀；
2. 以 `FOR SHARE` 讀 `registration_policy`，以表中的 `rate_per_hour` 計算准入帳本，以表中的
   `invitation_required` 決定是否必須帶邀請；
3. 邀請原文由資料庫以 `sha256(convert_to(token, 'UTF8'))` 雜湊後比對，與 `auth::token_hash` 相同
   （程序先去掉前後空白）；runtime 讀得到的 `token_hash` 不再能兌換；
4. 在寫入 `users` 之前呼叫私有的 `northstar_auth_grant_consume(grant, 'registration', id, 0,
   digest)`，摘要由函式從收到的使用者名稱與驗證值計算；不相符時回傳新的結果 `grant_rejected`
   （Rust 對應為內部錯誤，不洩漏給客戶端）；
5. 其餘（使用者名稱 advisory lock、容量、准入帳本、稽核列）不變。

授權在關閉、上限、使用者名稱與邀請檢查之後、取得帳號容量之前消費，所以被拒絕的註冊（名稱已被使用、
超過上限、邀請不符）不消耗授權；授權仍會在 60 秒後過期。

Rust：`PreparedRegistration` 產生驗證值後，由 `AuthIssuer` 經 auth 連線池簽發註冊授權，再在
runtime 交易呼叫新簽章；簽發被拒時以 `NULL` 授權呼叫，讓資料庫照原本的順序回報關閉、上限或名稱已被
使用。`create_user_with_invitation_in_tx` 與兩個入口不再傳入政策參數。HTTP 註冊在交易前的提早
檢查（每小時上限、邀請要求）仍用程序設定，只決定是否先回錯誤；是否建立帳號以資料庫為準。節點啟動時經
auth 連線池以 `northstar_registration_policy_apply` 套用設定。開發模式共用主連線池，同 0239。
（實作於 migration 0242。）

bootstrap 管理員：維持原狀。

### 10.6 驗證

角色 CI：

- runtime 以任何 actor 與偽造、他人或過期的 bearer 呼叫 `northstar_api_operation_enqueue` 都寫不出
  日誌列；runtime 讀不到 bearer，只讀得到摘要，以摘要當 bearer 也被拒；
- runtime 不能以任意 `canceled_by` 取消操作；
- runtime 不能執行 `northstar_auth_registration_grant_issue` 與 `northstar_registration_policy_apply`
  （`42501`），不能寫 `registration_policy`；
- runtime 沒有授權時不能註冊，帶 `token_hash` 而非邀請原文時兌換不了邀請；
- auth 角色簽發的註冊授權能被消費一次。

db-it：

- 入列：證明過的管理員能入列且 actor 與 generation 來自資料庫；非管理員、停用、過期 session、
  他人的 bearer、已撤銷的 bearer 都被拒；
- 取消：同上；
- 註冊：偽造的授權 id、過期的授權、他人的授權（帳號 id 或使用者名稱不同）、摘要不符（驗證值被換）、
  重放（第二次使用）都被拒；`registration_policy` 的 `invitation_required` 與上限生效；邀請原文可兌換、
  摘要不可；Rust 與 SQL 的摘要一致。

### 10.7 分片

1. API 操作日誌：一個 migration，`enqueue` 與兩個 cancel 綁定 bearer。
2. 註冊：一個 migration，`registration_policy`、`registration` 授權用途、兩個 `auth` 分區函式與新的
   `northstar_user_register`。

每片更新 DATABASE_ROLES、KNOWN_ISSUES 的 `ARCH-DB-ROLE`、engineering-structure 的新 5.x 小節、
next-steps-roadmap 與 target-architecture 的階段紀錄；migration 編號與階段編號取推送時的下一個。

## 11. C2S actor 綁定串流憑證（WP-979）

狀態：設計（2026-12-20）；第 2 片（MUC，migration 0243）與第 3 片（PEP 與 PubSub，migration 0244）、第 4 片（MIX 與 MIX-PAM，migration 0245）與第 5 片（檢舉與申訴，migration 0246）已實作。
每片的現況以 DATABASE_ROLES 與 KNOWN_ISSUES 的 `ARCH-DB-ROLE` 為準。

### 11.1 問題與原則

0240 之後只有 XEP-0133 指令 session 要求串流憑證。C2S 的其他 capability 仍以呼叫端傳入的
actor 判斷權限，而 runtime 讀得到 `users`、`muc_affiliations`、`mix_channel_roles` 與
`pubsub_affiliations`，所以被入侵的 runtime 能以任何本地帳號的名義改房間、節點與頻道。

盤點（11.3）另外發現兩種比「採信 actor」更弱的情況：

- **沒有 actor**：MUC 的變更函式（`northstar_muc_affiliation_set`、
  `northstar_muc_room_configure_incarnation`、`northstar_muc_room_destroy` 等）只帶目標，
  不帶 actor，授權完全在 Rust；actor 只出現在事後寫入的操作日誌
  `northstar_cluster_muc_operation_record`。只綁定日誌函式擋不住直接呼叫變更函式。
- **本地或遠端由呼叫端決定**：PubSub 與 MIX 的 actor 是 JID 字串，遠端 actor 是合法的
  （S2S），而判斷「這個 JID 是否本地」用的網域也是 runtime 傳入的
  （`local_domain`、`requested_server_domain`）。只要說 actor 是遠端，就能跳過任何
  只對本地 actor 要求的證明。

原則：

1. 本地帳號在 C2S 串流上發起、會改變房間／節點／頻道權限或內容的操作，由資料庫核對串流
   憑證，actor 從憑證推導或與憑證比對，不再採信呼叫端；
2. 「是否本地」由資料庫決定：本機網域存在 migrator 擁有的表裡（11.2.1），網域是本機的
   actor 一律要求憑證，網域不是本機的 actor 一律不得附憑證；
3. 不能放進熱路徑：群組聊天訊息、presence、遞送、扇出與工作器不綁定（11.8）；
4. 每片一個 migration。變更函式本身帶 actor 的領域（PEP、PubSub、MIX、檢舉）以
   `DROP FUNCTION` 移除舊簽章，新簽章多帶憑證並呼叫共用的私有輔助函式；MUC 的變更函式
   不帶 actor，改為同一交易內先授權（11.2.3），變更函式以 `CREATE OR REPLACE` 改寫、
   簽章不變；
5. 遠端 actor（S2S、元件）本任務不綁定，維持呼叫端採信，但資料庫仍核對遠端 actor 自己的
   affiliation 或角色（11.5）。

### 11.2 共用機制

#### 11.2.1 本機網域

新表 `deployment_xmpp_domain`（單列，migrator 擁有，所有 workload 沒有表權限）存放部署的
XMPP 網域。`migrate_for_domain` 每次啟動以 migrator 連線池寫入（與 RFC 7622 身分遷移
同一處），runtime 改不了。私有函式 `northstar_hosted_domain()` 回傳網域，
`northstar_jid_is_hosted(jid)` 判斷 bare JID 的網域是否為本機網域。網域列不存在時兩者回傳
NULL，綁定函式一律拒絕（fail closed）。部署只服務一個網域（`environment.domain`），
本機的 MIX 與 MUC 服務網域另由各自的函式從這個網域推導。

migration 0247 修正判定：0243 以字串比對網域，`victim@EXAMPLE.COM`、全形或結尾多一個點的
寫法會被當成遠端。現在網域以 `lower(normalize(…, NFKC))`、`。` 視為句點並去掉一個結尾句點後
與本機網域比對，相同就算本機（要求憑證，且憑證的 JID 必須完全相同）；不同時，網域必須是
資料庫看得出的 Rust 正規形式（`prepare_domainpart`：小寫 U-label、NFC、無 A-label、碼位在
`northstar_xmpp_domain_code_points()` 表內），否則回傳 NULL 而被拒。碼位表與 idna crate 的
對應由 db-it `room::hosted_domain_fold` 核對。

#### 11.2.2 私有輔助函式

`northstar_stream_credential_actor(presented_credential TEXT)`（私有 definer）回傳憑證證明的
`(lease_id, user_id, full_jid)`，條件與 0240 的 `northstar_stream_credential_bind_actor`
相同：摘要相符、租約存在且未過期、租約的 `connection_id` 與 `full_jid` 仍是簽發時的值、
帳號啟用且 `auth_generation` 未變。鎖見 11.6。各 capability 用它比對自己的 actor：

| actor 形式 | 比對 |
| --- | --- |
| 本地帳號 UUID（PEP 擁有者、MIX-PAM） | `user_id` 相同 |
| bare JID（PubSub、MIX、MUC 的 actor） | `split_part(full_jid,'/',1)` 相同，且網域是本機網域 |
| full JID（MUC occupancy、設定擁有者） | `full_jid` 相同 |
| 參與者 UUID（MIX 偏好與訂閱） | 該參與者列的 JID 等於憑證的 bare JID |

0240 的 `bind_actor` 保留給 XEP-0133，鎖模式依 11.6 一併修改。

#### 11.2.3 MUC 的交易內授權

MUC 的變更函式不帶 actor，逐一加 actor 參數等於把 Rust 的授權流程整個重寫。改為在同一個
交易內先建立授權，變更函式再核對：

- 新表 `muc_transaction_authorities`（migrator 擁有，runtime 沒有權限），鍵是
  `(pg_current_xact_id(), room_id, source)`，記錄來源（`stream`、`remote`、`system`、
  `admin_intent`）、actor 的帳號或 bare JID、full JID、串流的連線，以及 actor 的持久
  affiliation。affiliation 在交易第一次核對時讀取（這時 runtime 已鎖住房間與 affiliation，
  交易自己還沒改任何東西）並保留到交易結束：XEP-0045 以請求開始時的權限判斷整個請求，
  owner 在同一批次裡先降自己、再升別人時，後面的項目仍以 owner 判斷。occupancy 角色每次
  核對都重新讀；
- 列只活在交易內：`DEFERRABLE INITIALLY DEFERRED` 的 constraint trigger 在提交時刪除
  自己插入的列，回滾時插入本來就不存在。runtime 以 `SET CONSTRAINTS ... IMMEDIATE`
  只會讓授權提早消失（fail closed）；`xid8` 不會重複，所以別的交易看不到也用不到；
- 建立授權的函式：
  - `northstar_muc_actor_authorize(room, actor_full_jid, presented_credential)`（runtime）：
    本機網域的 actor 必須帶憑證，憑證的 full JID 等於 actor；遠端 actor 不得帶憑證，記為
    `remote`（11.5）；
  - 已由資料庫核對前提的鎖函式順便記錄 `system` 授權：
    `northstar_muc_room_lock_expired_configuration` 與 `..._configurations`（設定租約已過期）、
    `northstar_muc_room_lock_temporary`（非持久且沒有存活的 occupancy），以及
    `northstar_muc_room_lock_configuration_owner`（設定擁有者取消鎖定中的房間時，房間以系統的
    tombstone 退役；鎖住時已核對 actor 就是設定擁有者）；
  - `northstar_muc_destroy_intent_lock`（管理員經 REST 記錄的銷毀意圖，0236 起要求
    bearer）記錄 `admin_intent`；
- 變更函式呼叫私有的 `northstar_muc_authority_require(room, action, ...)`，依 XEP-0045
  的最低權限核對：

| 變更 | 需要的授權 |
| --- | --- |
| `room_configure_incarnation`、`room_lock_configuration_owner`（取消鎖定房間） | actor 是 owner；取消時 actor 的 full JID 等於 `configuration_owner_jid` |
| `room_destroy` | actor 是 owner，或 `system`、`admin_intent` |
| `affiliation_set`、`affiliation_remove` | owner 可改任何 affiliation；admin 只能在目標原本與新的 affiliation 都不是 owner／admin 時改 member、outcast、none；自行註冊（目標就是 actor、新值是 member、房間 `allow_registration`） |
| `affiliation_register_nick`、`affiliation_clear_nick` | 目標就是 actor，或 actor 是 owner／admin |
| `affiliation_admit_member`（邀請授予 member） | actor 有存活的 occupancy 或 member 以上的 affiliation，且房間 `allow_invites` 或 actor 是 owner／admin |
| `room_set_subject` | actor 的 occupancy 角色是 moderator，或 affiliation 是 owner／admin，或房間 `allow_subject_change` 且角色是 participant |
| `occupancy_set_role`、`occupancy_set_target_affiliation` | actor 的角色是 moderator，或 affiliation 是 owner／admin |
| `archive_apply_retraction`（`moderator`） | actor 的角色是 moderator，或 affiliation 是 owner／admin（與 Rust 端的判斷相同） |
| `room_reserve`（建立房間） | 本機擁有者：`stream` 授權的帳號就是擁有者、full JID 就是設定擁有者；遠端擁有者：網域不是本機網域 |
| `occupancy_join` | 本機房客：`stream` 授權的帳號、full JID 與連線都與這筆 occupancy 相同；遠端房客：網域不是本機網域 |
| `cluster_muc_operation_record` | `config`、`affiliation`、`role`、`ban`、`kick`、`destroy`、`locked_expiry`、`subject`、`admin_batch` 這幾種操作：`local_database` 與 `federated_verified` 來源的 actor 必須等於交易內授權的 actor，`system` 與 `admin_control` 來源必須有 `system` 或 `admin_intent` 授權。加入、改暱稱、離開等房客自己的轉移由各自的 occupancy 函式核對，不在這裡重複 |

變更函式被拒時以 `42501` 中止交易，所以批次裡被拒的一項不會讓其他項目單獨提交；只回傳
「沒有列」的是鎖函式（設定、取消鎖定房間），Rust 端照原樣對應為 `Forbidden` 或
`LockedByAnother`。

Rust 端在每個 MUC 變更交易鎖房間前呼叫一次授權函式；現有的 `lock_room`、
`lock_exact_occupancy`、`affiliation_lock` 順序不變。直接寫入的舊輔助函式
（`set_muc_affiliation`、`set_federated_muc_affiliation`、`set_muc_affiliations_batch`、
`register_local_muc_member`、`unregister_local_muc_member`、`set_local_muc_subject`）沒有
生產呼叫者，改為必須帶 actor 與憑證（`MucActorProof`）；不帶 actor 的系統銷毀
`delete_muc_room` 與 `MucRetirement::Destroy` 沒有生產呼叫者，資料庫也不再接受沒有
`system` 授權的銷毀，一併移除。

### 11.3 盤點與判定

範圍：runtime 分區中以本地帳號為 actor、會改變房間、節點或頻道的權限或內容的 capability。
判定：**綁定**＝要求串流憑證；**授權**＝經 11.2.3 的交易內授權；**不綁定**附理由。只取鎖、
只讀、計數或投影的輔助函式（`*_lock*`、`*_advance_sequences`、`*_key_share`）都不綁定：
它們不改變權限或內容，且與綁定的變更在同一個交易。

#### MUC（0202、0203、0204、0205）

| capability | 判定 | 理由 |
| --- | --- | --- |
| `northstar_cluster_muc_occupancy_join`（本地身分） | 綁定 | 建立 occupancy，之後的 exact occupancy 證明（續約、刷新、改暱稱）都以它為準；資料庫目前不核對 `local_user` 擁有 `bare_jid`。憑證的帳號、full JID 與 connection 必須等於 occupancy 的值 |
| `northstar_muc_room_reserve`（本地擁有者） | 綁定 | 以任何帳號 UUID 建立 owner affiliation；憑證的帳號等於 owner、full JID 等於設定擁有者 |
| `northstar_muc_actor_authorize`（新） | 綁定 | 11.2.3 |
| `room_configure_incarnation`、`room_lock_configuration_owner`、`room_destroy`、`room_set_subject`、`affiliation_set`／`remove`／`register_nick`／`clear_nick`／`admit_member`、`occupancy_set_role`、`occupancy_set_target_affiliation`、`archive_apply_retraction`（moderator） | 授權 | 不帶 actor 的變更 |
| `cluster_muc_operation_record` | 授權 | actor 必須等於交易內授權的 actor |
| `northstar_muc_room_configure`（舊版） | 授權 | 實作時更正：單機的舊設定路徑（`update_muc_config`）仍呼叫它，所以保留在 runtime，改為與 `configure_incarnation` 相同地要求 owner 授權 |
| `message_store_discussion`、`origin_admit`／`share`／`expire`、`message_store_origin_discussion`、`archive_lock_table_row_exclusive`、`occupancy_renew`、`occupancy_refresh_activity` | 不綁定 | 每則群組訊息與每個 occupant IQ 的熱路徑；actor 由綁定的 join 建立的 exact occupancy 證明 |
| `archive_apply_retraction`（author） | 不綁定 | 訊息路徑；資料庫已核對 actor 是原作者 |
| `message_store_subject` | 不綁定 | 與已授權的 `room_set_subject` 同交易 |
| `occupancy_transition`、`occupancy_rename`、`occupancy_refresh_presence`、`occupancy_associate_sm` | 不綁定 | 只作用於 exact occupancy（full JID、connection、owner node）；離開、暫停、斷線在清理時執行，那時已沒有串流；恢復由 XEP-0198 claim 移到同一帳號的新連線；改暱稱另由 `operation_record`（`rename`）的授權涵蓋 |
| `occupancy_expire`、`occupancy_revoke`、`occupancy_revoke_room`、`occupancy_apply_configuration`、`occupancy_set_affiliation`、`occupancy_renew_batch`、`room_lock_expired_configurations`、`archive_expire_*` | 不綁定 | 系統、工作器或帳號刪除，沒有串流 |
| `room_share_archive_view` | 不綁定 | 遠端 MAM 檢視者，只取共享鎖 |
| `room_set_occupant_secret` | 不綁定 | 一次性回填，不帶 actor |
| `destroy_intent_record`／`lock`／`remove` | 不綁定 | REST（bearer）與操作工作器；工作器的 actor 依第 10 章由入列時證明過的管理員決定 |
| `cluster_muc_outbox_*`、`delivery_*`、`dead_letter_*` | 不綁定 | 遞送與工作器 |

#### PEP（0206、0207）

| capability | 判定 | 理由 |
| --- | --- | --- |
| `pep_node_create`、`pep_node_configure`、`pep_node_delete`、`pep_items_publish`、`pep_items_replace`、`pep_items_purge`、`pep_items_retract` | 綁定（擁有者） | 擁有者的 C2S 請求，含同一串流上的 vCard 頭像轉換、個人資料與 XEP-0049 書籤轉換；`delete`、`purge`、`retract` 目前完全不檢查 actor |
| `pep_subscription_insert`、`pep_subscription_bind`（本地訂閱者） | 綁定（訂閱者） | 訂閱者是本地帳號時以憑證證明；`subscriber_user` 為 NULL 只允許遠端 JID，解決只比對 localpart 的問題 |
| `pep_subscription_delete` | 綁定 | 憑證的帳號必須是擁有者或訂閱者；遠端訂閱者的取消走 S2S |
| `pep_subscriptions_cancel_inaccessible` | 不綁定 | 名冊 capability 的單調副作用，actor 常是遠端或另一個本地使用者 |
| `pep_node_lock`、`pep_items_lock`、`pep_item_lock_latest`、`pep_subscription_lock`、`pep_audience_lock` | 不綁定 | 鎖；`pep_node_lock` 也在遞送授權的熱路徑 |

#### PubSub（0215、0228、0235）

| capability | 判定 | 理由 |
| --- | --- | --- |
| `pubsub_node_create`、`pubsub_collection_edge_insert`／`delete`、`pubsub_node_configure`、`pubsub_node_purge`、`pubsub_node_delete`、`pubsub_items_publish`、`pubsub_items_retract`、`pubsub_affiliations_apply`、`pubsub_subscription_resolve`、`pubsub_subscriptions_owner_set`、`pubsub_subscribe`、`pubsub_subscription_options_set`、`pubsub_unsubscribe` | 綁定（本機網域的 actor） | actor 是 bare JID；本機網域的 actor 要求憑證，遠端 actor 走 S2S |
| `pubsub_whitelist_subscriptions_revoke` | 不綁定 | 與已綁定的 `pubsub_node_configure` 同交易 |
| `pubsub_account_nodes_release`、`pubsub_account_subscriptions_release` | 不綁定 | 帳號刪除；管理員路徑已由 0240 的 claim 證明 |
| `pubsub_digest_*`、`pubsub_subscriptions_cleanup_expired`、0225 的 outbox | 不綁定 | 遞送、重播與工作器 |
| 各 `*_lock*` | 不綁定 | 鎖 |
| `pubsub_node_key_share_lock`、`pubsub_digest_enqueue` | 不綁定 | 原判定為沒有生產呼叫端、本片收回；實作時更正：`pubsub_digest_enqueue` 仍由 outbox 的摘要路徑（`enqueue_pubsub_digest`）呼叫，必須留在 runtime；`pubsub_node_key_share_lock` 確實沒有呼叫端，但它只取 `FOR KEY SHARE` 鎖、不改資料，收回留待之後清理 manifest 時一併處理 |

#### MIX（0211、0214、0220、0233）

| capability | 判定 | 理由 |
| --- | --- | --- |
| `mix_channel_create`、`mix_channel_set_info`、`mix_channel_configure`、`mix_channel_destroy`、`mix_access_entry_put`／`remove`、`mix_invitation_issue` | 綁定（本機網域的 actor） | 擁有者與管理員的變更；`configure` 的凍結頻道分支目前只憑名稱採信伺服器管理員，優先處理 |
| `mix_participant_join`、`mix_participant_leave`、`mix_participant_set_nick`、`mix_registered_nick_put` | 綁定（本機網域的 actor） | 目前完全不檢查本地帳號 |
| `mix_participant_preferences_put`、`mix_subscriptions_change` | 綁定 | 只帶參與者 UUID；參與者的 JID 必須等於憑證的 bare JID |
| `mix_message_tombstone` | 綁定（本機網域的 actor） | 只在撤回分支，不在一般遞送路徑 |
| `mix_pam_membership_begin_join`／`begin_leave`、`mix_pam_membership_join_local` | 綁定 | 目前只比對 localpart，不比對網域；憑證證明帳號與 full JID |
| `mix_pam_memberships_remove_for_destroy` | 綁定 | 在 `mix_channel_destroy` 之前執行，單獨呼叫時能以任何擁有者 JID 移除投影 |
| `mix_invitation_consume` | 不綁定 | 由邀請 token 證明，加入者由綁定的 `participant_join` 證明 |
| `mix_muc_mirror_link`、`mix_muc_mirrors_reconcile` | 不綁定 | 只配對同一 JID 已在兩邊擁有的頻道與房間，啟動回復也會做同樣的事 |
| `mix_channels_freeze_for_account_deletion`、`mix_pam_membership_complete`／`rollback` | 不綁定 | 帳號刪除（管理員路徑已由 claim 證明）、S2S 回應與工作器 |
| `mix_event_store`、`mix_presence_*`、`mix_event_remove`、0230、0231、0234 | 不綁定 | 訊息與 presence 熱路徑、衍生效果、遞送與日誌 |
| `mix_banned_participants_remove`、`mix_pam_memberships_set_nick`、`mix_pam_subscriptions_mirror`、`mix_pam_memberships_remove_departed` | 不綁定 | 已綁定變更的衍生投影 |
| 各 `*_lock*` | 不綁定 | 鎖 |

#### 檢舉（0208）

`northstar_abuse_report_create` 與 `northstar_abuse_appeal_create` 只從 REST
（`POST /api/v1/reports`、`/reports/{id}/appeals`）進入，沒有 C2S 路徑（沒有 XEP-0377），
而 0236–0238 漏掉了它們：函式本身接受任何啟用中帳號的 UUID。改為要求呼叫端的 REST bearer，
呼叫 0236 的 `northstar_api_session_bind_actor`；鎖順序與 REST 交易已取的
`northstar_api_session_hold` 相同。KNOWN_ISSUES 把它列為 C2S 是誤植。將來加入 XEP-0377
時，C2S 入口另用串流憑證。`northstar_abuse_report_evidence_lock_record` 與
`northstar_abuse_report_key_share` 只由 legal hold capability 在 SQL 內呼叫，本片改為私有。

### 11.4 叢集

盤點結果：C2S 發起的 MUC、MIX、PEP 與 PubSub 變更都在持有串流的節點、在該串流的
`ProtocolSession` 裡執行；PostgreSQL 是權威，叢集訊息（`muc_broadcast`、
`muc_role_change`、`muc_evict`、MIX 與 PEP 遞送）只在提交後攜帶通知與 Redis 投影。沒有
「把請求轉到房間或節點所在節點執行」的路徑，所以本任務不需要把證明帶過叢集。沒有串流的
跨節點例外都是系統動作：SM 到期的 MUC 清理、outbox 工作器、遠端 PAM 的完成與回滾。

將來若有操作必須在別的節點執行，做法是在串流所在節點由資料庫發出單次操作證明，不把憑證
原文放進叢集訊息：

- runtime capability `northstar_stream_operation_proof_issue(credential, operation, target_digest)`
  核對憑證，產生隨機證明並只存摘要，綁定租約、憑證摘要、actor、操作種類與目標摘要，
  30 秒過期；
- 證明隨簽章的叢集訊息送到目標節點，目標節點的 capability 以私有函式刪除並取回（只能用
  一次），且重新核對憑證列與租約仍存活，串流已斷就拒絕；
- 叢集訊息本身已有簽章、10 秒期限與重放圍欄，證明外洩到 Redis 只在 30 秒內、對同一個
  操作與目標有效。

### 11.5 遠端 actor（後續）

S2S 與元件的 actor 本任務不綁定：資料庫仍採信 runtime 說的遠端 JID，但只在網域不是本機
網域時接受，且照樣核對該遠端 JID 自己的 affiliation、角色或參與者列，所以冒用範圍縮小到
有遠端擁有者或管理員的房間、節點與頻道。後續做法：S2S 入站連線在完成對端驗證
（dialback 或 SASL EXTERNAL）後，由 auth 連線池替該連線發出「對端網域憑證」，鍵為 S2S
連線租約、記錄已驗證的網域，capability 核對遠端 actor 的網域等於憑證的網域；元件比照，
以元件連線的握手結果發出。

設計見第 12 章（WP-984）：現有的 S2S 與元件連線沒有資料庫租約，改由新的對端租約表承載。

### 11.6 鎖

0240 的 `bind_actor` 與 `lock_claim` 對租約與憑證列取 `FOR SHARE`，會擋住租約續期的
`UPDATE`（只改 `lease_until`、`updated_at`）。評估改用 `FOR KEY SHARE`：

| 並行操作 | 對租約或憑證列做什麼 | `FOR SHARE` | `FOR KEY SHARE` |
| --- | --- | --- | --- |
| 租約續期 | `UPDATE lease_until, updated_at` | 等待 | **不等待** |
| 釋放、清除過期租約 | `DELETE` 租約（憑證列串聯刪除） | 等待 | 等待 |
| XEP-0198 轉移 | `UPDATE connection_id`（`UNIQUE`，屬於鍵） | 等待 | 等待 |
| 斷線撤銷 | `DELETE` 憑證列 | 等待 | 等待 |
| 重新簽發 | `ON CONFLICT DO UPDATE credential_digest`（`UNIQUE`） | 等待 | 等待 |

結論：改用 `FOR KEY SHARE`。會使憑證失效的操作仍全部等待正在執行的交易；續期不改變
任何授權相關的值，不需要等。租約到期是時間條件，在核對當下判斷，核對通過後才到期的交易
視為在到期前發生。

帳號列：改密、停用與撤銷推進 `auth_generation` 或設定 `is_disabled`，都不是鍵，
`FOR KEY SHARE` 擋不住。這與 0240 一致：`bind_actor` 實際上只鎖租約與憑證列，不鎖帳號列
（第 7 節原本寫成「把租約列與帳號列鎖到交易結束」，與程式不符，已更正）。並行的改密只會在
核對之後提交，該交易等同於在改密之前完成；改密本身不讀這些變更。需要更強保證的
XEP-0133 由 `lock_claim` 另外對帳號列取 `FOR UPDATE`，維持不變。新的
`northstar_stream_credential_actor` 對帳號列取 `FOR KEY SHARE`，擋住帳號刪除。帳號刪除先以
`FOR UPDATE` 圍住帳號列再處理房間，最後刪帳號時串聯刪除租約；actor 若只鎖租約，就會在
「我持有租約、等房間」與「刪除持有房間、等租約」之間死結。對帳號列取 `FOR KEY SHARE`
讓帳號自己的操作在授權時就排在刪除之後（帳號 → 房間，與刪除同序），代價是帳號被圍住時，
該帳號自己的 MUC 操作要等刪除提交或放棄。

`lock_claim` 的結論相同，一併改為 `FOR KEY SHARE`；`bind_actor` 也改（簽章不變，以
`CREATE OR REPLACE` 修改），兩者放進第一片（MUC）的 migration。

鎖順序：憑證核對在任何房間、節點或頻道的鎖之前（租約 → 憑證 → 帳號 → 業務列），與 0240
的簽發順序相同（先租約再憑證）。

### 11.7 簽發時機

現況（0240）：綁定或 XEP-0198 恢復後立即簽發，取代綁定時被拒則改在第一次使用時簽發。

| 做法 | 成本 | 好處 |
| --- | --- | --- |
| 綁定時立即簽發 | 每次綁定多一次 auth 連線池往返（每節點最多 4 條），登入風暴時與登入授權搶同一個連線池 | 第一個使用者操作不多等 |
| 第一次使用時簽發 | 只有真的做綁定操作的串流付出 | 只收發訊息的串流（機器人、推播喚醒）完全不碰 auth 連線池 |

本任務之後，MUC 加入、PEP 發佈與書籤都要憑證，一般客戶端登入後幾秒內就會用到（自動加入
書籤房間、發佈 OMEMO 裝置清單），兩種做法對這些客戶端的總往返次數相同，差別只在往返落在
綁定回應之前或第一個操作之前。結論：維持「綁定時簽發、失敗時於第一次使用補發」，
往返落在使用者看不到的綁定階段；簽發失敗不影響綁定。只收訊息的串流多付一次往返，
在每節點 4 條連線的容量內。部署若觀察到登入風暴時 auth 連線池等待，可改為只在第一次
使用時簽發，不影響資料庫的語意。

### 11.8 效能

綁定只出現在使用者主動的管理與發佈操作：加入房間、改設定與 affiliation、PEP 與 PubSub
的發佈與訂閱、MIX 的加入與管理。群組訊息、presence、遞送、扇出、重播與工作器都不經過
綁定函式（11.3 的「不綁定」列）。每次綁定多一個以摘要唯一索引查憑證、以主鍵查租約與帳號
的查詢，在同一個交易內、不多一次往返；連線上已有憑證時 Rust 端不再呼叫 auth 連線池。

### 11.9 錯誤、升級與測試

- 串流沒有憑證（未綁定、取代綁定尚未移動租約、auth 連線池拒絕）時，C2S 回
  `wait`／`resource-constraint`，客戶端可重試；資料庫拒絕（偽造、過期、已撤銷）時交易
  中止，MUC 處理器把它當成內部錯誤（正常串流遇不到：憑證隨綁定、恢復與 generation 變更
  重新簽發）；
- Rust 端憑證以 `StreamCredential`（`Zeroizing<String>`）傳遞，不實作 `Debug`、不寫入日誌
  與錯誤；
- 每片以新 migration 改寫 capability，全部節點一起停機升級：`DROP FUNCTION` 的領域，舊節點
  呼叫被移除的簽章以 `42883` 失敗；MUC 的舊節點不呼叫授權函式，變更被資料庫拒絕；
- db-it 每片測偽造憑證、別的串流或帳號的憑證、租約過期、斷線撤銷、改密與停用後的舊憑證；
  角色 CI 證明 runtime 只帶 actor（UUID 或 JID）時被拒、以遠端 JID 冒充本機帳號被拒、
  輔助函式不能被任何 workload 執行。

### 11.10 分片

| 片 | 內容 |
| --- | --- |
| 1 | 本節 |
| 2 | 本機網域、`northstar_stream_credential_actor`、0240 鎖改 `FOR KEY SHARE`；MUC（11.2.3 與 11.3 MUC 表）。已完成：migration 0243 |
| 3 | PEP 與 PubSub（11.3 PEP 與 PubSub 表）。已完成：migration 0244；`pubsub_node_key_share_lock` 與 `pubsub_digest_enqueue` 沒有收回，見 PubSub 表 |
| 4 | MIX 與 MIX-PAM（11.3 MIX 表）。已完成：migration 0245；新增私有的 `northstar_mix_participant_require` 與 `northstar_stream_account_require`，C2S 只在 `set` IQ 與撤回訊息時取憑證 |
| 5 | 檢舉與申訴改綁 bearer。已完成：migration 0246；`northstar_abuse_report_evidence_lock_record` 與 `northstar_abuse_report_key_share` 改為私有 |

每片取下一個連續 migration 編號，更新 DATABASE_ROLES、KNOWN_ISSUES 的 `ARCH-DB-ROLE`、
engineering-structure（新 5.x 小節）、next-steps-roadmap 與 target-architecture 的階段紀錄。

## 12. S2S 與元件的對端網域憑證（WP-984）

狀態：設計（2026-12-21）。接續 11.5，實作分片見 12.9；現況以 DATABASE_ROLES 與 KNOWN_ISSUES
的 `ARCH-DB-ROLE` 為準。

### 12.1 問題

第 11 章之後，資料庫把 actor 分成兩種：本機網域的 actor 要求自己的串流憑證；其他網域的
actor（S2S 對端伺服器或 XEP-0114 元件轉來的）不得帶憑證，資料庫只核對它不是本機網域
（0247 起先折疊網域的寫法）。只有 SQL 權限的 runtime 因此仍能以任何遠端 JID 的名義：

- 以遠端擁有者或管理員的身分改房間（`northstar_muc_actor_authorize` 記錄 `remote` 授權）、
  以遠端創建者保留房間（`northstar_muc_room_reserve`）、以 federated 房客加入
  （`northstar_cluster_muc_occupancy_join`）；
- 以遠端 actor 訂閱、發佈或管理 PubSub 節點，以遠端訂閱者訂閱或取消 PEP，以遠端參與者
  加入、離開或管理 MIX 頻道（都經 0244 的 `northstar_stream_jid_require` 或兩個 PEP 訂閱
  證明）。

目標：遠端 actor 的網域必須是本節點一條仍存活的對端連線已驗證過的網域，而這個「已驗證」
由獨立的 `northstar_auth` 登入記錄，runtime 發不出來。威脅模型與第 1、3 節相同：持有程序
秘密（auth 連線 URL）的攻擊者仍能簽發；資料庫只證明網域，不證明 localpart 與 resource——
這是 XMPP 聯邦本身的信任模型，對端伺服器為自己網域的使用者負責。

### 12.2 現況盤點

| 項目 | 現況 |
| --- | --- |
| 入站 S2S 驗證 | `northstar-s2s` 的 `authenticate_secure_inbound`：SASL EXTERNAL 成功或 dialback `db:result` 驗證為 valid 後回傳 `InboundAuthentication { domain, .. }`；`drive_authenticated_inbound` 才產生 `connection_id`（`Uuid::new_v4()`） |
| 一條連線的網域數 | 目前一個：驗證後的非 stanza frame（包括第二個 `db:result`）被丟棄，`from` 網域不是已驗證網域的 stanza 以 `invalid-from` 結束串流；XEP-0288 bidi 只把入站連線也用於往同一網域的出站 |
| XEP-0198 S2S 恢復 | 新的已驗證連線把傳輸交給暫停中的擁有者，擁有者保留舊的 `connection_id`，範圍（本機、遠端網域、EXTERNAL、bidi）必須相同 |
| 失效 | 斷線；EXTERNAL 的憑證 session 被撤銷時以 disconnect token 斷線；聯邦政策或孤島模式在每輪檢查時斷線；SM 確認逾時、閒置與恢復視窗到期。dialback 不會重新驗證（XEP-0220 的有效性只到連線結束） |
| 元件 | XEP-0114 握手驗證後產生 `connection_id` 並登記握手網域；XEP-0225 SASL 成功時沒有網域，bind 才加入 `bound_domains`、unbind 移除；出站元件連線在握手被確認後產生 `connection_id` |
| 連線登記 | 只在記憶體（`S2sConnectionRegistry`、`ComponentRegistry`）；資料庫沒有 S2S 或元件的連線列。`deployment_session_leases`（0090）是 C2S 的：`user_id NOT NULL`、`full_jid UNIQUE`、沒有節點欄位 |
| 請求路徑 | 只有 `InboundRouteAuthority::{Federation, Component} { connection_id }` 與已驗證網域隨 stanza 進入 `route_inbound_scoped`；MUC 的 federated 處理器收到兩者，PubSub 的 `route_inbound_iq` 與 PEP 的 `InboundPepRequest` 兩者都沒有，MIX 的 `route_inbound_mix` 只有網域 |
| 執行節點 | federated 的 MUC、PubSub、PEP 與 MIX 變更都在收到 stanza 的節點、以該節點的連線池執行；叢集匯流排只帶提交後的扇出與投影（與 11.4 相同） |

### 12.3 連線租約

沒有現成的連線租約可以當鍵。比較：

| 做法 | 問題 |
| --- | --- |
| 沿用 `deployment_session_leases` | 要放寬 `user_id`、`full_jid` 的約束並讓 C2S 的容量計數、續期與清除都區分種類，改動 C2S 的熱路徑 |
| 憑證列不掛租約，只有固定期限 | 斷線、節點當機後憑證仍活到期限，且期限長短與連線長短無關 |
| **新的對端租約表** | 新表與新函式，C2S 不受影響。採用 |

新表（migrator 擁有，任何 workload 都沒有表權限，只能經函式）：

- `federation_peer_leases`：`lease_id UUID PRIMARY KEY`、`connection_id UUID UNIQUE`、
  `kind`（`s2s`、`component`）、`node_id TEXT`（`ClusterManager.node_id`，1–255 octet）、
  `credential_digest BYTEA UNIQUE`（32 octet 的 SHA-256）、`lease_until`、`issued_at`、
  `updated_at`；
- `federation_peer_domains`：`(lease_id, domain)` 為主鍵、`lease_id` 參照租約並串聯刪除，
  記錄 `method`（`dialback`、`sasl_external`、`component_handshake`、`component_bind`）與
  `verified_at`。一條連線可有多個網域：目前入站 S2S 只有一個，但 XEP-0220 的多工與
  XEP-0225 的多次 bind 都在同一個租約下加列，不必改表。

函式：

| 函式 | workload | 作用 |
| --- | --- | --- |
| `northstar_peer_credential_issue(connection, kind, node, domain, method, digest, lease_seconds)` | auth | 建立租約與第一個網域並記錄摘要，回傳 `lease_id`；同一個 `connection_id` 已有存活租約時（XEP-0198 恢復）只換摘要，且 `kind` 與 `node` 必須相同、網域必須已在租約內 |
| `northstar_peer_credential_add_domain(connection, domain, method)` | auth | 在存活租約下加一個網域（XEP-0225 的後續 bind、將來的 dialback 多工） |
| `northstar_peer_leases_renew(node, connections uuid[], lease_seconds)` | runtime | 只延長該節點、仍未過期的租約，回傳延長了的連線 |
| `northstar_peer_credential_release(connection)` | runtime | 刪除租約（網域串聯刪除），斷線時呼叫 |
| `northstar_peer_domain_release(connection, domain)` | runtime | 刪除一個網域（XEP-0225 unbind） |
| `northstar_peer_leases_reap(limit)` | runtime | 刪除已過期的租約 |

簽發的網域必須通過 `northstar_jid_is_hosted(網域) IS FALSE`（0247：正規形式且不是本機
網域），所以本機網域永遠不會出現在對端憑證裡；元件常用的本機子網域（例如
`gateway.example.com`）不是本機網域本身，可以簽發。`lease_seconds` 與 C2S 的
`capacity_session_lease_seconds` 同範圍（30–600）。

runtime 能續期、釋放與清除，但只能延長本節點仍存活的租約、只能縮短或結束：續期一條已經
斷線的連線，憑證原文也已隨連線離開記憶體，只有 SQL 權限的攻擊者拿不到。節點欄位讓一個
節點的續期不能延長別的節點的連線，節點當機時它的租約在 `lease_seconds` 內到期。

### 12.4 簽發、保存與失效

- Rust 在 `northstar-auth-postgres` 新增 `PeerCredentialAuthority`，與
  `StreamCredentialAuthority` 共用 `AuthIssuer`（auth 連線池）：產生 64 個英數字元的隨機
  憑證（`OsRng`），只把 SHA-256 交給資料庫，原文放在 `Zeroizing<String>`；
  `ServerNode` 以 `S2sHost`／`ComponentHost` 的新方法提供給 `northstar-s2s`。
- 簽發時機：入站 S2S 在 `drive_authenticated_inbound` 產生 `connection_id` 之後、讀第一個
  stanza 之前（方法是 `sasl_external` 或 `dialback`）；XEP-0114 在握手驗證之後、回
  `<handshake/>` 之前；出站元件在握手被確認之後；出站 S2S 協商了 XEP-0288 bidi 時，目標可以在同一條連線送回 stanza，所以在 `authenticate_transport` 之後替目標網域簽發（目標已以憑證驗證，方法記為 `sasl_external` 或 `dialback`），在 `connect_and_multiplex` 的清理釋放（S96 的 CI 發現 MIX 聯邦的回應走這條路）；XEP-0225 在第一次 bind 時簽發、之後的
  bind 加網域、unbind 釋放網域；XEP-0198 S2S 恢復時擁有者保留原本的 `connection_id`，
  租約與憑證都跟著擁有者，不重新簽發（S95 實作時確認恢復不換連線識別，重新簽發沒有
  必要）。對端連線數遠少於 C2S 串流，一律在連線建立時簽發；auth 連線池拒絕或逾時時連線
  照常建立但沒有憑證，下一輪續期時補發，補發之前需要憑證的請求以錯誤回覆。
- 保存：S95 實作為節點內的 `PeerCredentialTable`（以 `connection_id` 為鍵，原文是
  `Zeroizing<String>`），`InboundRouteAuthority::{Federation, Component}` 本來就帶
  `connection_id`，需要憑證的路徑（MUC 的 `federated_muc_peer_credential`，S96 的 PubSub、
  PEP 與 MIX）以它查表，不必改 `InboundRouteAuthority` 的型別。憑證不離開持有連線的節點
  （12.2 的執行節點）。
- 續期：新的關鍵工作器 `federation-peer-leases` 與 C2S 的 `deployment-capacity-session-leases`
  同一組設定（`capacity_session_heartbeat_seconds`、`capacity_session_lease_seconds`），
  每輪續期本節點持有憑證的連線。S95 實作時改為：沒有被續期的連線丟掉憑證（之後需要憑證的
  請求被拒，fail closed），並在同一輪重新簽發包含全部已驗證網域的新憑證，而不是關閉連線；
  關閉聯邦連線會讓對端重連並重送，代價比 C2S 高，而丟掉憑證已經足以讓資料庫拒絕。過期租約
  由同一個工作器以 `northstar_peer_leases_reap` 清除。
- 失效：入站 S2S 結束時（`drive_authenticated_inbound` 的清理）、元件斷線時釋放租約；
  unbind 釋放網域；EXTERNAL 憑證撤銷、聯邦政策與孤島模式都經斷線失效；節點當機時租約
  到期。dialback 的有效性本來就只到連線結束，不需要另外撤銷。

### 12.5 證明與 capability 的改法

私有輔助函式：

- `northstar_peer_credential_domains(presented TEXT)`：格式與 C2S 憑證相同
  （64 個英數字元），以摘要找存活的租約（`lease_until > clock_timestamp()`），回傳
  `(lease_id, connection_id, kind, domain)`，對租約與網域列取 `FOR KEY SHARE` 直到交易結束；
  核對當下再排除 `northstar_jid_is_hosted` 不是 `FALSE` 的網域（migrator 改了本機網域時，
  舊憑證不會因此證明本機網域）；
- `northstar_remote_actor_require(actor_jid, presented TEXT)`：actor 必須
  `northstar_jid_is_hosted(actor) IS FALSE`，且 actor 的網域等於憑證證明的某個網域
  （兩邊都是正規形式，直接以字串比對），否則以 `42501` 中止；回傳證明的 `connection_id`。

各遠端分支：

| capability | 改法 |
| --- | --- |
| `northstar_muc_actor_authorize` | 遠端 actor 要求對端憑證，`remote` 授權列記下證明的 `connection_id`（`actor_connection`） |
| `northstar_muc_room_reserve`（遠端創建者） | 改為要求同一交易內 `remote` 授權的 bare JID 等於創建者、full JID 等於設定擁有者；Rust 在保留前先為遠端創建者呼叫授權 |
| `northstar_cluster_muc_occupancy_join`（federated） | 要求 `remote` 授權的 full JID、連線與這筆 occupancy 相同，且 `requested_authenticated_domain` 等於 actor 的網域；Rust 的 federated 加入也先呼叫授權（目前只有本地加入呼叫） |
| `northstar_stream_jid_require`（14 個 PubSub capability、13 個 MIX capability 與 `northstar_mix_participant_require`） | 遠端分支由「不得帶憑證」改為 `northstar_remote_actor_require` |
| `northstar_pep_subscriber_require`、`northstar_pep_subscription_actor_require` | 沒有本地帳號的訂閱者改為要求對端憑證證明其網域；擁有者自己的取消仍以串流憑證證明 |

簽章：這些 capability 的遠端分支本來就收同一個憑證參數（目前傳 `NULL`），所以不加參數：
參數的意義改為「本機 actor 是串流憑證、遠端 actor 是對端網域憑證」。兩種憑證存在不同的
表，由資料庫的本機網域判定決定查哪一張，串流憑證不能證明遠端 actor，對端憑證也不能證明
本機 actor。沒有新參數就沒有要 `DROP` 的舊簽章；升級前的節點對遠端 actor 傳 `NULL`，
一律被拒（fail closed），所以全部節點一起升級。若改成另加 `presented_peer_credential`
參數，要再一次 `DROP` 重建 MUC、PubSub、PEP 與 MIX 的四十多個 capability，換來的只是
參數名稱，不採用。

### 12.6 不綁定

- 訊息與 presence 的扇出、遞送、MAM、事件儲存與 S2S outbox：不經上述分支（11.3）；
- MIX-PAM 的完成與回滾：遠端 MIX 服務對本機帳號 PAM 請求的回覆，由工作器處理，仍採信
  runtime 的比對；聯邦的 presence 與名冊（0212）不在 `ARCH-DB-ROLE` 的 actor 範圍；
- stanza 內容（訊息本文、PubSub payload、表單）仍由 runtime 驗證；聯邦政策、允許與封鎖
  清單、元件設定的 `allowed_domains` 也仍在 runtime，資料庫不知道設定，所以元件能 bind
  哪些網域（包括本機的服務子網域）仍由 runtime 決定。

### 12.7 鎖與效能

- 證明對租約與網域列取 `FOR KEY SHARE`：續期只改 `lease_until`、`updated_at`，不等待；
  釋放、重新簽發（換摘要，`UNIQUE` 鍵）、網域釋放都等待正在使用證明的交易。
- 鎖順序：對端租約 → 網域 → 業務列，排在任何房間、節點或頻道的鎖之前，與 C2S 的租約 →
  憑證 → 帳號 → 業務列同序；兩者不會在同一個交易內同時出現（一個 actor 只會是其中一種）。
- 只有 federated 的變更請求多一次以唯一摘要索引的查詢，在同一個交易內、不多一次往返；
  續期每個節點每輪一個陳述式；簽發每條對端連線一次 auth 連線池往返。

### 12.8 錯誤、升級與測試

- 連線沒有憑證時回對端 `wait`／`resource-constraint`；資料庫拒絕（偽造、過期、已釋放、
  網域不符）時交易以 `42501` 中止，處理器回 `internal-server-error`（正常連線遇不到）。
- 升級：新表、新函式與 grant reconciliation；全部節點一起升級（舊節點的遠端變更被拒）。
- db-it：偽造憑證、別的連線的憑證、憑證沒驗證過的網域、斷線釋放後、租約過期後、
  元件 unbind 後的網域都被拒；以本機網域簽發被拒、核對時也排除本機網域；XEP-0198 重新
  簽發後舊憑證失效；正規的遠端 actor 帶自己連線的憑證照常通過。
- 角色 CI：runtime 只帶遠端 JID（不帶或帶偽造憑證）時 MUC 授權、房間保留、federated
  加入、PubSub、PEP 與 MIX 的遠端變更都被拒；runtime 不能執行 `auth` 分區的簽發函式、
  不能讀寫兩張新表；私有輔助函式不能執行。

### 12.9 分片

| 片 | 內容 |
| --- | --- |
| 6 | 對端租約與憑證：兩張表、簽發、續期、釋放與清除，Rust 的簽發、保存、續期工作器與清理；MUC 的三個遠端分支。S95 以 migration 0248 完成 |
| 7 | PubSub、PEP 與 MIX 的遠端分支：`northstar_stream_jid_require` 與兩個 PEP 訂閱證明改用對端憑證，Rust 把憑證帶進 `route_inbound_iq`、`InboundPepRequest` 與 `route_inbound_mix`。S96 以 migration 0249 完成，另外改了 `northstar_mix_participant_require`（未知參與者時也接受對端憑證），MIX 的聯邦訊息（遠端參與者的撤回）也帶上憑證 |

每片取下一個連續 migration 編號，更新 DATABASE_ROLES、KNOWN_ISSUES 的 `ARCH-DB-ROLE`、
engineering-structure（新 5.x 小節）、next-steps-roadmap 與 target-architecture 的階段紀錄。
兩片完成後，`ARCH-DB-ROLE` 的 actor 信任就只剩 12.6 與第 1 節的程序秘密；屆時把路線圖的
G 標為完成，殘留留在 KNOWN_ISSUES。S96 之後 G 已標為完成。
