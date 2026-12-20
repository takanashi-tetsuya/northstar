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
| `northstar_user_change_password_stream`（0108） | 串流改密 | 搬 | 生產程式沒有呼叫端（只剩測試輔助函式），可以整個移到 `auth` 分區 |
| `northstar_user_apply_login`（0108） | 登入成功的圍欄與 SCRAM 驗證值升級 | 證明（`scram_upgrade` 授權） | 不帶 SCRAM 欄位時只更新 `last_login_at`，不需要授權；帶 SCRAM 欄位時必須消費授權 |
| `northstar_user_change_password_api`（0108／0238） | REST 改密 | 留 | 要求呼叫端自己的 bearer，而 bearer 只能經 `api_session` 授權建立 |
| `northstar_user_consume_recovery_generation`（0238） | 推進復原世代 | 留 | 同上，綁定 bearer |
| `northstar_passkey_challenge`／`register`／`remove`（0238） | passkey 註冊與移除 | 留 | 綁定 bearer |
| `northstar_passkey_consume`、`northstar_passkey_accept`（0145） | passkey 登入挑戰與簽章計數 | 留 | 不發出憑證；登入後的 session 與 FAST token 走上面的授權 |
| `northstar_omemo_recovery_prepare`／`seal`／`consume`／`revoke`（0238） | OMEMO 復原 | 留 | 綁定 bearer |
| `northstar_omemo_recovery_cleanup`（0178） | 清理 | 留 | 只刪除過期資料 |
| `northstar_login_epoch_stage`／`publish`／`stage_cleanup`（0175） | 登入 epoch | 留 | 記錄 user agent 的登入順序，不是能拿來登入的憑證 |
| `northstar_invitation_create`／`revoke`（0237） | 邀請 | 留 | 綁定管理員 bearer |
| `northstar_invitation_hold_active`（0177） | 邀請的鎖 | 留 | 不發出憑證 |
| `northstar_user_register`（0108／0125／0169）與邀請兌換 | 註冊新帳號 | 留（後續） | 只能建立新名稱的帳號，不能改寫既有帳號；但邀請是否必要與每小時上限仍由呼叫端傳入，被入侵的 runtime 能在註冊關閉時建立帳號。後續可比照授權綁定使用者名稱與驗證值 |
| `northstar_user_create_bootstrap_admin`（0108） | 第一個管理員 | 留 | 只在 `users` 為空時成功 |
| `northstar_user_clear_scram_sha1`（0108） | 清除 SCRAM-SHA-1 | 留 | 只移除材料 |
| `northstar_api_session_hold`／`logout`／`revoke_account`／`cleanup`（0174） | session 的鎖與撤銷 | 留 | 只鎖住或結束 session |
| `northstar_fast_candidates`／`advance`／`finalize`／`revoke_account`／`cleanup`（0173） | FAST 驗證流程 | 留 | 不寫入新的 token 材料：推進計數、把 `new` 升為目前槽位或撤銷 |
| `northstar_user_set_status_api`、`northstar_user_revoke_compromised_credentials_api`（0237） | 停用與撤銷 | 留 | 綁定管理員 bearer，只撤銷 |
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
`auth_generation` 未變，並把租約列與帳號列鎖到交易結束。因此憑證在以下情況失效：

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

- C2S：同一個串流憑證以私有輔助函式綁定 actor，各 capability 逐領域加上憑證參數，順序與
  0236–0238 相同（先管理與擁有者操作，再一般成員操作）；
- 工作器：入列的 capability 要求 bearer 或串流憑證，由資料庫把 actor 寫進日誌列，工作器
  capability 只從日誌列讀 actor。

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
