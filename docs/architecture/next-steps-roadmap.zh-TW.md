# 後續拆分與重構路線圖（S46 起）

本文件是 S45 之後的工作計劃：接下來要做什麼、依什麼順序、每項要注意什麼，以及如何驗收。目的只有一個：讓程式的架構
良好、易於維護。已完成工作的逐項紀錄仍在[工程結構藍圖](engineering-structure.zh-TW.md)第 5 節與第 8 節；各項的現況以
[已知問題](../KNOWN_ISSUES.md)、[執行計劃](../MODULARIZATION_EXECUTION_PLAN.md)與[目標架構](target-architecture.zh-TW.md)
為準。本文件只寫計劃，不重複現況；某項完成後，在本文件把該項標為完成並連到工程結構藍圖的盤點小節。

閱讀順序：先讀第 1 節（目標）與第 4 節（總表），開始某一階段前再讀該項的詳細說明（第 5 節）、工作流程（第 7 節）、
驗證（第 8 節）與注意事項（第 9 節）。

## 1. 目標：什麼叫「架構良好、易於維護」

結構面的定義在[工程結構藍圖](engineering-structure.zh-TW.md)第 1 節（一處一責、檔案可讀、測試歸位、門禁不綁版面、
狀態單一來源、變更可追溯），S16–S43 已經做到，之後只需維持。S44 起的工作是語義面，驗收條件如下：

1. **一個操作，一個交易擁有者。** 使用者可見的一個操作（admission、穩定身分、封存／離線／outbox 投影、復原 fence）
   在一個 PostgreSQL 交易內提交，不拆成各自提交的偽服務（執行計劃的邊界規則 5）。
2. **多事實查詢讀同一個快照。** 回答需要多個事實的查詢（授權＋資料列＋計數）使用一個
   `REPEATABLE READ READ ONLY` 交易；需要寫入回覆的聯邦查詢用 READ COMMITTED 加上與寫入者一致的列鎖 fence。
3. **決定寫入內容的政策在寫入交易內判斷。** 渲染與投影所依據的政策事實（可見性、偏好、logging、選項）由鎖定的列判斷，
   不使用交易前讀到的值；交易前的讀取只能當快速路徑，交易內必須重新驗證。
4. **帶身分的寫入檢查帳號權威。** 在既有鎖順序內檢查 id、username、auth generation 與啟用狀態，不符時回滾。
5. **查詢與變更分型。** 查詢命令不進入變更的 post-commit planner；查詢不帶副作用（例如隱私租約刷新必須是明確的、
   有名字的變更操作）。
6. **權威用強型別傳遞。** port 之間傳 `CanonicalJid`、明確的 bare／full 投影與型別化的節點 ID，字串只在 XML 與 DB 邊界
   出現（邊界規則 7）。
7. **純邏輯不取時間與亂數。** 時鐘與產生的 ID 由應用層注入；資料庫權威用資料庫時鐘（邊界規則 2）。
8. **關閉的功能沒有任何附屬介面。** 路由、探索、HTTP 附屬端點與 worker 都消失，而不是在 handler 內拒絕（邊界規則 4）。
9. **每個語義修正都有證據。** 單元測試證明純決策；資料庫測試以暫停點在讀取或寫入中途提交競爭的變更，證明快照與 fence；
   在唯讀連線上執行查詢，證明查詢不寫入。穩定狀態下的 XML、錯誤條件、順序與 RSM 游標不變，除非該變更是記錄在案的決定。

## 2. S82 後的現況

- 工作區 95 個 package（94 個 member 加根 crate）：`kernel`（XEP 線格式、XML、時間型別）、`platform`（設定、PostgreSQL、runtime、安全、遙測、web
  surface）、`contexts`（abuse、archive、auth、federation、message、operations、pubsub、room、roster、session、upload，
  以及跨上下文交易的 `workflows`）、`edges`（bosh、c2s、cluster、http、s2s、stream）、`tools`（架構驗證器、`northstar-db-it`、
  `northstar-test-harness`）與根 crate `northstar-server`（組合根與程序監督）。層級依賴由 `architecture-validator` 與
  `catalog/crates.yaml` 執行。
- 結構工作完成：行數基線為空（生產檔 ≤ 1,500 行、測試檔 ≤ 3,000 行），根目錄沒有測試檔，靜態門禁中能改為測試的
  已改寫（S35、S36），門禁再審計完成（S42）。S46 再拆分 9 個接近上限的檔案（WP-663–671），S47 拆分 MIX repository
  port 與治理資料生命週期模組（WP-685、WP-686），S49 把 MIX 協定與儲存的大檔拆成葉模組（WP-705），S50 把訊息處理與 session table 的大檔拆成葉模組（WP-722），S51 把名冊、presence、隱私與封鎖處理的大檔拆成葉模組（WP-738、739），S52 把帳號生命週期、註冊、認證與 OMEMO
  恢復的大檔拆成葉模組（WP-765、766），S53 把 C2S 傳輸與 SM 恢復的大檔拆成葉模組（WP-809、814），S57 把 `northstar-operations-postgres` 的
  `api_control.rs`（1,458 行）拆成取得、租約與編碼三個子模組（WP-861）；目前最大的生產檔是 `northstar-session-postgres`
  的 `capacity.rs`（1,391 行），其次是 `northstar-message-core` 的 `jingle.rs`（1,376 行）。
- 範圍：S57 審查 `northstar-workflows`（E），只碰一個上下文的帳號刪除收尾租約與兩階段冪等保留移回 auth 與 operations 的
  `-postgres` crate，其餘 52 個生產模組都跨上下文；量測顯示增量建置的主要成本在 `northstar-server` binary，維持一個
  crate（工程結構藍圖 5.53）。
- 服務能力：S58 收斂（F）。worker 在啟動時組好窄的 context，受監督閉包只持有 context；傳輸入口是以 host trait 為界的
  泛型；沒有生產呼叫者的 port 方法已刪除，`check-port-methods.mjs` 要求每個 port 方法都有生產呼叫者；已知問題
  `ARCH-SVC` 關閉（工程結構藍圖 5.54）。
- 資料庫角色：S59 開始 G，認證的兩張 bearer 憑證表改經 typed capability：runtime 失去 `fast_tokens` 的全部權限，
  `api_sessions` 只保留 `SELECT`；寫入門禁禁止生產 SQL 寫入 runtime 唯讀的表（工程結構藍圖 5.55）。S60 再移走登入
  epoch、帳號刪除租約與邀請，runtime 對這些表只保留 `SELECT` 或沒有權限（工程結構藍圖 5.56）。S61 移走 OMEMO 復原，
  認證領域的可變表都只經 typed capability 寫入與加鎖（工程結構藍圖 5.57）。S62 進入訊息領域，推播註冊與封存偏好
  也只經 typed capability 寫入與加鎖，並修正封存偏好變更在 reconciled grants 下失敗的錯誤（工程結構藍圖 5.58）。S63
  把離線重播租約、XEP-0198 恢復佇列與 BOSH 回應圍欄這三種遞送所有權也移到 typed capability（工程結構藍圖 5.59）。S64
  把離線與個人訊息的身分准入及管理服務訊息的遞送移到 typed capability，准入帳本的觸發器改為私有 definer（工程結構藍圖 5.60）。S65
  把個人撤回、MIX 遞送收件者、離線佇列與個人封存也移到 typed capability，訊息領域完成；0200 以整表鎖 capability 取代 runtime
  已無權取得的表鎖（工程結構藍圖 5.61）。S66 記錄審計修正：配額、認證、協定正確性、索引、營運與刪除死碼（5.62）。S67 以 migration 0201 收緊訊息
  capability：保留期清理的截止時間夾在資料庫時鐘、清空離線佇列與 `SHARE` 屏障只對管理員生效、個人顯示覆蓋層併入顯示 capability（5.63）。S68
  以 migration 0202 把 MUC 第一片的 8 張表移到 40 個 capability，runtime 對這些表只保留 `SELECT`（5.64）。S69
  以 migration 0203 把叢集 MUC 的操作日誌與 outbox 一族 7 張表移到 15 個 capability，runtime 只保留 `SELECT`（5.65）。S70
  以 migration 0204 把 `cluster_muc_occupancies` 移到 21 個 capability，runtime 只保留 `SELECT`，MUC 的表全部完成；0205 依審查修正加入的容量鎖與設定套用時的 outcast 撤銷（5.66）。S71
  以 migration 0206 把 `pep_nodes`、`pep_items` 與 `pep_subscriptions` 移到 16 個 capability，runtime 只保留 `SELECT`；0207 依審查讓插入訂閱與 runtime 取同一把節點鎖（5.67）。S72
  以 migration 0208 把 `abuse_reports`、`abuse_report_evidence` 與 `abuse_appeals` 移到 11 個 capability，runtime 只保留 `SELECT`，第二片以 migration 0218 把 actor 狀態、PoW 挑戰與發放視窗移到 9 個 capability，第三片以 migration 0222 把訊息准入與分片容量移到 7 個 capability，第四片以 migration 0223 把金鑰部署與其歷史移到 5 個 capability，第五片以 migration 0224 把 `audit_log` 的寫入移到 1 個 capability（5.68）。S73
  以 migration 0209 把帳號保存政策、legal hold 與六張目標表移到 2 個 capability，0210 把治理匯出租約與顯示截止點移到 4 個 capability，0213 把 API 冪等紀錄與准入容量移到 12 個 capability，0216 把 API 操作日誌、種類與目標移到 27 個 capability，0227 把管理執行設定移到 2 個 capability，0229 把叢集金鑰部署與節點實例租約移到 6 個 capability，0232 把部署容量的上限、分片、配置與帳號計數移到 1 個 capability，runtime 只保留 `SELECT`（5.69）。S74
  以 migration 0211 把 MIX 頻道一族 6 張表移到 14 個 capability（2 個私有），runtime 只保留 `SELECT`（5.70）。S75
  以 migration 0214 把 MIX 參與者一族 5 張表移到 11 個 capability（2 個私有），runtime 只保留 `SELECT`（5.71）。S76
  以 migration 0215 把 PubSub 的節點、項目、collection 邊與重新導向移到 15 個 capability，runtime 只保留 `SELECT`（5.72）。S77
  以 migration 0220 把 `mix_events` 移到 10 個 capability，runtime 只保留 `SELECT`，並修正改暱稱可繞過已登記暱稱（5.73）。S78
  以 migration 0228 把 PubSub 的 affiliations、subscriptions 與 digest queue 移到 18 個 capability（1 個私有），runtime 只保留 `SELECT`（5.74）。S79
  以 migration 0230 把 MIX 投遞佇列的五張表移到 12 個 capability，runtime 只保留 `SELECT`（5.75）。S80
  以 migration 0231 把 MIX 的 business intent、聯邦 IQ 結果與來源撤回三張表移到 7 個 capability，runtime 只保留 `SELECT`（5.76）。S81
  以 migration 0233 把 MIX PAM 的成員投影與訂閱兩張表移到 10 個 capability，runtime 只保留 `SELECT`（5.77）。S82
  以 migration 0234 把 MIX PAM 操作日誌移到 11 個 capability，runtime 只保留 `SELECT`（5.78）。S84
  以 migration 0236 把由 REST 進入的十個管理員與擁有者 capability 綁定到呼叫端自己的 API session bearer（5.80）。S85
  以 migration 0237 把其餘九個 REST 管理 capability 也綁定到 bearer，並把 5 個管理員 `SHARE` 屏障改為私有（5.81）。S86
  以 migration 0238 把帳號擁有者的十個 REST capability（含 session hold）綁定到 bearer，並讓 runtime 角色不記錄綁定參數（5.82）。S87
  以 migration 0239 讓 API session、FAST token 與 SCRAM 升級只能消費獨立 `northstar_auth` 登入發出的一次性授權，並以 0240 的串流憑證綁定 XEP-0133 指令 session（5.83）。S88
  以 migration 0241 讓 API 操作日誌的入列與取消要求管理員自己的 bearer，工作器只讀到證明過的 actor（5.84）。S89
  以 migration 0242 讓註冊消費 `northstar_auth` 登入的註冊授權，邀請要求與每小時上限改由只有該登入能改的資料庫政策決定（5.85）。S90
  以 migration 0243 讓 C2S 的 MUC 變更要求同一交易內以串流憑證證明的 actor，本機網域改由 migrator 記錄（5.86）。S91
  以 migration 0244 讓 PEP 與 PubSub 的變更要求 actor 自己的串流憑證（5.87）。S92 以 migration 0245
  讓 MIX 頻道、參與者與 MIX-PAM 的變更要求 actor 自己的串流憑證（5.88）。S93 以 migration 0246
  讓檢舉與申訴的建立要求檢舉者自己的 REST bearer（5.89）。S94 以 migration 0247 讓本機網域的判定先折疊大小寫、全形與
  結尾句點，資料庫看不出是正規形式的遠端網域一律拒絕（5.90）。S95 以 migration 0248 讓遠端 MUC actor 出示
  `northstar_auth` 登入替驗證過的 S2S 或元件連線簽發的對端網域憑證（5.91）。S96 以 migration 0249 讓
  PubSub、PEP 與 MIX 的遠端 actor 也出示這個憑證，G 完成（5.92）。
- 語義退出：C1（PubSub/PEP）16 項發現全部關閉（S44 的 8 項、S46 的 8 項），C2（Archive/MAM）15 項
  全部關閉：S45 修正 10 項、C2-12（良性競態）以測試固定並維持現狀，S47 依使用者的產品決策實作其餘 4 項（C2-08、09、10、
  13）。聯邦 MUC MAM 統一格式的對端互通證據留在 K 的 `EXT-FEDERATION`。D 從 room 開始：S48 審計 C3（MUC）與 C4
  （MIX）各 19 項，C3 在 S48、C4 在 S49 全部關閉（工程結構藍圖 5.44、5.45），room 完成。S50 審計 message（C5，21 項）
  並全部關閉（5.46），message 完成。S51 審計 roster／presence（C6，22 項）與隱私／封鎖（C7，19 項）並全部關閉（5.47），
  roster 完成。S52 審計 auth 的認證與工作階段權威（C8，20 項）與帳號生命週期（C9，21 項）並關閉（5.48；C8-16、
  C8-17、C9-18 跨到 session／傳輸的部分延後），auth 完成。S53 審計 session 生命週期（C10，15 項）與傳輸（C11，10 項）
  並關閉（5.49；C10-15 接受現狀），session／傳輸（D1）完成。S54 審計 federation 的聯邦權威（C12，7 項）與 S2S 傳輸
  （C13，5 項）並關閉（5.50），federation 完成。S55 審計 upload 的寫入權威（C14，7 項）與清理（C15，3 項）並關閉
  （5.51），upload 完成。S56 審計 abuse（C16，4 項）與 operations（C17，5 項）並關閉（5.52；C16-03、C16-04、C17-05
  只寫入文件），abuse 與 operations 完成，5.4 的上下文審計全部完成。
- workspace 測試 4,599 個（S79–S86），其中 862 個是 ignored 測試，需要 PostgreSQL、Redis 或其他專用環境，
  由 CI 的專用腳本執行（其中 723 個在 `northstar-db-it`，包括 6 個不在 CI 執行的按需量測情境）。
- Cargo.lock 492 個套件；migration 到 `0253`；`cargo audit` 與 `cargo deny` 只忽略 RUSTSEC-2026-0543（chrono 仍是
  `object_store` 的必要依賴）；RUSTSEC-2026-0459 與 RUSTSEC-2026-0542 的例外在 S104 移除。

## 3. 已完成的任務（S0–S107）

細節見工程結構藍圖第 5 節的階段表與各盤點小節。

| 階段 | 內容 |
| --- | --- |
| S0–S9 | 護欄、門禁解耦（門禁以模組讀原始碼）、拆大檔、測試歸位、根目錄分層、文件收斂、行數預算收斂、依角色拆分超標檔、測試檔拆分 |
| S10–S15 | 層級方向與四批層級搬移、叢集介面卡解耦、介面卡參數收窄 |
| S16–S18 | 原型刪除與層級門禁、平台橫切移為 crate、會話核心介面 |
| S19–S28 | 依序把 upload、archive、pubsub、roster、abuse、auth、operations（與 `northstar-workflows`）、room、message、federation 移為上下文 crate |
| S29–S31 | 會話與叢集 edge、傳輸與 `ProtocolSession`、組合根；其間升級 SQLx 0.9 |
| S32–S36 | 門禁退役、組合根收斂、組合根狀態、靜態門禁改寫為測試 |
| S37–S43 | 時間型別遷移、會話核心收窄、依賴圖衛生、微服務時代殘留清除、根 crate 測試碼遷出、門禁再審計、執行計劃與超標檔 |
| S44 | C1、C2 唯讀審計；C1 的多事實查詢改為單一快照、自動建立的發布改為一個交易、PEP 建立與 Private XML 寫入檢查帳號 generation |
| S45 | C2：MUC／MIX MAM 的讀取授權與路由、寫入時的政策取樣、MAM 關閉時隱藏附屬介面、以測試固定刪除與 legal hold 下的行為 |
| S46 | C1 第二批：重播快照、訂閱命令、寫入前提、PEP 表單政策、頭像快取、型別化權威與注入的時鐘和 ID；預先拆分 9 個接近行數上限的檔案 |
| S47 | C2 的 4 項產品決策：MIX 個人副本收斂到頻道撤回、legal hold 下撤回成功（顯示覆蓋層與 V3 匯出）、outbox 配額的 generation 列、本地與聯邦 MUC MAM 統一投影；先拆分 MIX repository port 與治理資料生命週期模組 |
| S48 | D 的 room C3（MUC）：唯讀審計 room 上下文，修正 C3 的 19 項：確切的 occupant 路由與第 2 版叢集信封、提交時的受眾、房間退役的確切效果、延遲事件的渲染事實、唯讀快照、加入與 SM 連續性、定址投遞與邀請、注入的時鐘與 ID、型別化權威；runtime 執行緒保留 8 MiB stack（WP-715） |
| S49 | D 的 room C4（MIX）：先只移動地拆分 MIX 大檔並加入型別化的 MIX 位址，再修正 C4 的 19 項：PAM 投影與名冊 delta 同交易提交、反射流量的 PAM 快照、presence 復原依資料庫時鐘分頁清完、管理表單的稀疏 patch、託管探索的單一快照與鏡像連結的 fence、relay 回程的確切路由與單一消費者、投遞綁定收件者帳號（migration 0163）、聯邦邀請結果原子提交；叢集測試改等維護掃除（WP-716） |
| S50 | D 的 message C5：先只移動地拆分訊息處理的大檔並落地行動者 fence 與事件來源，再修正 C5 的 21 項：叢集訊息契約第 14 版的確切路由交接與全叢集優先權排序、提交交易內的單一政策快照與唯讀隱私查詢、重播重驗與 Bind2 的 MAM 證明、撤回綁定寄件者帳號並取消未被持有的原文（migration 0164）、Push 的 claim 快照、C2S／S2S／元件共用處理政策、ExtDisco 型別化、Carbons 的確切受眾 |
| S51 | D 的 roster C6、C7：平行唯讀審計名冊與 presence（C6，22 項）和隱私與封鎖（C7，19 項），先只移動地拆分大檔並落地行動者、確切路由、第 15 版確切控制契約與唯讀的通訊政策讀取，再修正 41 項：訂閱轉移型別化與交易內的聯邦回覆、名冊推送的每資源游標與封鎖清單修訂 journal（migration 0165）、presence 的原子提交與 CSI、服務通知 fence、MIX 偏好的鎖順序、注入的時間與 ID、隱私命令與 active 選擇的租約、廣播與 probe 的快照、資源可見性、聯邦 presence 經擁有節點、待處理訂閱 gate、終止與封鎖 presence、房間與 PubSub 的政策 |
| S52 | D 的 auth C8、C9：平行唯讀審計認證與工作階段權威（C8，20 項）和帳號生命週期（C9，21 項），先只移動地拆分帳號生命週期、註冊、認證與 OMEMO 恢復的大檔，再修正 41 項：開始刪除不可逆與最後一位管理員、帳號權威閘鎖、改密的世代 cutoff、MIX 角色、PEP 訂閱與鎖定房間綁定確切帳號、公開註冊的 admission ledger、入侵撤銷、刪除的租約與確切扇出（migration 0166–0170）、登入 epoch 發佈與延續的世代 fence、FAST 的鎖順序、嘗試處置、授權掃描快照、Bind2 中繼資料、passkey 與 REST 登入、SCRAM 升級、注入的 entropy 與 port 型別；C8-16、C8-17、C9-18 跨到 session／傳輸的部分延後 |
| S53 | D 的 session／傳輸 D1（C10、C11）：平行唯讀審計工作階段生命週期（C10，15 項）和用戶端傳輸（C11，10 項），先只移動地拆分 SM resume 與 c2s 根模組，再修正 24 項：resume 的完整回滾、暫停的 pending 處置、CSI 延遲佇列倒入 SM 未確認 FIFO、SM 建立的世代鎖與唯讀的 live 綁定 fence（migration 0171）、accept 錯誤分類與退避、TCP 寫入前的撤銷檢查、型別化的 stream 與 BOSH 條件、帶原因的終止（conflict、not-authorized、policy-violation、system-shutdown）、BOSH 來源白名單、IPv6 依網段的 admission、可設定的傳輸期限、checkpoint 逾時保留可恢復性、注入的時鐘與 entropy、SM 擁有者狀態、帳號位址、叢集節點 id 與認證世代型別；C10-15 接受現狀；另修復自 S51 起變慢的聯邦壓力測試與被撤回的 pin-project-lite |
| S54 | D 的 federation（C12、C13）：唯讀審計聯邦權威（C12，7 項）和 S2S 傳輸（C13，5 項），關閉 12 項：outbox 過期與 FIFO 依租約判斷、admission 的明確 stanza 識別與型別化結果、經本地 router 的退回、受監督的 `federation outbox` 任務、未協商 bidi 的回覆經 outbox、錯誤對錯誤的守衛、遲到的 S2S 確認先套用、型別化的 stanza 錯誤條件、dialback 驗證連線的關閉、單一的處置、託管網域與 host-meta 快取擁有者；另完成 S53 留下的 S2S 與元件 listener 的 accept 分類，runtime 連線池關閉 JIT |
| S55 | D 的 upload（C14、C15）：唯讀審計上傳寫入權威（C14，7 項）和上傳清理（C15，3 項），關閉 10 項：停用擁有者不能預留或寫入、預留爭用與配額用盡分開（migration 0172）、收到本體後的交接對 `55P03` 有界重試、續約放棄時釋放 claim、讀本體前比對後端、下載只允許私有快取、S3 沒有記錄版本的 attempt 以 HEAD 解析後精確刪除；C14-06、C15-02、C15-03 只寫入文件 |
| S56 | D 的 abuse 與 operations（C16、C17）：唯讀審計防濫用（C16，4 項）和營運（C17，5 項），關閉 9 項：狀態被持有回答可重試（HTTP 503、XMPP `wait/resource-constraint`）、首次使用的列被清理刪除時重新建立並鎖定、審核清除先鎖定候選再重新檢查資格、首次登入的歡迎訊息只認領一次且不讓登入失敗、舉報與管理命令的 `Idempotency-Key` 先在短交易預留再執行長交易；C16-03、C16-04、C17-05 只寫入文件；沒有 migration |
| S57 | E：`northstar-workflows` 的範圍審查。先只移動地拆分 `api_control.rs`，盤點 56 個模組後把只碰一個上下文的帳號刪除收尾租約與兩階段冪等保留移回 auth 與 operations 的 `-postgres` crate；量測增量編譯與依賴扇入後維持一個 crate；沒有行為變更；另把 serde_json 升到 1.0.157 修補兩個 RustSec 公告 |
| S58 | F：服務能力收斂。叢集 listener runtime 在受監督前只組一次，worker 都只持有窄的 context；刪除 roster、room、message、upload、pubsub、s2s、stream 與 SM 復原中沒有生產呼叫者的 port 方法，以及只服務聯邦名冊授權的服務；新門禁要求每個 port 方法都有生產呼叫者；`ARCH-SVC` 關閉；沒有行為變更 |
| S59 | G 的第一片：FAST token 與 REST API session 的寫入與加鎖讀取改經 migration 0173、0174 的 typed capability，runtime 失去 `fast_tokens` 的全部權限、`api_sessions` 只保留 `SELECT`；寫入門禁禁止生產 SQL 寫入 runtime 唯讀的表；每次建立 session 都寫入稽核列 |
| S60 | G 的第二片：登入 epoch、帳號刪除租約與邀請的寫入與加鎖讀取改經 migration 0175–0177 的 typed capability，runtime 對 `user_agent_login_epochs`、`account_deletion_requests`、`invitation_tokens` 只保留 `SELECT`，對 epoch 序列與暫存表沒有權限；刪除重試延遲由資料庫推導；邀請的建立與撤銷都寫入稽核列 |
| S61 | G 的第三片：OMEMO 復原的準備、封存、消費、撤銷與清理改經 migration 0178 的 typed capability，runtime 對三張復原表只保留 `SELECT`；每個變更由函式比對預期世代與活的 API session；消費在同一個陳述式內推進世代、撤銷全部 bearer 並推高已消費的高水位 |
| S62 | G 的訊息第一片：推播註冊與結算改經 migration 0179 的 typed capability，封存偏好的取代改經 migration 0180；runtime 對這些表只保留 `SELECT` 或沒有權限；修正封存偏好變更在 reconciled grants 下以 42501 失敗的錯誤；行鎖門禁能歸屬格式化常數與 `concat!` 的鎖 |
| S63 | G 的訊息第二片：離線重播租約、XEP-0198 恢復佇列的寫入與 BOSH 回應圍欄改經 migration 0181–0183 的 typed capability；runtime 對 `sm_resume_stanzas`、`bosh_delivery_fences` 只保留 `SELECT`，對 `offline_replay_leases` 沒有權限；帶有 invoker 刪除觸發器的離線佇列、封存與准入表留到 S64 |
| S64 | G 的訊息第三片：准入帳本的觸發器改為私有 definer（migration 0184），離線與個人訊息的身分准入及管理服務訊息的遞送改經 migration 0185、0187、0188 的 typed capability，runtime 對這三張表只保留 `SELECT`、對准入容量表沒有權限；migration 0186 修正離線重播租約續期的時間點；離線佇列、個人封存與個人撤回留到 S65 |
| S65 | G 的訊息第四片：個人撤回（migration 0194）、MIX 遞送收件者與其 BOSH 回應圍欄（0196）、離線佇列（0197）與個人封存（0198）改經 typed capability，runtime 對這些表只保留 `SELECT`；0199 把 0114 的暫停 session 輔助函式改為私有 definer；0200 以 6 個整表鎖 capability 恢復 reconciled grants 下的 legal hold、匯出、撤回圍欄與清空；workload 的 `EXECUTE` 集合改從 canonical manifest 讀取；訊息領域完成 |
| S66 | 審計修正：每網段與每網域的配額、FAST 與 SASL2 的認證修正、PRECIS 暱稱比較鍵（migration 0195）等協定修正、migration 0189–0193 的索引與熱路徑、XEP-0133 的優雅關閉與看門狗的搶佔補償、刪除沒有生產呼叫者的程式與 Stage 4 工具（約 77,000 行） |
| S67 | G 的收緊（migration 0201）：保留期清理的截止時間夾在資料庫時鐘、離線收件者到期拒絕負的預設天數、清空離線佇列與 3 個 `SHARE` 屏障只對啟用中的管理員生效、個人顯示覆蓋層併入單一 capability，runtime 對 `personal_archive_display_changes` 只保留 `SELECT` |
| S68 | G 的 MUC 第一片（migration 0202）：房間、本地與外部 affiliation、MUC 封存、origin 准入、保存政策、MUC 顯示覆蓋層與 API 銷毀意圖改經 40 個 capability，runtime 對這 8 張表只保留 `SELECT`；MUC 封存的保存比照 0201 夾在資料庫時鐘，`SHARE` 屏障只對啟用中的管理員生效 |
| S69 | G 的叢集 MUC 第二片之一（migration 0203）：`cluster_muc_operations`、`cluster_muc_event_outbox`、`cluster_muc_event_delivery_items`、`cluster_muc_event_dead_letters`、`cluster_muc_outbox_capacity`、`cluster_muc_room_outbox_capacity` 與 `cluster_muc_dead_letter_capacity` 改經 15 個 capability（3 個私有），runtime 對這 7 張表只保留 `SELECT`；操作日誌只接受已配置的事件，outbox 核對摘要、分片與操作，結算要求有效的 claim token 與租約；新增叢集管理員批次清除 outcast 保留暱稱的回歸測試 |
| S70 | G 的叢集 MUC 第二片之二（migration 0204）：`cluster_muc_occupancies` 改經 21 個 capability（1 個私有），runtime 只保留 `SELECT`；加入房間以持久 affiliation、房間設定與容量、已配置的 occupancy epoch 為準，續約、轉移、改暱稱與過期只作用於擁有節點的那一列，整房撤銷要求操作紀錄；migration 0205 依審查讓加入以 `FOR UPDATE` 鎖住房間再計算容量，設定套用時撤銷 outcast |
| S71 | G 的 PubSub／PEP 第一片（migration 0206、0207）：`pep_nodes`、`pep_items` 與 `pep_subscriptions` 改經 16 個 capability，runtime 只保留 `SELECT`；建立、設定、發佈與訂閱要求擁有者是啟用中的帳號，發佈只在節點設定保存項目時寫入並裁到 `max_items`，綁定只接受與 JID localpart 相符且啟用中的本地帳號，每個節點最多 10,000 個訂閱，名冊撤銷由 `roster_items` 推導；節點與儲存配額、存取判定仍在 runtime；0207 依審查讓插入訂閱自己取節點的 audience advisory lock |
| S72 | G 的反濫用第一片（migration 0208）：`abuse_reports`、`abuse_report_evidence` 與 `abuse_appeals` 改經 11 個 capability（3 個私有），runtime 只保留 `SELECT`；檢舉要求啟用中的檢舉者，證據的雜湊、來源與時間由檢舉者看得到的封存列推導，申訴要求啟用中的原檢舉者，審核依狀態轉移並稽核每次嘗試，清除保留兩個陳述式；解析 stanza 與證據和被檢舉 JID 的關聯仍在 runtime；第二片（migration 0218）把 `abuse_actor_states`、`abuse_pow_challenges` 與 `abuse_challenge_issue_windows` 改經 9 個 capability（1 個私有），爭用仍是可重試的忙碌，發放上限在與 runtime 相同的容量鎖下判斷；第三片（migration 0222）把 `abuse_message_admissions` 與 `abuse_message_admission_capacity` 改經 7 個 capability（1 個私有），准入只在持有鍵鎖時寫入，每帳號上限在資料庫自取的帳號鎖下判斷；第四片（migration 0223）把 `abuse_key_deployments` 與 `abuse_key_deployment_history` 改經 5 個 capability，每個轉換在與 runtime 相同的部署鎖下重驗，前一金鑰只在期限已過且沒有有效參照時退役；第五片（migration 0224）把 `audit_log` 的寫入改經 1 個 capability，runtime 只保留 `SELECT`，時間與來源位址由資料庫決定 |
| S73 | G 的保存政策與 legal hold 第一片（migration 0209）：`user_retention_policies`、`legal_holds` 與六張 legal hold 目標表改經 2 個 capability，runtime 只保留 `SELECT`；保存政策只能由本人或管理員修改，非管理員只能縮短，建立 legal hold 要求啟用中的管理員並一次寫入全部目標或全部不寫，同一 request id 只有一個贏家；天數上下限、文字與目標格式檢查與稽核紀錄仍在 runtime；0210 把 `governance_export_leases` 與 `legal_hold_export_display_cutoffs` 改經 4 個 capability，只有啟用中的管理員能開啟租約、只有開啟者能延續或完成，並讓同一帳號的保存政策寫入互相等待；0213 把 `api_idempotency_records` 與 `api_idempotency_capacity` 改經 12 個 capability，准入在同一把容量鎖下計數與插入，准入後的寫入都比對 lease token；0216 把 `api_operation_journal`、`api_operation_kinds` 與 `api_operation_targets` 改經 27 個 capability，認領只有一個贏家且不等待，之後的寫入都比對 worker 與 lease token，人工對帳先鎖操作、只有一個贏家；0227 把 `admin_runtime_settings` 改經 2 個 capability，變更要求啟用中的管理員並寫入稽核列；0229 把叢集金鑰部署、節點實例與兩張只能追加的紀錄表改經 6 個 capability，金鑰世代規則與單一存活程序租約由資料庫強制；0232 把部署容量四張表改經 1 個 capability，啟動對帳的用量與每帳號檢查在擋住 runtime 建立的同一把表鎖下進行 |
| S74 | G 的 MIX 第一片（migration 0211）：`mix_channels`、`mix_channel_roles`、`mix_allowed`、`mix_banned`、`mix_invitations` 與 `mix_muc_mirrors` 改經 14 個 capability（2 個私有），runtime 只保留 `SELECT`；每個變更鎖住頻道列後重驗 revision、凍結狀態與角色，建立頻道在計數配額前取建立者 advisory lock，設定至少保留一位擁有者，凍結的頻道不再收新人；actor 由呼叫端傳入，擋不住被入侵的 runtime 冒用擁有者 |
| S75 | G 的 MIX 第二片（migration 0214）：`mix_participant_identities`、`mix_participants`、`mix_subscriptions`、`mix_participant_preferences` 與 `mix_registered_nicks` 改經 11 個 capability（2 個私有），runtime 只保留 `SELECT`；加入頻道在 runtime 相同的頻道鎖內計算人數上限並重驗可見度、暱稱、封鎖、白名單與凍結狀態，改暱稱與登記暱稱在暱稱鎖內檢查衝突；頻道設定在新擁有者帳號消失時以 `40001` 失敗；參與者 JID 由呼叫端傳入，擋不住被入侵的 runtime 冒用他人 |
| S76 | G 的 PubSub 核心第一片（migration 0215）：`pubsub_nodes`、`pubsub_items`、`pubsub_collection_members` 與 `pubsub_node_redirects` 改經 15 個 capability（1 個私有），runtime 只保留 `SELECT`；節點配額、儲存配額與 collection 子節點上限在 capability 內取得與 runtime 相同的鎖，發佈模型、payload 大小、`max_items` 裁剪、collection 擁有者與關聯政策由資料庫強制 |
| S77 | G 的 MIX 第三片（migration 0220）：`mix_events` 改經 10 個 capability，runtime 只保留 `SELECT`；儲存事件在頻道列鎖內推導發布者並依 `max_events` 修剪，presence 只作用於該參與者自己的項目，訊息撤回在鎖內重驗撤回規則；改暱稱依 mix-actor → mix-nick → 頻道取鎖並拒絕他人已登記的暱稱與頻道要求時的非登記暱稱；發布資訊、設定、存取清單與 avatar 的角色檢查與 payload 仍在 runtime |
| S78 | G 的 PubSub 核心第二片（migration 0228）：`pubsub_affiliations`、`pubsub_subscriptions` 與 `pubsub_digest_queue` 改經 18 個 capability（1 個私有），runtime 只保留 `SELECT`；每帳號訂閱上限在以 bare JID 為鍵的訂閱 advisory lock 下計數（修正 runtime 以完整 JID 為鍵、兩個資源可同時通過上限的競態），節點 10,000 個訂閱上限與最後一位擁有者在節點列 `FOR UPDATE` 下檢查，digest queue 上限在收件者 advisory lock 下檢查；訂閱只能替自己訂閱，待審訂閱只有擁有者能核准，claim 之外的 digest 不能被釋放或確認；每帳號訂閱上限、本機網域與 digest 快照的收件者與內容由呼叫端傳入 |
| S79 | G 的 MIX 第四片（migration 0230）：MIX 投遞佇列（`mix_delivery_events`、`mix_delivery_recipient_sequences`、`mix_delivery_capacity`、`mix_delivery_dead_letters`、`mix_cluster_delivery_fences`）改經 12 個 capability，runtime 只保留 `SELECT`；容量預留在 capability 內取得與 runtime 相同的 producer admission advisory lock 後才加總並判斷 100,000 列與 268,435,456 位元組的上限，死信重新排入在寫入前先預留容量；事件與序號的清理只在 READ COMMITTED 以 SKIP LOCKED 鎖候選、再以新快照重驗後刪除；遠端節點交接圍欄的建立與消費要求收件者仍持有的租約；容量增量、頻道位址與 stanza 範本仍由呼叫端傳入 |
| S80 | G 的 MIX 第四片之二（migration 0231）：`mix_business_intents`、`mix_federated_iq_results` 與 `mix_source_retractions` 改經 7 個 capability，runtime 只保留 `SELECT`；business intent 的准入要求頻道存在並回傳以 `FOR SHARE` 鎖住的既有承諾，聯邦 IQ 結果在 runtime 原本的每鍵 advisory lock 下查詢與寫入，來源撤回事實只在持有兩把排他來源鎖時寫入；actor、請求摘要與回應內容仍由呼叫端傳入 |
| S81 | G 的 MIX 第五片之一（migration 0233）：`mix_pam_memberships` 與 `mix_pam_subscriptions` 改經 10 個 capability，runtime 只保留 `SELECT`；遠端加入與離開在帳號容量鎖與每成員 advisory lock 下開始，完成與回滾只經帶有請求 id 的待處理 PAM 操作，本機頻道成員複製參與者的暱稱與節點；操作日誌的先前狀態、節點驗證與暱稱準備仍在 runtime |
| S82 | G 的 MIX 第五片之二（migration 0234）：`mix_pam_operations` 改經 11 個 capability，runtime 只保留 `SELECT`；操作只在成員已解決後轉為 terminal、過期限才進入對帳，結果租約固定 90 秒，重試以已儲存次數計數並在第 20 次轉入死信；回應 XML 與摘要仍在 runtime |
| S83 | I 的 XML 構造審計範圍（`ARCH-XML`）：基線外 XML 生成點盤點，可改的改用 `XmlElement`，門禁擴大到全部生產檔並預設 0 預算，保留的專用序列化器加惡意輸入回歸測試；門禁仍是靜態啟發式 |
| S84 | 管理員 actor 綁定第一片（migration 0236）：`northstar_legal_hold_create`、`northstar_release_legal_hold`、`northstar_lock_legal_hold_export`、四個治理匯出租約 capability、`northstar_offline_messages_clear` 與 MUC／帳號保存政策改為要求呼叫端提供該 actor 的 REST API session bearer；私有的 `northstar_api_session_bind_actor` 以 SHA-256 雜湊 bearer，`FOR KEY SHARE` 鎖 actor、`FOR SHARE` 鎖有效 session；舊的 actor-only 簽章刪除 | 5.80 |
| S85 | 管理員 actor 綁定第二片（migration 0237）：邀請的建立與撤銷、審核、runtime 設定與兩個手動對帳改為呼叫 0236 的綁定輔助函式；帳號狀態、憑證撤銷與上傳死信重試改為收 bearer 而非摘要並在函式內雜湊；5 個管理員 `SHARE` 屏障改為 `private` | 5.81 |
| S86 | 帳號擁有者 actor 綁定（migration 0238）：改密、復原世代、passkey 的註冊挑戰、註冊與移除、OMEMO 復原的準備、封存、消費與撤銷，以及 `northstar_api_session_hold` 改為收 bearer 而非摘要並在函式內雜湊；角色授權與初始化腳本為 runtime 角色設 `log_parameter_max_length=0`、`log_parameter_max_length_on_error=0`，控制角色不是 superuser 時改為警告，attestation 與角色稽核接受這兩項設定 | 5.82 |
| S87 | 認證授權隔離與串流憑證（migration 0239–0240）：先如實寫出 runtime 仍能自行發出的四條認證材料路徑，推送 [認證授權設計](auth-authority.zh-TW.md)；0239 新增獨立的 `northstar_auth` 登入與 manifest 的 `auth` 分區，`northstar_api_session_create`、`northstar_fast_issue` 與帶 SCRAM 欄位的 `northstar_user_apply_login` 改為先消費它發出、綁定用途、帳號、generation 與材料摘要的一次性授權，`northstar_user_change_password_stream` 移到該分區；0240 新增以租約為主鍵的 `stream_credentials`，XEP-0133 的指令 session 要求活的串流憑證，`northstar_admin_command_lock_claim` 改為私有 definer 並在憑證失效時拒絕 | 5.83 |
| S88 | API 操作日誌的 actor 綁定（migration 0241）：盤點確認工作器 capability 只從日誌列讀 actor，採信呼叫端的只有入列與兩個取消；三者刪除舊簽章並改收管理員的 bearer，經 `northstar_api_session_bind_actor` 證明後由資料庫寫入 actor 與 generation | 5.84 |
| S89 | 註冊的授權與政策（migration 0242）：新增只有 `northstar_auth` 能改的 `registration_policy`（邀請要求、每小時上限）與 `registration` 授權用途，`northstar_user_register` 不再收政策參數、改收邀請原文並在寫入前消費綁定帳號 id、名稱與驗證值摘要的一次性授權 | 5.85 |
| S90 | C2S MUC actor 綁定串流憑證（migration 0243）：先推送 [認證授權設計](auth-authority.zh-TW.md) 第 11 章（盤點、叢集、遠端 actor、鎖與效能的判定）；0243 新增 migrator 記錄的本機網域與只存在於單一交易的 `muc_transaction_authorities`，runtime 以 `northstar_muc_actor_authorize` 帶串流憑證證明 actor，0202–0204 的 20 個 MUC 變更與鎖輔助函式依證明的 actor 的 affiliation 與角色判斷 XEP-0045 的最低權限，0240 的兩個輔助函式改為 `FOR KEY SHARE` | 5.86 |
| S91 | C2S PEP 與 PubSub actor 綁定串流憑證（migration 0244）：24 個 PEP 與 PubSub 變更 capability 移除舊簽章、加上尾端的串流憑證參數，PEP 擁有者與本地訂閱者以帳號證明、本機網域的 PubSub actor 以 bare JID 證明，其他網域的 actor 不得帶憑證；0206 以 localpart 綁定訂閱的缺口一併關閉 | 5.87 |
| S92 | C2S MIX actor 綁定串流憑證（migration 0245）：18 個 MIX 頻道、參與者、撤回與 MIX-PAM 變更 capability 移除舊簽章、加上尾端的串流憑證參數，本機網域的 actor 以 bare JID 證明、以 UUID 指定的參與者以自己的 JID 證明、MIX-PAM 以帳號與 requester 的 bare JID 證明，其他網域的 actor 不得帶憑證；0214 加入不檢查本地帳號、0233 只比對 localpart 的缺口一併關閉 | 5.88 |
| S93 | 檢舉與申訴建立綁定 REST bearer（migration 0246）：`northstar_abuse_report_create` 與 `northstar_abuse_appeal_create` 移除舊簽章、加上尾端的 bearer 參數，以 0236 的 `northstar_api_session_bind_actor` 證明檢舉者；只被 legal hold 呼叫的兩個檢舉列鎖改為私有；更正 KNOWN_ISSUES 把檢舉列為 C2S 的誤植 | 5.89 |
| S94 | 本機網域判定折疊網域的寫法（migration 0247）：`northstar_jid_is_hosted` 以 `lower(normalize(…, NFKC))` 並去掉結尾句點後比對本機網域，相同就要求憑證；新的私有 `northstar_xmpp_domain_canonical` 只接受資料庫看得出是 Rust 正規形式（小寫 U-label、NFC、無 A-label、碼位在 idna 保持不變的表內）的遠端網域，其餘回傳 NULL 而被拒 | 5.90 |
| S95 | S2S 與元件的對端網域憑證、MUC 遠端分支（migration 0248）：新表 `federation_peer_leases`（連線、種類、節點、憑證摘要、租約）與 `federation_peer_domains`（驗證過的網域與方式）；auth 登入在 dialback、SASL EXTERNAL、XEP-0114 握手或 XEP-0225 bind 後簽發或追加網域，runtime 只能續約、釋放、解除網域與清掉過期租約；`northstar_muc_actor_authorize`、`northstar_muc_room_reserve` 與 `northstar_cluster_muc_occupancy_join` 的遠端分支要求同一連線的憑證證明 actor 的網域，本機網域的任何寫法都不能成為對端網域 | 5.91 |
| S96 | PubSub、PEP 與 MIX 的遠端分支（migration 0249）：以相同簽章重建 `northstar_stream_jid_require`、`northstar_mix_participant_require`、`northstar_pep_subscriber_require` 與 `northstar_pep_subscription_actor_require`，遠端 actor 要出示請求所經連線的對端網域憑證；S2S 的 PubSub IQ、PEP 訂閱、MIX IQ 與訊息都帶上該連線的憑證。G 完成，殘餘記在 `ARCH-DB-ROLE` | 5.92 |
| S97 | H 的第一部分：叢集故障競態的單機證據。逐條盤點 `ARCH-CLU` 與 `ARCH-CLU-DEGRADE` 的宣稱（[叢集故障證據](cluster-fault-evidence.zh-TW.md)），db-it 新增 7 個確定性測試：兩個程序實例共用一個 PostgreSQL，以注入點、`pg_cancel_backend`／`pg_terminate_backend`、持鎖交易與在 COMMIT 前後切斷連線的 wire proxy 重現轉換閘、fence、恢復截止點、兩種降級准入、COMMIT 結果未知、跨節點喚醒與撤銷 worker 的 2 秒預算及關鍵停機；修正 COMMIT 結果未知時遺留 live 預留使線上收件人延遲約 5 分鐘，以及對端網域憑證在釋放失敗後重新簽發仍證明被 unbind 的網域 | 5.93 |
| S98 | H 的第二部分，第 1 片：MUC groupchat 的序號與補洞（migration 0250）。先盤點每種跨節點事件的持久性、遺失時使用者看到什麼與收斂方式，並決定分類與分片（[叢集跨節點事件的可靠性](cluster-reliability.zh-TW.md)）；准入交易替每則 groupchat 與撤回分配每房間序號，信封帶上序號，每個節點為本地房客路由保留游標，`muc-groupchat-repair` worker 從封存補送遺失的序號並加 `<delay/>`，重複的序號不再遞送；沒有封存的 groupchat 只偵測與計數。 |
| S99 | H 的第二部分，第 2 片：名冊推送與訂閱請求的對帳（migration 0251）。叢集節點的 `roster-reconcile` worker 每 30 秒批次讀取本地資源帳號的名冊版本與建立至少 60 秒的待處理請求摘要；名冊游標連續兩輪落後就從 journal 補到最新版本，已上線資源沒收過的舊請求經既有的重播送出，叢集對端的即時請求以請求者與 stanza `id` 記錄，不重複送給同一個連線。 |
| S100 | H 的第二部分，第 3 片：MUC 私訊、voice 請求與拒絕邀請的 outbox（migration 0252）。送到其他節點確切路由的投遞先記在有上限的 outbox（120 秒、全叢集 20,000 列、每節點 5,000 列），只送到目標節點；目標節點投遞或確定丟棄後在 PostgreSQL 確認，`muc-private-outbox` worker 以退避重送沒有確認的列，同一條連線不會收到兩次；舊節點不在接收者清單上，維持原來的投遞，可逐台升級。 |
| S101 | H 的第二部分，第 4 片：幽靈上線以工作階段租約收斂（migration 0253）。每個本地資源記住最近從其他節點收到上線的聯絡人，`presence-liveness` worker 每 60 秒批次查詢這些 full JID 是否仍有工作階段租約，連續兩輪沒有就送出離線；presence 內容仍不持久。H 的第二部分完成，最終分類見[叢集跨節點事件的可靠性](cluster-reliability.zh-TW.md)第 8 節。 |
| S102 | 殘留 R3：PubSub 與 PEP 通知的收件資源。原本本機有任一資源接受就不送遠端、遠端節點中第一個接受的就停，presence-based（show 過濾）與 digest 的通知完全不送遠端；現在每個持有收件者資源的節點各送一次，送到 bare JID 時依 RFC 6121 只交給可用且優先權非負的資源（與一般 headline 相同），show 清單隨信封送到其他節點並在那裡過濾。不需 migration，叢集協定版本不變。 | 5.98 |
| S103 | H 的第三部分：兩個真實程序的故障證據。CI 的 `scripts/cluster-wsl.sh` 讓夾具的 Redis TLS 前端可在 Redis 算過訂閱者之後丟掉一則指定的信封；新的驅動程式 `scripts/cluster-reliability-wsl.py` 證明 groupchat 與 MUC 私訊的遺失由收件節點補送且兩個節點都不降級，名冊推送、訂閱請求與 unavailable presence 的遺失讓寄件節點失敗關閉再恢復、收件節點自行收斂，每種補送只送一次；兩個程序改以 `durable_direct_only` 重啟後，Redis 停止期間只有 bare chat 進入 spool，LISTEN 連線全部中斷，恢復後這則訊息送到另一個程序上收件人原本的連線一次。H 的程式面完成，其餘屬於 K。 | 5.99 |
| S104 | J：移除兩個 RustSec 例外（使用者批准新版本）。SQLx 0.9.0 升到 0.9.1，Cargo.lock 的 `libsqlite3-sys` 由 0.30.1 升到 0.40.0（仍只記在 lock、不連結），RUSTSEC-2026-0459 的忽略移除；`object_store` 0.14.1 升到 0.14.3，不再引入 humantime，RUSTSEC-2026-0542 的例外移除。chrono 仍是 `object_store` 的必要依賴，RUSTSEC-2026-0543 保留。工作區最低版本改為 `sqlx = "0.9.1"`、`object_store = "0.14.3"`，fuzz 工作區的 libc 對齊 0.2.192。 | 5.100 |
| S105 | 0.3 的使用者可用性（使用者 2026-12-23 要求 0.3 幾乎能正常使用）：實際操作網頁端與 Gajim 2.6.0，修正註冊、對話保存、首次使用即信任、群組邀請與成員、OMEMO 0.3 互通、房間封存、註冊填寫時間、恢復串流後的名冊（migration 0254）、閒置斷線、讀過首則訊息後無法登入，並演練由 0.2.0 升級，共 54 項紀錄中的阻擋項目。 | 5.101 |
| S106 | 0.3 發佈前四項（使用者 2026-12-23 同意）：登入失敗以位址＋帳號計數，陌生人不能再鎖住帳號，並記錄每次拒絕；公開部署預設需要邀請碼，管理頁在 Compose 下可由主機連到；管理員重設密碼（migration 0255）與無 Redis 時的工作階段核對；完整的公開伺服器安裝說明、憑證續期（`SIGHUP`、`install-certificate.sh`）與 CI 中實際架設一次。 | 5.102 |
| S107 | 0.3 的公開部署測試（使用者 2026-12-24 提供兩台公開主機）：以公開憑證與分離的資料庫登入架設，測試原生用戶端、聯邦、Prosody 與 ejabberd，修正 C2S 確認與閒置、Windows 編譯、離線者的回條、聯絡人變更後的上線狀態、分離登入下的改密碼（migration 0256）以及與其他伺服器軟體的聯邦認證；整合測試另以正式角色執行。 | 5.103 |

## 4. 待辦總表

優先序：P0 是下一階段，P1 接在其後，P2 可與 P0／P1 並行（檔案不重疊時），P3 需要外部環境或產品決策才能開始。
狀態欄只寫「未開始」「持續進行」「進行中（階段）」或「完成（階段，工程結構藍圖 5.x）」，細節留在工程結構藍圖。

| ID | 項目 | 類型 | 優先 | 前置 | 詳細 | 狀態 |
| --- | --- | --- | --- | --- | --- | --- |
| A | C1 語義退出第二批（C1-05、07、08、09、12、14、15、16） | 程式 | P0 | 無；A0 先做 | 5.1 | 完成（S46，工程結構藍圖 5.42） |
| B | C2 的 4 項產品決策與實作（C2-08、09、10、13） | 決策＋程式 | P1 | 使用者決定 | 5.2 | 完成（S47，工程結構藍圖 5.43） |
| C | 接近行數上限的檔案預先拆分 | 結構 | P0（隨 A 一起） | 無 | 5.3 | 完成（S46，工程結構藍圖 5.42） |
| D | 其他上下文的語義退出審計與修正 | 審計＋程式 | P1 | A 的做法定型 | 5.4 | 完成（S48–S56）：room 完成（S48 的 C3 MUC、S49 的 C4 MIX，工程結構藍圖 5.44、5.45），message 完成（S50 的 C5，5.46），roster／presence／privacy 完成（S51 的 C6、C7，5.47），auth 完成（S52 的 C8、C9，5.48），session／傳輸完成（S53 的 C10、C11，5.49），federation 完成（S54 的 C12、C13，5.50），upload 完成（S55 的 C14、C15，5.51），abuse 與 operations 完成（S56 的 C16、C17，5.52）；5.4 的上下文全部完成 |
| E | `northstar-workflows` 的範圍審查 | 結構 | P0 | D 的審計結果 | 5.5 | 完成（S57，工程結構藍圖 5.53） |
| F | 服務能力收斂（`ARCH-SVC`） | 程式 | P0 | 無 | 5.6 | 完成（S58，工程結構藍圖 5.54） |
| G | 資料庫角色分權（`ARCH-DB-ROLE`） | 程式＋migration | P2 | F | 5.7 | 完成（S59–S96）：S59 完成認證的 bearer 憑證表（工程結構藍圖 5.55），S60 完成登入 epoch、帳號刪除租約與邀請（5.56），S61 完成 OMEMO 復原（5.57），認證領域完成；S62 完成推播註冊與封存偏好（5.58）；S63 完成遞送所有權的三張表（5.59）；S64 完成身分准入與服務訊息遞送（5.60）；S65 完成個人撤回、MIX 遞送收件者、離線佇列與個人封存，訊息領域完成（5.61）；S67 完成保留期清理時間、管理員限定 capability 與個人顯示覆蓋層的收緊（5.63）；S68 完成 MUC 第一片（5.64）；S69 完成叢集 MUC 的操作日誌與 outbox 一族（5.65）；S70 完成 `cluster_muc_occupancies`，MUC 完成（5.66）；S71 完成 PubSub／PEP 第一片的 PEP 三張表（5.67）；S72 完成檢舉、證據與申訴，以及 actor 狀態、PoW 挑戰與發放視窗（5.68）；S73 完成保存政策、legal hold 與其目標表（5.69）；S74 完成 MIX 第一片（5.70）；S76 完成 PubSub 核心第一片（5.72），S78 完成 PubSub 核心第二片（5.74）；其餘的表（MIX、名冊、事件與 S2S outbox、叢集、容量、執行期設定與 API 冪等）由並行任務陸續完成，S82 的 migration 0234 之後 runtime relation manifest 的 169 個關聯全部唯讀，表的分權完成（5.78）；S84–S86 把由 REST 進入的管理員與帳號擁有者 capability 綁定到呼叫端自己的 API session bearer（5.80–5.82），runtime 角色不在語句日誌記錄綁定參數；S87 把 API session、FAST token 與 SCRAM 升級的發出移到獨立的 `northstar_auth` 登入，並以資料庫發給串流的憑證綁定 XEP-0133（5.83）；S88 讓 API 操作日誌的入列與取消要求 bearer，工作器的 actor 都經過證明（5.84）；S89 讓註冊消費 auth 登入的授權並以資料庫政策決定邀請要求與上限（5.85）；S90 以串流憑證綁定 C2S 的 MUC actor（5.86）；S91 以串流憑證綁定 PEP 與 PubSub 的 actor（5.87）；S92 以串流憑證綁定 MIX 與 MIX-PAM 的 actor（5.88）；S93 讓檢舉與申訴的建立要求 bearer（5.89）；S94 修正本機網域的判定（5.90）；S95 以對端網域憑證綁定遠端 MUC actor（5.91）；S96 綁定 PubSub、PEP 與 MIX 的遠端 actor（5.92），認證授權設計 11.3 與 12.5 列為綁定的 capability 全部要求證明過的 actor。殘餘（stanza 內容、聯邦政策與元件設定仍在 runtime，不綁定列維持採信呼叫端）見 `ARCH-DB-ROLE` |
| H | 叢集與投影的故障證據（`ARCH-CLU*`） | 測試＋環境 | P3 | 隔離 VM | 5.8 | 程式面完成（S97–S103）：第一部分完成（單機故障競態證據，工程結構藍圖 5.93）；第二部分（跨節點可靠事件）完成（S98–S101，5.94–5.97：MUC groupchat 補洞、名冊與訂閱對帳、MUC 私訊 outbox、幽靈上線收斂）；S102 讓 PubSub 與 PEP 通知送到每個持有收件者資源的節點（殘留 R3，5.98）；第三部分完成（S103，5.99：兩個真實程序之間的遺失與補送、`durable_direct_only` 的 spool 與跨程序重播）；需要隔離 VM 的項目屬於 K |
| I | XML 構造的審計範圍（`ARCH-XML`） | 測試 | P2 | 無 | 5.9 | 完成（S83，工程結構藍圖 5.79） |
| J | 依賴、供應鏈與安全例外 | 維護 | 持續 | 上游版本 | 5.10 | 持續進行 |
| K | 發佈資格（8.2 的 7 個 gate、R1–R3） | 環境證據 | P3 | 凍結候選版本 | 5.11 | 未開始 |
| L | 可選產品範圍（XEP-0357、0447/0448、0487） | 產品 | P3 | K | 5.12 | 未開始 |

建議的階段編號（實際編號以開工時為準）：S46 = A＋C（已完成）；S47 = B（已完成）；S48 = D 的 room C3（已完成）；S49 = room C4（MIX，已完成）；S50 = message C5（已完成）；S51 = roster／presence／privacy C6、C7（已完成）；S52 = auth C8、C9（已完成）；S53 = session／傳輸 C10、C11（已完成）；S54 = federation C12、C13（已完成）；S55 = upload C14、C15（已完成）；S56 = abuse、operations C16、C17（已完成）；S57 = E（已完成）；
S58 = F（已完成）；S59–S61 = G 的認證三片（已完成）；S62–S65 = G 的訊息第一至四片（已完成）；S66 = 審計修正（已完成）；S67 = G 的收緊（已完成）；S68 = G 的 MUC 第一片（已完成）；S69 = G 的 MUC 第二片之一（0203，已完成）；S70 = G 的 MUC 第二片之二（0204，已完成）；S71 = G 的 PubSub／PEP 第一片（0206，已完成）；S72 = G 的反濫用第一至五片（0208、0218、0222、0223、0224，已完成）；S73 = G 的保存政策與 legal hold 第一片（0209，已完成）；S74 = G 的 MIX 第一片（0211，已完成）；S76 = G 的 PubSub 核心第一片（0215，已完成）；S78 = G 的 PubSub 核心第二片（0228，已完成）；事件 outbox 與 S2S outbox、叢集、容量與執行期設定、MIX、名冊／presence／隱私、abuse 與治理由並行任務處理；I 可隨時插入。WP 編號接續 WP-662（本文件）。

## 5. 各項詳細說明

### 5.1 A：C1 語義退出第二批

**已完成**（S46，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.42）：WP-672–683，16 項全部關閉。以下保留為當時的計劃。

來源：S44 的 C1 審計（WP-643）。S44 已關閉 C1-01、02、03、04、06、10、11、13。剩下 8 項全部在
`crates/contexts/pubsub/*` 與 `northstar-workflows` 的 `pubsub_repository`、`profile`，以及 `northstar-roster-xmpp` 的 presence。

| 發現 | 問題 | 要改成 |
| --- | --- | --- |
| C1-05 presence 重播 | 重播時訂閱候選、設定／ACL、最新項目分開取樣；一般 digest 用取樣的 show／digest 選項；PEP 自動重播用較早的明確清單 | 應用層的重播查詢回傳有界的已授權候選，每個候選（或每頁）一個快照，含確切的訂閱身分／選項、節點投遞政策與最新項目；digest 入列消費已接受的快照，或鎖定後重新驗證同一身分、選項與項目 |
| C1-07 訂閱選項與快速路徑 | 選項表單是修補，adapter 卻展開成完整舊映像；其他訂閱命令在交易前決定快速路徑結果與身分 | 型別化的選擇性欄位修補，與鎖定的列合併；pending／active 快速路徑、到期／SubID 與一般狀態判斷移進同一交易；使用者送來的 SubID 回聲保留為獨立欄位 |
| C1-08 PEP 發布與擁有者表單 | adapter 依節點預設推導發布選項、比較儲存的設定、依狀態執行 max-items 與特殊節點規則 | XML 解碼成型別化修補與已驗證的 payload 事實；預設與特殊節點政策集中一處；儲存設定的相等比較與 max-items 對鎖定的狀態判斷 |
| C1-09 一般寫入前提 | 一般發布把觀察到的節點而不是明確要求的前提傳給 SQL port；擁有者預檢與變更的目標查詢分開讀 UUID／名稱 | 明確的發布選項與 payload 事實進入鎖定後的授權與政策檢查；寫入目標綁定一次節點查詢，或採有文件的、完全在鎖下評估的名稱操作 |
| C1-12 事件受眾與頭像快取 | 頭像 presence 刷新是另一個本地快取寫入，沒有修訂號條件 | 保留事件重播的授權語義並明確測試；頭像快取依提交順序 fence，或在讀取／渲染時推導 |
| C1-14 port 中的權威型別 | 權威字串跨越 service 與 repository、再次正規化，並與 UUID／名稱字串一起組成 admission 鍵 | 新 port 使用 `CanonicalJid`、明確 bare／addressing 投影、型別化 NodeID／名稱；型別化的 admission 鍵，以相容映射保持現有雜湊輸入 |
| C1-15 presence 政策混合查詢與變更 | presence 政策閘在回傳布林前可能另外更新隱私租約，即使之後隱私拒絕 | 隱私刷新成為 roster 擁有的明確操作或有名字的 effectful admission port；重播政策在 C1-05 的快照內評估；新的唯讀使用者只拿讀取能力 |
| C1-16 時鐘與 ID | adapter 的到期檢查與修補 clamp、應用層的訂閱／退訂／選項到期、PEP 訂閱意圖時間戳直接呼叫 `Utc::now` | 時間與 ID 經應用層依賴注入；持久查詢權威用一個資料庫讀取時刻；寫入權威用鎖後的 E；PEP 事件工廠接收準備好的事件上下文 |

建議的 WP 切分（檔案所有權不重疊，才能並行）：

| WP | 內容 | 主要檔案 | 備註 |
| --- | --- | --- | --- |
| A0 契約 | 先定共用宣告：型別化權威（C1-14 的型別與相容映射）、注入的時鐘與 ID 介面（C1-16 的介面）、重播查詢與選項修補的 port 簽名 | `northstar-pubsub-core/src/lib.rs`（1,041 行，先拆出 `authority.rs`／`time.rs` 之類的子模組）、`northstar-pubsub-application/src/repository.rs` | 其他 WP 都依賴它；只加型別與簽名，不改行為 |
| A1 重播快照 | C1-05（一般與 PEP）與 C1-15 | `pubsub-xmpp/src/delivery.rs`、`pep/notifications.rs`、`pep_last_items.rs`、workflows `pubsub_repository/pubsub_outbox.rs`、roster `privacy.rs` | 設計決定：每頁一個快照，或先以候選索引掃描再每候選一個快照；保留 show 值、send-last 模式、去重與事件位元組 |
| A2 訂閱命令 | C1-07 | `pubsub-xmpp/src/pubsub/forms.rs`、`pubsub/entity.rs`（985 行）、`pubsub-application/src/service.rs` 的訂閱段、`pubsub-postgres/src/pubsub/subscription.rs`（1,013 行） | 決定：沒有送 SubID 但已有替換列時的行為、租約 clamp 的時鐘起點 |
| A3 一般寫入前提 | C1-09 | `pubsub-application/src/service.rs` 的發布段、`publish_policy.rs`、`pubsub-postgres/src/pubsub.rs`（1,164 行）、`pubsub-xmpp/src/pubsub/owner.rs` | 與 A2 同改 `service.rs`：先把 `service.rs`（1,166 行）依命令拆成子檔（只移動），再並行 |
| A4 PEP 政策層 | C1-08 | `pubsub-xmpp/src/pep/publishing.rs`、`pep/node_management.rs`、`pubsub-postgres/src/pep.rs`、新的 `pubsub-core/src/pep_policy.rs` | 保留選項不符與格式錯誤／超大 payload 的先後順序；保留 `bookmarks2_outbox_uses_locked_item_diff_after_lock_wait` |
| A5 頭像 fence | C1-12 | `pubsub-xmpp/src/vcard.rs`、workflows `profile.rs`、roster-xmpp `presence.rs` | 先查是否有可用的持久修訂號；沒有則優先讀取時代換；若選修訂號，需要 migration，先量測 |
| A6 收尾 | C1-14、C1-16 在 A1–A5 未涵蓋的呼叫點改用 A0 的型別與注入介面 | 散在各檔 | 最後做，避免與 A1–A5 衝突 |

量測先行：A1、A2、A3 會改變 SQL 形狀與鎖時間。動工前依執行計劃量測項目與圖操作的鎖等待、交易時間、讀取列數／位元組，
以及自動建立的競爭；變更後再量一次，數字寫進該 WP 的提交訊息與盤點。

測試：每項的「Tests」欄在審計報告中已列出（owner 單元測試、XMPP 回覆對應、DB-IT 交錯）。新增的 DB 測試登記在
`scripts/pubsub-db-wsl.sh` 或 `scripts/pubsub-outbox-db-wsl.sh`，否則 CI 不會執行。

完成條件：C1 的 16 項都關閉，或以已知問題記錄決定保留的行為；執行計劃的 C1 列移到「Done」。

### 5.2 B：C2 的 4 項產品決策

**已完成**（S47，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.43）：使用者選擇 C2-08 收斂、C2-09 讓撤回成功（顯示
覆蓋層，匯出保留原文並附撤回紀錄）、C2-10 交易內 generation 列、C2-13 統一投影；WP-687–690 實作，WP-685、WP-686 先拆分。
已知問題的 4 列改為已解決，執行計劃的 C2 列移到「Done」。以下保留為當時的計劃。

這 4 項會改變線上格式、保存語義或需要 migration，必須先由使用者決定，修正 WP 不得自行決定。每項的現況與選項在已知
問題的對應列。開工時以一次提問列出全部 4 項，每項附建議選項。

| 已知問題 | 發現 | 選項 | 建議 | 實作範圍 |
| --- | --- | --- | --- | --- |
| `ARCH-MIX-TOMBSTONE` | C2-08 MIX 頻道撤回不收斂到個人 MAM 副本 | 甲：個人副本獨立保存，寫成契約；乙：收斂到頻道 tombstone | 乙較符合使用者預期，但需要持久的來源撤回 fence（可能要 migration），並擋下延遲到達的原文；遠端副本只在經驗證的反射後收斂 | MIX XMPP `message.rs`、`channel_delivery.rs`，room PG `mix/{publish,jid_map_retract}.rs`，workflows `mix_archive.rs`；DB-IT 在 `room/mix_sequence_retention.rs` |
| `ARCH-LEGAL-HOLD-DISPLAY` | C2-09 legal hold 保留的原文在撤回後仍出現在線上歷史 | 甲：「保全優先」為正式行為；乙：顯示覆蓋層，線上分頁隱藏原文、保留受治理證據 | 甲成本最低，S45 WP-659 已固定目前行為；若選乙需要新 migration，並同時改 MAM 分頁、撤回 repository、MUC 歷史與治理匯出 | 乙：archive-postgres `mam_query.rs`、workflows `retraction_repository.rs`、room PG `muc/history.rs`、operations-postgres `data_lifecycle.rs` |
| `ARCH-OUTBOX-QUOTA` | C2-10 聯邦 MUC 封存入列的配額以舊快照判斷 | 甲：交易內的 generation 或容量列，讓舊快照在提交時衝突並整批重試或拒絕；乙：在封存快照之前取得全域鎖 | 甲（鎖時間不變；可能要 migration）；乙會延長鎖時間 | federation PG `src/lib.rs` 與它的 DB 測試；列數、位元組、網域上限與 TTL 一致處理 |
| `ARCH-MUC-MAM-PROJECTION` | C2-13 聯邦與本地 MUC 的 MAM 投影不同 | 甲：統一成一種投影；乙：兩種格式分別寫成契約 | 甲，但聯邦格式變更必須以對端互通測試驗證（與 K 的 `EXT-FEDERATION` 相關） | archive-xmpp `protocol_session.rs`、room core `stanza.rs`、MUC XMPP 的聯邦 MAM 路徑 |

決策後：每項一個 WP，加上一個記錄 WP；已知問題的對應列改為已解決或改寫成契約，執行計劃的 C2 列移到「Done」。

### 5.3 C：接近行數上限的檔案

**已完成**（S46，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.42）：表中除 `repository_impl.rs` 之外的 9 個檔案已拆分（WP-663–671）；`repository_impl.rs` 在 S47 的 WP-685 依角色拆分（降為 967 行）。以下保留為當時的計劃。

R1 的上限是生產檔 1,500 行、測試檔 3,000 行，由 `node scripts/check-source-structure.mjs` 執行（基線為空），新檔不得
超標，既有檔只能縮小。下列檔案在 1,400 行以上，下一次語義修改
很可能超標；在修改它們的 WP 之前，先做一個只移動的角色拆分 WP（R3：`foo.rs`＋`foo/子模組.rs`，保持模組路徑與可見範圍，
以 `node scripts/check-move-only.mjs` 驗證）。

| 檔案 | 行數 | 可能的修改來源 |
| --- | --- | --- |
| `crates/edges/northstar-cluster/src/listener.rs` | 1,492 | H、F |
| `crates/contexts/room/northstar-muc-xmpp/src/muc/join.rs` | 1,469 | D（room） |
| `crates/contexts/message/northstar-message-application/src/direct_lifecycle.rs` | 1,465 | D（message） |
| `crates/edges/northstar-stream/src/protocol/sm.rs` | 1,461 | D（session／傳輸） |
| `crates/contexts/room/northstar-muc-xmpp/src/federated_muc/message.rs` | 1,459 | B（C2-13）、D（room） |
| `crates/contexts/room/northstar-room-postgres/src/mix_repository/repository_impl.rs` | 1,425 | B（C2-08）、D（room） |
| `crates/edges/northstar-bosh/src/lib.rs` | 1,418 | D（傳輸） |
| `crates/contexts/session/northstar-session-core/src/publication.rs` | 1,417 | D（session） |
| `crates/contexts/pubsub/northstar-pubsub-application/src/service.rs` | 1,166 | A2、A3 同時修改，先拆 |
| `crates/contexts/pubsub/northstar-pubsub-postgres/src/pubsub.rs` | 1,164 | A3 |

測試檔中最大的是 `tools/northstar-test-harness/tests/saved_replay/stage4_replay/tests.rs`（2,742 行）、`stage4_replay/compact.rs`
（2,459 行）與 `stage4_replay.rs`（2,420 行）。它們屬於凍結的 Stage 4 重播工具，平常不改；若必須加測試，放在新檔。

做法：拆分規則見工程結構藍圖 R3 與第 6 節第 8 點的「拆分」。拆分 WP 只移動，不與語義修改放在同一個提交。

### 5.4 D：其他上下文的語義退出審計

**進度**：room 已審計（S48，C3 MUC 19 項、C4 MIX 19 項；審計報告不入庫）。C3 在 S48、C4 在 S49 全部關閉（見[工程結構藍圖](engineering-structure.zh-TW.md) 5.44、5.45），room 完成。message 在 S50 審計（C5，21 項）並全部關閉（5.46），message 完成。roster／presence／privacy 在 S51 審計（C6 名冊與 presence 22 項、C7 隱私與封鎖 19 項）並全部關閉（5.47），roster 完成。auth 在 S52 審計（C8 認證與工作階段權威 20 項、C9 帳號生命週期 21 項）並關閉（5.48），auth 完成；C8-16 的名稱與 JID 型別、C8-17 的串流識別碼與時鐘、C9-18 的 incarnation 與世代型別併入 D1。session／傳輸（D1）在 S53 審計（C10 工作階段生命週期 15 項、C11 用戶端傳輸 10 項）並關閉（5.49），D1 完成；C8-16、C8-17、C9-18 在 session 的部分由 C10-08、C10-05、C10-14 完成。federation 在 S54 審計（C12 聯邦權威 7 項、C13 S2S 傳輸 5 項）並關閉（5.50），federation 完成；S53 留下的 S2S 與元件 listener 的 accept 分類與 S2S 條件型別化一併完成。upload 在 S55 審計（C14 上傳寫入權威 7 項、C15 上傳清理 3 項）並關閉（5.51），upload 完成。abuse、operations 在 S56 審計（C16 防濫用 4 項、C17 營運 5 項）並關閉（5.52），D 的 8 個順序全部完成。

S19–S30 把各上下文搬成 crate 時，SQL 與交易邊界逐字搬移，沒有逐條檢查快照與競態。C1、C2 的審計都找到 15 項左右的發現，
其他上下文很可能有同類問題。每個上下文照 C1／C2 的方式做：先唯讀審計（一個 WP，報告不入庫），再依發現切修正 WP。

建議順序（依使用者可見性與風險）：

| 順序 | 上下文 | 重點 |
| --- | --- | --- |
| 1 | room（MUC／MIX 的非 MAM 部分） | 加入／離開與 occupancy、角色與從屬變更、房間設定、MIX 成員與 PAM、邀請；`muc/join.rs` 先拆 |
| 2 | message | 直訊 admission、離線 spool 與重播、回條、撤回、Carbons；`direct_lifecycle.rs` 先拆 |
| 3 | roster／presence／privacy | 訂閱狀態機、名冊版本、封鎖與隱私清單、presence 廣播；與 C1-15 的隱私租約一致 |
| 4 | auth | 註冊、登入、SASL2／FAST、改密、帳號停用與刪除對會話的撤銷；`users` 已有 typed capability（migration 0108） |
| 5 | session／傳輸（D1） | 資源綁定、SM 恢復與清理、CSI、BOSH；`sm.rs`、`bosh/lib.rs`、`publication.rs` 先拆 |
| 6 | federation | S2S outbox、dialback 與驗證、聯邦路由；與 B 的 `ARCH-OUTBOX-QUOTA` 一起看 |
| 7 | upload | slot 配額、物件生命週期、清理；已有獨立的 `northstar_storage` 角色 |
| 8 | abuse、operations | 舉報與審核、管理命令、資料生命週期與 legal hold、保留政策 |

審計報告的格式（沿用 C1／C2）：

1. 操作清單：每個查詢與變更的入口、port、SQL 與交易。
2. 快照與競態分析：每條路徑讀了哪些事實、在哪些交易、以什麼隔離等級；列出會回傳混合狀態或以撤銷身分寫入的交錯。
3. 交易與鎖順序：列鎖、advisory 鎖的順序與既有的鎖順序測試。
4. 命令／查詢分離：查詢是否有副作用，變更是否在交易外決定結果。
5. 發現：編號、類別（RACE-VISIBLE、RACE-BENIGN、LAYER、TYPE、TIME、TOMBSTONE、OTHER）、事實（檔案與行號）、現有測試、
   要改成什麼、單一請求的行為是否改變、測試計劃。
6. 工作包：依價值排序，檔案所有權不重疊，標出需要產品決策的項目。

審計規格要求：唯讀、不執行 cargo、引用要有檔案與行號、區分「程式碼事實」與「推測」、不得提出改變線上格式而不標為決策。

### 5.5 E：`northstar-workflows` 的範圍審查

**已完成**（S57，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.53）：`api_control.rs` 先只移動地拆成三個子模組（WP-861）。56 個模組中只碰一個上下文的 `account_deletion` 與 `idempotency_reservation` 移回 `northstar-auth-postgres` 與 `northstar-operations-postgres`（WP-862、863），其餘 52 個生產模組都跨上下文。函式本體修改後的增量建置約 19 秒，workflows 只佔 1.1–1.2 秒，約 18 秒是 `northstar-server` binary；生產扇入只有根 crate，因此維持一個 crate。以下保留為當時的計劃。

`northstar-workflows` 依目標架構是跨上下文交易的唯一位置，S56 後 56 個頂層模組、約 38,800 行（不含測試檔約 29,600 行），是工作區最大的
crate。
問題是它可能累積只屬於單一上下文的程式，變成無人擁有的大雜燴，也拉長增量編譯。

1. 盤點每個模組：它在一個交易內碰了哪些上下文的資料表。只碰一個上下文的，移回該上下文的 `-postgres` crate。
2. 真正跨上下文的，依業務群組考慮拆成數個 workflow crate（例如帳號生命週期、訊息與封存、room、pubsub／profile、
   會話與 SM），每個只依賴它需要的上下文。拆分前量測增量編譯時間與依賴扇入，拆分後再量，沒有改善就不拆。
3. 目標架構的跨上下文交易清單隨之更新；架構驗證器的層級規則不變。

這項依賴 D 的審計結果（審計會順便指出哪些 workflow 其實只屬於一個上下文）；D 的全部上下文已在 S48–S56 完成，E 是下一階段。
S56 的兩階段 idempotency 讓 `northstar-operations-postgres` 的 `api_control.rs` 長到 1,458 行，E 開工時先只移動地拆出
idempotency 模組。

### 5.6 F：服務能力收斂（`ARCH-SVC`）

**已完成**（S58，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.54）：組合根的 14 個受監督 worker 都在啟動時組好窄的
context，唯一捕獲整個節點的 Redis pub/sub listener 改為只組一次 runtime（WP-867）；傳輸入口是以 host trait 為界的泛型；
沒有生產呼叫者的 port 方法與只服務它們的 helper 刪除（WP-868–870）；`check-port-methods.mjs` 要求每個 port 方法都有
生產呼叫者，架構門禁禁止 worker 組合 clone 節點（WP-871）；`ARCH-SVC` 關閉。以下保留為當時的計劃。

現況：協議樹沒有資料庫權限參照，`ServerNode` 沒有公開欄位；HTTP 帳號撤銷、管理操作、叢集 listener 與會話清理已使用
窄能力。仍要檢查其他 worker 與傳輸入口是否接收過寬的狀態（例如完整的執行期狀態或 `Arc<ServerNode>`）。

做法：列出組合根中每個 worker 與傳輸入口的建構參數；每個入口只接收它呼叫的 port（小 port 只定義實際呼叫的方法）；
以架構門禁或 owner 測試鎖住新的窄介面。完成後已知問題的 `ARCH-SVC` 才能關閉，並作為 G 的前置。

### 5.7 G：資料庫角色分權（`ARCH-DB-ROLE`）

現況：`users`、XEP-0133 命令與 session authority 已分權（migration 0108），上傳生命週期有獨立的 `northstar_storage` 角色；
同一 runtime 角色仍對多數可變業務表有廣泛 DML。

做法：依認證、訊息、MUC／PubSub、上傳的順序，每個領域：

1. 列出該領域的資料表與實際使用的 SQL（D 的審計可直接提供）。
2. 新角色或 typed capability（definer 函式進入 canonical manifest，由 migrator 持有並 pin schema）。
3. migration 收回 runtime 的對應權限；grant reconciliation 與啟動檢查涵蓋新角色。
4. DB 門禁：偽 token、跨 target、過期、replay、舊 generation、並發單贏家。

注意：manifest 的 exact allowlist 只能收窄，不能退回名字或數量門禁；每個 migration 的版本檢查見
`scripts/check-migration-versions.sh`；目標部署的升級與還原驗收屬於 K。

**進行中**（S59，見[工程結構藍圖](engineering-structure.zh-TW.md) 5.55）：認證的第一片完成。FAST token 的寫入與加鎖讀取
改經 migration 0173 的 6 個函式，runtime 失去 `fast_tokens` 的全部權限（WP-873）；`check-runtime-row-locks.py` 的寫入
門禁禁止生產 SQL 寫入 runtime 唯讀的表（WP-874）；REST API session 改經 migration 0174 的 5 個函式，runtime 只保留
`api_sessions` 的 `SELECT`，每次建立都寫入稽核列（WP-875）。S60（5.56）完成第二片：登入 epoch 改經 migration 0175
（WP-877）、帳號刪除租約改經 migration 0176 並由資料庫推導重試延遲（WP-878）、邀請改經 migration 0177 並寫入稽核列
（WP-879）。S61（5.57）完成第三片：OMEMO 復原改經 migration 0178，消費在同一個陳述式內拆除帳號的授權（WP-881）。
認證領域完成。S62（5.58）完成訊息第一片：推播註冊與封存偏好改經 migration 0179、0180，行鎖門禁能歸屬格式化與
`concat!` 拆開的鎖（WP-883–885）。S63（5.59）完成第二片：離線重播租約（WP-887）、XEP-0198 恢復佇列的寫入
（WP-888）與 BOSH 回應圍欄（WP-889）改經 migration 0181–0183。S64（5.60）完成第三片：准入帳本的觸發器改為私有
definer（WP-891），離線訊息准入（WP-892）、個人訊息准入（WP-894）與管理服務訊息的遞送（WP-895）改經 migration 0185、
0187、0188，並修正離線重播租約的續期（WP-893）。S65（5.61）完成第四片：個人撤回（WP-897）、MIX 遞送收件者與其
BOSH 回應圍欄（WP-898）、離線佇列（WP-899）與個人封存（WP-900）改經 migration 0194、0196–0198；0199 收回 migration
0114 已無呼叫端的 runtime `EXECUTE`（WP-901）；0200 的整表鎖 capability 恢復 reconciled grants 下的 legal hold、匯出與
清空（WP-902）。訊息領域完成。S67（5.63）以 migration 0201 往前修三處（WP-912）：4 個保存函式把截止時間夾在資料庫時鐘，
無限大的 cutoff 不再刪除一天內的列；清空離線佇列與 3 個 `SHARE` 表鎖要求啟用中的管理員行動者，其他呼叫者得到 `FALSE`；
個人顯示覆蓋層併入 `northstar_personal_archive_apply_display`，runtime 對 `personal_archive_display_changes` 只保留 `SELECT`。S68（5.64）完成 MUC 第一片（WP-913）：`muc_rooms`、
`muc_affiliations`、`muc_external_affiliations`、`muc_messages`、`muc_origin_admissions`、`muc_retention_policies`、
`muc_archive_display_changes` 與 `api_muc_destroy_intents` 改經 migration 0202 的 40 個 capability，runtime 只保留 `SELECT`。
0201 與 0202 的管理員檢查只比對呼叫端傳入的 actor，擋不住被入侵的 runtime（`KNOWN_ISSUES` 的 `ARCH-DB-ROLE`）。S69（5.65）完成叢集 MUC
第二片之一（WP-914）：`cluster_muc_operations`、`cluster_muc_event_outbox`、`cluster_muc_event_delivery_items`、`cluster_muc_event_dead_letters`、`cluster_muc_outbox_capacity`、`cluster_muc_room_outbox_capacity` 與 `cluster_muc_dead_letter_capacity` 改經 migration 0203 的 15 個 capability，runtime 只保留 `SELECT`。
S70（5.66）完成叢集 MUC 第二片之二（WP-915）：`cluster_muc_occupancies` 改經 migration 0204 的 21 個 capability，runtime 只保留 `SELECT`；0205（WP-916）修正加入的容量鎖與設定套用時的 outcast 撤銷。
S71（5.67）完成 PubSub／PEP 第一片（WP-917）：`pep_nodes`、`pep_items` 與 `pep_subscriptions` 改經 migration 0206 的 16 個 capability，runtime 只保留 `SELECT`；節點與儲存配額、存取判定仍在 runtime；0207（WP-918）讓插入訂閱自己取節點的 audience advisory lock，訂閱上限不再能並行超過。
S72（5.68）完成反濫用第一片（WP-950）：`abuse_reports`、`abuse_report_evidence` 與 `abuse_appeals` 改經 migration 0208 的 11 個 capability，runtime 只保留 `SELECT`；解析 stanza、證據與被檢舉 JID 的關聯及 client message id 的比對仍在 runtime。第二片（WP-951）把 actor 狀態、PoW 挑戰與發放視窗改經 migration 0218 的 9 個 capability；第三片（WP-952）把訊息准入與分片容量改經 migration 0222 的 7 個 capability；第四片（WP-953）把金鑰部署與其歷史改經 migration 0223 的 5 個 capability；第五片（WP-954）把 `audit_log` 的寫入改經 migration 0224 的 1 個 capability，S72 完成。
S73（5.69）完成保存政策與 legal hold 第一片（WP-960）：`user_retention_policies`、`legal_holds` 與六張 legal hold 目標表改經 migration 0209 的 2 個 capability，runtime 只保留 `SELECT`；WP-961 以 migration 0210 把治理匯出租約與顯示截止點改經 4 個 capability，並讓同一帳號的保存政策寫入序列化；WP-962 以 migration 0213 把 API 冪等紀錄與准入容量改經 12 個 capability；WP-963 以 migration 0216 把 API 操作日誌、種類與目標改經 27 個 capability；WP-964 以 migration 0227 把管理執行設定改經 2 個 capability；WP-965 以 migration 0229 把叢集金鑰部署與節點實例租約改經 6 個 capability；WP-966 以 migration 0232 把部署容量的上限、分片、配置與帳號計數改經 1 個 capability。
S74（5.70）完成 MIX 第一片（WP-930）：頻道、角色、允許與封鎖清單、邀請與 MUC 鏡像改經 migration 0211 的 14 個 capability，runtime 只保留 `SELECT`；actor 由呼叫端傳入，擋不住被入侵的 runtime 冒用擁有者，欄位格式驗證與聯邦守衛仍在 runtime。
S75（5.71）完成 MIX 第二片（WP-931）：參與者、訂閱、偏好與已登記暱稱改經 migration 0214 的 11 個 capability，runtime 只保留 `SELECT`，並修正頻道設定在新擁有者帳號被刪除時可能失去擁有者；參與者 JID 由呼叫端傳入，欄位格式與聯邦守衛仍在 runtime。
S76（5.72）完成 PubSub 核心第一片（WP-919）：`pubsub_nodes`、`pubsub_items`、`pubsub_collection_members` 與 `pubsub_node_redirects` 改經 migration 0215 的 15 個 capability，runtime 只保留 `SELECT`；節點配額、儲存配額與子節點上限在 capability 內取得與 runtime 相同的鎖；配額上限仍由呼叫端傳入。
S77（5.73）完成 MIX 第三片（WP-932）：`mix_events` 改經 migration 0220 的 10 個 capability，runtime 只保留 `SELECT`，並修正改暱稱可繞過頻道的已登記暱稱規則或搶走他人的登記暱稱；actor 由呼叫端傳入，發布的角色檢查與 payload 仍在 runtime。
S78（5.74）完成 PubSub 核心第二片（WP-920）：`pubsub_affiliations`、`pubsub_subscriptions` 與 `pubsub_digest_queue` 改經 migration 0228 的 18 個 capability，runtime 只保留 `SELECT`；每帳號訂閱上限改在以 bare JID 為鍵的鎖下計數，節點訂閱上限、最後一位擁有者與 digest queue 上限在 capability 內取得與 runtime 相同的鎖；每帳號訂閱上限、本機網域與 digest 快照的收件者與內容由呼叫端傳入（`KNOWN_ISSUES` 的 `ARCH-DB-ROLE`）。
S79（5.75）完成 MIX 第四片（WP-934）：MIX 投遞佇列的五張表改經 migration 0230 的 12 個 capability，runtime 只保留 `SELECT`；容量上限在同一把 admission advisory lock 下計數，略過 runtime 加鎖的生產者也會等待並計入；容量增量、頻道位址與 stanza 範本仍由呼叫端傳入。
S80（5.76）完成 MIX 第四片之二（WP-935）：business intent、聯邦 IQ 結果與來源撤回改經 migration 0231 的 7 個 capability，runtime 只保留 `SELECT`；聯邦 IQ 結果的寫入在 capability 內重取每鍵 advisory lock，來源撤回要求兩把排他來源鎖；actor、請求摘要與回應內容仍由呼叫端傳入。
S81（5.77）完成 MIX 第五片之一（WP-936）：PAM 成員投影與訂閱改經 migration 0233 的 10 個 capability，runtime 只保留 `SELECT`；加入與離開沿用 runtime 原本的帳號容量鎖與每成員 advisory lock，完成與回滾只經帶有請求 id 的待處理 PAM 操作；操作日誌記錄的先前狀態仍由呼叫端傳入。
S82（5.78）完成 MIX 第五片之二（WP-937）：PAM 操作日誌改經 migration 0234 的 11 個 capability，runtime 只保留 `SELECT`，本任務列出的 MIX 表全部完成；重試次數以已儲存值計數，回應 XML 與摘要仍由呼叫端產生。
S84（5.80）完成管理員 actor 綁定第一片（WP-971）：migration 0236 把由 REST 進入的十個管理員與擁有者 capability 綁定到呼叫端的 API session bearer，被入侵的 runtime 只知道管理員 UUID 已無法冒用；其餘 REST capability（邀請、審核、runtime 設定、手動對帳與只比對 bearer 摘要的三個）與 5 個 `SHARE` 屏障留待下一片，XEP-0133、C2S 與工作器的 actor 需要資料庫發給串流的會話憑證，見 `ARCH-DB-ROLE`。
S85（5.81）完成管理員 actor 綁定第二片（WP-972）：migration 0237 把其餘九個由 REST 管理 API 進入的 capability 綁定到呼叫端的 API session bearer，其中三個原本比對 runtime 讀得到的摘要；5 個管理員 `SHARE` 屏障改為私有。REST 管理 API 至此都要求 bearer；帳號擁有者自己的 REST 操作仍以摘要授權，XEP-0133、C2S 與工作器的 actor 需要資料庫發給串流的會話憑證，見 `ARCH-DB-ROLE`。
S86（5.82）完成帳號擁有者 actor 綁定（WP-973）：migration 0238 把帳號擁有者自己的十個 REST capability（改密、復原世代、passkey 三個、OMEMO 復原四個與 session hold）改為收 bearer 並在資料庫內雜湊，由 REST 進入的 capability 至此都要求呼叫端自己的 bearer；bearer 以 SQL 參數送進資料庫，角色授權與初始化腳本為 runtime 角色設 `log_parameter_max_length=0` 與 `log_parameter_max_length_on_error=0`，控制角色不是 superuser 時只發警告。XEP-0133、C2S 與工作器的 actor 仍需要資料庫發給串流的會話憑證，見 `ARCH-DB-ROLE`。
S87（5.83）完成認證授權隔離與串流憑證（WP-974）：只有 SQL 權限的 runtime 仍能自行建立 API session、寫入 FAST token 與改寫任何帳號的密碼或 SCRAM 驗證值，0236–0238 的 bearer 綁定因此只多一個留有稽核列的步驟。migration 0239 新增獨立的 `northstar_auth` 登入（每節點最多 4 條連線），這三種寫入改為先消費它發出的一次性授權，串流改密移到該登入；migration 0240 由它記錄串流憑證的摘要，XEP-0133 的指令 session 與 claim 要求活的串流憑證。C2S 的其他操作與工作器的 actor 仍由呼叫端提供，見 `ARCH-DB-ROLE`。
S88（5.84）完成 API 操作日誌的 actor 綁定（WP-978）：工作器 capability 本來只從日誌列讀 actor，migration 0241 讓寫出日誌列的入列與兩個取消改收管理員自己的 bearer，由資料庫寫入證明過的 actor 與它讀到的 generation。C2S 的其他操作的 actor 與註冊的政策參數仍由呼叫端提供，見 `ARCH-DB-ROLE`。
S89（5.85）完成註冊的授權與政策（WP-978）：migration 0242 讓 `northstar_user_register` 以只有 `northstar_auth` 能改的 `registration_policy` 決定邀請要求與每小時上限、改收邀請原文並在資料庫內雜湊，寫入帳號前消費 auth 登入發出、綁定帳號 id、使用者名稱與驗證值摘要的一次性授權；節點啟動時經 auth 連線池套用設定。C2S 的其他操作的 actor 仍由呼叫端提供，見 `ARCH-DB-ROLE`。
S90（5.86）完成 C2S MUC actor 綁定串流憑證（WP-979）：盤點發現 MUC 變更函式本來不帶 actor、授權全在 Rust，而「actor 是否本地」由 runtime 傳入的網域決定。migration 0243 讓本機網域由 migrator 記錄，runtime 在 MUC 交易一開始以串流憑證證明 actor，資料庫依該 actor 的持久 affiliation 與存活角色決定能否變更 affiliation、設定、主題、角色、撤回與銷毀，拒絕時中止整個交易；生命週期的系統動作與管理員的銷毀意圖由資料庫自己核對後記錄授權。PEP、PubSub、MIX 與檢舉建立的 actor 仍由呼叫端提供，見 `ARCH-DB-ROLE`。
S91（5.87）完成 C2S PEP 與 PubSub actor 綁定串流憑證（WP-980）：PEP 與 PubSub 的變更函式本來就帶 actor，所以 migration 0244 直接換簽章，在函式內核對 actor 自己的串流憑證：PEP 證明擁有者或本地訂閱者的帳號（訂閱還要 bare JID 相符），PubSub 證明本機網域的 bare JID，其他網域的 actor 不得帶憑證，拒絕時中止整個交易；0206 的 PEP 刪除、清空與撤回本來不檢查擁有者，以及以 localpart 綁定訂閱的缺口一併關閉。MIX 與檢舉建立的 actor 仍由呼叫端提供，見 `ARCH-DB-ROLE`。
S92（5.88）完成 C2S MIX actor 綁定串流憑證（WP-981）：migration 0245 讓 MIX 的頻道、存取清單、邀請、參與者、暱稱、偏好、訂閱、撤回與 MIX-PAM 變更在函式內核對 actor 自己的串流憑證：本機網域的 JID 要該 bare JID 的串流，只帶參與者 UUID 的變更以參與者自己的 JID 核對，MIX-PAM 以帳號與 requester 的 bare JID 核對，其他網域的 actor 不得帶憑證；C2S 只在 `set` IQ 與撤回時取憑證，一般訊息不經過。檢舉與申訴建立的帳號仍由呼叫端提供，見 `ARCH-DB-ROLE`。

S93（5.89）完成檢舉與申訴建立的 bearer 綁定（WP-982）：migration 0246 讓兩個只從 REST 進入的 capability 以 0236 的 `northstar_api_session_bind_actor` 核對檢舉者自己有效的 bearer，沒帶、偽造、別人的或過期的 bearer 都不寫入；兩個只被 legal hold 在 SQL 內呼叫的檢舉列鎖改為私有。認證授權設計第 11 章的五片至此完成，S2S 與元件的 actor 留待後續（11.5）。

S94（5.90）修正本機網域的判定（WP-983）：0243 以字串比對網域，runtime 能把本機帳號寫成大小寫不同、全形或結尾多一個點的網域，讓資料庫當成不需憑證的遠端 actor。migration 0247 先折疊這些寫法再比對，相同就要求憑證；資料庫無法正規化的遠端網域（A-label、大小寫不同的非 ASCII 字母、IDNA 會映射的字元）一律拒絕。

S95（5.91）實作認證授權設計第 12 章的第一片（WP-984）：migration 0248 新增對端網域租約與網域表，`northstar_auth`
登入在入站 S2S 完成 dialback 或 SASL EXTERNAL、元件完成握手或 bind 後簽發憑證並只存摘要，runtime 每輪續約、斷線即釋放；
遠端 MUC actor 的授權、聯邦建房與聯邦 occupancy 都要求這個憑證，網域必須是同一連線驗證過的。舊節點對遠端 actor
不帶憑證會被拒，全部節點一起升級。

S96（5.92）實作第 12 章的第二片（WP-985）：migration 0249 以相同簽章重建 PubSub、PEP 與 MIX 共用的四個私有證明函式，
遠端 actor 要出示請求所經連線的對端網域憑證；S2S 的 PubSub IQ、PEP 訂閱、MIX IQ 與 MIX 訊息都帶上該連線的憑證。
資料庫角色分權（G）至此完成；仍留在 runtime 的 stanza 內容驗證、聯邦政策與不綁定列記在 `ARCH-DB-ROLE`。

下一步（2026-12-16 範圍調整）：PubSub 核心兩片已完成；事件 outbox 5 張表、`s2s_outbox` 與 `s2s_outbox_enqueue_generation` 由名冊任務處理，
叢集金鑰部署與節點實例（含歷史表）、`deployment_capacity_*` 4 張與 `admin_runtime_settings` 由治理任務處理；MIX 其餘的表、名冊／presence／封鎖／隱私、abuse／稽核與治理／API 冪等由並行任務處理。評估時列入候選工作：管理員專屬 capability 綁定 REST 管理員的 API session bearer（比照 0174 的 digest 驗證），並以 FOR KEY SHARE 鎖住 actor 列（2026-12-20：表的分權已在 S82 完成，REST 的 bearer 綁定已在 S84–S86 完成，認證材料的發出與 XEP-0133 已在 S87 綁定；下一個候選是以串流憑證綁定 C2S 其他操作與工作器的 actor；S88 完成工作器，S90 完成 C2S 的 MUC，S91 完成 PEP 與 PubSub，S92 完成 MIX，S93 完成檢舉與申訴；S94 修正本機網域的判定；S95 完成遠端 MUC actor；S96 完成 PubSub、PEP 與 MIX 的遠端 actor，G 完成）。每片最多約
10 張表、一個 migration，CI 全綠後才開始下一片。

### 5.8 H：叢集與投影（`ARCH-CLU`、`ARCH-CLU-DEGRADE`、`ARCH-CLU-VOLATILE`）

多節點模式維持 `Experimental`。程式面還能做的：

- 對必須可靠的事件建立有界的收件人快照 outbox、穩定 ID 與 ACK；presence、typing 等瞬態狀態是否持久化要先做產品與隱私
  決策，不能承諾「叢集零丟失」。分類與分片見[叢集跨節點事件的可靠性](cluster-reliability.zh-TW.md)；S98 完成
  MUC groupchat 的每房間序號與從封存補洞，S99 完成名冊推送與訂閱請求的對帳，S100 完成 MUC 私訊、voice 請求與拒絕邀請的 outbox，S101 以工作階段租約收斂幽靈上線，S102 讓 PubSub 與 PEP 通知
  送到每個持有收件者資源的節點（設計 4.8）。
- 跨節點故障競態（取消中的 COMMIT／rollback、背壓、不可用路由）的單機可重現測試，放在 DB-IT 或 test harness。
  S97 完成第一部分，逐條結果見[叢集故障證據](cluster-fault-evidence.zh-TW.md)；S103 在 `scripts/cluster-wsl.sh`
  補上兩個真實程序在 `durable_direct_only` 下的 Redis 故障與跨程序恢復重播，以及遺失信封後的補送（同文件第 6 節）。
- 其餘需要隔離 VM 的故障矩陣（非對稱分區、split-brain、滾動升級、SIGKILL、managed failover、RPO／RTO）屬於 K 的
  `EXT-CLUSTER`。

### 5.9 I：XML 構造（`ARCH-XML`）

S83（工程結構藍圖 5.79，WP-970）完成本項：盤點基線外仍自行組 XML 的生產程式，PIE 匯出、edge 的串流與 STARTTLS 片段、
host-meta、管理員訊息、身分遷移與 XEP-0191、0198、0313、0357、0359 的 builder 改用 `XmlElement`；門禁擴大到
`src/` 與 `crates/**/src/` 的全部生產檔，未列入 `OUTSIDE_BASELINE` 的檔案預算為 0，並偵測插值名稱、命名空間與逐段組標籤；
`pie.rs` 的 `node_to_xml`、五個 kernel crate 的私有 builder、`serialize_pubsub_item` 與 `reassert_archive_stanza_id`
保留為專用序列化器，加了單一 well-formed 片段、QName／namespace 與跳脫的惡意輸入回歸測試，並修正測試找到的三個缺陷。

門禁仍是靜態啟發式，`current=0` 與每檔上限是回歸門檻，不是 XML 語義或注入安全的證明；不得寫成形式化安全證明。
後續：`event_item_xml` 改為只移除根元素的命名空間宣告；`private_storage.rs`、`profile.rs` 與聯邦根命名空間改寫補惡意輸入
測試或改為以解析結果插入；`OUTSIDE_BASELINE` 的上限只降不升。

### 5.10 J：依賴、供應鏈與安全例外

- RUSTSEC-2026-0459：S104 移除（SQLx 0.9.1 鎖定 `libsqlite3-sys` 0.40）。
- RUSTSEC-2026-0542：S104 移除（`object_store` 0.14.3 不再依賴 humantime）。
- RUSTSEC-2026-0543：`object_store` 不再經 chrono 引入，或上游有替代時，移除 `deny.toml` 與 `.cargo/audit.toml`
  的例外。
- 新的外部套件或版本一律先經使用者同意；升級以 `cargo update --precise` 精確指定，`fuzz/` 工作區的 Cargo.lock 一併對齊。
- `SUPPLY-WASM`（R3）：兩個隔離、固定版本的原始碼建置要重現部署位元組；簽名、SBOM 與套件比對不能代替。

### 5.11 K：發佈資格

執行計劃 8.2 的 7 個 gate（`EXT-CLUSTER`、`EXT-FEDERATION`、`EXT-COMPONENT`、`EXT-CLIENT`、`EXT-OPERATIONS`、
`EXT-CAPACITY`、`EXT-SECURITY`）都需要凍結的候選版本與隔離 VM 環境；R1（還原與備份）、R2（撤銷）也在環境中驗收。
程式碼無法關閉這些項目。開始前先凍結 commit，記錄 binary digest、schema、設定、拓撲與版本，事先定好通過門檻與
RPO／RTO；失敗就開程式或運維工作包，產出新候選再重跑受影響的 gate。實驗室配置見
[本地 VM 驗收](../LOCAL_VM_QUALIFICATION.md)。

### 5.12 L：可選產品範圍

XEP-0357（推送）、XEP-0447/0448（檔案分享）、XEP-0487（host-metadata）排在核心資格之後；宣告的支援必須符合實作的
profile 與互通證據（[XEP 矩陣](../XEP_MATRIX.md)、`PROFILE-XEP`）。新協議能力只在有明確互通需求時實作（`ARCH-OPTIONAL-XMPP`）。

## 6. 順序與並行

```text
S46  A0 契約 ─┬─ A1 重播快照
              ├─ A2 訂閱命令 ┐（先拆 service.rs、pubsub.rs）
              ├─ A3 寫入前提 ┘
              ├─ A4 PEP 政策層
              └─ A5 頭像 fence ── A6 收尾 ── 記錄
S47  B（已完成）：4 個修正 WP 可並行（檔案大多不重疊；B-甲 與 C2-13 都碰 MUC 聯邦檔，依序整合）
S48  D-room C3（已完成）：WP-695 契約先行，WP-696–701 平行，WP-702、703 依序，WP-715 修正 stack 溢位
S49  D-room C4（已完成）：WP-705 只移動、WP-706 型別先行，WP-707–714 平行，WP-716 修正叢集測試
S50  D-message C5（已完成）：WP-722 只移動、WP-723 單獨修正、WP-724 型別先行，WP-725–733 平行，WP-735 修正叢集測試
S51  D-roster C6／C7（已完成）：兩份審計並行，WP-738、739 只移動，WP-740–742 契約先行，WP-743–759 平行
S52  D-auth C8／C9（已完成）：兩份審計並行，WP-765、766 只移動，WP-767–803 依序疊在一條鏈上
S53  D-session C10／C11（已完成）：兩份審計並行，WP-809、814 只移動，WP-810–832 依序疊在一條鏈上
S54  D-federation C12／C13（已完成）：架構負責人審計，WP-834–847 依序疊在一條鏈上
S55  D-upload C14／C15（已完成）：架構負責人審計，WP-849–852 依序疊在一條鏈上
S56  D-abuse/operations C16／C17（已完成）：架構負責人審計，WP-855–859 依序疊在一條鏈上
S57  E（已完成）：WP-861 只移動，WP-862–865 依序疊在一條鏈上；量測後維持一個 crate
S58  F（已完成）：WP-867 收窄叢集 listener，WP-868–870 刪除 dead port，WP-871 門禁，依序疊在一條鏈上
S59  G 認證第一片（已完成）：WP-873 FAST、WP-874 寫入門禁、WP-875 API session，依序疊在一條鏈上
S60  G 認證第二片（已完成）：WP-877 登入 epoch、WP-878 帳號刪除租約、WP-879 邀請，依序疊在一條鏈上
S61  G 認證第三片（已完成）：WP-881 OMEMO 復原
S62  G 訊息第一片（已完成）：WP-883 推播註冊、WP-884 封存偏好、WP-885 行鎖門禁
S63  G 訊息第二片（已完成）：WP-887 離線重播租約、WP-888 SM 恢復佇列、WP-889 BOSH 回應圍欄
S64  G 訊息第三片（已完成）：WP-891 觸發器 definer、WP-892 離線准入、WP-893 租約續期、WP-894 個人准入、WP-895 服務訊息
S65  G 訊息第四片（已完成）：WP-897 個人撤回、WP-898 MIX 遞送、WP-899 離線佇列、WP-900 個人封存、WP-901–903 definer、表鎖與門禁
S66  審計修正（已完成）：WP-905–911
S67  G 收緊（已完成）：WP-912
S68  G MUC 第一片（已完成）：WP-913
S69  G MUC 第二片之一（已完成）：WP-914
S70  G MUC 第二片之二（已完成）：WP-915、WP-916
S71  G PubSub／PEP 第一片（已完成）：WP-917、WP-918
S72  G 反濫用第一至五片（已完成）：WP-950、WP-951、WP-952、WP-953、WP-954
S73  G 保存政策與 legal hold 第一片（已完成）：WP-960
S74  G MIX 第一片（已完成）：WP-930
S75  G MIX 第二片（已完成）：WP-931
S76  G PubSub 核心第一片（已完成）：WP-919
S77  G MIX 第三片（已完成）：WP-932
S78  G PubSub 核心第二片（已完成）：WP-920
S79  G MIX 第四片（已完成）：WP-934
S80  G MIX 第四片之二（已完成）：WP-935
S81  G MIX 第五片之一（已完成）：WP-936
S82  G MIX 第五片之二（已完成）：WP-937
S83  I XML 構造審計範圍（已完成）：WP-970
     G 事件 outbox 與 S2S outbox（名冊任務）、叢集、容量與執行期設定（治理任務）；MIX、abuse 並行
K、L：凍結候選版本後
```

並行的原則：

- 同一階段的 WP 檔案所有權不重疊；共用宣告（core 型別、port 簽名、模組註冊、DB 腳本、測試清單）由一個 WP 擁有，
  其他 WP 只使用。
- 會被兩個 WP 修改的大檔，先以只移動的拆分 WP 分開。
- 審計是唯讀的，可以和上一階段的修正同時進行。

## 7. 工作流程

1. **審計**：唯讀規格交給 codex（`-s read-only`），產出發現與工作包；架構負責人逐項抽查引用的檔案與行號。
2. **決策**：會改變線上格式、保存語義、需要 migration 或新外部套件的項目，先問使用者，再寫規格。
3. **規格**：每個 WP 一份規格，寫明：worktree 絕對路徑；「Never read anything outside this workspace」；禁止執行 cargo、
   建置與測試命令；要改的檔案與不准改的檔案；簽名；鎖順序；不變的行為（XML、錯誤條件、順序）；要加的單元與 DB
   測試及登記的 DB 腳本；行數上限；提交訊息草稿不需要（由架構負責人寫）。
4. **實作**：每個 WP 一個 `git worktree add --detach`，codex `gpt-6.2-sol`（agy 恢復後用 `gemini-3.8-flash-high`，小任務
   `claude-opus-5-5-high`），依難度選 effort；最多 16 個並行；執行前後比對其他 checkout 的指紋，越界寫入移回並還原。
5. **單一 WP 驗證**（第 8 節的 1–4）：失敗輸出回饋同一個 codex 對話，最多三輪；只差一點時架構負責人直接修。
6. **提交**：`[WP-xxx]` 標題、本文說明問題（含審計編號）、改法、不變的行為與新增的測試；行寬 ≤ 72；明確列出要加入的
   路徑；結尾 `Co-Authored-By`。
7. **整合鏈**：在階段基準上依序 cherry-pick；衝突由架構負責人合併（常見：`mod` 宣告、匯入、測試替身的欄位、DB 腳本的
   測試清單、room DB 實驗清單的計數）。
8. **整條鏈驗證**（第 8 節全部）。
9. **記錄 WP**：工程結構藍圖的階段表列、5.x 盤點、第 6 節的教訓、第 8 節的 WP 列；目標架構第 4、5 節；執行計劃的
   對應列；已知問題；進度報告的階段範圍。另外把本文件對應項目標為完成。
10. **推送**：直接推到 `dev`，不開 PR；推送前 `git fetch`，確認 `origin/dev` 是祖先、沒有進行中或排隊的 CI；推送後以
    該提交的完整 CI 為準。

## 8. 驗證

每個 WP 與整條鏈都要通過下列各項。repository 內的命令可以在任何環境重現；架構負責人本機另有包裝腳本（在 repository
之外），但內容相同。

1. **格式與 lint**：`cargo fmt --all --check`；受影響 crate 的 `cargo clippy --locked --offline -p <crate> --all-targets
   --all-features -- -D warnings`。也要在不啟用 test-support 的 crate 集合上跑一次（WP-660 的教訓）。
2. **單獨建置與測試**：每個受影響的 crate 各自 `cargo test --locked --offline -p <crate> --all-targets --all-features`
   （和 CI 一樣逐 crate 建置，能抓到 feature 統一掩蓋的缺漏）。
3. **workspace 測試與名稱比對**：完整 workspace 測試；測試名稱與基準比對，原有名稱不得消失（搬移時要有對應表）。
4. **門禁與腳本測試**：`node scripts/check-*.mjs`、`bash scripts/check-*.sh`、`python3 scripts/check-*.py` 全部與基準相同；
   `node --test scripts/test-*.mjs`；Python 腳本測試（`python3 scripts/test-room-db-experiments.py` 要從 repository 根目錄、
   不加 `-I` 執行，它會匯入 `scripts/lib`）。
5. **資料庫測試**：新的 ignored 測試一定要登記在 CI 執行的 `scripts/*-db-wsl.sh`，在本機一次性的 PostgreSQL 17
   （CI 固定的 `postgres:17-alpine` digest，rootless podman，tmpfs，只綁 127.0.0.1）上執行。每次一個新的隨機 schema；
   需要全新 schema 的測試逐一以 `--exact` 執行。
6. **repository conformance 測試**：需要 NOLOGIN 一般角色擁有的 `northstar_conformance_it_<32hex>` schema，並設定
   `TEST_DATABASE_ROLE`，照 `scripts/repository-conformance-db-wsl.sh` 的做法；只用 schema 前綴會失敗。
7. **room DB 實驗清單**：在 muc、mix、auth 腳本加測試時，同步 `scripts/room-db-experiments.py` 的 `EXPECTED_TESTS`
   （依宣告順序）與 `scripts/test-room-db-experiments.py` 的總數和缺漏數。
8. **離線 CI**：`node scripts/run-ci-offline.mjs`，`ci.yml` 中不需外部服務的步驟逐字執行；目前 11 個 PASS、2 個
   LOCAL-SKIP（需要 root 的套件安裝與 `sudo` 測試）是正常結果。
9. **文件**：`node scripts/check-documentation-consistency.mjs`。
10. **推送後**：該提交的完整 GitHub CI 全綠才算完成。

cargo 使用規則：所有 cargo 命令共用一個以 `CARGO_TARGET_DIR` 指定的 target 目錄，同一時間只跑一個，排進同一個
鎖。驗證一條鏈之前，touch 本階段所有 WP 改過的檔案，避免共用 target 把另一個 worktree 的同名
crate 當成最新（S44 的教訓）。不要在 codex、驗證或 cargo 正在使用的 worktree 上做任何寫入。

## 9. 注意事項與教訓

### 9.1 並發與 SQL

- 快照查詢用 `REPEATABLE READ READ ONLY`，第一個語句取 `statement_timestamp()` 或檢查帳號，之後所有判斷用同一時刻。
- 聯邦寫入 admission 用 READ COMMITTED，第一個語句以 `FOR SHARE` 鎖定 channel 或 room 列；所有改變授權或封存的寫入者先以
  `FOR UPDATE` 鎖定同一列。不要對熱表用 `LOCK TABLE`。
- 新增鎖時沿用既有鎖順序（例如 PubSub 的「擁有者配額 seed 0 → 建立者儲存 seed 1 → G → A → E」）；改動鎖順序是設計
  決定，要有理由與測試。
- 同一個判斷的 SQL 只寫一份（例如持久 occupancy 的 `cluster_muc/query.rs`），快照與叢集查詢共用。
- 政策在儲存時已改變：回滾、重讀並重試一次，第二次不符回既有錯誤，避免無限重試。
- 配額或容量拒絕要整批回滾，不留下部分前綴。
- PubSub outbox 的序號只在同一收件人內遞增；比較序號的測試要送給同一個收件人。
- PostgreSQL 的 `FOR SHARE`、`FOR KEY SHARE` 需要 UPDATE 權限，`LOCK TABLE ... IN SHARE MODE` 需要 UPDATE、DELETE 或
  TRUNCATE；只有 SELECT 的 runtime 角色無法取這些鎖。需要時以 migration 擁有、在函式內檢查呼叫者的 `SECURITY DEFINER`
  capability 取鎖（WP-690 的 `northstar_lock_legal_hold_export`），不要擴大表權限。
- 序列化衝突（`40001`、`40P01`）的重試：整個嘗試回滾後重試一次，重試前確認鎖已釋放、渲染可以重複呼叫；第二次衝突回既有的
  拒絕，不留前綴、不喚醒（WP-688、WP-690）。
- 讀取端的投影（tombstone、覆蓋層）在讀頁面的同一語句組合，不先讀再補查；受保留的原文不改寫，證據與顯示分開（WP-687、
  WP-690）。
- 雜湊鏈或匯出格式改變時使用新的 domain 與版本，進行中的租約以舊版完成，重放回傳儲存的回應（V2 → V3）。
- 交易寫入的名冊或成員變更由回條帶出（WP-707 的 `CommittedMixRosterDelta`），推送由回條渲染，不在提交後重讀最新列。
- 背景清掃以資料庫時鐘取一次 cutoff，分頁以 `SKIP LOCKED` 前進；空頁不等於完成，要以無鎖查詢確認沒有剩餘，被跳過的
  列以退避重試（WP-709）。
- 回覆與逾時這類互斥的結果共用一個消費 token 與單調期限，保證只有一個消費者（WP-712）。

### 9.2 測試

- 每個並發修正都要有暫停點的 DB 測試：在讀取或寫入中途提交競爭的變更，斷言結果與無副作用（列數、outbox、tombstone）。
- 查詢路徑的 DB 測試在唯讀連線上執行。
- `XmlElement` 以單引號序列化屬性，比對字串要用 `by='...'`，或解析後比較。
- 測試模組放在 `<module>/tests.rs`（`check-outbound-xml-construction` 的要求），不要內嵌在生產檔。
- 把交易前的檢查改為鎖下權威時，先找出依賴舊判斷順序的測試與 fixture（WP-678）。
- 有全域唯一索引的欄位（例如 PubSub 的 SubID）在 fixture 中每個節點用不同的值。
- 會改變 SQL 形狀或鎖時間的 WP，以 `northstar-db-it` 的 `pubsub::integration::lock_measure` 情境在獨立的資料庫量測前後（需要 `pg_stat_statements`，逐一執行）。
- 凍結既有行為的測試（例如 WP-659）要在提交訊息說明它固定的是哪個尚未決定的行為，以便日後有意識地改變。
- 只在 test 或 test-support 使用的 import 要加相同的 cfg。
- 有些 DB 測試自己建 schema、不跑 migration（例如 `room::muc` 的邀請原子性測試）。新增表或改動 SQL 時，搜尋所有手寫的
  fixture；單一 WP 的 DB 檢查要包含每個 fixture 碰到改動 SQL 的 `*-db-wsl.sh`，不只新增測試所在的腳本（S47 的 WP-688）。
- 自建 schema 的 DB 測試使用該 DB 腳本會清理的前綴（`muc-db-wsl.sh` 只接受 `muc_lifecycle_test_`、`muc_invite_test_`、
  `muc_history_test_`），規格要寫明（S48）。

### 9.3 整合

- 平行 WP 常在 `mod` 宣告、匯入、測試替身的欄位、DB 腳本清單與 room DB 實驗計數衝突；取兩邊的聯集，再 `rustfmt`，
  計數重新計算。
- 一個 WP 單獨通過，整合後可能失敗（未使用的匯入、glob 轉出失去使用者、行數超標）；整條鏈一定要重跑全部驗證。
- 平行 WP 的新測試是對階段基準的 API 寫的；另一個 WP 改了簽名時，整合後才會編譯失敗（S45 的 6 處 DB 測試）。規格中先
  列出本階段會改的公開簽名，接鏈後第一步建置 `northstar-db-it` 與 test harness 的測試，修正併入新增該測試的 WP。
- 單一 WP 的檢查不跑 ignored 的 DB 測試。每個 WP 新增或改動的 DB 測試在接鏈前各自跑過；S46 有兩個只在鏈上才出現的失敗
  （fixture 重用 SubID 撞上全域唯一索引、payload 政策移到鎖下後測試缺 payload）。
- 合併 DB 腳本的衝突後，檢查每個測試名稱的前一行都是 `run_exact_ignored \`，否則 CI 會把測試名稱當成命令。
- 改變共用行為（回傳型別、會話條件、事件內容）的 WP 會讓其他 WP 的測試只在鏈上失敗；修正併入改變行為的 WP（S48 的
  WP-696、WP-700），再重放之後的提交。
- 離線 CI 不包含 PostgreSQL protocol integration；改動 C2S、MUC 或 MIX 處理路徑的階段，推送前在本機 loopback
  PostgreSQL 跑這個 job（S48 的 WP-715）。
- 多個 WP 各自在同一模組加 `pub use` 時，合併後同一項目可能被轉出兩次（E0252）；匯入清單要三方合併（結果 = 我方 −
  （基準 − 對方）＋（對方 − 基準）），接鏈後掃描重複的 `use`（S49）。
- 兩邊都只新增行的衝突不能整行去重：只有含識別字的行算重複，`};` 與空行屬於各自一側。解決後確認 `#[allow]` 等屬性仍附在
  原本的項目上，沒有跟著插入的 `mod` 行移走（S49）。
- 新 port 的預設方法若回退到 `MixRepository`，它就不能成為 `MixRepository` 的 supertrait，否則測試替身形成 trait 循環；
  改由 host port 同時要求兩者（S49 的 WP-707）。
- 讀取改為不寫入時，搜尋依賴讀取副作用的測試，包括 `scripts/` 的叢集與整合腳本；清理改由維護完成時，測試要等維護
  （S49 的 WP-716）。
- 驗證時的 `cargo fmt --all` 會改寫委派產生的程式碼，格式化結果併入該 WP 的提交。
- 共用 target 的 touch 在每個 WP 的單獨檢查之前也要做，不只整條鏈。
- 其他工作階段可能同時推送到 `dev` 並使用尚未記錄的 WP 編號；推送前 fetch，已推送的編號不改，未推送的順延（S46 的 WP-681）。
- 兩個 WP 改同一個大檔時，先拆檔；整合後檢查行數。
- 改寫型別路徑時，先搜尋 `scripts/` 中引用舊路徑的門禁期望字串。
- 門禁本身通過不夠，也要跑門禁的自測（`node --test scripts/test-*.mjs`）。
- 平行的 WP 為同一個結構新增欄位時，其他 WP 新寫的 struct literal 只在鏈上編譯失敗；接鏈後在整個 workspace（包括
  `tools/`）搜尋該型別的每個 literal（`Type {`、`Some(Type {`、`&Type {`），S50 的兩次完整驗證各被一個漏掉的擋下。
- 委派的程式碼可能在生產程式用了只列在 dev-dependencies 的 crate（`futures`、`tokio::join!`）；該 crate 的測試通過，
  下游的 lib 建置才失敗。驗證要建置依賴它的 crate，能用 std 時改用 std（S50）。
- 需要專用 schema 前綴與隔離角色的資料庫測試要用自己的 runner（`repository-conformance-db-wsl.sh`）；新的 DB 腳本
  照 CI 的方式以一個共用 schema 在本機先跑一次（S50 的 `message-authority-db-wsl.sh`）。
- 新的 Redis 指令先對照 runtime 的 ACL，能用既有指令（pipeline 的 GET 取代 MGET）就不改 ACL（S50 的 WP-732）。
- 改變 wire 版本時，搜尋 `scripts/` 中比對 `protocol_version` 的夾具與載入它的離線測試；合成 payload 的離線測試抓不到
  夾具過時，只有 CI 的多節點 job 會失敗（S50 的 WP-735）。
- 兩個平行 WP 為同一個函式加同一個參數時，三方合併只留一份；後一個 WP 的設計取代前一個的部分時，合併後刪掉沒有呼叫者的
  trait、impl 與函式，並在盤點記錄與審計的差異（S51 的 WP-743、745、754）。
- 新增 migration 的 WP 要搜尋寫死最新版本號的測試（`role_attestation/tests.rs` 的 ledger 斷言），它只在 workspace 測試執行
  （S51 的 WP-749）。
- 為 repository 或交易函式加參數時，搜尋 `tools/northstar-db-it` 的呼叫者，並把它放進 lint 的 crate 清單；它只在建置
  測試時編譯，被改的 crate 單獨建置與測試都抓不到（S52 的 WP-799 漏改六個 `prepare_registration`，到 WP-802 的 lint
  才抓到）。
- 以行號錨定的門禁白名單（`check-outbound-xml-construction.mjs` 的 parser 字面值）在檔案上方插入程式時會失效；改動
  被錨定的檔案時同時更新錨點，門禁的自我測試從白名單項目推導行號，不另外寫死（S53 的 WP-826）。
- 取消權杖加上原因語義時，搜尋每個裸 `.cancel()` 與 fence 呼叫點並為它們選原因；沒有原因的取消會套用預設值，
  在整合測試才顯露（S53 的 WP-825：durable SM fence 原本讀作 `policy-violation`，XEP-0077 刪帳的兄弟串流應是
  `not-authorized`）。
- 呼叫 LATERAL 或集合回傳函式的熱路徑陳述式，用 `EXPLAIN` 檢查計畫成本是否越過 `jit_above_cost`；planner 對函式
  的列數估計可能高出幾個數量級，讓每次呼叫都 JIT 編譯（S53 的 WP-808，聯邦壓力測試由 73 秒變成 120 秒）。
- fuzz workspace 用到的 crate 新增依賴時（即使是已鎖定的版本），同時更新 `fuzz/Cargo.lock`；離線 CI 不執行
  `cargo check --manifest-path fuzz/Cargo.toml --bins --locked`，只有 CI 的 rust-quality 會失敗（S53 的 WP-832：
  auth-core 依賴 serde）。
- 前一階段的盤點留給本階段的項目（「尚未處理」中指名本上下文的部分），在審計開始時列入清單；S54 的審計漏了 S53 留下的
  S2S 與元件 listener 的 accept 分類，寫盤點時才補上（WP-847）。
- 新增服務任務時，同時更新架構門禁的服務任務清單（`check-architecture-boundaries.mjs`）、[程式責任](../PROGRAM_RESPONSIBILITIES.md)、
  `catalog/runtime-experiments.json` 與它的自我測試的項目數；缺一個都只在門禁或其自我測試失敗（S54 的 WP-841）。
- `tokio::select!` 等巨集內的程式碼不被 rustfmt 格式化，型別改變後留下的多餘借用只有 clippy 抓得到；改函式的參數型別
  時，搜尋巨集內的呼叫點，接鏈前跑過受影響 crate 的 clippy（S54 的 WP-840）。
- 新增 migration 的 WP 在提交前跑 `northstar-postgres` 的單元測試，並同時更新文件門禁要求的四份文件（營運、資料庫角色、
  發佈檢查清單、追溯表）的連結、[已知問題](../KNOWN_ISSUES.md)的遷移鏈句子與發佈檢查清單的總數；S55 的 WP-849 又漏了
  上面記載的 ledger 斷言，到接鏈的 workspace 測試才抓到。新增 dev 依賴也會改變生成的依賴圖，跑過 prep 再提交。
- 新增 ignored 的 DB 測試時，同時登記到執行它所屬模組的 runner（以確切名稱或模組前綴選中）；沒有門禁檢查每個 ignored
  測試都被某個 runner 選中，漏登記的測試在本機與 CI 都不會執行（S56 的 WP-858 在接鏈前補登記到
  `roster-presence-db-wsl.sh`）。
- 改變共用的 repository 函式的阻塞或失敗語義時，以 `tools/northstar-db-it` 與 crate 內 ignored 測試中的呼叫者找出全部
  runner，接鏈前全部跑過；S56 的 WP-859 讓 `acquire_idempotency_in_tx` 不再等待被持有的記錄，呼叫者分散在登入、註冊、
  上傳管理與營運的 runner，一個仍斷言等待的測試到接鏈才抓到。
- 把一個交易拆成兩個時，先寫下原交易失敗時的契約（例如回滾後不留冪等記錄），第二個交易沒有提交時明確補償；S56 的 WP-859
  先提交保留，失敗的請求因此留下記錄，以同一個 key 修正後的重試會收到指紋衝突，由兩個斷言失敗不留記錄的資料庫測試在接鏈時
  抓到，改為沒有提交回應就以 lease token 釋放保留。
- 決定拆分 crate 前，以 `cargo build --timings` 量測真實的函式本體修改，不只 touch：touch 與新增公開項目只讓 binary 重新
  連結（S57 約 3.5 秒），函式本體修改才讓 binary 重新 codegen（約 18 秒）；S57 量到 workflows 只佔約 1 秒，因此不拆。

### 9.4 委派

- codex 規格必須禁止 cargo 與任何建置、測試命令，寫明 worktree 絕對路徑與「Never read anything outside this workspace」。
- 不使用任何繞過沙箱或核准的旗標；codex 用 `workspace-write`（唯讀提案用 `read-only`），關閉網路。
- 執行前後比對其他 checkout 的指紋（`bash scripts/checkout-fingerprint.sh --exclude <worktree>`），越界寫入要移回並還原。
- 拆分的 WP 要求 codex 寫切割腳本依行號切檔，不手抄程式碼；結果以只移動檢查驗證。
- codex 會順手「改善」或漏抄；只移動檢查與逐 crate 測試會抓到，回饋一輪修正。

### 9.5 文件

- 每個階段由最後一個 WP 記錄：工程結構藍圖（階段表、5.x、第 6 節教訓、第 8 節 WP 列）、目標架構第 4、5 節、執行計劃、
  已知問題、進度報告的階段範圍，以及本文件的狀態。
- 不修改：`recovery/`、`scripts/fixtures`、`docs/evidence`、`docs/archive`、`docs/handoff`、有日期的審計文件、CHANGELOG 的歷史、
  ADR、已記錄的階段小節（S45 之前的 5.x）與各 crate 的 `MIGRATION.md`。
- 2026-12-12 起，凍結的 Stage 4 Python 工具、direct saved-case 工具、controlled admission 轉接器、
  `scripts/fixtures/stage4-profile-binding-v1` 與 `docs/evidence/experimental-rebuild` 的階段證據已移出工作樹，
  原樣保存在刪除前的 commit `d19a206`。`tools/northstar-test-harness/tests/saved_replay` 的 Rust 測試保留。
- 審計報告不入庫；結論寫進盤點小節與已知問題。

### 9.6 安全與操作

- 推送只推 `dev`，不開 PR；任何其他對外動作（新套件、下載、發佈）先問使用者。
- 不修改系統或安全設定；本機 PostgreSQL 用 rootless podman，不把使用者加入 docker 群組。
- 共用 target 目錄一天內就會長滿；階段之間用清理腳本修剪，保留會重新產生的編譯產物。
