# A7 - Password Reset（密碼重設漏洞）
## 核心觀念

在網站架構中，「正常登入」通常具備嚴格的密碼核對、驗證碼與錯誤次數鎖定；但「忘記密碼」屬於輔助性的帳號恢復流程，開發者常為了降低客服成本與提升使用者體驗而放寬限制，使其成為繞過身分驗證的高風險突破口。

* **明文寄送密碼的雙重警訊**：部分系統在重設密碼時會直接把「原密碼」以明文寄到信箱，這不僅在傳輸與信箱端暴露憑證，更直接證明後端資料庫**未對密碼執行單向雜湊（Hash + Salt）**，一旦發生資料庫外洩，所有帳號將直接淪陷。

---

### 前期情報蒐集：帳號枚舉（Account Enumeration）

在發動針對性攻擊前，滲透測試人員常利用密碼重設介面作為引導探針，搭配自動化工具批量篩選出已註冊的有效信箱名單，主要透過三個技術維度判斷：

| 判斷維度 | 運作原理與特徵 | 防禦盲點 |
| :--- | :--- | :--- |
| **差異化錯誤訊息** | 輸入不存在信箱時提示 `User not found`，存在時提示 `Email sent`。 | 最直接暴露帳號存在與否，易被關鍵字過濾篩出。 |
| **狀態碼與封包長度** | 表面顯示相同文字，但後端回傳的 HTTP 狀態碼（`404` vs `200`）或 `Content-Length` 不同。 | 自動化工具可依回應位元組長度精準區分異常項目。 |
| **時間差旁路攻擊（Timing Attack）** | UI 統一顯示 `Email sent!`，但後端「查到帳號才連線 SMTP 寄信」，導致存在帳號耗時（如 `800ms`）明顯長於不存在帳號（如 `50ms`）。 | 即使前端文案一致，統計回應延遲依然能反推帳號有效性。 |

---

### 兩大主流重設機制的攻擊面

1. **安全提問（Security Questions）**
   * **漏洞成因**：題庫固定且答案屬於「低熵值有限集合」（例如最喜歡的顏色、生肖、星座），加上後端未限制單一帳號的錯誤嘗試次數，可透過 Burp Suite Intruder 進行高速字典爆破。
2. **電子郵件重設連結（Password Reset Link）**
   * **漏洞成因**：後端生成重設連結時，未將網站網域寫死在設定檔，而是直接讀取使用者 HTTP 請求標頭裡的 `Host` 欄位來拼接網址。攻擊者只要竄改 `Host` 指向自己的監聽伺服器，一旦受害者點擊連結，瀏覽器發出的 `GET` 請求就會自動把網址列裡的一次性重設 Token 雙手奉上。

---

## 實戰題目解析

### 第四題：低熵值安全提問字典爆破（Security Questions）

* **題目目標**：在不知道安全問題答案的情況下，透過暴力猜解取出 `tom`、`admin` 或 `larry` 其中任一帳號的密碼。
* **漏洞原理**：安全問題固定為 `"What is your favorite color?"`（答案集合極小），且後端完全沒有防爆破鎖定機制。
* **實戰步驟**：
  1. 攔截 `POST /WebGoat/PasswordReset/questions` 送入 **Intruder**（`Ctrl + I`）。
  2. 保持 `Sniper attack` 模式，在 Request Body（`username=tom&securityQuestion=blue`）反白選取 `blue` 並點擊 **`Add §`** 標記為 `§blue§`。
  3. 切換至右側 **`$ Payloads`** 面板，點擊 **`Paste`** 批量貼入一行一個的常見英文顏色單字，點擊 **`Start attack`** 執行爆破。
  4. 觀察結果視窗的 **`Length`（回應長度）** 欄位，發現 `purple` 的長度跳出為 **`402`**（其餘錯誤答案皆為 `391`），點開 Response 確認 `"lessonCompleted": true` 通關。

---

### 第六題：Host 標頭投毒與重設連結劫持（Host Header Poisoning）

* **題目目標**：劫持 `tom@webgoat-cloud.org` 的密碼重設連結，修改 Tom 的密碼並登入接管帳號。
* **漏洞原理**：後端直接讀取 HTTP 請求的 `Host` 標頭拼接重設網址；攻擊者無需架設假網站或誘騙受害者輸入密碼，只要受害者點擊信中連結，瀏覽器就會自動發送帶著真實一次性 Token 的 `GET` 請求至監聽端。
* **實戰步驟與環境除錯**：
  1. 替 `tom@webgoat-cloud.org` 申請忘記密碼，攔截 `POST /WebGoat/PasswordReset/ForgotPassword/create-password-reset-link` 送入 **Repeater**。
  2. **網路與協定除錯要點**：
     * 跨容器連向宿主機 WSL 網卡（`172.24.x.x` / `172.23.0.1`）易受防火牆阻擋；而填入含底線的容器名稱 `webgoat_lab:8000` 會違反 HTTP/1.1 規範遭 Tomcat 直接拒絕（`400 Bad Request`）。
     * 由於本機將 WebGoat 與 WebWolf 整合於同一容器內運行，直接將第 2 行的 `Host` 標頭改為容器內部的 WebWolf 迴環位址送出即可內網直通：

```http
POST /WebGoat/PasswordReset/ForgotPassword/create-password-reset-link HTTP/1.1
Host: 127.0.0.1:9090
Content-Type: application/x-www-form-urlencoded; charset=UTF-8

email=tom%40webgoat-cloud.org
```

  3. 切換至 WebWolf 的 **Incoming requests（連入請求）**，從 Tom 點擊過來的紀錄中複製 `/reset-password/` 後方的完整 Token。
  4. 在瀏覽器開啟真實重設路徑 `http://localhost:15015/WebGoat/PasswordReset/reset/reset-password/<Token>` 為 Tom 設定新密碼，最後回到第 6 關頁面使用 `tom@webgoat-cloud.org` 與新密碼登入完成雙階段通關。
