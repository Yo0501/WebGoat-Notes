
# A5 - CSRF（跨站請求偽造）

## 觀念介紹

本單元探討 CSRF 的各種攻擊手法並分析其底層技術細節。

**跨站請求偽造（CSRF，Cross-Site Request Forgery）** 是一種「借刀殺人」的攻擊手法。它與 XSS 的核心差異在於：**CSRF 是利用目標的身分「向外」發送非本意請求，而 XSS 則是利用目標的身分在網站「內部」執行惡意腳本**。

攻擊者無需攻破目標網站的資料庫，只需在外部架設惡意網站，誘騙**已登入目標網站**的受害者點擊或載入頁面，利用瀏覽器「只要向某網域發送請求，就會自動附上該網域 Cookie」的預設行為，冒用受害者身分執行敏感操作（如轉帳、改密碼、發文）。

* **真實環境 vs. WebGoat 靶場驗證機制**：真實存在漏洞的伺服器通常只驗證 Cookie 而不檢查來源；但 WebGoat 為了確認攻擊確實是「跨站發起」，後端會強制檢查 HTTP 標頭中的 `Origin` 與 `Referer`，要求來源必須為外部網域（例如 WebWolf 所在的 `9090` Port）才算通關。

---

### 常見錯誤防禦與框架機制解析

* **雙重提交 Cookie（Double Submit Cookie）與角色分離**
  * 現代前端框架（如 Angular）會讀取名為 `XSRF-TOKEN` 的 Cookie，並將其值放入 HTTP Header `X-XSRF-TOKEN` 中送出，由後端比對兩者是否一致。
  * **安全鐵律**：負責抗 CSRF 的 `XSRF-TOKEN` **不能設為 `HttpOnly`**（否則自家 JavaScript 無法讀取）；但負責身分驗證的 Session Cookie（如 `JSESSIONID`）**必須鎖死 `HttpOnly`**，兩者嚴禁共用，才能同時防範 CSRF 與 XSS 憑證竊取。
* **為何只檢查「自訂標頭」不安全**
  * 單純檢查請求是否包含 `X-Requested-With` 而無隨機密碼學 Token，歷史上曾遭瀏覽器外掛漏洞（如舊版 Adobe Reader PDF 注入）繞過。
* **為何「只收 JSON API」不能當作 CSRF 防禦**
  * 依賴瀏覽器對 `application/json` 發起 CORS `OPTIONS` 預檢屬於「意外的安全性（Accidental security）」；歷史上 Chrome 與 Firefox 曾出現 `navigator.sendBeacon()` 搭配 `Blob` 夾帶 `application/json` 卻直接跳過預檢的漏洞。
  * 白話來說，開發者設定只接受 JSON 格式資料並認定 JSON 會引發預檢機制，然而後端卻沒有嚴格封鎖其他 `Content-Type` 的輸入，導致攻擊者可以透過竄改封包格式來繞過預檢。

---

### CSRF 縱深防禦四層架構

| 防禦層級 | 具體實作與標頭設定 | 防禦原理與解決的問題 |
| :--- | :--- | :--- |
| **1. Cookie 屬性鎖定** | `Set-Cookie: JSESSIONID=...; Secure; HttpOnly; SameSite=Lax`（高敏系統用 `Strict`） | 從瀏覽器底層切斷跨站表單與 AJAX 自動攜帶 Session Cookie 的預設行為；`HttpOnly` 則防範 XSS 竊取憑證。 |
| **2. 密碼學隨機 Token** | 表單嵌入不可預測的 Anti-CSRF Token，或採用框架的 `XSRF-TOKEN` + `X-XSRF-TOKEN` 雙重提交驗證 | 確保請求確實源自自家前端頁面；登入表單（Login Form）在驗證帳密前也須核發 Pre-session Token 以防範 Login CSRF。 |
| **3. 嚴格校驗 Content-Type** | 後端 JSON API 白名單鎖死只接受 `application/json`，拒絕 `text/plain` 與表單編碼 | 徹底封死利用 HTML `<form enctype="text/plain">` 偷渡 JSON 繞過 CORS 預檢的手法。 |
| **4. 來源標頭與 CORS 限制** | 驗證 `Origin` / `Referer` 符合自家白名單，且 `Access-Control-Allow-Origin` 絕不設為 `*` 搭配 `Allow-Credentials: true` | 作為輔助防線，阻擋未經授權的外部網域發起跨站修改請求。 |

---

## 實戰題目解析

### 第三題：基礎跨站表單提交（Referer 來源檢查繞過）

* **目標**：在登入 WebGoat 的狀態下，從外部來源觸發提交表單以取得回傳的 Flag 數字。
* **發現**：雖然題幹暗示可能使用 `GET`，但在多次嘗試失敗後發現該端點實際只接受 `POST`（使用其他方法會回傳 `405 Method Not Allowed`），且後端強制檢查 `Referer`，若來源為 WebGoat 本身便會被攔下。本題的理論解法為透過 WebWolf 架設惡意頁面發起攻擊；若當下 WebWolf 尚未配置完成，亦可直接透過 Burp Suite 修改封包標頭來滿足 `Referer` 檢查。
* **做法**：
  1. 在 Burp Suite 內建瀏覽器中點擊提交並攔截該 `POST` 請求。
  2. 直接將標頭中的 `Referer` 網址修改為其他外部網址（建議填寫 WebWolf 網址，便於統一測試）。
  3. 送出封包取得回傳的 Flag 數字並填入題目欄位即可通關。

---

### 第四題：AJAX 跨站請求偽造（雙來源標頭與假 Token 誘餌）

* **目標**：在未經受害者同意下，跨站送出 `POST` 請求以目標的身分發布評論。
* **發現**：當前端透過 AJAX（`X-Requested-With: XMLHttpRequest`）發送 `POST` 請求時，瀏覽器會同時帶上 **`Origin`** 與 **`Referer`** 兩個標頭；若只修改 `Referer` 而保留 `Origin: http://localhost:15015`，後端仍會判定為同主機請求而阻擋。此外，請求主體中的 `validateReq` 參數屬於「未驗證的假 Token 誘餌」，後端並未實際校驗該亂數，因此只需修改代表來源的 `Origin` 與 `Referer` 即可。
* **做法**：攔截 `POST` 封包，保留原本的 `Cookie: JSESSIONID=...` 與表單參數，同時將 `Origin` 與 `Referer` 改為外部來源後送出：

```http
POST /WebGoat/csrf/review HTTP/1.1
Host: localhost:15015
Origin: [http://127.0.0.1:9090](http://127.0.0.1:9090)
Referer: <你的WebWolf首頁網址>
Cookie: JSESSIONID=<你的SessionID>
Content-Type: application/x-www-form-urlencoded; charset=UTF-8

reviewText=Hacked+via+CSRF&stars=5&validateReq=2aa14227b5a13d0bede0388a7fba9aa9
```

---

### 第七題：利用純文字表單偷渡 JSON（Content-Type 預檢繞過）

* **目標**：繞過瀏覽器對 `application/json` 的 CORS 預檢限制，利用純文字表單向 JSON API 發動 CSRF 攻擊。
* **發現**：HTML 原生 `<form>` 支援的 `enctype="text/plain"` 屬於瀏覽器定義的「簡單請求（Simple Request）」，不會觸發 CORS `OPTIONS` 預檢。瀏覽器在送出時會直接將 `<input>` 的 `name` 與 `value` 用等號 `=` 拼接，而不做 URL 編碼。只要將 JSON 偽裝成純文字格式送出，就能繞過預檢並在後端未嚴格校驗 `Content-Type` 的情況下被直接解析為 JSON。
* **做法**：利用 `=` 號將 JSON 切分並藏入多餘欄位（如 `"ignore"`）中，使送出的純文字拼接後成為語法完全合法的 JSON：

```javascript
document.body.innerHTML += `
  <form action="http://localhost:15015/WebGoat/csrf/feedback/message" method="POST" enctype="text/plain">
    <input type="hidden" name='{"name":"WebGoat","email":"webgoat@webgoat.org","content":"WebGoat is the best!!","ignore":"' value='"}' />
    <input type="submit" value="發動 JSON CSRF 攻擊" />
  </form>`;
```

---

### 第八題：登入跨站請求偽造（Login CSRF）

* **目標**：誘使受害者自動登入攻擊者預先準備的帳號。
* **原理**：使目標瀏覽器接收並使用攻擊者的 Session Cookie，讓目標在不知情的狀況下操作攻擊者的帳號。如此一來，目標在該帳號下的瀏覽紀錄、搜尋紀錄甚至綁定的信用卡與付款資訊都會直接留存在攻擊者帳號中，遭攻擊者完全掌握。
* **做法**：
  1. 由於單一瀏覽器環境無法同時模擬兩個獨立帳號（登出時常會導致所有分頁同步登出），可透過無痕視窗或雙瀏覽器分別操作。
  2. 先登出目前帳號，依照題目規範註冊並登入一個以 `csrf-` 開頭的新帳號（攻擊者帳號）。
  3. 複製該 `csrf-` 帳號的 Session Cookie（或利用表單自動登入機制），覆蓋原本受害者分頁正在使用的 Cookie 後送出請求即可通關。
