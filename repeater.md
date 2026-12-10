# Burp Suite Repeater（重放器）核心指南

**Burp Suite Repeater（重放器）** 是滲透測試中最核心的**手動 HTTP 請求編輯與重發工具**。它允許測試人員將從瀏覽器側錄到的單一 HTTP 請求作為模板，在脫離瀏覽器前端限制的情況下，反覆修改請求內容並重新發送給伺服器，以即時觀察後端的原始回應。

---

## 一、 為什麼需要 Repeater？（繞過瀏覽器限制）

在一般瀏覽器操作中，使用者會受到前端介面與瀏覽器安全機制的雙重限制；Repeater 則提供了對原始 HTTP 封包的完全控制權：

* **突破前端驗證與隱藏欄位**：無需透過瀏覽器開發者工具（`F12`）修改 HTML，可直接竄改表單參數、隱藏欄位（Hidden inputs）或 JSON 鍵值。
* **自由修改受保護的 HTTP 標頭**：現代瀏覽器出於安全考量，禁止前端 JavaScript 修改 `Host`、`Referer`、`Origin`、`User-Agent` 或 `Cookie` 等標頭，而 Repeater 可直接改寫任何標頭欄位。
* **任意切換 HTTP 請求方法**：可將原本的 `GET` 或 `POST` 請求直接改為 `PUT`、`DELETE`、`OPTIONS` 等方法，測試伺服器是否存在未授權的 REST API 端點。

---

## 二、 標準操作流程

1. **捕獲原始請求**：在 `Proxy -> HTTP history` 中找到目標請求（例如登入、重設密碼或 API 查詢），按右鍵選擇 **Send to Repeater**（快捷鍵 `Ctrl + R`）。
2. **修改請求內容（Request 面板）**：在左側編輯區調整 URL 路徑、請求標頭（Headers）或主體參數（Body），完成後點擊橘色 **Send** 按鈕送出。
3. **分析伺服器回應（Response 面板）**：在右側檢視後端回傳的 HTTP 狀態碼（如 `200`、`400`、`500`）、回應標頭、位元組長度（`Length`）以及原始 HTML / JSON 內文（支援 `Pretty` 美化排版與 `Render` 網頁預覽）。

---

## 三、 WebGoat 與滲透測試常見實戰場景

* **HTTP 標頭投毒與繞過**：修改 `Host` 標頭進行密碼重設連結劫持（Host Header Poisoning），或偽造 `X-Forwarded-For` 標頭繞過後端的 IP 頻率限制（Rate Limiting）。
* **注入漏洞 Payload 構造**：在測試 **SQL 注入（SQLi）** 或 **XXE（XML 外部實體注入）** 時，逐次微調單引號、閉合語法或 `<!DOCTYPE>` 外部實體宣告，直接從後端報錯訊息中除錯。
* **權限控制與身分驗證測試（IDOR / JWT）**：修改請求中的使用者編號（如將 `id=101` 改為 `id=102`）測試越權存取，或替換 `Authorization` 標頭中的 JWT Token 驗證後端簽章校驗是否嚴謹。

---

## 四、 Repeater 與 Intruder 的分工對比

| 工具 | 運作模式 | 核心定位 | 適用情境 |
| :--- | :--- | :--- | :--- |
| **Repeater（重放器）** | 手動單發、即時除錯 | 精準手術刀 | 測試單一邏輯漏洞、構造複雜 SQLi / XXE Payload、竄改特定標頭。 |
| **Intruder（入侵者）** | 自動連發、批量替換 | 自動化機槍 | 字典密碼爆破、安全提問窮舉、帳號枚舉、大規模參數模糊測試（Fuzzing）。 |
