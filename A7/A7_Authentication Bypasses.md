# A7 - Authentication Bypasses（身分驗證繞過）

## 核心概念

**身分驗證繞過（Authentication Bypass）** 是指攻擊者不透過暴力破解密碼，而是利用系統在**設定（Configuration）**或**程式驗證邏輯（Logic）**上的缺陷，透過竄改 HTTP 請求參數或存取路徑，直接跳過身分驗證關卡（如登入表單、雙因素驗證 2FA、密碼重設流程）。

這種狀況常發生在後端過度信任前端回傳的資訊，未在伺服器端重新校驗（例如依賴前端隱藏表單欄位，或直接以布林值判斷使用者權限等級），這類設計缺陷通常只需透過攔截封包或檢視前端原始碼即可直接突破。

---

### 三大經典繞過手法對照

| 繞過手法 | 脆弱成因 | 攻擊實作方式 |
| :--- | :--- | :--- |
| **1. 隱藏欄位竄改（Hidden Inputs）** | 開發者將控制權限或驗證狀態的參數寫在前端 HTML 隱藏欄位（如 `<input type="hidden" name="isAdmin" value="false">`），誤以為使用者在介面上看不到就不會修改。 | 透過瀏覽器開發者工具（DevTools）或 Burp Suite 攔截封包，直接將隱藏欄位值修改為 `true` 或高權限識別碼後送出。 |
| **2. 移除或竄改請求參數（Removing / Tampering Parameters）** | 後端驗證邏輯採用 **Fail-Open（開放式失敗）** 寫法：僅在「有比對到預期參數且答案錯誤」時才回傳失敗；若參數缺失或鍵名不在比對清單內，程式便直接跳過檢查並判定通過。 | 當攻擊者不知道正確驗證碼或安全問題答案時，直接從 POST Body 中刪除該參數，或將參數名稱修改為後端題庫不存在的鍵名。 |
| **3. 強制瀏覽（Forced Browsing）** | 系統僅在前端介面隱藏未授權的選單連結，但後端伺服器未對受保護的 URL 路由設定存取控制（Access Control）與 Session 驗證。 | 攻擊者跳過登入頁面，直接在網址列輸入或利用字典工具猜測管理路徑（如 `/admin`、`/dashboard`），直接存取敏感頁面。 |

---

## 實戰題目解析

### 第二題：安全提問參數竄改繞過（Fail-Open 邏輯漏洞）

* **目標**：透過修改 HTTP 請求封包中的參數名稱，繞過雙安全問題驗證。
* **原理**：
  * 後端在核對答案前，先檢查了**傳入的安全問題參數數量是否等於 2**；若直接刪除兩個參數會使數量變為 `0`，進而觸發參數數量檢查擋板導致驗證失敗。
  * 然而，後端程式在通過「參數數量為 2」的檢查後，僅針對預設鍵名 `secQuestion0` 與 `secQuestion1` 進行答案比對（典型的 Fail-Open 邏輯）。當攻擊者將參數名稱改為不存在的 `secQuestion2` 與 `secQuestion3` 時，既滿足了參數數量條件，又讓程式跳過所有答案比對，最終回傳 `"lessonCompleted": true` 完成繞過。
* **做法**：
  1. 在網頁表單中隨便輸入兩個答案並送出，使用 Burp Suite 攔截該 `POST` 請求。
  2. 保留兩個參數的數量不變，將 Body 中的參數名稱 `secQuestion0` 與 `secQuestion1` 修改為不存在的序號 `secQuestion2` 與 `secQuestion3`：

```http
POST /WebGoat/auth-bypass/verify-account HTTP/1.1
Host: localhost:15015
Content-Type: application/x-www-form-urlencoded; charset=UTF-8

secQuestion2=anyAnswer1&secQuestion3=anyAnswer2&jsEnabled=1&verifyMethod=SEC_QUESTIONS&userId=12309746
```

  3. 放行送出封包後，後端直接跳過答案驗證並回傳通關狀態。
