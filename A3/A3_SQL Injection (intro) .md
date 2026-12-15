# A3_SQL Injection (intro) 
## 1-1 單元目標、SQL 語法分類與資安三大核心
* **單元核心目標**：理解 SQL 的運作方式與基礎用法，並掌握 **SQL 注入（SQL Injection, SQLi）** 的攻擊原理與防禦概念。
* **SQL 語法三大分類**：
  * **DML（Data Manipulation Language，資料操作語言）**：負責資料的新增、查詢、修改與刪除（例：`SELECT`、`INSERT`、`UPDATE`、`DELETE`）。
  * **DDL（Data Definition Language，資料定義語言）**：負責定義與修改資料庫結構（例：`CREATE` 建立資料表、`ALTER` 修改結構、`DROP` 刪除整張表）。
  * **DCL（Data Control Language，資料控制語言）**：負責控制使用者的存取權限（例：`GRANT` 授予權限、`REVOKE` 撤銷權限）。
* **資料型別（Data Types）與注入差異**：
  * **String（文字／字串）**：在 SQL 語法中通常需要使用單引號 `'` 包起來（例如 `'Smith'`）。
  * **Numeric（數字／數值）**：不需要使用引號（例如 `96134`）。
  * **安全重點**：進行 SQL 注入時，攻擊手法與字串閉合（Closure）語法會因目標欄位是文字或數字而有所不同。
* **資安三大核心（CIA Triad）**：
  * **機密性（Confidentiality）**、**完整性（Integrity）**、**可用性（Availability）**。
  * 一旦發生嚴重的 SQL 注入漏洞，攻擊者可能同時破壞這三大核心防線。
