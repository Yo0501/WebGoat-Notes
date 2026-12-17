# A3_SQL Injection (intro)（SQL 注入基礎）
## 1-1 課程概念與學習目標（Concept & Goals）
* **核心目標**：理解 SQL 的運作方式與基礎用法，並掌握 **SQL 注入（SQL Injection, SQLi）** 的攻擊原理與防禦概念。
* **SQL 語法三大分類**：
  * **DML（Data Manipulation Language，資料操作語言）**：負責資料的新增、查詢、修改與刪除（例：`SELECT` 查詢、`INSERT` 新增、`UPDATE` 修改、`DELETE` 刪除）。
  * **DDL（Data Definition Language，資料定義語言）**：負責定義與修改資料庫結構（例：`CREATE` 建立資料表、`ALTER` 修改結構、`DROP` 刪除整張表）。
  * **DCL（Data Control Language，資料控制語言）**：負責控制使用者的存取權限（例：`GRANT` 授予權限、`REVOKE` 撤銷權限）。
* **資料型別（Data Types）與注入差異**：
  * **String（文字／字串）**：在 SQL 語法中通常需要使用單引號 `'` 包起來（例如 `'Smith'`）。
  * **Numeric（數字／數值）**：不需要使用引號（例如 `96134`）。
  * **安全重點**：進行 SQL 注入時，攻擊手法與字串閉合（Closure）語法會因目標欄位是文字或數字而有所不同。
* **資安三大核心（CIA Triad）**：
  * **機密性（Confidentiality）**、**完整性（Integrity）**、**可用性（Availability）**。
  * 一旦發生嚴重的 SQL 注入漏洞，攻擊者可能同時破壞這三大核心防線。

## 1-6 什麼是 SQL 注入（What is SQL Injection）
- **核心觀念**：SQL 注入（SQLi）是網頁攻擊中最常見的手法之一。當網站未妥善過濾使用者輸入（例如未處理單引號 `'` 或註解符號 `--`），攻擊者就能在與後端溝通的輸入框中插入惡意程式碼，進而操縱原本的 SQL 語句。
- **常見拼接漏洞範例**：
  ```java
  SELECT * FROM users WHERE name = '" + username + "'
  ```
  - **正常輸入** `Smith`：
    ```sql
    SELECT * FROM users WHERE name = 'Smith'
    ```
  - **永遠成立條件** `Smith' OR '1'='1`：
    ```sql
    SELECT * FROM users WHERE name = 'Smith' OR '1'='1'
    ```
  - **搭配註解截斷** `Smith' OR 1=1;--`：
    ```sql
    SELECT * FROM users WHERE name = 'Smith' OR 1=1;--'
    ```
  - **查詢串接（Query Chaining）** `Smith'; DROP TABLE users; TRUNCATE audit_log;--`：
    ```sql
    SELECT * FROM users WHERE name = 'Smith'; DROP TABLE users; TRUNCATE audit_log;--'
    ```
    （一次串接多個指令，刪除資料表並清空操作紀錄。）
> **【補充】`DELETE` vs. `TRUNCATE` vs. `DROP` 差異**：
> - `DELETE`：一筆一筆刪除資料，可搭配 `WHERE`，會保留刪除紀錄。
> - `TRUNCATE`：一次清空整張資料表的所有資料，但保留空表結構（不支援 `WHERE`）。
> - `DROP`：連同資料表結構與內容全部刪除。

## 1-7 SQL 注入的後果（Consequences of SQL Injection）
- **成功的 SQL 注入可以做到**：
  - 讀取與修改資料庫中的敏感資料。
  - 執行資料庫管理操作：關閉稽核（Auditing）或 **DBMS**、清空資料表與紀錄（Logs）、新增帳號。
  - 讀取 DBMS 檔案系統中的特定檔案內容。
  - 向底層作業系統（OS）下達指令。
- **對系統與業務的衝擊**：
  - **偽造身分（Spoof identity）**：不需知道密碼也能冒充他人登入。
  - **竄改現有資料（Tamper with existing data）**。
  - **否認性問題（Repudiation issues）**：例如撤銷交易、竄改帳戶餘額，或因紀錄被刪除而無法追查責任。
  - **資料完全外洩（Complete disclosure）**。
  - **資料毀損或服務無法使用（Unavailable）**。
  - **取得資料庫伺服器管理員（Administrator）權限**。
> **【補充】名詞說明**：
> * `DBMS`（Database Management System）是指用來管理資料庫的軟體。
> * **不可否認性（Non-repudiation）**：指系統能確保操作行為與交易紀錄無法被事後否認或刪除；一旦攻擊者透過 SQLi 清空日誌，就會破壞不可否認性，導致事後無法舉證。

## 1-8 SQL 注入的嚴重度（Severity of SQL Injection）
- **影響嚴重度的因素**：
  - 攻擊者的技術與想像力。
  - **縱深防禦對策（Defense in depth）**：包含輸入驗證（Input validation）與**最小權限原則（Least privilege）**。
  - 底層使用的資料庫技術。
- **並非所有資料庫都支援指令串接（Command Chaining）**：
  - 例如 Microsoft Access、MySQL Connector/J 與 C、Oracle，預設不允許在單次請求中連續執行多條 SQL 指令。
- **常見於較舊的開發語言與程式**：
  - 如 PHP、Classic ASP、ColdFusion 或早期未支援**參數化查詢（Parameterized Queries）／預處理語句（Prepared Statements）**的舊程式碼。
- **不同資料庫的風險權限不同**：
  - 例如 Microsoft SQL Server 若啟用命令列功能（如 `master.dbo.xp_cmdshell`）或登錄檔操作函式，風險最為嚴重。
> **【補充】兩大核心防禦觀念（對齊 A2 用語）**：
> - **參數化查詢（Parameterized Queries）／預處理語句（Prepared Statements）**：使用佔位符（如 `?`）將使用者輸入當作純文字處理，絕不與 SQL 指令混淆。
> - **最小權限原則（Least Privilege）**：網站連線資料庫的帳號只給予必要權限（例如只需要查詢 `SELECT`，就不給予刪除資料表 `DROP` 的權限）。

# 題目

## 1-2 SQL 基礎與資料表查詢
- **目標**：了解關聯式資料庫與資料表的結構，並使用 `SELECT` 指令查詢題目指定的員工資料（例如查詢 `Bob Franco` 的部門）。
- **原理**：
  - **SQL** 是一種用來管理關聯式資料庫，並對其中資料進行操作的標準化程式語言。
  * **資料庫結構階層**：
    * **Database（資料庫）** $\rightarrow$ 包含多張 **Tables（資料表）**。
    * **Row（列）**：代表資料表中的一筆完整紀錄（例如：一位員工的資料）。
    * **Column（欄）**：代表資料表中的各項屬性欄位（例如：姓名、部門、薪資）。
    * **Index（索引）**：可針對特定欄位建立索引，以提高資料查詢的效率。
  - 可透過 SQL 三大類指令（DML、DDL、DCL）操作資料。
- **步驟**：
  1. 閱讀題目指定要查詢的目標員工姓名與欄位（例如部門名稱）。
  2. 在 SQL 輸入框撰寫 `SELECT` 查詢語句（例如查詢 `employees` 表中對應姓名條件的紀錄）。
  3. 送出查詢，確認回傳結果符合題目要求並通關。
  
## 1-3 DML 資料操作語言練習（Data Manipulation Language）
- **目標**：熟悉 DML 常用指令（`SELECT`、`INSERT`、`UPDATE`、`DELETE`），依題目指示修改指定員工的部門或資料內容。
- **原理**：
  - DML（資料操作語言）用來操作資料表中的資料列，包含查詢（`SELECT`）、新增（`INSERT`）、修改（`UPDATE`）與刪除（`DELETE`）。
  - 撰寫條件時：文字內容須加上單引號 `'`，數字不用；可用 `AND` / `OR` 串接條件；分號 `;` 代表指令結束；`-- `（或 `#`）代表註解。
- **步驟**：
  1. 閱讀題目需求（例如將指定員工的 `department` 改為 `Sales`）。
  2. 使用 `UPDATE` 搭配 `SET` 與 `WHERE` 條件撰寫指令。
  3. 送出執行後，確認資料修改成功即可通關。

>  **【補充】**
>
> **1. 常用 DML 語法**：
> - **`SELECT`（查詢資料）**：
>     * **語法**：`SELECT 欄位1, 欄位2 FROM 資料表名稱 WHERE 篩選條件;`
>       > 若選取 2 個以上欄位，需以逗號 `,` 分隔。
>     * **範例 1**：查詢 `Marketing` 部門所有員工的姓名與薪資
>       ```sql
>       SELECT first_name, salary FROM employees WHERE department = 'Marketing';
>       ```
>     * **範例 2**：查詢 `userid` 為 `96134` 的員工所有欄位資料
>       > `*` 代表全部欄位
>       ```sql
>       SELECT * FROM employees WHERE userid = 96134;
>       ```
> - **`INSERT INTO`（新增資料）**：
>     * **語法**：`INSERT INTO 資料表名稱 (欄位1, 欄位2, 欄位3, ...) VALUES (值1, 值2, 值3, ...);`
>     * **範例**：新增一位名叫 Alice Chen、部門為 IT 的員工
>       ```sql
>       INSERT INTO employees (userid, first_name, last_name, department) VALUES (99999, 'Alice', 'Chen', 'IT');
>       ```
> - **`UPDATE`（修改資料）**：
>     * **語法**：`UPDATE 資料表名稱 SET 欄位 = 新數值 WHERE 篩選條件;`
>     * **範例**：將 `userid` 為 `89762` 的員工薪資修改為 `85000`
>       ```sql
>       UPDATE employees SET salary = 85000 WHERE userid = 89762;
>       ```
> - **`DELETE`（刪除資料）**：
>     * **語法**：`DELETE FROM 資料表名稱 WHERE 篩選條件;`
>     * **範例**：刪除 `userid` 為 `37648` 的員工資料
>       ```sql
>       DELETE FROM employees WHERE userid = 37648;
>       ```
> **2. DML 語法注意事項**
> * **引號規則**：文字型別（String）的值必須加上單引號 `'`，數字型別（Numeric）則不用。
> * **邏輯運算子**：多重篩選條件可使用 `AND`（且）或 `OR`（或）連接。
> * **結束符號**：SQL 陳述句結尾通常加上分號 `;`。
> * **註解符號**：單行註解使用 `--`（部分資料庫如 MySQL 也支援 `#`）。

## 1-4 DDL 資料定義語言練習（Data Definition Language）
- **目標**：使用 DDL 指令修改資料庫結構（例如在指定資料表中新增欄位）。
- **原理**：
  - DDL（資料定義語言）用來定義與修改資料庫結構（如 tables、indexes、views、relationships、triggers 等），主要指令為 `CREATE`、`ALTER`、`DROP`。
  - 若 SQL 注入成功執行 DDL 指令，會直接破壞系統的**可用性**與**完整性**。
- **步驟**：
  1. 閱讀題目要求新增的資料表與欄位名稱（例如在 `employees` 表新增 `phone` 欄位）。
  2. 使用 `ALTER TABLE` 搭配 `ADD` 指定欄位名稱與資料型態。
  3. 送出執行，確認欄位建立成功即可通關。

> **【補充】**
>
>  **1. 常見欄位定義與約束條件**：
>   * `varchar(長度)`：可變長度字串型態，限制最多儲存的字元數（例如姓名、手機號碼等；若是純數字運算則使用 `int`）。
>   * `not null`：限制條件，規定該欄位不可為空值（必填）。
>   * `primary key`：主鍵限制，確保該欄位的值在整張表中唯一且不可重複（例如 `userid`）。
>  
> **2. 常用 DDL 語法**：
> -  **建立資料表 `CREATE TABLE`**：
>    ```sql
>    CREATE TABLE 資料表名 (
>        欄位1 varchar(長度) not null primary key,
>        欄位2 varchar(長度)
>    );
>    -- 建立一張新資料表，包含欄位 1（必填主鍵）與欄位 2
>    ```
> - **修改資料表結構 `ALTER TABLE`**（搭配 `ADD` 新增欄位或 `DROP COLUMN` 刪除欄位）：
>    ```sql
>    -- 新增欄位：
>    ALTER TABLE employees ADD email varchar(50);
>    -- 於員工資料表中新增 email 欄位（上限 50 字元）
>
>    -- 刪除欄位：
>    ALTER TABLE employees DROP COLUMN email;
>    -- 於員工資料表中刪除 email 欄位
>    ```
> - **刪除整張資料表 `DROP TABLE`**：
>    ```sql
>    DROP TABLE employees;
>    -- 直接刪除整張員工資料表（包含結構與所有資料）
>    ```

## 1-5 DCL 資料控制語言練習（Data Control Language）
- **目標**：使用 DCL 指令授予指定使用者或群組對資料表的操作權限。
- **原理**：
  - **DCL（資料控制語言）**用來管理誰可以對資料庫進行何種操作，主要指令為 `GRANT`（授予）與 `REVOKE`（撤銷），可控制的權限包含 `SELECT`、`INSERT`、`UPDATE`、`DELETE` 等。
  - 若 SQL 注入成功執行 DCL 指令，會破壞系統的**機密性**與**可用性**。
- **步驟**：
  1. 確認題目要授權的資料表名稱與對象（例如將 `grant_rights` 資料表所有權限授予 `unauthorized_user`）。
  2. 使用 `GRANT` 指令撰寫授權語句。
  3. 送出執行後，確認權限變更完成即可通關。

> **【補充】常用 DCL 語法**：
> - **授予權限 `GRANT`**：
>    * 語法格式：`GRANT 權限種類 ON 資料表名 TO 使用者帳號;`[cite: 2]
>    * 常見三種授權層級（單一特定權限、一次給多種權限、給予全部最高權限）：
>      ```sql
>      -- 1. 只給特定權限（授權實習生僅能查詢）：
>      GRANT SELECT ON employees TO intern_user;
>
>      -- 2. 一次給多種權限（授權 HR 管理員查詢與新增）：
>      GRANT SELECT, INSERT ON employees TO hr_admin;
>
>      -- 3. 給予全部最高權限（授權 user 擁有該表所有權限）：
>      GRANT ALL PRIVILEGES ON employees TO user;
>      ```
> - **撤銷權限 `REVOKE`**：
>    * 語法格式：`REVOKE 權限種類 ON 資料表名 FROM 使用者帳號;`
>    * 常見兩種撤銷方式（收回特定權限、收回全部權限）：
>      ```sql
>      -- 1. 收回特定權限（撤銷實習生的查詢權限）：
>      REVOKE SELECT ON employees FROM intern_user;
>
>      -- 2. 收回全部權限（撤銷 user 的所有權限）：
>      REVOKE ALL ON employees FROM user;
>      ```

## 1-9 字串型 SQL 注入練習（Try It! String SQL injection）
- **目標**：在不知道任何特定使用者姓名的情況下，透過字串型 SQL 注入撈出 `user_data` 資料表中的所有使用者清單。
- **原理**：
  - 後端程式碼直接將使用者輸入的 `lastName` 變數拼接到 SQL 查詢字串中：
    ```java
    "SELECT * FROM user_data WHERE first_name = 'John' AND last_name = '" + lastName + "'";
    ```
  - 因為輸入值被包在單引號 `'` 裡面，只要在條件中加入永遠為真的邏輯判斷（例如 `or '1' = '1`），並妥善處理單引號閉合，就能讓整段 `WHERE` 條件恆成立，一次回傳所有資料。
  - 在 SQL 運算優先順序中，`AND` 高於 `OR`，因此組裝後的查詢會被解讀為 `(first_name = 'John' AND last_name = 'Smith') OR '1' = '1'`，前面的 `first_name = 'John'` 條件會被 `OR` 繞過。
- **步驟**：
  1. 在頁面提供的下拉選單組合出注入條件（對應 `SELECT * FROM user_data WHERE first_name = 'John' AND last_name = '[欄位1] [欄位2] [欄位3]'`）：
     - **第一個選單**：選擇 `Smith'`（閉合前段的左單引號）
     - **第二個選單**：選擇 `or`
     - **第三個選單**：選擇 `'1' = '1`（保留最後不加右單引號，交給系統原本句尾的單引號閉合）
  2. 點擊 **`Get Account Info`** 送出查詢，成功列出所有使用者資料即可通關。

  ## 1-10 數值型 SQL 注入練習（Try It! Numeric SQL injection）
- **目標**：測試兩個輸入欄位，找出其中存在 SQL 注入漏洞的欄位，並透過數值型 SQL 注入取得 `user_data` 資料表中的所有資料。
- **原理**：
  - 後端程式碼直接以數值方式拼接 `Login_Count` 與 `User_ID` 兩個欄位，**不使用單引號 `'`**：
    ```java
    "SELECT * FROM user_data WHERE login_count = " + Login_Count + " AND userid = " + User_ID;
    ```
  - 由於是**數值型注入（Numeric SQL Injection）**，注入內容不需要用單引號閉合，可以直接輸入數字加上 `OR 1=1`。
  - 題目提示只有其中一個欄位可被注入（`Login_Count` 在後端有進行檢查或轉型，只有 **`User_Id`** 沒有做好防護）。
- **步驟**：
  1. 在 **`Login_Count`** 欄位輸入任意合法數字（例如 `1`）。
  2. 在 **`User_Id`** 欄位輸入注入條件：
     ```sql
     1 OR 1=1
     ```
     實際組裝後的 SQL 指令會變成：
     ```sql
     SELECT * FROM user_data WHERE login_count = 1 AND userid = 1 OR 1=1;
     ```
     因為 `OR 1=1` 永遠為真，能繞過前面的 `AND` 限制，回傳整張資料表的所有紀錄。
  3. 點擊 **`Get Account Info`** 送出，成功取得全部使用者資料即可通關。

## 1-11 以 SQL 注入破壞機密性（Confidentiality）
- **目標**：透過字串型 SQL 注入繞過 `auth_tan` 驗證條件，一次查詢並取得所有員工的資料。
- **原理**：
  - 後端查詢語句結構如下：
    ```sql
    SELECT * FROM employees WHERE last_name = '[輸入框1]' AND auth_tan = '[輸入框2]'
    ```
  - **運算子優先順序陷阱**：在 SQL 中，`AND` 的優先權**高於** `OR`。
    - 若在第一個框輸入 `Smith' OR '1'='1`、第二個框輸入 `123`，資料庫會將 `last_name='Smith'` 與 `'1'='1' AND auth_tan='123'` 分開判斷，結果仍然只看得到 `Smith`。
    - 若在第一個框輸入 `Smith`、第二個框輸入 `123' OR '1'='1`，實際組裝後的條件會變成：
      ```sql
      WHERE (last_name = 'Smith' AND auth_tan = '123') OR '1'='1'
      ```
      因為 `'1'='1'` 永遠為真，就能一次撈出整張資料表的所有員工資料。
- **步驟**：
  1. 在第一個輸入框（`last_name`）輸入：`Smith`
  2. 在第二個輸入框（`auth_tan`）輸入：`123' OR '1'='1`
  3. 送出查詢，成功列出所有員工資料即可通關。

## 1-12 以 SQL 注入破壞完整性（Integrity）
- **目標**：利用查詢串接（Query Chaining）搭配 `UPDATE` 語句，竄改指定員工（如自己）的薪資資料，使其高於他人。
- **原理**：
  - 在輸入框中使用單引號 `'` 提早閉合原本的 SQL 字串，接著加上分號 `;` 串接新的 `UPDATE` 指令修改資料。
  - **收尾重點**：
    1. 確認字串前後有補上成對的單引號 `'`。
    2. 在指令最後加上 **`-- `**，將系統原本留在句尾的右單引號註解掉，避免語法錯誤。
    > 注意 `--` 後方須保留一個空白鍵
- **步驟**：
  1. 確認要修改的員工條件與目標薪水金額。
  2. 在輸入框中以 `'` 閉合前段查詢，並串接 `UPDATE` 指令，結尾以 `-- ` 註解。
  3. 送出後確認資料表中的薪水已被成功修改，即可通關。

## 1-13 以 SQL 注入破壞可用性（Availability）
- **目標**：利用查詢串接搭配 `DROP TABLE`（或 `TRUNCATE`）指令，刪除或清空操作紀錄資料表（如 `access_log`），使系統紀錄無法使用。
- **原理**：
  - `DROP` 與 `TRUNCATE` 皆屬於 **DDL** 指令。
  - 在脆弱的輸入框中串接 `DROP TABLE` 可直接移除整張資料表；串接 `TRUNCATE TABLE` 則會將表內所有內容清空（僅保留空表結構），兩者皆會破壞系統的**可用性（Availability）**與稽核能力。
- **步驟**：
  1. 確認題目要求移除的資料表名稱（例如 `access_log`）。
  2. 在輸入框中以 `'; ` 結束原本的查詢並串接 `DROP` 刪除指令，結尾以 `-- ` 註解多餘引號。
  3. 送出執行後，確認目標資料表已被移除或清空即可通關。

> **【補充】`TRUNCATE` 語法**：
> ```sql
> TRUNCATE TABLE 資料表名;
> ```
> 在 MySQL 中，`TABLE` 關鍵字可省略。
