# A3_SQL Injection (advanced)（進階 SQL 注入）

## 1-1 課程概念與學習目標（Concept & Goals）
* **核心觀念**：本單元介紹更進階的 SQL 注入技巧。
* **涵蓋主題**：
  * **結合多種 SQL 注入技巧（Combining SQL injection Techniques）**。
  * **盲注（Blind SQL injection）**：資料庫查詢結果或錯誤訊息不會直接顯示在網頁畫面上。
> 每個概念講解後會搭配對應的練習題。

## 1-2 特殊字元與特殊語句（Special Characters & Statements）
* **特殊字元**：
  1. **註解符號**：
     * 行內註解：`/* */`
     * 單行註解：`--` 或 `#`
  2. **指令串接**：`;`（一次串接多條 SQL 指令）。
  3. **字元拼接**：
     * 常見符號：`'` 或 `+` 或 `||`
     * `char()`：不帶引號的字串寫法（可用於繞過部分阻擋單引號 `'` 的網站）。
* **特殊語句**：
  1. **`UNION`（上下合併查詢結果）**：用來結合兩個以上的 `SELECT` 語句結果。
     * **規則一**：兩句 `SELECT` 必須有**相同數量的欄位**（例如：`SELECT __, __ UNION SELECT __, _`）。
     * **規則二**：兩句 `SELECT` 必須有**相同的文字／數字型態順序**（例如：`SELECT 文字, 數字 UNION SELECT 文字, 數字`）。
     * **範例**：將表 1（`name`, `salary`）與表 2（`password`, `id`）上下合併：
       ```sql
       SELECT name, salary FROM 表1 UNION SELECT password, id FROM 表2;
       ```
       結果會將 `Bob | 8000` 與 `ABC | 123` 合併顯示在同一張結果表中。
  2. **`JOIN`（左右合併資料表）**：當同一份資料被拆分成兩張表，且兩表之間有**共同欄位**時使用。
     * **範例**：表 1（`id`, `name`）與表 2（`id`, `score`）以 `id` 欄位左右合併：
       ```sql
       SELECT * FROM 表1 JOIN 表2 ON 表1.id = 表2.id;
       ```
       結果會變成包含 `id | name | score` 的完整表格（例如：`101 | Alice | 80`）。
