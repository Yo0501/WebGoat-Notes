# A1_Missing Function Level Access Control（遺漏功能層級存取控制）

## 3-1 Missing Function Level Access Control
* **防禦難度**：存取控制的防護與 XSS（跨站腳本攻擊）一樣難以做到滴水不漏，必須確保在整個應用程式的**每一個方法（Method）與 API 功能進入點**都有確實執行權限檢查。
* **概念區分**：
  * **IDOR** 偏向「水平」權限控管不足（資料層面的越權）。
  * **缺少功能層級存取控制** 偏向「垂直」權限控管不足（功能層面的越權）。
  * 在實務與框架設計中，這兩者通常會結合在一起，統稱為**存取控制（Access Control）**。
# 有題目
