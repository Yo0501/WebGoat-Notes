# A1_Spoofing an Authentication Cookie（冒充身分驗證Cookie）
## 4-1
* 身分驗證cookie用於需要登入的服務，輸入帳密後，伺服器驗證正確會建立session，每個session會有唯一ID，伺服器回應時會在HTTP標頭放set-cookie，有cookie的名稱與值，通常客戶檔案伺服器端都會存放客戶端存放cookie可能會受到攔截而被竊取，若cookie的生成規則被找出，攻擊者可算出別人的cookie值，但很多網站只要cookie正確就自動登入不會再問密碼。
* 目標是用戶沒辦法猜測cookie的生成算法並偽造別人的cookie。
* 為了確保身分驗證的安全性，cookie演算法必須保持安全且不易被猜測，必須使用強健且經過密碼學驗證的演算法，有隨機性與雜湊技術，session過期與定期更換cookie值，也可以進一步提高安全性。所以保護cookie生成演算法的機密性與完整性是防止授權存取的關鍵。
# 有題目
