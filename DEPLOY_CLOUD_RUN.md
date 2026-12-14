# Google Cloud Run 一鍵部署指南（實機演示版）

本專案已完成 Google Cloud Run 容器化與公開環境安全加固：
- **極輕量容器**：`Dockerfile` 僅安裝 FastAPI、Uvicorn、Playwright 單一 Chromium 與 `fonts-noto-cjk` 繁體中文字型（確保網頁截圖中文清晰不亂碼），並以非 root 使用者執行（Cloud Run 環境自動啟用 Chromium `--no-sandbox` 以相容容器環境，由外層容器與非 root 權限隔離）。
- **零成本閒置縮容**：部署腳本預設 `--min-instances 0`（無人開啟不計費）、`--max-instances 1`（避免多執行個體間 `analysis_id` 快取遺失，並防止意外爆帳單），搭配 Google Cloud 免費抵免額幾乎 0 成本。
- **雲端安全防護**：
  - `.dockerignore` 嚴格排除 `.env` 金鑰檔與測試資料，絕不打包進映像。
  - `analyzer/url_guard.py` 阻擋 `metadata.google.internal`、`169.254.169.254`、IPv4-mapped IPv6 與所有私有網段（防止雲端 SSRF）。
  - `app.py` 內建每來源 IP 滑動視窗限流（預設 `/api/analyze` 12 次/分、`/api/report` 18 次/分）與同時連線上限，雲端模式自動隱藏無法連線的本機 `Ollama` 選項。

---

## 方法 A：從 GitHub 直接連到 Cloud Run（免裝任何本機軟體，推薦）

1. 將本專案上傳至您的 GitHub Repository（`.gitignore` 已保護 `.env` 不會上傳）。
2. 進入 [Google Cloud Console → Cloud Run](https://console.cloud.google.com/run)，點選 **「部署容器（從存放區持續部署）」**。
3. 連結您的 GitHub 帳號並選擇此專案，建置類型選擇 **Dockerfile**（系統會自動偵測根目錄 `Dockerfile`）。
4. 重要規格設定：
   - **區域**：`asia-east1`（台灣彰化）
   - **驗證**：允許未經驗證的叫用（公開網頁）
   - **容器記憶體 / CPU**：`2 GiB` / `2 vCPU`（Chromium 截圖需要至少 2 GiB）
   - **執行個體數**：下限 `0`、上限 `1`（避免多執行個體間 `analysis_id` 快取遺失，並防止意外擴展額外成本）
   - **要求逾時**：`120` 秒、單一執行個體最大並行要求數：`8`、勾選 **工作階段親和性（Session Affinity）**
5. 展開 **「變數和密鑰」**，填入您 `.env` 中的 4 組 API 金鑰與 2 組鎖定雜湊：
   - `GEMINI_API_KEY`
   - `GROQ_API_KEY`
   - `GOOGLE_SAFE_BROWSING_API_KEY`
   - `VIRUSTOTAL_API_KEY`
   - `ACCESS_FILE_HASH`（由 `python scripts/gen_unlock_hashes.py --file 你的原圖.jpg` 產生，上傳該圖片即可解鎖）
   - `ACCESS_PASS_HASH`（由同一腳本產生之通關密語 PBKDF2 雜湊；未解鎖訪客僅能使用 14 條規則與免金鑰情資，完全不消耗以上 4 組 API 額度）
6. 點選 **「建立」**，約 3～5 分鐘後即可獲得獨立 HTTPS 網址（例如 `https://link-inspector-xxxx.asia-east1.run.app`）。

---

## 方法 B：於本機 Windows 一鍵部署（需安裝 gcloud CLI）

1. 安裝 [Google Cloud CLI](https://cloud.google.com/sdk/docs/install) 並登入：
   ```powershell
   gcloud auth login
   ```
2. 在專案根目錄執行一鍵部署腳本（會自動讀取 `.env` 並透過暫存檔安全上傳環境變數，部署完自動刪除暫存檔）：
   ```powershell
   .\deploy_cloud_run.ps1
   ```
   > 不需要在本機開啟 Docker Desktop，映像會直接在 Google Cloud Build 建置完成並部署。

---

## 方法 C：使用瀏覽器內的 Google Cloud Shell（免裝 gcloud）

1. 在 Google Cloud Console 右上角點選終端機圖示 **`>_`（啟用 Cloud Shell）**。
2. `git clone` 您的專案或透過 Cloud Shell 右上角選單上傳本資料夾。
3. 執行：
   ```bash
   chmod +x deploy_cloud_run.sh
   ./deploy_cloud_run.sh
   ```

---

## 上台實機演示建議測試素材（全為公開可測，不受本機環境影響）

1. **官方老網站（全綠 14 PASS）**：`https://www.post.gov.tw`（展示 27 年網域年資 ＋ `Chunghwa Post Co., Ltd.` OV 實名憑證）
2. **高防護官網（WAF 202 防誤判展示）**：`https://www.taipower.com.tw`（展示 AWS WAF 擋爬蟲時，系統如何靠 TWCA 組織實名憑證與 29.6 年網域資歷準確判為 `CLEAR`）
3. **個人作品集（防誤判展示）**：`https://zhfju.github.io/personal-resume/articles`（展示 `*.github.io` 無敏感表單不誤判、SPA 404 與「Telegram Bot」字眼免誤判）
4. **Google 官方釣魚測試頁（紅燈 HIGH RISK）**：`http://testsafebrowsing.appspot.com/s/phishing.html`（展示 Google Safe Browsing 命中攔截）
5. **純文字詐騙簡訊（免網址也能判讀）**：
   `【中華郵政】您的包裹因地址不詳暫停派送，請於今日內加 LINE ID: post888 聯繫客服專員補繳 45 元運費，逾期退回。`
6. **多連結混雜簡訊（風險優先排序 ＋ 切換列）**：
   `【防詐提醒】官方網站為 https://www.post.gov.tw ，緊急帳單請點擊 http://testsafebrowsing.appspot.com/s/phishing.html 確認`
