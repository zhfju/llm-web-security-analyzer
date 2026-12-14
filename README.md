# Link Inspector — 連結與訊息防詐騙深度檢測工具

貼上可疑網址，或直接貼上整則簡訊、Email、LINE 訊息內容，系統將以 Playwright 獨立無頭 Chromium（一次性無狀態工作階段）**被動展開短網址與跳轉鏈**，結合 **免金鑰網域註冊年齡（RDAP / WHOIS / TLS OV-EV 組織憑證）**、**5 大外部威脅情資**、**14 條確定性防詐騙規則（`SCM-01` ~ `SCM-14`）** 與 **多模態 AI 視覺交叉判讀**，快速識別釣魚官網與詐騙意圖。

> 本工具採**純被動唯讀模式**，僅讀取公開頁面與公開註冊紀錄，不帶入本機日常瀏覽器設定與登入態，不自動填表送出、不繞過網站 WAF／驗證機制、不對目標進行主動滲透或爆破。本機執行保留 Chromium 預設行程沙盒；Cloud Run／Docker 容器環境因容器權限限制改啟用 `--no-sandbox`，並由外層容器與非 root 使用者隔離。

---

## 核心功能

- **整則簡訊／信件直接貼上**：自動萃取訊息內所有網址（支援省略 `https://` 的短網址與全形標點剝除）；含多個連結時自動依**風險優先序**先測高疑慮連結，並提供多連結切換列。無網址的純文字訊息亦可進行話術與私人通訊導流判讀。
- **獨立無頭瀏覽器擷取**：以渲染收斂狀態機等待延遲跳轉、Meta Refresh 與非同步前端渲染完成，透過 `page.frames` 與 Open Shadow DOM 跨框架穿透 `<iframe>` 表單，擷取可見文字摘要（前 1800 字）、信用卡／密碼／OTP／身分證欄位、LINE / Telegram / WhatsApp 導流連結、攔截非 `GET`/`HEAD`/`OPTIONS` 請求並取消 `.apk` / `.exe` 自動下載；支援自動手機視角（412×839）與桌機視角（1280×800）、6 道安全閘門單步誘導展開，以及上方畫面＋頁面下方表單雙視窗預覽截圖。
- **免金鑰網域背景與憑證實名核驗**：
  - 自動查詢 IANA RDAP Bootstrap、Port-43 WHOIS（含台灣 `whois.twnic.net.tw`）取得主網域註冊天數與註冊商。
  - 查驗 TLS 憑證有效性與 **OV/EV 組織實名欄位（`subject.organizationName`）**，避免大型銀行／政府官網啟用 WAF 防護時誤判為中度風險。
  - 串接 Cloudflare DNS（1.1.1.2）、Quad9 DNS（9.9.9.9）、OpenPhish、Google Safe Browsing、VirusTotal 共 5 項情資來源（其中 OpenPhish 與 Google Safe Browsing 同步檢查跳轉沿途網域／網址，其餘三項檢查最終目標網域）。
- **14 條防詐騙規則（`SCM-01` ~ `SCM-14`）**：
  - 網域背景：`SCM-01` 註冊天數、`SCM-02` 外部威脅情資、`SCM-03` 免洗 TLD / 穿透通道 / 免費平台借殼
  - 網址結構：`SCM-04` Punycode 同形異字、`SCM-05` 品牌拼字仿冒、`SCM-06` `@` 欺騙／子網域掩護／純 IP／異常埠、`SCM-07` 短網址與跨網域跳轉
  - 頁面內容與意圖：`SCM-08` 官網品牌冒充、`SCM-09` 信用卡與金融欄位、`SCM-10` 帳密／OTP／身分證索取、`SCM-11` 詐騙急迫話術、`SCM-12` 私人通訊軟體導流、`SCM-13` 危險安裝檔誘導、`SCM-14` 憑證異常／明文表單與跨網域外送
- **站主 API 雙軌解鎖保護**：支援設定 `ACCESS_FILE_HASH`（指定圖片原檔 SHA-256）與 `ACCESS_PASS_HASH`（PBKDF2 通關密語）。公開部署時，未解鎖訪客仍可免費使用 14 條規則與免金鑰情資，唯有透過金鑰圖片或密語解鎖後（核發 `HttpOnly` 簽章 Cookie，上台演示後可一鍵鎖定）才啟用伺服器已設定的進階 AI 與外部金鑰情資（Gemini、Groq、Google Safe Browsing、VirusTotal）。
- **多模態多引擎 AI 交叉判讀**：
  - `Auto` 模式：含網頁截圖時優先呼叫 **Gemini Vision**（`gemini-3-flash-preview`，具降級鏈）；純文字訊息、無截圖或呼叫失敗時優先／自動降級至 **Groq**（預設 `qwen/qwen3.8-27b`，備援 `openai/gpt-oss-120b` / `20b`）或本機 **Ollama**（`qwen2.5:7b` / `3b`）。
  - 嚴格驗證 AI 引用的 `rule_id` 皆對應本次非 PASS 規則，防止模型幻覺。

---

## 快速啟動（本機）

```powershell
# 1. 初始化 Python 3.12 虛擬環境與 Playwright Chromium
.\setup.ps1

# 2. 複製環境變數範本並依需求填入 API Key（皆為選用，免填也能跑規則與 RDAP/WHOIS）
Copy-Item .env.example .env

# 3. 啟動網頁介面（http://127.0.0.1:8000）
.\.venv\Scripts\python.exe app.py
```

### 執行自動化測試（22 項單元與動態擷取測試 ＋ 10 頁測試站整合測試，共 32 項）

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 部署至 Google Cloud Run

專案已內建含繁體中文字型（`fonts-noto-cjk`）與安全防護的 [Dockerfile](Dockerfile) 與一鍵部署腳本，詳細步驟請見 [DEPLOY_CLOUD_RUN.md](DEPLOY_CLOUD_RUN.md)。

---

## 專案結構

- `app.py`：FastAPI 網頁後端（含 CSP 安全標頭、金鑰遮罩、`/healthz` 與來源 IP 頻率限制）
- `analyzer/`：輸入解析、SSRF 防護、Playwright 無頭瀏覽器擷取、RDAP/WHOIS/情資、14 條規則引擎與多模態 LLM
- `web/`：深色極簡編輯風前端介面（純 `textContent` / DOM API 建構，無 `innerHTML` XSS 風險）
- `testsite/` & `experiments/ground_truth.yaml`：10 頁防詐騙本機測試站與 140 點 Ground Truth 測試集
- `tests/`：單元測試與端到端 Ground Truth 整合測試
