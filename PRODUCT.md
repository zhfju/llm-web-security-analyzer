# Product

## Platform

web

## Users

1. **收到可疑簡訊、Email 或通訊軟體連結的一般民眾**：直接貼上單一網址，或將整段簡訊、信件原文直接貼進來，免親自點擊即可確認連結背後的真實目的地與詐騙風險。
2. **資安研究與課程專題評審**：評估確定性防詐騙規則引擎（`SCM-01`～`SCM-14`）搭配獨立無頭瀏覽器深度擷取、RDAP／WHOIS 網域註冊年齡與多模態 LLM 交叉判讀之準確性與防幻覺引用驗證機制。

## Product Purpose

本產品為一套**被動式防詐騙連結與訊息深度檢測工具（Link Inspector）**。使用者輸入網址或整段可疑訊息後，系統先以 Playwright 無狀態無頭 Chromium 工作階段展開短網址與跨網域跳轉、擷取頁面可見話術摘要、表單輸入意圖（信用卡／密碼／身分證／OTP）、通訊軟體導流連結與危險檔案下載誘導並拍攝網頁預覽截圖；再針對最終目標網域（以及部分情資之跳轉沿途網域）查詢免費 IANA RDAP／Port-43 WHOIS 網域註冊天數、TLS 憑證與 5 大外部威脅情資；最後由 14 條四態規則引擎搭配多模態 LLM 進行交叉判讀。

## Positioning

與傳統僅比對靜態黑名單或僅檢查 HTTP 防禦標頭的掃描器不同，本工具專注解決「詐騙網站同樣套用免費 Cloudflare HTTPS、使用短網址隱藏目的地、且剛註冊數天尚未進黑名單」的現實痛點；嚴格維持被動唯讀瀏覽模式（阻擋非唯讀自動請求、自動取消檔案下載、遮罩敏感參數與 Set-Cookie 值），同時保留嚴謹的規則證據引用檢核（防止 AI 幻覺）。

## Operating Context

- **執行環境**：FastAPI + 原生 HTML/CSS/JavaScript 單頁介面，本機預設監聽 `127.0.0.1:8000`（Cloud Run 自動綁定 `0.0.0.0:$PORT`）。
- **深度擷取與情資**：Playwright 無頭 Chromium（一次性空白 `BrowserContext`；本機保留 Chromium 預設行程沙盒，Cloud Run 容器改採 `--no-sandbox` 搭配外層容器與非 root 使用者隔離）；IANA RDAP + Port-43 WHOIS 網域年齡查詢 + TLS 憑證檢查；5 大外部情資（Cloudflare 1.1.1.2、Quad9 9.9.9.9、OpenPhish、Google Safe Browsing、VirusTotal）。
- **多模態與多引擎 AI**：Gemini Vision（有截圖時看圖＋結構化證據）、Groq（純文字高速推理）、本機 Ollama（本機離線接手）。

## Capabilities and Constraints

- **核心能力**：
  - 整段簡訊／Email 智慧抽址與純文字話術檢測（`analyzer/input_parser.py`）。
  - 短網址與前端跳轉展開後再查最終網域年齡與情資，避免只查到短網址平台本身。
  - 14 條四態防詐騙規則（`SCM-01`～`SCM-14`）：網域生命週期、威脅情資、免洗 TLD／免費借殼保護、同形異字、品牌拼字混淆、子網域與 `@`/純 IP、短網址跳轉、頁面宣稱身分比對、信用卡／帳密 OTP 欄位、催繳恐嚇話術、通訊軟體導流、`.apk`/執行檔下載誘導、憑證異常與跨網域表單外送。
  - 獨立無頭瀏覽器渲染收斂等待、跨 `<iframe>` 與 Open Shadow DOM 穿透擷取、無 `<form>` 之 Telegram／Webhook 外送端點嗅探、手機（412×839）／桌機（1280×800）視角切換、受 6 道安全閘門保護之兩段式單步展開，以及上方畫面＋頁面下方焦點雙截圖與 Gemini 多模態視覺交叉判讀。
- **嚴格限制**：
  - 嚴格被動原則：僅允許 `GET` / `HEAD` / `OPTIONS`，自動攔截非唯讀請求與取消自動檔案下載、不送出表單、不帶入本機日常瀏覽器外掛與 Cookie。
  - SSRF 防護：逐跳預檢重新導向，預設禁止連線至私有內網、雲端 Metadata 或未授權之本機測試位址。
  - 隱私保護：訊息內網址與掃描結果 URL 的敏感查詢參數、`Set-Cookie` 值與 inline token 一律於進 LLM 與回傳前遮罩（`<REDACTED>`），且 Google Safe Browsing 查詢前自動剝除 query string。

## Evidence on Hand

- `experiments/ground_truth.yaml`：10 種代表性防詐與正常對照情境標準集（140 個判定點）。
- `tests/test_rules_unit.py` & `tests/test_ground_truth_integration.py`：共 32 項（22 項單元與動態擷取測試＋10 頁整合測試）全數通過。
