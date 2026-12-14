---
name: Link Inspector — 連結與訊息風險檢測
description: 受個人網站 (zhfju.github.io/personal-resume/articles) 啟發之深墨黑編輯極簡防詐檢測介面
colors:
  canvas: "#0b0c11"
  surface: "#121521"
  surface-elevated: "#171b2a"
  ink: "#f2f4fa"
  ink-secondary: "#b7bece"
  muted: "#8891a7"
  accent: "#9da4ff"
  accent-hover: "#bac0ff"
  ok: "#4ade80"
  warn: "#fbbf24"
  bad: "#fb7185"
typography:
  serif: '"Newsreader", "Noto Serif TC", Georgia, serif'
  sans: '"Plus Jakarta Sans", "Noto Sans TC", system-ui, sans-serif'
  mono: '"JetBrains Mono", ui-monospace, Consolas, monospace'
---

# Design System: Link Inspector（連結與訊息風險檢測）

## Overview

本系統視覺語言延續作者個人網站的**編輯極簡主義（Editorial Technical Minimalism）**：低眩光深墨黑畫布（`#0b0c11`）、柔和薰衣草靛藍焦點（`#9da4ff`）、襯線體主標題搭配等寬數值欄位，全頁以 `1px` 細分隔線組織層次，徹底移除多餘膠囊標籤、口號標語與厚重卡片框線。

## Colors & Surfaces

- **畫布與表面**：`--canvas: #0b0c11`、`--surface: #121521`、`--surface-elevated: #171b2a`
- **文字階層**：主墨色 `#f2f4fa`、次要內文 `#b7bece`、靜音資訊與欄位標籤 `#8891a7`
- **焦點與互動色**：`--accent: #9da4ff`（Hover `#bac0ff`、柔化底色 `rgba(157, 164, 255, 0.14)`）
- **語意狀態色**：通過 `--ok: #4ade80`、待確認 `--warn: #fbbf24`、異常 `--bad: #fb7185`
- **結構分隔線**：統一採用 `1px solid rgba(255, 255, 255, 0.11)`

## Typography

- **展示與結論標題**：`Newsreader` + `Noto Serif TC`，採緊緻字距 `-0.02em` 與 `text-wrap: pretty`
- **說明與內文**：`Plus Jakarta Sans` + `Noto Sans TC`，行高 `1.7`～`1.8`
- **數值、網址與規則代號**：`JetBrains Mono` 搭配 `font-variant-numeric: tabular-nums`

## Layout & Components

1. **單一智慧輸入區 (`.input-box`)**：支援貼上網址或整則簡訊／Email，支援 `Enter` 送出與 `Shift+Enter` 換行（具 IME 保護），整合雙自訂深色無障礙選單（檢測視角 `.device-wrap` 與 AI 模型 `.custom-select`）。
2. **結論與雙截圖預覽並列區 (`.verdict-grid`)**：左欄顯示風險定性、AI 判讀摘要、視覺觀察與建議處置；右欄顯示無頭瀏覽器畫面預覽（支援桌機 1280×800 與手機 412×839 `object-fit: contain` 完整顯示），若頁面下方藏有敏感表單則自動提供 `上方畫面`／`表單焦點` 切換，並支援原生 `<dialog closedby="any">` 放大檢視。
3. **五欄等寬資訊列 (`.telemetry-bar`)**：桌機寬度一列呈現「最終網域｜網域註冊｜跳轉次數｜外部情資｜連線狀態」。
4. **底線式篩選 Tab 與雙欄細線規則列 (`.tab-bar` / `.rule-row`)**：無卡片外框，以底線標記選中分類，每列以 `1px` 分隔線列出 `SCM-01`～`SCM-14` 與可展開之擷取證據。
5. **可收合技術附錄 (`.appendix-section`)**：外部 5 大威脅情資來源明細、WHOIS／TLS 詳情與原始頁面文字／表單／標頭預設收合收納，保持頁面焦點純淨。
