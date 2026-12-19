/* 連結與訊息風險檢測 - 前端
   嚴格安全性規範：所有外部網頁內容與 LLM 回應一律以 textContent / createTextNode 寫入，絕不使用 innerHTML。 */

import { PULSO_ICONS } from "./icons/pulsoicons.js";

const SPRITE = "/static/icons/sprite.svg";
const SVG_NS = "http://www.w3.org/2000/svg";
const TRIGGER_SELECTOR = "button, a, summary, [data-icon-trigger]";

const RULE_VERDICT = {
  FAIL: { label: "異常", icon: "circle-x", tone: "bad" },
  UNKNOWN: { label: "待確認", icon: "triangle-alert", tone: "warn" },
  PASS: { label: "通過", icon: "circle-check", tone: "ok" },
  "N/A": { label: "略過", icon: "minus", tone: "neutral" },
};

const REP_VERDICT = {
  MALICIOUS: { label: "攔截", tone: "bad" },
  SUSPICIOUS: { label: "可疑", tone: "warn" },
  SAFE: { label: "正常", tone: "ok" },
  LOCAL: { label: "本機", tone: "neutral" },
  SKIPPED: { label: "未啟用", tone: "neutral" },
  ERROR: { label: "逾時", tone: "warn" },
};

const RISK_META = {
  HIGH: { label: "HIGH RISK · 疑似詐騙或釣魚", tone: "bad" },
  MEDIUM: { label: "REVIEW · 存在可疑訊號", tone: "warn" },
  LOW: { label: "CLEAR · 未檢出詐騙特徵", tone: "ok" },
};

const TABS = [
  ["all", "全部"],
  ["FAIL", "異常"],
  ["UNKNOWN", "待確認"],
  ["PASS", "通過"],
  ["N/A", "略過"],
];

const $ = (id) => document.getElementById(id);
const state = {
  rawInput: "",
  analysis: null,
  report: null,
  busy: false,
  reportBusy: false,
  activeFilter: "all",
  previewMode: "main",
  requestSeq: 0,
  config: null,
};
const shapeMotions = new WeakMap();

/* ---------- PulsoIcon 微動畫 ---------- */

function icon(name, extra = "") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", `icon pulsoicon pulsoicon-${name} ${extra}`.trim());
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");

  const nodes = PULSO_ICONS[name];
  if (!nodes) {
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", `${SPRITE}#${name}`);
    svg.append(use);
    return svg;
  }

  for (const node of nodes) {
    const el = document.createElementNS(SVG_NS, node.tag);
    for (const [k, v] of Object.entries(node.attrs || {})) {
      el.setAttribute(k, v);
    }
    const m = node.motion || {};
    if (m.r) {
      el.setAttribute("class", "pulso-shape");
      const [ox, oy] = Array.isArray(m.o) ? m.o : [12, 12];
      el.style.transformOrigin = `${ox}px ${oy}px`;
      if (m.r === "draw") {
        el.setAttribute("pathLength", "1");
        el.style.strokeDasharray = "1 1";
        el.style.strokeDashoffset = "0";
      }
      shapeMotions.set(el, m);
    }
    svg.append(el);
  }
  return svg;
}

function playPulsoIcon(svg) {
  if (!svg || svg.classList.contains("spin")) return;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  for (const shape of svg.querySelectorAll(".pulso-shape")) {
    const m = shapeMotions.get(shape);
    if (!m || typeof shape.animate !== "function") continue;
    const delay = Number(m.d || 0) * 1000;
    let keyframes = [{ transform: "scale(1)" }, { transform: "scale(1.08)" }, { transform: "scale(1)" }];
    let duration = 380;

    if (m.r === "draw") {
      keyframes = [
        { strokeDashoffset: 0, opacity: 1 },
        { strokeDashoffset: 1, opacity: 0.35, offset: 0.3 },
        { strokeDashoffset: 0, opacity: 1 },
      ];
      duration = 460;
    } else if (m.r === "spin") {
      keyframes = [{ transform: "rotate(0deg)" }, { transform: "rotate(180deg)" }];
      duration = 420;
    }
    shape.animate(keyframes, { duration, delay, easing: "cubic-bezier(0.22, 1, 0.36, 1)" });
  }
}

function hydrateStaticIcons() {
  for (const holder of document.querySelectorAll("[data-pulsoicon]")) {
    const name = holder.getAttribute("data-pulsoicon");
    const cls = holder.getAttribute("data-icon-class") || "";
    holder.replaceWith(icon(name, cls));
  }
}

function setupIconTriggers() {
  const handle = (event) => {
    const trigger = event.target instanceof Element ? event.target.closest(TRIGGER_SELECTOR) : null;
    if (!trigger) return;
    if (event.type === "pointerover" && event.relatedTarget instanceof Node && trigger.contains(event.relatedTarget)) {
      return;
    }
    for (const svg of trigger.querySelectorAll("svg.pulsoicon")) {
      playPulsoIcon(svg);
    }
  };
  document.addEventListener("pointerover", handle);
  document.addEventListener("focusin", handle);
}

/* ---------- DOM 工具 ---------- */

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "dataset") Object.assign(el.dataset, value);
    else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value);
    else if (value === true) el.setAttribute(key, "");
    else el.setAttribute(key, value);
  }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function clear(el) {
  if (el) el.replaceChildren();
}

function formatAge(days, dateStr) {
  if (typeof days !== "number") return dateStr || "未取得";
  const label = days < 180 ? `${days} 天` : `${(days / 365.25).toFixed(1)} 年 (${days} 天)`;
  return dateStr ? `${label} · ${dateStr}` : label;
}

function extractHost(url) {
  if (!url) return "";
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

/* ---------- 表單驗證與狀態 ---------- */

function validateInputText(raw) {
  const text = (raw || "").trim();
  if (!text) {
    return { error: "請貼上要檢測的網址，或直接貼上整則簡訊、Email 內容。" };
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text) && !/^https?:\/\//i.test(text) && !/\s/.test(text)) {
    return { error: "僅支援 http:// 或 https:// 網頁連結。" };
  }
  return { value: text };
}

function showFieldError(message) {
  const input = $("input-text");
  const err = $("input-error");
  if (message) {
    err.textContent = message;
    err.hidden = false;
    input.setAttribute("aria-invalid", "true");
  } else {
    err.textContent = "";
    err.hidden = true;
    input.removeAttribute("aria-invalid");
  }
}

function setStatus(message, spinning = false) {
  const el = $("status");
  clear(el);
  if (!message) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  if (spinning) el.append(icon("loader-circle", "spin"));
  el.append(h("span", {}, message));
}

function showError(message) {
  const panel = $("error-panel");
  clear(panel);
  if (!message) {
    panel.hidden = true;
    return;
  }
  panel.append(icon("circle-alert"), h("span", {}, message));
  panel.hidden = false;
}

function updateActionButtons() {
  $("scan-button").disabled = state.busy;
  const provider = $("llm-provider").value;
  $("report-run").disabled = state.busy || state.reportBusy || provider === "none" || !state.analysis;
}

/* ---------- API 通訊 ---------- */

async function postJSON(path, body, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    let data = null;
    try {
      data = await response.json();
    } catch {
      /* ignore non-json */
    }
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : null;
      throw new Error(detail || `伺服器回應錯誤（HTTP ${response.status}）`);
    }
    return data;
  } catch (err) {
    if (err.name === "AbortError") throw new Error("檢測逾時，請稍後再試。");
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/* ---------- 渲染：核心結論與網頁畫面預覽 ---------- */

function renderVerdictSection(analysis, report) {
  const overview = analysis.verdict_overview || {};
  const scan = analysis.scan || {};

  const riskKey = String((report && !report.error && report.overall_risk_level) || overview.risk_level || "MEDIUM").toUpperCase();
  const riskInfo = RISK_META[riskKey] || RISK_META.MEDIUM;

  const kicker = $("verdict-kicker");
  clear(kicker);
  kicker.className = `verdict-kicker tone-${riskInfo.tone}`;
  kicker.append(h("span", { class: "status-dot", "aria-hidden": "true" }), h("span", {}, riskInfo.label));

  const headline = (report && !report.error && report.verdict_headline) || overview.headline || "已完成連結風險檢測";
  const summary = (report && !report.error && report.summary) || overview.summary || "";
  $("verdict-headline").textContent = headline;
  $("verdict-summary").textContent = summary;

  const visualEl = $("verdict-visual");
  if (report && !report.error && report.visual_observation) {
    visualEl.textContent = report.visual_observation;
    visualEl.hidden = false;
  } else {
    visualEl.textContent = "";
    visualEl.hidden = true;
  }

  const actionEl = $("verdict-action");
  if (report && !report.error && report.recommended_action) {
    actionEl.textContent = report.recommended_action;
    actionEl.hidden = false;
  } else {
    actionEl.textContent = "";
    actionEl.hidden = true;
  }

  const signalsEl = $("key-signals");
  clear(signalsEl);
  const signals = report && !report.error && Array.isArray(report.key_signals) ? report.key_signals : [];
  if (signals.length) {
    for (const sig of signals) {
      signalsEl.append(
        h(
          "li",
          { class: "signal-item" },
          sig.rule_id
            ? h(
                "button",
                {
                  type: "button",
                  class: "signal-code",
                  title: `跳至 ${sig.rule_id}`,
                  onclick: () => jumpToRule(sig.rule_id),
                },
                sig.rule_id,
              )
            : null,
          h("span", {}, sig.title ? `${sig.title} — ${sig.explanation || ""}` : sig.explanation || ""),
        ),
      );
    }
    signalsEl.hidden = false;
  } else {
    signalsEl.hidden = true;
  }

  const metaEl = $("report-meta");
  clear(metaEl);
  if (report && report.error) {
    metaEl.textContent = `AI 判讀未完成（已顯示規則引擎結論）：${report.error}`;
    metaEl.hidden = false;
  } else if (report && report.meta) {
    const m = report.meta;
    const parts = [
      `${m.provider || "llm"} / ${m.model || ""}`,
      m.multimodal_vision ? "含截圖視覺判讀" : "結構化證據判讀",
      m.elapsed_sec != null ? `${m.elapsed_sec}s` : null,
    ].filter(Boolean);
    const val = report.validation || {};
    if (val.hallucinated_rule_ids && val.hallucinated_rule_ids.length) {
      parts.push(`引用異常: ${val.hallucinated_rule_ids.join(", ")}`);
    }
    metaEl.textContent = parts.join(" · ");
    metaEl.hidden = false;
  } else {
    metaEl.hidden = true;
  }

  // 網頁畫面預覽（支援上方畫面與頁面下方敏感表單焦點雙截圖切換）
  applyPreviewScreenshot(scan);
}

function applyPreviewScreenshot(scan) {
  const fig = $("preview-figure");
  const grid = $("verdict-grid");
  const frameBtn = $("preview-zoom-btn");
  const toggleGroup = $("preview-mode-toggle");
  const tabMain = $("preview-tab-main");
  const tabFocus = $("preview-tab-focus");

  const hasMain = Boolean(scan && scan.screenshot_b64);
  const hasFocus = Boolean(scan && scan.focus_screenshot_b64);
  if (!hasMain) {
    $("preview-img").removeAttribute("src");
    $("preview-dialog-img").removeAttribute("src");
    frameBtn?.classList.remove("is-mobile");
    if (toggleGroup) toggleGroup.hidden = true;
    fig.hidden = true;
    grid.classList.add("no-preview");
    return;
  }

  const useFocus = hasFocus && state.previewMode === "focus";
  const b64 = useFocus ? scan.focus_screenshot_b64 : scan.screenshot_b64;
  const mime = (useFocus ? scan.focus_screenshot_mime : scan.screenshot_mime) || "image/jpeg";
  const srcUrl = `data:${mime};base64,${b64}`;
  $("preview-img").src = srcUrl;
  $("preview-dialog-img").src = srcUrl;
  frameBtn?.classList.toggle("is-mobile", scan.device_profile === "mobile");

  const host = extractHost(scan.final_url || scan.input_url);
  const viewTag = scan.device_profile === "mobile" ? "手機" : "桌機";
  const captionText = useFocus
    ? `${scan.focus_screenshot_caption || "頁面下方焦點"} · ${host || ""}`
    : `${viewTag}上方畫面 · ${host || scan.final_url || ""}`;
  $("preview-caption").textContent = captionText;
  $("preview-dialog-title").textContent = captionText;

  if (toggleGroup && tabMain && tabFocus) {
    toggleGroup.hidden = !hasFocus;
    tabMain.setAttribute("aria-pressed", String(!useFocus));
    tabFocus.setAttribute("aria-pressed", String(useFocus));
  }
  fig.hidden = false;
  grid.classList.remove("no-preview");
}

/* ---------- 渲染：等寬資訊列 ---------- */

function telemetryItem(label, valueNode, tone = "") {
  return h(
    "div",
    { class: "telemetry-item" },
    h("dt", {}, label),
    h("dd", { class: tone ? `tone-${tone}` : "" }, valueNode),
  );
}

function renderTelemetry(analysis) {
  const bar = $("telemetry-bar");
  clear(bar);

  if (analysis.input_mode === "message_only") {
    bar.append(
      telemetryItem("檢測模式", "純訊息文字（未含網址）"),
      telemetryItem("訊息長度", `${(analysis.message_text || "").length} 字`),
      telemetryItem("異常規則", `${(analysis.summary || {}).FAIL || 0} 項`, ((analysis.summary || {}).FAIL || 0) > 0 ? "bad" : "ok"),
    );
    return;
  }

  const scan = analysis.scan || {};
  const intel = analysis.domain_intel || {};
  const inHost = extractHost(scan.input_url);
  const finHost = extractHost(scan.final_url) || inHost || "無法解析";
  const hops = (scan.redirect_chain || []).length;

  const domainDisplay = inHost && finHost && inHost !== finHost ? `${finHost} (← ${inHost})` : finHost;

  const ageDays = intel.domain_age_days;
  let ageTone = "";
  if (typeof ageDays === "number") {
    ageTone = ageDays < 30 ? "bad" : ageDays <= 180 ? "warn" : "ok";
  }
  const ageDisplay = formatAge(ageDays, intel.creation_date);

  const malCount = (intel.malicious_sources || []).length;
  const suspCount = (intel.suspicious_sources || []).length;
  const ansCount = intel.answered_sources_count || 0;
  let intelText = "本機測試";
  let intelTone = "";
  if (intel.overall_verdict !== "LOCAL") {
    if (malCount > 0) {
      intelText = `${malCount} 來源攔截`;
      intelTone = "bad";
    } else if (suspCount > 0) {
      intelText = `${suspCount} 來源標記可疑`;
      intelTone = "warn";
    } else if (ansCount > 0) {
      intelText = `0 / ${ansCount} 命中`;
      intelTone = "ok";
    } else {
      intelText = "未取得回應";
    }
  }

  const cert = intel.https_certificate;
  const statusText = scan.error
    ? (cert && cert.subject_org ? `受限 · ${cert.subject_org}` : "連線受阻")
    : scan.download_triggered
      ? "觸發檔案下載（已攔截）"
      : analysis.audit_completeness === "COMPLETE"
        ? `HTTP ${scan.status_code ?? "?"} · 已完成載入`
        : (cert && cert.subject_org ? `HTTP ${scan.status_code ?? "?"} · ${cert.subject_org}` : `HTTP ${scan.status_code ?? "?"} · 內容受限`);

  bar.append(
    telemetryItem("最終網域", domainDisplay),
    telemetryItem("網域註冊", ageDisplay, ageTone),
    telemetryItem("跳轉次數", hops > 0 ? `${hops} 次` : "直連 (0 次)", hops > 0 && inHost !== finHost ? "warn" : ""),
    telemetryItem("外部情資", intelText, intelTone),
    telemetryItem("連線狀態", statusText, scan.error || scan.download_triggered ? "warn" : ""),
  );
}

/* ---------- 渲染：底線式篩選 Tab 與規則列表 ---------- */

function renderRuleTabs(analysis) {
  const bar = $("rule-tabs");
  clear(bar);
  const findings = analysis.findings || [];
  const counts = { all: findings.length, FAIL: 0, UNKNOWN: 0, PASS: 0, "N/A": 0 };
  for (const f of findings) {
    counts[f.verdict] = (counts[f.verdict] || 0) + 1;
  }

  for (const [key, label] of TABS) {
    if (key === "N/A" && counts["N/A"] === 0) continue;
    const selected = state.activeFilter === key;
    const btn = h(
      "button",
      {
        type: "button",
        role: "tab",
        class: "tab-btn",
        "aria-selected": String(selected),
        onclick: () => {
          state.activeFilter = key;
          renderRuleTabs(analysis);
          renderRulesList(analysis);
        },
      },
      h("span", {}, label),
      h("span", { class: "tab-count" }, String(counts[key] || 0)),
    );
    bar.append(btn);
  }
}

function jumpToRule(ruleId) {
  if (!ruleId || !state.analysis) return;
  let row = $(`rule-${ruleId}`);
  if (!row) {
    state.activeFilter = "all";
    renderRuleTabs(state.analysis);
    renderRulesList(state.analysis);
    row = $(`rule-${ruleId}`);
  }
  if (row) {
    const det = row.querySelector("details");
    if (det) det.open = true;
    row.scrollIntoView({ behavior: "smooth", block: "center" });
    row.classList.remove("row-highlight");
    void row.offsetWidth;
    row.classList.add("row-highlight");
    setTimeout(() => row.classList.remove("row-highlight"), 2000);
  }
}

function renderRulesList(analysis) {
  const container = $("rules-list");
  clear(container);
  const allFindings = analysis.findings || [];
  const filtered = allFindings.filter((f) => state.activeFilter === "all" || f.verdict === state.activeFilter);
  const aiMap = state.report && !state.report.error && typeof state.report.finding_explanations === "object"
    ? state.report.finding_explanations
    : null;

  for (const f of filtered) {
    const vInfo = RULE_VERDICT[f.verdict] || RULE_VERDICT.UNKNOWN;
    const evidence = (f.evidence || []).filter(Boolean);
    const aiExp = aiMap && aiMap[f.rule_id] ? aiMap[f.rule_id] : null;
    const hasDetails = evidence.length > 0 || Boolean(aiExp) || Boolean(f.static_explanation);

    let disclosure = null;
    if (hasDetails) {
      const aiPlain = aiExp && typeof aiExp === "object" ? aiExp.plain : typeof aiExp === "string" ? aiExp : "";
      const aiAdvice = aiExp && typeof aiExp === "object" ? aiExp.advice : "";
      const defaultOpen = f.verdict === "FAIL" && (Boolean(aiPlain) || evidence.length > 0);

      disclosure = h(
        "details",
        { class: "rule-details", open: defaultOpen },
        h(
          "summary",
          {},
          icon("chevron-down", "summary-chevron"),
          h("span", {}, aiPlain ? "檢視證據與判讀說明" : "檢視擷取證據"),
        ),
        h(
          "div",
          { class: "rule-detail-body" },
          aiPlain ? h("p", { class: "ai-note" }, aiPlain) : (!aiPlain && f.static_explanation ? h("p", { class: "ai-note" }, f.static_explanation) : null),
          aiAdvice ? h("p", { class: "ai-advice" }, `建議：${aiAdvice}`) : null,
          evidence.length
            ? h("ul", { class: "evidence-items" }, evidence.map((ev) => h("li", {}, ev)))
            : null,
        ),
      );
    }

    container.append(
      h(
        "article",
        { class: "rule-row", id: `rule-${f.rule_id}` },
        h(
          "div",
          { class: "rule-meta" },
          h("span", { class: "rule-code" }, f.rule_id),
          h("span", { class: `rule-status tone-${vInfo.tone}` }, icon(vInfo.icon), vInfo.label),
        ),
        h(
          "div",
          { class: "rule-content" },
          h("h4", { class: "rule-title" }, f.title),
          h("p", { class: "rule-reason" }, f.reason),
          disclosure,
        ),
      ),
    );
  }

  $("rules-empty").hidden = filtered.length > 0;
}

/* ---------- 渲染：附錄（外部情資與頁面擷取原始資料） ---------- */

function kvPair(label, val) {
  const display = val == null || val === "" || (Array.isArray(val) && !val.length)
    ? "—"
    : Array.isArray(val)
      ? val.join(", ")
      : String(val);
  return h("div", { class: "kv-pair" }, h("dt", {}, label), h("dd", {}, display));
}

function renderIntelAppendix(analysis) {
  const blocks = analysis.reputation || [];
  const intel = analysis.domain_intel || {};
  const repList = $("rep-list");
  const kv = $("intel-kv");
  clear(repList);
  clear(kv);

  $("intel-summary-meta").textContent = intel.registrable_domain
    ? `${intel.registrable_domain} · ${blocks.length} 項來源`
    : `${blocks.length} 項來源`;

  for (const b of blocks) {
    const info = REP_VERDICT[b.verdict] || REP_VERDICT.ERROR;
    repList.append(
      h(
        "li",
        { class: "rep-row" },
        h("span", { class: "rep-provider" }, b.provider_name),
        h("span", { class: `rep-verdict tone-${info.tone}` }, b.badge_text || info.label),
        h("span", { class: "rep-detail" }, b.detail),
      ),
    );
  }

  const cert = intel.https_certificate;
  const ranks = Object.entries(intel.popularity_ranks || {});
  kv.append(
    kvPair("主網域", intel.registrable_domain || intel.checked_domain),
    kvPair("註冊日期", intel.creation_date ? `${intel.creation_date}（來源：${intel.domain_age_source || "WHOIS"}）` : null),
    kvPair("到期日期", intel.expiration_date),
    kvPair("註冊商", intel.registrar),
    kvPair("解析 IP", intel.resolved_ips),
    kvPair("憑證實名組織 (OV/EV)", cert && cert.subject_org ? cert.subject_org : "無（一般 DV 憑證或未取得）"),
    kvPair("TLS 憑證簽發者", cert ? cert.issuer : null),
    kvPair("TLS 憑證效期", cert && (cert.not_before || cert.not_after) ? `${cert.not_before || "?"} → ${cert.not_after || "?"}` : null),
    kvPair("全球流量排名", ranks.length ? ranks.map(([k, v]) => `${k} #${v}`).join(", ") : null),
  );
}

function renderRawAppendix(analysis) {
  const scan = analysis.scan || {};
  const dom = scan.dom_summary || {};
  const body = $("raw-body");
  clear(body);

  const fields = dom.input_fields || [];
  const iframes = dom.iframe_sources || [];
  const endpoints = dom.suspicious_endpoints || [];
  const diag = scan.render_diagnostics || {};
  const socials = dom.social_links || [];
  const downloads = dom.download_links || [];
  const chain = scan.redirect_chain || [];
  const headers = Object.entries(scan.response_headers || {}).sort(([a], [b]) => a.localeCompare(b));

  $("raw-summary-meta").textContent = `欄位 ${fields.length} · 框架 ${iframes.length} · 跳轉 ${chain.length} · 標頭 ${headers.length}`;

  if (diag.settle_reason || diag.device_profile) {
    const ctaInfo = diag.cta_probe && diag.cta_probe.attempted
      ? ` · 兩段式展開：已點擊「${diag.cta_probe.cta_text || "CTA"}」`
      : "";
    const diagText = [
      `視角：${diag.device_profile === "mobile" ? "手機 (412×839)" : "桌機 (1280×800)"}`,
      diag.settle_ms != null ? `收斂等待：${diag.settle_ms}ms (${diag.settle_reason || ""})` : null,
      diag.iframes_inspected ? `跨框架掃描：${diag.iframes_inspected} 個 iframe` : null,
      dom.visual_metrics && dom.visual_metrics.image_heavy_low_text ? "視覺警示：高圖片覆蓋且低文字頁" : null,
    ].filter(Boolean).join(" · ") + ctaInfo;
    body.append(
      h("div", { class: "raw-section" }, h("span", { class: "raw-label" }, "瀏覽器渲染與擷取診斷"), h("pre", { class: "raw-pre" }, diagText)),
    );
  }

  if (analysis.message_text) {
    body.append(
      h("div", { class: "raw-section" }, h("span", { class: "raw-label" }, "貼上的原始訊息文字"), h("pre", { class: "raw-pre" }, analysis.message_text)),
    );
  }

  if (dom.title || dom.visible_text) {
    const excerpt = [dom.title ? `[Title] ${dom.title}` : "", dom.visible_text || ""].filter(Boolean).join("\n\n");
    body.append(
      h("div", { class: "raw-section" }, h("span", { class: "raw-label" }, "網頁可見文字摘要"), h("pre", { class: "raw-pre" }, excerpt)),
    );
  }

  if (fields.length) {
    body.append(
      h(
        "div",
        { class: "raw-section" },
        h("span", { class: "raw-label" }, `頁面輸入欄位（${fields.length}）`),
        h(
          "div",
          { class: "raw-scroll", tabindex: "0", role: "region", "aria-label": "頁面輸入欄位清單" },
          h(
            "table",
            { class: "raw-table" },
            h(
              "tbody",
              {},
              fields.map((f) =>
                h(
                  "tr",
                  {},
                  h("th", { scope: "row" }, `${f.tag}[${f.type}]${f.cross_origin ? " (iframe)" : ""}`),
                  h("td", {}, [f.label, f.placeholder, f.name, f.autocomplete, f.cross_origin ? `來源框: ${f.frame_url || ""}` : ""].filter(Boolean).join(" · ") || "—"),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  if (iframes.length) {
    const iframeLines = iframes.map((fr) => `[${fr.cross_origin ? "跨來源" : "同來源"}] ${fr.url}（欄位 ${fr.inputs_count} · 表單 ${fr.forms_count}）`).join("\n");
    body.append(
      h("div", { class: "raw-section" }, h("span", { class: "raw-label" }, `內嵌框架來源（${iframes.length}）`), h("pre", { class: "raw-pre" }, iframeLines)),
    );
  }

  if (endpoints.length) {
    const epLines = endpoints.map((ep) => `[${ep.kind}] ${ep.endpoint}`).join("\n");
    body.append(
      h("div", { class: "raw-section" }, h("span", { class: "raw-label" }, `可疑前端外送端點（${endpoints.length}）`), h("pre", { class: "raw-pre" }, epLines)),
    );
  }

  if (socials.length || downloads.length) {
    const items = [
      ...socials.map((s) => `[${s.platform}] ${s.text || ""} -> ${s.href}`),
      ...downloads.map((d) => `[Download] ${d.text || d.filename || ""} -> ${d.href}`),
    ];
    body.append(
      h("div", { class: "raw-section" }, h("span", { class: "raw-label" }, "通訊導流與下載連結"), h("pre", { class: "raw-pre" }, items.join("\n"))),
    );
  }

  if (chain.length) {
    const hopsText = chain.map((hop, i) => `${i + 1}. [${hop.status || hop.method}] ${hop.url} -> ${hop.location || ""}`).join("\n");
    body.append(
      h("div", { class: "raw-section" }, h("span", { class: "raw-label" }, `跳轉路徑（${chain.length}）`), h("pre", { class: "raw-pre" }, hopsText)),
    );
  }

  if (headers.length) {
    const copyBtn = h(
      "button",
      {
        type: "button",
        class: "btn-ghost",
        onclick: () => {
          const text = headers.map(([k, v]) => `${k}: ${v}`).join("\n");
          navigator.clipboard?.writeText(text).then(() => {
            copyBtn.textContent = "已複製";
            setTimeout(() => (copyBtn.textContent = "複製標頭"), 1600);
          }).catch(() => {});
        },
      },
      "複製標頭",
    );
    body.append(
      h(
        "div",
        { class: "raw-section" },
        h("div", { class: "raw-head" }, h("span", { class: "raw-label" }, `HTTP 回應標頭（${headers.length}）`), copyBtn),
        h(
          "div",
          { class: "raw-scroll", tabindex: "0", role: "region", "aria-label": "HTTP 回應標頭" },
          h(
            "table",
            { class: "raw-table" },
            h("tbody", {}, headers.map(([k, v]) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, v)))),
          ),
        ),
      ),
    );
  }
}

/* ---------- 主流程與請求防競態 ---------- */

function renderMultiUrlBar(analysis) {
  const bar = $("multi-url-bar");
  clear(bar);
  const urls = Array.isArray(analysis.extracted_urls) ? analysis.extracted_urls : [];
  if (urls.length <= 1) {
    bar.hidden = true;
    return;
  }
  const activeUrl = analysis.selected_url || (analysis.scan && analysis.scan.input_url) || urls[0];
  bar.append(h("span", { class: "multi-url-label" }, `訊息內含 ${urls.length} 個連結（已依風險優先排序）：`));

  for (const u of urls) {
    const isCurrent = u === activeUrl;
    const hostLabel = extractHost(u) || u;
    bar.append(
      h(
        "button",
        {
          type: "button",
          class: "multi-url-btn",
          "aria-current": isCurrent ? "true" : null,
          disabled: isCurrent || state.busy,
          title: u,
          onclick: () => runAnalysis(state.rawInput || $("input-text").value.trim(), u),
        },
        isCurrent ? `● ${hostLabel}（目前檢測）` : `○ ${hostLabel}`,
      ),
    );
  }
  bar.hidden = false;
}

function renderFullAnalysis(analysis) {
  $("results").hidden = false;
  state.activeFilter = "all";
  state.previewMode = "main";
  renderMultiUrlBar(analysis);
  renderVerdictSection(analysis, state.report);
  renderTelemetry(analysis);
  renderRuleTabs(analysis);
  renderRulesList(analysis);
  renderIntelAppendix(analysis);
  renderRawAppendix(analysis);
}

async function runReport(provider, expectedSeq) {
  if (!state.analysis || !state.analysis.analysis_id || provider === "none") return;
  const targetId = state.analysis.analysis_id;
  state.reportBusy = true;
  updateActionButtons();

  const statusEl = $("report-status");
  statusEl.hidden = false;
  statusEl.replaceChildren(icon("loader-circle", "spin"), h("span", {}, "正在結合網域年齡、頁面內容與截圖產生 AI 交叉判讀..."));

  try {
    const report = await postJSON("/api/report", { analysis_id: targetId, provider }, 120000);
    if (expectedSeq !== state.requestSeq || !state.analysis || state.analysis.analysis_id !== targetId) {
      return;
    }
    state.report = report;
    statusEl.hidden = true;
    renderVerdictSection(state.analysis, report);
    renderRulesList(state.analysis);
  } catch (err) {
    if (expectedSeq !== state.requestSeq) return;
    state.report = { error: err.message };
    statusEl.hidden = true;
    renderVerdictSection(state.analysis, state.report);
  } finally {
    if (expectedSeq === state.requestSeq) {
      state.reportBusy = false;
      updateActionButtons();
    }
  }
}

async function runAnalysis(rawValue, targetUrlOverride = null) {
  if (state.busy) return;
  const seq = ++state.requestSeq;
  state.rawInput = rawValue;
  showError("");
  state.busy = true;
  state.reportBusy = false;
  state.analysis = null;
  state.report = null;
  state.previewMode = "main";
  updateActionButtons();
  $("results").hidden = true;
  setStatus(
    targetUrlOverride
      ? `正在切換檢測連結（${extractHost(targetUrlOverride)}）並查詢網域註冊天數與情資...`
      : "正在以無頭瀏覽器展開連結並查詢網域註冊天數與威脅情資...",
    true,
  );

  try {
    const device = $("device-profile")?.value || "auto";
    const reqBody = targetUrlOverride
      ? { input: rawValue, target_url: targetUrlOverride, device }
      : { input: rawValue, device };
    const analysis = await postJSON("/api/analyze", reqBody, 90000);
    if (seq !== state.requestSeq) return;
    state.analysis = analysis;
    state.busy = false;
    setStatus("");
    renderFullAnalysis(analysis);
    updateActionButtons();
    $("verdict-headline").focus();

    const provider = $("llm-provider").value;
    if (provider !== "none") {
      await runReport(provider, seq);
    }
  } catch (err) {
    if (seq !== state.requestSeq) return;
    state.busy = false;
    setStatus("");
    showError(err.message);
    updateActionButtons();
  }
}

async function onSubmit(event) {
  event.preventDefault();
  if (state.busy) return;

  const raw = $("input-text").value;
  const { value, error } = validateInputText(raw);
  showFieldError(error || "");
  if (error) {
    $("input-text").focus();
    return;
  }

  await runAnalysis(value, null);
}

function downloadJSON() {
  if (!state.analysis) return;
  const cleanAnalysis = structuredClone(state.analysis);
  if (cleanAnalysis.scan && cleanAnalysis.scan.screenshot_b64) {
    cleanAnalysis.scan.screenshot_b64 = "<OMITTED_IN_EXPORT>";
  }
  if (cleanAnalysis.scan && cleanAnalysis.scan.focus_screenshot_b64) {
    cleanAnalysis.scan.focus_screenshot_b64 = "<OMITTED_IN_EXPORT>";
  }
  const payload = { analysis: cleanAnalysis, llm_report: state.report };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `link-inspection-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

/* ---------- 自訂無障礙下拉選單 ---------- */

const customSelects = {};
const openSelectClosers = new Set();

function setupCustomSelect(selectId) {
  const select = $(selectId);
  if (!select) return null;

  const container = h("div", { class: "custom-select", id: `custom-${selectId}` });
  const trigger = h(
    "button",
    {
      type: "button",
      class: "custom-select-trigger",
      "aria-haspopup": "listbox",
      "aria-expanded": "false",
      "aria-controls": `custom-${selectId}-menu`,
    },
    h("span", { class: "custom-select-value" }, select.options[select.selectedIndex]?.text || ""),
    icon("chevron-down", "custom-select-arrow"),
  );

  const menu = h("ul", {
    class: "custom-select-menu",
    id: `custom-${selectId}-menu`,
    role: "listbox",
    tabindex: "-1",
    hidden: true,
  });

  function populateOptions() {
    clear(menu);
    for (let i = 0; i < select.options.length; i++) {
      const opt = select.options[i];
      const isSelected = opt.selected;
      const isDisabled = opt.disabled;

      const item = h(
        "li",
        {
          class: `custom-select-option${isSelected ? " is-selected" : ""}${isDisabled ? " is-disabled" : ""}`,
          role: "option",
          "aria-selected": String(isSelected),
          tabindex: isDisabled ? "-1" : "0",
        },
        h("span", {}, opt.text),
        icon("circle-check", "option-check"),
      );

      if (!isDisabled) {
        item.addEventListener("click", () => {
          selectOption(i);
          closeMenu();
          trigger.focus();
        });
        item.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            selectOption(i);
            closeMenu();
            trigger.focus();
          } else if (e.key === "ArrowDown") {
            e.preventDefault();
            focusNext(item, 1);
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            focusNext(item, -1);
          } else if (e.key === "Escape") {
            e.preventDefault();
            closeMenu();
            trigger.focus();
          }
        });
      }
      menu.append(item);
    }
  }

  function focusNext(currentEl, dir) {
    const opts = Array.from(menu.querySelectorAll(".custom-select-option:not(.is-disabled)"));
    const idx = opts.indexOf(currentEl);
    if (idx !== -1) opts[(idx + dir + opts.length) % opts.length]?.focus();
  }

  function selectOption(index) {
    select.selectedIndex = index;
    select.dispatchEvent(new Event("change", { bubbles: true }));
    syncUI();
    updateActionButtons();
  }

  function syncUI() {
    const sel = select.options[select.selectedIndex];
    const valEl = trigger.querySelector(".custom-select-value");
    if (valEl && sel) valEl.textContent = sel.text;
    menu.querySelectorAll(".custom-select-option").forEach((el, idx) => {
      const active = idx === select.selectedIndex;
      el.classList.toggle("is-selected", active);
      el.setAttribute("aria-selected", String(active));
    });
  }

  function openMenu() {
    for (const closer of openSelectClosers) {
      if (closer !== closeMenu) closer();
    }
    menu.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    container.classList.add("is-open");
    const active = menu.querySelector(".custom-select-option.is-selected") || menu.querySelector(".custom-select-option:not(.is-disabled)");
    if (active) setTimeout(() => active.focus(), 15);
  }

  function closeMenu() {
    menu.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
    container.classList.remove("is-open");
  }
  openSelectClosers.add(closeMenu);

  trigger.addEventListener("click", (e) => {
    e.stopPropagation();
    menu.hidden ? openMenu() : closeMenu();
  });

  trigger.addEventListener("keydown", (e) => {
    if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {
      e.preventDefault();
      menu.hidden ? openMenu() : closeMenu();
    }
  });

  select.addEventListener("change", () => {
    syncUI();
    updateActionButtons();
  });

  document.addEventListener("click", (e) => {
    if (!container.contains(e.target)) closeMenu();
  });

  select.classList.add("visually-hidden-select");
  select.setAttribute("tabindex", "-1");
  select.setAttribute("aria-hidden", "true");

  populateOptions();
  container.append(trigger, menu);
  select.after(container);

  return {
    sync: () => {
      populateOptions();
      syncUI();
    },
  };
}

function setUnlockStatus(text, tone = "") {
  const el = $("unlock-status");
  if (!el) return;
  el.textContent = text || "";
  el.className = `unlock-status${tone ? ` is-${tone}` : ""}`;
  el.hidden = !text;
}

function updateAuthUI() {
  const auth = (state.config && state.config.auth) || {};
  const trigger = $("auth-trigger");
  if (trigger) {
    if (!auth.lock_enabled) {
      trigger.hidden = true;
    } else {
      trigger.hidden = false;
      trigger.classList.toggle("is-unlocked", Boolean(auth.unlocked));
      trigger.textContent = auth.unlocked ? "已解鎖 · 鎖定" : "解鎖 API";
    }
  }
  const fileSec = $("unlock-file-section");
  const passSec = $("unlock-pass-section");
  if (fileSec) fileSec.hidden = !auth.supports_file;
  if (passSec) passSec.hidden = !auth.supports_passphrase;
}

async function loadConfig() {
  try {
    const res = await fetch("/api/config", { credentials: "same-origin" });
    if (!res.ok) return;
    state.config = await res.json();
  } catch {
    return;
  }
  const select = $("llm-provider");
  const available = state.config.llm || {};
  const cloudMode = Boolean(state.config.cloud_mode);
  const auth = state.config.auth || {};
  const apiLocked = Boolean(auth.lock_enabled && !auth.unlocked);

  const noLlmAvailable = Object.values(available).every((v) => !v);
  for (const opt of Array.from(select.options)) {
    if (!opt.dataset.baseLabel) {
      opt.dataset.baseLabel = opt.textContent;
    }
    if (cloudMode && opt.value === "ollama" && !available.ollama) {
      opt.remove();
      continue;
    }
    opt.disabled = false;
    opt.textContent = opt.dataset.baseLabel;

    if (apiLocked && opt.value !== "none") {
      opt.disabled = true;
      opt.textContent = `${opt.dataset.baseLabel} (需解鎖)`;
      continue;
    }
    if (opt.value === "auto" && noLlmAvailable) {
      opt.disabled = true;
      opt.textContent = `${opt.dataset.baseLabel} (無可用模型)`;
      continue;
    }
    if (opt.value in available && !available[opt.value]) {
      opt.disabled = true;
      opt.textContent = `${opt.dataset.baseLabel} (未設定)`;
    }
  }

  if (apiLocked || noLlmAvailable) {
    select.value = "none";
  } else if (select.value === "none" && !apiLocked && auth.lock_enabled && auth.unlocked) {
    select.value = "auto";
  }
  if (customSelects["llm-provider"]) customSelects["llm-provider"].sync();
  updateAuthUI();
  updateActionButtons();
}

function describeEnabledApis() {
  const llm = (state.config && state.config.llm) || {};
  const rep = (state.config && state.config.reputation_apis) || {};
  const names = [];
  if (llm.gemini) names.push("Gemini");
  if (llm.groq) names.push("Groq");
  if (llm.ollama) names.push("Ollama");
  if (rep.google_safe_browsing) names.push("Google Safe Browsing");
  if (rep.virustotal) names.push("VirusTotal");
  return names;
}

async function unlockWithPassphrase(passphrase) {
  setUnlockStatus("正在驗證通關密語...");
  try {
    const res = await fetch("/api/auth/unlock-pass", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setUnlockStatus(data.detail || `驗證失敗（HTTP ${res.status}）`, "error");
      return;
    }
    $("unlock-pass-input").value = "";
    await loadConfig();
    const enabled = describeEnabledApis();
    setUnlockStatus("驗證通過，已解鎖進階功能。", "ok");
    $("unlock-dialog")?.close();
    setStatus(
      enabled.length
        ? `已解鎖：已啟用 ${enabled.join("、")}。`
        : "已解鎖（伺服器目前未設定外部金鑰 API 或本機模型）。",
    );
  } catch (err) {
    setUnlockStatus(`連線失敗：${err.message}`, "error");
  }
}

async function unlockWithFile(file) {
  if (!file) return;
  setUnlockStatus(`正在比對檔案雜湊：${file.name}...`);
  try {
    const res = await fetch("/api/auth/unlock-file", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/octet-stream" },
      body: file,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setUnlockStatus(data.detail || `驗證失敗（HTTP ${res.status}）`, "error");
      return;
    }
    await loadConfig();
    const enabled = describeEnabledApis();
    setUnlockStatus("金鑰圖片驗證通過，已解鎖進階功能。", "ok");
    $("unlock-dialog")?.close();
    setStatus(
      enabled.length
        ? `已解鎖：已啟用 ${enabled.join("、")}。`
        : "已解鎖（伺服器目前未設定外部金鑰 API 或本機模型）。",
    );
  } catch (err) {
    setUnlockStatus(`上傳驗證失敗：${err.message}`, "error");
  } finally {
    const input = $("unlock-file-input");
    if (input) input.value = "";
  }
}

async function logoutAuth() {
  try {
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
  } catch {}
  await loadConfig();
  setStatus("已重新鎖定進階 API 額度（僅開放 14 條規則與免金鑰情資）。");
}

function setupUnlockControls() {
  const dialog = $("unlock-dialog");
  const trigger = $("auth-trigger");
  if (trigger) {
    trigger.addEventListener("click", () => {
      const auth = (state.config && state.config.auth) || {};
      if (auth.unlocked) {
        logoutAuth();
      } else if (dialog) {
        setUnlockStatus("");
        dialog.showModal();
      }
    });
  }

  if (dialog && !("closedBy" in HTMLDialogElement.prototype)) {
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) dialog.close();
    });
  }

  const fileInput = $("unlock-file-input");
  const dropzone = $("unlock-dropzone");
  if (fileInput) {
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        unlockWithFile(fileInput.files[0]);
      }
    });
  }
  if (dropzone) {
    for (const evt of ["dragenter", "dragover"]) {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add("is-dragover");
      });
    }
    for (const evt of ["dragleave", "drop"]) {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove("is-dragover");
      });
    }
    dropzone.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) unlockWithFile(f);
    });
  }

  const passForm = $("unlock-pass-form");
  if (passForm) {
    passForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const val = ($("unlock-pass-input")?.value || "").trim();
      if (!val) {
        setUnlockStatus("請輸入通關密語。", "error");
        return;
      }
      unlockWithPassphrase(val);
    });
  }
}

function setupInstallControls() {
  const trigger = $("install-trigger");
  const dialog = $("install-dialog");
  const stepsEl = $("install-steps");
  const noteEl = $("install-note");
  if (!trigger || !dialog || !stepsEl || !noteEl) return;

  const isStandalone =
    window.matchMedia("(display-mode: standalone)").matches ||
    window.navigator.standalone === true;
  if (isStandalone) return;

  const ua = window.navigator.userAgent || "";
  const isIOS =
    /iP(?:hone|ad|od)/i.test(ua) ||
    (window.navigator.platform === "MacIntel" && window.navigator.maxTouchPoints > 1);
  const isIOSThirdParty = isIOS && /CriOS|FxiOS|EdgiOS|OPiOS/i.test(ua);
  const isAndroid = /Android/i.test(ua);
  const isAndroidFirefox = isAndroid && /Firefox/i.test(ua);
  let deferredPrompt = null;

  const fillSteps = (steps, note) => {
    stepsEl.replaceChildren();
    for (const text of steps) {
      const li = document.createElement("li");
      li.textContent = text;
      stepsEl.append(li);
    }
    noteEl.textContent = note;
  };

  const openInstallGuide = () => {
    if (isIOS) {
      if (isIOSThirdParty) {
        fillSteps(
          [
            "點擊網址列旁（或右上角選單）的「分享」圖示。",
            "在選單中向下滑動，選擇「加入主畫面」。",
            "點擊右上角「新增」即可完成安裝。",
          ],
          "若目前的瀏覽器選單未顯示「加入主畫面」，請改用 Safari 開啟本頁後再執行相同步驟。"
        );
      } else {
        fillSteps(
          [
            "點擊 Safari 下方（iPad 為右上角）的「分享」按鈕。",
            "向下滑動並選擇「加入主畫面」。",
            "確認開啟「以網頁 App 開啟」，再點右上角「新增」。",
          ],
          "完成後可從主畫面直接以獨立視窗啟動；收到可疑簡訊或連結時，複製貼上即可快速檢測。"
        );
      }
    } else if (isAndroidFirefox) {
      fillSteps(
        [
          "點擊 Firefox 右下角（或右上角）選單（⋮）。",
          "選擇「安裝」或「加到主畫面」。",
          "確認後即可從手機桌面直接開啟 Link Inspector。",
        ],
        "若使用 Chrome 安裝，還可從簡訊或 LINE 直接「分享」文字與連結到本工具。"
      );
    } else if (isAndroid) {
      fillSteps(
        [
          "點擊瀏覽器右上角選單（⋮）。",
          "選擇「安裝應用程式」或「加到主畫面」。",
          "確認安裝即可在桌面找到 Link Inspector。",
        ],
        "使用 Chrome 安裝後，可在其他 App 選取可疑訊息或連結並透過「分享」直接帶入本工具。"
      );
    } else {
      fillSteps(
        [
          "點擊瀏覽器網址列右側的「安裝」圖示（或選單中的「安裝 Link Inspector」）。",
          "確認安裝即可獨立視窗啟動。",
        ],
        "在手機上以 Safari 或 Chrome 開啟本網址後，也可加入主畫面。"
      );
    }
    dialog.showModal();
  };

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) dialog.close();
    });
  }

  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    deferredPrompt = event;
    trigger.hidden = false;
  });

  window.addEventListener("appinstalled", () => {
    deferredPrompt = null;
    trigger.hidden = true;
    if (dialog.open) dialog.close();
  });

  // iOS Safari 與部分行動瀏覽器不會觸發 beforeinstallprompt，主動顯示按鈕引導加入主畫面
  if (isIOS || isAndroid) {
    trigger.hidden = false;
  }

  trigger.addEventListener("click", async () => {
    if (deferredPrompt) {
      const promptEvent = deferredPrompt;
      deferredPrompt = null;
      await promptEvent.prompt();
      const { outcome } = await promptEvent.userChoice.catch(() => ({ outcome: "dismissed" }));
      if (outcome === "accepted") {
        trigger.hidden = true;
      }
      return;
    }
    openInstallGuide();
  });
}

function setupNetworkStatus() {
  const banner = $("offline-banner");
  if (!banner) return;
  const sync = () => {
    banner.hidden = navigator.onLine !== false;
  };
  window.addEventListener("online", sync);
  window.addEventListener("offline", sync);
  sync();
}

function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return;
  const isLocal =
    location.hostname === "localhost" ||
    location.hostname === "127.0.0.1" ||
    location.hostname === "[::1]";
  if (location.protocol !== "https:" && !isLocal) return;
  window.addEventListener("load", () => {
    navigator.serviceWorker
      .register("/sw.js", { scope: "/" })
      .then((reg) => {
        reg.addEventListener("updatefound", () => {
          const installing = reg.installing;
          if (!installing) return;
          installing.addEventListener("statechange", () => {
            if (installing.state === "installed" && navigator.serviceWorker.controller) {
              // 新版 App Shell 已就緒；不強制重整以免中斷使用者檢測，下次重開即套用最新版
              console.info("Link Inspector PWA update ready.");
            }
          });
        });
      })
      .catch(() => {});
  });
}

function applySharedInput() {
  const params = new URLSearchParams(window.location.search);
  const shouldFocus = params.get("focus") === "input";
  const parts = [];
  for (const key of ["title", "text", "url"]) {
    const val = (params.get(key) || "").trim();
    if (val && !parts.includes(val)) parts.push(val);
  }
  if (!parts.length && !shouldFocus) return;
  const input = $("input-text");
  if (input && parts.length) {
    input.value = parts.join("\n").slice(0, 6000);
    autoResizeTextarea(input);
  }
  if (input && (shouldFocus || parts.length)) {
    input.focus();
  }
  params.delete("title");
  params.delete("text");
  params.delete("url");
  params.delete("focus");
  const nextQuery = params.toString();
  const nextUrl = `${window.location.pathname}${nextQuery ? `?${nextQuery}` : ""}${window.location.hash}`;
  window.history.replaceState(null, "", nextUrl);
}

function autoResizeTextarea(el) {
  el.style.height = "auto";
  el.style.height = `${Math.min(el.scrollHeight, 220)}px`;
}

function init() {
  hydrateStaticIcons();
  setupIconTriggers();
  customSelects["device-profile"] = setupCustomSelect("device-profile");
  customSelects["llm-provider"] = setupCustomSelect("llm-provider");

  $("preview-tab-main")?.addEventListener("click", () => {
    if (!state.analysis || state.previewMode === "main") return;
    state.previewMode = "main";
    applyPreviewScreenshot(state.analysis.scan);
  });
  $("preview-tab-focus")?.addEventListener("click", () => {
    if (!state.analysis || state.previewMode === "focus") return;
    state.previewMode = "focus";
    applyPreviewScreenshot(state.analysis.scan);
  });

  const input = $("input-text");
  $("scan-form").addEventListener("submit", onSubmit);

  input.addEventListener("input", () => {
    autoResizeTextarea(input);
    if (input.hasAttribute("aria-invalid")) {
      showFieldError(validateInputText(input.value).error || "");
    }
  });

  input.addEventListener("blur", () => {
    if (input.value.trim()) {
      showFieldError(validateInputText(input.value).error || "");
    }
  });

  // IME-safe Enter 送出（Shift+Enter 換行）
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      $("scan-form").requestSubmit();
    }
  });

  $("report-run").addEventListener("click", () => {
    const provider = $("llm-provider").value;
    if (provider !== "none" && state.analysis) {
      runReport(provider, state.requestSeq);
    }
  });

  $("download-json").addEventListener("click", downloadJSON);

  const previewDialog = $("preview-dialog");
  const openPreview = () => {
    if (previewDialog && $("preview-dialog-img").getAttribute("src")) {
      previewDialog.showModal();
    }
  };
  $("preview-zoom-btn")?.addEventListener("click", openPreview);
  $("preview-zoom-link")?.addEventListener("click", openPreview);
  if (previewDialog && !("closedBy" in HTMLDialogElement.prototype)) {
    previewDialog.addEventListener("click", (event) => {
      if (event.target !== previewDialog) return;
      const rect = previewDialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) previewDialog.close();
    });
  }

  setupUnlockControls();
  setupInstallControls();
  setupNetworkStatus();
  registerServiceWorker();
  applySharedInput();
  loadConfig();
}

init();
