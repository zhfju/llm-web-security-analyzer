"""Playwright 獨立無頭瀏覽器深度擷取模組（防詐騙與反釣魚專用版）。

本模組以 Playwright 無狀態、一次性的無頭 Chromium 工作階段（Ephemeral BrowserContext）開啟可疑連結：
- 本機環境保留 Chromium 預設行程沙盒，僅於 Cloud Run／Docker 容器環境改採容器隔離搭配 --no-sandbox。
- 阻擋非唯讀自動請求（僅放行 GET / HEAD / OPTIONS），絕不自動提交表單、不帶入使用者日常瀏覽器的 Cookie 或外掛。
- 以「導航與渲染收斂狀態機」等待延遲跳轉、Meta Refresh 與非同步前端渲染穩定後才擷取，避免截在半路。
- 透過 CDP `page.frames` 與 Open Shadow DOM 遞迴穿透跨來源 `<iframe>` 表單，並嗅探無 `<form>` 的 Telegram／Webhook 外送腳本。
- 支援桌機（1280×800）與行動端（Pixel 7）視角、受 6 道安全閘門保護的兩段式單步誘導展開，以及頁面下方敏感表單雙視窗聚焦截圖。
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from playwright.sync_api import Error as PlaywrightError, Frame, Page, Request, Response, Route, sync_playwright

from analyzer.rules.brands import extract_registrable_domain, is_any_official_domain
from analyzer.rules.helpers import (
    DANGEROUS_DOWNLOAD_EXT_RE,
    HIGH_ABUSE_TLDS,
    TUNNEL_SUFFIXES,
    classify_input_fields,
    is_ip_address,
)
from analyzer.url_guard import is_trusted_local_origin, validate_url, verify_navigation_redirects

SENSITIVE_PARAM_PATTERN = re.compile(
    r"(token|key|secret|password|passwd|pwd|auth|session|sid|code|jwt|ticket)",
    re.IGNORECASE,
)

_INLINE_SECRET_RE = re.compile(
    r"(AIza[0-9A-Za-z_-]{35}|gsk_[0-9A-Za-z]{20,}|AQ\.[0-9A-Za-z_-]{30,}|Bearer\s+[A-Za-z0-9._\-]{20,})"
)

_BOT_WEBHOOK_SECRET_RE = re.compile(
    r"((?:api\.telegram\.org/bot\d{5,14}:)|(?:discord(?:app)?\.com/api/webhooks/\d+/))[A-Za-z0-9_-]{12,}",
    re.IGNORECASE,
)

_TEXT_URL_RE = re.compile(
    r"https?://(?:<REDACTED>|[^\s<>\"'`\u3000\u3001\u3002\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\u300c\u300d\u300e\u300f\u3010\u3011])+",
    re.IGNORECASE,
)

_CORE_RESOURCE_TYPES = {"document", "script", "xhr", "fetch"}

_CAPTCHA_HOST_HINTS = (
    "recaptcha.net",
    "google.com/recaptcha",
    "gstatic.com/recaptcha",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "arkoselabs.com",
    "funcaptcha.com",
    "geetest.com",
)

_BENIGN_FRAME_HOST_HINTS = (
    "googletagmanager.com",
    "doubleclick.net",
    "googlesyndication.com",
    "youtube.com/embed",
    "youtube-nocookie.com/embed",
    "player.vimeo.com",
)

_CAPTCHA_TEXT_RE = re.compile(
    r"(recaptcha|hcaptcha|turnstile|cf-chl|verify you are human|are you a robot|i am not a robot|"
    r"真人驗證|人機驗證|我不是機器人|安全驗證滑塊)",
    re.IGNORECASE,
)

_LOADING_HINT_RE = re.compile(
    r"(跳轉中|正在跳轉|轉址中|導向中|載入中|請稍候|請稍等|環境驗證|安全檢查中|"
    r"redirecting|loading|please wait|checking your browser|just a moment)",
    re.IGNORECASE,
)

_CTA_PROBE_RE = re.compile(
    r"(立即繳費|補繳運費|立即補繳|重新配送|確認地址|更新地址|立即驗證|安全驗證|解除凍結|"
    r"立即領取|領取補助|前往繳納|點擊領取|pay\s*now|verify\s*now|update\s*address)",
    re.IGNORECASE,
)

_CHAT_LINK_HOST_RE = re.compile(r"(?:^|\.)(?:line\.me|lin\.ee|t\.me|telegram\.me|wa\.me|whatsapp\.com|m\.me)$", re.IGNORECASE)


def _is_container_env() -> bool:
    """判斷是否執行於 Cloud Run 或 Docker 容器環境（或明確指定停用 Chromium 內部沙盒）。"""
    return bool(
        os.environ.get("K_SERVICE")
        or os.environ.get("PLAYWRIGHT_NO_SANDBOX") == "1"
        or Path("/.dockerenv").exists()
    )


def _chromium_launch_args() -> list[str]:
    """依執行環境決定 Chromium 啟動參數：本機保留 Chromium 原生沙盒，容器環境才附加相容參數。"""
    if _is_container_env():
        return [
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ]
    return []


def redact_url(url: str | None) -> str | None:
    """遮蔽 URL query string 中的敏感參數值，避免外洩憑證或帶入 Prompt Injection。"""
    if not url:
        return url
    try:
        parts = urlsplit(url)
        if not parts.query:
            return url
        new_query = []
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if SENSITIVE_PARAM_PATTERN.search(k):
                new_query.append((k, "<REDACTED>"))
            else:
                new_query.append((k, v))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_query, safe="<>"), parts.fragment))
    except Exception:
        return url


def redact_set_cookie(raw_cookie: str) -> str:
    """遮蔽 Set-Cookie 中的實際值，僅保留 Cookie 名稱與安全屬性。"""
    parts = raw_cookie.split(";")
    if not parts:
        return raw_cookie
    first = parts[0]
    if "=" in first:
        name, _ = first.split("=", 1)
        parts[0] = f"{name.strip()}=<REDACTED>"
    return ";".join(parts)


def redact_set_cookie_header(raw_header: str) -> str:
    """遮蔽單筆或多筆以換行合併之 Set-Cookie 回應標頭值。"""
    if not raw_header:
        return raw_header
    return "\n".join(redact_set_cookie(line) for line in raw_header.splitlines())


def redact_response_headers(headers: dict[str, str]) -> dict[str, str]:
    """遮蔽回應標頭中可能含敏感憑證的 Set-Cookie 與 Location 參數值。"""
    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        kl = k.lower()
        if kl == "set-cookie":
            cleaned[k] = redact_set_cookie_header(v)
        elif kl == "location":
            cleaned[k] = redact_url(v) or v
        else:
            cleaned[k] = scrub_text_secrets(v)
    return cleaned


def scrub_text_secrets(text: str) -> str:
    if not text:
        return ""
    cleaned = _INLINE_SECRET_RE.sub("<REDACTED>", text)
    return _BOT_WEBHOOK_SECRET_RE.sub(r"\1<REDACTED>", cleaned)


_BARE_SENSITIVE_QUERY_RE = re.compile(
    r"([?&][A-Za-z0-9._-]*(?:token|key|secret|password|passwd|pwd|auth|session|sid|code|jwt|ticket)[A-Za-z0-9._-]*=)"
    r"[^&\s<>\"'`#\u3000\u3001\u3002\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\u300c\u300d\u300e\u300f\u3010\u3011]+",
    re.IGNORECASE,
)


def redact_urls_in_text(text: str) -> str:
    """遮蔽文字內所有網址（含省略協定之裸網址）的敏感查詢參數值，以及內嵌 API 金鑰／Bot Token／Webhook Secret。"""
    if not text:
        return ""
    redacted = _TEXT_URL_RE.sub(lambda m: redact_url(m.group(0)) or m.group(0), text)
    redacted = _BARE_SENSITIVE_QUERY_RE.sub(r"\1<REDACTED>", redacted)
    return scrub_text_secrets(redacted)


def build_redirect_chain(final_response: Response, redact: bool = True) -> list[dict]:
    """回溯 request.redirected_from 建立完整的 HTTP 重新導向鏈。"""
    chain: list[dict] = []
    curr_req = final_response.request
    requests_list = []

    while curr_req is not None:
        requests_list.append(curr_req)
        curr_req = curr_req.redirected_from

    requests_list.reverse()

    for req in requests_list[:-1]:
        resp = req.response()
        loc = resp.all_headers().get("location") if resp else None
        chain.append({
            "url": redact_url(req.url) if redact else req.url,
            "raw_url": req.url,
            "method": req.method,
            "status": resp.status if resp else None,
            "location": redact_url(loc) if redact else loc,
        })

    return chain


_SAMPLE_STABILITY_JS = """() => {
    const bodyText = ((document.body && (document.body.innerText || document.body.textContent)) || "").replace(/\\s+/g, " ").trim();
    const title = (document.title || "").trim();
    const interactive = document.querySelectorAll("input:not([type='hidden']), select, textarea, button, a[href]").length;
    const scriptsCount = document.querySelectorAll("script").length;
    const metaEl = document.querySelector("meta[http-equiv='refresh' i]");
    const metaRefresh = metaEl ? (metaEl.getAttribute("content") || "").trim() : "";
    return {
        readyState: document.readyState || "loading",
        textLen: bodyText.length,
        interactiveCount: interactive,
        scriptsCount,
        metaRefresh,
        sampleText: (title + " " + bodyText.slice(0, 320)).trim(),
    };
}"""


DOM_EXTRACT_JS = """(opts) => {
    const isMain = !(opts && opts.isMain === false);
    const cleanText = (s, maxLen = 200) => {
        if (!s) return "";
        const norm = String(s).replace(/\\s+/g, " ").trim();
        return norm.length > maxLen ? norm.slice(0, maxLen) + "…" : norm;
    };

    const queryAllDeep = (root, selector, maxDepth = 4) => {
        const seen = new Set();
        const out = [];
        const walk = (node, depth) => {
            if (!node || depth > maxDepth) return;
            try {
                for (const el of node.querySelectorAll(selector)) {
                    if (!seen.has(el)) {
                        seen.add(el);
                        out.push(el);
                    }
                }
                for (const host of node.querySelectorAll("*")) {
                    if (host.shadowRoot) walk(host.shadowRoot, depth + 1);
                }
            } catch {}
        };
        walk(root, 0);
        return out;
    };

    const getMetaContent = (...selectors) => {
        for (const sel of selectors) {
            const el = document.querySelector(sel);
            if (el) {
                const val = el.getAttribute("content") || "";
                if (val.trim()) return cleanText(val, 240);
            }
        }
        return "";
    };

    const resolveFieldLabel = (inp) => {
        const parts = [];
        if (inp.labels && inp.labels.length) {
            for (const lbl of inp.labels) {
                const t = cleanText(lbl.innerText || lbl.textContent, 80);
                if (t) parts.push(t);
            }
        }
        if (!parts.length) {
            const parentLabel = inp.closest("label");
            if (parentLabel) {
                const t = cleanText(parentLabel.innerText || parentLabel.textContent, 80);
                if (t) parts.push(t);
            }
        }
        if (!parts.length) {
            const prev = inp.previousElementSibling;
            if (prev && ["LABEL", "SPAN", "DIV", "P", "DT", "TH"].includes(prev.tagName)) {
                const t = cleanText(prev.innerText || prev.textContent, 60);
                if (t && t.length <= 40) parts.push(t);
            } else if (inp.parentElement) {
                const pPrev = inp.parentElement.previousElementSibling;
                if (pPrev && ["LABEL", "SPAN", "DIV", "DT", "TH"].includes(pPrev.tagName)) {
                    const t = cleanText(pPrev.innerText || pPrev.textContent, 60);
                    if (t && t.length <= 40) parts.push(t);
                }
            }
        }
        return parts.join(" / ");
    };

    const headings = queryAllDeep(document, "h1, h2, h3")
        .map(h => cleanText(h.innerText || h.textContent, 140))
        .filter(Boolean)
        .slice(0, isMain ? 15 : 8);

    const rawBodyText = (document.body && (document.body.innerText || document.body.textContent)) || "";
    const visible_text = cleanText(rawBodyText, isMain ? 1800 : 700);

    const inputElements = queryAllDeep(document, "input, select, textarea");
    const input_fields = [];
    let password_inputs_count = 0;
    const sensitiveInputHintRe = /(card|cc-|cvv|cvc|csc|password|passwd|pwd|otp|sms|national|id[-_ ]?number|卡號|安全碼|密碼|身分證|身份證|驗證碼)/i;
    const vh = window.innerHeight || 800;
    const vw = window.innerWidth || 1280;
    let offscreen_hotspot_y = null;

    for (const el of inputElements) {
        const tag = el.tagName.toLowerCase();
        const type = (el.getAttribute("type") || (tag === "input" ? "text" : tag)).toLowerCase();
        if (["hidden", "submit", "button", "reset", "image"].includes(type)) continue;
        if (type === "password") password_inputs_count += 1;

        const fieldLabel = resolveFieldLabel(el);
        const fieldName = cleanText(el.getAttribute("name") || "", 60);
        const fieldId = cleanText(el.getAttribute("id") || "", 60);
        const fieldPlaceholder = cleanText(el.getAttribute("placeholder") || "", 100);
        const fieldAuto = cleanText(el.getAttribute("autocomplete") || "", 60);
        const fieldAria = cleanText(el.getAttribute("aria-label") || "", 80);

        if (isMain && offscreen_hotspot_y === null) {
            const combinedMeta = `${type} ${fieldName} ${fieldId} ${fieldPlaceholder} ${fieldAuto} ${fieldAria} ${fieldLabel}`;
            if (type === "password" || sensitiveInputHintRe.test(combinedMeta)) {
                try {
                    const rect = el.getBoundingClientRect();
                    if (rect.width > 0 && rect.height > 0 && rect.top >= vh - 80) {
                        offscreen_hotspot_y = Math.round(rect.top + window.scrollY);
                    }
                } catch {}
            }
        }

        if (input_fields.length < (isMain ? 30 : 15)) {
            input_fields.push({
                tag,
                type,
                name: fieldName,
                id: fieldId,
                placeholder: fieldPlaceholder,
                autocomplete: fieldAuto,
                aria_label: fieldAria,
                label: fieldLabel,
                maxlength: el.getAttribute("maxlength") || null,
                inputmode: cleanText(el.getAttribute("inputmode") || "", 30),
            });
        }
    }

    const forms = queryAllDeep(document, "form").slice(0, isMain ? 15 : 8).map((f, idx) => ({
        index: idx,
        action: f.action || window.location.href,
        raw_action: f.getAttribute("action") || "",
        method: (f.getAttribute("method") || "GET").toUpperCase(),
        has_password: f.querySelector("input[type='password']") !== null,
    }));

    for (const btn of queryAllDeep(document, "button[formaction], input[formaction]")) {
        if (forms.length >= (isMain ? 20 : 10)) break;
        const rawFa = btn.getAttribute("formaction") || "";
        let resolvedFa = rawFa;
        try {
            resolvedFa = new URL(rawFa, window.location.href).href;
        } catch {}
        forms.push({
            index: forms.length,
            action: resolvedFa || window.location.href,
            raw_action: rawFa,
            method: (btn.getAttribute("formmethod") || "POST").toUpperCase(),
            has_password: password_inputs_count > 0,
            via_formaction: true,
        });
    }

    const buttons_text = queryAllDeep(
        document,
        "button, input[type='submit'], input[type='button'], a[role='button'], .btn, [class*='button']"
    )
        .map(b => cleanText(b.value || b.innerText || b.textContent || b.getAttribute("aria-label") || "", 60))
        .filter(Boolean)
        .filter((v, i, arr) => arr.indexOf(v) === i)
        .slice(0, isMain ? 16 : 10);

    const CHAT_PATTERNS = [
        ["LINE", /(?:^|\\.)line\\.me\\b|(?:^|\\.)lin\\.ee\\b|^line:\\/\\//i],
        ["Telegram", /(?:^|\\.)t\\.me\\b|(?:^|\\.)telegram\\.(?:me|org)\\b|^tg:\\/\\//i],
        ["WhatsApp", /(?:^|\\.)wa\\.me\\b|(?:^|\\.)whatsapp\\.com\\b|^whatsapp:\\/\\//i],
        ["Messenger", /(?:^|\\.)m\\.me\\b|(?:^|\\.)messenger\\.com\\b/i],
    ];

    const DOWNLOAD_EXT_RE = /\\.(apk|exe|msi|bat|cmd|scr|vbs|dmg|pkg|mobileconfig|ipa|zip|rar)(?:$|[?#])/i;
    const allAnchors = queryAllDeep(document, "a[href]");
    const social_links = [];
    const external_links = [];
    const download_links = [];
    const pageOrigin = window.location.origin;

    for (const a of allAnchors) {
        const rawHref = (a.getAttribute("href") || "").trim();
        const resolvedHref = a.href || rawHref;
        const text = cleanText(a.innerText || a.textContent || a.getAttribute("aria-label") || "", 80);

        const isDl = a.hasAttribute("download") || DOWNLOAD_EXT_RE.test(resolvedHref) || DOWNLOAD_EXT_RE.test(rawHref);
        if (isDl && download_links.length < (isMain ? 10 : 6)) {
            download_links.push({
                href: resolvedHref,
                text,
                filename: cleanText(a.getAttribute("download") || "", 80),
            });
        }

        let matchedPlatform = null;
        for (const [platform, regex] of CHAT_PATTERNS) {
            let hostToTest = resolvedHref;
            try {
                const u = new URL(resolvedHref, window.location.href);
                hostToTest = u.hostname || resolvedHref;
            } catch {}
            if (regex.test(hostToTest) || regex.test(rawHref)) {
                matchedPlatform = platform;
                break;
            }
        }
        if (matchedPlatform && social_links.length < (isMain ? 12 : 6)) {
            social_links.push({
                platform: matchedPlatform,
                href: resolvedHref,
                text: text || matchedPlatform,
            });
        }

        if (isMain && offscreen_hotspot_y === null && (isDl || matchedPlatform)) {
            try {
                const rect = a.getBoundingClientRect();
                if (rect.width > 0 && rect.height > 0 && rect.top >= vh - 80) {
                    offscreen_hotspot_y = Math.round(rect.top + window.scrollY);
                }
            } catch {}
        }

        if (isMain) {
            try {
                const u = new URL(resolvedHref, window.location.href);
                if ((u.protocol === "http:" || u.protocol === "https:") && u.origin !== pageOrigin) {
                    if (external_links.length < 15) {
                        external_links.push({
                            href: u.href,
                            hostname: u.hostname,
                            text,
                        });
                    }
                }
            } catch {}
        }
    }

    // 被動嗅探 inline <script> 與事件屬性中的 Telegram Bot / Discord Webhook / 可疑外部 POST 端點
    const suspicious_endpoints = [];
    const seenEndpoints = new Set();
    const pushEndpoint = (kind, endpoint) => {
        const cleanEp = String(endpoint || "").trim().slice(0, 260);
        if (!cleanEp || seenEndpoints.has(kind + "|" + cleanEp) || suspicious_endpoints.length >= 12) return;
        seenEndpoints.add(kind + "|" + cleanEp);
        suspicious_endpoints.push({ kind, endpoint: cleanEp });
    };

    let scriptBudget = 0;
    const scriptTexts = [];
    for (const sc of document.querySelectorAll("script:not([src])")) {
        const txt = sc.textContent || "";
        if (!txt.trim()) continue;
        if (scriptBudget + txt.length > 120000) {
            scriptTexts.push(txt.slice(0, Math.max(0, 120000 - scriptBudget)));
            break;
        }
        scriptTexts.push(txt);
        scriptBudget += txt.length;
        if (scriptTexts.length >= 20) break;
    }
    for (const el of document.querySelectorAll("[onclick], [onsubmit]")) {
        scriptTexts.push((el.getAttribute("onclick") || "") + " " + (el.getAttribute("onsubmit") || ""));
    }
    const joinedScripts = scriptTexts.join("\\n");
    if (joinedScripts) {
        const tgRe = /https?:\\/\\/api\\.telegram\\.org\\/bot\\d{5,14}:[A-Za-z0-9_-]{12,}[^\\s"'`<>)]*/gi;
        for (const m of joinedScripts.matchAll(tgRe)) pushEndpoint("telegram_bot", m[0]);

        const dcRe = /https?:\\/\\/(?:discord|discordapp)\\.com\\/api\\/webhooks\\/\\d+\\/[A-Za-z0-9_-]{12,}[^\\s"'`<>)]*/gi;
        for (const m of joinedScripts.matchAll(dcRe)) pushEndpoint("discord_webhook", m[0]);

        const fetchRe = /(?:fetch|axios\\.(?:post|put)|\\$\\.post)\\s*\\(\\s*['"](https?:\\/\\/[^'"\\s]+)['"]([\\s\\S]{0,180})/gi;
        for (const m of joinedScripts.matchAll(fetchRe)) {
            const fullCall = m[0] || "";
            const tail = m[2] || "";
            if (/\\.(?:post|put)\\s*\\(/i.test(fullCall) || /\\b(?:POST|PUT)\\b|\\bbody\\s*:/i.test(tail)) {
                pushEndpoint("script_post_endpoint", m[1]);
            }
        }
        const xhrRe = /\\.open\\s*\\(\\s*['"](?:POST|PUT)['"]\\s*,\\s*['"](https?:\\/\\/[^'"\\s]+)['"]/gi;
        for (const m of joinedScripts.matchAll(xhrRe)) pushEndpoint("script_post_endpoint", m[1]);
    }

    const images_alt = queryAllDeep(document, "img[alt], img[title], svg[aria-label]")
        .map(el => cleanText(el.getAttribute("alt") || el.getAttribute("title") || el.getAttribute("aria-label") || "", 80))
        .filter(Boolean)
        .filter((v, i, arr) => arr.indexOf(v) === i)
        .slice(0, 15);

    const metaRefreshEl = document.querySelector("meta[http-equiv='refresh' i]");
    const meta_refresh = metaRefreshEl ? cleanText(metaRefreshEl.getAttribute("content") || "", 200) : "";

    const iconEl = document.querySelector("link[rel*='icon' i][href]");
    const favicon_url = iconEl ? iconEl.href : "";

    let visual_metrics = null;
    let offscreen_iframe_y = null;
    if (isMain) {
        let mediaArea = 0;
        const viewportArea = Math.max(1, vw * vh);
        for (const media of queryAllDeep(document, "img, canvas, svg")) {
            try {
                const r = media.getBoundingClientRect();
                if (r.width < 40 || r.height < 40) continue;
                const ix = Math.max(0, Math.min(r.right, vw) - Math.max(r.left, 0));
                const iy = Math.max(0, Math.min(r.bottom, vh) - Math.max(r.top, 0));
                mediaArea += ix * iy;
            } catch {}
        }
        const mediaCoverage = Math.min(1, Number((mediaArea / viewportArea).toFixed(2)));
        const scrollHeight = Math.max(vh, (document.documentElement && document.documentElement.scrollHeight) || vh);
        visual_metrics = {
            viewport_width: vw,
            viewport_height: vh,
            scroll_height: scrollHeight,
            above_fold_media_ratio: mediaCoverage,
            visible_text_chars: rawBodyText.replace(/\\s+/g, "").length,
            image_heavy_low_text: rawBodyText.replace(/\\s+/g, "").length < 40 && mediaCoverage >= 0.45,
        };

        for (const ifr of document.querySelectorAll("iframe")) {
            try {
                const r = ifr.getBoundingClientRect();
                if (r.width >= 100 && r.height >= 60 && r.top >= vh - 80) {
                    offscreen_iframe_y = Math.round(r.top + window.scrollY);
                    break;
                }
            } catch {}
        }
    }

    return {
        title: cleanText(document.title || "", 200),
        og_title: getMetaContent("meta[property='og:title' i]", "meta[name='twitter:title' i]"),
        og_site_name: getMetaContent("meta[property='og:site_name' i]", "meta[name='application-name' i]"),
        meta_description: getMetaContent("meta[name='description' i]", "meta[property='og:description' i]"),
        meta_refresh,
        favicon_url,
        headings,
        visible_text,
        input_fields,
        buttons_text,
        social_links,
        external_links,
        download_links,
        suspicious_endpoints,
        images_alt,
        forms,
        visual_metrics,
        offscreen_hotspot_y,
        offscreen_iframe_y,
        forms_count: forms.length,
        inputs_count: input_fields.length,
        password_inputs_count,
        scripts_count: document.querySelectorAll("script").length,
        iframes_count: document.querySelectorAll("iframe").length,
        links_count: allAnchors.length,
    };
}"""


def _parse_meta_refresh(content: str) -> tuple[float | None, str | None]:
    raw = (content or "").strip()
    if not raw:
        return None, None
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(?:;\s*url\s*=\s*(.+))?$", raw, re.IGNORECASE)
    if not m:
        return None, None
    delay = float(m.group(1))
    target = (m.group(2) or "").strip().strip("'\"") or None
    return delay, target


def _filter_suspicious_endpoints(endpoints: list[dict], main_host: str) -> list[dict]:
    """過濾並遮罩腳本偵測到的外送端點，僅保留明確之 Bot/Webhook 或跨網域可疑收集位址。"""
    main_reg = extract_registrable_domain(main_host)
    cleaned: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in endpoints or []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip()
        raw_ep = str(item.get("endpoint") or "").strip()
        if not raw_ep:
            continue
        safe_ep = scrub_text_secrets(redact_url(raw_ep) or raw_ep)
        try:
            ep_host = (urlsplit(raw_ep).hostname or "").strip().lower()
        except ValueError:
            ep_host = ""
        ep_reg = extract_registrable_domain(ep_host)

        if kind in ("telegram_bot", "discord_webhook"):
            key = (kind, safe_ep)
            if key not in seen:
                seen.add(key)
                cleaned.append({"kind": kind, "endpoint": safe_ep, "hostname": ep_host})
            continue

        if kind == "script_post_endpoint" and ep_host:
            if ep_reg == main_reg or is_any_official_domain(ep_host):
                continue
            key = (kind, safe_ep)
            if key not in seen:
                seen.add(key)
                cleaned.append({"kind": kind, "endpoint": safe_ep, "hostname": ep_host})
    return cleaned[:10]


def _extract_merged_dom(page: Page, main_url: str) -> tuple[dict, bool]:
    """萃取主頁面並透過 CDP `page.frames` 合併所有同源／跨來源子框架之表單、欄位與外送腳本。"""
    main_dom = page.main_frame.evaluate(DOM_EXTRACT_JS, {"isMain": True})
    if main_dom.get("visible_text"):
        main_dom["visible_text"] = scrub_text_secrets(main_dom["visible_text"])

    main_host = (urlsplit(main_url).hostname or "").strip().lower()
    main_reg = extract_registrable_domain(main_host)
    main_dom["suspicious_endpoints"] = _filter_suspicious_endpoints(
        main_dom.get("suspicious_endpoints") or [], main_host
    )

    iframe_sources: list[dict] = []
    has_captcha_hint = bool(_CAPTCHA_TEXT_RE.search(f"{main_dom.get('title', '')} {main_dom.get('visible_text', '')}"))
    iframe_sensitive_found = False

    seen_social = {(s.get("platform"), s.get("href")) for s in (main_dom.get("social_links") or [])}
    seen_dl = {d.get("href") for d in (main_dom.get("download_links") or [])}
    seen_ep = {(e.get("kind"), e.get("endpoint")) for e in (main_dom.get("suspicious_endpoints") or [])}

    for frame in page.frames[1:8]:
        try:
            if frame.is_detached():
                continue
            f_url = (frame.url or "").strip()
        except PlaywrightError:
            continue

        if not f_url or f_url == "about:blank" or f_url.startswith(("javascript:", "data:")):
            continue

        f_lower = f_url.lower()
        if any(h in f_lower for h in _CAPTCHA_HOST_HINTS):
            has_captcha_hint = True
            continue
        if any(h in f_lower for h in _BENIGN_FRAME_HOST_HINTS):
            continue

        try:
            f_dom = frame.evaluate(DOM_EXTRACT_JS, {"isMain": False})
        except PlaywrightError:
            continue

        f_host = "" if f_url == "about:srcdoc" else (urlsplit(f_url).hostname or "").strip().lower()
        f_reg = extract_registrable_domain(f_host)
        cross_origin = bool(f_host and f_reg and main_reg and f_reg != main_reg)
        redacted_f_url = f_url if f_url == "about:srcdoc" else (redact_url(f_url) or f_url)

        f_text = scrub_text_secrets(f_dom.get("visible_text") or "")
        if _CAPTCHA_TEXT_RE.search(f_text):
            has_captcha_hint = True

        f_inputs = f_dom.get("input_fields") or []
        f_forms = f_dom.get("forms") or []
        f_eps = _filter_suspicious_endpoints(f_dom.get("suspicious_endpoints") or [], f_host or main_host)

        for fld in f_inputs:
            fld["frame_url"] = redacted_f_url
            fld["cross_origin"] = cross_origin
            if len(main_dom["input_fields"]) < 35:
                main_dom["input_fields"].append(fld)

        for fm in f_forms:
            fm["frame_url"] = redacted_f_url
            fm["cross_origin"] = cross_origin
            if len(main_dom["forms"]) < 20:
                main_dom["forms"].append(fm)

        for sl in f_dom.get("social_links") or []:
            key = (sl.get("platform"), sl.get("href"))
            if key not in seen_social and len(main_dom["social_links"]) < 14:
                seen_social.add(key)
                main_dom["social_links"].append(sl)

        for dl in f_dom.get("download_links") or []:
            if dl.get("href") not in seen_dl and len(main_dom["download_links"]) < 12:
                seen_dl.add(dl.get("href"))
                main_dom["download_links"].append(dl)

        for ep in f_eps:
            key = (ep.get("kind"), ep.get("endpoint"))
            if key not in seen_ep and len(main_dom["suspicious_endpoints"]) < 12:
                seen_ep.add(key)
                main_dom["suspicious_endpoints"].append(ep)

        for btn in f_dom.get("buttons_text") or []:
            if btn and btn not in main_dom["buttons_text"] and len(main_dom["buttons_text"]) < 20:
                main_dom["buttons_text"].append(btn)

        if f_text and len(main_dom.get("visible_text") or "") < 1600:
            joined = f"{main_dom.get('visible_text') or ''} [iframe] {f_text}".strip()
            main_dom["visible_text"] = joined[:1800]

        f_classified = classify_input_fields({"input_fields": f_inputs})
        if f_classified["payment_fields"] or f_classified["credential_fields"]:
            iframe_sensitive_found = True

        main_dom["password_inputs_count"] = int(main_dom.get("password_inputs_count") or 0) + int(
            f_dom.get("password_inputs_count") or 0
        )
        main_dom["inputs_count"] = len(main_dom["input_fields"])
        main_dom["forms_count"] = len(main_dom["forms"])

        if f_inputs or f_forms or f_eps or f_text:
            iframe_sources.append({
                "url": redacted_f_url,
                "hostname": f_host or main_host,
                "cross_origin": cross_origin,
                "inputs_count": len(f_inputs),
                "forms_count": len(f_forms),
            })

    if not main_dom.get("offscreen_hotspot_y") and iframe_sensitive_found and main_dom.get("offscreen_iframe_y"):
        main_dom["offscreen_hotspot_y"] = main_dom["offscreen_iframe_y"]
    main_dom.pop("offscreen_iframe_y", None)
    main_dom["iframe_sources"] = iframe_sources
    return main_dom, has_captcha_hint


def _stabilize_page(
    page: Page,
    raw_chain: list[dict],
    initial_url: str,
    allow_local: bool,
    allowed_local_origins: set[str] | None,
    inflight_core_ids: set[int],
    max_settle_ms: int = 5500,
) -> tuple[dict, str | None]:
    """導航與渲染收斂狀態機：處理 Meta Refresh、延遲 JS 跳轉與 SPA 非同步 DOM 載入。"""
    t0 = time.monotonic()
    last_url = page.url or initial_url
    visited_urls: set[str] = {initial_url, last_url}
    prev_sig: tuple | None = None
    stable_ticks = 0
    meta_followed = 0
    client_redirects = 0
    settle_reason = "converged"
    steps_run = 0

    def _record_url_change(new_url: str, method: str = "CLIENT_REDIRECT") -> str | None:
        nonlocal last_url, prev_sig, stable_ticks, client_redirects
        if not new_url or new_url == last_url:
            return None
        ok, err_reason = validate_url(
            new_url,
            allow_local=allow_local,
            allowed_local_origins=allowed_local_origins,
        )
        if not ok:
            return f"RedirectSSRFBlocked: 重新導向目標被安全防護阻擋 ({redact_url(new_url)})：{err_reason}"
        raw_chain.append({
            "url": redact_url(last_url),
            "raw_url": last_url,
            "method": method,
            "status": None,
            "location": redact_url(new_url),
        })
        last_url = new_url
        visited_urls.add(new_url)
        prev_sig = None
        stable_ticks = 0
        client_redirects += 1
        return None

    while (time.monotonic() - t0) * 1000 < max_settle_ms:
        steps_run += 1
        curr_url = page.url or last_url
        if curr_url != last_url:
            ssrf_err = _record_url_change(curr_url)
            if ssrf_err:
                return {}, ssrf_err

        try:
            sample = page.evaluate(_SAMPLE_STABILITY_JS)
        except PlaywrightError:
            try:
                page.wait_for_load_state("domcontentloaded", timeout=2000)
            except PlaywrightError:
                pass
            curr_url = page.url or last_url
            if curr_url != last_url:
                ssrf_err = _record_url_change(curr_url)
                if ssrf_err:
                    return {}, ssrf_err
            stable_ticks = 0
            prev_sig = None
            page.wait_for_timeout(250)
            continue

        meta_raw = str(sample.get("metaRefresh") or "")
        if meta_raw and meta_followed < 3:
            delay, target = _parse_meta_refresh(meta_raw)
            if target:
                next_meta_url = urljoin(curr_url, target)
                ok_m, err_m = validate_url(
                    next_meta_url,
                    allow_local=allow_local,
                    allowed_local_origins=allowed_local_origins,
                )
                if not ok_m:
                    return {}, f"RedirectSSRFBlocked: Meta Refresh 跳轉目標遭阻擋 ({redact_url(next_meta_url)})：{err_m}"
                if next_meta_url != curr_url and next_meta_url not in visited_urls:
                    if delay is not None and delay <= 3.2:
                        wait_ms = min(int((delay + 0.45) * 1000), 3600)
                        page.wait_for_timeout(wait_ms)
                    after_wait_url = page.url or curr_url
                    if after_wait_url != curr_url:
                        ssrf_err = _record_url_change(after_wait_url, method="META_REFRESH")
                        if ssrf_err:
                            return {}, ssrf_err
                        meta_followed += 1
                        continue
                    # 若宣告長秒數延遲或尚未自動跳轉，於 SSRF 檢核通過後主動被動導航追蹤
                    ssrf_err = _record_url_change(next_meta_url, method="META_REFRESH")
                    if ssrf_err:
                        return {}, ssrf_err
                    page.goto(next_meta_url, wait_until="domcontentloaded", timeout=8000)
                    try:
                        page.wait_for_load_state("load", timeout=2500)
                    except PlaywrightError:
                        pass
                    last_url = page.url or next_meta_url
                    visited_urls.add(last_url)
                    meta_followed += 1
                    continue

        ready_state = str(sample.get("readyState") or "loading")
        text_len = int(sample.get("textLen") or 0)
        interactive_count = int(sample.get("interactiveCount") or 0)
        scripts_count = int(sample.get("scriptsCount") or 0)
        sample_text = str(sample.get("sampleText") or "")

        sig = (page.url, ready_state, text_len, interactive_count)
        looks_transitional = bool(
            _LOADING_HINT_RE.search(sample_text)
            or (scripts_count > 0 and text_len < 350 and interactive_count <= 3)
        )

        if looks_transitional:
            required_ticks = 7
        elif len(inflight_core_ids) > 0:
            required_ticks = 4
        else:
            required_ticks = 2

        if sig == prev_sig and ready_state == "complete":
            stable_ticks += 1
        else:
            stable_ticks = 1
            prev_sig = sig

        if stable_ticks >= required_ticks:
            settle_reason = "converged_transitional" if looks_transitional else "converged"
            break

        page.wait_for_timeout(300)
    else:
        settle_reason = "budget_reached"

    return {
        "settle_ms": int((time.monotonic() - t0) * 1000),
        "settle_reason": settle_reason,
        "client_redirects_observed": client_redirects,
        "meta_refresh_followed": meta_followed,
        "samples": steps_run,
    }, None


def _maybe_probe_step2_cta(
    page: Page,
    dom_summary: dict,
    has_captcha_hint: bool,
    status_code: int | None,
    has_download: bool,
    allow_local: bool,
    allowed_local_origins: set[str] | None,
    raw_chain: list[dict],
    inflight_core_ids: set[int],
    timeout_ms: int,
) -> tuple[dict, int | None, dict]:
    """受 6 道安全閘門保護的兩段式誘導單步展開（僅針對 0 敏感欄位且含明確催繳／領取 CTA 的可疑頁面）。"""
    step1_url = page.url
    main_host = (urlsplit(step1_url).hostname or "").strip().lower()
    probe_meta: dict = {"attempted": False, "reason": "skipped"}

    # 閘門 1 & 2：僅針對非官方網域、HTTP 200 且未觸發下載的頁面
    if status_code != 200 or has_download or is_any_official_domain(main_host):
        return dom_summary, status_code, probe_meta

    # 閘門 3：嚴禁觸碰任何含 CAPTCHA / WAF 真人驗證字樣頁面
    if has_captcha_hint:
        probe_meta["reason"] = "captcha_or_waf_present"
        return dom_summary, status_code, probe_meta

    # 閘門 4：首頁必須尚無任何付款或帳密／OTP 欄位
    classified = classify_input_fields(dom_summary)
    if classified["payment_fields"] or classified["credential_fields"] or int(dom_summary.get("password_inputs_count") or 0) > 0:
        probe_meta["reason"] = "sensitive_fields_already_present"
        return dom_summary, status_code, probe_meta

    # 閘門 5：尋找可見且文字命中明確詐騙誘導動作的按鈕或連結（不含危險下載或社交軟體導流）
    try:
        candidate = page.evaluate(
            """(ctaSource) => {
                const ctaRe = new RegExp(ctaSource, "i");
                const dlRe = /\\.(apk|exe|msi|bat|cmd|scr|vbs|dmg|pkg|mobileconfig|ipa|zip|rar)(?:$|[?#])/i;
                const chatRe = /(?:^|\\.)(line\\.me|lin\\.ee|t\\.me|telegram\\.me|wa\\.me|whatsapp\\.com|m\\.me)$/i;
                const els = Array.from(document.querySelectorAll("a[href], button, [role='button']"));
                for (let idx = 0; idx < els.length; idx++) {
                    const el = els[idx];
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) continue;
                    const text = (el.innerText || el.textContent || el.value || el.getAttribute("aria-label") || "").replace(/\\s+/g, " ").trim();
                    if (!text || text.length > 45 || !ctaRe.test(text)) continue;
                    const tag = el.tagName.toLowerCase();
                    if (tag === "a") {
                        const rawHref = (el.getAttribute("href") || "").trim();
                        const href = el.href || rawHref;
                        if (el.hasAttribute("download") || dlRe.test(href) || dlRe.test(rawHref)) continue;
                        try {
                            const u = new URL(href, window.location.href);
                            if (chatRe.test(u.hostname)) continue;
                        } catch {}
                        if (rawHref && rawHref !== "#" && !/^javascript:/i.test(rawHref)) {
                            return { kind: "link", href, text };
                        }
                    }
                    el.setAttribute("data-li-cta-target", "1");
                    return { kind: "click", text };
                }
                return null;
            }""",
            _CTA_PROBE_RE.pattern,
        )
    except PlaywrightError:
        return dom_summary, status_code, probe_meta

    if not candidate:
        return dom_summary, status_code, probe_meta

    nav_status = status_code
    if candidate.get("kind") == "link":
        next_url = urljoin(step1_url, str(candidate.get("href") or ""))
        ok_next, _ = validate_url(next_url, allow_local=allow_local, allowed_local_origins=allowed_local_origins)
        if not ok_next or next_url == step1_url:
            probe_meta["reason"] = "ssrf_or_same_url"
            return dom_summary, status_code, probe_meta
        resp2 = page.goto(next_url, wait_until="domcontentloaded", timeout=min(timeout_ms, 9000))
        if resp2 is not None:
            nav_status = resp2.status
        try:
            page.wait_for_load_state("load", timeout=2500)
        except PlaywrightError:
            pass
    else:
        try:
            page.locator("[data-li-cta-target='1']").first.click(timeout=2500)
        except PlaywrightError:
            return dom_summary, status_code, probe_meta

    _, ssrf_err = _stabilize_page(
        page,
        raw_chain=raw_chain,
        initial_url=step1_url,
        allow_local=allow_local,
        allowed_local_origins=allowed_local_origins,
        inflight_core_ids=inflight_core_ids,
        max_settle_ms=2500,
    )
    if ssrf_err:
        raise ValueError(ssrf_err)

    step2_url = page.url or step1_url
    if step2_url != step1_url and not any(h.get("raw_url") == step1_url and h.get("location") == redact_url(step2_url) for h in raw_chain):
        raw_chain.append({
            "url": redact_url(step1_url),
            "raw_url": step1_url,
            "method": "CTA_STEP2",
            "status": nav_status,
            "location": redact_url(step2_url),
        })

    step2_dom, _ = _extract_merged_dom(page, step2_url)
    # 保留第一頁的標題與話術前後文，以免進入第二頁純刷卡表單後遺失品牌冒充／催繳證據
    step1_title = str(dom_summary.get("title") or "").strip()
    if step1_title and step1_title != step2_dom.get("title") and step1_title not in (step2_dom.get("headings") or []):
        step2_dom["headings"] = [step1_title] + list(step2_dom.get("headings") or [])[:14]

    step1_vis = str(dom_summary.get("visible_text") or "").strip()
    step2_vis = str(step2_dom.get("visible_text") or "").strip()
    if step1_vis and step1_vis != step2_vis:
        merged_vis = f"[首頁話術] {step1_vis[:700]} [點擊展開頁] {step2_vis}".strip()
        step2_dom["visible_text"] = merged_vis[:1800]

    for sl in dom_summary.get("social_links") or []:
        if sl not in step2_dom["social_links"] and len(step2_dom["social_links"]) < 14:
            step2_dom["social_links"].append(sl)
    for dl in dom_summary.get("download_links") or []:
        if dl not in step2_dom["download_links"] and len(step2_dom["download_links"]) < 12:
            step2_dom["download_links"].append(dl)

    probe_meta = {
        "attempted": True,
        "reason": "expanded",
        "cta_text": candidate.get("text"),
        "step2_url": redact_url(step2_url),
    }
    return step2_dom, nav_status, probe_meta


def scan_url(
    target_url: str,
    timeout_ms: int = 20000,
    allow_local: bool = False,
    allowed_local_origins: set[str] | None = None,
    capture_screenshot: bool = True,
    device_profile: str = "desktop",
    enable_cta_probe: bool = True,
) -> dict:
    """在獨立無狀態無頭瀏覽器載入目標網址，收斂等待後跨框架擷取頁面特徵，並拍攝上方畫面／焦點雙截圖。"""
    if not target_url.startswith(("http://", "https://")) and "://" not in target_url:
        target_url = "https://" + target_url

    prof = (device_profile or "desktop").strip().lower()
    if prof not in ("desktop", "mobile"):
        prof = "desktop"

    result: dict = {
        "input_url": redact_url(target_url),
        "raw_input_url": target_url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_profile": prof,
        "final_url": None,
        "raw_final_url": None,
        "status_code": None,
        "content_type": None,
        "tls_valid": True,
        "redirect_chain": [],
        "response_headers": {},
        "blocked_requests": [],
        "download_triggered": None,
        "dom_summary": {},
        "render_diagnostics": {},
        "screenshot_b64": None,
        "screenshot_mime": None,
        "focus_screenshot_b64": None,
        "focus_screenshot_mime": None,
        "focus_screenshot_caption": None,
        "simulated_intel": None,
        "error": None,
    }

    mobile_ua: str | None = None
    if prof == "mobile":
        mobile_ua = (
            "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
        )

    allowed, reason, tls_valid = verify_navigation_redirects(
        target_url,
        allow_local=allow_local,
        allowed_local_origins=allowed_local_origins,
        user_agent=mobile_ua,
    )
    result["tls_valid"] = tls_valid
    if not allowed:
        result["error"] = f"URLValidationError: {reason}"
        return result

    blocked_requests: list[dict] = []

    def handle_route(route: Route) -> None:
        req = route.request
        # 嚴格被動原則：禁止網頁自動發出 POST / PUT / DELETE 等非唯讀請求
        if req.method.upper() not in ("GET", "HEAD", "OPTIONS"):
            blocked_requests.append({
                "url": redact_url(req.url),
                "method": req.method.upper(),
                "resource_type": req.resource_type,
                "reason": f"被動無頭瀏覽器已攔截自動發出的 {req.method} 請求",
            })
            route.abort("accessdenied")
            return

        if is_trusted_local_origin(target_url, allow_local, allowed_local_origins) and not req.is_navigation_request():
            host = (urlsplit(req.url).hostname or "").lower()
            if host.endswith((".example.org", ".example.test")):
                route.fulfill(status=200, content_type="application/javascript", body="// test stub")
                return

        ok, err_reason = validate_url(
            req.url,
            allow_local=allow_local,
            allowed_local_origins=allowed_local_origins,
        )
        if not ok:
            blocked_requests.append({
                "url": redact_url(req.url),
                "method": req.method.upper(),
                "resource_type": req.resource_type,
                "reason": err_reason,
            })
            route.abort("accessdenied")
            return
        route.continue_()

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=_chromium_launch_args(),
        )
        if prof == "mobile":
            dev_cfg = dict(p.devices.get("Pixel 7") or {})
            dev_cfg.pop("default_browser_type", None)
            if not dev_cfg:
                dev_cfg = {
                    "viewport": {"width": 412, "height": 839},
                    "user_agent": mobile_ua,
                    "device_scale_factor": 2.625,
                    "is_mobile": True,
                    "has_touch": True,
                }
            context = browser.new_context(
                **dev_cfg,
                locale="zh-TW",
                ignore_https_errors=True,
                accept_downloads=True,
                service_workers="block",
            )
        else:
            context = browser.new_context(
                viewport={"width": 1280, "height": 800},
                locale="zh-TW",
                ignore_https_errors=True,
                accept_downloads=True,
                service_workers="block",
            )
        context.route("**/*", handle_route)
        page = context.new_page()

        download_events: list[dict] = []
        inflight_core_ids: set[int] = set()

        def on_req(req: Request) -> None:
            if req.resource_type in _CORE_RESOURCE_TYPES:
                inflight_core_ids.add(id(req))

        def on_req_done(req: Request) -> None:
            inflight_core_ids.discard(id(req))

        def on_download(dl) -> None:
            download_events.append({
                "url": redact_url(dl.url),
                "raw_url": dl.url,
                "filename": dl.suggested_filename or "",
            })
            try:
                dl.cancel()
            except Exception:
                pass

        page.on("request", on_req)
        page.on("requestfinished", on_req_done)
        page.on("requestfailed", on_req_done)
        page.on("download", on_download)

        try:
            response = None
            try:
                response = page.goto(
                    target_url,
                    wait_until="domcontentloaded",
                    timeout=timeout_ms,
                )
                try:
                    page.wait_for_load_state("load", timeout=4000)
                except PlaywrightError:
                    pass
            except PlaywrightError as goto_err:
                if "Download is starting" in str(goto_err) or download_events:
                    fallback_url = page.url if page.url and page.url != "about:blank" else target_url
                    dl_info = dict(download_events[0]) if download_events else {
                        "url": redact_url(fallback_url),
                        "raw_url": fallback_url,
                        "filename": (urlsplit(fallback_url).path.rsplit("/", 1)[-1] or "file"),
                    }
                    dl_raw_url = str(dl_info.pop("raw_url", "") or fallback_url)
                    if dl_raw_url != target_url:
                        result["redirect_chain"] = [{
                            "url": redact_url(target_url),
                            "method": "GET",
                            "status": 302,
                            "location": redact_url(dl_raw_url),
                        }]
                    result["download_triggered"] = dl_info
                    result["final_url"] = redact_url(dl_raw_url)
                    result["raw_final_url"] = dl_raw_url
                    result["status_code"] = 200
                    result["content_type"] = "application/octet-stream"
                    result["blocked_requests"] = blocked_requests
                    return result
                raise

            if response is None:
                result["error"] = "無法取得網頁回應（目標伺服器未回應）。"
                result["blocked_requests"] = blocked_requests
                return result

            raw_chain = build_redirect_chain(response, redact=True)
            if response.url and page.url and page.url != response.url:
                raw_chain.append({
                    "url": redact_url(response.url),
                    "raw_url": response.url,
                    "method": "CLIENT_REDIRECT",
                    "status": response.status,
                    "location": redact_url(page.url),
                })

            # 階段一：渲染與跳轉收斂狀態機
            try:
                settle_diag, ssrf_err = _stabilize_page(
                    page,
                    raw_chain=raw_chain,
                    initial_url=page.url or response.url or target_url,
                    allow_local=allow_local,
                    allowed_local_origins=allowed_local_origins,
                    inflight_core_ids=inflight_core_ids,
                    max_settle_ms=5500,
                )
            except PlaywrightError as stab_err:
                if "Download is starting" in str(stab_err) or download_events:
                    dl_info = dict(download_events[0]) if download_events else {
                        "url": redact_url(page.url),
                        "raw_url": page.url,
                        "filename": "file",
                    }
                    dl_raw_url = str(dl_info.pop("raw_url", "") or page.url)
                    result["download_triggered"] = dl_info
                    result["final_url"] = redact_url(dl_raw_url)
                    result["raw_final_url"] = dl_raw_url
                    result["status_code"] = 200
                    result["content_type"] = "application/octet-stream"
                    result["redirect_chain"] = [{k: v for k, v in h.items() if k != "raw_url"} for h in raw_chain]
                    result["blocked_requests"] = blocked_requests
                    return result
                raise

            if ssrf_err:
                result["error"] = ssrf_err
                result["blocked_requests"] = blocked_requests
                return result

            final_url = page.url or target_url

            # 階段二：跨 Frame + Open Shadow DOM 深度擷取
            dom_summary, has_captcha_hint = _extract_merged_dom(page, final_url)
            effective_status = response.status

            # 階段三：6 道安全閘門單步誘導展開
            if enable_cta_probe:
                try:
                    dom_summary, effective_status, probe_diag = _maybe_probe_step2_cta(
                        page,
                        dom_summary=dom_summary,
                        has_captcha_hint=has_captcha_hint,
                        status_code=effective_status,
                        has_download=bool(download_events),
                        allow_local=allow_local,
                        allowed_local_origins=allowed_local_origins,
                        raw_chain=raw_chain,
                        inflight_core_ids=inflight_core_ids,
                        timeout_ms=timeout_ms,
                    )
                    final_url = page.url or final_url
                except ValueError as probe_ssrf_err:
                    result["error"] = str(probe_ssrf_err)
                    result["blocked_requests"] = blocked_requests
                    return result
                except PlaywrightError as probe_pw_err:
                    if "Download is starting" in str(probe_pw_err) or download_events:
                        dl_info = dict(download_events[0]) if download_events else {
                            "url": redact_url(page.url),
                            "raw_url": page.url,
                            "filename": "file",
                        }
                        dl_raw_url = str(dl_info.pop("raw_url", "") or page.url)
                        result["download_triggered"] = dl_info
                        result["final_url"] = redact_url(dl_raw_url)
                        result["raw_final_url"] = dl_raw_url
                        result["status_code"] = 200
                        result["content_type"] = "application/octet-stream"
                        result["blocked_requests"] = blocked_requests
                        return result
                    probe_diag = {"attempted": False, "reason": "probe_error"}
            else:
                probe_diag = {"attempted": False, "reason": "disabled"}

            # 再次確認重新導向鏈與最終 URL 皆符合 SSRF 防護政策
            for hop in [*raw_chain, {"raw_url": final_url}]:
                hop_ok, hop_reason = validate_url(
                    hop["raw_url"],
                    allow_local=allow_local,
                    allowed_local_origins=allowed_local_origins,
                )
                if not hop_ok:
                    result["error"] = (
                        f"RedirectSSRFBlocked: 重新導向鏈包含不允許的內部網路位址 "
                        f"({redact_url(hop['raw_url'])})：{hop_reason}"
                    )
                    result["blocked_requests"] = blocked_requests
                    return result

            for hop in raw_chain:
                hop.pop("raw_url", None)

            hotspot_y = dom_summary.pop("offscreen_hotspot_y", None)
            headers_dict = redact_response_headers(dict(response.all_headers()))

            # 僅在明確允許的本機測試站 Origin 下，才信任測試模擬標頭（絕不信任公網伺服器回傳的模擬標頭）
            trusted_local = is_trusted_local_origin(
                final_url,
                allow_local=allow_local,
                allowed_local_origins=allowed_local_origins,
            )
            sim_proto = headers_dict.pop("x-simulated-proto", "").strip().lower()
            sim_final_url = headers_dict.pop("x-simulated-final-url", "").strip()
            sim_input_url = headers_dict.pop("x-simulated-input-url", "").strip()
            sim_age_days = headers_dict.pop("x-simulated-domain-age-days", "").strip()
            sim_intel_verdict = headers_dict.pop("x-simulated-intel-verdict", "").strip().upper()

            if trusted_local:
                if sim_input_url:
                    result["input_url"] = redact_url(sim_input_url)
                    result["raw_input_url"] = sim_input_url
                if sim_final_url:
                    if sim_input_url and sim_input_url != sim_final_url and not raw_chain:
                        raw_chain.append({
                            "url": redact_url(sim_input_url),
                            "method": "GET",
                            "status": 302,
                            "location": redact_url(sim_final_url),
                        })
                    elif not sim_input_url:
                        result["input_url"] = redact_url(sim_final_url)
                        result["raw_input_url"] = sim_final_url
                    final_url = sim_final_url
                elif sim_proto == "https" and final_url.startswith("http://"):
                    final_url = "https://" + final_url[len("http://") :]
                    if isinstance(result["input_url"], str) and result["input_url"].startswith("http://"):
                        result["input_url"] = "https://" + result["input_url"][len("http://") :]
                        result["raw_input_url"] = result["input_url"]

                if sim_age_days or sim_intel_verdict:
                    age_int = int(sim_age_days) if sim_age_days.isdigit() else None
                    result["simulated_intel"] = {
                        "overall_verdict": sim_intel_verdict or "SAFE",
                        "domain_age_days": age_int,
                        "is_newly_registered": (age_int is not None and age_int < 30),
                    }

            for f in dom_summary.get("forms", []):
                raw_act = str(f.get("raw_action") or "")
                act = str(f.get("action") or "")
                if trusted_local and sim_final_url and not raw_act.lower().startswith(("http://", "https://")):
                    act = urljoin(final_url, raw_act)
                f["action"] = redact_url(act)
                f["raw_action"] = redact_url(raw_act)
            for sl in dom_summary.get("social_links", []):
                sl["href"] = redact_url(sl.get("href") or "")
            for el in dom_summary.get("external_links", []):
                el["href"] = redact_url(el.get("href") or "")
            for dl in dom_summary.get("download_links", []):
                dl["href"] = redact_url(dl.get("href") or "")

            if download_events:
                dl_clean = dict(download_events[0])
                dl_clean.pop("raw_url", None)
                result["download_triggered"] = dl_clean

            # 階段四：智慧雙視窗截圖（上方初始畫面 + 頁面下方敏感熱點補拍）
            if capture_screenshot:
                try:
                    shot_bytes = page.screenshot(
                        type="jpeg",
                        quality=75,
                        full_page=False,
                        animations="disabled",
                        scale="css",
                    )
                    result["screenshot_b64"] = base64.b64encode(shot_bytes).decode("ascii")
                    result["screenshot_mime"] = "image/jpeg"
                except Exception:
                    result["screenshot_b64"] = None
                    result["screenshot_mime"] = None

                if isinstance(hotspot_y, (int, float)) and hotspot_y > 0 and result["screenshot_b64"]:
                    try:
                        scroll_to = max(0, int(hotspot_y) - 180)
                        page.evaluate(f"() => window.scrollTo(0, {scroll_to})")
                        page.wait_for_timeout(150)
                        focus_bytes = page.screenshot(
                            type="jpeg",
                            quality=75,
                            full_page=False,
                            animations="disabled",
                            scale="css",
                        )
                        result["focus_screenshot_b64"] = base64.b64encode(focus_bytes).decode("ascii")
                        result["focus_screenshot_mime"] = "image/jpeg"
                        result["focus_screenshot_caption"] = f"頁面下方表單／誘導焦點（約 {scroll_to}px 處）"
                    except Exception:
                        pass

            settle_diag["cta_probe"] = probe_diag
            settle_diag["iframes_inspected"] = len(dom_summary.get("iframe_sources") or [])
            settle_diag["device_profile"] = prof

            result["final_url"] = redact_url(final_url)
            result["raw_final_url"] = final_url
            result["status_code"] = effective_status
            result["content_type"] = (headers_dict.get("content-type") or "").split(";", 1)[0].strip().lower() or None
            result["redirect_chain"] = raw_chain
            result["response_headers"] = headers_dict
            result["blocked_requests"] = blocked_requests
            result["dom_summary"] = dom_summary
            result["render_diagnostics"] = settle_diag

        except PlaywrightError as e:
            err_raw = scrub_text_secrets(str(e)).splitlines()[0]
            if "Timeout" in err_raw:
                result["error"] = "連線逾時（目標網站回應過慢或封鎖無頭瀏覽器存取）"
            elif "ERR_NAME_NOT_RESOLVED" in err_raw:
                result["error"] = "網域無法解析（網域可能不存在或已失效）"
            elif "ERR_CONNECTION_REFUSED" in err_raw or "ERR_CONNECTION_RESET" in err_raw:
                result["error"] = "目標伺服器拒絕或中斷連線"
            else:
                result["error"] = f"瀏覽器載入失敗：{err_raw}"
            result["blocked_requests"] = blocked_requests
        except Exception as e:
            result["error"] = f"UnexpectedError: {scrub_text_secrets(str(e))}"
            result["blocked_requests"] = blocked_requests
        finally:
            context.close()
            browser.close()

    return result


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="防詐騙網頁無頭瀏覽器擷取器")
    parser.add_argument("url", help="欲檢查的目標網址")
    parser.add_argument("--timeout", type=int, default=20000, help="載入逾時毫秒數")
    parser.add_argument("--allow-local", action="store_true", help="允許連線至本機測試站")
    parser.add_argument("--no-screenshot", action="store_true", help="略過網頁截圖")
    parser.add_argument("--device", choices=["desktop", "mobile"], default="desktop", help="瀏覽器視角")
    args = parser.parse_args()

    scan_result = scan_url(
        args.url,
        timeout_ms=args.timeout,
        allow_local=args.allow_local,
        capture_screenshot=not args.no_screenshot,
        device_profile=args.device,
    )
    scan_result.pop("screenshot_b64", None)
    scan_result.pop("focus_screenshot_b64", None)
    print(json.dumps(scan_result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
