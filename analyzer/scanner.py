"""Playwright 獨立無頭瀏覽器深度擷取模組（防詐騙與反釣魚專用版）。

本模組以 Playwright 無狀態、一次性的無頭 Chromium 工作階段（Ephemeral BrowserContext）開啟可疑連結：
- 本機環境保留 Chromium 預設行程沙盒，僅於 Cloud Run／Docker 容器環境改採容器隔離搭配 --no-sandbox。
- 阻擋非唯讀自動請求（僅放行 GET / HEAD / OPTIONS），絕不自動提交表單、不帶入使用者日常瀏覽器的 Cookie 或外掛。
- 追蹤 HTTP 3xx 跳轉鏈與前端延遲跳轉（Meta Refresh / JavaScript Location Redirect），揪出短網址背後的最終落地網域。
- 深入擷取防詐關鍵證據：網頁標題、主副標題、可見內文摘要（上限 1800 字）、輸入欄位（含信用卡/CVV/OTP/身分證/密碼標籤）、
  按鈕文字、通訊軟體導流連結（LINE / Telegram / WhatsApp）與圖片品牌替代文字。
- 拍攝首屏視窗預覽截圖（1280×800 JPEG Base64），供使用者安全檢視網頁外觀，並供多模態 Gemini 模型進行視覺交叉判讀。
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
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from playwright.sync_api import Error as PlaywrightError, Request, Response, Route, sync_playwright

from analyzer.url_guard import is_trusted_local_origin, validate_url, verify_navigation_redirects

SENSITIVE_PARAM_PATTERN = re.compile(
    r"(token|key|secret|password|passwd|pwd|auth|session|sid|code|jwt|ticket)",
    re.IGNORECASE,
)

_INLINE_SECRET_RE = re.compile(
    r"(AIza[0-9A-Za-z_-]{35}|gsk_[0-9A-Za-z]{20,}|AQ\.[0-9A-Za-z_-]{30,}|Bearer\s+[A-Za-z0-9._\-]{20,})"
)

_TEXT_URL_RE = re.compile(
    r"https?://(?:<REDACTED>|[^\s<>\"'`\u3000\u3001\u3002\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\u300c\u300d\u300e\u300f\u3010\u3011])+",
    re.IGNORECASE,
)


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
    return _INLINE_SECRET_RE.sub("<REDACTED>", text)


_BARE_SENSITIVE_QUERY_RE = re.compile(
    r"([?&][A-Za-z0-9._-]*(?:token|key|secret|password|passwd|pwd|auth|session|sid|code|jwt|ticket)[A-Za-z0-9._-]*=)"
    r"[^&\s<>\"'`#\u3000\u3001\u3002\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\u300c\u300d\u300e\u300f\u3010\u3011]+",
    re.IGNORECASE,
)


def redact_urls_in_text(text: str) -> str:
    """遮蔽文字內所有網址（含省略協定之裸網址）的敏感查詢參數值，以及內嵌 API 金鑰／Bearer Token。"""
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


DOM_EXTRACT_JS = """() => {
    const cleanText = (s, maxLen = 200) => {
        if (!s) return "";
        const norm = String(s).replace(/\\s+/g, " ").trim();
        return norm.length > maxLen ? norm.slice(0, maxLen) + "…" : norm;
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

    const headings = Array.from(document.querySelectorAll("h1, h2, h3"))
        .map(h => cleanText(h.innerText || h.textContent, 140))
        .filter(Boolean)
        .slice(0, 15);

    const rawBodyText = (document.body && (document.body.innerText || document.body.textContent)) || "";
    const visible_text = cleanText(rawBodyText, 1800);

    const inputElements = Array.from(document.querySelectorAll("input, select, textarea"));
    const input_fields = [];
    let password_inputs_count = 0;

    for (const el of inputElements) {
        const tag = el.tagName.toLowerCase();
        const type = (el.getAttribute("type") || (tag === "input" ? "text" : tag)).toLowerCase();
        if (["hidden", "submit", "button", "reset", "image"].includes(type)) continue;
        if (type === "password") password_inputs_count += 1;

        if (input_fields.length < 30) {
            input_fields.push({
                tag,
                type,
                name: cleanText(el.getAttribute("name") || "", 60),
                id: cleanText(el.getAttribute("id") || "", 60),
                placeholder: cleanText(el.getAttribute("placeholder") || "", 100),
                autocomplete: cleanText(el.getAttribute("autocomplete") || "", 60),
                aria_label: cleanText(el.getAttribute("aria-label") || "", 80),
                label: resolveFieldLabel(el),
                maxlength: el.getAttribute("maxlength") || null,
                inputmode: cleanText(el.getAttribute("inputmode") || "", 30),
            });
        }
    }

    const forms = Array.from(document.querySelectorAll("form")).slice(0, 15).map((f, idx) => ({
        index: idx,
        action: f.action || window.location.href,
        raw_action: f.getAttribute("action") || "",
        method: (f.getAttribute("method") || "GET").toUpperCase(),
        has_password: f.querySelector("input[type='password']") !== null,
    }));

    const buttons_text = Array.from(
        document.querySelectorAll("button, input[type='submit'], input[type='button'], a[role='button'], .btn, [class*='button']")
    )
        .map(b => cleanText(b.value || b.innerText || b.textContent || b.getAttribute("aria-label") || "", 60))
        .filter(Boolean)
        .filter((v, i, arr) => arr.indexOf(v) === i)
        .slice(0, 16);

    const CHAT_PATTERNS = [
        ["LINE", /(?:^|\\.)line\\.me\\b|(?:^|\\.)lin\\.ee\\b|^line:\\/\\//i],
        ["Telegram", /(?:^|\\.)t\\.me\\b|(?:^|\\.)telegram\\.(?:me|org)\\b|^tg:\\/\\//i],
        ["WhatsApp", /(?:^|\\.)wa\\.me\\b|(?:^|\\.)whatsapp\\.com\\b|^whatsapp:\\/\\//i],
        ["Messenger", /(?:^|\\.)m\\.me\\b|(?:^|\\.)messenger\\.com\\b/i],
    ];

    const DOWNLOAD_EXT_RE = /\\.(apk|exe|msi|bat|cmd|scr|vbs|dmg|pkg|mobileconfig|ipa|zip|rar)(?:$|[?#])/i;
    const allAnchors = Array.from(document.querySelectorAll("a[href]"));
    const social_links = [];
    const external_links = [];
    const download_links = [];
    const pageOrigin = window.location.origin;

    for (const a of allAnchors) {
        const rawHref = (a.getAttribute("href") || "").trim();
        const resolvedHref = a.href || rawHref;
        const text = cleanText(a.innerText || a.textContent || a.getAttribute("aria-label") || "", 80);

        if (a.hasAttribute("download") || DOWNLOAD_EXT_RE.test(resolvedHref) || DOWNLOAD_EXT_RE.test(rawHref)) {
            if (download_links.length < 10) {
                download_links.push({
                    href: resolvedHref,
                    text,
                    filename: cleanText(a.getAttribute("download") || "", 80),
                });
            }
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
        if (matchedPlatform && social_links.length < 12) {
            social_links.push({
                platform: matchedPlatform,
                href: resolvedHref,
                text: text || matchedPlatform,
            });
        }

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

    const images_alt = Array.from(document.querySelectorAll("img[alt], img[title], svg[aria-label]"))
        .map(el => cleanText(el.getAttribute("alt") || el.getAttribute("title") || el.getAttribute("aria-label") || "", 80))
        .filter(Boolean)
        .filter((v, i, arr) => arr.indexOf(v) === i)
        .slice(0, 15);

    const metaRefreshEl = document.querySelector("meta[http-equiv='refresh' i]");
    const meta_refresh = metaRefreshEl ? cleanText(metaRefreshEl.getAttribute("content") || "", 200) : "";

    const iconEl = document.querySelector("link[rel*='icon' i][href]");
    const favicon_url = iconEl ? iconEl.href : "";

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
        images_alt,
        forms,
        forms_count: document.querySelectorAll("form").length,
        inputs_count: input_fields.length,
        password_inputs_count,
        scripts_count: document.querySelectorAll("script").length,
        iframes_count: document.querySelectorAll("iframe").length,
        links_count: allAnchors.length,
    };
}"""


def scan_url(
    target_url: str,
    timeout_ms: int = 20000,
    allow_local: bool = False,
    allowed_local_origins: set[str] | None = None,
    capture_screenshot: bool = True,
) -> dict:
    """在獨立無狀態無頭瀏覽器載入目標網址，展開跳轉鏈、擷取頁面語意與表單特徵，並拍攝首屏預覽截圖。"""
    if not target_url.startswith(("http://", "https://")) and "://" not in target_url:
        target_url = "https://" + target_url

    result: dict = {
        "input_url": redact_url(target_url),
        "raw_input_url": target_url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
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
        "screenshot_b64": None,
        "screenshot_mime": None,
        "simulated_intel": None,
        "error": None,
    }

    allowed, reason, tls_valid = verify_navigation_redirects(
        target_url,
        allow_local=allow_local,
        allowed_local_origins=allowed_local_origins,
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
            url_after_load = page.url

            # 檢查是否存在前端 Meta Refresh 或快速 JS 跳板導向（詐騙短網址與跳板頁常見手法）
            try:
                has_fast_redirect_hint = page.evaluate(
                    """() => {
                        if (document.querySelector("meta[http-equiv='refresh' i]")) return true;
                        const textLen = ((document.body && document.body.innerText) || "").trim().length;
                        return textLen < 80 && document.querySelectorAll("script").length > 0;
                    }"""
                )
                if has_fast_redirect_hint:
                    page.wait_for_timeout(1000)
                    try:
                        page.wait_for_load_state("load", timeout=3500)
                    except PlaywrightError:
                        pass
            except PlaywrightError:
                pass

            final_url = page.url
            if final_url and url_after_load and final_url != url_after_load:
                raw_chain.append({
                    "url": redact_url(url_after_load),
                    "raw_url": url_after_load,
                    "method": "CLIENT_REDIRECT",
                    "status": response.status,
                    "location": redact_url(final_url),
                })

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

            dom_summary = page.evaluate(DOM_EXTRACT_JS)
            if dom_summary.get("visible_text"):
                dom_summary["visible_text"] = scrub_text_secrets(dom_summary["visible_text"])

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

            if capture_screenshot:
                try:
                    shot_bytes = page.screenshot(type="jpeg", quality=72, full_page=False)
                    result["screenshot_b64"] = base64.b64encode(shot_bytes).decode("ascii")
                    result["screenshot_mime"] = "image/jpeg"
                except Exception:
                    result["screenshot_b64"] = None
                    result["screenshot_mime"] = None

            result["final_url"] = redact_url(final_url)
            result["raw_final_url"] = final_url
            result["status_code"] = response.status
            result["content_type"] = (headers_dict.get("content-type") or "").split(";", 1)[0].strip().lower() or None
            result["redirect_chain"] = raw_chain
            result["response_headers"] = headers_dict
            result["blocked_requests"] = blocked_requests
            result["dom_summary"] = dom_summary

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
    parser.add_argument("--no-screenshot", action="store_true", help="略過截圖")
    args = parser.parse_args()

    scan_result = scan_url(
        args.url,
        timeout_ms=args.timeout,
        allow_local=args.allow_local,
        capture_screenshot=not args.no_screenshot,
    )
    scan_result.pop("screenshot_b64", None)
    print(json.dumps(scan_result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
