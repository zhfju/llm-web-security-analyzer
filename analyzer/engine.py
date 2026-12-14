"""防詐騙連結與訊息深度分析引擎入口（整合輸入解析、Playwright 無頭瀏覽器、網域年齡／情資、14 條規則與多模態 LLM）。

用法：
    python -m analyzer.engine "https://example.com"
    python -m analyzer.engine "【中華郵政】您的包裹地址不詳請補繳運費 https://example.com" --llm auto
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import sys
from typing import Any

from urllib.parse import urlsplit

from analyzer.input_parser import ParsedUserInput, parse_user_input
from analyzer.llm import generate_security_report
from analyzer.reputation import ReputationBlock, check_domain_reputation, summarize_domain_intel
from analyzer.rules import evaluate_all_rules
from analyzer.rules.brands import is_any_official_domain
from analyzer.scanner import redact_url, redact_urls_in_text, scan_url


def determine_audit_completeness(scan_data: dict) -> tuple[str, str]:
    """依據實際 HTTP 回應碼、內容類型與錯誤狀態判定掃描完整度。"""
    if scan_data.get("error"):
        return "FAILED", f"連線或載入失敗：{scan_data.get('error')}"

    if scan_data.get("download_triggered"):
        dl = scan_data["download_triggered"]
        fname = dl.get("filename") or dl.get("url") or "未知檔案"
        return "COMPLETE", f"連結直接觸發檔案下載（{fname}），無頭瀏覽器已自動取消下載並完成特徵記錄。"

    status = scan_data.get("status_code")
    headers = scan_data.get("response_headers") or {}
    server = str(headers.get("server", "")).lower()
    x_cache = str(headers.get("x-cache", "")).lower()

    ctype = str(scan_data.get("content_type") or "").lower()
    dom = scan_data.get("dom_summary") or {}

    if status in (401, 403, 429, 503):
        is_waf = any(k in server or k in x_cache for k in ("cloudfront", "cloudflare", "akamai", "imperva"))
        waf_desc = "（偵測到 CDN / WAF 防護或真人驗證阻擋）" if is_waf else ""
        return (
            "LIMITED",
            f"目標回傳 HTTP {status}{waf_desc}，無法讀取主頁面內容；網域年齡、情資與網址結構仍已完成檢測。",
        )

    # AWS WAF 等動態防護會回傳 HTTP 202 Challenge 空頁面
    if status == 202 and (
        "x-amzn-waf-action" in headers or len(str(dom.get("visible_text") or "").strip()) < 40
    ):
        return (
            "LIMITED",
            "目標回傳 HTTP 202 動態防護挑戰頁，無法讀取主頁面內容；網域年齡、情資與網址結構仍已完成檢測。",
        )

    # GitHub Pages / Vite / React 等純前端單頁應用 (SPA) 在子路由常回傳 HTTP 404 但實際仍完整渲染出網頁內容
    if status == 404:
        vis_text = str(dom.get("visible_text") or "").strip()
        title_str = str(dom.get("title") or "").lower()
        is_generic_404 = "404" in title_str or "not found" in title_str or len(vis_text) < 120
        if "html" in ctype and not is_generic_404:
            return "COMPLETE", "目標雖回傳 HTTP 404（常見於單頁應用路由），但無頭瀏覽器已成功渲染並擷取頁面內容摘要。"

    if status is None or status == 204 or status >= 400:
        return (
            "LIMITED",
            f"目標回傳非正常頁面狀態（HTTP {status if status is not None else '無'}），頁面內容規則轉為待確認。",
        )

    if ctype and not any(t in ctype for t in ("html", "xhtml", "xml", "text/plain")) and not dom.get("title"):
        return (
            "LIMITED",
            f"目標回傳非網頁文件類型（{ctype}），僅完成網域與網址層級檢測。",
        )

    return "COMPLETE", "已於無頭瀏覽器完成載入並擷取頁面文字摘要、表單與跳轉路徑。"


def compute_verdict_overview(
    findings: list[dict],
    audit_completeness: str,
    domain_intel: dict[str, Any] | None = None,
    scan_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """在未啟用 LLM 或等待 LLM 時，依據 14 條防詐規則與憑證組織身分給出確定性風險定性。"""
    fails = [f for f in findings if f.get("verdict") == "FAIL"]
    unknowns = [f for f in findings if f.get("verdict") == "UNKNOWN"]
    high_fails = [f for f in fails if f.get("severity") == "high"]

    if high_fails or len(fails) >= 2:
        top_titles = "、".join(str(f.get("title")) for f in (high_fails or fails)[:3])
        return {
            "risk_level": "HIGH",
            "label": "高風險 · 疑似詐騙或釣魚",
            "headline": f"檢出 {len(fails)} 項高風險防詐異常（{top_titles}）",
            "summary": "此連結或訊息命中明確的詐騙與釣魚特徵，建議立即關閉頁面，切勿輸入帳號密碼、信用卡號、簡訊驗證碼或加入私人通訊帳號。",
        }

    # 校準高防護銀行／政府／企業官網遇 WAF 阻擋情境：
    # 若 0 項異常、網域穩定註冊滿 1 年以上、外部情資全安全，且屬已知官方網域或具備 CA 實名認證之 OV/EV 組織憑證，
    # 不應因網站開啟防機器人保護而誤報為中度風險。
    if len(fails) == 0 and audit_completeness in ("LIMITED", "FAILED"):
        intel = domain_intel or {}
        scan = scan_data or {}
        eff_url = str(scan.get("final_url") or scan.get("input_url") or "")
        host = (urlsplit(eff_url).hostname or "").strip().lower()
        age_days = intel.get("domain_age_days")
        cert = intel.get("https_certificate") if isinstance(intel.get("https_certificate"), dict) else {}
        subject_org = str(cert.get("subject_org") or "").strip()
        official = is_any_official_domain(host)
        is_verified_entity = bool(official or subject_org)

        if (
            eff_url.startswith("https://")
            and bool(scan.get("tls_valid", True))
            and isinstance(age_days, int)
            and age_days >= 365
            and intel.get("overall_verdict") == "SAFE"
            and is_verified_entity
        ):
            entity_name = subject_org or (official.display_name if official else host)
            years = round(age_days / 365.25, 1)
            cert_note = f"並持有經 CA 實名驗證之組織憑證（{subject_org}）" if subject_org else "且屬於已知官方正式網域"
            return {
                "risk_level": "LOW",
                "label": "低風險 · 已核實官方組織（受網站防護阻擋）",
                "headline": f"已核實為正式機構網域（{entity_name}），頁面啟用防機器人保護",
                "summary": f"目標網站啟用 WAF 或防自動化防護以致無頭瀏覽器無法讀取網頁內文，但主網域已穩定註冊約 {years} 年、通過所有外部防詐情資比對，{cert_note}，未發現詐騙特徵。",
            }

    if len(fails) == 1 or len(unknowns) >= 2 or audit_completeness in ("LIMITED", "FAILED"):
        reasons = [str(f.get("title")) for f in (fails + unknowns)[:3]]
        detail = f"（關注項目：{'、'.join(reasons)}）" if reasons else ""
        return {
            "risk_level": "MEDIUM",
            "label": "中度風險 · 存在可疑特徵或資訊受限",
            "headline": f"發現需進一步核實的可疑訊號或頁面阻擋{detail}",
            "summary": "部分網域背景、跳轉行為或頁面內容無法完全排除風險；若非本人主動查詢之官方網站，請勿提供個人或金融資料。",
        }

    if len(unknowns) == 1:
        u = unknowns[0]
        level = "MEDIUM" if u.get("severity") in ("high", "medium") else "LOW"
        return {
            "risk_level": level,
            "label": "低至中度風險 · 請留意單項提示" if level == "MEDIUM" else "低風險 · 未見明顯詐騙特徵",
            "headline": f"未發現明確詐騙特徵，僅「{u.get('title')}」需留意",
            "summary": str(u.get("reason") or "網域與頁面結構大致正常，仍建議確認網址來源。"),
        }

    return {
        "risk_level": "LOW",
        "label": "低風險 · 未檢出詐騙特徵",
        "headline": "網域背景、網址結構與頁面內容皆未檢出已知詐騙或冒名特徵",
        "summary": "受檢目標通過網域註冊天數、5 大外部威脅情資與頁面意圖檢查；日常操作仍請留意只於預期之官方管道輸入敏感資料。",
    }


def analyze_input(
    raw_input: str,
    timeout_ms: int = 20000,
    allow_local: bool = False,
    allowed_local_origins: set[str] | None = None,
    capture_screenshot: bool = True,
    device_profile: str = "desktop",
    enable_cta_probe: bool = True,
    target_url_override: str | None = None,
    allow_api_keys: bool = True,
    google_api_key: str | None = None,
    virustotal_api_key: str | None = None,
    llm_provider: str | None = None,
    llm_model: str | None = None,
) -> dict[str, Any]:
    """支援傳入『單一網址』或『整段簡訊／Email 文字』之完整防詐檢測入口。"""
    parsed: ParsedUserInput = parse_user_input(raw_input)
    if parsed.input_mode == "invalid":
        raise ValueError(parsed.error or "輸入內容格式不正確。")

    # 純訊息文字模式（無網址）
    if parsed.input_mode == "message_only" or not parsed.primary_url:
        redacted_message = redact_urls_in_text(parsed.message_text)
        completeness = "MESSAGE_ONLY"
        completeness_reason = "輸入內容未包含網址，已針對訊息文字進行詐騙話術與通訊軟體導流分析。"
        empty_scan: dict[str, Any] = {
            "input_url": None,
            "final_url": None,
            "status_code": None,
            "tls_valid": None,
            "redirect_chain": [],
            "response_headers": {},
            "blocked_requests": [],
            "download_triggered": None,
            "dom_summary": {},
            "screenshot_b64": None,
            "screenshot_mime": None,
            "error": None,
        }
        empty_intel: dict[str, Any] = {
            "checked_domain": "",
            "registrable_domain": "",
            "overall_verdict": "SKIPPED",
            "answered_sources_count": 0,
            "malicious_sources": [],
            "suspicious_sources": [],
            "domain_age_days": None,
            "creation_date": None,
        }
        ctx = {
            "input_mode": "message_only",
            "message_text": redacted_message,
            "extracted_urls": [],
            "audit_completeness": completeness,
            "completeness_reason": completeness_reason,
            "scan": empty_scan,
            "domain_intel": empty_intel,
            "reputation": [],
        }
        findings = evaluate_all_rules(ctx)
        finding_dicts = [f.to_dict() for f in findings]
        counts = Counter(f.verdict for f in findings)
        result = {
            "input_mode": "message_only",
            "message_text": redacted_message,
            "extracted_urls": [],
            "audit_completeness": completeness,
            "completeness_reason": completeness_reason,
            "verdict_overview": compute_verdict_overview(finding_dicts, completeness),
            "reputation": [],
            "domain_intel": empty_intel,
            "scan": empty_scan,
            "summary": {
                "total_rules": len(findings),
                "PASS": counts.get("PASS", 0),
                "FAIL": counts.get("FAIL", 0),
                "UNKNOWN": counts.get("UNKNOWN", 0),
                "N/A": counts.get("N/A", 0),
            },
            "findings": finding_dicts,
            "llm_report": None,
        }
        if llm_provider and llm_provider != "none":
            result["llm_report"] = generate_security_report(result, provider=llm_provider, model=llm_model)
        return result

    target_url = parsed.primary_url
    if target_url_override:
        override = target_url_override.strip()
        if override in parsed.extracted_urls:
            target_url = override
        else:
            matched_redacted = next(
                (orig_u for orig_u in parsed.extracted_urls if (redact_url(orig_u) or orig_u) == override),
                None,
            )
            if matched_redacted:
                target_url = matched_redacted
            elif override.startswith(("http://", "https://")):
                target_url = override

    # Stage 1：先於無頭瀏覽器展開短網址／跳轉鏈，待渲染收斂後跨框架擷取頁面摘要與雙視窗截圖
    req_device = (device_profile or "desktop").strip().lower()
    if req_device == "auto":
        resolved_device = "mobile" if parsed.input_mode == "message_with_url" else "desktop"
    elif req_device in ("mobile", "desktop"):
        resolved_device = req_device
    else:
        resolved_device = "desktop"

    scan_data = scan_url(
        target_url,
        timeout_ms=timeout_ms,
        allow_local=allow_local,
        allowed_local_origins=allowed_local_origins,
        capture_screenshot=capture_screenshot,
        device_profile=resolved_device,
        enable_cta_probe=enable_cta_probe,
    )

    # Stage 2：針對『跳轉後的最終目標網址』與沿途跳轉網域查驗註冊天數（RDAP/WHOIS）與 5 大外部情資
    landed_url = str(scan_data.get("raw_final_url") or scan_data.get("final_url") or target_url)
    sim_intel = scan_data.get("simulated_intel")
    if isinstance(sim_intel, dict):
        # 信任的本機測試站情境：直接採用受控模擬情資，避免對假測試網域發起不可控的公網查詢
        sim_host = (urlsplit(landed_url).hostname or "testsite").lower()
        sim_verdict = str(sim_intel.get("overall_verdict") or "SAFE").upper()
        reputation_blocks = [
            ReputationBlock(
                provider_id="simulated_local",
                provider_name="本機測試情資模擬",
                category="scheme_a_free",
                verdict=sim_verdict if sim_verdict in ("SAFE", "MALICIOUS", "SUSPICIOUS") else "SAFE",
                badge_text="模擬" + sim_verdict,
                detail=f"測試站模擬之外部情資狀態為 {sim_verdict}（網域年齡：{sim_intel.get('domain_age_days')} 天）。",
                checked_domain=sim_host,
            )
        ]
        domain_intel = summarize_domain_intel(reputation_blocks, checked_domain=sim_host)
        for k, v in sim_intel.items():
            if v is not None:
                domain_intel[k] = v
    else:
        hop_urls = [target_url] + [
            str(h.get("url") or "")
            for h in (scan_data.get("redirect_chain") or [])
            if isinstance(h, dict) and h.get("url")
        ]
        reputation_blocks, domain_intel = check_domain_reputation(
            landed_url,
            redirect_urls=hop_urls,
            google_api_key=google_api_key,
            virustotal_api_key=virustotal_api_key,
            allow_api_keys=allow_api_keys,
        )

    completeness, completeness_reason = determine_audit_completeness(scan_data)

    redacted_message = redact_urls_in_text(parsed.message_text)
    redacted_urls = [redact_url(u) or u for u in parsed.extracted_urls]
    redacted_selected = redact_url(target_url) or target_url

    # Stage 3：執行 14 條防詐騙規則（即使網頁連線失敗或 403，網址結構、網域年齡與簡訊文字規則仍照常判定）
    eval_context = {
        "input_mode": parsed.input_mode,
        "message_text": redacted_message,
        "extracted_urls": redacted_urls,
        "audit_completeness": completeness,
        "completeness_reason": completeness_reason,
        "scan": scan_data,
        "domain_intel": domain_intel,
        "reputation": [b.to_dict() for b in reputation_blocks],
    }
    findings = evaluate_all_rules(eval_context)

    # 清除內部未遮罩的暫存欄位，確保後續回傳與匯出皆已遮罩
    scan_data.pop("raw_input_url", None)
    scan_data.pop("raw_final_url", None)
    scan_data.pop("simulated_intel", None)

    finding_dicts = [f.to_dict() for f in findings]
    counts = Counter(f.verdict for f in findings)
    result = {
        "input_mode": parsed.input_mode,
        "message_text": redacted_message,
        "extracted_urls": redacted_urls,
        "selected_url": redacted_selected,
        "audit_completeness": completeness,
        "completeness_reason": completeness_reason,
        "verdict_overview": compute_verdict_overview(
            finding_dicts,
            completeness,
            domain_intel=domain_intel,
            scan_data=scan_data,
        ),
        "reputation": [b.to_dict() for b in reputation_blocks],
        "domain_intel": domain_intel,
        "scan": scan_data,
        "summary": {
            "total_rules": len(findings),
            "PASS": counts.get("PASS", 0),
            "FAIL": counts.get("FAIL", 0),
            "UNKNOWN": counts.get("UNKNOWN", 0),
            "N/A": counts.get("N/A", 0),
        },
        "findings": finding_dicts,
        "llm_report": None,
    }

    if llm_provider and llm_provider != "none":
        result["llm_report"] = generate_security_report(
            result,
            provider=llm_provider,
            model=llm_model,
        )
    return result


def analyze_url(
    target_url: str,
    timeout_ms: int = 20000,
    allow_local: bool = False,
    allowed_local_origins: set[str] | None = None,
    capture_screenshot: bool = True,
    google_api_key: str | None = None,
    virustotal_api_key: str | None = None,
    llm_provider: str | None = None,
    llm_model: str | None = None,
) -> dict[str, Any]:
    """向下相容的網址分析入口（供整合測試與指令列呼叫）。"""
    return analyze_input(
        target_url,
        timeout_ms=timeout_ms,
        allow_local=allow_local,
        allowed_local_origins=allowed_local_origins,
        capture_screenshot=capture_screenshot,
        google_api_key=google_api_key,
        virustotal_api_key=virustotal_api_key,
        llm_provider=llm_provider,
        llm_model=llm_model,
    )


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="防詐騙連結與訊息深度檢測引擎")
    parser.add_argument("target", help="欲檢測的網址，或整段簡訊／Email 文字")
    parser.add_argument("--timeout", type=int, default=20000, help="載入逾時毫秒數 (預設: 20000)")
    parser.add_argument("--allow-local", action="store_true", help="允許連線至本機測試站")
    parser.add_argument("--allow-local-origin", action="append", default=None, help="允許的本機測試站 Origin")
    parser.add_argument("--no-screenshot", action="store_true", help="略過網頁截圖")
    parser.add_argument("--device", choices=["auto", "desktop", "mobile"], default="auto", help="瀏覽器視角")
    parser.add_argument("--llm", choices=["auto", "gemini", "groq", "ollama"], default=None, help="啟用 LLM 綜合判讀")
    parser.add_argument("--model", default=None, help="指定 LLM 模型名稱")
    args = parser.parse_args()

    origins = set(args.allow_local_origin) if args.allow_local_origin else None
    res = analyze_input(
        args.target,
        timeout_ms=args.timeout,
        allow_local=args.allow_local,
        allowed_local_origins=origins,
        capture_screenshot=not args.no_screenshot,
        device_profile=args.device,
        llm_provider=args.llm,
        llm_model=args.model,
    )
    if isinstance(res.get("scan"), dict):
        res["scan"].pop("screenshot_b64", None)
        res["scan"].pop("focus_screenshot_b64", None)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
