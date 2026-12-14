"""維度 C：深度頁面內容、表單索取、通訊導流、危險下載與傳輸異常規則（SCM-08 ~ SCM-14）。"""

from __future__ import annotations

import re

from analyzer.models import Finding
from analyzer.rules.brands import domain_matches_official, extract_registrable_domain, is_any_official_domain
from analyzer.rules.helpers import (
    DANGEROUS_DOWNLOAD_EXT_RE,
    classify_input_fields,
    field_text,
    get_effective_url,
    get_hostname,
    get_input_mode,
    get_intel,
    get_scan,
    has_high_abuse_tld,
    is_editorial_brand_mention,
    is_free_hosting_host,
    is_ip_address,
    is_page_accessible,
    is_tunnel_host,
    match_claimed_brands,
)
from analyzer.url_guard import LOCAL_HOSTS

_TRUSTED_EMBED_DOMAINS: set[str] = {
    "stripe.com",
    "paypal.com",
    "ecpay.com.tw",
    "newebpay.com",
    "tappaysdk.com",
    "line.me",
    "apple.com",
    "google.com",
    "microsoft.com",
}

# 詐騙話術劇本：分組比對「身分/誘因詞」與「行動/恐嚇詞」，降低單一字詞誤判
_SCAM_SCRIPT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("假包裹／物流異常補繳運費", re.compile(r"(包裹|快遞|貨件|郵件|宅急便).{0,35}(無法投遞|地址不詳|地址錯誤|退回|滯留|補繳|運費|重新確認|更新地址)", re.IGNORECASE)),
    ("假水電／ETC／罰單／稅金催繳", re.compile(r"(水費|電費|瓦斯費|停車費|國道通行費|eTag|ETC|罰鍰|罰單|牌照稅|汽燃費).{0,35}(逾期|未繳|欠費|催繳|停水|停電|註銷|立即繳納|補繳)", re.IGNORECASE)),
    ("假帳戶異常／安全驗證／停權恐嚇", re.compile(r"(帳戶|帳號|網銀|信用卡|會員|LINE).{0,30}(異常|凍結|停權|停用|鎖定|風險|到期|重新驗證|安全驗證|輔助認證|24小時內|48小時內)", re.IGNORECASE)),
    ("假投資飆股／高獲利／兼職誘騙", re.compile(r"(飆股|明牌|內線|老師帶單|穩賺不賠|保證獲利|翻倍|免費領取|領取名單|日賺|在家兼職|打字員|高薪招募)", re.IGNORECASE)),
    ("假中獎／政府補助／點數到期領取", re.compile(r"(恭喜中獎|特別獎金|政府補助|普發|電信點數|積分即將到期|紅利兌換).{0,35}(領取|點擊|連結|填寫|驗證)", re.IGNORECASE)),
)

_URGENCY_PRESSURE_RE = re.compile(
    r"(最後通知|立即處理|逾期將|24小時內|48小時內|即將失效|否則將凍結|否則退回|限時領取|名額有限)",
    re.IGNORECASE,
)

_CHAT_SOLICITATION_TEXT_RE = re.compile(
    r"((?:加入|加|聯繫|聯絡|私訊|領取|諮詢|洽詢).{0,10}(?:LINE|賴|Telegram|TG|WhatsApp)|"
    r"(?:LINE|TG|Telegram|WhatsApp)\s*(?:ID|帳號|群組|客服|專員|助理|老師)|加賴|加我賴)",
    re.IGNORECASE,
)


def _not_applicable(rule_id: str, title: str, reason: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        category="content_intent",
        title=title,
        verdict="N/A",
        severity="info",
        reason=reason,
    )


def _unknown_blocked(rule_id: str, title: str, reason: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        category="content_intent",
        title=title,
        verdict="UNKNOWN",
        severity="medium",
        reason=reason,
    )


def check_scm_08_brand_impersonation(data: dict) -> Finding:
    """SCM-08：比對網頁宣稱身分與實際目標網域是否不符。"""
    title = "頁面宣稱品牌與網域比對"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-08", title, "純文字訊息無網頁內容可比對。")

    ok, block_reason = is_page_accessible(data)
    if not ok:
        return _unknown_blocked("SCM-08", title, f"無法檢查網頁標題：{block_reason}")

    url = get_effective_url(data)
    host = get_hostname(url)
    scan = get_scan(data)
    dom = scan.get("dom_summary") or {}
    claimed = match_claimed_brands(dom)
    if not claimed:
        return Finding(
            rule_id="SCM-08",
            category="content_intent",
            title=title,
            verdict="PASS",
            severity="info",
            reason="網頁標題與主要識別文字未宣稱為特定知名政府機關、銀行或平台。",
        )

    for profile in claimed:
        if domain_matches_official(host, profile.official_domains):
            return Finding(
                rule_id="SCM-08",
                category="content_intent",
                title=title,
                verdict="PASS",
                severity="info",
                reason=f"網頁宣稱屬於「{profile.display_name}」，且實際網域 {host} 與官方網域相符。",
            )

    # 保護新聞媒體／防詐宣導文章免被誤判：無敏感輸入、無行動誘導按鈕，且標題屬於報導／教學語氣
    if is_editorial_brand_mention(dom):
        return Finding(
            rule_id="SCM-08",
            category="content_intent",
            title=title,
            verdict="PASS",
            severity="info",
            reason=f"網頁標題提及機構名稱但屬於報導、教學或宣導語氣，且無登入或付款表單（網域：{host}）。",
        )

    names = "、".join(p.display_name for p in claimed[:2])
    expected_domains = ", ".join(claimed[0].official_domains[:2])
    return Finding(
        rule_id="SCM-08",
        category="content_intent",
        title=title,
        verdict="FAIL",
        severity="high",
        reason=f"網頁畫面宣稱是「{names}」（標題：{dom.get('title') or dom.get('og_site_name') or '未知'}），但實際網域 {host} 並非其官方網域（{expected_domains}），屬高仿假官網特徵！",
        evidence=[
            f"頁面標題：{dom.get('title') or '無'}",
            f"實際網域：{host}",
            f"應屬官方網域：{expected_domains}",
        ],
    )


def check_scm_09_credit_card_form(data: dict) -> Finding:
    """SCM-09：偵測網頁是否向使用者索取信用卡號、安全碼或金融帳號。"""
    title = "信用卡與金融資料索取"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-09", title, "純文字訊息無網頁表單可檢查。")

    ok, block_reason = is_page_accessible(data)
    if not ok:
        return _unknown_blocked("SCM-09", title, f"無法檢查網頁表單：{block_reason}")

    url = get_effective_url(data)
    host = get_hostname(url)
    scan = get_scan(data)
    dom = scan.get("dom_summary") or {}
    payment_fields = classify_input_fields(dom)["payment_fields"]

    if not payment_fields:
        return Finding(
            rule_id="SCM-09",
            category="content_intent",
            title=title,
            verdict="PASS",
            severity="info",
            reason="網頁未出現要求填寫信用卡卡號、安全碼（CVV）或銀行帳號的欄位。",
        )

    evidence = [f"偵測欄位：{field_text(f) or f.get('type')}" for f in payment_fields[:5]]
    is_https = url.startswith("https://")
    official = is_any_official_domain(host)
    if official and is_https and scan.get("tls_valid", True):
        return Finding(
            rule_id="SCM-09",
            category="content_intent",
            title=title,
            verdict="UNKNOWN",
            severity="low",
            reason=f"已知官方網域（{host}）包含付款輸入欄位，請確認此為您本人主動進行的消費或繳費。",
            evidence=evidence,
        )

    return Finding(
        rule_id="SCM-09",
        category="content_intent",
        title=title,
        verdict="FAIL",
        severity="high",
        reason=f"非官方或高風險網頁（{host}）正在要求填寫信用卡或銀行帳戶資料，極高機率為盜刷釣魚網站！",
        evidence=evidence,
    )


def check_scm_10_credential_otp_form(data: dict) -> Finding:
    """SCM-10：偵測網頁是否在不安全或高風險條件下索取密碼、身分證或簡訊 OTP。"""
    title = "帳密、身分證與簡訊 OTP 索取"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-10", title, "純文字訊息無網頁表單可檢查。")

    ok, block_reason = is_page_accessible(data)
    if not ok:
        return _unknown_blocked("SCM-10", title, f"無法檢查網頁輸入欄位：{block_reason}")

    url = get_effective_url(data)
    host = get_hostname(url)
    scan = get_scan(data)
    dom = scan.get("dom_summary") or {}
    cred_fields = classify_input_fields(dom)["credential_fields"]

    if not cred_fields:
        return Finding(
            rule_id="SCM-10",
            category="content_intent",
            title=title,
            verdict="PASS",
            severity="info",
            reason="網頁未要求輸入登入密碼、身分證字號或手機簡訊驗證碼（OTP）。",
        )

    evidence = [f"敏感欄位：{field_text(f) or f.get('type')}" for f in cred_fields[:5]]
    intel = get_intel(data)
    age_days = intel.get("domain_age_days")
    official = is_any_official_domain(host)
    is_https = url.startswith("https://")
    tls_ok = bool(scan.get("tls_valid", True))
    claimed = match_claimed_brands(dom)
    impersonating = bool(claimed and not any(domain_matches_official(host, p.official_domains) for p in claimed))

    if official and is_https and tls_ok:
        return Finding(
            rule_id="SCM-10",
            category="content_intent",
            title=title,
            verdict="PASS",
            severity="info",
            reason=f"已知官方網域（{host}）透過有效 HTTPS 提供登入／驗證欄位。",
            evidence=evidence,
        )

    high_risk_reasons: list[str] = []
    if not is_https:
        high_risk_reasons.append("未使用 HTTPS 加密連線")
    if not tls_ok:
        high_risk_reasons.append("HTTPS 憑證無效")
    if isinstance(age_days, int) and age_days < 180:
        high_risk_reasons.append(f"網域僅註冊 {age_days} 天")
    if has_high_abuse_tld(host) or is_tunnel_host(host) or is_free_hosting_host(host):
        high_risk_reasons.append(f"使用免洗頂級網域或免費託管／穿透平台（{host}）")
    if impersonating:
        high_risk_reasons.append("網頁宣稱身分與真實網域不符")

    if high_risk_reasons:
        return Finding(
            rule_id="SCM-10",
            category="content_intent",
            title=title,
            verdict="FAIL",
            severity="high",
            reason=f"網頁索取密碼、身分證或簡訊 OTP 驗證碼，且同時符合高風險特徵（{'、'.join(high_risk_reasons)}）。",
            evidence=evidence,
        )

    return Finding(
        rule_id="SCM-10",
        category="content_intent",
        title=title,
        verdict="UNKNOWN",
        severity="low",
        reason=f"第三方網頁（{host}）包含帳號密碼或驗證碼欄位，輸入前請確認網站可信度並避免使用常用密碼。",
        evidence=evidence,
    )


def check_scm_11_scam_copy_urgency(data: dict) -> Finding:
    """SCM-11：分析貼上的簡訊／Email 原文與網頁可見內文是否包含典型詐騙話術。"""
    title = "催繳恐嚇與詐騙話術特徵"
    scan = get_scan(data)
    dom = scan.get("dom_summary") or {}
    msg_text = str(data.get("message_text") or "").strip()

    ok, block_reason = is_page_accessible(data)
    page_text = " ".join(
        str(x or "")
        for x in [
            dom.get("title"),
            *(dom.get("headings") or []),
            dom.get("visible_text"),
            *(dom.get("buttons_text") or []),
        ]
    ).strip()

    combined_text = f"{msg_text}\n{page_text}".strip()
    if not combined_text:
        if get_input_mode(data) == "message_only":
            return _not_applicable("SCM-11", title, "無訊息或網頁文字可供分析。")
        return _unknown_blocked("SCM-11", title, f"無法擷取網頁內文進行話術分析：{block_reason}")

    url = get_effective_url(data)
    host = get_hostname(url)
    official = is_any_official_domain(host) if host else None

    matched_scripts: list[str] = []
    evidence: list[str] = []
    for label, pat in _SCAM_SCRIPT_PATTERNS:
        m = pat.search(combined_text)
        if m:
            matched_scripts.append(label)
            evidence.append(f"命中話術（{label}）：「{m.group(0).strip()}」")

    if matched_scripts and not official:
        return Finding(
            rule_id="SCM-11",
            category="content_intent",
            title=title,
            verdict="FAIL",
            severity="high",
            reason=f"訊息或網頁內文出現典型詐騙劇本（{'、'.join(matched_scripts)}），企圖製造急迫感誘導操作。",
            evidence=evidence,
        )

    urg_match = _URGENCY_PRESSURE_RE.search(combined_text)
    if urg_match and not official:
        return Finding(
            rule_id="SCM-11",
            category="content_intent",
            title=title,
            verdict="UNKNOWN",
            severity="low",
            reason=f"內容出現催促或限時字眼（「{urg_match.group(0)}」），建議向官方客服管道查證勿急於點擊。",
            evidence=[f"催促字眼：「{urg_match.group(0)}」"],
        )

    if not ok and get_input_mode(data) != "message_only":
        return _unknown_blocked("SCM-11", title, f"訊息文字暫未命中關鍵字，但網頁遭阻擋無法檢查內文：{block_reason}")

    return Finding(
        rule_id="SCM-11",
        category="content_intent",
        title=title,
        verdict="PASS",
        severity="info",
        reason="訊息與網頁可見文字未檢出包裹補繳、催繳欠費、停權或投資暴利等常見詐騙話術。",
    )


def check_scm_12_social_funnel(data: dict) -> Finding:
    """SCM-12：偵測網頁或訊息是否引導點擊／加入私人 LINE、Telegram 或 WhatsApp。"""
    title = "私人通訊軟體導流"
    scan = get_scan(data)
    dom = scan.get("dom_summary") or {}
    msg_text = str(data.get("message_text") or "")
    visible_text = str(dom.get("visible_text") or "")
    combined_text = f"{msg_text}\n{visible_text}".strip()

    url = get_effective_url(data)
    host = get_hostname(url)
    official = is_any_official_domain(host) if host else None

    social_links = dom.get("social_links") or []
    text_hit = _CHAT_SOLICITATION_TEXT_RE.search(combined_text) if combined_text else None

    if not official and (social_links or text_hit):
        evidence: list[str] = []
        for sl in social_links[:5]:
            evidence.append(f"{sl.get('platform')} 導流連結：{sl.get('href')}（文字：{sl.get('text') or '無'}）")
        if text_hit:
            evidence.append(f"內文引導字眼：「{text_hit.group(0)}」")
        return Finding(
            rule_id="SCM-12",
            category="content_intent",
            title=title,
            verdict="FAIL",
            severity="high",
            reason="頁面或訊息引導加入私人 LINE / Telegram / WhatsApp 聯絡，極常出現於投資、假客服與徵才詐騙。",
            evidence=evidence,
        )

    ok, block_reason = is_page_accessible(data)
    if not ok and get_input_mode(data) != "message_only":
        return _unknown_blocked("SCM-12", title, f"無法檢查網頁內是否藏有通訊軟體導流按鈕：{block_reason}")

    return Finding(
        rule_id="SCM-12",
        category="content_intent",
        title=title,
        verdict="PASS",
        severity="info",
        reason="未偵測到引導加入私人 LINE、Telegram 或 WhatsApp 的詐騙導流連結或話術。",
    )


def check_scm_13_dangerous_download(data: dict) -> Finding:
    """SCM-13：偵測直接下載或誘導下載高風險安裝檔／執行檔（如 .apk / .exe / .mobileconfig）。"""
    title = "危險安裝檔與執行檔誘導"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-13", title, "純文字訊息無連結。")

    scan = get_scan(data)
    url = get_effective_url(data)
    host = get_hostname(url)
    official = is_any_official_domain(host)

    triggered = scan.get("download_triggered")
    dom = scan.get("dom_summary") or {}
    dl_links = dom.get("download_links") or []

    bad_links: list[str] = []
    if DANGEROUS_DOWNLOAD_EXT_RE.search(url):
        bad_links.append(f"網址直接指向可執行／安裝檔：{url}")

    if isinstance(triggered, dict):
        fname = str(triggered.get("filename") or "")
        dl_url = str(triggered.get("url") or "")
        if DANGEROUS_DOWNLOAD_EXT_RE.search(fname) or DANGEROUS_DOWNLOAD_EXT_RE.search(dl_url) or not official:
            bad_links.append(f"自動觸發檔案下載：{fname or dl_url}")

    for item in dl_links:
        href = str(item.get("href") or "")
        fname = str(item.get("filename") or "")
        if DANGEROUS_DOWNLOAD_EXT_RE.search(href) or DANGEROUS_DOWNLOAD_EXT_RE.search(fname):
            bad_links.append(f"頁面提供危險檔案下載：{href}（按鈕：{item.get('text') or fname or '下載'}）")

    if bad_links and not official:
        return Finding(
            rule_id="SCM-13",
            category="content_intent",
            title=title,
            verdict="FAIL",
            severity="high",
            reason="偵測到自動觸發或誘導下載高風險手機安裝檔／電腦執行檔（如 .apk / .exe / .mobileconfig），可能為竊取簡訊與網銀權限之惡意程式。",
            evidence=bad_links[:5],
        )

    ok, block_reason = is_page_accessible(data)
    if not ok:
        return _unknown_blocked("SCM-13", title, f"網頁無法載入，未能檢查頁面內是否藏有下載按鈕：{block_reason}")

    return Finding(
        rule_id="SCM-13",
        category="content_intent",
        title=title,
        verdict="PASS",
        severity="info",
        reason="未偵測到觸發或誘導下載 .apk、.exe、描述檔等高風險檔案。",
    )


def check_scm_14_tls_and_exfiltration(data: dict) -> Finding:
    """SCM-14：檢查憑證異常、未加密明文表單或跨網域敏感表單外送。"""
    title = "連線憑證與跨網域表單外送"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-14", title, "純文字訊息無網頁連線。")

    scan = get_scan(data)
    url = get_effective_url(data)
    host = get_hostname(url)
    tls_valid = bool(scan.get("tls_valid", True))

    if url.startswith("https://") and not tls_valid and host not in LOCAL_HOSTS:
        return Finding(
            rule_id="SCM-14",
            category="content_intent",
            title=title,
            verdict="FAIL",
            severity="high",
            reason=f"目標網站 {host} 的 HTTPS 安全憑證無效、過期或不受系統信任，連線身分無法驗證。",
            evidence=[f"最終網址：{url}", "TLS 憑證驗證：失敗"],
        )

    ok, block_reason = is_page_accessible(data)
    if not ok:
        return _unknown_blocked("SCM-14", title, f"無法檢查表單傳輸目標：{block_reason}")

    dom = scan.get("dom_summary") or {}
    forms = dom.get("forms") or []
    classified = classify_input_fields(dom)
    has_sensitive_inputs = bool(classified["payment_fields"] or classified["credential_fields"])
    page_reg = extract_registrable_domain(host)

    if url.startswith("http://") and (forms or has_sensitive_inputs) and host not in LOCAL_HOSTS:
        return Finding(
            rule_id="SCM-14",
            category="content_intent",
            title=title,
            verdict="FAIL",
            severity="high",
            reason="網頁採用未加密的 HTTP 明文連線卻包含輸入表單或敏感欄位，傳輸過程極易遭竊聽或竄改。",
            evidence=[f"明文網址：{url}", f"表單數：{len(forms)}"],
        )

    for form in forms:
        action = str(form.get("action") or "").strip()
        if not action:
            continue
        act_host = get_hostname(action)
        act_reg = extract_registrable_domain(act_host)
        if action.startswith("http://") and not is_any_official_domain(host):
            if has_sensitive_inputs or form.get("has_password"):
                return Finding(
                    rule_id="SCM-14",
                    category="content_intent",
                    title=title,
                    verdict="FAIL",
                    severity="high",
                    reason="網頁表單設定將敏感輸入資料送往未加密的 http:// 位址，極不安全。",
                    evidence=[f"表單 action：{action}"],
                )
        if (has_sensitive_inputs or form.get("has_password")) and act_reg and page_reg and act_reg != page_reg:
            if not is_any_official_domain(act_host) and act_reg not in _TRUSTED_EMBED_DOMAINS:
                return Finding(
                    rule_id="SCM-14",
                    category="content_intent",
                    title=title,
                    verdict="FAIL",
                    severity="high",
                    reason=f"敏感輸入表單將資料送往不同主網域的第三方伺服器（{act_host}），疑似遭入侵竄改或跨站竊資。",
                    evidence=[f"所在網域：{page_reg}", f"資料送往網域：{act_reg}（{action}）"],
                )

    # 檢查跨來源 iframe 隱藏敏感表單（經由 page.frames 穿透擷取）
    sensitive_all = classified["payment_fields"] + classified["credential_fields"]
    for fld in sensitive_all:
        if not fld.get("cross_origin"):
            continue
        f_url = str(fld.get("frame_url") or "")
        f_host = get_hostname(f_url)
        f_reg = extract_registrable_domain(f_host)
        if f_host and not is_any_official_domain(f_host) and f_reg not in _TRUSTED_EMBED_DOMAINS:
            return Finding(
                rule_id="SCM-14",
                category="content_intent",
                title=title,
                verdict="FAIL",
                severity="high",
                reason=f"網頁於跨來源內嵌框架（iframe：{f_host}）中索取敏感帳號或金融資料，極可能為隱藏釣魚表單。",
                evidence=[f"主頁網域：{page_reg or host}", f"跨來源框架：{f_url or f_host}"],
            )

    # 檢查無 <form> 之 Telegram Bot / Discord Webhook / 跨網域腳本外送端點
    if not is_any_official_domain(host):
        for ep in dom.get("suspicious_endpoints") or []:
            if not isinstance(ep, dict):
                continue
            kind = str(ep.get("kind") or "")
            endpoint = str(ep.get("endpoint") or "")
            ep_host = str(ep.get("hostname") or get_hostname(endpoint))
            ep_reg = extract_registrable_domain(ep_host)
            if kind in ("telegram_bot", "discord_webhook"):
                return Finding(
                    rule_id="SCM-14",
                    category="content_intent",
                    title=title,
                    verdict="FAIL",
                    severity="high",
                    reason="網頁前端腳本內含將資料外送至 Telegram Bot 或 Discord Webhook 的端點，為無後端釣魚套件典型竊資手法。",
                    evidence=[f"端點類型：{kind}", f"偵測位址：{endpoint}"],
                )
            if kind == "script_post_endpoint" and (has_sensitive_inputs or forms) and ep_reg and page_reg and ep_reg != page_reg:
                if not is_any_official_domain(ep_host) and ep_reg not in _TRUSTED_EMBED_DOMAINS:
                    return Finding(
                        rule_id="SCM-14",
                        category="content_intent",
                        title=title,
                        verdict="FAIL",
                        severity="high",
                        reason=f"網頁包含輸入欄位且前端腳本設定以非唯讀請求送往跨網域位址（{ep_host}），疑似跨站竊資。",
                        evidence=[f"所在網域：{page_reg}", f"腳本外送位址：{endpoint}"],
                    )

    # 檢查沙盒實際攔截到的高風險自動 POST 外送（排除一般廣告／統計分析請求）
    if not is_any_official_domain(host):
        for blk in scan.get("blocked_requests") or []:
            if not isinstance(blk, dict):
                continue
            b_method = str(blk.get("method") or "").upper()
            b_url = str(blk.get("url") or "")
            b_low = b_url.lower()
            if b_method and b_method not in ("POST", "PUT", "PATCH"):
                continue
            if "api.telegram.org/bot" in b_low or "discord.com/api/webhooks" in b_low or "discordapp.com/api/webhooks" in b_low:
                return Finding(
                    rule_id="SCM-14",
                    category="content_intent",
                    title=title,
                    verdict="FAIL",
                    severity="high",
                    reason="沙盒攔截到網頁自動對 Telegram Bot／Discord Webhook 發出資料送出請求。",
                    evidence=[f"已攔截請求：{b_url}"],
                )
            b_host = get_hostname(b_url)
            b_reg = extract_registrable_domain(b_host)
            if has_sensitive_inputs and b_host and b_reg != page_reg and not is_any_official_domain(b_host):
                if has_high_abuse_tld(b_host) or is_tunnel_host(b_host) or is_ip_address(b_host):
                    return Finding(
                        rule_id="SCM-14",
                        category="content_intent",
                        title=title,
                        verdict="FAIL",
                        severity="high",
                        reason=f"含敏感欄位的頁面企圖自動發送 {b_method or 'POST'} 請求至高風險跨網域位址（{b_host}）。",
                        evidence=[f"已攔截請求：{b_url}"],
                    )

    if url.startswith("http://") and host not in LOCAL_HOSTS:
        return Finding(
            rule_id="SCM-14",
            category="content_intent",
            title=title,
            verdict="UNKNOWN",
            severity="low",
            reason="網站使用未加密的 HTTP 連線（雖無表單，仍切勿於此頁面提供個人資料）。",
            evidence=[f"網址：{url}"],
        )

    return Finding(
        rule_id="SCM-14",
        category="content_intent",
        title=title,
        verdict="PASS",
        severity="info",
        reason="HTTPS 連線憑證有效，且未發現明文送出表單或跨網域竊取敏感欄位。",
    )
