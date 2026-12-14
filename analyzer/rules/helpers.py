"""防詐騙規則共用解析與判定輔助函式。"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from analyzer.rules.brands import (
    BRAND_PROFILES,
    BrandProfile,
    domain_matches_official,
    extract_registrable_domain,
    is_any_official_domain,
)

SHORTENER_DOMAINS: set[str] = {
    "reurl.cc",
    "bit.ly",
    "tinyurl.com",
    "pse.is",
    "ppt.cc",
    "risu.io",
    "lin.ee",
    "t.co",
    "goo.gl",
    "shorturl.at",
    "cutt.ly",
    "is.gd",
    "ow.ly",
    "tiny.cc",
    "aka.ms",
    "rb.gy",
    "surl.li",
    "lurl.cc",
    "myppt.cc",
    "lihi1.com",
    "lihi2.com",
    "lihi3.com",
    "kutt.it",
}

HIGH_ABUSE_TLDS: set[str] = {
    "top", "xyz", "icu", "vip", "cfd", "sbs", "cyou", "buzz",
    "click", "tk", "ml", "ga", "cf", "gq", "loan", "work",
    "xin", "fit", "rest", "bar", "mom", "quest",
}

TUNNEL_SUFFIXES: tuple[str, ...] = (
    "trycloudflare.com",
    "ngrok-free.app",
    "ngrok.io",
    "ngrok.app",
    "loca.lt",
    "serveo.net",
)

FREE_HOSTING_SUFFIXES: tuple[str, ...] = (
    "pages.dev",
    "vercel.app",
    "web.app",
    "firebaseapp.com",
    "netlify.app",
    "github.io",
    "gitlab.io",
    "workers.dev",
    "onrender.com",
    "herokuapp.com",
    "sites.google.com",
    "blogspot.com",
    "wixsite.com",
    "weebly.com",
    "notion.site",
    "forms.gle",
)

DANGEROUS_DOWNLOAD_EXT_RE = re.compile(
    r"\.(apk|exe|msi|bat|cmd|scr|vbs|dmg|pkg|mobileconfig|ipa)(?:$|[?#])",
    re.IGNORECASE,
)

_CREDIT_CARD_RE = re.compile(
    r"(cc-number|cc-exp|cc-csc|cc-name|card[-_ ]?(?:number|num|no|holder|exp)|"
    r"credit[-_ ]?card|debit[-_ ]?card|\bcvv\b|\bcvc\b|\bcsc\b|"
    r"卡號|信用卡|金融卡|安全碼|後三碼|有效期限|有效期|銀行帳號|帳戶號碼|匯款帳號|轉帳帳號)",
    re.IGNORECASE,
)

_CREDENTIAL_OTP_RE = re.compile(
    r"(current-password|new-password|one-time-code|\bpassword\b|\bpasswd\b|\bpwd\b|"
    r"\botp\b|sms[-_ ]?code|national[-_ ]?id|id[-_ ]?number|"
    r"密碼|身分證|身份證|手機驗證碼|簡訊驗證碼|動態碼|驗證碼|驗証碼)",
    re.IGNORECASE,
)

_CAPTCHA_ONLY_RE = re.compile(r"(captcha|圖形驗證|圖片驗證)", re.IGNORECASE)

_SEARCH_FIELD_RE = re.compile(r"^(q|query|search|keyword|s)$|搜尋|search", re.IGNORECASE)


def get_scan(data: dict) -> dict:
    return data.get("scan") if isinstance(data.get("scan"), dict) else data


def get_intel(data: dict) -> dict:
    intel = data.get("domain_intel") if isinstance(data.get("domain_intel"), dict) else {}
    scan = get_scan(data)
    sim = scan.get("simulated_intel") if isinstance(scan.get("simulated_intel"), dict) else {}
    if sim:
        merged = dict(intel)
        for k, v in sim.items():
            if v is not None:
                merged[k] = v
        return merged
    return intel


def get_input_mode(data: dict) -> str:
    return str(data.get("input_mode") or "url_only")


def get_effective_url(data: dict) -> str:
    scan = get_scan(data)
    return str(scan.get("final_url") or scan.get("input_url") or "")


def get_hostname(url: str) -> str:
    if not url:
        return ""
    try:
        return (urlsplit(url).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""


def is_ip_address(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_page_accessible(data: dict) -> tuple[bool, str]:
    scan = get_scan(data)
    if scan.get("error"):
        return False, f"網頁連線失敗（{scan['error']}）"
    comp = str(data.get("audit_completeness") or scan.get("audit_completeness") or "COMPLETE")
    if comp in ("LIMITED", "FAILED"):
        reason = data.get("completeness_reason") or "目標網站回傳阻擋或錯誤頁，無法取得完整網頁內容"
        return False, str(reason)
    return True, ""


def field_text(field: dict) -> str:
    parts = [
        str(field.get("name") or ""),
        str(field.get("id") or ""),
        str(field.get("placeholder") or ""),
        str(field.get("autocomplete") or ""),
        str(field.get("aria_label") or ""),
        str(field.get("label") or ""),
    ]
    return " ".join(p for p in parts if p).strip()


def classify_input_fields(dom: dict) -> dict[str, list[dict]]:
    """將頁面 <input> 精準分類為付款金融欄位與帳密／身分／OTP 欄位（排除搜尋框與圖形驗證碼）。"""
    fields = dom.get("input_fields") or []
    payment_fields: list[dict] = []
    credential_fields: list[dict] = []

    for f in fields:
        if not isinstance(f, dict):
            continue
        ftype = str(f.get("type") or "").lower()
        txt = field_text(f)
        if ftype == "search" or (_SEARCH_FIELD_RE.search(txt) and ftype != "password"):
            continue

        if _CREDIT_CARD_RE.search(txt):
            payment_fields.append(f)

        if ftype == "password":
            credential_fields.append(f)
        elif _CREDENTIAL_OTP_RE.search(txt):
            # 排除單純的表單圖形驗證碼 (CAPTCHA)
            if _CAPTCHA_ONLY_RE.search(txt) and not re.search(r"簡訊|手機|otp|sms|動態", txt, re.IGNORECASE):
                continue
            credential_fields.append(f)

    return {
        "payment_fields": payment_fields,
        "credential_fields": credential_fields,
    }


def is_free_hosting_host(host: str) -> bool:
    return any(host == suf or host.endswith("." + suf) for suf in FREE_HOSTING_SUFFIXES)


def is_tunnel_host(host: str) -> bool:
    return any(host == suf or host.endswith("." + suf) for suf in TUNNEL_SUFFIXES)


def has_high_abuse_tld(host: str) -> bool:
    if not host or "." not in host or is_ip_address(host):
        return False
    tld = host.rsplit(".", 1)[-1].lower()
    return tld in HIGH_ABUSE_TLDS


def match_claimed_brands(dom: dict) -> list[BrandProfile]:
    """從頁面標題、OG 名稱與主標題比對是否宣稱特定知名機構身分。"""
    title_candidates = " ".join(
        str(x or "")
        for x in [
            dom.get("og_site_name"),
            dom.get("title"),
            dom.get("og_title"),
            *(dom.get("headings") or [])[:3],
            *(dom.get("images_alt") or [])[:5],
        ]
    ).lower()
    if not title_candidates.strip():
        return []

    matched: list[BrandProfile] = []
    for profile in BRAND_PROFILES:
        for kw in profile.claim_keywords:
            if kw.lower() in title_candidates:
                matched.append(profile)
                break
    return matched


_EDITORIAL_CONTEXT_RE = re.compile(
    r"(新聞|報導|防詐|反詐|宣導|提醒民眾|教學|指南|筆記|心得|評測|比較|維基百科|百科全書)",
    re.IGNORECASE,
)

_ACTION_BUTTON_RE = re.compile(
    r"(登入|登錄|驗證|認證|繳費|付款|支付|確認地址|重新配送|領取|申請|立即查詢|更新資料|綁定|login|sign\s*in|verify|pay)",
    re.IGNORECASE,
)


def is_editorial_brand_mention(dom: dict) -> bool:
    """區分純報導／防詐心得文章與真正假冒官網：無表單、無誘導按鈕且標題為報導／教學語氣。"""
    classified = classify_input_fields(dom)
    has_forms = bool(
        classified["payment_fields"]
        or classified["credential_fields"]
        or int(dom.get("forms_count") or 0) > 0
    )
    buttons_joined = " ".join(dom.get("buttons_text") or [])
    has_cta = bool(_ACTION_BUTTON_RE.search(buttons_joined))
    title_str = f"{dom.get('title') or ''} {dom.get('og_title') or ''}"
    return not has_forms and not has_cta and bool(_EDITORIAL_CONTEXT_RE.search(title_str))


def has_sensitive_context_or_impersonation(data: dict) -> bool:
    """判斷頁面是否涉及敏感表單、或疑似冒名／詐騙意圖（用於避免誤判單純部落格）。"""
    scan = get_scan(data)
    dom = scan.get("dom_summary") or {}
    classified = classify_input_fields(dom)
    if classified["payment_fields"] or classified["credential_fields"]:
        return True
    if int(dom.get("password_inputs_count") or 0) > 0:
        return True
    eff_url = get_effective_url(data)
    host = get_hostname(eff_url)
    claimed = match_claimed_brands(dom)
    if claimed and not any(domain_matches_official(host, p.official_domains) for p in claimed):
        if not is_editorial_brand_mention(dom):
            return True
    return False
