"""使用者輸入解析模組：支援「單純貼上網址」或「整則簡訊／Email／LINE 訊息直接貼上」。

長輩在手機或信箱收到可疑訊息時，最自然的動作是「整段複製貼上」，例如：
  【中華郵政】您的包裹因地址不詳暫停派送，請立即確認並補繳運費 reurl.cc/9vK2xX 逾期退回。

本模組負責：
1. 從任意混合中英文的訊息中精準抽出網址（支援含 http(s):// 及簡訊常見省略協定的裸網域短網址），
   並自動剝除黏在網址尾端的中文全形標點符號（如「。，、！？）」】」）。
2. 分離「訊息文字話術 (message_text)」與「待檢測網址 (target_url)」，讓後續規則引擎與 LLM
   能同時比對「簡訊怎麼騙你點」與「點進去後的網頁實際長怎樣」。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from urllib.parse import urlsplit

from analyzer.rules.brands import (
    BRAND_PROFILES,
    domain_matches_official,
    extract_registrable_domain,
    is_any_official_domain,
    normalize_leetspeak,
)
from analyzer.rules.helpers import (
    DANGEROUS_DOWNLOAD_EXT_RE,
    HIGH_ABUSE_TLDS,
    SHORTENER_DOMAINS,
    TUNNEL_SUFFIXES,
    is_ip_address,
)

# 明確帶有 http:// 或 https:// 的網址（排除空白、引號、全形標點與常見括號結尾）
_EXPLICIT_URL_RE = re.compile(
    r"https?://[^\s<>\"'`\u3000\u3001\u3002\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\u300c\u300d\u300e\u300f\u3010\u3011]+",
    re.IGNORECASE,
)

# 簡訊常見省略 https:// 的裸網域連結（需含合法多字元 TLD 或 IPv4，且不可緊接在 @ 後方以免把 Email 信箱誤判成網址）
_BARE_URL_RE = re.compile(
    r"(?<![A-Za-z0-9@._%+-])"
    r"((?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:xn--[A-Za-z0-9]{2,24}|[A-Za-z]{2,18})|"
    r"(?:\d{1,3}\.){3}\d{1,3})"
    r"(?::\d{2,5})?"
    r"(?:/[^\s<>\"'`\u3000\u3001\u3002\uff01\uff08\uff09\uff0c\uff1b\uff1f\u300c\u300d\u300e\u300f\u3010\u3011]*)?)",
    re.IGNORECASE,
)

_TRAILING_PUNCT = ".,;:!?)]}>'\"。，、；：！？）」』】》〉…"

# 避免將常見檔案副檔名（例如說明文字中的 report.pdf、image.png）誤認成裸網域
_NON_DOMAIN_TLDS = {
    "pdf", "png", "jpg", "jpeg", "gif", "svg", "webp", "docx", "xlsx", "pptx",
    "txt", "csv", "json", "yaml", "yml", "py", "js", "css", "html", "exe", "apk",
}


@dataclass
class ParsedUserInput:
    """解析後的輸入結構。"""

    raw_text: str
    input_mode: str  # "url_only" | "message_with_url" | "message_only" | "invalid"
    primary_url: str | None = None
    extracted_urls: list[str] = field(default_factory=list)
    message_text: str = ""
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _clean_candidate_url(raw_candidate: str) -> str:
    cleaned = raw_candidate.strip().rstrip(_TRAILING_PUNCT)
    # 若網址尾端有多餘的右括號且左括號數量不足，剝除多餘右括號
    while cleaned.endswith(")") and cleaned.count(")") > cleaned.count("("):
        cleaned = cleaned[:-1].rstrip(_TRAILING_PUNCT)
    return cleaned


def _normalize_with_scheme(candidate: str) -> str | None:
    if not candidate:
        return None
    with_scheme = candidate if re.match(r"^https?://", candidate, re.IGNORECASE) else f"https://{candidate}"
    try:
        parts = urlsplit(with_scheme)
        _ = parts.port  # 觸發無效埠號檢查
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https"):
        return None
    host = (parts.hostname or "").strip().lower()
    if not host:
        return None
    if host not in {"localhost", "127.0.0.1", "::1"} and "." not in host:
        return None
    return with_scheme


def _score_url_suspicion(url: str) -> int:
    """對從同一段訊息抽出的多個網址進行 0ms 靜態風險預評分，確保藏在正牌官網後方的可疑連結優先被檢測。"""
    try:
        parts = urlsplit(url)
    except ValueError:
        return 0
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        return 0

    score = 0
    if is_any_official_domain(host):
        score -= 5
    else:
        score += 2

    if DANGEROUS_DOWNLOAD_EXT_RE.search(url):
        score += 10
    if parts.username or "@" in (parts.netloc or ""):
        score += 9
    if is_ip_address(host):
        score += 9
    if any(lbl.startswith("xn--") for lbl in host.split(".")):
        score += 9
    if any(host == suf or host.endswith("." + suf) for suf in TUNNEL_SUFFIXES):
        score += 9

    reg = extract_registrable_domain(host)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in HIGH_ABUSE_TLDS and not is_any_official_domain(host):
        score += 8
    if host in SHORTENER_DOMAINS or reg in SHORTENER_DOMAINS:
        score += 6

    if not is_any_official_domain(host):
        norm = normalize_leetspeak(host)
        for p in BRAND_PROFILES:
            if not domain_matches_official(host, p.official_domains) and any(tok in norm for tok in p.domain_tokens):
                score += 8
                break

    if parts.scheme.lower() == "http":
        score += 1
    return score


def parse_user_input(raw_text: str) -> ParsedUserInput:
    """解析使用者貼上的內容（支援純網址、含網址之簡訊／Email、或無網址之純文字可疑訊息）。"""
    text = (raw_text or "").strip()
    if not text:
        return ParsedUserInput(
            raw_text="",
            input_mode="invalid",
            error="請貼上您收到的可疑連結，或直接把整則簡訊、Email 內容貼進來。",
        )

    # 若使用者單純貼上一個明確含不支援協定的字串（如 javascript:... 或 ftp://...）
    if re.match(r"^[a-z][a-z0-9+.-]*://", text, re.IGNORECASE) and not re.match(r"^https?://", text, re.IGNORECASE):
        if " " not in text and "\n" not in text:
            return ParsedUserInput(
                raw_text=text,
                input_mode="invalid",
                error="只支援檢查 http:// 或 https:// 網頁連結。",
            )

    found_urls: list[str] = []
    matched_spans: list[tuple[int, int]] = []

    # 1. 優先抽取明確含有 http:// 或 https:// 的連結
    for m in _EXPLICIT_URL_RE.finditer(text):
        cleaned = _clean_candidate_url(m.group(0))
        norm = _normalize_with_scheme(cleaned)
        if norm:
            if norm not in found_urls:
                found_urls.append(norm)
            matched_spans.append(m.span())

    # 2. 若未找到或訊息內另有省略 https:// 的簡訊短網址／網域
    def _overlaps(span: tuple[int, int]) -> bool:
        return any(not (span[1] <= s[0] or span[0] >= s[1]) for s in matched_spans)

    for m in _BARE_URL_RE.finditer(text):
        if _overlaps(m.span()):
            continue
        cleaned = _clean_candidate_url(m.group(1))
        host_part = cleaned.split("/", 1)[0].split(":", 1)[0].lower()
        tld = host_part.rsplit(".", 1)[-1] if "." in host_part else ""
        # 若無路徑且結尾像是普通檔名（如 a.pdf），跳過
        if "/" not in cleaned and not tld.isdigit() and tld in _NON_DOMAIN_TLDS:
            continue
        norm = _normalize_with_scheme(cleaned)
        if norm and norm not in found_urls:
            found_urls.append(norm)
            matched_spans.append(m.span())

    # 測試環境支援 localhost / 127.0.0.1 裸輸入（如 127.0.0.1:8765/fake-post）
    if not found_urls and " " not in text and "\n" not in text:
        single_norm = _normalize_with_scheme(_clean_candidate_url(text))
        if single_norm:
            found_urls.append(single_norm)

    if found_urls:
        # 若同一則訊息含多個網址，依風險優先度穩定排序，避免前面放正牌官網掩護後方的短網址／釣魚連結
        if len(found_urls) > 1:
            found_urls = sorted(found_urls, key=_score_url_suspicion, reverse=True)

        # 判斷是否除了網址以外還有簡訊／Email 敘述文字
        stripped_msg = text
        for m_start, m_end in sorted(matched_spans, reverse=True):
            stripped_msg = stripped_msg[:m_start] + " " + stripped_msg[m_end:]
        residual = re.sub(r"[\s\W_]+", "", stripped_msg, flags=re.UNICODE)
        has_message_context = len(residual) >= 4

        return ParsedUserInput(
            raw_text=text,
            input_mode="message_with_url" if has_message_context else "url_only",
            primary_url=found_urls[0],
            extracted_urls=found_urls,
            message_text=text if has_message_context else "",
        )

    # 沒有抽出任何網址：若文字夠長（如純文字詐騙簡訊要求回電或加 LINE ID），進入純訊息話術判讀模式
    compact_len = len(re.sub(r"\s+", "", text))
    if compact_len >= 10:
        return ParsedUserInput(
            raw_text=text,
            input_mode="message_only",
            primary_url=None,
            extracted_urls=[],
            message_text=text,
        )

    return ParsedUserInput(
        raw_text=text,
        input_mode="invalid",
        error="找不到可檢查的網址。請貼上完整連結（如 https://example.com），或直接貼上整則簡訊／Email 內容。",
    )
