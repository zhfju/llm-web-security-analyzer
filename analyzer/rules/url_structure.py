"""維度 B：網址結構與跳轉偽裝檢查規則（SCM-04 ~ SCM-07）。"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit

from analyzer.models import Finding
from analyzer.rules.brands import (
    BRAND_PROFILES,
    domain_matches_official,
    extract_registrable_domain,
    is_any_official_domain,
    normalize_leetspeak,
)
from analyzer.rules.helpers import (
    SHORTENER_DOMAINS,
    get_effective_url,
    get_hostname,
    get_input_mode,
    get_scan,
    is_ip_address,
)
from analyzer.url_guard import LOCAL_HOSTS


def _not_applicable(rule_id: str, title: str, reason: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        category="url_structure",
        title=title,
        verdict="N/A",
        severity="info",
        reason=reason,
    )


def _decode_punycode_labels(host: str) -> tuple[bool, str, set[str]]:
    has_xn = any(lbl.startswith("xn--") for lbl in host.split("."))
    try:
        decoded = host.encode("ascii").decode("idna")
    except Exception:
        decoded = host
    scripts: set[str] = set()
    for ch in decoded:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        elif "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name or "HANGUL" in name:
            scripts.add("CJK")
        else:
            scripts.add("OTHER")
    return has_xn, decoded, scripts


def check_scm_04_idn_homograph(data: dict) -> Finding:
    """SCM-04：檢查 IDN / Punycode 同形異字與混用字集偽裝。"""
    title = "同形異字與字集混淆"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-04", title, "純文字訊息無網址。")

    scan = get_scan(data)
    urls = [str(scan.get("input_url") or ""), get_effective_url(data)]
    for u in urls:
        host = get_hostname(u)
        if not host:
            continue
        has_xn, decoded, scripts = _decode_punycode_labels(host)
        mixed_latin_lookalike = ("LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts))
        non_ascii_spoof = has_xn and bool(scripts & {"CYRILLIC", "GREEK", "OTHER"})
        if mixed_latin_lookalike or non_ascii_spoof:
            return Finding(
                rule_id="SCM-04",
                category="url_structure",
                title=title,
                verdict="FAIL",
                severity="high",
                reason=f"網域包含 Punycode 編碼與易混淆的非拉丁字母（{host} → {decoded}），屬於典型同形異字視覺偽裝攻擊。",
                evidence=[f"原始主機：{host}", f"還原顯示：{decoded}", f"偵測字集：{', '.join(sorted(scripts))}"],
            )
        if has_xn:
            return Finding(
                rule_id="SCM-04",
                category="url_structure",
                title=title,
                verdict="UNKNOWN",
                severity="low",
                reason=f"網域為國際化網域名稱（{host} → {decoded}），請確認是否為預期之中文或非英文網站。",
                evidence=[f"原始主機：{host}", f"還原顯示：{decoded}"],
            )

    return Finding(
        rule_id="SCM-04",
        category="url_structure",
        title=title,
        verdict="PASS",
        severity="info",
        reason="網址為標準 ASCII 網域字元，未偵測到 Punycode 或混用字母偽裝。",
    )


def _levenshtein_one(a: str, b: str) -> bool:
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    shorter, longer = (a, b) if len(a) < len(b) else (b, a)
    i = j = diffs = 0
    while i < len(shorter) and j < len(longer):
        if shorter[i] != longer[j]:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
        else:
            i += 1
            j += 1
    return True


def check_scm_05_brand_typosquatting(data: dict) -> Finding:
    """SCM-05：檢查網域名稱是否仿冒知名官方機構或存在數字代字母拼字混淆。"""
    title = "品牌拼字混淆與冒名網域"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-05", title, "純文字訊息無網址。")

    url = get_effective_url(data)
    host = get_hostname(url)
    if not host or is_ip_address(host):
        return Finding(
            rule_id="SCM-05",
            category="url_structure",
            title=title,
            verdict="PASS",
            severity="info",
            reason="目標未包含仿冒特定品牌的網域字樣。",
        )

    if is_any_official_domain(host):
        return Finding(
            rule_id="SCM-05",
            category="url_structure",
            title=title,
            verdict="PASS",
            severity="info",
            reason=f"{host} 為已驗證之官方機構或品牌正式網域。",
        )

    reg_domain = extract_registrable_domain(host)
    # 若子網域直接嵌入完整官方網域（交由 SCM-06 判定），僅檢查註冊主網域與其餘標籤以免與 SCM-06 重疊
    subdomain_prefix = host[: -(len(reg_domain) + 1)] if host != reg_domain else ""
    has_embedded_official_fqdn = any(
        off in subdomain_prefix
        for p in BRAND_PROFILES
        if not domain_matches_official(host, p.official_domains)
        for off in p.official_domains
    )
    target_for_tokens = reg_domain if has_embedded_official_fqdn else host
    norm_host = normalize_leetspeak(target_for_tokens)
    sld_raw = reg_domain.split(".", 1)[0].lower()
    sld_norm = normalize_leetspeak(sld_raw)

    for profile in BRAND_PROFILES:
        if domain_matches_official(host, profile.official_domains):
            continue
        # 1. 命中品牌偽冒關鍵字（含 leetspeak 還原）
        for token in profile.domain_tokens:
            if token in norm_host:
                return Finding(
                    rule_id="SCM-05",
                    category="url_structure",
                    title=title,
                    verdict="FAIL",
                    severity="high",
                    reason=f"網域 {host} 包含仿冒「{profile.display_name}」的混淆字樣（{token}），但並非其官方網域（{', '.join(profile.official_domains[:2])}）。",
                    evidence=[f"可疑網域：{host}", f"對應正牌官網：{', '.join(profile.official_domains[:2])}"],
                )
        # 2. SLD 與已知官方主網域高度相似（例如 sh0pee vs shopee、g00gle vs google、cathaybk 差 1 字元）
        for off in profile.official_domains:
            off_sld = off.split(".", 1)[0].lower()
            if len(off_sld) >= 5 and (sld_norm == off_sld or _levenshtein_one(sld_raw, off_sld)):
                return Finding(
                    rule_id="SCM-05",
                    category="url_structure",
                    title=title,
                    verdict="FAIL",
                    severity="high",
                    reason=f"主網域 {reg_domain} 與「{profile.display_name}」官方網域（{off}）拼字極度相似（疑似字母替換混淆），但實質為不同網域。",
                    evidence=[f"可疑主網域：{reg_domain}", f"正牌官方網域：{off}"],
                )

    return Finding(
        rule_id="SCM-05",
        category="url_structure",
        title=title,
        verdict="PASS",
        severity="info",
        reason=f"網域 {host} 未檢出針對常見銀行、政府或大型平台的拼字混淆仿冒。",
    )


def check_scm_06_subdomain_ip_port(data: dict) -> Finding:
    """SCM-06：檢查 @ 欺騙、子網域障眼法、純 IP 位址與異常連接埠。"""
    title = "子網域障眼法與異常位址"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-06", title, "純文字訊息無網址。")

    scan = get_scan(data)
    url = get_effective_url(data)
    input_url = str(scan.get("input_url") or "")

    for candidate in (input_url, url):
        if not candidate:
            continue
        try:
            parts = urlsplit(candidate)
            port = parts.port
        except ValueError:
            continue

        if parts.username or parts.password or "@" in (parts.netloc or ""):
            return Finding(
                rule_id="SCM-06",
                category="url_structure",
                title=title,
                verdict="FAIL",
                severity="high",
                reason="網址包含「@」帳號障眼法，實際連線目的地為 @ 後方的陌生伺服器。",
                evidence=[f"可疑網址：{candidate}"],
            )

        host = (parts.hostname or "").strip().lower()
        if not host:
            continue

        if is_ip_address(host) and host not in LOCAL_HOSTS:
            return Finding(
                rule_id="SCM-06",
                category="url_structure",
                title=title,
                verdict="FAIL",
                severity="high",
                reason=f"公開連結直接使用純數字 IP 位址（{host}）而非正式網域名稱，正規政府、銀行與購物網站絕不會這樣提供服務。",
                evidence=[f"IP 位址：{host}"],
            )

        if port is not None and port not in (80, 443) and host not in LOCAL_HOSTS:
            return Finding(
                rule_id="SCM-06",
                category="url_structure",
                title=title,
                verdict="FAIL",
                severity="high",
                reason=f"網址使用非常規連接埠（:{port}），常見於臨時架設或滲透測試之釣魚伺服器。",
                evidence=[f"主機與埠號：{host}:{port}"],
            )

    host = get_hostname(url)
    reg_domain = extract_registrable_domain(host)
    if host and reg_domain and host != reg_domain:
        subdomain_prefix = host[: -(len(reg_domain) + 1)]
        # 檢查子網域前綴是否偷塞了官方機構的名稱或完整域名（如 post.gov.tw.evil-pay.com）
        for profile in BRAND_PROFILES:
            if domain_matches_official(host, profile.official_domains):
                continue
            for off in profile.official_domains:
                off_sld = off.split(".", 1)[0].lower()
                if off in subdomain_prefix or (len(off_sld) >= 5 and re.search(rf"(?:^|[.-]){re.escape(off_sld)}(?:$|[.-])", subdomain_prefix)):
                    return Finding(
                        rule_id="SCM-06",
                        category="url_structure",
                        title=title,
                        verdict="FAIL",
                        severity="high",
                        reason=f"網址把「{profile.display_name}」相關字樣放在前面的子網域當掩護，真正控制此網站的後段主網域是 {reg_domain}。",
                        evidence=[f"完整主機：{host}", f"真實主網域：{reg_domain}", f"正牌官網：{', '.join(profile.official_domains[:2])}"],
                    )

        labels = [p for p in host.split(".") if p]
        if len(labels) >= 5 and host not in LOCAL_HOSTS:
            return Finding(
                rule_id="SCM-06",
                category="url_structure",
                title=title,
                verdict="UNKNOWN",
                severity="low",
                reason=f"網域包含過多子網域層級（{len(labels)} 層），請確認真實主網域 {reg_domain} 是否可信。",
                evidence=[f"完整主機：{host}", f"真實主網域：{reg_domain}"],
            )

    return Finding(
        rule_id="SCM-06",
        category="url_structure",
        title=title,
        verdict="PASS",
        severity="info",
        reason="網址未包含 @ 欺騙、純 IP、異常埠號或偽裝子網域結構。",
    )


def check_scm_07_shortener_and_redirects(data: dict) -> Finding:
    """SCM-07：檢查短網址隱藏與跨主網域跳轉鏈。"""
    title = "短網址與跨網域跳轉"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-07", title, "純文字訊息無網址。")

    scan = get_scan(data)
    input_url = str(scan.get("input_url") or "")
    final_url = str(scan.get("final_url") or input_url)
    chain = scan.get("redirect_chain") or []

    in_host = get_hostname(input_url)
    fin_host = get_hostname(final_url)
    in_reg = extract_registrable_domain(in_host)
    fin_reg = extract_registrable_domain(fin_host)

    used_shortener = in_host in SHORTENER_DOMAINS or in_reg in SHORTENER_DOMAINS
    cross_domain_redirect = bool(in_reg and fin_reg and in_reg != fin_reg)
    hop_hosts = [get_hostname(str(h.get("url") or "")) for h in chain]
    hop_shortener = any(h in SHORTENER_DOMAINS or extract_registrable_domain(h) in SHORTENER_DOMAINS for h in hop_hosts if h)

    if used_shortener or hop_shortener or cross_domain_redirect:
        evidence = [f"原始連結：{input_url}", f"最終落點：{final_url}", f"跳轉次數：{len(chain)} 次"]
        official = is_any_official_domain(fin_host)
        if official:
            return Finding(
                rule_id="SCM-07",
                category="url_structure",
                title=title,
                verdict="UNKNOWN",
                severity="low",
                reason=f"連結經過短網址或跨網域跳轉，但最終落點為已知官方網域（{fin_host}）；仍建議自行核對完整網址。",
                evidence=evidence,
            )
        return Finding(
            rule_id="SCM-07",
            category="url_structure",
            title=title,
            verdict="FAIL",
            severity="medium",
            reason=f"連結透過短網址或跨網域跳轉隱藏真正目的地，最終將您帶往非官方網域 {fin_host}。",
            evidence=evidence,
        )

    return Finding(
        rule_id="SCM-07",
        category="url_structure",
        title=title,
        verdict="PASS",
        severity="info",
        reason=f"未經由短網址遮掩或跨主網域跳轉（主網域維持為 {fin_reg or fin_host}）。",
    )
