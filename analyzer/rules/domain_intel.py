"""維度 A：網域生命週期、外部威脅情資與網域信譽規則（SCM-01 ~ SCM-03）。"""

from __future__ import annotations

import re

from analyzer.models import Finding
from analyzer.rules.brands import extract_registrable_domain, is_any_official_domain
from analyzer.rules.helpers import (
    FREE_HOSTING_SUFFIXES,
    HIGH_ABUSE_TLDS,
    TUNNEL_SUFFIXES,
    get_effective_url,
    get_hostname,
    get_input_mode,
    get_intel,
    get_scan,
    has_high_abuse_tld,
    has_sensitive_context_or_impersonation,
    is_free_hosting_host,
    is_ip_address,
    is_tunnel_host,
)
from analyzer.url_guard import LOCAL_HOSTS


def _not_applicable(rule_id: str, title: str, reason: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        category="domain_intel",
        title=title,
        verdict="N/A",
        severity="info",
        reason=reason,
    )


def check_scm_01_domain_age(data: dict) -> Finding:
    """SCM-01：檢查最終目標網域註冊天數（NRD 偵測）。"""
    title = "網域註冊天數"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-01", title, "使用者僅貼上純文字訊息，無網址可供查詢網域年齡。")

    url = get_effective_url(data)
    host = get_hostname(url)
    if not host or is_ip_address(host):
        return _not_applicable("SCM-01", title, "目標為純 IP 位址或缺少有效網域名稱（無 WHOIS/RDAP 註冊年齡紀錄）。")

    intel = get_intel(data)
    age_days = intel.get("domain_age_days")
    creation_date = intel.get("creation_date")
    source = intel.get("domain_age_source") or "RDAP / WHOIS"
    reg_domain = intel.get("registrable_domain") or extract_registrable_domain(host)

    if host in LOCAL_HOSTS and age_days is None:
        return _not_applicable("SCM-01", title, "目標為本機測試位址，略過網域年齡查詢。")

    cert = intel.get("https_certificate") if isinstance(intel.get("https_certificate"), dict) else None
    cert_note = (
        f"TLS 憑證簽發於 {cert.get('not_before')}（簽發商：{cert.get('issuer') or '未知'}）"
        if cert and cert.get("not_before")
        else None
    )

    if isinstance(age_days, int):
        evidence = [f"主網域：{reg_domain}", f"註冊日期：{creation_date or '未知'}（已註冊 {age_days} 天，來源：{source}）"]
        if cert_note:
            evidence.append(cert_note)

        if age_days < 30:
            return Finding(
                rule_id="SCM-01",
                category="domain_intel",
                title=title,
                verdict="FAIL",
                severity="high",
                reason=f"最終網域 {reg_domain} 僅註冊 {age_days} 天（未滿 30 天），極高機率為免洗詐騙網域。",
                evidence=evidence,
            )
        if age_days <= 180:
            return Finding(
                rule_id="SCM-01",
                category="domain_intel",
                title=title,
                verdict="UNKNOWN",
                severity="medium",
                reason=f"最終網域 {reg_domain} 註冊約 {age_days} 天（未滿半年），屬於較新的網域，請配合頁面內容確認。",
                evidence=evidence,
            )
        years = age_days / 365.25
        age_label = f"{years:.1f} 年（{age_days} 天）" if age_days >= 365 else f"{age_days} 天"
        return Finding(
            rule_id="SCM-01",
            category="domain_intel",
            title=title,
            verdict="PASS",
            severity="info",
            reason=f"主網域 {reg_domain} 已穩定註冊 {age_label}（註冊於 {creation_date or '歷史紀錄'}）。",
            evidence=evidence,
        )

    evidence = [f"主網域：{reg_domain}"]
    if cert_note:
        evidence.append(cert_note)
    return Finding(
        rule_id="SCM-01",
        category="domain_intel",
        title=title,
        verdict="UNKNOWN",
        severity="medium",
        reason=f"無法透過 RDAP / WHOIS 取得 {reg_domain} 的明確註冊日期（可能遭註冊局隱藏或查詢逾時）。",
        evidence=evidence,
    )


def check_scm_02_threat_intel(data: dict) -> Finding:
    """SCM-02：檢查 5 大外部防詐與資安威脅情資來源。"""
    title = "外部威脅情資黑名單"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-02", title, "純文字訊息無網址可查詢外部黑名單。")

    url = get_effective_url(data)
    host = get_hostname(url)
    intel = get_intel(data)
    overall = str(intel.get("overall_verdict") or "UNKNOWN").upper()

    if host in LOCAL_HOSTS and overall in ("LOCAL", "UNKNOWN") and not get_scan(data).get("simulated_intel"):
        return _not_applicable("SCM-02", title, "目標為本機測試環境，略過公網威脅情資查詢。")

    malicious = intel.get("malicious_sources") or []
    suspicious = intel.get("suspicious_sources") or []
    answered = int(intel.get("answered_sources_count") or 0)

    if overall == "MALICIOUS" or malicious:
        src_text = "、".join(malicious) if malicious else "外部情資引擎"
        return Finding(
            rule_id="SCM-02",
            category="domain_intel",
            title=title,
            verdict="FAIL",
            severity="high",
            reason=f"最終網域或跳轉路徑已被 {src_text} 標記為惡意或釣魚網站。",
            evidence=[f"命中惡意來源：{src_text}", f"檢測網域：{host}"],
        )

    if overall == "SUSPICIOUS" or suspicious:
        src_text = "、".join(suspicious) if suspicious else "外部情資引擎"
        return Finding(
            rule_id="SCM-02",
            category="domain_intel",
            title=title,
            verdict="UNKNOWN",
            severity="medium",
            reason=f"外部情資（{src_text}）對此網域發出可疑警告，建議不要輸入任何個人資料。",
            evidence=[f"標記可疑來源：{src_text}", f"檢測網域：{host}"],
        )

    if overall == "SAFE" and (answered > 0 or get_scan(data).get("simulated_intel")):
        return Finding(
            rule_id="SCM-02",
            category="domain_intel",
            title=title,
            verdict="PASS",
            severity="info",
            reason=f"已回應的 {answered or 1} 項外部防詐情資皆未命中黑名單（但剛上線的新網站仍可能尚未被收錄）。",
            evidence=[f"檢測網域：{host}"],
        )

    return Finding(
        rule_id="SCM-02",
        category="domain_intel",
        title=title,
        verdict="UNKNOWN",
        severity="medium",
        reason="外部威脅情資來源目前無有效回應或無法完成查詢，無法排除黑名單風險。",
        evidence=[f"檢測網域：{host}"],
    )


def check_scm_03_tld_and_hosting(data: dict) -> Finding:
    """SCM-03：檢查高濫用免洗 TLD、亂數網域、臨時穿透通道與免費託管平台借殼風險。"""
    title = "免洗網域與免費平台借殼"
    if get_input_mode(data) == "message_only":
        return _not_applicable("SCM-03", title, "純文字訊息無網址。")

    url = get_effective_url(data)
    host = get_hostname(url)
    if not host or is_ip_address(host):
        return Finding(
            rule_id="SCM-03",
            category="domain_intel",
            title=title,
            verdict="PASS",
            severity="info",
            reason="目標為純 IP 或非網域位址（由 SCM-06 檢查 IP 風險）。",
        )

    if is_any_official_domain(host):
        return Finding(
            rule_id="SCM-03",
            category="domain_intel",
            title=title,
            verdict="PASS",
            severity="info",
            reason=f"{host} 屬於已知官方網域，非免洗網域或免費借殼平台。",
        )

    # 1. 臨時內網穿透通道（ngrok / trycloudflare 等常用於臨時釣魚展示或攻擊）
    if is_tunnel_host(host):
        return Finding(
            rule_id="SCM-03",
            category="domain_intel",
            title=title,
            verdict="FAIL",
            severity="high",
            reason=f"網址使用臨時穿透通道（{host}），可將外部連線直接導向個人或不明主機，正規機構絕不會使用。",
            evidence=[f"穿透服務網域：{host}"],
        )

    # 2. 高濫用免洗 TLD（.top / .xyz / .icu / .vip 等）
    if has_high_abuse_tld(host):
        tld = host.rsplit(".", 1)[-1]
        return Finding(
            rule_id="SCM-03",
            category="domain_intel",
            title=title,
            verdict="FAIL",
            severity="high",
            reason=f"網域使用高濫用免洗頂級網域結尾（.{tld}），為簡訊與釣魚詐騙最常見的低成本網域。",
            evidence=[f"主機名稱：{host}", f"高風險網域結尾：.{tld}"],
        )

    # 3. 免費靜態託管子網域：僅在出現敏感表單或冒名特徵時判 FAIL，正常個人作品集或文章頁則放行 PASS
    if is_free_hosting_host(host):
        matched_suf = next((s for s in FREE_HOSTING_SUFFIXES if host == s or host.endswith("." + s)), host)
        if has_sensitive_context_or_impersonation(data):
            return Finding(
                rule_id="SCM-03",
                category="domain_intel",
                title=title,
                verdict="FAIL",
                severity="high",
                reason=f"網頁託管於免費平台子網域（{matched_suf}），卻包含帳密／付款表單或冒稱其他官方機構，極為可疑。",
                evidence=[f"免費託管網域：{host}", "頁面偵測到敏感輸入欄位或品牌冒稱"],
            )
        return Finding(
            rule_id="SCM-03",
            category="domain_intel",
            title=title,
            verdict="PASS",
            severity="info",
            reason=f"網域託管於免費靜態平台（{matched_suf}），但頁面未索取帳號密碼、金融資訊或冒用知名品牌。",
            evidence=[f"免費託管網域：{host}"],
        )

    # 4. 多連字號＋數字亂碼主網域（排除標準 Punycode 開頭 xn--）
    reg_domain = extract_registrable_domain(host)
    sld = reg_domain.split(".", 1)[0]
    sld_for_hyphen = sld[4:] if sld.startswith("xn--") else sld
    hyphen_count = sld_for_hyphen.count("-")
    digit_count = sum(ch.isdigit() for ch in sld_for_hyphen)
    if hyphen_count >= 3 or (hyphen_count >= 2 and digit_count >= 3) or (len(sld) >= 18 and digit_count >= 5):
        return Finding(
            rule_id="SCM-03",
            category="domain_intel",
            title=title,
            verdict="FAIL",
            severity="medium",
            reason=f"網域名稱（{reg_domain}）包含異常多組連字號或疑似亂數編號，符合自動大量生成之釣魚網域特徵。",
            evidence=[f"主網域：{reg_domain}", f"連字號數：{hyphen_count}，數字數：{digit_count}"],
        )

    return Finding(
        rule_id="SCM-03",
        category="domain_intel",
        title=title,
        verdict="PASS",
        severity="info",
        reason=f"網域結尾與命名結構未符合免洗網域或免費平台借殼釣魚特徵（{host}）。",
    )
