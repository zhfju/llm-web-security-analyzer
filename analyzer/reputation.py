"""網域背景、註冊天數（RDAP / WHOIS / TLS）與外部威脅情資查詢模組。

核心特色：
1. 免 API Key 即可查詢網域註冊日期與天數（NRD 偵測）：
   - 第一軌：IANA RDAP Bootstrap (data.iana.org/rdap/dns.json) + 權威 RDAP JSON 查詢
   - 第二軌：Port-43 WHOIS 自動備援（補足台灣 .tw / .com.tw / .gov.tw 等未提供公開 RDAP 的國碼網域）
   - 第三軌：TLS 憑證簽發日與發行機構直接握手擷取（無需 VirusTotal API Key 即可看見憑證年齡）
2. 5 大外部威脅情資來源並行查詢（OpenPhish 與 Google Safe Browsing 同步檢查跳轉沿途網域／網址；Cloudflare、Quad9 與 VirusTotal 查詢最終目標網域）：
   - 方案 A（免金鑰即時查詢）：Cloudflare Security DNS (1.1.1.2)、Quad9 (9.9.9.9)、OpenPhish
   - 方案 B（選用官方 API Key）：Google Safe Browsing API v4、VirusTotal API v3
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import threading
import time
from typing import Any, Literal
import urllib.error
import urllib.parse
import urllib.request

from analyzer.rules.brands import extract_registrable_domain
from analyzer.url_guard import LOCAL_HOSTS, is_public_ip

ReputationVerdict = Literal["SAFE", "MALICIOUS", "SUSPICIOUS", "LOCAL", "SKIPPED", "ERROR"]

_PROJECT_ROOT = Path(__file__).resolve().parent.parent

_OPENPHISH_LOCK = threading.Lock()
_OPENPHISH_CACHE: dict[str, object] = {
    "fetched_at": 0.0,
    "domains": set(),
    "urls": set(),
}
_OPENPHISH_TTL_SEC = 600.0

_RDAP_LOCK = threading.Lock()
_RDAP_BOOTSTRAP_CACHE: dict[str, object] = {
    "fetched_at": 0.0,
    "tld_map": {},
}
_RDAP_TTL_SEC = 86400.0

# 常見高頻與高風險頂級網域之權威 RDAP 端點預設對照（離線或 IANA bootstrap 逾時之備援）
_FALLBACK_RDAP_SERVERS: dict[str, str] = {
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "org": "https://rdap.publicinterestregistry.org/rdap/",
    "info": "https://rdap.identitydigital.services/rdap/",
    "io": "https://rdap.identitydigital.services/rdap/",
    "me": "https://rdap.identitydigital.services/rdap/",
    "app": "https://pubapi.registry.google/rdap/",
    "dev": "https://pubapi.registry.google/rdap/",
    "page": "https://pubapi.registry.google/rdap/",
    "top": "https://rdap.zdnsgtld.com/top/",
    "xyz": "https://rdap.centralnic.com/xyz/",
    "icu": "https://rdap.centralnic.com/icu/",
    "vip": "https://rdap.nic.vip/",
    "cfd": "https://rdap.centralnic.com/cfd/",
    "sbs": "https://rdap.centralnic.com/sbs/",
    "cyou": "https://rdap.centralnic.com/cyou/",
    "buzz": "https://rdap.nic.buzz/",
    "click": "https://rdap.tucowsregistry.net/rdap/",
    "shop": "https://rdap.gmoregistry.net/rdap/",
    "club": "https://rdap.nic.club/",
    "online": "https://rdap.centralnic.com/online/",
    "site": "https://rdap.centralnic.com/site/",
    "work": "https://rdap.nic.work/",
    "cc": "https://tld-rdap.verisign.com/cc/v1/",
    "tv": "https://rdap.nic.tv/",
    "ai": "https://rdap.identitydigital.services/rdap/",
    "co": "https://rdap.registry.co/rdap/",
    "jp": "https://rdap.jprs.jp/rdap/",
    "uk": "https://rdap.nominet.uk/uk/",
}

_FALLBACK_WHOIS_SERVERS: dict[str, str] = {
    "tw": "whois.twnic.net.tw",
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io": "whois.nic.io",
    "jp": "whois.jprs.jp",
    "hk": "whois.hkirc.hk",
    "sg": "whois.sgnic.sg",
    "kr": "whois.kr",
    "cn": "whois.cnnic.cn",
    "me": "whois.nic.me",
    "top": "whois.nic.top",
    "xyz": "whois.nic.xyz",
}


def _get_env_key(*names: str) -> str:
    """依序從系統環境變數與專案根目錄 `.env` 讀取 API Key。"""
    for name in names:
        val = (os.environ.get(name) or "").strip()
        if val:
            return val

    env_path = _PROJECT_ROOT / ".env"
    if env_path.is_file():
        try:
            for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k in names and v:
                    return v
        except Exception:
            pass
    return ""


def _verified_ssl_context() -> ssl.SSLContext:
    """使用系統信任憑證鏈驗證外部 API 連線。"""
    return ssl.create_default_context()


def _is_non_public_host(hostname: str) -> bool:
    if not hostname or hostname in LOCAL_HOSTS or hostname.endswith((".local", ".localhost", ".test", ".internal")):
        return True
    try:
        ipaddress.ip_address(hostname)
        return not is_public_ip(hostname)
    except ValueError:
        return False


def _parse_iso_or_whois_date(raw: str) -> datetime | None:
    s = (raw or "").strip()
    if not s:
        return None
    # 移除括號內時區註解如 "(UTC+8)" 或結尾多餘敘述
    s = re.sub(r"\(.*?\)", "", s).strip()
    # 標準 ISO-8601（含 Z 或 +00:00）
    iso_candidate = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d",
        "%d-%b-%Y",
        "%d.%m.%Y",
    ):
        try:
            dt = datetime.strptime(s[:19], fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    m = re.search(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", s)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _get_rdap_server(tld: str, timeout: float = 3.5) -> str | None:
    tld = tld.lower().strip(".")
    with _RDAP_LOCK:
        now = time.time()
        cached_map: dict[str, str] = _RDAP_BOOTSTRAP_CACHE["tld_map"]  # type: ignore[assignment]
        if now - float(_RDAP_BOOTSTRAP_CACHE["fetched_at"]) < _RDAP_TTL_SEC and cached_map:
            return cached_map.get(tld) or _FALLBACK_RDAP_SERVERS.get(tld)

    try:
        req = urllib.request.Request(
            "https://data.iana.org/rdap/dns.json",
            headers={"Accept": "application/json", "User-Agent": "Mozilla/5.0 (AntiScamLinkChecker)"},
        )
        with urllib.request.urlopen(req, context=_verified_ssl_context(), timeout=timeout) as resp:
            data = json.loads(resp.read(1_048_576).decode("utf-8", errors="ignore"))
        tld_map: dict[str, str] = {}
        for entry in data.get("services") or []:
            if not isinstance(entry, list) or len(entry) < 2:
                continue
            tlds, urls = entry[0], entry[1]
            if not isinstance(tlds, list) or not isinstance(urls, list) or not urls:
                continue
            base_url = str(urls[0])
            if not base_url.endswith("/"):
                base_url += "/"
            for t in tlds:
                tld_map[str(t).lower().lstrip(".")] = base_url

        with _RDAP_LOCK:
            _RDAP_BOOTSTRAP_CACHE["fetched_at"] = time.time()
            _RDAP_BOOTSTRAP_CACHE["tld_map"] = tld_map
        return tld_map.get(tld) or _FALLBACK_RDAP_SERVERS.get(tld)
    except Exception:
        return _FALLBACK_RDAP_SERVERS.get(tld)


def _extract_rdap_registrar(data: dict) -> str | None:
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        val = str(item[3]).strip()
                        if val:
                            return val
            handle = ent.get("handle")
            if handle:
                return str(handle)
    return None


def _query_rdap(domain: str, timeout: float = 4.0) -> dict[str, Any] | None:
    tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
    base = _get_rdap_server(tld, timeout=min(timeout, 3.0))
    if not base:
        return None
    endpoint = f"{base.rstrip('/')}/domain/{urllib.parse.quote(domain)}"
    req = urllib.request.Request(
        endpoint,
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": "Mozilla/5.0 (AntiScamLinkChecker)"},
    )
    try:
        with urllib.request.urlopen(req, context=_verified_ssl_context(), timeout=timeout) as resp:
            data = json.loads(resp.read(524_288).decode("utf-8", errors="ignore"))
        events = {
            str(ev.get("eventAction") or "").lower(): str(ev.get("eventDate") or "")
            for ev in (data.get("events") or [])
            if isinstance(ev, dict)
        }
        reg_raw = events.get("registration") or events.get("registered")
        dt = _parse_iso_or_whois_date(reg_raw or "")
        if not dt:
            return None
        age_days = max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 86400))
        return {
            "source": "RDAP",
            "creation_date": dt.strftime("%Y-%m-%d"),
            "domain_age_days": age_days,
            "is_newly_registered": age_days < 30,
            "registrar": _extract_rdap_registrar(data),
            "expiration_date": (events.get("expiration") or "")[:10] or None,
        }
    except Exception:
        return None


def _whois_raw_query(server: str, query: str, timeout: float = 4.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + "\r\n").encode("utf-8"))
        chunks: list[bytes] = []
        total = 0
        while total < 131_072:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
    return b"".join(chunks).decode("utf-8", errors="ignore")


def _query_port43_whois(domain: str, timeout: float = 4.0) -> dict[str, Any] | None:
    tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
    server = _FALLBACK_WHOIS_SERVERS.get(tld)
    try:
        if not server:
            iana_resp = _whois_raw_query("whois.iana.org", tld, timeout=min(timeout, 3.0))
            m = re.search(r"^refer:\s*(\S+)", iana_resp, re.IGNORECASE | re.MULTILINE)
            if m:
                server = m.group(1).strip()
        if not server:
            return None

        text = _whois_raw_query(server, domain, timeout=timeout)
        # 若為 thin WHOIS 轉介至註冊商 WHOIS（可選讀但不強制再跳一次）
        created_match = re.search(
            r"(?:Creation Date|Record created on|Created On|Created|Registration Time|Registered on|Domain Name Commencement Date)\s*:\s*(.+)",
            text,
            re.IGNORECASE,
        )
        if not created_match:
            return None
        dt = _parse_iso_or_whois_date(created_match.group(1))
        if not dt:
            return None

        reg_match = re.search(r"^\s*(?:Registrar|Sponsoring Registrar)\s*:\s*(.+)", text, re.IGNORECASE | re.MULTILINE)
        exp_match = re.search(
            r"(?:Registry Expiry Date|Record expires on|Expiration Date|Expiry Date|Paid-till)\s*:\s*(.+)",
            text,
            re.IGNORECASE,
        )
        exp_dt = _parse_iso_or_whois_date(exp_match.group(1)) if exp_match else None
        age_days = max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 86400))
        return {
            "source": f"WHOIS ({server})",
            "creation_date": dt.strftime("%Y-%m-%d"),
            "domain_age_days": age_days,
            "is_newly_registered": age_days < 30,
            "registrar": reg_match.group(1).strip() if reg_match else None,
            "expiration_date": exp_dt.strftime("%Y-%m-%d") if exp_dt else None,
        }
    except Exception:
        return None


def inspect_tls_certificate(hostname: str, port: int = 443, timeout: float = 3.5) -> dict[str, Any] | None:
    """直接對目標主機執行 TLS 握手，取得憑證簽發者、OV/EV 實名組織名稱與生效天數（免任何外部 API Key）。"""
    if _is_non_public_host(hostname):
        return None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        if not cert:
            return None
        issuer_parts = dict(x[0] for x in (cert.get("issuer") or ()) if x)
        issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
        subject_parts = dict(x[0] for x in (cert.get("subject") or ()) if x)
        subject_org = subject_parts.get("organizationName")
        subject_cn = subject_parts.get("commonName")
        subject_country = subject_parts.get("countryName")
        nb_str = cert.get("notBefore")
        na_str = cert.get("notAfter")
        nb_dt = datetime.strptime(nb_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) if nb_str else None
        na_dt = datetime.strptime(na_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) if na_str else None
        cert_age_days = (
            max(0, int((datetime.now(timezone.utc) - nb_dt).total_seconds() // 86400))
            if nb_dt
            else None
        )
        return {
            "issuer": issuer,
            "subject_org": subject_org,
            "subject_cn": subject_cn,
            "subject_country": subject_country,
            "is_org_validated": bool(subject_org),
            "not_before": nb_dt.strftime("%Y-%m-%d") if nb_dt else None,
            "not_after": na_dt.strftime("%Y-%m-%d") if na_dt else None,
            "cert_age_days": cert_age_days,
        }
    except Exception:
        return None


def lookup_domain_registration(hostname: str) -> dict[str, Any]:
    """三軌查詢網域註冊天數：RDAP -> Port-43 WHOIS（備援），保證免金鑰也可查出國別與國際網域年齡。"""
    if _is_non_public_host(hostname):
        return {"registrable_domain": hostname, "source": "local", "creation_date": None, "domain_age_days": None}

    reg_domain = extract_registrable_domain(hostname)
    info = _query_rdap(reg_domain)
    if not info:
        info = _query_port43_whois(reg_domain)
    if not info:
        return {
            "registrable_domain": reg_domain,
            "source": None,
            "creation_date": None,
            "domain_age_days": None,
            "is_newly_registered": None,
            "registrar": None,
            "expiration_date": None,
        }
    info["registrable_domain"] = reg_domain
    return info


@dataclass
class ReputationBlock:
    """單一威脅情資來源的檢測結果。"""

    provider_id: str
    provider_name: str
    category: str          # "scheme_a_free" | "scheme_b_apikey"
    verdict: ReputationVerdict
    badge_text: str
    detail: str
    checked_domain: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def check_cloudflare_security_dns(hostname: str, timeout: float = 4.0) -> ReputationBlock:
    """查詢 Cloudflare 1.1.1.2 (Malware & Phishing Blocking DoH JSON API)。"""
    url = f"https://security.cloudflare-dns.com/dns-query?name={urllib.parse.quote(hostname)}&type=A"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json", "User-Agent": "Mozilla/5.0 (AntiScamLinkChecker)"},
    )
    try:
        with urllib.request.urlopen(req, context=_verified_ssl_context(), timeout=timeout) as resp:
            data = json.loads(resp.read(262_144).decode("utf-8", errors="ignore"))

        status_rcode = data.get("Status")
        answers = data.get("Answer") or []
        comments = " ".join(str(c) for c in (data.get("Comment") or []))
        ips = [str(a.get("data") or "") for a in answers if a.get("type") == 1]
        ttls = [int(a.get("TTL") or 0) for a in answers if a.get("type") == 1]
        dnssec_validated = bool(data.get("AD"))
        meta = {
            "resolved_ips": ips,
            "ttl_min": min(ttls) if ttls else None,
            "dnssec_ad": dnssec_validated,
            "status_code": status_rcode,
            "comment": comments or None,
        }

        if "0.0.0.0" in ips or any(k in comments.lower() for k in ("censored", "blocked", "filtered", "malware", "phishing")):
            return ReputationBlock(
                provider_id="cloudflare_1112",
                provider_name="Cloudflare 1.1.1.2",
                category="scheme_a_free",
                verdict="MALICIOUS",
                badge_text="已攔截",
                detail=f"Cloudflare 防詐 DNS 已攔截此網域（註記: {comments or 'Blocked'}）。",
                checked_domain=hostname,
                metadata=meta,
            )

        if status_rcode not in (0, None) and not ips:
            return ReputationBlock(
                provider_id="cloudflare_1112",
                provider_name="Cloudflare 1.1.1.2",
                category="scheme_a_free",
                verdict="ERROR",
                badge_text="無 DNS 紀錄",
                detail=f"此網域目前無有效 DNS A 紀錄（RCODE={status_rcode}）。",
                checked_domain=hostname,
                metadata=meta,
            )

        return ReputationBlock(
            provider_id="cloudflare_1112",
            provider_name="Cloudflare 1.1.1.2",
            category="scheme_a_free",
            verdict="SAFE",
            badge_text="未攔截",
            detail=f"未被 Cloudflare 1.1.1.2 攔截（IP：{', '.join(ips[:2]) or '正常'}）。",
            checked_domain=hostname,
            metadata=meta,
        )
    except Exception as exc:
        return ReputationBlock(
            provider_id="cloudflare_1112",
            provider_name="Cloudflare 1.1.1.2",
            category="scheme_a_free",
            verdict="ERROR",
            badge_text="查詢失敗",
            detail=f"無法連線至 Cloudflare DoH：{exc}",
            checked_domain=hostname,
        )


def _dns_udp_query_a(server_ip: str, hostname: str, timeout: float = 3.0) -> tuple[int, list[str]]:
    """向指定 DNS 伺服器發送標準 UDP A 紀錄查詢，回傳 (rcode, ip_list)。"""
    txid = int(time.time() * 1000) & 0xFFFF
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = [p.encode("idna") for p in hostname.strip(".").split(".") if p]
    qname = b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00"
    packet = header + qname + struct.pack("!HH", 1, 1)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server_ip, 53))
        resp, _ = sock.recvfrom(1024)

    if len(resp) < 12 or struct.unpack("!H", resp[:2])[0] != txid:
        raise RuntimeError("DNS 回應識別碼不符")

    flags = struct.unpack("!H", resp[2:4])[0]
    ancount = struct.unpack("!H", resp[6:8])[0]
    rcode = flags & 0x000F

    ips: list[str] = []
    if ancount > 0 and len(resp) >= len(packet) + 16:
        offset = len(packet)
        for _ in range(ancount):
            if offset >= len(resp):
                break
            if resp[offset] & 0xC0 == 0xC0:
                offset += 2
            else:
                while offset < len(resp) and resp[offset] != 0:
                    offset += 1 + resp[offset]
                offset += 1
            if offset + 10 > len(resp):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[offset : offset + 10])
            offset += 10
            if rtype == 1 and rdlen == 4 and offset + 4 <= len(resp):
                ips.append(socket.inet_ntoa(resp[offset : offset + 4]))
            offset += rdlen

    return rcode, ips


def check_quad9_dns(hostname: str, timeout: float = 3.0) -> ReputationBlock:
    """比對 Quad9 威脅攔截 DNS (9.9.9.9) 與 Quad9 無過濾 DNS (9.9.9.10)。"""
    try:
        rcode_sec, ips_sec = _dns_udp_query_a("9.9.9.9", hostname, timeout=timeout)
        rcode_raw, ips_raw = _dns_udp_query_a("9.9.9.10", hostname, timeout=timeout)
        meta = {
            "filtered_9999_rcode": rcode_sec,
            "filtered_9999_ips": ips_sec,
            "unfiltered_99910_rcode": rcode_raw,
            "unfiltered_99910_ips": ips_raw,
        }

        if (rcode_sec == 3 and rcode_raw == 0 and ips_raw) or ("0.0.0.0" in ips_sec):
            return ReputationBlock(
                provider_id="quad9_9999",
                provider_name="Quad9 9.9.9.9",
                category="scheme_a_free",
                verdict="MALICIOUS",
                badge_text="已攔截",
                detail="Quad9 (9.9.9.9) 全球威脅情資已封鎖此網域。",
                checked_domain=hostname,
                metadata=meta,
            )

        if rcode_sec != 0 and rcode_raw != 0:
            return ReputationBlock(
                provider_id="quad9_9999",
                provider_name="Quad9 9.9.9.9",
                category="scheme_a_free",
                verdict="ERROR",
                badge_text="無 DNS 紀錄",
                detail=f"網域不存在或 DNS 回應異常（RCODE={rcode_sec}）。",
                checked_domain=hostname,
                metadata=meta,
            )

        return ReputationBlock(
            provider_id="quad9_9999",
            provider_name="Quad9 9.9.9.9",
            category="scheme_a_free",
            verdict="SAFE",
            badge_text="未攔截",
            detail=f"未被 Quad9 (9.9.9.9) 黑名單封鎖（IP: {', '.join(ips_sec[:2]) or '無'}）。",
            checked_domain=hostname,
            metadata=meta,
        )
    except Exception as exc:
        return ReputationBlock(
            provider_id="quad9_9999",
            provider_name="Quad9 9.9.9.9",
            category="scheme_a_free",
            verdict="ERROR",
            badge_text="查詢失敗",
            detail=f"無法完成 Quad9 UDP DNS 查詢：{exc}",
            checked_domain=hostname,
        )


def _load_openphish_feed(timeout: float = 5.0) -> tuple[set[str], set[str]]:
    with _OPENPHISH_LOCK:
        now = time.time()
        if now - float(_OPENPHISH_CACHE["fetched_at"]) < _OPENPHISH_TTL_SEC and _OPENPHISH_CACHE["domains"]:
            return _OPENPHISH_CACHE["domains"], _OPENPHISH_CACHE["urls"]  # type: ignore[return-value]

        req = urllib.request.Request(
            "https://openphish.com/feed.txt",
            headers={"User-Agent": "Mozilla/5.0 (AntiScamLinkChecker)"},
        )
        with urllib.request.urlopen(req, context=_verified_ssl_context(), timeout=timeout) as resp:
            text = resp.read(2_097_152).decode("utf-8", errors="ignore")

        domains: set[str] = set()
        urls: set[str] = set()
        for line in text.splitlines():
            u = line.strip()
            if not u or u.startswith("#"):
                continue
            urls.add(u.rstrip("/").lower())
            host = (urllib.parse.urlsplit(u).hostname or "").lower()
            if host:
                domains.add(host)

        _OPENPHISH_CACHE["fetched_at"] = now
        _OPENPHISH_CACHE["domains"] = domains
        _OPENPHISH_CACHE["urls"] = urls
        return domains, urls


def check_openphish_feed(target_url: str, hostname: str, extra_domains: list[str] | None = None, timeout: float = 5.0) -> ReputationBlock:
    """比對 OpenPhish 即時公開釣魚清單，同時檢查跳轉沿途網域。"""
    try:
        domains, urls = _load_openphish_feed(timeout=timeout)
        norm_url = target_url.split("?", 1)[0].rstrip("/").lower()
        exact_hit = norm_url in urls or target_url.rstrip("/").lower() in urls
        candidate_hosts = [hostname] + [h for h in (extra_domains or []) if h and h != hostname]
        hit_host = next((h for h in candidate_hosts if h in domains), None)
        matched_urls = [u for u in urls if urllib.parse.urlsplit(u).hostname in candidate_hosts][:5]
        meta = {
            "feed_active_urls_count": len(urls),
            "feed_active_domains_count": len(domains),
            "exact_url_match": exact_hit,
            "domain_match": bool(hit_host),
            "matched_phishing_urls": matched_urls,
        }
        if exact_hit:
            return ReputationBlock(
                provider_id="openphish",
                provider_name="OpenPhish 釣魚庫",
                category="scheme_a_free",
                verdict="MALICIOUS",
                badge_text="命中釣魚清單",
                detail="此網址出現在 OpenPhish 即時活躍釣魚清單中。",
                checked_domain=hostname,
                metadata=meta,
            )
        if hit_host:
            return ReputationBlock(
                provider_id="openphish",
                provider_name="OpenPhish 釣魚庫",
                category="scheme_a_free",
                verdict="SUSPICIOUS",
                badge_text="同網域曾命中",
                detail=f"網域 {hit_host} 近期曾出現於 OpenPhish 釣魚清單（{', '.join(matched_urls[:2])}）。",
                checked_domain=hostname,
                metadata=meta,
            )
        return ReputationBlock(
            provider_id="openphish",
            provider_name="OpenPhish 釣魚庫",
            category="scheme_a_free",
            verdict="SAFE",
            badge_text="未命中",
            detail=f"未出現在 OpenPhish 即時釣魚清單（已比對 {len(urls)} 筆活躍網址）。",
            checked_domain=hostname,
            metadata=meta,
        )
    except Exception as exc:
        return ReputationBlock(
            provider_id="openphish",
            provider_name="OpenPhish 釣魚庫",
            category="scheme_a_free",
            verdict="ERROR",
            badge_text="查詢失敗",
            detail=f"無法取得 OpenPhish 清單：{exc}",
            checked_domain=hostname,
        )


def check_google_safe_browsing(
    target_urls: list[str],
    hostname: str,
    api_key: str | None = None,
    timeout: float = 4.0,
) -> ReputationBlock:
    """查詢 Google Safe Browsing API v4（查詢前剝除 query string 以保護個人識別參數）。"""
    key = (api_key or _get_env_key("GOOGLE_SAFE_BROWSING_API_KEY", "GOOGLE_SAFE_BROWSING_KEY")).strip()
    if not key:
        return ReputationBlock(
            provider_id="google_safe_browsing",
            provider_name="Google Safe Browsing",
            category="scheme_b_apikey",
            verdict="SKIPPED",
            badge_text="未設定金鑰",
            detail="設定 GOOGLE_SAFE_BROWSING_API_KEY 後即可啟用 Google 安全瀏覽黑名單檢查。",
            checked_domain=hostname,
        )

    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw_u in target_urls:
        parts = urllib.parse.urlsplit(raw_u)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        if _is_non_public_host(parts.hostname.lower()):
            continue
        safe_u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if safe_u not in seen:
            seen.add(safe_u)
            entries.append({"url": safe_u})

    if not entries:
        return ReputationBlock(
            provider_id="google_safe_browsing",
            provider_name="Google Safe Browsing",
            category="scheme_b_apikey",
            verdict="LOCAL",
            badge_text="本機略過",
            detail="非公開公網網址，略過 Google Safe Browsing 查詢。",
            checked_domain=hostname,
        )

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(key)}"
    payload = {
        "client": {"clientId": "anti-scam-link-checker", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": entries[:10],
        },
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, context=_verified_ssl_context(), timeout=timeout) as resp:
            data = json.loads(resp.read(262_144).decode("utf-8", errors="ignore"))
        matches = data.get("matches") or []
        threat_list = sorted({str(m.get("threatType")) for m in matches if m.get("threatType")})
        meta = {"matched_threats": threat_list}
        if matches:
            threat_types = ", ".join(threat_list)
            return ReputationBlock(
                provider_id="google_safe_browsing",
                provider_name="Google Safe Browsing",
                category="scheme_b_apikey",
                verdict="MALICIOUS",
                badge_text=f"列管 ({threat_types})",
                detail=f"Google 安全瀏覽判定為危險網址（{threat_types}）。",
                checked_domain=hostname,
                metadata=meta,
            )
        return ReputationBlock(
            provider_id="google_safe_browsing",
            provider_name="Google Safe Browsing",
            category="scheme_b_apikey",
            verdict="SAFE",
            badge_text="未列管",
            detail="目前未出現在 Google 安全瀏覽已知黑名單中。",
            checked_domain=hostname,
            metadata=meta,
        )
    except Exception as exc:
        return ReputationBlock(
            provider_id="google_safe_browsing",
            provider_name="Google Safe Browsing",
            category="scheme_b_apikey",
            verdict="ERROR",
            badge_text="查詢失敗",
            detail=f"Google Safe Browsing 查詢失敗：{exc}",
            checked_domain=hostname,
        )


def check_virustotal_domain(
    hostname: str,
    api_key: str | None = None,
    timeout: float = 5.0,
) -> ReputationBlock:
    """查詢 VirusTotal Public API v3（擷取多家資安引擎結果與網域註冊年齡）。"""
    key = (api_key or _get_env_key("VIRUSTOTAL_API_KEY", "VIRUSTOTAL_KEY")).strip()
    if not key:
        return ReputationBlock(
            provider_id="virustotal",
            provider_name="VirusTotal",
            category="scheme_b_apikey",
            verdict="SKIPPED",
            badge_text="未設定金鑰",
            detail="設定 VIRUSTOTAL_API_KEY 後即可取得 VirusTotal 多家資安引擎評分。",
            checked_domain=hostname,
        )

    reg_domain = extract_registrable_domain(hostname)
    endpoint = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(reg_domain)}"
    req = urllib.request.Request(
        endpoint,
        headers={"x-apikey": key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, context=_verified_ssl_context(), timeout=timeout) as resp:
            data = json.loads(resp.read(524_288).decode("utf-8", errors="ignore"))
        attrs = ((data.get("data") or {}).get("attributes") or {})
        stats = attrs.get("last_analysis_stats") or {}
        mal = int(stats.get("malicious") or 0)
        susp = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        total = mal + susp + harmless + undetected

        creation_ts = attrs.get("creation_date")
        creation_date_iso: str | None = None
        domain_age_days: int | None = None
        if isinstance(creation_ts, (int, float)) and creation_ts > 0:
            dt = datetime.fromtimestamp(creation_ts, tz=timezone.utc)
            creation_date_iso = dt.strftime("%Y-%m-%d")
            domain_age_days = max(0, int((time.time() - creation_ts) // 86400))

        cert = attrs.get("last_https_certificate") or {}
        cert_issuer = (cert.get("issuer") or {}).get("O") or (cert.get("issuer") or {}).get("CN")
        cert_subject = cert.get("subject") or {}
        cert_subject_org = cert_subject.get("O")
        cert_validity = cert.get("validity") or {}

        ranks_raw = attrs.get("popularity_ranks") or {}
        popularity_ranks = {
            provider: info.get("rank")
            for provider, info in ranks_raw.items()
            if isinstance(info, dict) and info.get("rank") is not None
        }

        results_raw = attrs.get("last_analysis_results") or {}
        flagged_vendors = [
            {"vendor": vendor, "category": r.get("category"), "result": r.get("result")}
            for vendor, r in results_raw.items()
            if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious")
        ]

        is_nrd = domain_age_days is not None and domain_age_days < 30
        meta = {
            "stats": {"malicious": mal, "suspicious": susp, "harmless": harmless, "undetected": undetected, "total": total},
            "flagged_vendors": flagged_vendors,
            "registrar": attrs.get("registrar"),
            "creation_date": creation_date_iso,
            "domain_age_days": domain_age_days,
            "is_newly_registered": is_nrd,
            "reputation_score": attrs.get("reputation"),
            "categories": attrs.get("categories") or {},
            "popularity_ranks": popularity_ranks,
            "https_certificate": {
                "issuer": cert_issuer,
                "subject_org": cert_subject_org,
                "subject_cn": cert_subject.get("CN"),
                "is_org_validated": bool(cert_subject_org),
                "not_before": cert_validity.get("not_before"),
                "not_after": cert_validity.get("not_after"),
            } if cert_issuer or cert_validity or cert_subject_org else None,
        }

        flagged_names = ", ".join(f"{v['vendor']}({v['result']})" for v in flagged_vendors[:4])
        if mal > 0:
            return ReputationBlock(
                provider_id="virustotal",
                provider_name="VirusTotal",
                category="scheme_b_apikey",
                verdict="MALICIOUS",
                badge_text=f"{mal}/{total} 引擎警示",
                detail=f"VirusTotal 有 {mal} 家引擎判定為惡意（{flagged_names}）。",
                checked_domain=reg_domain,
                metadata=meta,
            )
        if susp > 0 or is_nrd:
            why = (
                f"網域剛註冊 {domain_age_days} 天（{creation_date_iso}），屬高風險新註冊網域。"
                if is_nrd and susp == 0
                else f"有 {susp} 家引擎標記為可疑：{flagged_names}。"
            )
            return ReputationBlock(
                provider_id="virustotal",
                provider_name="VirusTotal",
                category="scheme_b_apikey",
                verdict="SUSPICIOUS",
                badge_text=f"新註冊 {domain_age_days} 天" if is_nrd and susp == 0 else f"{susp}/{total} 可疑",
                detail=why,
                checked_domain=reg_domain,
                metadata=meta,
            )
        age_note = f"，註冊於 {creation_date_iso}" if creation_date_iso else ""
        return ReputationBlock(
            provider_id="virustotal",
            provider_name="VirusTotal",
            category="scheme_b_apikey",
            verdict="SAFE",
            badge_text=f"0/{total} 引擎警示",
            detail=f"全部 {total} 家資安引擎皆未檢出惡意{age_note}。",
            checked_domain=reg_domain,
            metadata=meta,
        )
    except Exception as exc:
        return ReputationBlock(
            provider_id="virustotal",
            provider_name="VirusTotal",
            category="scheme_b_apikey",
            verdict="ERROR",
            badge_text="查詢失敗",
            detail=f"VirusTotal 查詢失敗：{exc}",
            checked_domain=reg_domain,
        )


def summarize_domain_intel(
    blocks: list[ReputationBlock],
    checked_domain: str = "",
    registration_info: dict[str, Any] | None = None,
    tls_cert: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """整合 RDAP/WHOIS 註冊年齡、TLS 憑證與 5 大外部情資來源。"""
    by_id = {b.provider_id: b for b in blocks}
    cf_meta = (by_id.get("cloudflare_1112").metadata if by_id.get("cloudflare_1112") else {}) or {}
    vt_meta = (by_id.get("virustotal").metadata if by_id.get("virustotal") else {}) or {}
    gsb_meta = (by_id.get("google_safe_browsing").metadata if by_id.get("google_safe_browsing") else {}) or {}
    op_meta = (by_id.get("openphish").metadata if by_id.get("openphish") else {}) or {}

    reg = registration_info or {}
    # 優先使用直接 RDAP/WHOIS 查到的註冊日，若無則以 VirusTotal 補充
    creation_date = reg.get("creation_date") or vt_meta.get("creation_date")
    domain_age_days = reg.get("domain_age_days")
    if domain_age_days is None:
        domain_age_days = vt_meta.get("domain_age_days")
    is_nrd = (domain_age_days < 30) if isinstance(domain_age_days, int) else None
    registrar = reg.get("registrar") or vt_meta.get("registrar")
    age_source = reg.get("source") or ("VirusTotal" if vt_meta.get("creation_date") else None)

    cert = tls_cert or vt_meta.get("https_certificate")

    malicious_sources = [b.provider_name for b in blocks if b.verdict == "MALICIOUS"]
    suspicious_sources = [b.provider_name for b in blocks if b.verdict == "SUSPICIOUS"]
    answered_count = sum(1 for b in blocks if b.verdict in ("SAFE", "MALICIOUS", "SUSPICIOUS"))

    if malicious_sources:
        overall = "MALICIOUS"
    elif suspicious_sources:
        overall = "SUSPICIOUS"
    elif blocks and all(b.verdict == "LOCAL" for b in blocks):
        overall = "LOCAL"
    elif answered_count > 0:
        overall = "SAFE"
    else:
        overall = "UNKNOWN"

    return {
        "checked_domain": checked_domain or (blocks[0].checked_domain if blocks else ""),
        "registrable_domain": reg.get("registrable_domain") or extract_registrable_domain(checked_domain),
        "overall_verdict": overall,
        "answered_sources_count": answered_count,
        "malicious_sources": malicious_sources,
        "suspicious_sources": suspicious_sources,
        "resolved_ips": cf_meta.get("resolved_ips") or [],
        "dnssec_validated": cf_meta.get("dnssec_ad"),
        "registrar": registrar,
        "creation_date": creation_date,
        "expiration_date": reg.get("expiration_date"),
        "domain_age_days": domain_age_days,
        "domain_age_source": age_source,
        "is_newly_registered": is_nrd,
        "reputation_score": vt_meta.get("reputation_score"),
        "categories": vt_meta.get("categories") or {},
        "popularity_ranks": vt_meta.get("popularity_ranks") or {},
        "https_certificate": cert,
        "flagged_vendors": vt_meta.get("flagged_vendors") or [],
        "google_safe_browsing_threats": gsb_meta.get("matched_threats") or [],
        "openphish_matched_urls": op_meta.get("matched_phishing_urls") or [],
    }


def check_domain_reputation(
    target_url: str,
    redirect_urls: list[str] | None = None,
    google_api_key: str | None = None,
    virustotal_api_key: str | None = None,
    allow_api_keys: bool = True,
) -> tuple[list[ReputationBlock], dict[str, Any]]:
    """並行查詢網域註冊天數、TLS 憑證與 5 個外部威脅情資來源，回傳 (blocks, domain_intel)。"""
    if not target_url.startswith(("http://", "https://")) and "://" not in target_url:
        target_url = "https://" + target_url

    parts = urllib.parse.urlsplit(target_url)
    hostname = (parts.hostname or "").strip().lower()
    if _is_non_public_host(hostname):
        providers = [
            ("cloudflare_1112", "Cloudflare 1.1.1.2", "scheme_a_free"),
            ("quad9_9999", "Quad9 9.9.9.9", "scheme_a_free"),
            ("openphish", "OpenPhish 釣魚庫", "scheme_a_free"),
            ("google_safe_browsing", "Google Safe Browsing", "scheme_b_apikey"),
            ("virustotal", "VirusTotal", "scheme_b_apikey"),
        ]
        blocks = [
            ReputationBlock(
                provider_id=pid,
                provider_name=pname,
                category=cat,
                verdict="LOCAL",
                badge_text="本機略過",
                detail="本機或測試環境位址，略過外部公網查詢。",
                checked_domain=hostname or "localhost",
            )
            for pid, pname, cat in providers
        ]
        intel = summarize_domain_intel(blocks, checked_domain=hostname or "localhost")
        return blocks, intel

    all_urls = [target_url] + [u for u in (redirect_urls or []) if u and u != target_url]
    extra_hosts = [
        (urllib.parse.urlsplit(u).hostname or "").strip().lower()
        for u in all_urls
    ]

    with ThreadPoolExecutor(max_workers=7) as pool:
        f_cf = pool.submit(check_cloudflare_security_dns, hostname)
        f_q9 = pool.submit(check_quad9_dns, hostname)
        f_op = pool.submit(check_openphish_feed, target_url, hostname, extra_hosts)
        f_gsb = pool.submit(check_google_safe_browsing, all_urls, hostname, google_api_key) if allow_api_keys else None
        f_vt = pool.submit(check_virustotal_domain, hostname, virustotal_api_key) if allow_api_keys else None
        f_reg = pool.submit(lookup_domain_registration, hostname)
        f_tls = pool.submit(inspect_tls_certificate, hostname, parts.port or 443)

        gsb_block = (
            f_gsb.result()
            if f_gsb is not None
            else ReputationBlock(
                provider_id="google_safe_browsing",
                provider_name="Google Safe Browsing",
                category="scheme_b_apikey",
                verdict="SKIPPED",
                badge_text="需解鎖",
                detail="站主專屬 API 額度目前處於鎖定狀態，解鎖後即可啟用 Google Safe Browsing 檢查。",
                checked_domain=hostname,
            )
        )
        vt_block = (
            f_vt.result()
            if f_vt is not None
            else ReputationBlock(
                provider_id="virustotal",
                provider_name="VirusTotal",
                category="scheme_b_apikey",
                verdict="SKIPPED",
                badge_text="需解鎖",
                detail="站主專屬 API 額度目前處於鎖定狀態，解鎖後即可啟用 VirusTotal 多家資安引擎評分。",
                checked_domain=hostname,
            )
        )

        blocks = [f_cf.result(), f_q9.result(), f_op.result(), gsb_block, vt_block]
        reg_info = f_reg.result()
        tls_info = f_tls.result() if parts.scheme.lower() == "https" else None

    domain_intel = summarize_domain_intel(
        blocks,
        checked_domain=hostname,
        registration_info=reg_info,
        tls_cert=tls_info,
    )
    return blocks, domain_intel
