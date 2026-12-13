"""SSRF 防護、網址驗證與導航預檢（Pre-flight Redirect Validation）模組。

預設阻擋連線至 localhost、私有 IP、保留 IP 與非 HTTP(S) 協定；
支援本機實驗模式白名單（allowed_local_origins 或 allow_local），僅供本機測試網站使用。
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def is_public_ip(ip_str: str) -> bool:
    """檢查 IP 是否為公開路由位址（非私有、迴路、保留、鏈路本地或組播）。"""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _normalize_origin_str(scheme: str, hostname: str, port: int | None) -> str:
    s = scheme.lower()
    h = f"[{hostname.lower()}]" if ":" in hostname and not hostname.startswith("[") else hostname.lower()
    default_port = 443 if s == "https" else 80
    effective_port = port or default_port
    if effective_port == default_port:
        return f"{s}://{h}"
    return f"{s}://{h}:{effective_port}"


def is_trusted_local_origin(
    url: str,
    allow_local: bool = False,
    allowed_local_origins: set[str] | None = None,
) -> bool:
    """檢查指定 URL 是否屬於明確放行的本機測試站 Origin。"""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    host = (parsed.hostname or "").strip().lower()
    if host not in LOCAL_HOSTS:
        return False
    if allowed_local_origins:
        target_norm = _normalize_origin_str(parsed.scheme or "http", host, port)
        allowed_norm: set[str] = set()
        for item in allowed_local_origins:
            try:
                p = urlparse(item.strip())
                if p.scheme and p.hostname:
                    allowed_norm.add(_normalize_origin_str(p.scheme, p.hostname, p.port))
            except ValueError:
                continue
        return target_norm in allowed_norm
    return bool(allow_local)


def validate_url(
    url: str,
    allow_local: bool = False,
    allowed_local_origins: set[str] | None = None,
) -> tuple[bool, str | None]:
    """驗證單一 URL 是否允許連線。回傳 (is_allowed, reason)。"""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        return False, f"無效的 URL 格式或連接埠：{exc}"

    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return False, f"不允許的通訊協定：{parsed.scheme!r}（僅允許 http 與 https）"

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "URL 缺少主機名稱 (hostname)"

    local_permitted = is_trusted_local_origin(
        url,
        allow_local=allow_local,
        allowed_local_origins=allowed_local_origins,
    )

    if hostname in BLOCKED_METADATA_HOSTS or hostname.endswith(".internal"):
        return False, f"禁止連線至雲端內部／中繼資料主機：{hostname}"

    if hostname in LOCAL_HOSTS:
        if local_permitted:
            return True, None
        return False, f"禁止連線至本機位址：{hostname}（僅本機測試白名單允許）"

    effective_port = port or (443 if scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, effective_port)
    except socket.gaierror as exc:
        return False, f"網域無法解析（可能已失效、拼寫錯誤或已被封鎖）：{hostname} ({exc})"

    resolved_ips = {info[4][0] for info in addr_info if info[4]}
    if not resolved_ips:
        return False, f"無法解析出任何 IP 位址：{hostname}"

    for ip_str in resolved_ips:
        if local_permitted and ip_str in LOCAL_HOSTS:
            continue
        if not is_public_ip(ip_str):
            return False, f"主機 {hostname} 解析至非公開內部網路位址 ({ip_str})，已由安全防護攔截"

    return True, None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止自動跟隨 3xx 重新導向，以便逐跳先驗證 Location URL。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_navigation_redirects(
    initial_url: str,
    allow_local: bool = False,
    allowed_local_origins: set[str] | None = None,
    max_hops: int = 10,
    timeout_sec: float = 8.0,
) -> tuple[bool, str | None, bool]:
    """在交由瀏覽器導航前，逐跳預檢 HTTP 3xx 重新導向目標並檢查 TLS 憑證有效性。

    回傳 (is_allowed, reason, tls_valid)。
    """
    curr_url = initial_url
    strict_ctx = ssl.create_default_context()
    strict_opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=strict_ctx),
    )
    tls_valid = True

    for _ in range(max_hops):
        ok, reason = validate_url(
            curr_url,
            allow_local=allow_local,
            allowed_local_origins=allowed_local_origins,
        )
        if not ok:
            return False, reason, tls_valid

        status = None
        headers = None
        # 先使用輕量 HEAD 預檢以減少對銀行／政府 WAF 的雙重 GET 觸發；若不支援 HEAD (405/501) 再退回 GET
        for method in ("HEAD", "GET"):
            req = urllib.request.Request(
                curr_url,
                method=method,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                    )
                },
            )
            try:
                with strict_opener.open(req, timeout=timeout_sec) as resp:
                    status = resp.status
                    headers = resp.headers
                break
            except urllib.error.HTTPError as exc:
                status = exc.code
                headers = exc.headers
                if method == "HEAD" and status in (405, 501):
                    continue
                break
            except urllib.error.URLError as exc:
                if isinstance(getattr(exc, "reason", None), ssl.SSLError):
                    tls_valid = False
                return True, None, tls_valid
            except ssl.SSLError:
                tls_valid = False
                return True, None, tls_valid
            except Exception:
                return True, None, tls_valid

        if status in REDIRECT_STATUSES and headers is not None:
            location = headers.get("Location")
            if not location:
                return True, None, tls_valid
            next_url = urljoin(curr_url, location)
            ok_next, reason_next = validate_url(
                next_url,
                allow_local=allow_local,
                allowed_local_origins=allowed_local_origins,
            )
            if not ok_next:
                return False, f"重新導向目標 ({next_url}) 被安全防護阻擋：{reason_next}", tls_valid
            curr_url = next_url
        else:
            return True, None, tls_valid

    return False, f"重新導向超過最大允許次數 ({max_hops})，疑似惡意跳轉迴圈", tls_valid
