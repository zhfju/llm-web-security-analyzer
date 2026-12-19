"""防詐騙連結與訊息檢測工具 — 網頁介面後端（FastAPI）。

啟動：
    python app.py                                                # http://127.0.0.1:8000
    python app.py --allow-local-origin http://127.0.0.1:8765     # 允許掃描指定本機測試站

端點：
    GET  /                 前端檢測介面
    GET  /notices          第三方開源授權聲明（THIRD_PARTY_NOTICES.md）
    GET  /api/config       可用的 LLM 引擎狀態（只回傳布林值，不回傳任何金鑰）
    POST /api/analyze      輸入解析（支援純網址或整則簡訊/Email）+ 無頭瀏覽器擷取 + 網域年齡/5大情資 + 14 條防詐規則
    POST /api/report       以 analysis_id 執行多模態／多引擎 LLM 交叉判讀
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
import hashlib
import logging
import os
from pathlib import Path
import re
import threading
import time
from typing import Literal
import urllib.request
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import uvicorn

from analyzer.auth import (
    COOKIE_NAME,
    MAX_UNLOCK_FILE_BYTES,
    SESSION_TTL_SEC,
    auth_capabilities,
    create_session_token,
    is_lock_enabled,
    verify_file_sha256,
    verify_passphrase,
    verify_session_token,
)
from analyzer.engine import analyze_input
from analyzer.llm import generate_security_report
from analyzer.reputation import _get_env_key

ROOT = Path(__file__).resolve().parent
WEB_DIR = ROOT / "web"
NOTICES_PATH = ROOT / "THIRD_PARTY_NOTICES.md"

logger = logging.getLogger("analyzer.app")

IS_CLOUD_RUN = bool(os.environ.get("K_SERVICE"))
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", "3" if IS_CLOUD_RUN else "2"))
MAX_CONCURRENT_REPORTS = int(os.environ.get("MAX_CONCURRENT_REPORTS", "4" if IS_CLOUD_RUN else "3"))
MAX_CACHED_RESULTS = 100
RESULT_TTL_SEC = 1800.0
RATE_LIMIT_ANALYZE_PER_MIN = int(os.environ.get("RATE_LIMIT_ANALYZE_PER_MIN", "12"))
RATE_LIMIT_REPORT_PER_MIN = int(os.environ.get("RATE_LIMIT_REPORT_PER_MIN", "18"))
RATE_LIMIT_WINDOW_SEC = 60.0
AUTH_MAX_FAILURES_PER_15MIN = 6
AUTH_LOCKOUT_WINDOW_SEC = 900.0

_scan_slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)
_report_slots = threading.BoundedSemaphore(MAX_CONCURRENT_REPORTS)
_results: "OrderedDict[str, tuple[float, dict]]" = OrderedDict()
_results_lock = threading.Lock()
_rate_buckets: dict[tuple[str, str], deque[float]] = {}
_rate_lock = threading.Lock()
_auth_fail_buckets: dict[str, deque[float]] = {}
_auth_fail_lock = threading.Lock()
_allowed_local_origins: set[str] = set()
_allow_all_local: bool = False

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "manifest-src 'self'; "
        "worker-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}

_SECRET_PATTERNS = (
    (
        re.compile(
            r"([?&][A-Za-z0-9._-]*(?:key|token|secret|password|passwd|pwd|auth|session|sid|code|jwt|ticket)[A-Za-z0-9._-]*=)[^&\s'\"#<>]+",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "<REDACTED>"),
    (re.compile(r"gsk_[0-9A-Za-z]{20,}"), "<REDACTED>"),
    (re.compile(r"AQ\.[0-9A-Za-z_-]{30,}"), "<REDACTED>"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}"), "<REDACTED>"),
    (
        re.compile(
            r"((?:api\.telegram\.org/bot\d{5,14}:)|(?:discord(?:app)?\.com/api/webhooks/\d+/))[A-Za-z0-9_-]{12,}",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
)


def scrub(text: str) -> str:
    """移除字串中可能夾帶的 API 金鑰與 Bot／Webhook 密鑰，避免回傳給瀏覽器或寫入回應。"""
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def _scrub_obj(obj):
    if isinstance(obj, str):
        return scrub(obj)
    if isinstance(obj, list):
        return [_scrub_obj(v) for v in obj]
    if isinstance(obj, dict):
        # screenshot_b64 與 focus_screenshot_b64 為純 JPEG Base64，不需逐字元執行正規表示式以免耗費 CPU
        return {
            k: (v if k in ("screenshot_b64", "focus_screenshot_b64") else _scrub_obj(v))
            for k, v in obj.items()
        }
    return obj


class AnalyzeRequest(BaseModel):
    input: str | None = Field(default=None, max_length=6000)
    url: str | None = Field(default=None, max_length=6000)
    target_url: str | None = Field(default=None, max_length=2048)
    device: Literal["auto", "mobile", "desktop"] = "auto"


class ReportRequest(BaseModel):
    analysis_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    provider: Literal["auto", "gemini", "groq", "ollama"] = "auto"
    model: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:/-]{1,80}$")


class UnlockPassRequest(BaseModel):
    passphrase: str = Field(min_length=1, max_length=256)


def _ollama_available() -> bool:
    if IS_CLOUD_RUN:
        return False
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=1.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def _client_ip(request: Request) -> str:
    if IS_CLOUD_RUN:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            first = xff.split(",")[0].strip()
            if first:
                return first
    return (request.client.host if request.client else "") or "unknown"


def _check_rate_limit(request: Request, bucket: str, max_requests: int) -> None:
    """依來源 IP 執行滑動視窗頻率限制，防止公開部署時遭爬蟲濫用 API 額度。"""
    if max_requests <= 0:
        return
    ip = _client_ip(request)
    enforce_local = os.environ.get("RATE_LIMIT_ENFORCE_LOCAL") == "1"
    if not enforce_local and ip in ("127.0.0.1", "::1", "testclient"):
        return

    now = time.monotonic()
    key = (bucket, ip)
    with _rate_lock:
        if len(_rate_buckets) > 2000:
            stale = [
                k for k, dq in _rate_buckets.items()
                if not dq or (now - dq[-1]) > RATE_LIMIT_WINDOW_SEC
            ]
            for k in stale:
                _rate_buckets.pop(k, None)
        dq = _rate_buckets.setdefault(key, deque())
        while dq and (now - dq[0]) >= RATE_LIMIT_WINDOW_SEC:
            dq.popleft()
        if len(dq) >= max_requests:
            raise HTTPException(
                status_code=429,
                detail="您的檢測頻率過高，請於 1 分鐘後再試。",
            )
        dq.append(now)


def _check_auth_lockout(request: Request) -> None:
    ip = _client_ip(request)
    now = time.monotonic()
    with _auth_fail_lock:
        dq = _auth_fail_buckets.get(ip)
        if not dq:
            return
        while dq and (now - dq[0]) >= AUTH_LOCKOUT_WINDOW_SEC:
            dq.popleft()
        if len(dq) >= AUTH_MAX_FAILURES_PER_15MIN:
            raise HTTPException(
                status_code=429,
                detail="驗證失敗次數過多，已暫時鎖定 15 分鐘。",
            )


def _record_auth_failure(request: Request) -> None:
    ip = _client_ip(request)
    now = time.monotonic()
    with _auth_fail_lock:
        dq = _auth_fail_buckets.setdefault(ip, deque())
        while dq and (now - dq[0]) >= AUTH_LOCKOUT_WINDOW_SEC:
            dq.popleft()
        dq.append(now)


def _clear_auth_failures(request: Request) -> None:
    ip = _client_ip(request)
    with _auth_fail_lock:
        _auth_fail_buckets.pop(ip, None)


def _is_unlocked(request: Request) -> bool:
    if not is_lock_enabled():
        return True
    return verify_session_token(request.cookies.get(COOKIE_NAME))


def _set_auth_cookie(response: Response, request: Request) -> None:
    secure = IS_CLOUD_RUN or request.headers.get("x-forwarded-proto", "").lower() == "https"
    response.set_cookie(
        key=COOKIE_NAME,
        value=create_session_token(),
        max_age=SESSION_TTL_SEC,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )


def _store_result(result: dict) -> str:
    analysis_id = uuid.uuid4().hex
    now = time.time()
    with _results_lock:
        expired = [k for k, (ts, _) in _results.items() if now - ts > RESULT_TTL_SEC]
        for k in expired:
            _results.pop(k, None)
        _results[analysis_id] = (now, result)
        while len(_results) > MAX_CACHED_RESULTS:
            _results.popitem(last=False)
    return analysis_id


def _load_result(analysis_id: str) -> dict | None:
    now = time.time()
    with _results_lock:
        entry = _results.get(analysis_id)
        if not entry:
            return None
        ts, data = entry
        if now - ts > RESULT_TTL_SEC:
            _results.pop(analysis_id, None)
            return None
        return data


def create_app() -> FastAPI:
    app = FastAPI(title="連結與訊息風險檢測", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.headers.get("x-forwarded-proto", "").lower() == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path.startswith("/api/") or request.url.path.startswith("/static/") or request.url.path == "/":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        return response

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html", media_type="text/html; charset=utf-8")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/manifest.webmanifest", include_in_schema=False)
    def web_manifest() -> FileResponse:
        return FileResponse(
            WEB_DIR / "manifest.webmanifest",
            media_type="application/manifest+json; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    @app.get("/sw.js", include_in_schema=False)
    def service_worker() -> FileResponse:
        return FileResponse(
            WEB_DIR / "sw.js",
            media_type="application/javascript; charset=utf-8",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Service-Worker-Allowed": "/",
            },
        )

    @app.get("/apple-touch-icon.png", include_in_schema=False)
    def apple_touch_icon() -> FileResponse:
        return FileResponse(
            WEB_DIR / "static" / "icons" / "apple-touch-icon.png",
            media_type="image/png",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/notices", include_in_schema=False)
    def notices() -> PlainTextResponse:
        if not NOTICES_PATH.is_file():
            raise HTTPException(status_code=404, detail="找不到授權聲明檔")
        return PlainTextResponse(NOTICES_PATH.read_text(encoding="utf-8"), media_type="text/plain; charset=utf-8")

    @app.get("/api/config")
    def config(request: Request) -> dict:
        caps = auth_capabilities()
        unlocked = _is_unlocked(request)
        return {
            "llm": {
                "gemini": bool(_get_env_key("GEMINI_API_KEY", "GOOGLE_AI_STUDIO_API_KEY")),
                "groq": bool(_get_env_key("GROQ_API_KEY")),
                "ollama": _ollama_available(),
            },
            "reputation_apis": {
                "google_safe_browsing": bool(_get_env_key("GOOGLE_SAFE_BROWSING_API_KEY", "GOOGLE_SAFE_BROWSING_KEY")),
                "virustotal": bool(_get_env_key("VIRUSTOTAL_API_KEY", "VIRUSTOTAL_KEY")),
            },
            "allow_local": bool(_allow_all_local or _allowed_local_origins),
            "cloud_mode": IS_CLOUD_RUN,
            "auth": {
                **caps,
                "unlocked": unlocked,
            },
        }

    @app.post("/api/auth/unlock-pass")
    def unlock_with_passphrase(body: UnlockPassRequest, request: Request) -> JSONResponse:
        if not is_lock_enabled():
            return JSONResponse({"unlocked": True, "detail": "目前未啟用權限鎖定。"})
        _check_auth_lockout(request)
        if not verify_passphrase(body.passphrase):
            _record_auth_failure(request)
            raise HTTPException(status_code=401, detail="通關密語不正確。")
        _clear_auth_failures(request)
        resp = JSONResponse({"unlocked": True, "method": "passphrase"})
        _set_auth_cookie(resp, request)
        return resp

    @app.post("/api/auth/unlock-file")
    async def unlock_with_file(request: Request) -> JSONResponse:
        if not is_lock_enabled():
            return JSONResponse({"unlocked": True, "detail": "目前未啟用權限鎖定。"})
        _check_auth_lockout(request)
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_UNLOCK_FILE_BYTES:
            raise HTTPException(status_code=413, detail="檔案過大（上限 16 MB）。")

        hasher = hashlib.sha256()
        total_bytes = 0
        async for chunk in request.stream():
            if not chunk:
                continue
            total_bytes += len(chunk)
            if total_bytes > MAX_UNLOCK_FILE_BYTES:
                raise HTTPException(status_code=413, detail="檔案過大（上限 16 MB）。")
            hasher.update(chunk)

        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="請選擇非空的金鑰圖片檔案。")

        if not verify_file_sha256(hasher.hexdigest()):
            _record_auth_failure(request)
            raise HTTPException(status_code=401, detail="金鑰圖片雜湊值不符（請確認為未壓縮原檔）。")

        _clear_auth_failures(request)
        resp = JSONResponse({"unlocked": True, "method": "file"})
        _set_auth_cookie(resp, request)
        return resp

    @app.post("/api/auth/logout")
    def logout() -> JSONResponse:
        resp = JSONResponse({"unlocked": not is_lock_enabled()})
        resp.delete_cookie(key=COOKIE_NAME, path="/")
        return resp

    @app.post("/api/analyze")
    def analyze(body: AnalyzeRequest, request: Request) -> JSONResponse:
        _check_rate_limit(request, "analyze", RATE_LIMIT_ANALYZE_PER_MIN)
        raw_text = (body.input if body.input is not None else body.url) or ""
        raw_text = raw_text.strip()
        if not raw_text:
            raise HTTPException(status_code=422, detail="請貼上網址，或直接貼上簡訊、Email 內容。")

        unlocked = _is_unlocked(request)
        if not _scan_slots.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="目前有其他檢測正在進行，請稍候再試。")
        try:
            result = analyze_input(
                raw_text,
                allow_local=_allow_all_local,
                allowed_local_origins=_allowed_local_origins or None,
                capture_screenshot=True,
                device_profile=body.device,
                target_url_override=body.target_url,
                allow_api_keys=unlocked,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        except Exception:
            logger.exception("analyze_input failed")
            raise HTTPException(status_code=500, detail="檢測過程發生非預期錯誤，請檢查伺服器紀錄。")
        finally:
            _scan_slots.release()

        result.pop("llm_report", None)
        result["unlocked_apis"] = unlocked
        result["analysis_id"] = _store_result(result)
        return JSONResponse(_scrub_obj(result))

    @app.post("/api/report")
    def report(body: ReportRequest, request: Request) -> JSONResponse:
        if is_lock_enabled() and not _is_unlocked(request):
            raise HTTPException(
                status_code=403,
                detail="AI 交叉判讀與進階外部 API 目前處於鎖定狀態，請先解鎖。",
            )
        _check_rate_limit(request, "report", RATE_LIMIT_REPORT_PER_MIN)
        result = _load_result(body.analysis_id)
        if result is None:
            raise HTTPException(status_code=404, detail="分析結果已過期或不存在，請重新執行檢測。")
        if not result.get("findings"):
            raise HTTPException(status_code=422, detail="無可用的規則檢測結果。")

        if not _report_slots.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="AI 判讀請求繁忙，請稍候再試。")
        try:
            data = generate_security_report(result, provider=body.provider, model=body.model)
        except Exception:
            logger.exception("generate_security_report failed")
            raise HTTPException(status_code=500, detail="產生 AI 判讀時發生非預期錯誤。")
        finally:
            _report_slots.release()
        return JSONResponse(_scrub_obj(data))

    app.mount("/static", StaticFiles(directory=WEB_DIR / "static"), name="static")
    return app


app = create_app()


def main() -> None:
    global _allow_all_local
    default_host = os.environ.get("HOST", "0.0.0.0" if IS_CLOUD_RUN else "127.0.0.1")
    default_port = int(os.environ.get("PORT", "8000"))
    parser = argparse.ArgumentParser(description="連結與訊息風險檢測工具（網頁介面）")
    parser.add_argument("--host", default=default_host, help="監聽位址（預設本機；雲端環境自動綁定 0.0.0.0）")
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument("--allow-local", action="store_true", help="允許掃描本機所有埠號（僅供開發測試）")
    parser.add_argument(
        "--allow-local-origin",
        action="append",
        default=[],
        help="僅允許掃描指定的本機測試站 Origin，例如 http://127.0.0.1:8765（可重複指定）",
    )
    args = parser.parse_args()
    _allow_all_local = bool(args.allow_local)
    _allowed_local_origins.update(args.allow_local_origin)
    uvicorn.run(app, host=args.host, port=args.port, server_header=False, log_level="info")


if __name__ == "__main__":
    main()
