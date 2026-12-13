"""站主專屬 API 權限鎖定模組（圖片金鑰檔 SHA-256 ＋ 通關密語雙軌驗證）。

設計原則：
1. 若未設定任何 ACCESS_FILE_HASH / ACCESS_PASS_HASH / ACCESS_PASSPHRASE 環境變數，
   鎖定功能預設關閉（方便本機開發與自動化測試）。
2. 一旦於 Cloud Run（或 .env）設定任一雜湊值：
   - 一般訪客仍可免費使用 Playwright 無頭瀏覽器、網域註冊天數、3 項免金鑰情資與 14 條防詐規則；
   - 4 組站主專屬 API（Gemini、Groq、Google Safe Browsing、VirusTotal）全面鎖定，
     必須上傳原始金鑰圖片檔（僅於記憶體串流計算 SHA-256，絕不落盤）或輸入通關密語解鎖。
3. 驗證通過後核發 HMAC-SHA256 簽章之 HttpOnly / SameSite=Strict Cookie（預設 12 小時有效），
   上台實機演示結束後可一鍵「鎖定／登出」立即撤銷。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from analyzer.reputation import _get_env_key

COOKIE_NAME = "link_inspector_auth"
SESSION_TTL_SEC = 12 * 3600
MAX_UNLOCK_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB
PBKDF2_ITERATIONS = 200_000


def _configured_values() -> tuple[str, str, str]:
    file_hash = _get_env_key("ACCESS_FILE_HASH").strip().lower()
    pass_hash = _get_env_key("ACCESS_PASS_HASH").strip()
    pass_plain = _get_env_key("ACCESS_PASSPHRASE").strip()
    return file_hash, pass_hash, pass_plain


def is_lock_enabled() -> bool:
    file_hash, pass_hash, pass_plain = _configured_values()
    return bool(file_hash or pass_hash or pass_plain)


def auth_capabilities() -> dict[str, bool]:
    file_hash, pass_hash, pass_plain = _configured_values()
    return {
        "lock_enabled": bool(file_hash or pass_hash or pass_plain),
        "supports_file": bool(file_hash),
        "supports_passphrase": bool(pass_hash or pass_plain),
    }


def make_passphrase_hash(passphrase: str) -> str:
    """產生加鹽 PBKDF2-HMAC-SHA256 雜湊字串（供寫入 ACCESS_PASS_HASH）。"""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_file_sha256(digest_hex: str) -> bool:
    """以常數時間比對上傳檔案之 SHA-256 雜湊是否符合 ACCESS_FILE_HASH。"""
    file_hash, _, _ = _configured_values()
    if not file_hash or len(file_hash) != 64:
        return False
    candidate = (digest_hex or "").strip().lower()
    if len(candidate) != 64:
        return False
    return hmac.compare_digest(candidate, file_hash)


def verify_passphrase(candidate: str) -> bool:
    """以常數時間驗證通關密語（支援 PBKDF2 雜湊、純 SHA-256 雜湊或明文環境變數）。"""
    if not candidate:
        return False
    _, pass_hash, pass_plain = _configured_values()

    if pass_hash:
        if pass_hash.startswith("pbkdf2_sha256$"):
            parts = pass_hash.split("$")
            if len(parts) == 4:
                try:
                    iters = int(parts[1])
                    salt = bytes.fromhex(parts[2])
                    expected_hex = parts[3].lower()
                    actual = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt, iters).hex()
                    if hmac.compare_digest(actual, expected_hex):
                        return True
                except ValueError:
                    pass
        elif len(pass_hash) == 64:
            actual = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
            if hmac.compare_digest(actual, pass_hash.lower()):
                return True

    if pass_plain:
        cand_digest = hashlib.sha256(candidate.encode("utf-8")).digest()
        plain_digest = hashlib.sha256(pass_plain.encode("utf-8")).digest()
        if hmac.compare_digest(cand_digest, plain_digest):
            return True

    return False


def _session_signing_key() -> bytes:
    explicit = _get_env_key("SESSION_SECRET").strip()
    if explicit:
        return hashlib.sha256(explicit.encode("utf-8")).digest()
    file_hash, pass_hash, pass_plain = _configured_values()
    seed = f"link-inspector-session-v1|{file_hash}|{pass_hash}|{pass_plain}"
    return hashlib.sha256(seed.encode("utf-8")).digest()


def create_session_token(ttl_sec: int = SESSION_TTL_SEC) -> str:
    """建立含到期時間與隨機 Nonce 的 HMAC-SHA256 簽章 Session Token。"""
    exp = int(time.time()) + max(60, ttl_sec)
    nonce = secrets.token_hex(12)
    payload = f"{exp}.{nonce}"
    sig = hmac.new(_session_signing_key(), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_session_token(token: str | None) -> bool:
    """驗證 Session Cookie 的 HMAC 簽章與效期。"""
    if not token or not is_lock_enabled():
        return not is_lock_enabled()
    parts = token.strip().split(".")
    if len(parts) != 3:
        return False
    exp_s, nonce, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    payload = f"{exp_s}.{nonce}"
    expected_sig = hmac.new(_session_signing_key(), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected_sig)
