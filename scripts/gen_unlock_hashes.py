"""產生 Cloud Run / .env 專用的圖片金鑰檔 SHA-256 與通關密語 PBKDF2 雜湊工具。

用法：
    python scripts/gen_unlock_hashes.py --file "C:\\path\\to\\my_secret_photo.jpg"
    python scripts/gen_unlock_hashes.py --file "photo.jpg" --passphrase
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer.auth import make_passphrase_hash


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="產生 API 權限鎖定用雜湊值（圖片檔 SHA-256 ＋ 通關密語 PBKDF2）")
    parser.add_argument("--file", type=Path, default=None, help="作為金鑰的原始圖片檔案路徑（不會上傳或修改該檔）")
    parser.add_argument("--no-passphrase", action="store_true", help="略過通關密語雜湊產生")
    args = parser.parse_args()

    out_lines: list[str] = []

    if args.file is not None:
        if not args.file.is_file():
            print(f"[錯誤] 找不到檔案：{args.file}", file=sys.stderr)
            sys.exit(1)
        digest = sha256_file(args.file)
        out_lines.append(f"ACCESS_FILE_HASH={digest}")

    if not args.no_passphrase:
        pw1 = getpass.getpass("請輸入欲設定的通關密語（留空則略過，輸入過程不顯示）：")
        if pw1:
            pw2 = getpass.getpass("請再次輸入通關密語確認：")
            if pw1 != pw2:
                print("[錯誤] 兩次輸入的通關密語不一致。", file=sys.stderr)
                sys.exit(1)
            out_lines.append(f"ACCESS_PASS_HASH={make_passphrase_hash(pw1)}")

    if not out_lines:
        print("未產生任何雜湊值。請搭配 --file 指定圖片檔，或輸入通關密語。")
        return

    print("\n請將以下環境變數貼到 Google Cloud Run（變數和密鑰）或本機 .env：")
    print("-" * 72)
    for line in out_lines:
        print(line)
    print("-" * 72)
    if args.file is not None:
        print("提醒：請妥善保存該張「未壓縮原圖」（勿使用經 LINE/IG 壓縮後的複本，否則 SHA-256 會改變）。")


if __name__ == "__main__":
    main()
