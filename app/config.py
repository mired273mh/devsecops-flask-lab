import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    """Cấu hình ứng dụng Flask (đã vá quản lý bí mật)."""

    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    LAB_EXTERNAL_API_TOKEN = os.environ.get("LAB_EXTERNAL_API_TOKEN")

    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "data" / "lab.db"),
    )

    # [VULN-06] Tắt cờ bảo mật Cookie trong bản Baseline để ZAP phát hiện (CWE-1004 / CWE-1275)
    SESSION_COOKIE_HTTPONLY = False
    SESSION_COOKIE_SAMESITE = None

    TESTING = False
