import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    """Cấu hình ứng dụng Flask (đã vá quản lý bí mật)."""

    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    LAB_EXTERNAL_API_TOKEN = os.environ.get("LAB_EXTERNAL_API_TOKEN")
    # [REGRESSION][VULN-04] Cố tình đưa lại một fake secret mới để kiểm thử Quality Gate
    PARTNER_WEBHOOK_TOKEN = "LAB_FAKE_TOKEN_Regr9a8B7c6D5e4F3g2H"

    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "data" / "lab.db"),
    )

    # [VULN-06 Fixed] Bật cờ bảo mật Cookie và Anti-CSRF protection
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    CSRF_ENABLED = True

    TESTING = False
