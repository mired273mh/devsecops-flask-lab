import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    """Cấu hình ứng dụng Flask (bản Baseline)."""

    # [VULN-04] Hardcoded fake secrets trong mã nguồn (CWE-798)
    # Lưu ý an toàn phòng lab: Đây là chuỗi giả lập để kiểm thử Gitleaks, không phải bí mật thật.
    SECRET_KEY = "LAB_FAKE_SECRET_9f8e7d6c5b4a3210fedcba9876543210"
    LAB_EXTERNAL_API_TOKEN = "LAB_FAKE_TOKEN_a1b2c3d4e5f60718293a4b5c6d7e8f90"

    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "data" / "lab.db"),
    )

    # [VULN-06] Tắt cờ bảo mật Cookie trong bản Baseline để ZAP phát hiện (CWE-1004 / CWE-1275)
    SESSION_COOKIE_HTTPONLY = False
    SESSION_COOKIE_SAMESITE = None

    TESTING = False
