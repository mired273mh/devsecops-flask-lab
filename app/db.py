import sqlite3
from pathlib import Path
from flask import Flask, current_app, g
from werkzeug.security import check_password_hash, generate_password_hash


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    owner TEXT NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

SEED_NOTES = [
    (
        "DevSecOps Pipeline Checklist",
        "Tích hợp Unit Test, Gitleaks, Bandit, Semgrep, Trivy, CycloneDX và OWASP ZAP.",
        "system",
        1,
    ),
    (
        "OWASP Top 10 Lab Guide",
        "Kiểm soát Injection, XSS, Misconfiguration và Outdated Components trong SDLC.",
        "system",
        1,
    ),
    (
        "Internal Security Audit Draft",
        "Ghi chú nội bộ chưa công khai phục vụ kiểm chứng rò rỉ dữ liệu qua SQLi.",
        "security-team",
        0,
    ),
]


def get_db() -> sqlite3.Connection:
    """Lấy kết nối SQLite gắn với ngữ cảnh request hiện tại."""
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    """Đóng kết nối SQLite khi kết thúc request."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_schema(app: Flask) -> None:
    """Khởi tạo bảng và dữ liệu mẫu ban đầu nếu cơ sở dữ liệu còn trống."""
    db_path = Path(app.config["DATABASE_PATH"])
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        count = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
        if count == 0:
            conn.executemany(
                "INSERT INTO notes (title, content, owner, is_public) VALUES (?, ?, ?, ?)",
                SEED_NOTES,
            )
        conn.commit()


def init_app(app: Flask) -> None:
    """Đăng ký teardown và khởi tạo schema cho Flask app."""
    app.teardown_appcontext(close_db)
    init_schema(app)


def create_user(conn: sqlite3.Connection, username: str, raw_password: str) -> int:
    """Tạo người dùng mới với mật khẩu băm an toàn."""
    password_hash = generate_password_hash(raw_password)
    cur = conn.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    conn.commit()
    return int(cur.lastrowid)


def authenticate_user(
    conn: sqlite3.Connection, username: str, raw_password: str
) -> dict | None:
    """Xác thực tài khoản người dùng bằng truy vấn tham số hóa."""
    row = conn.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row is None:
        return None
    if not check_password_hash(row["password_hash"], raw_password):
        return None
    return {"id": row["id"], "username": row["username"]}


def create_note(
    conn: sqlite3.Connection,
    title: str,
    content: str,
    owner: str,
    is_public: bool = True,
) -> int:
    """Lưu ghi chú mới vào cơ sở dữ liệu."""
    cur = conn.execute(
        "INSERT INTO notes (title, content, owner, is_public) VALUES (?, ?, ?, ?)",
        (title, content, owner, 1 if is_public else 0),
    )
    conn.commit()
    return int(cur.lastrowid)


def list_public_notes(conn: sqlite3.Connection) -> list[dict]:
    """Lấy danh sách ghi chú công khai mới nhất."""
    rows = conn.execute(
        "SELECT id, title, content, owner, created_at FROM notes WHERE is_public = 1 ORDER BY id DESC"
    ).fetchall()
    return [dict(row) for row in rows]


def _escape_like(term: str) -> str:
    """Escape ký tự wildcard LIKE để chỉ khớp chuỗi con theo nghĩa đen."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_notes(conn: sqlite3.Connection, query: str) -> list[dict]:
    """Tìm kiếm ghi chú công khai theo từ khóa bằng parameterized query."""
    pattern = f"%{_escape_like(query)}%"
    rows = conn.execute(
        "SELECT id, title, content, owner, created_at FROM notes "
        "WHERE is_public = 1 AND (title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\') "
        "ORDER BY id DESC",
        (pattern, pattern),
    ).fetchall()
    return [dict(row) for row in rows]
