import random
import sqlite3
from flask import (
    Blueprint,
    jsonify,
    redirect,
    render_template,
    render_template_string,
    request,
    session,
    url_for,
)
from app.db import (
    authenticate_user,
    create_note,
    create_user,
    get_db,
    list_public_notes,
    search_notes,
)

bp = Blueprint("main", __name__)

UI_BADGE_CLASSES = ("badge-teal", "badge-blue", "badge-purple")


@bp.get("/health")
def health():
    """Endpoint kiểm tra trạng thái sống của ứng dụng (Docker HEALTHCHECK / CI probe)."""
    return jsonify({"status": "ok", "service": "devsecops-flask-lab"}), 200


@bp.get("/")
def index():
    """Trang chủ hiển thị danh sách ghi chú công khai."""
    # Thiết lập session thăm trang để kiểm chứng cookie flags khi quét DAST
    session["visits"] = session.get("visits", 0) + 1

    # [FP-01] Mẫu kiểm chứng False Positive có kiểm soát:
    # random.choice kích hoạt Bandit B311 (LOW) nhưng chỉ chọn CSS class trang trí UI, không liên quan bảo mật.
    badge_class = random.choice(UI_BADGE_CLASSES)

    db = get_db()
    notes = list_public_notes(db)
    return render_template(
        "index.html",
        notes=notes,
        username=session.get("username"),
        visits=session["visits"],
        badge_class=badge_class,
    )


@bp.get("/search")
def search():
    """Tìm kiếm ghi chú công khai theo từ khóa q."""
    query = request.args.get("q", "").strip()
    db = get_db()
    notes = search_notes(db, query)

    # [VULN-02] Reflected XSS (CWE-79): Render trực tiếp HTML bằng render_template_string với input chưa escape
    items_html = "".join(
        f"<li><strong>{n['title']}</strong> ({n['owner']}): {n['content']}</li>"
        for n in notes
    )
    return render_template_string(
        f"""<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>Tìm kiếm - DevSecOps Lab</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <main class="container">
    <h1>Kết quả tìm kiếm cho: {query}</h1>
    <p>Tìm thấy {len(notes)} ghi chú phù hợp.</p>
    <ul class="note-list">{items_html}</ul>
    <p><a href="/">Quay lại trang chủ</a></p>
  </main>
</body>
</html>"""
    )


@bp.route("/register", methods=["GET", "POST"])
def register():
    """Đăng ký tài khoản người dùng mới."""
    if request.method == "GET":
        return render_template("register.html")

    payload = request.get_json(silent=True) if request.is_json else request.form
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""

    if len(username) < 3 or len(password) < 6:
        if request.is_json:
            return jsonify({"error": "Tên đăng nhập >= 3 ký tự và mật khẩu >= 6 ký tự"}), 400
        return (
            render_template(
                "register.html",
                error="Tên đăng nhập phải từ 3 ký tự và mật khẩu từ 6 ký tự.",
            ),
            400,
        )

    db = get_db()
    try:
        user_id = create_user(db, username, password)
    except sqlite3.IntegrityError:
        if request.is_json:
            return jsonify({"error": "Tên đăng nhập đã tồn tại"}), 409
        return render_template("register.html", error="Tên đăng nhập đã tồn tại."), 409

    if request.is_json:
        return jsonify({"id": user_id, "username": username}), 201
    return redirect(url_for("main.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    """Đăng nhập người dùng."""
    if request.method == "GET":
        return render_template("login.html")

    payload = request.get_json(silent=True) if request.is_json else request.form
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""

    db = get_db()
    user = authenticate_user(db, username, password)
    if user is None:
        if request.is_json:
            return jsonify({"error": "Sai tên đăng nhập hoặc mật khẩu"}), 401
        return render_template("login.html", error="Sai tên đăng nhập hoặc mật khẩu."), 401

    session["username"] = user["username"]
    if request.is_json:
        return jsonify({"message": "Đăng nhập thành công", "username": user["username"]}), 200
    return redirect(url_for("main.index"))


@bp.post("/logout")
def logout():
    """Đăng xuất khỏi phiên làm việc hiện tại."""
    session.pop("username", None)
    return redirect(url_for("main.index"))


@bp.post("/notes")
def add_note():
    """Tạo ghi chú mới (yêu cầu đã đăng nhập)."""
    username = session.get("username")
    if not username:
        if request.is_json:
            return jsonify({"error": "Yêu cầu đăng nhập"}), 401
        return (
            render_template("login.html", error="Vui lòng đăng nhập để tạo ghi chú."),
            401,
        )

    payload = request.get_json(silent=True) if request.is_json else request.form
    title = (payload.get("title") or "").strip()
    content = (payload.get("content") or "").strip()
    is_public = str(payload.get("is_public", "true")).lower() in ("1", "true", "on", "yes")

    if not title or not content:
        if request.is_json:
            return jsonify({"error": "Tiêu đề và nội dung không được để trống"}), 400
        return redirect(url_for("main.index")), 400

    db = get_db()
    note_id = create_note(db, title=title, content=content, owner=username, is_public=is_public)
    if request.is_json:
        return jsonify({"id": note_id, "title": title, "owner": username}), 201
    return redirect(url_for("main.index"))


@bp.get("/api/notes")
def api_list_notes():
    """API trả về danh sách ghi chú công khai dạng JSON."""
    db = get_db()
    return jsonify({"notes": list_public_notes(db)}), 200
