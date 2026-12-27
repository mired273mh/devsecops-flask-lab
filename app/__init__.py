import hmac
import secrets
from flask import Flask, abort, request, session
from app import db
from app.config import Config
from app.routes import bp


def get_or_create_csrf_token() -> str:
    """Sinh hoặc lấy Anti-CSRF token gắn với phiên làm việc."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def create_app(test_config: dict | None = None) -> Flask:
    """App factory khởi tạo ứng dụng Flask (đã tăng cường bảo mật HTTP/CSRF)."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config is not None:
        app.config.update(test_config)

    db.init_app(app)
    app.register_blueprint(bp)

    @app.context_processor
    def _inject_csrf():
        return {"csrf_token": get_or_create_csrf_token}

    @app.before_request
    def _verify_csrf():
        if not app.config.get("CSRF_ENABLED", True):
            return None
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        if request.is_json:
            return None
        # Giữ nguyên HTTP 401 cho request tạo ghi chú khi chưa đăng nhập
        if request.endpoint == "main.add_note" and not session.get("username"):
            return None
        expected = session.get("csrf_token", "")
        provided = request.form.get("csrf_token", "")
        if not expected or not provided or not hmac.compare_digest(expected, provided):
            abort(403)
        return None

    @app.after_request
    def _apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    return app
