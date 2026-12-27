from flask import Flask
from app import db
from app.config import Config
from app.routes import bp


def create_app(test_config: dict | None = None) -> Flask:
    """App factory khởi tạo ứng dụng Flask (bản Baseline)."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config is not None:
        app.config.update(test_config)

    db.init_app(app)
    app.register_blueprint(bp)

    # [VULN-06] Bản Baseline cố tình chưa thiết lập HTTP Security Headers
    # (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy)
    # để OWASP ZAP Baseline Scan phát hiện làm mốc đối chứng.

    return app
