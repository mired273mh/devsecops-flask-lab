import pytest
from app import create_app


@pytest.fixture()
def app(tmp_path):
    """Tạo instance Flask với SQLite DB cô lập cho mỗi test."""
    db_file = tmp_path / "test_lab.db"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(db_file),
            "SECRET_KEY": "pytest-ephemeral-test-key",
        }
    )
    yield application


@pytest.fixture()
def client(app):
    """HTTP test client gọi trực tiếp public endpoints."""
    return app.test_client()
