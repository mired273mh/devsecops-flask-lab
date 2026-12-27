import re


def _extract_csrf(client, path: str) -> str:
    """Lấy giá trị csrf_token từ form HTML render bởi server."""
    resp = client.get(path)
    assert resp.status_code == 200
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.get_data(as_text=True))
    assert match is not None, f"Không tìm thấy csrf_token tại {path}"
    return match.group(1)


def test_health_endpoint_returns_ok(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok", "service": "devsecops-flask-lab"}


def test_home_shows_public_notes_and_hides_private_notes(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "DevSecOps Pipeline Checklist" in html
    assert "Internal Security Audit Draft" not in html


def test_register_and_login_flow(client):
    csrf_reg = _extract_csrf(client, "/register")
    bad_reg = client.post(
        "/register",
        data={"username": "ab", "password": "123", "csrf_token": csrf_reg},
    )
    assert bad_reg.status_code == 400

    ok_reg = client.post(
        "/register",
        data={"username": "student1", "password": "LabUserPass!2026", "csrf_token": csrf_reg},
    )
    assert ok_reg.status_code == 302

    dup_reg = client.post(
        "/register",
        data={"username": "student1", "password": "LabUserPass!2026", "csrf_token": csrf_reg},
    )
    assert dup_reg.status_code == 409

    csrf_login = _extract_csrf(client, "/login")
    bad_login = client.post(
        "/login",
        data={"username": "student1", "password": "WrongPassword!", "csrf_token": csrf_login},
    )
    assert bad_login.status_code == 401

    ok_login = client.post(
        "/login",
        data={"username": "student1", "password": "LabUserPass!2026", "csrf_token": csrf_login},
    )
    assert ok_login.status_code == 302


def test_create_note_requires_authentication(client):
    resp = client.post(
        "/notes",
        data={"title": "Blocked Note", "content": "Should not save"},
    )
    assert resp.status_code == 401


def test_authenticated_user_can_create_and_search_note(client):
    csrf_reg = _extract_csrf(client, "/register")
    client.post(
        "/register",
        data={"username": "alice", "password": "AliceLabPass!2026", "csrf_token": csrf_reg},
    )
    csrf_login = _extract_csrf(client, "/login")
    login_resp = client.post(
        "/login",
        data={"username": "alice", "password": "AliceLabPass!2026", "csrf_token": csrf_login},
    )
    assert login_resp.status_code == 302

    csrf_home = _extract_csrf(client, "/")
    create_resp = client.post(
        "/notes",
        data={
            "title": "Secure SDLC Note",
            "content": "Verify pipeline stages stay green.",
            "is_public": "true",
            "csrf_token": csrf_home,
        },
    )
    assert create_resp.status_code == 302

    api_resp = client.get("/api/notes")
    assert api_resp.status_code == 200
    titles = [item["title"] for item in api_resp.get_json()["notes"]]
    assert "Secure SDLC Note" in titles

    search_resp = client.get("/search?q=Secure+SDLC")
    assert search_resp.status_code == 200
    assert "Secure SDLC Note" in search_resp.get_data(as_text=True)

    logout_resp = client.post("/logout", data={"csrf_token": csrf_home})
    assert logout_resp.status_code == 302

    after_logout = client.post(
        "/notes",
        data={"title": "After Logout", "content": "Denied"},
    )
    assert after_logout.status_code == 401


def test_sqli_payload_does_not_leak_private_notes_or_bypass_login(client):
    """Kiểm chứng VULN-01: SQL injection không vượt xác thực và không lộ ghi chú riêng tư."""
    csrf_login = _extract_csrf(client, "/login")
    login_resp = client.post(
        "/login",
        data={
            "username": "' OR '1'='1",
            "password": "wrong-password",
            "csrf_token": csrf_login,
        },
    )
    assert login_resp.status_code == 401

    search_sqli = client.get("/search?q=%27+OR+1%3D1+--")
    assert search_sqli.status_code == 200
    assert "Internal Security Audit Draft" not in search_sqli.get_data(as_text=True)

    search_wildcard = client.get("/search?q=%25")
    assert search_wildcard.status_code == 200
    assert "Internal Security Audit Draft" not in search_wildcard.get_data(as_text=True)


def test_xss_payload_is_html_escaped_in_search(client):
    """Kiểm chứng VULN-02: payload XSS tại /search được HTML-escape an toàn bởi Jinja2."""
    resp = client.get("/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_debug_mode_disabled_and_no_hardcoded_lab_secrets(tmp_path):
    """Kiểm chứng VULN-03 & VULN-04: tắt debug mode và không còn secret giả mặc định trong config."""
    from app import create_app

    flask_app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "security_config_check.db"),
        }
    )
    assert flask_app.debug is False
    secret_key = str(flask_app.config.get("SECRET_KEY") or "")
    api_token = str(flask_app.config.get("LAB_EXTERNAL_API_TOKEN") or "")
    assert len(secret_key) >= 32
    assert "LAB_FAKE_" not in secret_key
    assert "LAB_FAKE_" not in api_token


def test_security_headers_and_cookie_flags_are_present(client):
    """Kiểm chứng VULN-06: đầy đủ HTTP Security Headers và cờ HttpOnly + SameSite=Lax cho cookie."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "default-src 'self'" in (resp.headers.get("Content-Security-Policy") or "")
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "Permissions-Policy" in resp.headers
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert resp.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
    assert resp.headers.get("Cross-Origin-Embedder-Policy") == "require-corp"
    assert "no-store" in (resp.headers.get("Cache-Control") or "")

    cookies = resp.headers.getlist("Set-Cookie")
    assert any("HttpOnly" in c and "SameSite=Lax" in c for c in cookies)


def test_csrf_rejects_missing_token_on_form_post(client):
    """Kiểm chứng VULN-06 / ZAP 10202: chặn 403 khi form POST thiếu csrf_token hợp lệ."""
    unauth_login = client.post(
        "/login",
        data={"username": "admin", "password": "wrong-password"},
    )
    assert unauth_login.status_code == 403

    csrf_reg = _extract_csrf(client, "/register")
    reg_resp = client.post(
        "/register",
        data={
            "username": "sec_csrf_user",
            "password": "SecTestPassword!2026",
            "csrf_token": csrf_reg,
        },
    )
    assert reg_resp.status_code == 302

    csrf_login = _extract_csrf(client, "/login")
    login_resp = client.post(
        "/login",
        data={
            "username": "sec_csrf_user",
            "password": "SecTestPassword!2026",
            "csrf_token": csrf_login,
        },
    )
    assert login_resp.status_code == 302

    no_csrf_note = client.post(
        "/notes",
        data={"title": "CSRF Bypass Attempt", "content": "Should be blocked"},
    )
    assert no_csrf_note.status_code == 403
