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
