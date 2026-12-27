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
    bad_reg = client.post(
        "/register",
        data={"username": "ab", "password": "123"},
    )
    assert bad_reg.status_code == 400

    ok_reg = client.post(
        "/register",
        data={"username": "student1", "password": "LabUserPass!2026"},
    )
    assert ok_reg.status_code == 302

    dup_reg = client.post(
        "/register",
        data={"username": "student1", "password": "LabUserPass!2026"},
    )
    assert dup_reg.status_code == 409

    bad_login = client.post(
        "/login",
        data={"username": "student1", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    ok_login = client.post(
        "/login",
        data={"username": "student1", "password": "LabUserPass!2026"},
    )
    assert ok_login.status_code == 302


def test_create_note_requires_authentication(client):
    resp = client.post(
        "/notes",
        data={"title": "Blocked Note", "content": "Should not save"},
    )
    assert resp.status_code == 401


def test_authenticated_user_can_create_and_search_note(client):
    client.post(
        "/register",
        data={"username": "alice", "password": "AliceLabPass!2026"},
    )
    login_resp = client.post(
        "/login",
        data={"username": "alice", "password": "AliceLabPass!2026"},
    )
    assert login_resp.status_code == 302

    create_resp = client.post(
        "/notes",
        data={
            "title": "Secure SDLC Note",
            "content": "Verify pipeline stages stay green.",
            "is_public": "true",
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

    logout_resp = client.post("/logout")
    assert logout_resp.status_code == 302

    after_logout = client.post(
        "/notes",
        data={"title": "After Logout", "content": "Denied"},
    )
    assert after_logout.status_code == 401
