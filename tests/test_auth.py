"""Authentication, session protection, and password security tests."""

from database.models import User
from tests.conftest import extract_csrf_token


def _register_user(client, username="alice", email="alice@example.com", password="Password123!"):
    page = client.get("/register")
    token = extract_csrf_token(page.get_data(as_text=True))
    return client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=True,
    )


def _login_user(client, email="alice@example.com", password="Password123!"):
    page = client.get("/login")
    token = extract_csrf_token(page.get_data(as_text=True))
    return client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": email,
            "password": password,
        },
        follow_redirects=True,
    )


def test_valid_registration_and_password_hashing(app, client):
    resp = _register_user(client)
    assert resp.status_code == 200
    assert b"Registration successful" in resp.data

    with app.app_context():
        user = User.query.filter_by(email="alice@example.com").first()
        assert user is not None
        assert user.password_hash != "Password123!"
        assert user.check_password("Password123!")
        assert not user.check_password("WrongPass")


def test_duplicate_email_registration_prevented(client):
    _register_user(client, username="alice1", email="dup@example.com")
    page = client.get("/register")
    token = extract_csrf_token(page.get_data(as_text=True))
    resp = client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "alice2",
            "email": "dup@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
    )
    assert resp.status_code == 409
    assert b"already exists" in resp.data


def test_valid_and_invalid_login_and_logout(client):
    _register_user(client, username="bob", email="bob@example.com")

    # Invalid password
    page = client.get("/login")
    token = extract_csrf_token(page.get_data(as_text=True))
    bad_resp = client.post(
        "/login",
        data={"csrf_token": token, "email": "bob@example.com", "password": "BadPassword1"},
    )
    assert bad_resp.status_code == 401
    assert b"Invalid email address or password" in bad_resp.data

    # Valid login
    good_resp = _login_user(client, email="bob@example.com")
    assert good_resp.status_code == 200
    assert b"Security Operations Dashboard" in good_resp.data

    # Logout via CSRF-protected POST
    dash_html = good_resp.get_data(as_text=True)
    logout_token = extract_csrf_token(dash_html)
    out_resp = client.post("/logout", data={"csrf_token": logout_token}, follow_redirects=True)
    assert out_resp.status_code == 200
    assert b"signed out securely" in out_resp.data


def test_unauthorized_protected_routes_redirect(client):
    for protected_path in ("/dashboard", "/scan/new", "/history", "/reports", "/demo-lab", "/profile"):
        resp = client.get(protected_path, follow_redirects=False)
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]
