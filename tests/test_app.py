"""End-to-end Flask application workflow, navigation, and access control tests."""

from database import db
from database.models import Scan, User
from tests.conftest import extract_csrf_token


def _create_and_login(client, username, email, password="Password123!"):
    reg = client.get("/register")
    client.post(
        "/register",
        data={
            "csrf_token": extract_csrf_token(reg.get_data(as_text=True)),
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=True,
    )
    log = client.get("/login")
    return client.post(
        "/login",
        data={
            "csrf_token": extract_csrf_token(log.get_data(as_text=True)),
            "email": email,
            "password": password,
        },
        follow_redirects=True,
    )


def test_full_scan_workflow_history_details_pdf_and_delete(app, client, demo_servers):
    dash = _create_and_login(client, "user_a", "user_a@example.com")
    assert dash.status_code == 200

    # Navigation routes
    for path in ("/", "/about", "/dashboard", "/scan/new", "/vulnerabilities", "/history", "/reports", "/demo-lab", "/profile"):
        res = client.get(path)
        assert res.status_code == 200

    # Submit synchronous test scan against vulnerable demo server
    new_page = client.get("/scan/new")
    token = extract_csrf_token(new_page.get_data(as_text=True))
    scan_resp = client.post(
        "/scan/new",
        data={
            "csrf_token": token,
            "target_url": demo_servers["vulnerable_url"],
            "authorized": "y",
            "max_depth": "2",
            "max_pages": "15",
            "modules": ["sqli", "xss", "csrf", "headers", "auth", "info"],
            "run_sync": "1",
        },
        follow_redirects=True,
    )
    assert scan_resp.status_code == 200
    assert b"Detected Vulnerabilities" in scan_resp.data

    with app.app_context():
        scan = Scan.query.first()
        assert scan is not None
        assert scan.total_vulnerabilities >= 5
        vuln_id = scan.vulnerabilities[0].id
        scan_id = scan.id

    # Vulnerability details page
    detail_resp = client.get(f"/vulnerabilities/{vuln_id}")
    assert detail_resp.status_code == 200
    assert b"Secure Coding Example" in detail_resp.data

    # PDF report download
    pdf_resp = client.get(f"/scan/{scan_id}/report.pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-")

    # User B access control check (403 Forbidden)
    client_b = app.test_client()
    _create_and_login(client_b, "user_b", "user_b@example.com")
    assert client_b.get(f"/scan/{scan_id}/results").status_code == 403
    assert client_b.get(f"/vulnerabilities/{vuln_id}").status_code == 403
    assert client_b.get(f"/scan/{scan_id}/report.pdf").status_code == 403

    # User A deletes scan
    hist_page = client.get("/history")
    del_token = extract_csrf_token(hist_page.get_data(as_text=True))
    del_resp = client.post(
        f"/scan/{scan_id}/delete",
        data={"csrf_token": del_token},
        follow_redirects=True,
    )
    assert del_resp.status_code == 200
    assert b"have been deleted" in del_resp.data

    with app.app_context():
        assert db.session.get(Scan, scan_id) is None


def test_scan_form_rejects_private_lan_and_metadata_ssrf(client):
    _create_and_login(client, "sec_user", "sec@example.com")
    for blocked_url in ("http://192.168.1.50/", "http://169.254.169.254/latest/meta-data/"):
        page = client.get("/scan/new")
        token = extract_csrf_token(page.get_data(as_text=True))
        resp = client.post(
            "/scan/new",
            data={
                "csrf_token": token,
                "target_url": blocked_url,
                "authorized": "y",
                "max_depth": "1",
                "max_pages": "5",
                "modules": ["headers"],
            },
        )
        assert resp.status_code == 400
        assert b"SSRF" in resp.data


def test_scan_form_accepts_authorized_public_url(app, client, monkeypatch):
    import socket
    from unittest.mock import patch

    def fake_getaddrinfo_public(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_public)

    _create_and_login(client, "pub_user", "pub@example.com")
    page = client.get("/scan/new")
    token = extract_csrf_token(page.get_data(as_text=True))
    with patch("app._launch_background_scan") as mock_launch:
        resp = client.post(
            "/scan/new",
            data={
                "csrf_token": token,
                "target_url": "example.com",
                "authorized": "y",
                "max_depth": "1",
                "max_pages": "5",
                "modules": ["headers"],
                "login_username": "admin",
                "login_password": "secret_transient_pw",
            },
        )
        assert resp.status_code == 302
        mock_launch.assert_called_once()
        with app.app_context():
            scan = Scan.query.order_by(Scan.id.desc()).first()
            assert scan is not None
            assert scan.target_url == "https://example.com/"
            assert scan.scan_config.get("auth_configured") is True
            assert "secret_transient_pw" not in scan.scan_config_json


def test_404_error_handler(client):
    resp = client.get("/nonexistent-route-12345")
    assert resp.status_code == 404
    assert b"404" in resp.data


def test_healthz_and_security_headers(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy")
    assert resp.headers.get("Permissions-Policy")
    assert resp.headers.get("Content-Security-Policy")


def test_production_config_enforces_secret_hsts_and_blocks_localhost(monkeypatch):
    import pytest
    from app import create_app
    from config import ProductionConfig, _build_engine_options

    class InMemoryProdConfig(ProductionConfig):
        SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
        SQLALCHEMY_ENGINE_OPTIONS = _build_engine_options(SQLALCHEMY_DATABASE_URI)

    monkeypatch.delenv("AEGIS_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="AEGIS_SECRET_KEY"):
        create_app(InMemoryProdConfig)

    monkeypatch.setenv("AEGIS_SECRET_KEY", "prod-secret-key-at-least-32-chars-long")
    prod_app = create_app(InMemoryProdConfig)
    assert prod_app.config["DEMO_LAB_ENABLED"] is False
    assert prod_app.config["ALLOW_LOCALHOST_TARGETS"] is False
    assert prod_app.config["SESSION_COOKIE_SECURE"] is True
    assert prod_app.config["HSTS_ENABLED"] is True

    prod_client = prod_app.test_client()
    prod_client.environ_base["wsgi.url_scheme"] = "https"
    dash = _create_and_login(prod_client, "prod_user", "prod@example.com")
    assert dash.status_code == 200
    assert b"Security Operations Dashboard" in dash.data
    assert b"/demo-lab" not in dash.data
    assert prod_client.get("/demo-lab").status_code == 302
    assert prod_client.post("/demo-lab/action", data={"action": "start"}).status_code in (400, 403)
    assert "max-age=31536000" in (dash.headers.get("Strict-Transport-Security") or "")

    # Loopback scanning is blocked by default in ProductionConfig
    page = prod_client.get("/scan/new")
    token = extract_csrf_token(page.get_data(as_text=True))
    blocked = prod_client.post(
        "/scan/new",
        data={
            "csrf_token": token,
            "target_url": "http://127.0.0.1:5001/",
            "authorized": "y",
            "max_depth": "1",
            "max_pages": "5",
            "modules": ["headers"],
        },
    )
    assert blocked.status_code == 400
    assert b"Localhost scanning is disabled" in blocked.data


def test_engine_options_rate_limiter_and_wsgi_config(monkeypatch, tmp_path):
    import os
    from config import (
        BASE_DIR,
        Config,
        ProductionConfig,
        TestingConfig,
        _build_engine_options,
        get_config_from_env,
        load_or_create_dev_secret,
    )
    from rate_limiter import SlidingWindowRateLimiter

    secret_dir = str(tmp_path / "inst")
    s1 = load_or_create_dev_secret(secret_dir)
    s2 = load_or_create_dev_secret(secret_dir)
    assert len(s1) == 64
    assert s1 == s2

    sqlite_opts = _build_engine_options("sqlite:///aegisscan.db")
    assert sqlite_opts == {"connect_args": {"check_same_thread": False}}

    pg_opts = _build_engine_options("postgresql+psycopg://user:pw@db:5432/aegisscan")
    assert "connect_args" not in pg_opts
    assert pg_opts.get("pool_pre_ping") is True

    monkeypatch.setenv("AEGIS_ENV", "production")
    assert get_config_from_env() is ProductionConfig
    monkeypatch.setenv("AEGIS_ENV", "testing")
    assert get_config_from_env() is TestingConfig
    monkeypatch.setenv("AEGIS_ENV", "development")
    assert get_config_from_env() is Config

    limiter = SlidingWindowRateLimiter(window_seconds=60.0)
    assert limiter.allow("user-1", 2) is True
    assert limiter.allow("user-1", 2) is True
    assert limiter.allow("user-1", 2) is False
    assert limiter.allow("user-2", 2) is True

    conf_path = os.path.join(BASE_DIR, "gunicorn.conf.py")
    with open(conf_path, encoding="utf-8") as fh:
        ns = {}
        exec(compile(fh.read(), conf_path, "exec"), ns)
    assert ns["worker_class"] == "gthread"
    assert ns["workers"] >= 1
    assert ns["threads"] >= 1

    wsgi_path = os.path.join(BASE_DIR, "wsgi.py")
    with open(wsgi_path, encoding="utf-8") as fh:
        compile(fh.read(), wsgi_path, "exec")
