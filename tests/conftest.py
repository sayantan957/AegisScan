"""Pytest fixtures for AegisScan application, auth, and live demo lab servers."""

import re
import threading
import pytest
from werkzeug.serving import make_server

from app import create_app
from config import TestingConfig
from database import db
from demo_lab.secure_app import create_secure_app
from demo_lab.vulnerable_app import create_vulnerable_app


def extract_csrf_token(html: str) -> str:
    """Extract hidden csrf_token value from HTML form response."""
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    if not match:
        match = re.search(r'value="([^"]+)"[^>]*name="csrf_token"', html)
    assert match, "CSRF token not found in HTML response."
    return match.group(1)


@pytest.fixture
def app():
    """Create a fresh Flask app with an isolated in-memory SQLite database."""
    test_app = create_app(TestingConfig)
    with test_app.app_context():
        db.create_all()

    yield test_app

    with test_app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """Flask test client."""
    return app.test_client()


@pytest.fixture(scope="session")
def demo_servers():
    """Run both vulnerable and secure demo Flask apps on ephemeral localhost ports."""
    vuln_app = create_vulnerable_app()
    sec_app = create_secure_app()

    vuln_srv = make_server("127.0.0.1", 0, vuln_app, threaded=True)
    sec_srv = make_server("127.0.0.1", 0, sec_app, threaded=True)

    t1 = threading.Thread(target=vuln_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=sec_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()

    yield {
        "vulnerable_url": f"http://127.0.0.1:{vuln_srv.server_port}/",
        "secure_url": f"http://127.0.0.1:{sec_srv.server_port}/",
    }

    vuln_srv.shutdown()
    vuln_srv.server_close()
    sec_srv.shutdown()
    sec_srv.server_close()
