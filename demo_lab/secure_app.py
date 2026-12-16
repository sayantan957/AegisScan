"""Hardened / Secure Local Demo Application (Localhost Only).

Demonstrates remediation of every vulnerability present in demo_lab/vulnerable_app.py.
"""

from __future__ import annotations

import hmac
import os
import secrets
import sqlite3

from flask import Flask, abort, make_response, render_template_string, request, session
from markupsafe import escape


def _init_demo_db() -> sqlite3.Connection:
    """Create an isolated in-memory SQLite database with sample catalog items."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL)"
    )
    cur.executemany(
        "INSERT INTO products (name, category, price) VALUES (?, ?, ?)",
        [
            ("Firewall Appliance", "Network Security", 499.0),
            ("TLS Certificate Suite", "Cryptography", 129.0),
            ("SIEM Log Collector", "Monitoring", 299.0),
            ("Hardware Security Key", "Authentication", 59.0),
        ],
    )
    conn.commit()
    return conn


def _get_or_create_csrf_token() -> str:
    """Generate and store a per-session cryptographic CSRF token."""
    token = session.get("_demo_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_demo_csrf_token"] = token
    return token


def create_secure_app() -> Flask:
    """Create the hardened Flask demo application with all mitigations applied."""
    if os.environ.get("AEGIS_DEMO_LAB_ENABLED", "true").lower() != "true":
        raise RuntimeError("Demo Lab is disabled via AEGIS_DEMO_LAB_ENABLED.")

    app = Flask("demo_secure_app")
    app.config["SECRET_KEY"] = secrets.token_hex(32)
    app.config["DEMO_MODE"] = "secure"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = True

    db_conn = _init_demo_db()

    @app.after_request
    def apply_security_headers(response):
        response.headers["Server"] = "Aegis-Hardened-Lab"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response

    @app.route("/")
    def home():
        html = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>VulnShop Demo (Hardened Lab)</title></head>
<body>
  <h1>VulnShop - Hardened Demo Application</h1>
  <p>Secure reference implementation with OWASP mitigations applied.</p>
  <nav>
    <a href="/search?q=Firewall">Product Search (Parameterized SQL)</a> |
    <a href="/greet?name=Student">Greeting Page (Escaped Output)</a> |
    <a href="/feedback">Feedback Form (CSRF Protected)</a>
  </nav>
</body>
</html>"""
        resp = make_response(html)
        resp.set_cookie(
            "demo_session",
            "hardened_lab_token_001",
            httponly=True,
            samesite="Lax",
            secure=True,
        )
        return resp

    @app.route("/search")
    def search():
        q = request.args.get("q", "").strip()[:100]
        rows = []
        if q:
            # MITIGATED: Parameterized SQL query with bound tuple
            cur = db_conn.cursor()
            rows = cur.execute(
                "SELECT name, category, price FROM products WHERE name LIKE ?",
                (f"%{q}%",),
            ).fetchall()

        return render_template_string(
            """<!doctype html>
<html><body>
  <h2>Product Search (Hardened)</h2>
  <form method="GET" action="/search">
    <input type="text" name="q" value="{{ q }}" placeholder="Search products">
    <button type="submit">Search</button>
  </form>
  <ul>
    {% for r in rows %}
      <li>{{ r[0] }} ({{ r[1] }}) - ${{ "%.2f"|format(r[2]) }}</li>
    {% endfor %}
  </ul>
  <a href="/">Back to Home</a>
</body></html>""",
            q=q,
            rows=rows,
        )

    @app.route("/greet")
    def greet():
        name = request.args.get("name", "Visitor")[:100]
        # MITIGATED: Jinja2 auto-escaping / explicit MarkupSafe escape
        return render_template_string(
            """<!doctype html>
<html><body>
  <h2>Greeting Page (Hardened Against XSS)</h2>
  <form method="GET" action="/greet">
    <input type="text" name="name" placeholder="Enter your name">
    <button type="submit">Greet</button>
  </form>
  <p>Welcome, {{ safe_name }}!</p>
  <a href="/">Back to Home</a>
</body></html>""",
            safe_name=escape(name),
        )

    @app.route("/feedback", methods=["GET", "POST"])
    def feedback():
        csrf_token = _get_or_create_csrf_token()
        status_msg = ""
        if request.method == "POST":
            submitted = request.form.get("csrf_token", "")
            if not submitted or not hmac.compare_digest(submitted, csrf_token):
                abort(403, description="Invalid or missing CSRF token.")
            comment = request.form.get("comment", "")[:300]
            status_msg = f"Received feedback safely: {escape(comment)}"

        return render_template_string(
            """<!doctype html>
<html><body>
  <h2>Feedback Form (CSRF Protected)</h2>
  {% if status_msg %}<p>{{ status_msg }}</p>{% endif %}
  <form method="POST" action="/feedback">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <input type="text" name="comment" placeholder="Enter feedback">
    <button type="submit">Submit Feedback</button>
  </form>
  <a href="/">Back to Home</a>
</body></html>""",
            csrf_token=csrf_token,
            status_msg=status_msg,
        )

    @app.route("/debug")
    def disabled_debug():
        # MITIGATED: Diagnostic endpoint disabled
        abort(404)

    return app


if __name__ == "__main__":
    host = "127.0.0.1"
    port = int(os.environ.get("AEGIS_DEMO_SECURE_PORT", "5002"))
    sec_app = create_secure_app()
    print(f"Starting Hardened Demo App strictly on http://{host}:{port}")
    sec_app.run(host=host, port=port, debug=False)
