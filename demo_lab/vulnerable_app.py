"""Intentionally Vulnerable Local Demo Application (Localhost Only).

WARNING: Strictly for authorized local educational demonstration on 127.0.0.1.
Do not deploy or expose this module on public or untrusted networks.
"""

from __future__ import annotations

import os
import sqlite3

from flask import Flask, jsonify, make_response, request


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


def create_vulnerable_app() -> Flask:
    """Create the intentionally vulnerable Flask demo application."""
    if os.environ.get("AEGIS_DEMO_LAB_ENABLED", "true").lower() != "true":
        raise RuntimeError("Demo Lab is disabled via AEGIS_DEMO_LAB_ENABLED.")

    app = Flask("demo_vulnerable_app")
    app.config["DEMO_MODE"] = "vulnerable"
    db_conn = _init_demo_db()

    @app.after_request
    def add_leaky_headers(response):
        # Intentionally disclose server banner and omit defensive headers
        response.headers["Server"] = "DemoLab-VulnServer/1.0 Python/3.14"
        return response

    @app.route("/")
    def home():
        html = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>VulnShop Demo (Vulnerable Lab)</title></head>
<body>
  <!-- debug: internal lab build v1.0 -->
  <h1>VulnShop - Intentionally Vulnerable Demo App</h1>
  <p>Local demonstration target containing common OWASP vulnerabilities.</p>
  <nav>
    <a href="/search?q=Firewall">Product Search (SQLi Demo)</a> |
    <a href="/greet?name=Student">Greeting Page (XSS Demo)</a> |
    <a href="/feedback">Feedback Form (Missing CSRF Demo)</a> |
    <a href="/login">Demo Login</a>
  </nav>
</body>
</html>"""
        resp = make_response(html)
        # Intentionally insecure cookie (no HttpOnly, no SameSite, no Secure)
        resp.set_cookie("demo_session", "guest_lab_token_001", httponly=False, secure=False)
        return resp

    @app.route("/search")
    def search():
        q = request.args.get("q", "")
        rows = []
        if q:
            # INTENTIONALLY VULNERABLE: direct string formatting into SQL query
            raw_sql = f"SELECT name, category, price FROM products WHERE name LIKE '%{q}%'"
            try:
                cur = db_conn.cursor()
                rows = cur.execute(raw_sql).fetchall()
            except sqlite3.Error as exc:
                return (
                    f"<h3>Database Error</h3><pre>sqlite3.OperationalError: {exc}</pre>",
                    500,
                )

        items_html = "".join(f"<li>{r[0]} ({r[1]}) - ${r[2]:.2f}</li>" for r in rows)
        return f"""<!doctype html>
<html><body>
  <h2>Product Search (Vulnerable)</h2>
  <form method="GET" action="/search">
    <input type="text" name="q" value="{q}" placeholder="Search products">
    <button type="submit">Search</button>
  </form>
  <ul>{items_html}</ul>
  <a href="/">Back to Home</a>
</body></html>"""

    @app.route("/greet")
    def greet():
        name = request.args.get("name", "Visitor")
        # INTENTIONALLY VULNERABLE: unescaped reflection in HTML response
        return f"""<!doctype html>
<html><body>
  <h2>Greeting Page (Vulnerable Reflected XSS)</h2>
  <form method="GET" action="/greet">
    <input type="text" name="name" placeholder="Enter your name">
    <button type="submit">Greet</button>
  </form>
  <p>Welcome, {name}!</p>
  <a href="/">Back to Home</a>
</body></html>"""

    @app.route("/feedback", methods=["GET", "POST"])
    def feedback():
        msg = ""
        if request.method == "POST":
            comment = request.form.get("comment", "")
            msg = f"<p>Received feedback: {comment}</p>"
        # INTENTIONALLY VULNERABLE: state-changing POST form without CSRF token
        return f"""<!doctype html>
<html><body>
  <h2>Feedback Form (Missing CSRF Token)</h2>
  {msg}
  <form method="POST" action="/feedback">
    <input type="text" name="comment" placeholder="Enter feedback">
    <button type="submit">Submit Feedback</button>
  </form>
  <a href="/">Back to Home</a>
</body></html>"""

    @app.route("/login", methods=["GET", "POST"])
    def demo_login():
        return """<!doctype html>
<html><body>
  <h2>Demo Login (Vulnerable Lab)</h2>
  <form method="POST" action="/login">
    <input type="text" name="username" placeholder="Username">
    <input type="password" name="password" placeholder="Password">
    <button type="submit">Sign In</button>
  </form>
  <a href="/">Back to Home</a>
</body></html>"""

    @app.route("/debug")
    def debug_endpoint():
        # INTENTIONALLY VULNERABLE: exposed diagnostic endpoint
        return jsonify(
            {
                "debug": True,
                "environment": "demo-vulnerable-lab",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///demo_lab_sample.db",
            }
        )

    return app


if __name__ == "__main__":
    host = "127.0.0.1"
    port = int(os.environ.get("AEGIS_DEMO_VULNERABLE_PORT", "5001"))
    demo_app = create_vulnerable_app()
    print(f"Starting Vulnerable Demo App strictly on http://{host}:{port}")
    demo_app.run(host=host, port=port, debug=False)
