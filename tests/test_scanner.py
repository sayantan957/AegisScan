"""Scanner engine, SSRF target validator, real-site accuracy, and demo lab tests."""

import http.server
import socket
import threading

import pytest

from database import db
from database.models import Scan, User
from scanner.crawler import CrawledPage, FormInfo, crawl_target
from scanner.csrf_scanner import scan_csrf
from scanner.engine import run_scan_sync
from scanner.header_scanner import scan_headers
from scanner.information_disclosure_scanner import scan_information_disclosure
from scanner.target_validator import SafeHttpClient, TargetValidationError, validate_target_url


def test_target_validator_allows_localhost_and_blocks_ssrf():
    ok = validate_target_url("http://127.0.0.1:5001/")
    assert ok.hostname == "127.0.0.1"
    assert ok.port == 5001

    ok_local = validate_target_url("http://localhost:5002/search?q=test")
    assert ok_local.hostname == "localhost"

    ok_v6 = validate_target_url("http://[::1]:5002/")
    assert ok_v6.hostname == "::1"
    assert ok_v6.port == 5002

    ok_loopback_range = validate_target_url("http://127.8.0.1/")
    assert ok_loopback_range.hostname == "127.8.0.1"
    assert ok_loopback_range.resolved_ips == ("127.8.0.1",)

    # Cloud metadata IP unconditionally blocked (including IPv4-mapped IPv6 bypasses)
    with pytest.raises(TargetValidationError):
        validate_target_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(TargetValidationError):
        validate_target_url("http://[::ffff:169.254.169.254]/")
    with pytest.raises(TargetValidationError):
        validate_target_url("http://[::ffff:127.0.0.1]:5001/")

    # Private LAN IPs blocked unless explicitly allowlisted
    for private_url in ("http://192.168.1.10/", "http://10.0.0.5:8080/", "http://172.16.0.1/"):
        with pytest.raises(TargetValidationError):
            validate_target_url(private_url)

    allowed_lan = validate_target_url(
        "http://192.168.1.10:8080/",
        authorized_lab_targets=("192.168.1.10",),
    )
    assert allowed_lan.hostname == "192.168.1.10"

    # Embedded credentials blocked
    with pytest.raises(TargetValidationError):
        validate_target_url("http://admin:secret@127.0.0.1:5001/")

    # Non-HTTP scheme blocked
    with pytest.raises(TargetValidationError):
        validate_target_url("file:///etc/passwd")


def test_target_validator_allows_public_domains_and_blocks_dns_rebinding(monkeypatch):
    def fake_getaddrinfo_public(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_public)
    ok_public = validate_target_url("https://example.com/")
    assert ok_public.hostname == "example.com"
    assert ok_public.resolved_ips == ("93.184.216.34",)

    with pytest.raises(TargetValidationError):
        validate_target_url("https://example.com/", allow_public_targets=False)

    # External hostname resolving to loopback or private LAN must be blocked (DNS rebinding guard)
    def fake_getaddrinfo_loopback(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_loopback)
    with pytest.raises(TargetValidationError):
        validate_target_url("https://rebind.example.com/")

    # Single-label local /etc/hosts lab aliases (e.g., dvwa -> 127.8.0.1) are permitted
    def fake_getaddrinfo_dvwa(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.8.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_dvwa)
    ok_dvwa = validate_target_url("http://dvwa/")
    assert ok_dvwa.hostname == "dvwa"
    assert ok_dvwa.resolved_ips == ("127.8.0.1",)

    # *.localhost subdomains and dotted /etc/hosts loopback entries are permitted
    ok_sub_localhost = validate_target_url("http://app.localhost:3000/")
    assert ok_sub_localhost.hostname == "app.localhost"
    assert ok_sub_localhost.resolved_ips == ("127.8.0.1",)

    import scanner.target_validator as tv
    monkeypatch.setattr(tv, "load_local_hosts_aliases", lambda: {"dvwa.local"})
    ok_hosts_alias = validate_target_url("http://dvwa.local/")
    assert ok_hosts_alias.hostname == "dvwa.local"
    assert ok_hosts_alias.resolved_ips == ("127.8.0.1",)

    def fake_getaddrinfo_private(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_private)
    with pytest.raises(TargetValidationError):
        validate_target_url("https://internal.example.com/")


def test_safe_http_client_allows_canonical_upgrade_and_blocks_cross_origin(monkeypatch):
    def fake_getaddrinfo_public(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_public)
    base = validate_target_url("http://example.com/")
    client = SafeHttpClient(base)
    try:
        # http -> https and apex -> www canonical transitions are permitted
        upgraded = client._validate_same_origin_and_dns(
            "https://www.example.com/login",
            allow_canonical_upgrade=True,
        )
        assert upgraded.hostname == "www.example.com"
        assert upgraded.scheme == "https"

        # Different third-party domains remain strictly blocked
        with pytest.raises(TargetValidationError):
            client._validate_same_origin_and_dns(
                "https://evil.org/phish",
                allow_canonical_upgrade=True,
            )
    finally:
        client.close()


def test_soft_404_catchall_does_not_trigger_false_positive_info_disclosure():
    class Soft404Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            if self.path == "/":
                self.wfile.write(b"<html><head><title>Real Site</title></head><body><h1>Home</h1></body></html>")
            else:
                # Dynamic soft-404 page with path echoed so raw text differs slightly per request
                body = f"<html><head><title>404 Page Not Found</title></head><body>Missing: {self.path}</body></html>"
                self.wfile.write(body.encode("utf-8"))

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Soft404Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        target_url = f"http://127.0.0.1:{srv.server_port}/"
        validated = validate_target_url(target_url)
        client = SafeHttpClient(validated)
        try:
            pages = crawl_target(client, target_url, max_depth=1, max_pages=5)
            findings, passed = scan_information_disclosure(client, pages, pages[0].url)
            assert not any(f["mitigation_key"] == "info_exposed_path" for f in findings)
            assert any("Configuration" in p["name"] for p in passed)
        finally:
            client.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_real_framework_csrf_and_header_cors_checks():
    page = CrawledPage(
        url="https://app.example.com/",
        status_code=200,
        headers={
            "Content-Type": "text/html",
            "X-Powered-By": "Express",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
        set_cookie_headers=[],
        html="<html><body></body></html>",
        forms=[
            FormInfo(
                page_url="https://app.example.com/",
                action_url="https://app.example.com/submit",
                method="POST",
                inputs=[
                    {"name": "csrfmiddlewaretoken", "type": "hidden", "value": "abcdef1234567890"},
                    {"name": "email", "type": "email", "value": ""},
                ],
            )
        ],
    )
    csrf_findings, csrf_passed = scan_csrf([page])
    assert csrf_findings == []
    assert len(csrf_passed) == 1

    hdr_findings, _ = scan_headers([page])
    keys = {f["mitigation_key"] for f in hdr_findings}
    assert "server_version_disclosure" in keys
    assert "cors_misconfiguration" in keys


def test_scanner_detects_all_vulnerabilities_on_vulnerable_demo(app, demo_servers):
    with app.app_context():
        user = User(username="scanner_tester", email="tester@example.com")
        user.set_password("Password123!")
        db.session.add(user)
        db.session.commit()

        scan = Scan(user_id=user.id, target_url=demo_servers["vulnerable_url"])
        db.session.add(scan)
        db.session.commit()

        completed = run_scan_sync(scan.id, max_depth=2, max_pages=20)
        assert completed.scan_status == "completed"
        assert completed.pages_crawled >= 4
        assert completed.forms_found >= 3
        assert completed.total_vulnerabilities >= 6

        keys = {v.mitigation_key for v in completed.vulnerabilities}
        assert "sqli_error_indicator" in keys
        assert "xss_reflected_indicator" in keys
        assert "csrf_missing_token" in keys
        assert "header_missing_csp" in keys
        assert "header_missing_xcto" in keys
        assert "header_missing_xfo" in keys
        assert "cookie_missing_httponly" in keys
        assert "cookie_missing_samesite" in keys
        assert ("info_exposed_path" in keys) or ("info_sensitive_pattern" in keys)


def test_scanner_passes_checks_on_hardened_demo(app, demo_servers):
    with app.app_context():
        user = User(username="hardened_tester", email="hardened@example.com")
        user.set_password("Password123!")
        db.session.add(user)
        db.session.commit()

        scan = Scan(user_id=user.id, target_url=demo_servers["secure_url"])
        db.session.add(scan)
        db.session.commit()

        completed = run_scan_sync(scan.id, max_depth=2, max_pages=20)
        assert completed.scan_status == "completed"
        assert completed.critical_count == 0
        assert completed.high_count == 0

        keys = {v.mitigation_key for v in completed.vulnerabilities}
        assert "sqli_error_indicator" not in keys
        assert "xss_reflected_indicator" not in keys
        assert "csrf_missing_token" not in keys
        assert "header_missing_csp" not in keys
        assert "header_missing_xcto" not in keys
        assert "header_missing_xfo" not in keys
        assert "cookie_missing_httponly" not in keys
        assert "cookie_missing_samesite" not in keys
        assert "info_exposed_path" not in keys
        assert completed.checks_passed >= 8


def test_authenticated_dvwa_style_scan_covers_critical_and_owasp_top10(app):
    from flask import Flask, make_response, redirect, request, session
    from werkzeug.serving import make_server

    lab = Flask("mock_dvwa_lab")
    lab.secret_key = "mock-dvwa-secret"

    @lab.after_request
    def add_legacy_headers(resp):
        resp.headers["Server"] = "Apache/2.4.25 (Debian)"
        resp.headers["X-Powered-By"] = "PHP/7.4.3"
        return resp

    @lab.route("/")
    def root():
        if not session.get("authed"):
            return redirect("/login.php")
        return """<!doctype html><html><head>
        <script src="https://cdn.example.com/jquery-2.1.4.min.js"></script>
        </head><body>
          <a href="/vulnerabilities/sqli/">SQLi</a>
          <a href="/vulnerabilities/sqli_blind/">SQLi Blind</a>
          <a href="/vulnerabilities/xss_r/">XSS Reflected</a>
          <a href="/vulnerabilities/csrf/">CSRF</a>
          <a href="/vulnerabilities/fi/?page=include.php">File Inclusion</a>
          <a href="/vulnerabilities/weak_id/">Weak Session</a>
          <a href="/redirect?next=/">Redirect</a>
          <form method="POST" action="/webhook"><input type="text" name="webhook_url"></form>
        </body></html>"""

    @lab.route("/login.php", methods=["GET", "POST"])
    def login_page():
        if request.method == "POST":
            if (
                request.form.get("username") == "admin"
                and request.form.get("password") == "password"
                and request.form.get("user_token") == "dvwa_csrf_tok_123"
                and request.form.get("Login")
            ):
                session["authed"] = True
                resp = make_response(redirect("/"))
                resp.set_cookie("PHPSESSID", "12345", httponly=False)
                return resp
        return """<!doctype html><html><body>
          <form method="POST" action="/login.php">
            <input type="text" name="username">
            <input type="password" name="password">
            <input type="hidden" name="user_token" value="dvwa_csrf_tok_123">
            <input type="submit" name="Login" value="Login">
          </form></body></html>"""

    @lab.route("/vulnerabilities/sqli/")
    def sqli_page():
        if not session.get("authed"):
            return redirect("/login.php")
        if request.args.get("Submit"):
            uid = request.args.get("id", "")
            if "'" in uid or '"' in uid:
                return "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version", 200
        return """<html><body><form method="GET" action="#">
          <input type="text" name="id">
          <input type="submit" name="Submit" value="Submit">
        </form></body></html>"""

    @lab.route("/vulnerabilities/sqli_blind/")
    def sqli_blind():
        if not session.get("authed"):
            return redirect("/login.php")
        if request.args.get("Submit"):
            uid = request.args.get("id", "")
            if uid == "1" or "'1'='1" in uid:
                return "<html><body><p>User ID exists in the database.</p></body></html>"
            return "<html><body><p>User ID is MISSING from the database.</p></body></html>"
        return """<html><body><form method="GET" action="#">
          <input type="text" name="id">
          <input type="submit" name="Submit" value="Submit">
        </form></body></html>"""

    @lab.route("/vulnerabilities/xss_r/")
    def xss_r():
        if not session.get("authed"):
            return redirect("/login.php")
        out = f"<p>Hello {request.args.get('name', '')}</p>" if request.args.get("Submit") else ""
        return f"""<html><body><form method="GET" action="#">
          <input type="text" name="name">
          <input type="submit" name="Submit" value="Submit">
        </form>{out}</body></html>"""

    @lab.route("/vulnerabilities/csrf/")
    def csrf_get():
        if not session.get("authed"):
            return redirect("/login.php")
        return """<html><body><form method="GET" action="#">
          <input type="password" name="password_new">
          <input type="password" name="password_conf">
          <input type="submit" name="Change" value="Change">
        </form></body></html>"""

    @lab.route("/vulnerabilities/fi/")
    def fi_page():
        if not session.get("authed"):
            return redirect("/login.php")
        pg = request.args.get("page", "include.php")
        if pg != "include.php":
            return f"Warning: include({pg}): failed to open stream: No such file or directory", 200
        return "<html><body>Inclusion lab</body></html>"

    @lab.route("/vulnerabilities/weak_id/")
    def weak_id():
        resp = make_response("<html><body>Weak Session ID lab</body></html>")
        resp.set_cookie("dvwaSession", "1", httponly=False)
        return resp

    @lab.route("/redirect")
    def redir():
        nxt = request.args.get("next", "/")
        return redirect(nxt)

    @lab.route("/phpinfo.php")
    def phpinfo():
        return "<html><body><h1>PHP Version 7.4.3</h1><p>phpinfo()</p></body></html>"

    @lab.route("/ids_log.php")
    def ids_log():
        return "<html><body><h1>Intrusion Detection Log</h1><pre>event=1</pre></body></html>"

    @lab.route("/.env")
    def env_file():
        return "APP_ENV=production\nDB_PASSWORD=super_secret_pw_do_not_leak\n", 200, {"Content-Type": "text/plain"}

    @lab.route("/.git/HEAD")
    def git_head():
        return "ref: refs/heads/main\n", 200, {"Content-Type": "text/plain"}

    srv = make_server("127.0.0.1", 0, lab, threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        target_url = f"http://127.0.0.1:{srv.server_port}/"
        with app.app_context():
            user = User(username="owasp_tester", email="owasp@example.com")
            user.set_password("Password123!")
            db.session.add(user)
            db.session.commit()

            scan = Scan(user_id=user.id, target_url=target_url)
            db.session.add(scan)
            db.session.commit()

            completed = run_scan_sync(
                scan.id,
                max_depth=2,
                max_pages=30,
                auth_config={
                    "login_url": f"{target_url}login.php",
                    "login_username": "admin",
                    "login_password": "password",
                },
            )
            assert completed.scan_status == "completed"
            assert completed.pages_crawled >= 6
            assert completed.critical_count >= 3
            assert completed.high_count >= 3
            assert completed.medium_count >= 4

            keys = {v.mitigation_key for v in completed.vulnerabilities}
            assert "sqli_error_indicator" in keys
            assert "sqli_blind_indicator" in keys
            assert "xss_reflected_indicator" in keys
            assert "csrf_get_password_change" in keys
            assert "file_inclusion_indicator" in keys
            assert "open_redirect_indicator" in keys
            assert "info_env_exposed" in keys
            assert "info_git_exposed" in keys
            assert "info_phpinfo_exposed" in keys
            assert "info_exposed_log" in keys
            assert "outdated_component_indicator" in keys
            assert "missing_sri_integrity" in keys
            assert "ssrf_surface_indicator" in keys
            assert "weak_session_id" in keys
            assert "auth_missing_rate_limit_hint" in keys

            # Ensure raw secret value from .env was never saved in evidence
            for v in completed.vulnerabilities:
                assert "super_secret_pw_do_not_leak" not in v.evidence

            # Verify full OWASP Top 10 (A01 through A10) coverage
            owasp_prefixes = {v.category[:3] for v in completed.vulnerabilities if v.category.startswith("A")}
            assert owasp_prefixes == {f"A{i:02d}" for i in range(1, 11)}
    finally:
        srv.shutdown()
        srv.server_close()


def test_safe_http_client_recovers_from_remote_disconnected():
    attempts = {"count": 0}
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(5)
    port = srv_sock.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv_sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv_sock.accept()
            except socket.timeout:
                continue
            attempts["count"] += 1
            try:
                conn.recv(1024)
                if attempts["count"] == 1:
                    # Simulate Docker proxy / server closing without HTTP response
                    conn.close()
                    continue
                body = b"<html><body>Recovered OK</body></html>"
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        target_url = f"http://127.0.0.1:{port}/"
        client = SafeHttpClient(validate_target_url(target_url))
        try:
            resp = client.get(target_url)
            assert resp.status_code == 200
            assert "Recovered OK" in resp.text
            assert attempts["count"] == 2
        finally:
            client.close()
    finally:
        stop.set()
        t.join(timeout=2)
        srv_sock.close()


def test_crawler_discovers_spa_routes_from_js_bundles():
    class SpaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<html><body><app-root></app-root><script src="/main.js"></script></body></html>')
            elif self.path == "/main.js":
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.end_headers()
                self.wfile.write(b'const a="/api/Products";const b="/rest/products/search?q=";')
            elif self.path.startswith("/api/Products"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data":[]}')
            elif self.path.startswith("/rest/products/search"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), SpaHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target_url = f"http://127.0.0.1:{srv.server_port}/"
        client = SafeHttpClient(validate_target_url(target_url))
        try:
            pages = crawl_target(client, target_url, max_depth=1, max_pages=10)
            urls = {p.url for p in pages}
            assert f"http://127.0.0.1:{srv.server_port}/api/Products" in urls
            assert f"http://127.0.0.1:{srv.server_port}/rest/products/search?q=test" in urls
        finally:
            client.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_scanner_detects_juiceshop_spa_sqli_and_exposed_endpoints(app):
    from flask import Flask, jsonify, make_response, request
    from werkzeug.serving import make_server

    spa = Flask("mock_juiceshop_spa")

    @spa.after_request
    def add_cors_header(resp):
        resp.headers["Access-Control-Allow-Origin"] = "*"
        return resp

    @spa.route("/")
    def index():
        return (
            "<!doctype html><html><head><title>OWASP Juice Shop</title></head>"
            '<body><app-root></app-root><script src="/main.js"></script></body></html>'
        )

    @spa.route("/main.js")
    def main_js():
        return (
            "const api=`${this.hostServer}/rest/products/search?q=${e}`;"
            "const admin='/rest/admin';",
            200,
            {"Content-Type": "application/javascript"},
        )

    @spa.route("/rest/products/search")
    def search():
        q = request.args.get("q", "")
        if ")" in q:
            return (
                "<html><head><title>Error: SQLITE_ERROR: near &quot;)&quot;: syntax error</title></head>"
                "<body><pre>at Layer.handle (/juice-shop/node_modules/express/lib/router/layer.js:95:5)</pre></body></html>",
                500,
            )
        return jsonify({"status": "success", "data": []})

    @spa.route("/rest/admin")
    def admin_err():
        return (
            "<html><pre>at Layer.handle (/juice-shop/node_modules/express/lib/router/layer.js:95:5)</pre></html>",
            500,
        )

    @spa.route("/ftp")
    def ftp_dir():
        return "<html><head><title>listing directory /ftp</title></head><body><ul><li>acquisitions.md</li></ul></body></html>"

    @spa.route("/metrics")
    def metrics():
        return (
            "# HELP process_cpu_seconds_total Total CPU time.\n"
            "# TYPE process_cpu_seconds_total counter\n"
            "process_cpu_seconds_total 1.5\n",
            200,
            {"Content-Type": "text/plain; version=0.0.4"},
        )

    @spa.route("/api-docs")
    def api_docs():
        return "<!doctype html><html><head><title>Swagger UI</title></head><body>Swagger</body></html>"

    @spa.route("/rest/admin/application-configuration")
    def app_config():
        return jsonify(
            {
                "config": {
                    "server": {"port": 3000, "baseUrl": "http://localhost:3000"},
                    "application": {"localBackupEnabled": True},
                }
            }
        )

    @spa.errorhandler(404)
    def spa_fallback(_err):
        return make_response(index(), 200)

    srv = make_server("127.0.0.1", 0, spa, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target_url = f"http://127.0.0.1:{srv.server_port}/"
        with app.app_context():
            user = User(username="spa_tester", email="spa_tester@example.com")
            user.set_password("Password123!")
            db.session.add(user)
            db.session.commit()

            scan = Scan(user_id=user.id, target_url=target_url)
            db.session.add(scan)
            db.session.commit()

            completed = run_scan_sync(scan.id, max_depth=2, max_pages=20)
            assert completed.scan_status == "completed"
            assert completed.critical_count >= 1
            assert completed.high_count >= 1
            assert completed.medium_count >= 3
            assert completed.low_count >= 2

            by_key = {v.mitigation_key: v for v in completed.vulnerabilities}
            assert "sqli_error_indicator" in by_key
            assert by_key["sqli_error_indicator"].severity == "Critical"
            assert "info_debug_traceback" in by_key
            assert "directory_listing_indicator" in by_key
            assert "info_exposed_log" in by_key
            assert "info_exposed_path" in by_key
            assert "cors_misconfiguration" in by_key
            assert "info_sensitive_pattern" in by_key
            assert "header_missing_csp" in by_key
    finally:
        srv.shutdown()
        srv.server_close()


def test_public_baseurl_json_does_not_false_positive_config_disclosure():
    class PublicJsonHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/settings.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"baseUrl":"https://cdn.example.com/assets","theme":"light"}')
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), PublicJsonHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_port}/"
        settings_url = f"http://127.0.0.1:{srv.server_port}/api/settings.json"
        client = SafeHttpClient(validate_target_url(base_url))
        try:
            pages = [
                CrawledPage(
                    url=settings_url,
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    set_cookie_headers=[],
                    html='{"baseUrl":"https://cdn.example.com/assets","theme":"light"}',
                    forms=[],
                )
            ]
            findings, _ = scan_information_disclosure(client, pages, base_url)
            keys = {f["mitigation_key"] for f in findings}
            assert "info_sensitive_pattern" not in keys
        finally:
            client.close()
    finally:
        srv.shutdown()
        srv.server_close()
