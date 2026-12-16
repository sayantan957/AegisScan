"""Automated Mitigation Recommendation Engine for AegisScan.

Provides structured technical explanations, risk rationale, potential impact,
remediation steps, secure coding examples, and OWASP references for all findings.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitigationGuidance:
    """Structured mitigation recommendation entry."""

    key: str
    name: str
    category: str
    default_severity: str
    explanation: str
    why_it_matters: str
    potential_impact: str
    recommended_mitigation: str
    secure_code_example: str
    owasp_reference: str
    owasp_url: str


MITIGATION_CATALOG: dict[str, MitigationGuidance] = {
    "sqli_error_indicator": MitigationGuidance(
        key="sqli_error_indicator",
        name="Confirmed SQL Injection (Database Error Disclosure)",
        category="A03:2021 - Injection",
        default_severity="Critical",
        explanation=(
            "User-supplied input appears to alter database query syntax or trigger unhandled "
            "database error messages in the HTTP response. When applications concatenate untrusted "
            "input directly into SQL strings, special characters can break query structure."
        ),
        why_it_matters=(
            "SQL injection weaknesses are among the highest-impact web flaws because they affect "
            "the backend data store directly. Even error disclosure alone reveals database engine "
            "internals, table schemas, and column names."
        ),
        potential_impact=(
            "Unauthorized read/write access to sensitive database records, authentication bypass, "
            "data corruption or loss, and leakage of internal database schema details."
        ),
        recommended_mitigation=(
            "1. Replace all dynamic SQL string concatenation with parameterized queries (prepared statements).\n"
            "2. Use an ORM (such as SQLAlchemy) with bound parameters.\n"
            "3. Enforce strict input validation and allowlisting (e.g., expected types, lengths, formats).\n"
            "4. Apply least-privilege database user accounts.\n"
            "5. Disable raw database exception messages in production HTTP responses."
        ),
        secure_code_example=(
            "# INSECURE (Vulnerable to SQL Injection)\n"
            "query = f\"SELECT id, name FROM products WHERE name LIKE '%{search_term}%'\"\n"
            "cursor.execute(query)\n\n"
            "# SECURE (Parameterized Query with Bound Parameters)\n"
            "query = \"SELECT id, name FROM products WHERE name LIKE ?\"\n"
            "cursor.execute(query, (f\"%{search_term}%\",))\n\n"
            "# SECURE (SQLAlchemy ORM)\n"
            "results = Product.query.filter(Product.name.ilike(f\"%{search_term}%\")).all()"
        ),
        owasp_reference="OWASP SQL Injection Prevention Cheat Sheet (A03:2021)",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    ),
    "xss_reflected_indicator": MitigationGuidance(
        key="xss_reflected_indicator",
        name="Potential Reflected Cross-Site Scripting (Unencoded Input Reflection)",
        category="A03:2021 - Injection (XSS)",
        default_severity="High",
        explanation=(
            "A benign, non-executable marker containing HTML delimiter characters was reflected "
            "back in the HTTP response without context-aware HTML encoding. This indicates the "
            "application renders untrusted input directly into HTML markup."
        ),
        why_it_matters=(
            "Unencoded reflection allows an attacker-crafted link to inject arbitrary HTML or "
            "client-side script into a victim's browser session within the trusted origin."
        ),
        potential_impact=(
            "Session hijacking (if cookies lack HttpOnly), unauthorized actions on behalf of the "
            "victim, DOM defacement, credential phishing overlays, and client-side data theft."
        ),
        recommended_mitigation=(
            "1. Apply context-aware output encoding (HTML entity encoding via Jinja2 autoescaping or MarkupSafe).\n"
            "2. Never mark untrusted user input as safe (avoid `|safe` or `Markup(user_input)`).\n"
            "3. Validate input length and permitted characters on the server.\n"
            "4. Deploy a strict Content-Security-Policy (CSP) header disallowing inline scripts.\n"
            "5. Use safe DOM APIs such as `textContent` instead of `innerHTML`."
        ),
        secure_code_example=(
            "# INSECURE (Manual HTML formatting without escaping)\n"
            "return f\"<p>Search results for: {user_query}</p>\"\n\n"
            "# SECURE (Jinja2 Auto-Escaping Template)\n"
            "return render_template(\"search.html\", query=user_query)\n"
            "# Inside search.html: <p>Search results for: {{ query }}</p>\n\n"
            "# SECURE (Explicit escaping with MarkupSafe)\n"
            "from markupsafe import escape\n"
            "return f\"<p>Search results for: {escape(user_query)}</p>\""
        ),
        owasp_reference="OWASP Cross Site Scripting Prevention Cheat Sheet (A03:2021)",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    ),
    "csrf_missing_token": MitigationGuidance(
        key="csrf_missing_token",
        name="Missing Anti-CSRF Protection on State-Changing Form",
        category="A01:2021 - Broken Access Control (CSRF)",
        default_severity="Medium",
        explanation=(
            "An HTML form using a state-changing HTTP method (such as POST) does not contain a "
            "recognized unpredictable anti-CSRF hidden token field. Without CSRF tokens or strict "
            "SameSite protections, browsers automatically attach session cookies to cross-site requests."
        ),
        why_it_matters=(
            "If an authenticated user visits a malicious third-party page, that page can cause the "
            "user's browser to submit forged requests to the vulnerable application silently."
        ),
        potential_impact=(
            "Unauthorized profile updates, password or email changes, financial transfers, or "
            "administrative configuration changes performed under the victim's authenticated session."
        ),
        recommended_mitigation=(
            "1. Include a cryptographically random, per-session or per-request CSRF token in every state-changing form.\n"
            "2. Validate the submitted token on the server before processing any state change (e.g., Flask-WTF CSRFProtect).\n"
            "3. Set `SameSite=Lax` or `SameSite=Strict` on all session cookies.\n"
            "4. Verify `Origin` and `Referer` headers as defense-in-depth."
        ),
        secure_code_example=(
            "# INSECURE (Flask POST route with no CSRF verification)\n"
            "@app.route('/transfer', methods=['POST'])\n"
            "def transfer():\n"
            "    amount = request.form.get('amount')\n\n"
            "# SECURE (Flask-WTF CSRFProtect enabled globally)\n"
            "from flask_wtf.csrf import CSRFProtect\n"
            "csrf = CSRFProtect(app)\n\n"
            "<!-- Inside HTML Form -->\n"
            "<form method=\"POST\" action=\"/transfer\">\n"
            "  <input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token() }}\">\n"
            "  ...\n"
            "</form>"
        ),
        owasp_reference="OWASP Cross-Site Request Forgery Prevention Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    ),
    "header_missing_csp": MitigationGuidance(
        key="header_missing_csp",
        name="Missing Content-Security-Policy (CSP) Header",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Medium",
        explanation=(
            "The HTTP response does not include a Content-Security-Policy header. CSP restricts "
            "where scripts, styles, frames, and other resources may be loaded from."
        ),
        why_it_matters=(
            "CSP provides vital defense-in-depth against Cross-Site Scripting (XSS) and unauthorized "
            "third-party resource injection."
        ),
        potential_impact=(
            "Increased likelihood that an XSS or content-injection flaw leads to arbitrary script "
            "execution or unauthorized data exfiltration to external domains."
        ),
        recommended_mitigation=(
            "Configure a strict `Content-Security-Policy` response header tailored to your application's "
            "trusted script and style sources, avoiding `unsafe-inline` and `unsafe-eval` wherever possible."
        ),
        secure_code_example=(
            "@app.after_request\n"
            "def add_security_headers(response):\n"
            "    response.headers['Content-Security-Policy'] = (\n"
            "        \"default-src 'self'; script-src 'self'; style-src 'self'; \"\n"
            "        \"object-src 'none'; frame-ancestors 'none'; base-uri 'self'\"\n"
            "    )\n"
            "    return response"
        ),
        owasp_reference="OWASP HTTP Headers Cheat Sheet - Content-Security-Policy",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    ),
    "header_missing_xcto": MitigationGuidance(
        key="header_missing_xcto",
        name="Missing X-Content-Type-Options Header",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Low",
        explanation=(
            "The response omits `X-Content-Type-Options: nosniff`. Without this header, some browsers "
            "may MIME-sniff responses away from the declared Content-Type."
        ),
        why_it_matters=(
            "MIME-type confusion can allow uploaded or user-controlled files served as plain text "
            "or images to be interpreted by browsers as executable HTML or JavaScript."
        ),
        potential_impact=(
            "Potential stored XSS or unintended script execution via MIME-sniffing of user-supplied content."
        ),
        recommended_mitigation=(
            "Set `X-Content-Type-Options: nosniff` on all HTTP responses from the application or reverse proxy."
        ),
        secure_code_example=(
            "@app.after_request\n"
            "def set_nosniff(response):\n"
            "    response.headers['X-Content-Type-Options'] = 'nosniff'\n"
            "    return response"
        ),
        owasp_reference="OWASP Secure Headers Project - X-Content-Type-Options",
        owasp_url="https://owasp.org/www-project-secure-headers/",
    ),
    "header_missing_xfo": MitigationGuidance(
        key="header_missing_xfo",
        name="Missing X-Frame-Options Header (Clickjacking Indicator)",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Low",
        explanation=(
            "The response lacks an `X-Frame-Options` header (and no `frame-ancestors` CSP directive "
            "was detected), leaving pages potentially embeddable inside third-party `<iframe>` elements."
        ),
        why_it_matters=(
            "Clickjacking tricks users into clicking hidden or disguised UI buttons inside an iframe "
            "overlay, triggering unintended actions."
        ),
        potential_impact=(
            "UI redressing attacks leading to unintended user clicks on sensitive controls."
        ),
        recommended_mitigation=(
            "Set `X-Frame-Options: DENY` (or `SAMEORIGIN` if internal framing is required) and include "
            "`frame-ancestors 'none'` in your Content-Security-Policy."
        ),
        secure_code_example=(
            "@app.after_request\n"
            "def set_frame_protection(response):\n"
            "    response.headers['X-Frame-Options'] = 'DENY'\n"
            "    return response"
        ),
        owasp_reference="OWASP Clickjacking Defense Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
    ),
    "header_missing_hsts": MitigationGuidance(
        key="header_missing_hsts",
        name="Missing Strict-Transport-Security (HSTS) Header",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Low",
        explanation=(
            "The HTTP response does not include `Strict-Transport-Security`. HSTS instructs browsers "
            "to communicate with the domain exclusively over HTTPS."
        ),
        why_it_matters=(
            "Without HSTS, initial plain-HTTP requests or downgrade attacks can expose traffic "
            "before a redirect to HTTPS occurs."
        ),
        potential_impact=(
            "Susceptibility to SSL-stripping or man-in-the-middle interception on untrusted networks."
        ),
        recommended_mitigation=(
            "Serve the application over HTTPS in production and emit "
            "`Strict-Transport-Security: max-age=31536000; includeSubDomains`."
        ),
        secure_code_example=(
            "@app.after_request\n"
            "def set_hsts(response):\n"
            "    if request.is_secure:\n"
            "        response.headers['Strict-Transport-Security'] = (\n"
            "            'max-age=31536000; includeSubDomains'\n"
            "        )\n"
            "    return response"
        ),
        owasp_reference="OWASP HTTP Strict Transport Security Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
    ),
    "header_missing_referrer": MitigationGuidance(
        key="header_missing_referrer",
        name="Missing Referrer-Policy Header",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Informational",
        explanation=(
            "The response does not specify a `Referrer-Policy` header to control how much URL "
            "path or query information is sent in the `Referer` header when navigating externally."
        ),
        why_it_matters=(
            "Default browser referrer behavior may leak sensitive query parameters or internal URL paths "
            "to third-party external websites."
        ),
        potential_impact=(
            "Unintended leakage of internal URLs, resource identifiers, or search parameters to external origins."
        ),
        recommended_mitigation=(
            "Add `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer` to HTTP responses."
        ),
        secure_code_example=(
            "response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'"
        ),
        owasp_reference="OWASP Secure Headers Project - Referrer-Policy",
        owasp_url="https://owasp.org/www-project-secure-headers/",
    ),
    "header_missing_permissions": MitigationGuidance(
        key="header_missing_permissions",
        name="Missing Permissions-Policy Header",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Informational",
        explanation=(
            "The response does not define a `Permissions-Policy` header restricting powerful browser "
            "APIs (camera, microphone, geolocation, payment, USB)."
        ),
        why_it_matters=(
            "Explicitly disabling unused browser features shrinks the attack surface if third-party "
            "scripts or embedded content are present."
        ),
        potential_impact=(
            "Unrestricted browser feature access if malicious scripts or third-party embeds execute."
        ),
        recommended_mitigation=(
            "Set `Permissions-Policy: geolocation=(), microphone=(), camera=()` for features your app does not need."
        ),
        secure_code_example=(
            "response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'"
        ),
        owasp_reference="OWASP Secure Headers Project - Permissions-Policy",
        owasp_url="https://owasp.org/www-project-secure-headers/",
    ),
    "server_version_disclosure": MitigationGuidance(
        key="server_version_disclosure",
        name="Server / Framework Version Disclosure",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Low",
        explanation=(
            "HTTP response headers (such as `Server` or `X-Powered-By`) expose specific software "
            "names and version numbers (e.g., Werkzeug/Python/Apache versions)."
        ),
        why_it_matters=(
            "Banner and version disclosure assists attackers in fingerprinting exact software releases "
            "and targeting known version-specific weaknesses."
        ),
        potential_impact=(
            "Facilitates targeted reconnaissance against underlying web server or runtime components."
        ),
        recommended_mitigation=(
            "Configure the production reverse proxy (Nginx/Gunicorn) to suppress or normalize `Server` "
            "and remove `X-Powered-By` headers."
        ),
        secure_code_example=(
            "# In Flask / WSGI behind Nginx:\n"
            "# Nginx: server_tokens off;\n"
            "@app.after_request\n"
            "def strip_server_banner(response):\n"
            "    response.headers['Server'] = 'Aegis-Gateway'\n"
            "    response.headers.pop('X-Powered-By', None)\n"
            "    return response"
        ),
        owasp_reference="OWASP Testing Guide - Fingerprint Web Server",
        owasp_url="https://owasp.org/www-project-web-security-testing-guide/",
    ),
    "directory_listing_indicator": MitigationGuidance(
        key="directory_listing_indicator",
        name="Directory Listing Enabled Indicator",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Medium",
        explanation=(
            "The server returned an HTML directory index listing (`Index of /`), exposing file names "
            "and folder structures directly to visitors."
        ),
        why_it_matters=(
            "Directory indexing makes backup files, internal scripts, logs, and unlinked assets "
            "immediately discoverable."
        ),
        potential_impact=(
            "Exposure of non-public files, source artifacts, or sensitive configuration files."
        ),
        recommended_mitigation=(
            "Disable automatic directory indexing in web server settings (e.g., `autoindex off;` in Nginx, "
            "`Options -Indexes` in Apache) and serve explicit routes only."
        ),
        secure_code_example=(
            "# Nginx configuration\n"
            "location /static/ {\n"
            "    autoindex off;\n"
            "}"
        ),
        owasp_reference="OWASP Testing Guide - Directory Indexing",
        owasp_url="https://owasp.org/www-project-web-security-testing-guide/",
    ),
    "cookie_missing_httponly": MitigationGuidance(
        key="cookie_missing_httponly",
        name="Session Cookie Missing HttpOnly Attribute",
        category="A07:2021 - Identification and Authentication Failures",
        default_severity="Medium",
        explanation=(
            "A session or authentication cookie was issued without the `HttpOnly` flag, making it "
            "accessible to client-side JavaScript via `document.cookie`."
        ),
        why_it_matters=(
            "If an XSS flaw exists anywhere on the origin, JavaScript can read cookies lacking `HttpOnly` "
            "and exfiltrate session tokens."
        ),
        potential_impact=(
            "Session hijacking and unauthorized account access if combined with Cross-Site Scripting."
        ),
        recommended_mitigation=(
            "Enable `SESSION_COOKIE_HTTPONLY = True` in Flask configuration and mark all authentication "
            "cookies as `HttpOnly`."
        ),
        secure_code_example=(
            "# INSECURE\n"
            "resp.set_cookie('demo_session', token, httponly=False)\n\n"
            "# SECURE\n"
            "app.config['SESSION_COOKIE_HTTPONLY'] = True\n"
            "resp.set_cookie('demo_session', token, httponly=True, samesite='Lax', secure=True)"
        ),
        owasp_reference="OWASP Session Management Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    ),
    "cookie_missing_samesite": MitigationGuidance(
        key="cookie_missing_samesite",
        name="Session Cookie Missing SameSite Attribute",
        category="A07:2021 - Identification and Authentication Failures",
        default_severity="Medium",
        explanation=(
            "A cookie was issued without an explicit `SameSite=Lax` or `SameSite=Strict` attribute."
        ),
        why_it_matters=(
            "Cookies without `SameSite` restrictions increase exposure to Cross-Site Request Forgery "
            "attacks across older or non-standard browser contexts."
        ),
        potential_impact=(
            "Increased CSRF risk allowing third-party sites to trigger authenticated requests."
        ),
        recommended_mitigation=(
            "Configure `SESSION_COOKIE_SAMESITE = 'Lax'` (or `'Strict'` for high-security actions) "
            "alongside anti-CSRF tokens."
        ),
        secure_code_example=(
            "app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\n"
            "resp.set_cookie('demo_session', token, httponly=True, samesite='Lax')"
        ),
        owasp_reference="OWASP Session Management Cheat Sheet - SameSite",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    ),
    "cookie_missing_secure": MitigationGuidance(
        key="cookie_missing_secure",
        name="Session Cookie Missing Secure Attribute",
        category="A07:2021 - Identification and Authentication Failures",
        default_severity="Low",
        explanation=(
            "A cookie was issued without the `Secure` attribute, meaning browsers may transmit it "
            "over unencrypted HTTP connections."
        ),
        why_it_matters=(
            "Cookies lacking the `Secure` flag can be intercepted in plaintext on shared or untrusted networks."
        ),
        potential_impact=(
            "Potential session token interception over cleartext HTTP traffic."
        ),
        recommended_mitigation=(
            "Serve authenticated applications over HTTPS and set `SESSION_COOKIE_SECURE = True`."
        ),
        secure_code_example=(
            "app.config['SESSION_COOKIE_SECURE'] = True\n"
            "resp.set_cookie('demo_session', token, httponly=True, secure=True, samesite='Lax')"
        ),
        owasp_reference="OWASP Session Management Cheat Sheet - Secure Attribute",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    ),
    "auth_insecure_transport": MitigationGuidance(
        key="auth_insecure_transport",
        name="Authentication Form Served Over Unencrypted HTTP",
        category="A02:2021 - Cryptographic Failures",
        default_severity="Medium",
        explanation=(
            "A login or password-submission form is served over plain `http://` rather than TLS (`https://`)."
        ),
        why_it_matters=(
            "Credentials submitted over unencrypted HTTP traverse the network in plaintext and are "
            "exposed to passive eavesdropping outside localhost."
        ),
        potential_impact=(
            "Credential interception and unauthorized account compromise in production deployments."
        ),
        recommended_mitigation=(
            "Enforce HTTPS across all authentication endpoints, redirect HTTP to HTTPS, and enable HSTS."
        ),
        secure_code_example=(
            "# Enforce HTTPS redirect in production behind TLS termination\n"
            "@app.before_request\n"
            "def enforce_https():\n"
            "    if not app.debug and not request.is_secure:\n"
            "        return redirect(request.url.replace('http://', 'https://', 1), code=301)"
        ),
        owasp_reference="OWASP Transport Layer Security Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    ),
    "info_debug_traceback": MitigationGuidance(
        key="info_debug_traceback",
        name="Application Debug Traceback / Stack Trace Disclosure",
        category="A05:2021 - Security Misconfiguration",
        default_severity="High",
        explanation=(
            "The application returned an unhandled exception stack trace or framework debug banner "
            "in the HTTP response body."
        ),
        why_it_matters=(
            "Stack traces reveal internal filesystem paths, library versions, variable values, and "
            "application logic to external observers."
        ),
        potential_impact=(
            "Leakage of internal architecture, source code snippets, file paths, and potential entry points."
        ),
        recommended_mitigation=(
            "Disable framework debug mode (`debug=False`) in production and register custom error handlers "
            "that return generic user-friendly error pages while logging details securely on the server."
        ),
        secure_code_example=(
            "# INSECURE\n"
            "app.run(debug=True)\n\n"
            "# SECURE\n"
            "@app.errorhandler(500)\n"
            "def internal_error(error):\n"
            "    app.logger.exception('Unhandled server error')\n"
            "    return render_template('errors/500.html'), 500"
        ),
        owasp_reference="OWASP Error Handling Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
    ),
    "info_sensitive_pattern": MitigationGuidance(
        key="info_sensitive_pattern",
        name="Sensitive Configuration or Internal Information Indicator",
        category="A02:2021 - Cryptographic Failures / Information Exposure",
        default_severity="Medium",
        explanation=(
            "The HTTP response body contains patterns resembling internal configuration flags, "
            "connection strings, debug dumps, or internal environment metadata."
        ),
        why_it_matters=(
            "Exposing internal configuration details in public pages or comments gives attackers "
            "valuable context for further attacks."
        ),
        potential_impact=(
            "Disclosure of internal hostnames, database drivers, debug settings, or sensitive metadata."
        ),
        recommended_mitigation=(
            "Remove debug endpoints and HTML comments containing environment details, store secrets "
            "strictly in environment variables, and return only minimal public DTO fields."
        ),
        secure_code_example=(
            "# INSECURE\n"
            "return jsonify({'debug': True, 'db_path': app.config['SQLALCHEMY_DATABASE_URI']})\n\n"
            "# SECURE\n"
            "return jsonify({'status': 'healthy', 'service': 'demo-app'})"
        ),
        owasp_reference="OWASP Information Exposure Prevention Guidance",
        owasp_url="https://owasp.org/www-project-top-ten/",
    ),
    "info_exposed_path": MitigationGuidance(
        key="info_exposed_path",
        name="Potentially Exposed Configuration or Backup Endpoint",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Medium",
        explanation=(
            "A benign check from the configured safe test list discovered an accessible diagnostic, "
            "configuration, or backup-style endpoint returning HTTP 200."
        ),
        why_it_matters=(
            "Publicly reachable diagnostic, status, or configuration endpoints often expose system "
            "internals that should remain restricted to administrators."
        ),
        potential_impact=(
            "Unintended exposure of internal system diagnostics, route inventories, or configuration metadata."
        ),
        recommended_mitigation=(
            "Remove unnecessary backup/diagnostic files from web roots and protect administrative "
            "endpoints behind strict authentication and role-based access control."
        ),
        secure_code_example=(
            "# SECURE: Protect diagnostic endpoints with authentication\n"
            "@app.route('/admin/status')\n"
            "@login_required\n"
            "def admin_status():\n"
            "    return jsonify({'status': 'ok'})"
        ),
        owasp_reference="OWASP Security Misconfiguration (A05:2021)",
        owasp_url="https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ),
    "cors_misconfiguration": MitigationGuidance(
        key="cors_misconfiguration",
        name="Permissive Cross-Origin Resource Sharing (CORS) Configuration",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Medium",
        explanation=(
            "The application sets overly permissive Cross-Origin Resource Sharing headers such as "
            "`Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`."
        ),
        why_it_matters=(
            "Overly permissive CORS configurations weaken browser same-origin boundaries and can expose "
            "authenticated API responses to unauthorized third-party origins."
        ),
        potential_impact=(
            "Cross-origin data exposure or unauthorized authenticated API reads from untrusted websites."
        ),
        recommended_mitigation=(
            "1. Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted origins.\n"
            "2. Never combine wildcard `*` origin policies with `Access-Control-Allow-Credentials: true`.\n"
            "3. Vary responses by `Origin` header when dynamically matching trusted origins."
        ),
        secure_code_example=(
            "TRUSTED_ORIGINS = {'https://app.example.com'}\n\n"
            "@app.after_request\n"
            "def apply_cors(response):\n"
            "    origin = request.headers.get('Origin')\n"
            "    if origin in TRUSTED_ORIGINS:\n"
            "        response.headers['Access-Control-Allow-Origin'] = origin\n"
            "        response.headers['Access-Control-Allow-Credentials'] = 'true'\n"
            "        response.headers['Vary'] = 'Origin'\n"
            "    return response"
        ),
        owasp_reference="OWASP Cross-Origin Resource Sharing (CORS) Security",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
    ),
    "sqli_blind_indicator": MitigationGuidance(
        key="sqli_blind_indicator",
        name="Potential Boolean-Based SQL Injection (Response Differential)",
        category="A03:2021 - Injection",
        default_severity="Critical",
        explanation=(
            "True and false SQL condition probes yielded markedly different HTTP responses while the "
            "true-condition probe matched the valid baseline output, indicating user input alters query logic."
        ),
        why_it_matters=(
            "Even when database error messages are suppressed, boolean-based SQL injection allows "
            "unauthorized data extraction and authentication bypass."
        ),
        potential_impact=(
            "Full database read access, privilege escalation, and unauthorized modification of stored data."
        ),
        recommended_mitigation=(
            "Use parameterized queries / prepared statements for all dynamic parameters, enforce strict "
            "type validation (e.g., integer casting for IDs), and apply least-privilege DB accounts."
        ),
        secure_code_example=(
            "# SECURE: Cast integer IDs and bind parameters\n"
            "user_id = int(request.args.get('id', 0))\n"
            "cursor.execute('SELECT first_name, last_name FROM users WHERE user_id = ?', (user_id,))"
        ),
        owasp_reference="OWASP SQL Injection Prevention Cheat Sheet (A03:2021)",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    ),
    "ssti_indicator": MitigationGuidance(
        key="ssti_indicator",
        name="Confirmed Server-Side Template Injection (SSTI)",
        category="A03:2021 - Injection",
        default_severity="Critical",
        explanation=(
            "A benign arithmetic expression inside template delimiters was evaluated by the server-side "
            "template engine instead of being rendered as plain text."
        ),
        why_it_matters=(
            "When untrusted input is concatenated directly into template source code rather than passed as "
            "template context variables, attackers can evaluate arbitrary expressions on the server."
        ),
        potential_impact=(
            "Server-side code execution, disclosure of application secrets, and full host compromise."
        ),
        recommended_mitigation=(
            "Never construct template strings from user input (`render_template_string(f'...{user}...')`). "
            "Pass untrusted values strictly as template context arguments to static template files."
        ),
        secure_code_example=(
            "# INSECURE\n"
            "return render_template_string(f'<p>Hello {name}</p>')\n\n"
            "# SECURE\n"
            "return render_template('hello.html', name=name)"
        ),
        owasp_reference="OWASP Injection Prevention (A03:2021)",
        owasp_url="https://owasp.org/Top10/A03_2021-Injection/",
    ),
    "csrf_get_password_change": MitigationGuidance(
        key="csrf_get_password_change",
        name="State-Changing Password Form Using HTTP GET Without CSRF Token",
        category="A01:2021 - Broken Access Control (CSRF)",
        default_severity="High",
        explanation=(
            "A password update or sensitive state-changing form submits credentials over HTTP GET without "
            "a server-validated anti-CSRF token."
        ),
        why_it_matters=(
            "State-changing actions over GET can be triggered via simple image tags or links and expose "
            "sensitive inputs in browser history, proxies, and server logs."
        ),
        potential_impact=(
            "Silent account takeover / forced password reset via cross-site GET requests and credential leakage."
        ),
        recommended_mitigation=(
            "1. Require HTTP POST for all state-changing actions.\n"
            "2. Validate a cryptographic per-session anti-CSRF token and current password before changing credentials."
        ),
        secure_code_example=(
            "<form method=\"POST\" action=\"/change-password\">\n"
            "  <input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token() }}\">\n"
            "  ...\n"
            "</form>"
        ),
        owasp_reference="OWASP Cross-Site Request Forgery Prevention Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    ),
    "file_inclusion_indicator": MitigationGuidance(
        key="file_inclusion_indicator",
        name="Potential Local File / Template Inclusion (Dynamic Path Error)",
        category="A01:2021 - Broken Access Control",
        default_severity="High",
        explanation=(
            "A file/page/template parameter triggered a server-side inclusion error disclosing that user "
            "input flows directly into file or template loading functions."
        ),
        why_it_matters=(
            "Unvalidated file inclusion allows directory traversal or inclusion of unintended server files."
        ),
        potential_impact=(
            "Unauthorized disclosure of server source code, configuration files, or host artifacts."
        ),
        recommended_mitigation=(
            "Map user-selected page identifiers against a strict server-side allowlist dictionary rather "
            "than passing raw filenames or paths to `include()`, `open()`, or template loaders."
        ),
        secure_code_example=(
            "ALLOWED_PAGES = {'home': 'home.html', 'about': 'about.html'}\n"
            "template_name = ALLOWED_PAGES.get(request.args.get('page', 'home'))\n"
            "if not template_name:\n"
            "    abort(404)"
        ),
        owasp_reference="OWASP Path Traversal & Broken Access Control (A01:2021)",
        owasp_url="https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    ),
    "open_redirect_indicator": MitigationGuidance(
        key="open_redirect_indicator",
        name="Unvalidated Open Redirect Indicator",
        category="A01:2021 - Broken Access Control",
        default_severity="Medium",
        explanation=(
            "A redirection query parameter accepted an external URL and caused the application to emit "
            "an HTTP 3xx `Location` redirect to that arbitrary destination."
        ),
        why_it_matters=(
            "Open redirects allow attackers to craft trusted-origin links that silently forward users "
            "to external phishing or credential-harvesting domains."
        ),
        potential_impact=(
            "Phishing amplification and OAuth/session redirect leakage."
        ),
        recommended_mitigation=(
            "Validate redirect targets to allow only relative paths (`/` without `//`) or an explicit "
            "same-origin allowlist."
        ),
        secure_code_example=(
            "parsed = urlparse(next_url)\n"
            "if parsed.scheme or parsed.netloc or not next_url.startswith('/') or next_url.startswith('//'):\n"
            "    return redirect(url_for('dashboard'))"
        ),
        owasp_reference="OWASP Unvalidated Redirects and Forwards Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    ),
    "info_git_exposed": MitigationGuidance(
        key="info_git_exposed",
        name="Exposed Git Repository Metadata (/.git/HEAD)",
        category="A05:2021 - Security Misconfiguration",
        default_severity="Critical",
        explanation=(
            "The `.git` metadata directory is publicly accessible over HTTP, allowing external clients "
            "to inspect repository branch references and potentially reconstruct source code."
        ),
        why_it_matters=(
            "Public `.git` directories frequently allow full application source code and commit history reconstruction."
        ),
        potential_impact=(
            "Source code exposure, hardcoded secret leakage from historical commits, and attack mapping."
        ),
        recommended_mitigation=(
            "Block access to all dotfiles (`.git`, `.env`) at the web server / reverse proxy layer and "
            "deploy build artifacts without `.git` directories."
        ),
        secure_code_example=(
            "# Nginx rule to deny access to hidden files and .git\n"
            "location ~ /\\. {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}"
        ),
        owasp_reference="OWASP Security Misconfiguration (A05:2021)",
        owasp_url="https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ),
    "info_env_exposed": MitigationGuidance(
        key="info_env_exposed",
        name="Exposed Environment Configuration or Cryptographic Secret",
        category="A02:2021 - Cryptographic Failures",
        default_severity="Critical",
        explanation=(
            "An environment file (`/.env`) or cryptographic private key pattern is exposed in HTTP responses."
        ),
        why_it_matters=(
            "Environment files and private keys commonly store database passwords, signing secrets, and API tokens."
        ),
        potential_impact=(
            "Immediate compromise of backend databases, session signing keys, and third-party integrations."
        ),
        recommended_mitigation=(
            "1. Remove `.env` and private keys from web-accessible directories immediately.\n"
            "2. Deny dotfile access in Nginx/Apache.\n"
            "3. Rotate all exposed keys, passwords, and session secrets."
        ),
        secure_code_example=(
            "# Apache .htaccess / VirtualHost rule\n"
            "<FilesMatch \"^\\.env\">\n"
            "    Require all denied\n"
            "</FilesMatch>"
        ),
        owasp_reference="OWASP Cryptographic Failures (A02:2021)",
        owasp_url="https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    ),
    "info_phpinfo_exposed": MitigationGuidance(
        key="info_phpinfo_exposed",
        name="Exposed PHP Configuration Diagnostics (/phpinfo.php)",
        category="A05:2021 - Security Misconfiguration",
        default_severity="High",
        explanation=(
            "A publicly reachable `phpinfo()` endpoint exposes server paths, loaded modules, PHP version, "
            "and environment variable configuration."
        ),
        why_it_matters=(
            "phpinfo output provides detailed reconnaissance data for tailoring targeted exploits."
        ),
        potential_impact=(
            "Exposure of internal environment settings, filesystem layout, and vulnerable PHP extensions."
        ),
        recommended_mitigation=(
            "Delete `phpinfo.php` and diagnostic scripts from deployed web roots."
        ),
        secure_code_example=(
            "# Remove diagnostic files before deployment\n"
            "rm -f /var/www/html/phpinfo.php"
        ),
        owasp_reference="OWASP Security Misconfiguration (A05:2021)",
        owasp_url="https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ),
    "outdated_component_indicator": MitigationGuidance(
        key="outdated_component_indicator",
        name="Outdated or End-of-Life Software Component Indicator",
        category="A06:2021 - Vulnerable and Outdated Components",
        default_severity="Medium",
        explanation=(
            "HTTP headers or HTML script/generator metadata advertise an outdated or end-of-life software version."
        ),
        why_it_matters=(
            "End-of-life runtimes and old frontend libraries accumulate publicly known CVEs without security patches."
        ),
        potential_impact=(
            "Exposure to known vulnerabilities in unsupported server runtimes or JavaScript dependencies."
        ),
        recommended_mitigation=(
            "Upgrade server runtimes and third-party libraries to actively supported versions, monitor dependencies "
            "with SBOM/SCA tooling, and suppress detailed version banners."
        ),
        secure_code_example=(
            "# Pin supported packages and audit dependencies regularly\n"
            "pip list --outdated\n"
            "npm audit"
        ),
        owasp_reference="OWASP Vulnerable and Outdated Components (A06:2021)",
        owasp_url="https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    ),
    "weak_session_id": MitigationGuidance(
        key="weak_session_id",
        name="Weak or Predictable Session Identifier",
        category="A07:2021 - Identification and Authentication Failures",
        default_severity="Medium",
        explanation=(
            "A session-related cookie uses a short or purely sequential/numeric identifier instead of a high-entropy random token."
        ),
        why_it_matters=(
            "Low-entropy or sequential session IDs can be guessed or enumerated to hijack active user sessions."
        ),
        potential_impact=(
            "Session prediction and unauthorized impersonation of authenticated users."
        ),
        recommended_mitigation=(
            "Generate session tokens using a cryptographically secure random generator (`secrets.token_urlsafe(32)`) "
            "with at least 128 bits of entropy, and rotate session IDs upon login."
        ),
        secure_code_example=(
            "import secrets\n"
            "session_token = secrets.token_urlsafe(32)\n"
            "resp.set_cookie('session_id', session_token, httponly=True, samesite='Lax', secure=True)"
        ),
        owasp_reference="OWASP Session Management Cheat Sheet",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    ),
    "auth_missing_rate_limit_hint": MitigationGuidance(
        key="auth_missing_rate_limit_hint",
        name="Authentication Form Lacks Cache-Control No-Store / Rate-Limit Headers",
        category="A04:2021 - Insecure Design",
        default_severity="Informational",
        explanation=(
            "An authentication page lacks `Cache-Control: no-store` and visible rate-limiting headers."
        ),
        why_it_matters=(
            "Authentication flows should prevent credential caching and enforce brute-force throttling by design."
        ),
        potential_impact=(
            "Increased credential stuffing or brute-force exposure if server-side throttling is also absent."
        ),
        recommended_mitigation=(
            "Add `Cache-Control: no-store` on login/account responses and enforce sliding-window rate limits "
            "and account lockout controls on authentication endpoints."
        ),
        secure_code_example=(
            "@app.after_request\n"
            "def no_store_auth(response):\n"
            "    if request.endpoint in ('auth.login', 'auth.register'):\n"
            "        response.headers['Cache-Control'] = 'no-store'\n"
            "    return response"
        ),
        owasp_reference="OWASP Insecure Design (A04:2021)",
        owasp_url="https://owasp.org/Top10/A04_2021-Insecure_Design/",
    ),
    "missing_sri_integrity": MitigationGuidance(
        key="missing_sri_integrity",
        name="External Script Loaded Without Subresource Integrity (SRI)",
        category="A08:2021 - Software and Data Integrity Failures",
        default_severity="Low",
        explanation=(
            "A third-party JavaScript file is loaded from an external CDN/origin without a cryptographic `integrity` hash."
        ),
        why_it_matters=(
            "If the external CDN or package mirror is compromised, browsers will execute modified scripts without verification."
        ),
        potential_impact=(
            "Client-side supply chain compromise, DOM tampering, and session/data theft."
        ),
        recommended_mitigation=(
            "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` to all external `<script>` tags, "
            "or self-host verified vendor bundles."
        ),
        secure_code_example=(
            "<script src=\"https://cdn.example.com/lib.min.js\"\n"
            "        integrity=\"sha384-...\"\n"
            "        crossorigin=\"anonymous\"></script>"
        ),
        owasp_reference="OWASP Software and Data Integrity Failures (A08:2021)",
        owasp_url="https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
    ),
    "info_exposed_log": MitigationGuidance(
        key="info_exposed_log",
        name="Exposed Diagnostic or Security Log Endpoint",
        category="A09:2021 - Security Logging and Monitoring Failures",
        default_severity="Medium",
        explanation=(
            "A security or server log endpoint returned HTTP 200 without authentication controls."
        ),
        why_it_matters=(
            "Application and IDS logs contain sensitive request metadata, user identifiers, and error context "
            "that should be protected and stored outside public web roots."
        ),
        potential_impact=(
            "Unauthorized leakage of audit trails, IP addresses, session details, and system diagnostics."
        ),
        recommended_mitigation=(
            "Store logs outside the web root, enforce administrative authentication on monitoring dashboards, "
            "and ensure structured tamper-resistant logging."
        ),
        secure_code_example=(
            "@app.route('/admin/logs')\n"
            "@login_required\n"
            "def view_logs():\n"
            "    if current_user.role != 'Admin':\n"
            "        abort(403)"
        ),
        owasp_reference="OWASP Security Logging and Monitoring Failures (A09:2021)",
        owasp_url="https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
    ),
    "ssrf_surface_indicator": MitigationGuidance(
        key="ssrf_surface_indicator",
        name="Potential SSRF Attack Surface Parameter",
        category="A10:2021 - Server-Side Request Forgery (SSRF)",
        default_severity="Medium",
        explanation=(
            "An application form or endpoint accepts a URL/callback/fetch parameter that may cause the server "
            "to issue outbound HTTP requests."
        ),
        why_it_matters=(
            "If server-side URL fetchers do not validate schemes, DNS targets, and private/metadata IP ranges, "
            "attackers may pivot into internal services or cloud metadata endpoints."
        ),
        potential_impact=(
            "Internal network enumeration, cloud metadata credential exposure (`169.254.169.254`), and internal API abuse."
        ),
        recommended_mitigation=(
            "Enforce strict `http://`/`https://` allowlists, resolve and block private/loopback/link-local IPs before "
            "connecting, re-verify redirect hops, and disable unused URL schemes."
        ),
        secure_code_example=(
            "from scanner.target_validator import validate_target_url\n"
            "validated = validate_target_url(user_supplied_url, allow_localhost=False)"
        ),
        owasp_reference="OWASP Server-Side Request Forgery Prevention Cheat Sheet (A10:2021)",
        owasp_url="https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    ),
}


def get_mitigation_guidance(key: str | None, fallback_name: str = "Security Finding") -> MitigationGuidance:
    """Retrieve mitigation guidance for a given finding key."""
    if key and key in MITIGATION_CATALOG:
        return MITIGATION_CATALOG[key]
    return MitigationGuidance(
        key=key or "generic_finding",
        name=fallback_name,
        category="OWASP Web Security Guidance",
        default_severity="Informational",
        explanation="A potential security weakness or configuration gap was observed during automated inspection.",
        why_it_matters="Addressing defense-in-depth weaknesses reduces overall application attack surface.",
        potential_impact="Impact depends on application context and surrounding security controls.",
        recommended_mitigation="Review the affected endpoint, apply strict input validation, output encoding, and security headers.",
        secure_code_example="# Follow OWASP secure coding practices for input validation and output encoding.",
        owasp_reference="OWASP Top 10 Web Application Security Risks",
        owasp_url="https://owasp.org/www-project-top-ten/",
    )
