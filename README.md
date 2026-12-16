# AegisScan — Automated Detection and Mitigation of Common Web Application Vulnerabilities

A complete, modular, defensive cybersecurity web application built with **Python 3**, **Flask**, **SQLAlchemy**, **SQLite**, **Bootstrap 5**, **Chart.js**, and **ReportLab**.

> **Ethical & Defensive Notice:** AegisScan is built strictly for authorized, non-destructive security assessments. Cloud metadata (`169.254.169.254`), link-local ranges, and private LAN IPs (`10.x`, `172.16.x`, `192.168.x`) are blocked unconditionally by SSRF validation unless explicitly allowlisted via `AEGIS_AUTHORIZED_TARGETS`. In production (`AEGIS_ENV=production`), localhost/loopback scanning and the built-in Demo Lab are also disabled by default.

---

## Key Features

- **User Authentication & Isolation:** Registration, login, CSRF-protected logout, Werkzeug password hashing, session cookies (`HttpOnly`, `SameSite=Lax`), rate limiting, and per-user scan ownership (`403 Forbidden` cross-user isolation).
- **SOC Cybersecurity Dashboard:** Dark navy/cyan/green UI with KPI cards, Chart.js interactive visualizations (Category Pie/Doughnut, Severity Bar, Scan Activity Trend), recent scan table, and quick scan access.
- **Target Validation & SSRF Guardrails:** Scheme validation (`http`/`https`), embedded-credential blocking, DNS resolution verification, unconditional blocking of cloud metadata (`169.254.169.254`) and link-local ranges, allowlist enforcement, and redirect re-validation.
- **Modular 6-Analyzer Scanner Engine:**
  1. `sqli_scanner.py` — Non-destructive SQL syntax/error disclosure indicator detection.
  2. `xss_scanner.py` — Non-executable reflection marker inspection for unencoded HTML output.
  3. `csrf_scanner.py` — Passive HTML state-changing form & anti-CSRF token inspection.
  4. `header_scanner.py` — Security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `HSTS`, `Referrer-Policy`, `Permissions-Policy`), server banner disclosure, and directory listing indicators.
  5. `authentication_scanner.py` — Session cookie flags (`HttpOnly`, `SameSite`, `Secure`) and cleartext password form detection.
  6. `information_disclosure_scanner.py` — Traceback detection, redacted configuration leaks, and safe diagnostic path checks.
- **Automated Mitigation Engine:** Technical explanations, impact analysis, remediation steps, secure Python/Flask code examples, and OWASP references.
- **ReportLab PDF Reports:** Multi-page formatted assessment PDFs with Report ID, target metadata, severity distribution tables, passed security controls, detailed findings, and page numbers.
- **Built-in Demo Lab:** Separate intentionally vulnerable (`127.0.0.1:5001`) and hardened (`127.0.0.1:5002`) Flask applications with one-click side-by-side comparison.

---

## Project Structure

```text
say/
├── app.py                              # Main Flask application & routes
├── config.py                           # Environment-based configuration & security policies
├── init_db.py                          # Standalone SQLite database initialization script
├── requirements.txt                    # Python dependencies
├── README.md                           # Installation, User Manual & Developer Guide
├── docs/
│   └── ACADEMIC_REPORT.md              # Complete 26-section academic report, diagrams & Viva Q&A
├── database/
│   ├── __init__.py
│   └── models.py                       # User, Scan, and Vulnerability SQLAlchemy models
├── auth/
│   ├── __init__.py
│   ├── forms.py                        # Register, Login, Change Password WTForms
│   └── routes.py                       # Auth routes & rate limiting
├── scanner/
│   ├── __init__.py
│   ├── forms.py                        # Target URL & authorization form
│   ├── target_validator.py             # Allowlist, DNS/IP check, SSRF & redirect protection
│   ├── crawler.py                      # Same-origin HTML crawler & form extractor
│   ├── engine.py                       # Scan orchestration & progress tracking
│   ├── sqli_scanner.py
│   ├── xss_scanner.py
│   ├── csrf_scanner.py
│   ├── header_scanner.py
│   ├── authentication_scanner.py
│   └── information_disclosure_scanner.py
├── mitigation/
│   ├── __init__.py
│   └── recommendations.py              # Mitigation catalog & secure code examples
├── reports/
│   ├── __init__.py
│   └── pdf_generator.py                # ReportLab PDF report generator
├── demo_lab/
│   ├── __init__.py
│   ├── vulnerable_app.py               # Intentionally vulnerable localhost app (:5001)
│   ├── secure_app.py                   # Hardened localhost app (:5002)
│   └── manager.py                      # In-app Demo Lab server lifecycle manager
├── templates/                          # Bootstrap 5 SOC templates & error pages
├── static/
│   ├── css/style.css                   # Dark SOC theme styles
│   └── js/dashboard.js                 # Chart.js visualizations
└── tests/
    ├── conftest.py
    ├── test_auth.py
    ├── test_scanner.py
    ├── test_mitigation.py
    ├── test_reports.py
    └── test_app.py
```

---

## Installation Guide (Windows PowerShell)

1. **Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. **Install dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```
   *(If Windows Application Control blocks SQLAlchemy Cython `.pyd` binaries, install SQLAlchemy without binary extensions: `python -m pip install --no-binary sqlalchemy SQLAlchemy==2.0.38`)*
3. **Initialize the SQLite database:**
   ```powershell
   python init_db.py
   ```
4. **Environment variables (see `.env.example` for full list):**
   - `AEGIS_ENV`: `development` (default) or `production` (`ProductionConfig` enforces secret key, HTTPS cookies, HSTS, reverse-proxy `ProxyFix`, disables Demo Lab, and blocks localhost/loopback targets by default).
   - `AEGIS_SECRET_KEY`: Required strong secret key (`>= 16` chars) in production; in development, auto-persisted under `instance/.secret_key`.
   - `AEGIS_DATABASE_URI`: SQLAlchemy database URI (defaults to SQLite `instance/aegisscan.db`; use PostgreSQL in concurrent multi-user deployments).
   - `AEGIS_ALLOW_LOCALHOST_TARGETS`: `true` in development, `false` in production.
   - `AEGIS_ALLOW_PUBLIC_TARGETS`: `true` (default) or `false`.
   - `AEGIS_AUTHORIZED_TARGETS`: Comma-separated explicitly authorized lab hostnames/IPs (e.g., `192.168.56.10,lab.local`).
   - `AEGIS_DEMO_LAB_ENABLED`: `true` in development, `false` in production.

---

## Execution & Production Deployment Guide

1. **Local Development / Lab Mode:**
   ```bash
   python3 app.py
   ```
   Open `http://127.0.0.1:5000/` in your browser.

2. **Production WSGI Mode (Linux with Gunicorn behind Nginx/Caddy HTTPS proxy):**
   ```bash
   export AEGIS_ENV=production
   export AEGIS_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
   gunicorn -c gunicorn.conf.py wsgi:app
   ```
   Health check endpoint: `GET /healthz` returns `{"status": "ok"}` (`200`) when the app and database are ready.

3. **Register & Sign In:**
   Create an analyst account on `/register`, then sign in at `/login`.

4. **Run the Local Demo Lab Comparison (when `AEGIS_DEMO_LAB_ENABLED=true`):**
   - Navigate to **Demo Lab** in the left sidebar (`/demo-lab`).
   - Click **Start Demo Servers** (or run `python -m demo_lab.vulnerable_app` and `python -m demo_lab.secure_app` in separate terminals).
   - Click **Scan Vulnerable App** to observe detected SQLi, Reflected XSS, missing CSRF token, missing security headers, insecure cookies, and exposed `/debug` findings.
   - Click **Scan Hardened App** to verify those vulnerabilities are resolved and passing security checks are recorded.
   - View **Vulnerability Details** for OWASP guidance and secure coding examples, or click **Download PDF Report** for the formatted ReportLab assessment document.

---

## Running the Automated Test Suite

```powershell
python -m pytest -v
```

---

## Academic Documentation

See [ACADEMIC_REPORT.md](file:///c:/Users/user/Desktop/say/docs/ACADEMIC_REPORT.md) for the complete 26-section academic project report, Mermaid diagrams (System Architecture, DFD, Use Case, ER Diagram, Flowchart), presentation slide outline, and Viva Q&A.
