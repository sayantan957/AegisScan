# Academic Project Documentation
## Automated Detection and Mitigation of Common Web Application Vulnerabilities (AegisScan)

---

## 1. Abstract

Modern web applications underpin banking, education, e-commerce, and enterprise operations, yet remain persistently exposed to preventable security weaknesses such as Injection flaws, Cross-Site Scripting (XSS), Cross-Site Request Forgery (CSRF), Security Misconfiguration, Broken Session Management, and Sensitive Information Exposure. **AegisScan** is a full-stack Python and Flask defensive cybersecurity platform built to automate the safe detection, severity classification, mitigation recommendation, and reporting of these common web application vulnerabilities.

Unlike offensive exploitation tools, AegisScan enforces strict target allowlisting (localhost and explicitly authorized lab targets), DNS/IP validation, Server-Side Request Forgery (SSRF) protection, and non-destructive HTTP probing. The platform provides role-isolated user authentication, an interactive Security Operations Center (SOC) dashboard powered by Chart.js, a modular six-analyzer scanning engine, an automated mitigation recommendation engine with secure coding examples, scan history management, ReportLab PDF report generation, and an integrated local Demo Lab containing both intentionally vulnerable and hardened web applications for live before-and-after verification.

---

## 2. Introduction

Web application security vulnerabilities frequently stem from insecure defaults, unparameterized database queries, unescaped HTML rendering, missing anti-CSRF tokens, and incomplete HTTP response header hardening. Manual security audits require deep expertise and significant time, while automated enterprise scanners can be complex for students and early-stage developers to inspect, customize, and understand.

AegisScan bridges this gap by combining an approachable, modular Python scanning pipeline with educational remediation guidance and a local side-by-side demonstration laboratory. Every detected indicator is linked to its OWASP Top 10 category, confidence level, technical explanation, potential impact, and verified secure coding pattern.

---

## 3. Problem Statement

Developers and academic learners often struggle with three interconnected challenges:
1. **Delayed Vulnerability Discovery:** Common flaws (SQLi error leaks, reflected XSS, missing CSRF tokens, weak cookie attributes, and missing security headers) often reach staging or production undetected.
2. **Lack of Actionable Guidance:** Raw scanner alerts frequently report symptoms without explaining root causes or demonstrating secure code patterns in the developer's stack.
3. **Unsafe Testing Risks:** Unrestricted scanning tools risk unauthorized external network probing, SSRF exposure, or destructive state mutations if misconfigured.

There is a need for a controlled, beginner-friendly, defensive web vulnerability assessment system that safely analyzes authorized applications, generates structured reports, and verifies fixes against a local demonstration lab.

---

## 4. Project Objectives

1. Accept and validate target URLs strictly within authorized localhost and private lab boundaries.
2. Crawl permitted same-origin pages while respecting depth, page count, and timeout limits.
3. Extract HTML forms, input fields, HTTP headers, and cookie attributes automatically.
4. Detect common web vulnerability indicators across six modular analyzers without destructive exploitation.
5. Classify every finding by severity (`Critical`, `High`, `Medium`, `Low`, `Informational`) and confidence (`Confirmed`, `Potential Indicator`, `Informational`).
6. Provide detailed technical explanations, impact summaries, OWASP references, and secure coding examples through a dedicated mitigation engine.
7. Persist user-isolated scan records and vulnerability findings in SQLite using SQLAlchemy ORM.
8. Generate downloadable, audit-ready PDF security assessment reports using ReportLab.
9. Visualize security posture metrics through an interactive dark-themed SOC dashboard.
10. Demonstrate detection and remediation live using separate local vulnerable and hardened demo applications.

---

## 5. Scope of the Project

### In Scope
- Authenticated multi-user web interface (registration, login, logout, profile/password management).
- Strict target validation (allowlist, DNS resolution check, SSRF/metadata/redirect protection).
- Same-origin breadth-first HTML crawler and form parser.
- Modular detection for SQLi indicators, Reflected XSS indicators, Missing CSRF tokens, Security Misconfiguration & HTTP headers, Session Cookie & Auth Transport security, and Sensitive Information Exposure.
- Mitigation recommendation engine, SQLite persistence, Chart.js analytics, and ReportLab PDF export.
- Local vulnerable and hardened Flask demonstration applications (`demo_lab/`).

### Out of Scope
- Arbitrary internet/public website scanning without explicit allowlist configuration.
- Destructive exploitation, brute-force password guessing, credential harvesting, or Denial-of-Service testing.
- Automatic patching of external third-party target source code.

---

## 6. Existing System

Existing vulnerability assessment workflows typically fall into two categories:
1. **Manual Inspection:** Security analysts manually inspect headers, cookies, forms, and parameters using browser developer tools or intercepting proxies. While thorough, manual testing is slow, error-prone, and difficult to repeat consistently across releases.
2. **Heavyweight Commercial / Enterprise Scanners:** Full-scale DAST suites often require complex installation, high system resources, or paid licenses, and frequently output raw alerts without beginner-friendly secure code remediation tailored to Python/Flask or a local comparative lab.

---

## 7. Proposed System

AegisScan provides a self-contained, modular Flask web platform featuring:
- **Zero-Trust Target Validation:** Every target URL and redirect hop is verified against localhost/lab allowlists and blocked IP ranges (`169.254.0.0/16`, multicast, unspecified).
- **Non-Destructive Modular Engine:** Six clean Python modules inspect responses using safe syntax variations, non-executable reflection markers, and passive header/form/cookie inspection.
- **Built-in Mitigation Engine:** Maps each finding key to concrete remediation steps and Python/Flask secure code examples.
- **Integrated Demo Lab:** Provides one-click start/stop and side-by-side scanning of intentionally vulnerable vs. hardened local targets (`127.0.0.1:5001` vs. `127.0.0.1:5002`).
- **Executive & Technical PDF Reporting:** Generates formatted multi-page PDF reports on demand.

---

## 8. Literature Review

1. **OWASP Top 10 (2021):** Establishes the industry baseline for web application risk categories including `A01:2021` (Broken Access Control / CSRF), `A02:2021` (Cryptographic Failures), `A03:2021` (Injection & XSS), `A05:2021` (Security Misconfiguration), and `A07:2021` (Identification and Authentication Failures).
2. **OWASP Web Security Testing Guide (WSTG):** Documents non-destructive methodology for server fingerprinting, HTTP header verification, cookie flag auditing, form inspection, and input reflection testing.
3. **OWASP Cheat Sheet Series:** Provides authoritative defensive coding patterns for parameterized SQL queries, context-aware output encoding, synchronizer CSRF tokens, `SameSite`/`HttpOnly`/`Secure` cookies, and Content-Security-Policy configuration.
4. **CWE / NVD Classification Principles:** Emphasizes distinguishing confirmed vulnerability evidence from heuristic or defense-in-depth indicators to reduce false-positive fatigue.

---

## 9. System Requirements

The system is designed as a lightweight, cross-platform Python web application suitable for Windows 10/11 laptops, college lab machines, and local demonstrations without external cloud dependencies.

---

## 10. Hardware Requirements

- **Processor:** Dual-core 2.0 GHz or higher (Intel Core i3 / AMD Ryzen 3 or better)
- **RAM:** Minimum 4 GB (8 GB recommended)
- **Storage:** 500 MB free disk space for Python virtual environment, SQLite database, and PDF reports
- **Network:** Localhost loopback interface (`127.0.0.1`) enabled

---

## 11. Software Requirements

- **Operating System:** Windows 10 / Windows 11 (or Linux/macOS)
- **Runtime:** Python 3.10+ (verified on Python 3.14.5)
- **Backend Libraries:** Flask 3.1.3, Flask-SQLAlchemy 3.1.1, SQLAlchemy 2.0.38, Flask-Login 0.6.3, Flask-WTF 1.2.2, Werkzeug 3.1.8, Requests 2.34.2, BeautifulSoup4 4.13.4, ReportLab 4.4.1
- **Frontend Technologies:** HTML5, CSS3, Bootstrap 5, Chart.js 4, Font Awesome 6
- **Database:** SQLite 3
- **Testing:** Pytest 8.3.5

---

## 12. System Architecture

```mermaid
flowchart TD
    U[Authenticated Analyst Browser] -->|HTTPS/HTTP + CSRF| F[Flask Web Application app.py]
    F --> AUTH[Auth Blueprint auth/routes.py]
    F --> DB[(SQLite Database aegisscan.db)]
    F --> ENG[Scanner Engine scanner/engine.py]
    ENG --> TV[Target Validator & SSRF Guard]
    TV --> CR[Same-Origin Crawler]
    CR --> M1[SQLi Scanner]
    CR --> M2[XSS Scanner]
    CR --> M3[CSRF Scanner]
    CR --> M4[Header Scanner]
    CR --> M5[Auth/Cookie Scanner]
    CR --> M6[Info Disclosure Scanner]
    M1 & M2 & M3 & M4 & M5 & M6 --> MIT[Mitigation Engine mitigation/recommendations.py]
    MIT --> DB
    DB --> PDF[ReportLab PDF Generator]
    TV -->|Authorized Localhost Only| LAB1[Vulnerable Demo App :5001]
    TV -->|Authorized Localhost Only| LAB2[Hardened Demo App :5002]
```

---

## 13. Data Flow Diagram (DFD)

```mermaid
flowchart LR
    Analyst([Analyst]) -->|1. Login / Credentials| AuthProc[1.0 Authenticate User]
    AuthProc -->|Verify Hash| UserStore[(Users Table)]
    Analyst -->|2. Target URL + Consent| ValProc[2.0 Validate & Authorize Target]
    ValProc -->|Allowed Target| ScanProc[3.0 Crawl & Run 6 Scanners]
    ScanProc -->|Safe HTTP GET| Target([Authorized Local App])
    Target -->|HTML, Headers, Cookies| ScanProc
    ScanProc -->|Raw Indicators| MitProc[4.0 Classify & Enrich Mitigations]
    MitProc -->|Store Scan & Findings| ScanStore[(Scans & Vulnerabilities Tables)]
    ScanStore -->|Analytics| DashProc[5.0 Dashboard & Reports]
    DashProc -->|Charts / PDF| Analyst
```

---

## 14. Use Case Diagram

```mermaid
flowchart LR
    Actor((Security Analyst))
    Actor --> UC1([Register & Login])
    Actor --> UC2([Configure & Launch Scan])
    Actor --> UC3([Monitor Scan Progress])
    Actor --> UC4([Inspect Findings & Code Mitigations])
    Actor --> UC5([Manage Scan History])
    Actor --> UC6([Download PDF Report])
    Actor --> UC7([Run Vulnerable vs. Secure Demo Lab])
```

---

## 15. Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ SCANS : owns
    SCANS ||--o{ VULNERABILITIES : contains

    USERS {
        int id PK
        string username UK
        string email UK
        string password_hash
        string role
        datetime created_at
    }

    SCANS {
        int id PK
        int user_id FK
        string target_url
        string scan_status
        int progress_percent
        string current_stage
        int pages_crawled
        int forms_found
        int checks_passed
        text passed_checks_json
        datetime started_at
        datetime completed_at
        int total_vulnerabilities
        int critical_count
        int high_count
        int medium_count
        int low_count
        int info_count
    }

    VULNERABILITIES {
        int id PK
        int scan_id FK
        string vulnerability_name
        string category
        string affected_url
        string severity
        string confidence
        text evidence
        text description
        text impact
        text mitigation
        string mitigation_key
        datetime created_at
    }
```

---

## 16. System Flowchart

```mermaid
flowchart TD
    S([Start]) --> L[Analyst Logs In]
    L --> I[Enter Target URL & Confirm Authorization]
    I --> V{Valid Localhost / Lab Target?}
    V -- No --> E[Reject Target with SSRF Policy Error] --> I
    V -- Yes --> C[Crawl Permitted Pages & Forms]
    C --> R[Run SQLi, XSS, CSRF, Headers, Auth, Info Modules]
    R --> M[Enrich Findings via Mitigation Engine]
    M --> D[(Save Findings & Passed Checks to SQLite)]
    D --> P[View SOC Dashboard, Details & Download PDF]
    P --> F([End])
```

---

## 17. Module Description

1. **Authentication Module (`auth/`):** Handles user registration, login, CSRF-protected logout, profile display, password updates, rate limiting, and duplicate email/username prevention.
2. **Database Module (`database/`):** Defines normalized SQLAlchemy ORM models (`User`, `Scan`, `Vulnerability`) with foreign keys and `cascade="all, delete-orphan"`.
3. **Target Validator (`scanner/target_validator.py`):** Enforces scheme restrictions, credential stripping, DNS resolution, cloud metadata blocking, allowlisting, and redirect re-validation.
4. **Crawler (`scanner/crawler.py`):** Breadth-first same-origin HTML crawler extracting links, forms, input fields, headers, and `Set-Cookie` attributes.
5. **Detection Modules (`scanner/*_scanner.py`):** Six focused analyzers covering SQLi, Reflected XSS, CSRF, Security Headers/Misconfiguration, Session Cookies/Auth Transport, and Information Exposure.
6. **Mitigation Engine (`mitigation/recommendations.py`):** Supplies technical explanations, risk rationale, potential impact, remediation steps, secure Python/Flask code examples, and OWASP references.
7. **PDF Reporting Module (`reports/pdf_generator.py`):** Generates formatted ReportLab PDF assessment documents with headers, page numbers, severity summary tables, and detailed findings.
8. **Demo Lab (`demo_lab/`):** Provides local vulnerable (`5001`) and hardened (`5002`) Flask applications plus an in-app lifecycle manager for side-by-side demonstrations.

---

## 18. Implementation Details

- **Password Security:** Uses `werkzeug.security.generate_password_hash` and `check_password_hash` with salted cryptographic hashing.
- **Session & Form Protection:** Uses Flask-Login session cookies configured with `HttpOnly=True`, `SameSite="Lax"`, and Flask-WTF `CSRFProtect` across all state-changing forms.
- **Access Control:** Every scan, progress poll, vulnerability detail, PDF export, and delete route verifies `scan.user_id == current_user.id`, returning HTTP `403` for unauthorized access attempts.
- **Concurrency:** Web UI scans execute inside background threads under an isolated Flask application context while updating SQLite progress fields polled by `/api/scan/<id>/status`.

---

## 19. Algorithms

### Algorithm 1: Safe Target Validation & Anti-SSRF Check
1. Parse `raw_url` and verify `scheme in {"http", "https"}` with no embedded credentials.
2. Resolve hostname via `socket.getaddrinfo()` to obtain all IPv4/IPv6 addresses.
3. Reject if any resolved IP falls inside `169.254.0.0/16`, `0.0.0.0/8`, `fe80::/10`, `fd00:ec2::/32`, multicast, or unspecified ranges.
4. Permit only if `(hostname in localhost_allowlist AND all IPs are loopback)` OR `hostname in AEGIS_AUTHORIZED_TARGETS`.
5. Re-run validation before every HTTP request and before following any redirect (`max_redirects=3`).

### Algorithm 2: Non-Destructive Reflected XSS & SQLi Probing
1. Collect query parameters and `GET` form fields discovered by the crawler.
2. For SQLi: request baseline value, then send harmless quote variation (`'`). Compare HTTP status and match response body against database error regexes. Never send `UNION`, `DROP`, or data-extraction statements.
3. For XSS: generate unique non-executable marker `AEGIS_PROBE_<hex>_<"'>`. Inspect HTML response for verbatim unencoded reflection vs. proper entity escaping (`&lt;`).

---

## 20. Testing and Results

Automated verification is implemented with `pytest` across five test modules and verified passing (**14 passed in 3.87s**):
- `tests/test_auth.py` (4 tests): Registration, password hashing, duplicate email prevention, login/logout, and unauthorized route redirection.
- `tests/test_scanner.py` (3 tests): SSRF/allowlist validation and live HTTP scanning of both vulnerable and hardened Demo Lab servers.
- `tests/test_mitigation.py` (3 tests): Mitigation catalog completeness, fallback behavior, and confidence classification rules.
- `tests/test_reports.py` (1 test): ReportLab PDF generation and structural verification.
- `tests/test_app.py` (3 tests): Full web workflow, user-to-user `403` isolation, scan deletion, unauthorized public URL rejection, and `404` handling.

---

## 21. Screenshots (Recommended Capture Checklist for Submission)

Capture and insert screenshots of the following screens when preparing your final printed/bound report:
1. Landing Page (`http://127.0.0.1:5000/`)
2. Analyst Registration & Login Pages
3. Main SOC Dashboard with Chart.js Analytics
4. New Scan Page with Target Authorization & Quick-Fill Controls
5. Live Scan Progress Bar
6. Scan Results Page (Vulnerable Demo Lab — Findings List)
7. Vulnerability Details Page with Secure Coding Example
8. Demo Lab Side-by-Side Comparison (Vulnerable vs. Hardened App)
9. Generated PDF Security Report Opened in PDF Viewer

---

## 22. Advantages

- Beginner-friendly, clean Python modular codebase.
- Safe by design: strict allowlisting prevents accidental scanning of external public infrastructure.
- Actionable code-level mitigations bridge detection and remediation.
- Built-in Vulnerable vs. Secure Demo Lab proves both detection accuracy and fix effectiveness in seconds.
- Audit-ready PDF reports generated offline with zero external API dependencies.

---

## 23. Limitations

- Non-destructive `GET`-based probing does not detect second-order stored SQLi or authenticated multi-step business logic flaws.
- JavaScript single-page application (SPA) routes rendered purely client-side without server HTML links are not executed by a headless browser.
- Default allowlist blocks external domains unless explicitly added to `AEGIS_AUTHORIZED_TARGETS`.

---

## 24. Future Enhancements

- Optional headless browser DOM-XSS analyzer for client-rendered SPAs.
- Optional OWASP ZAP daemon API bridge for extended active enterprise audits.
- Scheduled recurring scans with trend comparison alerts.
- JSON / SARIF export for CI/CD pipeline integration.

---

## 25. Conclusion

AegisScan successfully achieves all project objectives by delivering a complete, secure, and testable web vulnerability detection and mitigation system. Through modular Python analyzers, strict SSRF/allowlist safeguards, interactive SOC visualizations, ReportLab PDF reporting, and a comparative local Demo Lab, the project demonstrates both the mechanics of common OWASP Top 10 weaknesses and the engineering practices required to remediate them effectively.

---

## 26. References

1. OWASP Foundation, *OWASP Top 10:2021 — The Ten Most Critical Web Application Security Risks*, https://owasp.org/Top10/
2. OWASP Foundation, *OWASP Cheat Sheet Series (SQLi, XSS, CSRF, Session Management, HTTP Headers)*, https://cheatsheetseries.owasp.org/
3. OWASP Foundation, *OWASP Web Security Testing Guide (WSTG)*, https://owasp.org/www-project-web-security-testing-guide/
4. Pallets Projects, *Flask & Werkzeug Documentation*, https://flask.palletsprojects.com/
5. SQLAlchemy Documentation, https://docs.sqlalchemy.org/
6. ReportLab User Guide, https://www.reportlab.com/docs/reportlab-userguide.pdf

---

## Appendix A: Project Presentation Outline (10–12 Slides)

1. **Title Slide:** Project Title, Team/Student Details, Guide Name.
2. **Motivation & Problem Statement:** Rise of OWASP Top 10 web flaws and gap in beginner-friendly remediation tools.
3. **Project Objectives & Ethical Scope:** Authorized defensive scanning only.
4. **System Architecture:** Modular Flask + SQLite + 6 Scanners + Mitigation Engine + Demo Lab.
5. **Security Design (SSRF & App Hardening):** Allowlist, DNS/IP validation, password hashing, CSRF protection.
6. **Vulnerability Detection Modules:** How SQLi, XSS, CSRF, Headers, Cookies, and Info Exposure are safely detected.
7. **Mitigation Engine & PDF Reporting:** Translating findings into secure code and executive PDFs.
8. **Live Demo Walkthrough:** Launching Vulnerable (`5001`) vs. Hardened (`5002`) apps, running scans, comparing results, downloading PDF.
9. **Testing Summary:** Automated pytest verification results across auth, scanner, mitigation, reports, and access control.
10. **Conclusion & Future Scope.**

---

## Appendix B: Viva Questions & Answers

**Q1. Why does your scanner restrict targets to localhost and explicit lab allowlists?**
**A:** Scanning arbitrary third-party websites without written authorization is unethical and illegal, and unrestricted URL fetching exposes the scanner server itself to Server-Side Request Forgery (SSRF) against cloud metadata (`169.254.169.254`) or internal networks. Strict allowlisting and DNS/IP validation enforce safe, authorized assessments.

**Q2. How do you detect SQL injection without damaging the target database?**
**A:** The scanner uses safe, non-destructive input variations (such as a single quote `'`) via `GET` parameters and compares the response status and body against baseline requests for database error signatures (e.g., `sqlite3.OperationalError`). It never runs `DROP`, `DELETE`, or data-exfiltration queries.

**Q3. How do you prevent false confidence classification?**
**A:** Findings distinguish between `Confirmed` (such as an explicit missing anti-CSRF token in a parsed HTML form or an observed database syntax error), `Potential Indicator` (unencoded reflection of a non-executable marker or missing hardening header), and `Informational`. Missing headers are never reported as confirmed exploits.

**Q4. How is the scanner application itself protected against web attacks?**
**A:** AegisScan uses Werkzeug salted password hashing, SQLAlchemy ORM bound queries, Jinja2 auto-escaping, Flask-WTF CSRF tokens on all POST forms, `HttpOnly` and `SameSite=Lax` session cookies, strict security headers, rate limiting, and per-user ownership checks (`403 Forbidden`) on all scan data.

**Q5. What is the difference between `demo_lab/vulnerable_app.py` and `demo_lab/secure_app.py`?**
**A:** The vulnerable app intentionally uses string-formatted SQL, unescaped HTML rendering, unprotected POST forms, weak cookies, missing security headers, and an open `/debug` route. The secure app fixes every single issue using parameterized queries, `escape()`/Jinja2 auto-escaping, cryptographic CSRF tokens, `HttpOnly; SameSite=Lax; Secure` cookies, full OWASP headers, and disabling `/debug`.
