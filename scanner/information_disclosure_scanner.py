"""Sensitive Information Exposure, File Inclusion, Open Redirect, Logging & SSRF Surface module (OWASP A01/A02/A05/A09/A10)."""

from __future__ import annotations

import re
import time
import uuid
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlparse

from scanner.crawler import CrawledPage, collect_get_input_candidates
from scanner.target_validator import SafeHttpClient


SAFE_DISCLOSURE_PATHS = (
    "/debug",
    "/debug-info",
    "/config",
    "/server-status",
    "/backup.txt",
    "/.env.example",
    "/.env",
    "/.git/HEAD",
    "/phpinfo.php",
    "/ids_log.php",
    "/error.log",
    "/metrics",
    "/api-docs",
    "/swagger.json",
    "/ftp",
    "/rest/admin/application-configuration",
)

TRACEBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE)),
    ("Werkzeug Debugger", re.compile(r"Werkzeug powered traceback|The Werkzeug Debugger", re.IGNORECASE)),
    ("Framework Exception Dump", re.compile(r"DJANGO_SETTINGS_MODULE|Exception Value:|Stack trace:\s*#\d+", re.IGNORECASE)),
    ("PHP Runtime Error Dump", re.compile(r"(Fatal error|Parse error):\s+[^\n]+?\s+in\s+[^\s]+\s+on line\s+\d+", re.IGNORECASE)),
    ("Node.js / Express Stack Trace", re.compile(r"at\s+(?:Layer\.handle|Module\._compile|[A-Za-z0-9_.$]+\s+\(/[^\)]+\.js:\d+:\d+\))")),
)

CRITICAL_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Private Cryptographic Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
)

CONFIG_DISCLOSURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Internal DB URI Indicator", re.compile(r"SQLALCHEMY_DATABASE_URI|sqlite:///|postgresql://|mysql://", re.IGNORECASE)),
    ("Debug Flag Exposure", re.compile(r"[\"']debug[\"']\s*:\s*true|DEBUG_MODE\s*=\s*True", re.IGNORECASE)),
    ("Internal Secret Config Indicator", re.compile(r"(SECRET_KEY|API_KEY|DB_PASSWORD)\s*[:=]\s*[\"'][^\"']{1,40}", re.IGNORECASE)),
    ("Internal Server Config Dump", re.compile(r"[\"'](?:serverUrl|internalUrl|localBackupEnabled)[\"']\s*:|[\"']baseUrl[\"']\s*:\s*[\"']https?://(?:localhost|127\.|10\.|192\.168\.)", re.IGNORECASE)),
    ("HTML Debug Comment", re.compile(r"<!--\s*(debug|todo|internal|db_path|admin_note).*?-->", re.IGNORECASE | re.DOTALL)),
)

ENV_LINE_PATTERN = re.compile(r"^[A-Z0-9_]{2,40}\s*=\s*.+$", re.MULTILINE)

SOFT_404_PATTERN = re.compile(
    r"(<title[^>]*>[^<]*(404|not found)[^<]*</title>|page not found|cannot get\s+/|404\s*[-–—:]?\s*not found|does not exist)",
    re.IGNORECASE,
)

FILE_PARAM_NAMES = {"page", "file", "include", "template", "doc", "view", "path", "layout"}
FILE_INCLUSION_ERROR_PATTERN = re.compile(
    r"Warning:\s*(?:include|require)(?:_once)?\(|failed to open stream:\s*No such file|TemplateNotFound|FileNotFoundException",
    re.IGNORECASE,
)

REDIRECT_PARAM_NAMES = {"redirect", "next", "url", "return", "return_to", "goto", "dest", "continue"}
SSRF_PARAM_NAMES = {
    "webhook",
    "callback",
    "fetch_url",
    "image_url",
    "avatar_url",
    "proxy_url",
    "target_url",
    "feed_url",
    "webhook_url",
}


def _redact_match(snippet: str) -> str:
    """Redact potential sensitive values so real credentials/secrets are never stored or shown."""
    if "PRIVATE KEY" in snippet:
        return "[REDACTED PRIVATE KEY BLOCK]"
    if "=" in snippet:
        left, _ = snippet.split("=", 1)
        return f"{left.strip()}=[REDACTED]"
    if ":" in snippet:
        left, _ = snippet.split(":", 1)
        return f"{left.strip()}: [REDACTED]"
    return snippet[:60]


def _is_soft_404(
    resp_text: str,
    content_type: str,
    rel_path: str,
    homepage_html: str,
    soft_404_baseline: str | None,
) -> bool:
    """Return True if an HTTP 200 response looks like a generic catch-all or custom 404 page."""
    stripped = resp_text.strip()
    if not stripped:
        return True
    if homepage_html and stripped == homepage_html.strip():
        return True

    is_html = "html" in content_type or stripped.lower().startswith(("<!doctype html", "<html"))
    if is_html and SOFT_404_PATTERN.search(stripped[:4000]):
        return True

    if rel_path.endswith((".txt", ".env", ".example", ".log")) and is_html:
        if not any(p.search(stripped) for _, p in CONFIG_DISCLOSURE_PATTERNS):
            return True

    if soft_404_baseline:
        ratio = SequenceMatcher(None, stripped[:3000], soft_404_baseline[:3000]).quick_ratio()
        if ratio >= 0.85:
            return True

    return False


def scan_information_disclosure(
    client: SafeHttpClient,
    pages: list[CrawledPage],
    base_url: str,
    deadline: float | None = None,
) -> tuple[list[dict], list[dict]]:
    """Inspect crawled responses, safe diagnostic paths, inclusion/redirect params, and SSRF surfaces."""
    findings: list[dict] = []
    passed_checks: list[dict] = []

    if not pages:
        return findings, passed_checks

    traceback_found = False
    config_found = False
    critical_secret_found = False

    for page in pages:
        if not page.html:
            continue

        if not critical_secret_found:
            for label, pattern in CRITICAL_SECRET_PATTERNS:
                if pattern.search(page.html):
                    critical_secret_found = True
                    findings.append(
                        {
                            "mitigation_key": "info_env_exposed",
                            "vulnerability_name": f"Exposed Cryptographic Secret ({label})",
                            "severity": "Critical",
                            "confidence": "Confirmed",
                            "affected_url": page.url,
                            "evidence": f"Response from '{page.url}' contains '{_redact_match(label)}'.",
                        }
                    )
                    break

        if not traceback_found:
            for label, pattern in TRACEBACK_PATTERNS:
                if pattern.search(page.html):
                    traceback_found = True
                    findings.append(
                        {
                            "mitigation_key": "info_debug_traceback",
                            "vulnerability_name": f"Debug Stack Trace Disclosure ({label})",
                            "severity": "High",
                            "confidence": "Confirmed",
                            "affected_url": page.url,
                            "evidence": f"Response from '{page.url}' contains '{label}' debug output.",
                        }
                    )
                    break

        if not config_found:
            for label, pattern in CONFIG_DISCLOSURE_PATTERNS:
                match = pattern.search(page.html)
                if match:
                    config_found = True
                    findings.append(
                        {
                            "mitigation_key": "info_sensitive_pattern",
                            "vulnerability_name": f"Internal Configuration Disclosure ({label})",
                            "severity": "Medium",
                            "confidence": "Potential Indicator",
                            "affected_url": page.url,
                            "evidence": (
                                f"Response from '{page.url}' matched '{label}' indicator "
                                f"(redacted snippet: '{_redact_match(match.group(0))}')."
                            ),
                        }
                    )
                    break

    # Also inspect JSON API responses among crawled pages for leaked internal config / admin dumps
    if not config_found:
        for page in pages:
            ct = (page.headers.get("Content-Type") or "").lower()
            if "json" not in ct:
                continue
            try:
                body_resp = client.get(page.url)
                for label, pattern in CONFIG_DISCLOSURE_PATTERNS:
                    match = pattern.search(body_resp.text)
                    if match:
                        config_found = True
                        findings.append(
                            {
                                "mitigation_key": "info_sensitive_pattern",
                                "vulnerability_name": f"Exposed Internal Application Configuration ({label})",
                                "severity": "Medium",
                                "confidence": "Confirmed",
                                "affected_url": page.url,
                                "evidence": (
                                    f"JSON endpoint '{page.url}' returned HTTP {body_resp.status_code} containing "
                                    f"'{label}' (redacted snippet: '{_redact_match(match.group(0))}')."
                                ),
                            }
                        )
                        break
            except Exception:
                continue
            if config_found:
                break

    # Safe configured path checks relative to target origin root
    parsed_root = urlparse(base_url)
    origin_root = f"{parsed_root.scheme}://{parsed_root.netloc}"
    crawled_paths = {urlparse(p.url).path for p in pages}
    exposed_paths_found = 0

    soft_404_baseline: str | None = None
    if not (deadline and time.monotonic() > deadline):
        canary_url = urljoin(origin_root, f"/_aegis_not_found_{uuid.uuid4().hex[:10]}")
        try:
            canary_resp = client.get(canary_url)
            if canary_resp.status_code == 200 and canary_resp.text.strip():
                soft_404_baseline = canary_resp.text.strip()
        except Exception:
            soft_404_baseline = None

    homepage_html = pages[0].html or ""
    for rel_path in SAFE_DISCLOSURE_PATHS:
        if deadline and time.monotonic() > deadline:
            break
        if rel_path in crawled_paths:
            continue
        candidate_url = urljoin(origin_root, rel_path)
        try:
            resp = client.get(candidate_url)
        except Exception:
            continue

        content_type = resp.headers.get("Content-Type", "").lower()
        body = resp.text or ""
        if resp.status_code != 200 or _is_soft_404(
            body, content_type, rel_path, homepage_html, soft_404_baseline
        ):
            continue

        if rel_path == "/.git/HEAD":
            if "ref: refs/" in body:
                exposed_paths_found += 1
                findings.append(
                    {
                        "mitigation_key": "info_git_exposed",
                        "vulnerability_name": "Exposed Git Repository Metadata (/.git/HEAD)",
                        "severity": "Critical",
                        "confidence": "Confirmed",
                        "affected_url": candidate_url,
                        "evidence": "Safe probe to '/.git/HEAD' returned HTTP 200 with Git HEAD reference.",
                    }
                )
            continue

        if rel_path == "/.env":
            if "html" not in content_type and ENV_LINE_PATTERN.search(body):
                exposed_paths_found += 1
                findings.append(
                    {
                        "mitigation_key": "info_env_exposed",
                        "vulnerability_name": "Exposed Environment Secrets File (/.env)",
                        "severity": "Critical",
                        "confidence": "Confirmed",
                        "affected_url": candidate_url,
                        "evidence": (
                            f"Safe probe to '/.env' returned HTTP 200 ({len(body)} bytes) containing "
                            "KEY=VALUE configuration entries (values omitted for safety)."
                        ),
                    }
                )
            continue

        if rel_path == "/phpinfo.php":
            if "php version" in body.lower() or "phpinfo()" in body.lower():
                exposed_paths_found += 1
                findings.append(
                    {
                        "mitigation_key": "info_phpinfo_exposed",
                        "vulnerability_name": "Exposed PHP Configuration Diagnostics (/phpinfo.php)",
                        "severity": "High",
                        "confidence": "Confirmed",
                        "affected_url": candidate_url,
                        "evidence": "Safe probe to '/phpinfo.php' returned HTTP 200 with full PHP runtime configuration.",
                    }
                )
            continue

        if rel_path in ("/ids_log.php", "/error.log"):
            if 'type="password"' not in body.lower():
                exposed_paths_found += 1
                findings.append(
                    {
                        "mitigation_key": "info_exposed_log",
                        "vulnerability_name": f"Exposed Security / Diagnostic Log ({rel_path})",
                        "severity": "Medium",
                        "confidence": "Potential Indicator",
                        "affected_url": candidate_url,
                        "evidence": (
                            f"Diagnostic log route '{rel_path}' returned HTTP 200 ({len(body)} bytes) "
                            "without an authentication gate."
                        ),
                    }
                )
            continue

        if rel_path == "/metrics":
            if "# help " in body.lower() and "# type " in body.lower():
                exposed_paths_found += 1
                findings.append(
                    {
                        "mitigation_key": "info_exposed_log",
                        "vulnerability_name": "Exposed Prometheus Telemetry Metrics (/metrics)",
                        "severity": "Medium",
                        "confidence": "Confirmed",
                        "affected_url": candidate_url,
                        "evidence": (
                            f"Telemetry endpoint '/metrics' returned HTTP 200 ({len(body)} bytes) "
                            "exposing internal runtime and application metrics without authentication."
                        ),
                    }
                )
            continue

        if rel_path in ("/api-docs", "/swagger.json"):
            low_body = body.lower()
            if "swagger ui" in low_body or '"openapi"' in low_body or '"swagger"' in low_body:
                exposed_paths_found += 1
                findings.append(
                    {
                        "mitigation_key": "info_exposed_path",
                        "vulnerability_name": f"Exposed API Documentation Endpoint ({rel_path})",
                        "severity": "Low",
                        "confidence": "Confirmed",
                        "affected_url": candidate_url,
                        "evidence": f"API schema/documentation endpoint '{rel_path}' is publicly reachable (HTTP 200).",
                    }
                )
            continue

        if rel_path == "/ftp":
            if "listing directory" in body.lower() or "index of /" in body.lower():
                exposed_paths_found += 1
                findings.append(
                    {
                        "mitigation_key": "directory_listing_indicator",
                        "vulnerability_name": "Directory Listing Enabled (/ftp)",
                        "severity": "Medium",
                        "confidence": "Confirmed",
                        "affected_url": candidate_url,
                        "evidence": "Endpoint '/ftp' returned HTTP 200 with an open directory listing.",
                    }
                )
            continue

        if rel_path == "/rest/admin/application-configuration":
            if "json" in content_type:
                for label, pattern in CONFIG_DISCLOSURE_PATTERNS:
                    match = pattern.search(body)
                    if match:
                        config_found = True
                        exposed_paths_found += 1
                        findings.append(
                            {
                                "mitigation_key": "info_sensitive_pattern",
                                "vulnerability_name": f"Exposed Internal Application Configuration ({label})",
                                "severity": "Medium",
                                "confidence": "Confirmed",
                                "affected_url": candidate_url,
                                "evidence": (
                                    f"Admin configuration endpoint '{rel_path}' returned HTTP 200 containing "
                                    f"'{label}' (redacted snippet: '{_redact_match(match.group(0))}')."
                                ),
                            }
                        )
                        break
            continue

        exposed_paths_found += 1
        findings.append(
            {
                "mitigation_key": "info_exposed_path",
                "vulnerability_name": f"Exposed Diagnostic / Configuration Endpoint ({rel_path})",
                "severity": "Medium",
                "confidence": "Potential Indicator",
                "affected_url": candidate_url,
                "evidence": (
                    f"Safe configuration probe to '{rel_path}' returned HTTP 200 "
                    f"({len(body)} bytes, Content-Type: {content_type or 'unspecified'}) "
                    "distinct from normal error/catch-all responses."
                ),
            }
        )

    # Safe non-destructive File Inclusion error & Open Redirect parameter checks (A01:2021)
    get_candidates = collect_get_input_candidates(pages, "include.php")
    tested_file_params: set[tuple[str, str]] = set()
    tested_redirect_params: set[tuple[str, str]] = set()

    for endpoint_url, param_name, template_params in get_candidates:
        if deadline and time.monotonic() > deadline:
            break
        lower_param = param_name.lower()

        if lower_param in FILE_PARAM_NAMES and (endpoint_url, param_name) not in tested_file_params:
            tested_file_params.add((endpoint_url, param_name))
            probe_params = dict(template_params)
            probe_params[param_name] = "aegis_nonexistent_check.php"
            try:
                resp = client.get(endpoint_url, params=probe_params)
                match = FILE_INCLUSION_ERROR_PATTERN.search(resp.text)
                if match:
                    findings.append(
                        {
                            "mitigation_key": "file_inclusion_indicator",
                            "vulnerability_name": "Potential Local File / Template Inclusion (Dynamic Path Error)",
                            "severity": "High",
                            "confidence": "Confirmed",
                            "affected_url": f"{endpoint_url}?{param_name}=aegis_nonexistent_check.php",
                            "evidence": (
                                f"Parameter '{param_name}' at '{endpoint_url}' passed directly into file/template "
                                f"loading and disclosed error '{match.group(0)[:120]}'."
                            ),
                        }
                    )
            except Exception:
                pass

        if lower_param in REDIRECT_PARAM_NAMES and (endpoint_url, param_name) not in tested_redirect_params:
            tested_redirect_params.add((endpoint_url, param_name))
            probe_params = dict(template_params)
            probe_target = "https://aegis-redirect-check.invalid/"
            probe_params[param_name] = probe_target
            try:
                loc = client.probe_redirect_location(endpoint_url, params=probe_params)
                if loc and (loc.startswith(probe_target) or loc.startswith("//aegis-redirect-check.invalid")):
                    findings.append(
                        {
                            "mitigation_key": "open_redirect_indicator",
                            "vulnerability_name": "Unvalidated Open Redirect Indicator",
                            "severity": "Medium",
                            "confidence": "Confirmed",
                            "affected_url": f"{endpoint_url}?{param_name}={probe_target}",
                            "evidence": (
                                f"Parameter '{param_name}' at '{endpoint_url}' caused HTTP 3xx redirect "
                                f"Location '{loc[:120]}' to an arbitrary external destination."
                            ),
                        }
                    )
            except Exception:
                pass

    # Passive SSRF surface detection on URL-fetching parameter names (A10:2021)
    ssrf_surface_seen: set[tuple[str, str]] = set()
    for page in pages:
        for form in page.forms:
            for inp in form.inputs:
                pname = inp["name"].strip().lower()
                if pname in SSRF_PARAM_NAMES and (form.action_url, pname) not in ssrf_surface_seen:
                    ssrf_surface_seen.add((form.action_url, pname))
                    findings.append(
                        {
                            "mitigation_key": "ssrf_surface_indicator",
                            "vulnerability_name": f"Potential SSRF Attack Surface Parameter ({inp['name']})",
                            "severity": "Medium",
                            "confidence": "Potential Indicator",
                            "affected_url": form.page_url,
                            "evidence": (
                                f"Form targeting '{form.action_url}' accepts URL/callback parameter '{inp['name']}'; "
                                "verify server-side domain allowlisting and private/metadata IP blocking."
                            ),
                        }
                    )

    if not traceback_found:
        passed_checks.append(
            {
                "name": "Debug Traceback Suppression",
                "detail": "No stack traces or framework debugger pages detected.",
                "url": base_url,
            }
        )
    if not config_found and not critical_secret_found and exposed_paths_found == 0:
        passed_checks.append(
            {
                "name": "Configuration & Diagnostic Exposure Check",
                "detail": "No exposed debug/config patterns, .env/.git leaks, or diagnostic endpoints observed.",
                "url": base_url,
            }
        )

    return findings, passed_checks
