"""Security Misconfiguration, Outdated Components, SRI & HTTP Headers module (OWASP A01/A05/A06/A08)."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from scanner.crawler import CrawledPage


SECURITY_HEADERS: tuple[tuple[str, str, str, str], ...] = (
    ("Content-Security-Policy", "header_missing_csp", "Missing Content-Security-Policy (CSP) Header", "Medium"),
    ("X-Content-Type-Options", "header_missing_xcto", "Missing X-Content-Type-Options Header", "Low"),
    ("X-Frame-Options", "header_missing_xfo", "Missing X-Frame-Options Header", "Low"),
    ("Strict-Transport-Security", "header_missing_hsts", "Missing Strict-Transport-Security (HSTS) Header", "Low"),
    ("Referrer-Policy", "header_missing_referrer", "Missing Referrer-Policy Header", "Informational"),
    ("Permissions-Policy", "header_missing_permissions", "Missing Permissions-Policy Header", "Informational"),
)

VERSION_PATTERN = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")
DIR_LISTING_PATTERN = re.compile(
    r"<title>\s*(?:Index of|listing directory)\s+/|<h1[^>]*>\s*Index of\s+/|Directory listing for\s+/",
    re.IGNORECASE,
)

OUTDATED_COMPONENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Legacy / EOL PHP Version", re.compile(r"\bPHP/([4567]\.\d+(?:\.\d+)?|8\.0(?:\.\d+)?)\b", re.IGNORECASE)),
    ("Legacy Apache HTTP Server", re.compile(r"\bApache/(1\.\d+|2\.[02]\.\d+|2\.4\.[0-4]\d?)\b", re.IGNORECASE)),
    ("Legacy Nginx Version", re.compile(r"\bnginx/(0\.\d+|1\.(?:[0-9]|1\d)\.\d+)\b", re.IGNORECASE)),
    ("Legacy jQuery Library", re.compile(r"jquery[-./](1\.\d+(?:\.\d+)?|2\.\d+(?:\.\d+)?|3\.[0-4]\.\d+)", re.IGNORECASE)),
    ("Legacy WordPress Generator", re.compile(r"WordPress\s+([1-5]\.\d+(?:\.\d+)?)", re.IGNORECASE)),
)


def _get_header_ci(headers: dict[str, str], target_name: str) -> str | None:
    """Case-insensitive header lookup."""
    target_lower = target_name.lower()
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return None


def scan_headers(pages: list[CrawledPage]) -> tuple[list[dict], list[dict]]:
    """Inspect crawled pages for missing headers, CORS, outdated components, SRI, and directory listings."""
    findings: list[dict] = []
    passed_checks: list[dict] = []

    if not pages:
        return findings, passed_checks

    primary_page = pages[0]
    parsed_primary = urlparse(primary_page.url)
    scheme = parsed_primary.scheme.lower()
    csp_val = _get_header_ci(primary_page.headers, "Content-Security-Policy") or ""

    for header_name, mitigation_key, title, severity in SECURITY_HEADERS:
        header_val = _get_header_ci(primary_page.headers, header_name)

        # X-Frame-Options can also be satisfied by CSP frame-ancestors
        if header_name == "X-Frame-Options" and not header_val and "frame-ancestors" in csp_val.lower():
            passed_checks.append(
                {
                    "name": "Clickjacking Defense (CSP frame-ancestors)",
                    "detail": "Protected via Content-Security-Policy frame-ancestors directive.",
                    "url": primary_page.url,
                }
            )
            continue

        if not header_val:
            effective_sev = severity
            confidence = "Informational" if severity == "Informational" else "Potential Indicator"
            extra_note = ""
            if header_name == "Strict-Transport-Security" and scheme == "http":
                effective_sev = "Informational"
                extra_note = " Note: HSTS is enforced by browsers only over HTTPS deployments."

            findings.append(
                {
                    "mitigation_key": mitigation_key,
                    "vulnerability_name": title,
                    "severity": effective_sev,
                    "confidence": confidence,
                    "affected_url": primary_page.url,
                    "evidence": (
                        f"HTTP {primary_page.status_code} response from '{primary_page.url}' "
                        f"did not include the '{header_name}' response header.{extra_note}"
                    ),
                }
            )
        elif header_name == "X-Content-Type-Options" and "nosniff" not in header_val.lower():
            findings.append(
                {
                    "mitigation_key": mitigation_key,
                    "vulnerability_name": "Weak X-Content-Type-Options Header Value",
                    "severity": "Low",
                    "confidence": "Potential Indicator",
                    "affected_url": primary_page.url,
                    "evidence": f"Header 'X-Content-Type-Options' is set to '{header_val}' instead of 'nosniff'.",
                }
            )
        else:
            passed_checks.append(
                {
                    "name": f"Security Header: {header_name}",
                    "detail": f"Configured ({header_val[:80]})",
                    "url": primary_page.url,
                }
            )

    # Server & framework technology disclosure check (A05)
    banner_reported = False
    server_val = _get_header_ci(primary_page.headers, "Server")
    if server_val and VERSION_PATTERN.search(server_val):
        banner_reported = True
        findings.append(
            {
                "mitigation_key": "server_version_disclosure",
                "vulnerability_name": "Software Version Disclosure in 'Server' Header",
                "severity": "Low",
                "confidence": "Potential Indicator",
                "affected_url": primary_page.url,
                "evidence": f"Response header 'Server: {server_val}' discloses software version details.",
            }
        )
    for tech_header in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        val = _get_header_ci(primary_page.headers, tech_header)
        if val:
            banner_reported = True
            findings.append(
                {
                    "mitigation_key": "server_version_disclosure",
                    "vulnerability_name": f"Technology Disclosure in '{tech_header}' Header",
                    "severity": "Low",
                    "confidence": "Potential Indicator",
                    "affected_url": primary_page.url,
                    "evidence": f"Response header '{tech_header}: {val}' reveals underlying runtime/framework details.",
                }
            )
    if not banner_reported:
        passed_checks.append(
            {
                "name": "Server Banner Minimization",
                "detail": "No explicit software version numbers or X-Powered-By headers detected.",
                "url": primary_page.url,
            }
        )

    # Outdated / legacy component detection across headers & HTML artifacts (A06:2021)
    component_sources: list[str] = []
    for header_name in ("Server", "X-Powered-By", "X-Generator"):
        h_val = _get_header_ci(primary_page.headers, header_name)
        if h_val:
            component_sources.append(f"{header_name}: {h_val}")

    external_scripts_without_sri: list[str] = []
    seen_external_scripts: set[str] = set()

    for page in pages[:5]:
        if not page.html:
            continue
        soup = BeautifulSoup(page.html, "html.parser")
        for meta in soup.find_all("meta", attrs={"name": re.compile(r"^generator$", re.IGNORECASE)}):
            content = meta.get("content")
            if content:
                component_sources.append(f"generator: {content}")
        for script_tag in soup.find_all("script", src=True):
            src = str(script_tag["src"]).strip()
            component_sources.append(src)
            if page is primary_page and src.startswith(("http://", "https://")):
                src_netloc = urlparse(src).netloc.lower()
                if src_netloc and src_netloc != parsed_primary.netloc.lower() and not script_tag.get("integrity"):
                    if src not in seen_external_scripts:
                        seen_external_scripts.add(src)
                        external_scripts_without_sri.append(src)

    outdated_found = False
    combined_components = "\n".join(component_sources)
    for label, pattern in OUTDATED_COMPONENT_PATTERNS:
        match = pattern.search(combined_components)
        if match:
            outdated_found = True
            findings.append(
                {
                    "mitigation_key": "outdated_component_indicator",
                    "vulnerability_name": f"Outdated / Legacy Component Indicator ({label})",
                    "severity": "Medium",
                    "confidence": "Potential Indicator",
                    "affected_url": primary_page.url,
                    "evidence": f"Detected legacy software version signature '{match.group(0)}' in server headers or HTML assets.",
                }
            )
            break
    if not outdated_found:
        passed_checks.append(
            {
                "name": "Component Version Hygiene",
                "detail": "No known end-of-life runtime or legacy client library signatures observed.",
                "url": primary_page.url,
            }
        )

    # Subresource Integrity check on third-party external scripts (A08:2021)
    if external_scripts_without_sri:
        findings.append(
            {
                "mitigation_key": "missing_sri_integrity",
                "vulnerability_name": "External JavaScript Loaded Without Subresource Integrity (SRI)",
                "severity": "Low",
                "confidence": "Confirmed",
                "affected_url": primary_page.url,
                "evidence": (
                    f"Page '{primary_page.url}' loads {len(external_scripts_without_sri)} third-party script(s) "
                    f"without an 'integrity' attribute (e.g., {external_scripts_without_sri[0][:120]})."
                ),
            }
        )
    else:
        passed_checks.append(
            {
                "name": "Subresource Integrity (A08)",
                "detail": "No unverified third-party <script> tags missing SRI integrity attributes.",
                "url": primary_page.url,
            }
        )

    # Permissive CORS policy checks across crawled pages (A01/A05)
    cors_flagged = False
    for page in pages:
        acao = _get_header_ci(page.headers, "Access-Control-Allow-Origin")
        acac = _get_header_ci(page.headers, "Access-Control-Allow-Credentials")
        if acao and acao.strip() == "*":
            cors_flagged = True
            with_creds = bool(acac and acac.strip().lower() == "true")
            findings.append(
                {
                    "mitigation_key": "cors_misconfiguration",
                    "vulnerability_name": (
                        "Permissive CORS Policy (Wildcard Origin with Credentials)"
                        if with_creds
                        else "Permissive CORS Policy (Wildcard Access-Control-Allow-Origin: *)"
                    ),
                    "severity": "Medium" if with_creds else "Low",
                    "confidence": "Confirmed",
                    "affected_url": page.url,
                    "evidence": (
                        f"Response from '{page.url}' sets 'Access-Control-Allow-Origin: *'"
                        + (" alongside 'Access-Control-Allow-Credentials: true'." if with_creds else ".")
                    ),
                }
            )
            break
    if not cors_flagged:
        passed_checks.append(
            {
                "name": "CORS Policy Hygiene",
                "detail": "No wildcard Access-Control-Allow-Origin (*) response header observed.",
                "url": primary_page.url,
            }
        )

    # Directory listing check across all crawled pages (A01/A05)
    dir_found = False
    for page in pages:
        if page.html and DIR_LISTING_PATTERN.search(page.html):
            dir_found = True
            findings.append(
                {
                    "mitigation_key": "directory_listing_indicator",
                    "vulnerability_name": "Directory Listing Enabled Indicator",
                    "severity": "Medium",
                    "confidence": "Potential Indicator",
                    "affected_url": page.url,
                    "evidence": f"Page '{page.url}' returned directory index markup matching 'Index of /'.",
                }
            )
    if not dir_found:
        passed_checks.append(
            {
                "name": "Directory Indexing Disabled",
                "detail": "No open directory index listings observed across crawled routes.",
                "url": primary_page.url,
            }
        )

    return findings, passed_checks
