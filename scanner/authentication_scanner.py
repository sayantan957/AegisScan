"""Broken Authentication, Session Management & Design Hardening module (OWASP A04/A07)."""

from __future__ import annotations

from urllib.parse import urlparse

from scanner.crawler import CrawledPage


SESSION_COOKIE_HINTS = ("sess", "sid", "token", "auth", "session", "phpsessid", "jsessionid")


def _parse_set_cookie_line(raw_header: str) -> dict:
    """Parse a raw Set-Cookie header string into cookie name, value, and security flags."""
    parts = [segment.strip() for segment in raw_header.split(";") if segment.strip()]
    name_val = parts[0] if parts else "unknown="
    if "=" in name_val:
        cookie_name, cookie_value = name_val.split("=", 1)
    else:
        cookie_name, cookie_value = name_val, ""
    cookie_name = cookie_name.strip()
    cookie_value = cookie_value.strip()

    flags_lower = {p.lower() for p in parts[1:]}
    samesite_val = None
    for part in parts[1:]:
        if part.lower().startswith("samesite="):
            samesite_val = part.split("=", 1)[1].strip()

    return {
        "name": cookie_name,
        "value": cookie_value,
        "httponly": "httponly" in flags_lower,
        "secure": "secure" in flags_lower,
        "samesite": samesite_val,
        "raw": raw_header,
    }


def _get_header_ci(headers: dict[str, str], target_name: str) -> str | None:
    target_lower = target_name.lower()
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return None


def scan_authentication_and_sessions(pages: list[CrawledPage]) -> tuple[list[dict], list[dict]]:
    """Inspect session cookie security attributes, session ID strength, and auth transport/design."""
    findings: list[dict] = []
    passed_checks: list[dict] = []
    seen_cookies: set[str] = set()
    insecure_auth_reported = False
    auth_hardening_reported = False

    for page in pages:
        scheme = urlparse(page.url).scheme.lower()

        for raw_cookie in page.set_cookie_headers:
            parsed_cookie = _parse_set_cookie_line(raw_cookie)
            c_name = parsed_cookie["name"]
            c_val = parsed_cookie["value"]
            if c_name in seen_cookies:
                continue
            seen_cookies.add(c_name)

            if not parsed_cookie["httponly"]:
                findings.append(
                    {
                        "mitigation_key": "cookie_missing_httponly",
                        "vulnerability_name": f"Cookie '{c_name}' Missing HttpOnly Flag",
                        "severity": "Medium",
                        "confidence": "Confirmed",
                        "affected_url": page.url,
                        "evidence": f"Set-Cookie header for '{c_name}' lacks the 'HttpOnly' attribute.",
                    }
                )
            else:
                passed_checks.append(
                    {
                        "name": f"Cookie HttpOnly Flag ({c_name})",
                        "detail": "Cookie is protected from client-side JavaScript access via HttpOnly.",
                        "url": page.url,
                    }
                )

            if not parsed_cookie["samesite"]:
                findings.append(
                    {
                        "mitigation_key": "cookie_missing_samesite",
                        "vulnerability_name": f"Cookie '{c_name}' Missing SameSite Attribute",
                        "severity": "Medium",
                        "confidence": "Confirmed",
                        "affected_url": page.url,
                        "evidence": f"Set-Cookie header for '{c_name}' does not specify a SameSite policy.",
                    }
                )
            else:
                passed_checks.append(
                    {
                        "name": f"Cookie SameSite Policy ({c_name})",
                        "detail": f"Configured as SameSite={parsed_cookie['samesite']}.",
                        "url": page.url,
                    }
                )

            if not parsed_cookie["secure"]:
                findings.append(
                    {
                        "mitigation_key": "cookie_missing_secure",
                        "vulnerability_name": f"Cookie '{c_name}' Missing Secure Attribute",
                        "severity": "Low" if scheme == "https" else "Informational",
                        "confidence": "Informational" if scheme == "http" else "Potential Indicator",
                        "affected_url": page.url,
                        "evidence": (
                            f"Set-Cookie header for '{c_name}' lacks the 'Secure' flag "
                            f"(target scheme: {scheme}://)."
                        ),
                    }
                )
            else:
                passed_checks.append(
                    {
                        "name": f"Cookie Secure Flag ({c_name})",
                        "detail": "Cookie includes the Secure attribute for TLS-only transport.",
                        "url": page.url,
                    }
                )

            # Check session token entropy / predictability (A07:2021)
            if any(hint in c_name.lower() for hint in SESSION_COOKIE_HINTS):
                if c_val and (len(c_val) < 12 or c_val.isdigit()):
                    findings.append(
                        {
                            "mitigation_key": "weak_session_id",
                            "vulnerability_name": f"Weak or Predictable Session Cookie Value ({c_name})",
                            "severity": "Medium",
                            "confidence": "Potential Indicator",
                            "affected_url": page.url,
                            "evidence": (
                                f"Session cookie '{c_name}' uses a short or purely numeric identifier "
                                f"(length: {len(c_val)} chars), increasing session prediction risk."
                            ),
                        }
                    )

        # Check password forms for cleartext HTTP transport and A04 auth design hygiene
        for form in page.forms:
            has_password = any(inp["type"] == "password" for inp in form.inputs)
            if not has_password:
                continue

            action_scheme = urlparse(form.action_url).scheme.lower()
            if not insecure_auth_reported and (scheme == "http" or action_scheme == "http"):
                insecure_auth_reported = True
                findings.append(
                    {
                        "mitigation_key": "auth_insecure_transport",
                        "vulnerability_name": "Password Form Served Over Unencrypted HTTP",
                        "severity": "Medium",
                        "confidence": "Potential Indicator",
                        "affected_url": page.url,
                        "evidence": (
                            f"Authentication form targeting '{form.action_url}' contains a password input "
                            f"using cleartext 'http://' transport (page scheme: {scheme}://)."
                        ),
                    }
                )

            if not auth_hardening_reported:
                cache_ctrl = (_get_header_ci(page.headers, "Cache-Control") or "").lower()
                has_rate_hdr = any(
                    _get_header_ci(page.headers, h)
                    for h in ("X-RateLimit-Limit", "RateLimit-Limit", "Retry-After")
                )
                if "no-store" not in cache_ctrl and not has_rate_hdr:
                    auth_hardening_reported = True
                    findings.append(
                        {
                            "mitigation_key": "auth_missing_rate_limit_hint",
                            "vulnerability_name": "Authentication Form Lacks Anti-Automation / No-Store Headers",
                            "severity": "Informational",
                            "confidence": "Informational",
                            "affected_url": page.url,
                            "evidence": (
                                f"Login/password page '{page.url}' omits 'Cache-Control: no-store' and explicit rate-limit headers; "
                                "verify server-side login throttling and account lockout protections."
                            ),
                        }
                    )

    return findings, passed_checks
