"""Cross-Site Request Forgery (CSRF) passive inspection module (OWASP A01:2021 & A04:2021)."""

from __future__ import annotations

from scanner.crawler import CrawledPage


CSRF_FIELD_NAMES = {
    "csrf_token",
    "_csrf_token",
    "csrftoken",
    "_token",
    "csrf",
    "_csrf",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "__requestverificationtoken",
    "xsrf_token",
    "_xsrf",
    "xsrf",
    "anti_csrf_token",
    "__csrf_magic",
    "_wpnonce",
    "csrf-token",
    "x-csrf-token",
    "form_token",
    "request_token",
    "user_token",
}

SENSITIVE_GET_FIELD_HINTS = (
    "password_new",
    "new_password",
    "password_conf",
    "confirm_password",
    "change_password",
)


def _is_csrf_field(inp: dict[str, str]) -> bool:
    """Return True if a hidden form field appears to carry an anti-CSRF token."""
    if inp["type"] != "hidden":
        return False
    lower_name = inp["name"].strip().lower()
    if lower_name in CSRF_FIELD_NAMES:
        return True
    return "csrf" in lower_name or "xsrf" in lower_name


def scan_csrf(pages: list[CrawledPage]) -> tuple[list[dict], list[dict]]:
    """Inspect HTML forms for missing anti-CSRF tokens without submitting state changes."""
    findings: list[dict] = []
    passed_checks: list[dict] = []
    seen_forms: set[tuple[str, str]] = set()

    for page in pages:
        for form in page.forms:
            form_key = (form.action_url, form.method)
            if form_key in seen_forms:
                continue

            csrf_inputs = [inp for inp in form.inputs if _is_csrf_field(inp)]

            if form.method == "GET":
                has_sensitive_pw_change = any(
                    inp["type"] == "password"
                    or inp["name"].strip().lower() in SENSITIVE_GET_FIELD_HINTS
                    for inp in form.inputs
                )
                if has_sensitive_pw_change and not csrf_inputs:
                    seen_forms.add(form_key)
                    input_names = ", ".join(inp["name"] for inp in form.inputs) or "none"
                    findings.append(
                        {
                            "mitigation_key": "csrf_get_password_change",
                            "vulnerability_name": "State-Changing Password Form Using HTTP GET Without CSRF Token",
                            "severity": "High",
                            "confidence": "Confirmed",
                            "affected_url": form.page_url,
                            "evidence": (
                                f"Form targeting '{form.action_url}' uses HTTP GET with sensitive fields "
                                f"[{input_names}] and no hidden anti-CSRF token, exposing credentials in URLs and enabling GET-based CSRF."
                            ),
                        }
                    )
                continue

            if form.method not in ("POST", "PUT", "DELETE", "PATCH"):
                continue

            seen_forms.add(form_key)

            if not csrf_inputs:
                input_names = ", ".join(inp["name"] for inp in form.inputs) or "none"
                findings.append(
                    {
                        "mitigation_key": "csrf_missing_token",
                        "vulnerability_name": "Missing Anti-CSRF Token in State-Changing Form",
                        "severity": "Medium",
                        "confidence": "Confirmed",
                        "affected_url": form.page_url,
                        "evidence": (
                            f"HTML form targeting '{form.action_url}' uses HTTP {form.method} with fields "
                            f"[{input_names}], but no hidden anti-CSRF token field was present."
                        ),
                    }
                )
            else:
                token_field = csrf_inputs[0]
                if not token_field["value"] or len(token_field["value"]) < 8:
                    findings.append(
                        {
                            "mitigation_key": "csrf_missing_token",
                            "vulnerability_name": "Weak or Empty Anti-CSRF Token Value",
                            "severity": "Medium",
                            "confidence": "Potential Indicator",
                            "affected_url": form.page_url,
                            "evidence": (
                                f"Form targeting '{form.action_url}' contains CSRF field '{token_field['name']}' "
                                "with an empty or unexpectedly short token value."
                            ),
                        }
                    )
                else:
                    passed_checks.append(
                        {
                            "name": f"Anti-CSRF Token Protection ({form.action_url})",
                            "detail": f"Hidden CSRF token field '{token_field['name']}' present on {form.method} form.",
                            "url": form.page_url,
                        }
                    )

    return findings, passed_checks
