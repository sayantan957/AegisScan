"""Safe Reflected Cross-Site Scripting (XSS) and SSTI indicator detection module (OWASP A03:2021)."""

from __future__ import annotations

import time
import uuid
from urllib.parse import urlencode, urlparse, urlunparse

from scanner.crawler import CrawledPage, collect_get_input_candidates
from scanner.target_validator import SafeHttpClient


def _build_url_with_params(base_url: str, params: dict[str, str]) -> str:
    parsed = urlparse(base_url)
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, "", urlencode(params), "")
    )


def _has_unencoded_reflection(body: str, token: str, safe_marker: str) -> bool:
    """Return True if the probe marker or raw HTML delimiter characters reflect unencoded."""
    if safe_marker in body:
        return True
    prefix = f"AEGIS_PROBE_{token}_"
    if prefix not in body:
        return False
    return any(
        f"{prefix}{delim}" in body
        for delim in ("<", ">", '"', "'")
    )


def scan_xss(
    client: SafeHttpClient,
    pages: list[CrawledPage],
    deadline: float | None = None,
) -> tuple[list[dict], list[dict]]:
    """Test URL query parameters and GET forms using safe, non-executable reflection and template markers.

    Never sends executable JavaScript or <script> tags; verifies only whether HTML delimiter
    characters (<, >, \") are reflected unencoded or benign math template syntax evaluates server-side.
    """
    findings: list[dict] = []
    passed_checks: list[dict] = []
    tested_targets: set[tuple[str, str]] = set()

    candidate_inputs = collect_get_input_candidates(pages, "sample")

    for endpoint_url, param_name, template_params in candidate_inputs:
        if deadline and time.monotonic() > deadline:
            break

        key = (endpoint_url, param_name)
        if key in tested_targets:
            continue
        tested_targets.add(key)

        token = uuid.uuid4().hex[:8]
        # Safe, strictly non-executable marker with HTML delimiter characters
        safe_marker = f"AEGIS_PROBE_{token}_<\"'>"

        probe_params = dict(template_params)
        probe_params[param_name] = safe_marker
        try:
            resp = client.get(endpoint_url, params=probe_params)
        except Exception:
            continue

        content_type = resp.headers.get("Content-Type", "").lower()
        if "html" not in content_type and content_type:
            continue

        body = resp.text
        if _has_unencoded_reflection(body, token, safe_marker):
            is_verbatim = safe_marker in body
            findings.append(
                {
                    "mitigation_key": "xss_reflected_indicator",
                    "vulnerability_name": "Potential Reflected Cross-Site Scripting (Unencoded Reflection)",
                    "severity": "High",
                    "confidence": "Confirmed" if is_verbatim else "Potential Indicator",
                    "affected_url": _build_url_with_params(endpoint_url, {param_name: safe_marker}),
                    "evidence": (
                        f"Safe non-executable marker '{safe_marker}' submitted in parameter '{param_name}' "
                        f"was reflected with unencoded HTML delimiter characters in the HTTP {resp.status_code} response."
                    ),
                }
            )
        else:
            escaped_present = f"AEGIS_PROBE_{token}_&lt;" in body
            detail = (
                "Input marker was properly HTML-encoded (&lt; / &gt;) in the response."
                if escaped_present
                else "Input delimiter characters were not reflected unencoded in HTML output."
            )
            passed_checks.append(
                {
                    "name": f"Reflected XSS Output Encoding ({param_name})",
                    "detail": detail,
                    "url": endpoint_url,
                }
            )

        # Safe non-destructive Server-Side Template Injection (SSTI) arithmetic marker
        if not (deadline and time.monotonic() > deadline):
            ssti_marker = f"AEGIS_TPL_{token}_{{{{7*7}}}}"
            ssti_expected = f"AEGIS_TPL_{token}_49"
            ssti_params = dict(template_params)
            ssti_params[param_name] = ssti_marker
            try:
                ssti_resp = client.get(endpoint_url, params=ssti_params)
                if ssti_expected in ssti_resp.text and ssti_marker not in ssti_resp.text:
                    findings.append(
                        {
                            "mitigation_key": "ssti_indicator",
                            "vulnerability_name": "Confirmed Server-Side Template Injection (SSTI)",
                            "severity": "Critical",
                            "confidence": "Confirmed",
                            "affected_url": _build_url_with_params(endpoint_url, {param_name: ssti_marker}),
                            "evidence": (
                                f"Safe template expression '{ssti_marker}' in parameter '{param_name}' "
                                f"evaluated server-side to '{ssti_expected}' in the HTTP {ssti_resp.status_code} response."
                            ),
                        }
                    )
            except Exception:
                pass

    return findings, passed_checks
