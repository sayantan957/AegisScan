"""Safe SQL Injection (SQLi) indicator detection module (OWASP A03:2021)."""

from __future__ import annotations

import re
import time
from difflib import SequenceMatcher
from urllib.parse import urlencode, urlparse, urlunparse

from scanner.crawler import CrawledPage, collect_get_input_candidates
from scanner.target_validator import SafeHttpClient


# Non-destructive input variation to test query quoting / error handling
SAFE_BASELINE_VALUE = "aegis_test_1"
SAFE_SYNTAX_PROBES = ("'", "aegis'test", '"', "')", "aegis'))")
NUMERIC_PARAM_HINTS = {"id", "uid", "user_id", "item", "pid", "cat", "page_id", "product_id", "order_id"}

SQL_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQLite Error", re.compile(r"SQLITE_ERROR|sqlite3?\.(?:OperationalError|DatabaseError)|near (?:\"|&quot;).*?(?:\"|&quot;): syntax error|unrecognized token", re.IGNORECASE)),
    ("MySQL / MariaDB Error", re.compile(r"you have an error in your sql syntax|mysql_fetch|mysqli_|mysqli_sql_exception|Warning:\s*mysql|MariaDB server version|Unknown column '.*?' in|SQLSTATE\[42000\]", re.IGNORECASE)),
    ("PostgreSQL Error", re.compile(r"PG::SyntaxError|PSQLException|Warning:\s*pg_|unterminated quoted string at or near", re.IGNORECASE)),
    ("SQL Server Error", re.compile(r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver", re.IGNORECASE)),
    ("Oracle Error", re.compile(r"ORA-\d{5}:|quoted string not properly terminated", re.IGNORECASE)),
    ("PDO / JDBC SQL Error", re.compile(r"PDOException|SQLSTATE\[[0-9A-Z]{5}\]|java\.sql\.SQLException|org\.hibernate\.exception", re.IGNORECASE)),
    ("Generic SQL Error", re.compile(r"syntax error in SQL statement|SQL command not properly ended|Dynamic SQL Error", re.IGNORECASE)),
)


def _find_sql_error(text: str) -> str | None:
    """Return matching SQL error signature name if present in response text."""
    for label, pattern in SQL_ERROR_PATTERNS:
        match = pattern.search(text)
        if match:
            return f"{label}: '{match.group(0)[:120]}'"
    return None


def _build_url_with_params(base_url: str, params: dict[str, str]) -> str:
    """Rebuild URL with updated query parameters."""
    parsed = urlparse(base_url)
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, "", urlencode(params), "")
    )


def _strip_probe(text: str, probe: str) -> str:
    return text.replace(probe, "")[:5000]


def scan_sqli(
    client: SafeHttpClient,
    pages: list[CrawledPage],
    deadline: float | None = None,
) -> tuple[list[dict], list[dict]]:
    """Inspect query parameters and GET forms for SQL error and boolean differential indicators.

    Returns (findings, passed_checks). Never runs destructive or data-exfiltrating queries.
    """
    findings: list[dict] = []
    passed_checks: list[dict] = []
    tested_targets: set[tuple[str, str]] = set()

    candidate_inputs = collect_get_input_candidates(pages, SAFE_BASELINE_VALUE)

    for endpoint_url, param_name, template_params in candidate_inputs:
        if deadline and time.monotonic() > deadline:
            break

        key = (endpoint_url, param_name)
        if key in tested_targets:
            continue
        tested_targets.add(key)

        existing_val = template_params.get(param_name, "")
        if existing_val and existing_val != SAFE_BASELINE_VALUE:
            probe_base = existing_val
        elif param_name.lower() in NUMERIC_PARAM_HINTS:
            probe_base = "1"
        else:
            probe_base = SAFE_BASELINE_VALUE

        baseline_params = dict(template_params)
        baseline_params[param_name] = probe_base
        try:
            base_resp = client.get(endpoint_url, params=baseline_params)
        except Exception:
            continue

        base_error = _find_sql_error(base_resp.text)
        found_issue = False

        for probe in SAFE_SYNTAX_PROBES:
            if deadline and time.monotonic() > deadline:
                break

            probe_params = dict(template_params)
            probe_params[param_name] = probe
            try:
                probe_resp = client.get(endpoint_url, params=probe_params)
            except Exception:
                continue

            probe_error = _find_sql_error(probe_resp.text)
            if probe_error and not base_error:
                findings.append(
                    {
                        "mitigation_key": "sqli_error_indicator",
                        "vulnerability_name": "Confirmed SQL Injection (Database Error Disclosure)",
                        "severity": "Critical",
                        "confidence": "Confirmed",
                        "affected_url": _build_url_with_params(endpoint_url, {param_name: probe}),
                        "evidence": (
                            f"Parameter '{param_name}' at '{endpoint_url}' returned HTTP {probe_resp.status_code} "
                            f"with database error indicator ({probe_error}) when tested with safe syntax probe [{probe}], "
                            f"whereas baseline input [{probe_base}] returned HTTP {base_resp.status_code} with no SQL error."
                        ),
                    }
                )
                found_issue = True
                break

            if probe_resp.status_code >= 500 and base_resp.status_code < 500:
                findings.append(
                    {
                        "mitigation_key": "sqli_error_indicator",
                        "vulnerability_name": "Potential SQL Injection (Unhandled Server Error on Quote Probe)",
                        "severity": "High",
                        "confidence": "Potential Indicator",
                        "affected_url": _build_url_with_params(endpoint_url, {param_name: probe}),
                        "evidence": (
                            f"Parameter '{param_name}' at '{endpoint_url}' triggered HTTP {probe_resp.status_code} "
                            f"on safe syntax probe [{probe}] compared to HTTP {base_resp.status_code} for baseline input."
                        ),
                    }
                )
                found_issue = True
                break

        # Non-destructive boolean differential check when error messages are suppressed
        if not found_issue and base_resp.status_code == 200 and not (deadline and time.monotonic() > deadline):
            missing_val = "aegis_missing_99999"
            true_probe = f"{probe_base}' AND '1'='1"
            false_probe = f"{probe_base}' AND '1'='2"
            try:
                missing_params = dict(template_params)
                missing_params[param_name] = missing_val
                missing_resp = client.get(endpoint_url, params=missing_params)

                base_clean = _strip_probe(base_resp.text, probe_base)
                missing_clean = _strip_probe(missing_resp.text, missing_val)
                if SequenceMatcher(None, base_clean, missing_clean).quick_ratio() < 0.94:
                    true_params = dict(template_params)
                    true_params[param_name] = true_probe
                    false_params = dict(template_params)
                    false_params[param_name] = false_probe
                    true_resp = client.get(endpoint_url, params=true_params)
                    false_resp = client.get(endpoint_url, params=false_params)

                    true_clean = _strip_probe(true_resp.text, true_probe)
                    false_clean = _strip_probe(false_resp.text, false_probe)
                    matches_base = SequenceMatcher(None, base_clean, true_clean).quick_ratio() >= 0.90
                    differs_from_false = SequenceMatcher(None, true_clean, false_clean).quick_ratio() <= 0.88
                    if true_resp.status_code == 200 and matches_base and differs_from_false:
                        findings.append(
                            {
                                "mitigation_key": "sqli_blind_indicator",
                                "vulnerability_name": "Potential Boolean-Based SQL Injection (Response Differential)",
                                "severity": "Critical",
                                "confidence": "Potential Indicator",
                                "affected_url": _build_url_with_params(endpoint_url, {param_name: true_probe}),
                                "evidence": (
                                    f"Parameter '{param_name}' at '{endpoint_url}' returned baseline-equivalent content "
                                    f"for true-condition probe [{true_probe}] but diverged substantially for "
                                    f"false-condition probe [{false_probe}], indicating unparameterized SQL evaluation."
                                ),
                            }
                        )
                        found_issue = True
            except Exception:
                pass

        if not found_issue:
            passed_checks.append(
                {
                    "name": f"SQL Input Handling ({param_name})",
                    "detail": "Safe syntax and boolean probes handled without database error disclosure or query anomaly.",
                    "url": endpoint_url,
                }
            )

    return findings, passed_checks
