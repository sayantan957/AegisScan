"""Core orchestration engine for automated vulnerability scanning."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urljoin

from bs4 import BeautifulSoup
from flask import current_app

from database import db
from database.models import Scan, Vulnerability
from mitigation.recommendations import get_mitigation_guidance
from scanner.authentication_scanner import scan_authentication_and_sessions
from scanner.crawler import crawl_target, extract_forms_from_soup
from scanner.csrf_scanner import scan_csrf
from scanner.header_scanner import scan_headers
from scanner.information_disclosure_scanner import scan_information_disclosure
from scanner.sqli_scanner import scan_sqli
from scanner.target_validator import SafeHttpClient, TargetValidationError, validate_target_url
from scanner.xss_scanner import scan_xss


DEFAULT_MODULES = ("sqli", "xss", "csrf", "headers", "auth", "info")


def _update_scan_progress(scan: Scan, percent: int, stage: str) -> None:
    """Persist intermediate scan progress cleanly."""
    scan.progress_percent = percent
    scan.current_stage = stage
    db.session.commit()


def _perform_single_login(
    client: SafeHttpClient,
    login_url: str,
    username: str,
    password: str,
) -> None:
    """Perform a single non-brute-force authenticated login using user-supplied credentials."""
    resp = client.get(login_url, promote_canonical_origin=True)
    effective_login_url = resp.url or login_url
    soup = BeautifulSoup(resp.text or "", "html.parser")
    forms = extract_forms_from_soup(soup, effective_login_url)

    target_form = None
    for f in forms:
        if any(inp["type"] == "password" for inp in f.inputs):
            target_form = f
            break
    if target_form is None and forms:
        target_form = forms[0]
    if target_form is None:
        return

    payload: dict[str, str] = {}
    username_filled = False
    for inp in target_form.inputs:
        itype = inp["type"]
        iname = inp["name"]
        if not iname:
            continue
        if itype == "password":
            payload[iname] = password
        elif itype == "hidden":
            payload[iname] = inp["value"]
        elif itype == "submit":
            payload[iname] = inp["value"] or "Login"
        elif itype in ("text", "email") and not username_filled:
            payload[iname] = username
            username_filled = True
        elif inp["value"]:
            payload[iname] = inp["value"]

    action_url = urljoin(effective_login_url, target_form.action_url)
    client.post(action_url, data=payload)


def run_scan_sync(
    scan_id: int,
    selected_modules: tuple[str, ...] | list[str] = DEFAULT_MODULES,
    max_depth: int = 2,
    max_pages: int = 30,
    progress_callback: Callable[[int, str], None] | None = None,
    auth_config: dict | None = None,
) -> Scan:
    """Execute the full defensive scan pipeline for an existing Scan DB record."""
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan ID {scan_id} not found.")

    cfg = current_app.config
    allow_localhost = cfg.get("ALLOW_LOCALHOST_TARGETS", True)
    allow_public_targets = cfg.get("ALLOW_PUBLIC_TARGETS", True)
    allowed_localhost_hosts = cfg.get("ALLOWED_LOCALHOST_HOSTS", ("127.0.0.1", "localhost", "::1"))
    authorized_lab_targets = cfg.get("AUTHORIZED_LAB_TARGETS", ())
    req_timeout = float(cfg.get("SCAN_REQUEST_TIMEOUT", 5.0))
    total_timeout = float(cfg.get("SCAN_TOTAL_TIMEOUT", 90.0))
    user_agent = cfg.get("SCAN_USER_AGENT", "AegisScan-Defensive-Auditor/1.0")

    max_depth = max(0, min(int(max_depth), int(cfg.get("SCAN_MAX_DEPTH", 3))))
    max_pages = max(1, min(int(max_pages), int(cfg.get("SCAN_MAX_PAGES", 40))))
    modules = {m.lower() for m in selected_modules} or set(DEFAULT_MODULES)

    scan.scan_status = "running"
    scan.started_at = datetime.now(timezone.utc)
    _update_scan_progress(scan, 10, "Validating target & SSRF policy")

    client: SafeHttpClient | None = None
    try:
        validated = validate_target_url(
            scan.target_url,
            allow_localhost=allow_localhost,
            allowed_localhost_hosts=allowed_localhost_hosts,
            authorized_lab_targets=authorized_lab_targets,
            allow_public_targets=allow_public_targets,
        )
        scan.target_url = validated.normalized_url
        deadline = time.monotonic() + total_timeout

        client = SafeHttpClient(
            base_target=validated,
            allow_localhost=allow_localhost,
            allowed_localhost_hosts=allowed_localhost_hosts,
            authorized_lab_targets=authorized_lab_targets,
            allow_public_targets=allow_public_targets,
            timeout=req_timeout,
            user_agent=user_agent,
        )

        if auth_config:
            client.apply_auth_context(
                cookie_header=auth_config.get("cookie"),
                auth_header=auth_config.get("auth_header"),
            )
            if auth_config.get("login_username") and auth_config.get("login_password"):
                _update_scan_progress(scan, 18, "Authenticating with user-supplied target credentials")
                _perform_single_login(
                    client=client,
                    login_url=auth_config.get("login_url") or validated.normalized_url,
                    username=auth_config["login_username"],
                    password=auth_config["login_password"],
                )

        _update_scan_progress(scan, 25, "Crawling permitted pages & forms")
        if progress_callback:
            progress_callback(25, "Crawling permitted pages & forms")

        crawl_errors: list[str] = []
        pages = crawl_target(
            client=client,
            start_url=validated.normalized_url,
            max_depth=max_depth,
            max_pages=max_pages,
            deadline=deadline,
            error_out=crawl_errors,
        )
        if not pages:
            detail = (
                crawl_errors[0]
                if crawl_errors
                else (
                    f"Target '{validated.normalized_url}' did not respond to HTTP GET. "
                    "Verify the target application is running and reachable."
                )
            )
            raise TargetValidationError(detail)

        scan.pages_crawled = len(pages)
        scan.forms_found = sum(len(p.forms) for p in pages)
        db.session.commit()

        raw_findings: list[dict] = []
        passed_checks: list[dict] = []

        if "headers" in modules:
            _update_scan_progress(scan, 40, "Analyzing HTTP security headers, components & SRI")
            f, p = scan_headers(pages)
            raw_findings.extend(f)
            passed_checks.extend(p)

        if "auth" in modules:
            _update_scan_progress(scan, 52, "Inspecting session cookies & authentication design")
            f, p = scan_authentication_and_sessions(pages)
            raw_findings.extend(f)
            passed_checks.extend(p)

        if "csrf" in modules:
            _update_scan_progress(scan, 64, "Inspecting HTML forms for anti-CSRF protections")
            f, p = scan_csrf(pages)
            raw_findings.extend(f)
            passed_checks.extend(p)

        if "sqli" in modules and time.monotonic() < deadline:
            _update_scan_progress(scan, 76, "Checking input parameters for SQL injection indicators")
            f, p = scan_sqli(client, pages, deadline=deadline)
            raw_findings.extend(f)
            passed_checks.extend(p)

        if "xss" in modules and time.monotonic() < deadline:
            _update_scan_progress(scan, 86, "Checking output encoding & template reflection")
            f, p = scan_xss(client, pages, deadline=deadline)
            raw_findings.extend(f)
            passed_checks.extend(p)

        if "info" in modules and time.monotonic() < deadline:
            _update_scan_progress(scan, 93, "Checking exposure, inclusion, redirect & SSRF surfaces")
            f, p = scan_information_disclosure(client, pages, pages[0].url, deadline=deadline)
            raw_findings.extend(f)
            passed_checks.extend(p)

        # Deduplicate and enrich every finding using the Mitigation Engine
        seen_keys: set[tuple[str, str, str]] = set()
        for item in raw_findings:
            dedup_key = (
                item.get("mitigation_key", ""),
                item.get("affected_url", ""),
                item.get("vulnerability_name", ""),
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            guidance = get_mitigation_guidance(
                item.get("mitigation_key"),
                fallback_name=item.get("vulnerability_name", "Security Finding"),
            )
            vuln = Vulnerability(
                scan_id=scan.id,
                vulnerability_name=item.get("vulnerability_name") or guidance.name,
                category=guidance.category,
                affected_url=item.get("affected_url") or validated.normalized_url,
                severity=item.get("severity") or guidance.default_severity,
                confidence=item.get("confidence") or "Potential Indicator",
                evidence=item.get("evidence") or "Indicator observed during automated HTTP inspection.",
                description=guidance.explanation,
                impact=guidance.potential_impact,
                mitigation=guidance.recommended_mitigation,
                mitigation_key=guidance.key,
            )
            db.session.add(vuln)

        scan.passed_checks = passed_checks
        db.session.flush()
        scan.recalculate_counts()
        scan.scan_status = "completed"
        scan.progress_percent = 100
        scan.current_stage = "Assessment Complete"
        scan.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        return scan

    except TargetValidationError as exc:
        scan.scan_status = "failed"
        scan.progress_percent = 100
        scan.current_stage = "Validation / Reachability Error"
        scan.error_message = str(exc)
        scan.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        return scan
    except Exception as exc:
        current_app.logger.exception("Scan #%s encountered an unexpected error", scan_id)
        scan.scan_status = "failed"
        scan.progress_percent = 100
        scan.current_stage = "Scan Error"
        scan.error_message = f"An error occurred while executing the scan ({type(exc).__name__}): {str(exc)[:200]}"
        scan.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        return scan
    finally:
        if client is not None:
            client.close()
