"""Mitigation recommendation engine and severity/confidence classification tests."""

from mitigation.recommendations import MITIGATION_CATALOG, get_mitigation_guidance
from scanner.header_scanner import scan_headers
from scanner.crawler import CrawledPage


def test_mitigation_catalog_entries_complete():
    assert len(MITIGATION_CATALOG) >= 15
    for key, guidance in MITIGATION_CATALOG.items():
        assert guidance.key == key
        assert guidance.name
        assert guidance.category
        assert guidance.default_severity in ("Critical", "High", "Medium", "Low", "Informational")
        assert guidance.explanation
        assert guidance.why_it_matters
        assert guidance.potential_impact
        assert guidance.recommended_mitigation
        assert guidance.secure_code_example
        assert guidance.owasp_reference
        assert guidance.owasp_url.startswith("https://")


def test_mitigation_fallback_for_unknown_key():
    fallback = get_mitigation_guidance("nonexistent_key", fallback_name="Custom Indicator")
    assert fallback.name == "Custom Indicator"
    assert fallback.recommended_mitigation


def test_missing_headers_not_classified_as_confirmed_exploit():
    page = CrawledPage(
        url="http://127.0.0.1:5001/",
        status_code=200,
        headers={"Content-Type": "text/html"},
        set_cookie_headers=[],
        html="<html><body>Hello</body></html>",
    )
    findings, _ = scan_headers([page])
    assert len(findings) >= 5
    for f in findings:
        assert f["confidence"] != "Confirmed"
