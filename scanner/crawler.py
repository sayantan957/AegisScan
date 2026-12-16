"""Permitted same-origin web crawler for discovering pages, links, and HTML forms."""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

from scanner.target_validator import (
    SafeHttpClient,
    TargetValidationError,
    _is_canonical_www_pair,
)


SKIP_EXTENSIONS = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz",
    ".tar", ".mp4", ".mp3", ".avi", ".mov", ".xml", ".rss",
)
SKIP_PATH_PATTERN = re.compile(
    r"(?:^|[/_-])(logout|signout|log-out|sign-out|delete|destroy|remove-account|reset-db|setup\.php)(?:$|[/_.-])",
    re.IGNORECASE,
)
SPA_ROUTE_PATTERN = re.compile(
    r"""(?:'|"|\x60|\})(/((?:rest|api|v[12]|graphql|metrics|ftp|redirect|search|products|users|admin)[a-zA-Z0-9_./-]{0,80}(?:\?[a-zA-Z0-9_=&-]{0,60})?))(?:'|"|\x60|\$)"""
)
MAX_SPA_SCRIPT_FETCHES = 5
MAX_SPA_SCRIPT_BYTES = 1_500_000
MAX_SPA_ROUTES = 25


@dataclass
class FormInfo:
    """Parsed HTML form structure."""

    page_url: str
    action_url: str
    method: str
    inputs: list[dict[str, str]] = field(default_factory=list)


@dataclass
class CrawledPage:
    """Captured metadata and parsed artifacts for a crawled page."""

    url: str
    status_code: int
    headers: dict[str, str]
    set_cookie_headers: list[str]
    html: str
    forms: list[FormInfo] = field(default_factory=list)
    links: list[str] = field(default_factory=list)


def _normalize_crawl_url(url: str) -> str:
    """Normalize URL by stripping fragment and preserving path/query."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), path, "", parsed.query, ""))


def _is_same_site_url(candidate_url: str, base_url: str) -> bool:
    """Return True if candidate URL shares the same origin or canonical apex/www site."""
    cand = urlparse(candidate_url)
    base = urlparse(base_url)

    cand_scheme = cand.scheme.lower()
    base_scheme = base.scheme.lower()
    if cand_scheme not in ("http", "https"):
        return False

    cand_host = (cand.hostname or "").lower().strip("[]")
    base_host = (base.hostname or "").lower().strip("[]")
    if not cand_host or not base_host:
        return False

    cand_port = cand.port or (443 if cand_scheme == "https" else 80)
    base_port = base.port or (443 if base_scheme == "https" else 80)

    if not (cand_host == base_host or _is_canonical_www_pair(cand_host, base_host)):
        return False

    if cand_port == base_port:
        return True
    return cand_port in (80, 443) and base_port in (80, 443)


def _should_skip_url(url: str, base_url: str) -> bool:
    """Filter out external domains, static binary files, and destructive paths."""
    parsed = urlparse(url)
    if not _is_same_site_url(url, base_url):
        return True
    lower_path = parsed.path.lower()
    if any(lower_path.endswith(ext) for ext in SKIP_EXTENSIONS):
        return True
    if SKIP_PATH_PATTERN.search(lower_path):
        return True
    return False


def _extract_select_value(select_tag) -> str:
    """Return selected option value, or first option value, for a <select> tag."""
    options = select_tag.find_all("option")
    if not options:
        return ""
    for opt in options:
        if opt.has_attr("selected"):
            return str(opt.get("value") if opt.get("value") is not None else opt.get_text(strip=True))
    first = options[0]
    return str(first.get("value") if first.get("value") is not None else first.get_text(strip=True))


def extract_forms_from_soup(soup: BeautifulSoup, page_url: str) -> list[FormInfo]:
    """Extract all HTML forms and their input elements (including <select> and <button>) from BeautifulSoup."""
    forms: list[FormInfo] = []
    for form_tag in soup.find_all("form"):
        raw_action = form_tag.get("action") or page_url
        action_url = _normalize_crawl_url(urljoin(page_url, str(raw_action)))
        method = (form_tag.get("method") or "GET").strip().upper()
        inputs: list[dict[str, str]] = []

        for field_tag in form_tag.find_all(["input", "textarea", "select", "button"]):
            field_name = field_tag.get("name")
            if not field_name:
                continue
            tag_name = field_tag.name.lower()
            if tag_name == "select":
                field_type = "select"
                field_value = _extract_select_value(field_tag)
            elif tag_name == "button":
                field_type = (field_tag.get("type") or "submit").strip().lower()
                field_value = str(field_tag.get("value") or field_tag.get_text(strip=True) or "Submit")
            elif tag_name == "textarea":
                field_type = "textarea"
                field_value = field_tag.get_text() or ""
            else:
                field_type = (field_tag.get("type") or "text").strip().lower()
                field_value = str(field_tag.get("value") or "")

            inputs.append(
                {
                    "name": str(field_name),
                    "type": field_type,
                    "value": field_value,
                }
            )

        forms.append(
            FormInfo(
                page_url=page_url,
                action_url=action_url,
                method=method,
                inputs=inputs,
            )
        )
    return forms


def _extract_forms(soup: BeautifulSoup, page_url: str) -> list[FormInfo]:
    """Backward-compatible alias for extracting HTML forms."""
    return extract_forms_from_soup(soup, page_url)


def collect_get_input_candidates(
    pages: list[CrawledPage],
    default_value: str,
) -> list[tuple[str, str, dict[str, str]]]:
    """Collect unique (endpoint_url, param_name, template_params) tuples from URL queries and GET forms.

    Preserves named submit button parameters (e.g., Submit=Submit) required by PHP/legacy handlers
    without treating submit buttons as injectable parameters.
    """
    from urllib.parse import parse_qsl

    candidates: list[tuple[str, str, dict[str, str]]] = []
    for page in pages:
        for candidate_url in [page.url, *page.links]:
            parsed = urlparse(candidate_url)
            if parsed.query:
                base_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
                clean_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
                for param_name in base_params:
                    candidates.append((clean_url, param_name, base_params))

        for form in page.forms:
            if form.method != "GET":
                continue
            form_params: dict[str, str] = {}
            for inp in form.inputs:
                inp_type = inp["type"]
                inp_name = inp["name"]
                if inp_type == "submit":
                    if inp_name:
                        form_params[inp_name] = inp["value"] or "Submit"
                elif inp_type not in ("button", "reset", "image"):
                    form_params[inp_name] = inp["value"] or default_value

            for inp in form.inputs:
                if inp["type"] not in ("submit", "button", "reset", "image", "hidden"):
                    candidates.append((form.action_url, inp["name"], form_params))

    return candidates


def _format_request_error(url: str, exc: Exception, timeout: float) -> str:
    """Format a user-friendly reachability error for failed target fetches."""
    if isinstance(exc, TargetValidationError):
        return str(exc)
    if isinstance(exc, requests.exceptions.SSLError):
        return f"TLS/SSL certificate verification failed for '{url}': {exc}"
    if isinstance(exc, requests.exceptions.Timeout):
        return f"Request to '{url}' timed out after {timeout:.1f}s."
    msg = str(exc)
    if "RemoteDisconnected" in msg or "Remote end closed connection" in msg:
        return (
            f"Target '{url}' accepted the connection and closed it without an HTTP response "
            "(a Docker container or backend server may still be initializing). Wait a few seconds and retry."
        )
    if isinstance(exc, requests.exceptions.ConnectionError):
        return f"Could not connect to '{url}': {exc}"
    return f"HTTP request failed for '{url}': {exc}"


def _extract_spa_routes_from_scripts(
    client: SafeHttpClient,
    soup: BeautifulSoup,
    effective_url: str,
    base_url: str,
    deadline: float | None,
) -> list[str]:
    """Extract conservative API and route paths from inline and same-origin JS bundles for SPAs."""
    script_texts: list[str] = []
    for tag in soup.find_all("script"):
        if not tag.get("src") and tag.string:
            script_texts.append(tag.string)

    candidate_srcs: list[str] = []
    for tag in soup.find_all("script", src=True):
        candidate_srcs.append(str(tag["src"]).strip())
    for link_tag in soup.find_all("link", href=True):
        rels = [r.lower() for r in (link_tag.get("rel") or [])]
        href = str(link_tag["href"]).strip()
        if "modulepreload" in rels and href.lower().endswith(".js"):
            candidate_srcs.append(href)

    def _bundle_priority(s: str) -> tuple[int, str]:
        low = s.lower()
        if any(k in low for k in ("main", "app", "index", "bundle")):
            return (0, s)
        if "chunk" in low:
            return (2, s)
        return (1, s)

    seen_script_urls: set[str] = set()
    fetched_scripts = 0
    for src in sorted(candidate_srcs, key=_bundle_priority):
        if fetched_scripts >= MAX_SPA_SCRIPT_FETCHES:
            break
        if deadline and time.monotonic() > deadline:
            break
        if not src or "polyfill" in src.lower():
            continue
        script_url = _normalize_crawl_url(urljoin(effective_url, src))
        if script_url in seen_script_urls or not _is_same_site_url(script_url, base_url):
            continue
        seen_script_urls.add(script_url)
        try:
            s_resp = client.get(script_url)
            fetched_scripts += 1
            if s_resp.status_code == 200 and len(s_resp.content) <= MAX_SPA_SCRIPT_BYTES:
                script_texts.append(s_resp.text)
        except Exception:
            continue

    discovered: list[str] = []
    seen: set[str] = set()
    for text in script_texts:
        for match in SPA_ROUTE_PATTERN.finditer(text):
            raw_path = "/" + match.group(1).lstrip("/")
            if raw_path.endswith("="):
                raw_path += "test"
            abs_url = _normalize_crawl_url(urljoin(effective_url, raw_path))
            if _should_skip_url(abs_url, base_url) or abs_url in seen:
                continue
            seen.add(abs_url)
            discovered.append(abs_url)

    discovered.sort(
        key=lambda u: (
            0 if "?" in u else (1 if any(k in u for k in ("admin", "ftp", "metrics", "api-docs")) else 2),
            u,
        )
    )
    return discovered[:MAX_SPA_ROUTES]


def crawl_target(
    client: SafeHttpClient,
    start_url: str,
    max_depth: int = 2,
    max_pages: int = 30,
    deadline: float | None = None,
    error_out: list[str] | None = None,
) -> list[CrawledPage]:
    """Breadth-first crawl of permitted same-origin pages up to max_depth and max_pages."""
    start_norm = _normalize_crawl_url(start_url)
    base_url = start_norm

    visited: set[str] = set()
    enqueued: set[str] = {start_norm}
    queue: deque[tuple[str, int]] = deque([(start_norm, 0)])
    crawled: list[CrawledPage] = []

    while queue and len(crawled) < max_pages:
        if deadline and time.monotonic() > deadline:
            break

        current_url, depth = queue.popleft()
        if current_url in visited:
            continue
        visited.add(current_url)

        is_first_page = len(crawled) == 0
        try:
            resp = client.get(current_url, promote_canonical_origin=is_first_page)
        except (TargetValidationError, requests.RequestException, Exception) as exc:
            if is_first_page and error_out is not None:
                error_out.append(_format_request_error(current_url, exc, client.timeout))
            continue

        effective_url = _normalize_crawl_url(resp.url or current_url)
        visited.add(effective_url)
        if is_first_page:
            base_url = effective_url

        content_type = resp.headers.get("Content-Type", "").lower()
        set_cookies: list[str] = []
        if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
            set_cookies = resp.raw.headers.getlist("Set-Cookie")
        elif "Set-Cookie" in resp.headers:
            set_cookies = [resp.headers["Set-Cookie"]]

        is_text_like = (
            "html" in content_type
            or "text" in content_type
            or "xhtml" in content_type
            or not content_type
        )
        if is_text_like and "charset=" not in content_type and resp.apparent_encoding:
            resp.encoding = resp.apparent_encoding

        html_text = resp.text if is_text_like else ""
        forms: list[FormInfo] = []
        links: list[str] = []
        seen_page_links: set[str] = set()

        if html_text:
            soup = BeautifulSoup(html_text, "html.parser")
            forms = extract_forms_from_soup(soup, effective_url)

            if depth < max_depth:
                candidate_raw_urls: list[str] = []
                for anchor in soup.find_all("a", href=True):
                    candidate_raw_urls.append(str(anchor["href"]).strip())
                for frame in soup.find_all(["iframe", "frame"], src=True):
                    candidate_raw_urls.append(str(frame["src"]).strip())

                for href in candidate_raw_urls:
                    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                        continue
                    abs_url = _normalize_crawl_url(urljoin(effective_url, href))
                    if _should_skip_url(abs_url, base_url):
                        continue
                    if abs_url not in seen_page_links:
                        seen_page_links.add(abs_url)
                        links.append(abs_url)
                    if abs_url not in visited and abs_url not in enqueued:
                        enqueued.add(abs_url)
                        queue.append((abs_url, depth + 1))

                # For SPA shells with few static HTML links, discover same-origin API/route paths from JS
                if is_first_page and len(links) < 3:
                    for spa_url in _extract_spa_routes_from_scripts(
                        client, soup, effective_url, base_url, deadline
                    ):
                        if spa_url not in seen_page_links:
                            seen_page_links.add(spa_url)
                            links.append(spa_url)
                        if spa_url not in visited and spa_url not in enqueued:
                            enqueued.add(spa_url)
                            queue.append((spa_url, depth + 1))

        crawled.append(
            CrawledPage(
                url=effective_url,
                status_code=resp.status_code,
                headers=dict(resp.headers),
                set_cookie_headers=set_cookies,
                html=html_text,
                forms=forms,
                links=links,
            )
        )

    return crawled
