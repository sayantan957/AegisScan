"""Strict target validation, allowlisting, DNS/IP verification, and SSRF protection."""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, urlunparse

import requests


class TargetValidationError(ValueError):
    """Raised when a target URL violates allowlist or SSRF security policies."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Validated and normalized scan target metadata."""

    normalized_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


# Cloud metadata & unsafe special-purpose networks that are ALWAYS blocked
BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),   # IPv4 link-local / cloud metadata (169.254.169.254)
    ipaddress.ip_network("0.0.0.0/8"),        # "This" network / unspecified
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT / shared space (e.g. cloud internal metadata)
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
    ipaddress.ip_network("240.0.0.0/4"),      # Reserved
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),         # IPv6 multicast
    ipaddress.ip_network("fd00:ec2::/32"),    # AWS IPv6 metadata
    ipaddress.ip_network("::/128"),           # IPv6 unspecified
)


def _unwrap_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) to prevent SSRF bypasses."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP belongs to unconditionally blocked metadata/reserved ranges."""
    unwrapped = _unwrap_ip(ip_obj)
    # Loopback policy is evaluated separately so authorized localhost (127.0.0.1 / ::1) works
    if unwrapped.is_loopback:
        return False
    if unwrapped.is_multicast or unwrapped.is_unspecified or unwrapped.is_link_local or unwrapped.is_reserved:
        return True
    for net in BLOCKED_NETWORKS:
        if unwrapped in net:
            return True
    return False


def _is_ip_literal(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_canonical_www_pair(host_a: str, host_b: str) -> bool:
    """Return True if two domain names are an apex <-> www. canonical pair."""
    if _is_ip_literal(host_a) or _is_ip_literal(host_b):
        return False
    return host_a == f"www.{host_b}" or host_b == f"www.{host_a}"


def load_local_hosts_aliases(hosts_path: str | None = None) -> set[str]:
    """Return lowercase hostnames mapped to loopback IPs in the system hosts file."""
    if hosts_path is None:
        hosts_path = (
            os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
            if os.name == "nt"
            else "/etc/hosts"
        )
    names: set[str] = set()
    try:
        with open(hosts_path, "r", encoding="utf-8", errors="ignore") as fh:
            for raw_line in fh:
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                try:
                    ip_obj = _unwrap_ip(ipaddress.ip_address(parts[0].split("%")[0]))
                except ValueError:
                    continue
                if ip_obj.is_loopback:
                    for alias in parts[1:]:
                        names.add(alias.lower().rstrip("."))
    except OSError:
        pass
    return names


def is_local_loopback_hostname(hostname: str, allowed_localhost_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")) -> bool:
    """Return True if hostname is localhost, *.localhost, single-label local alias, or in /etc/hosts loopback mappings."""
    norm = hostname.lower().strip("[]").rstrip(".")
    if norm in {h.lower() for h in allowed_localhost_hosts}:
        return True
    if norm == "localhost" or norm.endswith(".localhost"):
        return True
    if "." not in norm and ":" not in norm:
        return True
    return norm in load_local_hosts_aliases()


def _resolve_host_ips(hostname: str, port: int) -> tuple[str, ...]:
    """Resolve hostname to unique IP strings via system DNS."""
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetValidationError(f"Unable to resolve target hostname '{hostname}': {exc}") from exc

    ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        if sockaddr:
            ip_str = sockaddr[0].split("%")[0]
            if ip_str not in ips:
                ips.append(ip_str)

    if not ips:
        raise TargetValidationError(f"No IP addresses resolved for hostname '{hostname}'.")
    return tuple(ips)


def validate_target_url(
    raw_url: str,
    allow_localhost: bool = True,
    allowed_localhost_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1"),
    authorized_lab_targets: tuple[str, ...] = (),
    allow_public_targets: bool = True,
) -> ValidatedTarget:
    """Validate and authorize a target URL against SSRF, metadata, and allowlist rules.

    Permits localhost targets (when allow_localhost=True), public globally routable HTTP/HTTPS
    targets (when allow_public_targets=True), and explicitly listed lab targets
    (AEGIS_AUTHORIZED_TARGETS). Unconditionally blocks cloud metadata, link-local,
    private LAN IPs (unless explicitly allowlisted), and DNS rebinding to loopback/private IPs.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise TargetValidationError("Target URL is required.")

    candidate = raw_url.strip()
    if len(candidate) > 512:
        raise TargetValidationError("Target URL exceeds maximum length of 512 characters.")

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise TargetValidationError("Only 'http://' and 'https://' target URLs are permitted.")

    if parsed.username or parsed.password:
        raise TargetValidationError("Embedded credentials in URLs are not permitted.")

    if not parsed.netloc or not parsed.hostname:
        raise TargetValidationError("Target URL must include a valid hostname.")

    hostname = parsed.hostname.lower().strip("[]")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise TargetValidationError("Target URL specifies an invalid port.") from exc

    if not (1 <= port <= 65535):
        raise TargetValidationError("Target port must be between 1 and 65535.")

    host_port = f"{hostname}:{port}"
    normalized_authorized = {t.lower() for t in authorized_lab_targets}
    is_explicitly_authorized = hostname in normalized_authorized or host_port in normalized_authorized
    is_localhost_host = is_local_loopback_hostname(hostname, allowed_localhost_hosts)

    # Check if hostname is already an IP literal before resolving DNS
    literal_ip = None
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    is_loopback_literal = (
        literal_ip is not None
        and literal_ip.is_loopback
        and not (isinstance(literal_ip, ipaddress.IPv6Address) and literal_ip.ipv4_mapped is not None)
    )

    if literal_ip is not None:
        unwrapped_literal = _unwrap_ip(literal_ip)
        if _is_blocked_ip(unwrapped_literal):
            raise TargetValidationError(
                f"Target IP '{hostname}' is blocked by SSRF/metadata protection policy."
            )
        resolved_ips = (str(literal_ip),)
        parsed_ips = [unwrapped_literal]
    else:
        if (
            not (is_localhost_host and allow_localhost)
            and not is_explicitly_authorized
            and not allow_public_targets
        ):
            raise TargetValidationError(
                f"Target '{hostname}' is not in the authorized target allowlist. "
                "Only localhost (127.0.0.1 / localhost) or explicitly configured lab targets "
                "(AEGIS_AUTHORIZED_TARGETS) may be scanned."
            )

        resolved_ips = _resolve_host_ips(hostname, port)
        parsed_ips = []
        for ip_str in resolved_ips:
            try:
                ip_obj = _unwrap_ip(ipaddress.ip_address(ip_str))
            except ValueError as exc:
                raise TargetValidationError(f"Invalid resolved IP address '{ip_str}'.") from exc
            if _is_blocked_ip(ip_obj):
                raise TargetValidationError(
                    f"Target IP '{ip_str}' is blocked by SSRF/metadata protection policy."
                )
            parsed_ips.append(ip_obj)

    all_loopback = all(ip_obj.is_loopback for ip_obj in parsed_ips)
    any_loopback = any(ip_obj.is_loopback for ip_obj in parsed_ips)
    any_private = any(ip_obj.is_private and not ip_obj.is_loopback for ip_obj in parsed_ips)
    all_public = all(
        ip_obj.is_global and not ip_obj.is_private and not ip_obj.is_loopback
        for ip_obj in parsed_ips
    )

    if all_loopback:
        if is_localhost_host or is_loopback_literal:
            if not allow_localhost and not is_explicitly_authorized:
                raise TargetValidationError("Localhost scanning is disabled in configuration.")
        elif is_explicitly_authorized:
            pass
        else:
            raise TargetValidationError(
                f"Target '{hostname}' resolved to loopback IP(s) {resolved_ips}, "
                "which is blocked for external hostnames by SSRF protection."
            )
    elif any_loopback:
        raise TargetValidationError(
            f"Target '{hostname}' resolved to mixed loopback IP(s) {resolved_ips}, blocked by SSRF policy."
        )
    elif any_private:
        if not is_explicitly_authorized:
            raise TargetValidationError(
                f"Target '{hostname}' resolved to private LAN IP(s) {resolved_ips}, "
                "which are blocked by SSRF policy unless configured in AEGIS_AUTHORIZED_TARGETS."
            )
    elif all_public:
        if not allow_public_targets and not is_explicitly_authorized:
            raise TargetValidationError(
                f"Target '{hostname}' is not in the authorized target allowlist. "
                "Public target scanning is disabled in configuration."
            )
    elif not is_explicitly_authorized:
        raise TargetValidationError(
            f"Target '{hostname}' resolved to non-public IP(s) {resolved_ips}, blocked by SSRF policy."
        )

    # Normalize URL without fragment
    clean_path = parsed.path or "/"
    normalized_url = urlunparse((scheme, parsed.netloc, clean_path, "", parsed.query, ""))

    return ValidatedTarget(
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
    )


class SafeHttpClient:
    """HTTP client enforcing per-request target validation, redirect checking, and timeouts."""

    def __init__(
        self,
        base_target: ValidatedTarget,
        allow_localhost: bool = True,
        allowed_localhost_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1"),
        authorized_lab_targets: tuple[str, ...] = (),
        allow_public_targets: bool = True,
        timeout: float = 5.0,
        user_agent: str = "AegisScan-Defensive-Auditor/1.0",
        max_redirects: int = 5,
    ) -> None:
        self.base_target = base_target
        self.allow_localhost = allow_localhost
        self.allowed_localhost_hosts = allowed_localhost_hosts
        self.authorized_lab_targets = authorized_lab_targets
        self.allow_public_targets = allow_public_targets
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            }
        )

    def _is_permitted_redirect_target(self, candidate: ValidatedTarget) -> bool:
        """Return True if candidate matches base origin or is a safe canonical upgrade."""
        base = self.base_target
        if (candidate.scheme, candidate.hostname, candidate.port) == (
            base.scheme,
            base.hostname,
            base.port,
        ):
            return True

        # Permit same-host or apex<->www scheme/port transitions on verified site
        same_or_www_host = (
            candidate.hostname == base.hostname
            or _is_canonical_www_pair(candidate.hostname, base.hostname)
        )
        if not same_or_www_host:
            return False

        # Only permit standard HTTP/HTTPS port transitions for canonical redirects
        valid_base_port = base.port in (80, 443) or candidate.port == base.port
        valid_cand_port = candidate.port in (80, 443) or candidate.port == base.port
        return valid_base_port and valid_cand_port

    def _validate_same_origin_and_dns(
        self,
        url: str,
        allow_canonical_upgrade: bool = False,
    ) -> ValidatedTarget:
        """Re-validate target URL and resolved IPs before every request (DNS rebinding guard)."""
        validated = validate_target_url(
            url,
            allow_localhost=self.allow_localhost,
            allowed_localhost_hosts=self.allowed_localhost_hosts,
            authorized_lab_targets=self.authorized_lab_targets,
            allow_public_targets=self.allow_public_targets,
        )
        if allow_canonical_upgrade:
            if not self._is_permitted_redirect_target(validated):
                raise TargetValidationError(
                    f"Cross-origin redirect blocked: '{url}' leaves authorized target scope."
                )
        elif (validated.scheme, validated.hostname, validated.port) != (
            self.base_target.scheme,
            self.base_target.hostname,
            self.base_target.port,
        ):
            raise TargetValidationError(
                f"Cross-origin request blocked: '{url}' leaves authorized target scope."
            )
        return validated

    def apply_auth_context(
        self,
        cookie_header: str | None = None,
        auth_header: str | None = None,
    ) -> None:
        """Attach user-supplied session cookies or Authorization header for same-origin requests."""
        if cookie_header:
            cleaned = cookie_header.replace("\r", "").replace("\n", "").strip()
            if cleaned.lower().startswith("cookie:"):
                cleaned = cleaned.split(":", 1)[1].strip()
            for part in cleaned.split(";"):
                segment = part.strip()
                if "=" in segment:
                    name, value = segment.split("=", 1)
                    name = name.strip()
                    if name:
                        self.session.cookies.set(name, value.strip())
        if auth_header:
            cleaned_auth = auth_header.replace("\r", "").replace("\n", "").strip()
            if cleaned_auth.lower().startswith("authorization:"):
                cleaned_auth = cleaned_auth.split(":", 1)[1].strip()
            if cleaned_auth:
                self.session.headers["Authorization"] = cleaned_auth

    def _request_with_retry(
        self,
        method: str,
        url: str,
        params: dict | None = None,
        data: dict[str, str] | None = None,
        allow_redirects: bool = False,
        max_connection_retries: int = 3,
    ) -> requests.Response:
        """Send an HTTP request with short retries for stale keep-alive or RemoteDisconnected aborts."""
        last_exc: Exception | None = None
        for attempt in range(max_connection_retries):
            headers = {"Connection": "close"} if attempt > 0 else None
            try:
                return self.session.request(
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    headers=headers,
                    timeout=self.timeout,
                    allow_redirects=allow_redirects,
                )
            except requests.exceptions.Timeout:
                raise
            except (requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError) as exc:
                last_exc = exc
                if attempt + 1 >= max_connection_retries:
                    raise
                time.sleep(0.4 * (attempt + 1))
        raise last_exc  # pragma: no cover

    def get(
        self,
        url: str,
        params: dict | None = None,
        promote_canonical_origin: bool = False,
    ) -> requests.Response:
        """Perform a safe HTTP GET with redirect validation and DNS rebinding checks."""
        current_url = url
        current_params = params

        for _ in range(self.max_redirects + 1):
            validated = self._validate_same_origin_and_dns(
                current_url,
                allow_canonical_upgrade=True,
            )
            resp = self._request_with_retry(
                "GET",
                current_url,
                params=current_params,
                allow_redirects=False,
            )
            current_params = None  # Query params apply only to initial hop

            if resp.is_redirect or resp.is_permanent_redirect:
                location = resp.headers.get("Location")
                if not location:
                    if promote_canonical_origin:
                        self.base_target = validated
                    return resp
                next_url = urljoin(current_url, location)
                self._validate_same_origin_and_dns(next_url, allow_canonical_upgrade=True)
                current_url = next_url
                continue

            if promote_canonical_origin:
                self.base_target = validated
            return resp

        raise TargetValidationError("Maximum safe redirect hops exceeded.")

    def post(
        self,
        url: str,
        data: dict[str, str] | None = None,
    ) -> requests.Response:
        """Perform a single safe same-origin HTTP POST (used strictly for user-supplied login)."""
        self._validate_same_origin_and_dns(url, allow_canonical_upgrade=True)
        resp = self._request_with_retry(
            "POST",
            url,
            data=data,
            allow_redirects=False,
        )
        if resp.is_redirect or resp.is_permanent_redirect:
            location = resp.headers.get("Location")
            if location:
                next_url = urljoin(url, location)
                self._validate_same_origin_and_dns(next_url, allow_canonical_upgrade=True)
                return self.get(next_url)
        return resp

    def probe_redirect_location(self, url: str, params: dict | None = None) -> str | None:
        """Send a single GET with redirects disabled and return raw Location header if 3xx."""
        self._validate_same_origin_and_dns(url, allow_canonical_upgrade=True)
        resp = self._request_with_retry(
            "GET",
            url,
            params=params,
            allow_redirects=False,
        )
        if resp.is_redirect or resp.is_permanent_redirect:
            return resp.headers.get("Location")
        return None

    def close(self) -> None:
        """Close underlying HTTP session."""
        self.session.close()
