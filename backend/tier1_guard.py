"""Tier 1 public-mode guardrails.

``VULNSWARM_PUBLIC_TIER1`` is off unless set to 1/true/yes/on. When it is off,
every scan — including Tier 1 — stays on the server-side ALLOWLIST.

When it is on, unauthenticated Tier 1 still has to pass scheme/host checks,
SSRF/private-IP rejection (including every redirect hop), consent, and rate
limits before any HTTP, DNS posture, or TLS call to the target.
"""
from __future__ import annotations

import ipaddress
import os
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

import dns_posture

_TRUE = {"1", "true", "yes", "on"}
_TRUST_PROXY_ON = _TRUE | {"cloudflare", "xff"}

_BLOCKED_HOSTS = {"localhost", "localhost.localdomain"}
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain")

# Cloud metadata and other special ranges that ipaddress may not flag.
_METADATA_V4 = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
}
_METADATA_V6 = {
    ipaddress.ip_address("fd00:ec2::254"),
}
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_THIS_NET = ipaddress.ip_network("0.0.0.0/8")

_rate_lock = threading.Lock()
_per_ip: dict[str, deque] = defaultdict(deque)
_global_hits: deque = deque()


class GuardError(Exception):
    """A Tier 1 request was refused before any target contact."""

    def __init__(self, status: int, detail: str, audit_detail: str):
        self.status = status
        self.detail = detail
        self.audit_detail = audit_detail
        super().__init__(detail)


def public_tier1_enabled() -> bool:
    raw = (os.environ.get("VULNSWARM_PUBLIC_TIER1") or "").strip().lower()
    return raw in _TRUE


def trust_proxy_enabled() -> bool:
    """True when a reverse proxy is trusted to supply the visitor IP.

    Off by default so a direct client cannot spoof ``X-Forwarded-For`` or
    ``CF-Connecting-IP`` and walk around the per-IP rate limit.
    """
    raw = (os.environ.get("VULNSWARM_TRUST_PROXY") or "").strip().lower()
    return raw in _TRUST_PROXY_ON


def parse_ip(value: str) -> str | None:
    """Return a canonical IP string, or None when ``value`` is not a clean IP."""
    raw = (value or "").strip().strip('"').strip("'")
    if not raw:
        return None
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:raw.find("]")]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _header(request, name: str) -> str:
    headers = getattr(request, "headers", None)
    if headers is None:
        return ""
    try:
        value = headers.get(name)
    except Exception:
        return ""
    return value or ""


def direct_client_ip(request) -> str:
    client = getattr(request, "client", None)
    if client is None:
        return ""
    return getattr(client, "host", "") or ""


def client_ip(request) -> str:
    """Visitor IP for per-IP rate limiting.

    When ``VULNSWARM_TRUST_PROXY`` is off, only ``request.client.host`` is used.
    When it is on, prefer ``CF-Connecting-IP``, then ``Fly-Client-IP``, then the
    leftmost valid address in ``X-Forwarded-For``, falling back to the direct
    peer. Malformed header values are ignored.
    """
    direct = direct_client_ip(request)
    if not trust_proxy_enabled():
        return direct
    for header in ("cf-connecting-ip", "fly-client-ip"):
        parsed = parse_ip(_header(request, header))
        if parsed:
            return parsed
    forwarded = _header(request, "x-forwarded-for")
    for part in forwarded.split(","):
        parsed = parse_ip(part)
        if parsed:
            return parsed
    return direct


def _int_env(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        value = default
    return max(1, value)


def per_ip_limit() -> int:
    return _int_env("VULNSWARM_TIER1_PER_IP_LIMIT", 5)


def per_ip_window_s() -> int:
    return _int_env("VULNSWARM_TIER1_PER_IP_WINDOW_S", 60)


def global_limit() -> int:
    return _int_env("VULNSWARM_TIER1_GLOBAL_LIMIT", 20)


def global_window_s() -> int:
    return _int_env("VULNSWARM_TIER1_GLOBAL_WINDOW_S", 60)


def testing_reset() -> None:
    with _rate_lock:
        _per_ip.clear()
        _global_hits.clear()
    dns_posture.testing_reset()


def is_blocked_ip(address: str) -> bool:
    """True for private, loopback, link-local, metadata, CGNAT, and similar."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in _METADATA_V4 or ip in _METADATA_V6:
        return True
    if ip.version == 4 and ip in _CGNAT:
        return True
    if ip.version == 4 and ip in _THIS_NET:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or (ip.version == 6 and ip.is_site_local)
    )


def _hostname_blocked(host: str) -> str | None:
    low = (host or "").strip(".").lower()
    if not low:
        return "missing hostname"
    if low in _BLOCKED_HOSTS:
        return "localhost is not a public hostname"
    if any(low.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        return "local or internal hostname is not allowed"
    if "." not in low:
        return "single-label hostname is not allowed"
    try:
        ipaddress.ip_address(low)
        return "raw IP literals are not allowed"
    except ValueError:
        pass
    if low.startswith("[") or ":" in low:
        # urlparse hostname for IPv6 is unbracketed; treat as IP literal.
        try:
            ipaddress.ip_address(low)
            return "raw IP literals are not allowed"
        except ValueError:
            return "invalid hostname"
    return None


def validate_public_url(url: str) -> dict:
    """Parse and validate a public Tier 1 URL. Does not touch the network."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise GuardError(400, "only http or https URLs are allowed", "scheme")
    if parsed.username is not None or parsed.password is not None:
        raise GuardError(400, "URLs with userinfo are not allowed", "userinfo")
    host = parsed.hostname or ""
    reason = _hostname_blocked(host)
    if reason:
        raise GuardError(403, reason, "hostname")
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default_port
    if port != default_port:
        raise GuardError(403, "only standard ports 80 and 443 are allowed", "port")
    return {
        "url": raw,
        "scheme": parsed.scheme,
        "host": host.lower(),
        "port": port,
        "path": parsed.path or "/",
    }


def resolve_and_check(host: str) -> list[str]:
    """Resolve ``host`` and reject if ANY address is non-public."""
    try:
        addresses = dns_posture.resolve_host(host)
    except Exception:
        raise GuardError(403, f"could not resolve host '{host}'", "dns_resolve")
    if not addresses:
        raise GuardError(403, f"could not resolve host '{host}'", "dns_resolve")
    blocked = [addr for addr in addresses if is_blocked_ip(addr)]
    if blocked:
        raise GuardError(
            403,
            f"host '{host}' resolved to a blocked address",
            "ssrf",
        )
    return addresses


def check_redirect_url(url: str) -> dict:
    """Validate a redirect target with the same public-host and SSRF rules."""
    info = validate_public_url(url)
    resolve_and_check(info["host"])
    return info


def require_consent(consent: bool) -> None:
    if consent is not True:
        raise GuardError(403, "consent: true is required for a public Tier 1 check", "consent")


def enforce_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    ip = client_ip or "unknown"
    ip_window = per_ip_window_s()
    glob_window = global_window_s()
    with _rate_lock:
        bucket = _per_ip[ip]
        while bucket and now - bucket[0] > ip_window:
            bucket.popleft()
        while _global_hits and now - _global_hits[0] > glob_window:
            _global_hits.popleft()
        if len(bucket) >= per_ip_limit() or len(_global_hits) >= global_limit():
            raise GuardError(429, "public Tier 1 rate limit exceeded", "rate_limit")
        bucket.append(now)
        _global_hits.append(now)


def prepare_public_target(url: str, *, consent: bool, client_ip: str) -> dict:
    """All public-mode checks that must run before any target HTTP/TLS/DNS posture."""
    info = validate_public_url(url)
    require_consent(consent)
    enforce_rate_limit(client_ip)
    # Resolve only after consent and rate limit so a refused request never
    # looks up the target. SSRF still runs before any HTTP/TLS/posture DNS.
    info["addresses"] = resolve_and_check(info["host"])
    return info
