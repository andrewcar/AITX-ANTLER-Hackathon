"""Minimal HTTP GET for Tier 1. One requested URL, bounded redirects, no crawl.

Every hop is validated by the caller before the next request. Redirects are
never followed automatically. The body read is capped (default 512 KiB).
"""
from __future__ import annotations

import urllib.request
from urllib.parse import urljoin, urlparse

import control
import recon

MAX_BODY = 512 * 1024
MAX_REDIRECTS = 3
TIMEOUT = 8.0
USER_AGENT = "VulnSwarm/0.1 (Tier 1 passive posture)"

_REDIRECTS = {301, 302, 303, 307, 308}

# Tests replace this. Signature: (url, timeout, max_bytes) -> (status, headers, body) | None
_fetch_impl = None


def set_fetch(fn) -> None:
    global _fetch_impl
    _fetch_impl = fn


def testing_reset() -> None:
    set_fetch(None)


def _header_map(headers) -> dict:
    if headers is None:
        return {}
    try:
        pairs = headers.items()
    except Exception:
        return {}
    return {str(k).lower(): v for k, v in pairs}


def _set_cookie(headers) -> list[str]:
    if headers is None:
        return []
    try:
        return list(headers.get_all("Set-Cookie") or [])
    except Exception:
        raw = headers.get("Set-Cookie") if hasattr(headers, "get") else None
        return [raw] if raw else []


def fetch_once(url: str, timeout: float = TIMEOUT, max_bytes: int = MAX_BODY) -> dict:
    """One GET, no redirect follow. Never raises for network failure."""
    control.checkpoint()
    control.pace()
    if _fetch_impl is not None:
        packed = _fetch_impl(url, timeout, max_bytes)
        control.note_request("GET", url, int((packed or {}).get("status") or 0))
        return packed or _empty(url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    try:
        exchanged = recon._exchange(req, timeout, max_bytes)
    except control.ScanStopped:
        raise
    if exchanged is None:
        control.note_request("GET", url, 0)
        return _empty(url)
    status, rhdrs, body = exchanged
    control.note_request("GET", url, status)
    headers = _header_map(rhdrs)
    return {
        "url": url,
        "status": int(status),
        "headers": headers,
        "set_cookie": _set_cookie(rhdrs),
        "body": body or b"",
        "location": headers.get("location") or "",
        "content_type": (headers.get("content-type") or "").lower(),
        "server": headers.get("server") or "",
    }


def _empty(url: str) -> dict:
    return {
        "url": url,
        "status": 0,
        "headers": {},
        "set_cookie": [],
        "body": b"",
        "location": "",
        "content_type": "",
        "server": "",
    }


def fetch_following(url: str, validate_next, *, max_redirects: int = MAX_REDIRECTS) -> dict:
    """GET ``url`` and follow up to ``max_redirects`` hops after ``validate_next``.

    ``validate_next(next_url)`` must raise to refuse a hop. The first request is
    the single normal GET of the target; later hops exist only to land on the
    final document, still without probing other paths.
    """
    current = url
    hops = []
    last = _empty(url)
    for depth in range(max_redirects + 1):
        last = fetch_once(current)
        hops.append({"url": current, "status": last["status"], "location": last.get("location") or ""})
        status = int(last.get("status") or 0)
        location = last.get("location") or ""
        if status not in _REDIRECTS or not location:
            last["final_url"] = current
            last["hops"] = hops
            last["redirect_count"] = depth
            return last
        if depth >= max_redirects:
            last["final_url"] = current
            last["hops"] = hops
            last["redirect_count"] = depth
            last["redirect_error"] = "too many redirects"
            return last
        nxt = urljoin(current, location)
        validate_next(nxt)
        current = nxt
    last["final_url"] = current
    last["hops"] = hops
    return last


def http_https_redirect_check(https_url: str, validate_next) -> dict:
    """If the target is HTTPS, one GET of the matching HTTP URL with no follow."""
    parsed = urlparse(https_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return {}
    http_url = f"http://{parsed.hostname}{parsed.path or '/'}"
    if parsed.query:
        http_url += "?" + parsed.query
    validate_next(http_url)
    observed = fetch_once(http_url)
    status = int(observed.get("status") or 0)
    location = observed.get("location") or ""
    absolute = urljoin(http_url, location) if location else ""
    redirects = status in _REDIRECTS and absolute.lower().startswith("https://")
    return {
        "http_url": http_url,
        "status": status,
        "location": absolute,
        "redirects_to_https": redirects,
        "permanent": status in {301, 308} and redirects,
        "plaintext": status != 0 and not redirects,
        "evidence": (
            f"GET {http_url} -> HTTP {status}"
            + (f" Location: {absolute}" if absolute else "")
        ),
    }
