"""Pre-deploy hardening: demo logins, proxy IPs, same-origin dashboard.

These tests never contact a live external host.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import audit
import dns_posture
import main
import passive_http
import tier1_guard
from agents import passive_posture


PUBLIC_HOST = "example.test"
PUBLIC_URL = f"https://{PUBLIC_HOST}/"
PUBLIC_IP = "93.184.216.34"
DEMO_DISABLED = "Demo logins are disabled in public Tier 1 mode"


def _login(client: TestClient, email: str = "erwin@local", password: str = "demo"):
    return client.post("/auth/login", json={"email": email, "password": password})


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _obs(url, status=200, headers=None, body=b"<html>ok</html>"):
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}
    return {
        "url": url,
        "status": status,
        "headers": headers,
        "set_cookie": [],
        "body": body,
        "location": headers.get("location") or "",
        "content_type": (headers.get("content-type") or "text/html").lower(),
        "server": headers.get("server") or "",
    }


def _install_public_scan(monkeypatch):
    def fetch(url, timeout, max_bytes):
        return _obs(url, headers={"content-type": "text/html", "server": "test"})

    def resolve(hostname):
        host = (hostname or "").lower()
        if host == PUBLIC_HOST:
            return [PUBLIC_IP]
        raise OSError("mocked nxdomain")

    passive_http.set_fetch(fetch)
    dns_posture.set_resolve_host(resolve)
    dns_posture.set_query(lambda *_a, **_k: [])
    passive_posture.set_tls_inspect(
        lambda host, port, timeout: {
            "ok": True,
            "version": "TLSv1.3",
            "cipher": "AES",
            "days_remaining": 90,
            "expired": False,
            "verify_error": "",
        }
    )


def _fake_request(*, host="testclient", headers=None):
    return SimpleNamespace(
        client=SimpleNamespace(host=host),
        headers=headers or {},
    )


# --- demo logins -------------------------------------------------------------

def test_demo_logins_work_when_public_tier1_is_off(monkeypatch):
    monkeypatch.delenv("VULNSWARM_PUBLIC_TIER1", raising=False)
    client = TestClient(main.app)
    for email in ("erwin@local", "andrew@local"):
        res = _login(client, email=email)
        assert res.status_code == 200, res.text
        token = res.json()["token"]
        me = client.get("/me", headers=_auth(token))
        assert me.status_code == 200
        assert me.json()["email"] == email
        targets = client.get("/targets", headers=_auth(token))
        assert targets.status_code == 200
    tiers = client.get("/tiers")
    assert tiers.json()["demo_login_enabled"] is True
    assert tiers.json()["public_tier1_enabled"] is False


def test_demo_logins_are_rejected_when_public_tier1_is_on(monkeypatch):
    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "1")
    client = TestClient(main.app)
    denied = _login(client)
    assert denied.status_code == 403
    assert denied.json()["detail"] == DEMO_DISABLED

    wrong = _login(client, password="not-the-password")
    assert wrong.status_code == 403
    assert wrong.json()["detail"] == DEMO_DISABLED

    unknown = _login(client, email="nobody@local", password="demo")
    assert unknown.status_code == 401

    tiers = client.get("/tiers")
    assert tiers.status_code == 200
    assert tiers.json()["public_tier1_enabled"] is True
    assert tiers.json()["demo_login_enabled"] is False

    rows = [row for row in audit.recent(40) if row.get("kind") == "login"]
    assert rows
    assert any(row.get("detail") == "demo_login_disabled" for row in rows)
    dumped = " ".join(str(row) for row in rows)
    assert "password" not in dumped
    assert "not-the-password" not in dumped


def test_demo_tokens_cannot_access_lab_routes_in_public_mode(monkeypatch):
    client = TestClient(main.app)
    issued = _login(client)
    assert issued.status_code == 200
    token = issued.json()["token"]

    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "true")
    for path in ("/me", "/targets", "/audit"):
        res = client.get(path, headers=_auth(token))
        assert res.status_code == 403, path
        assert res.json()["detail"] == DEMO_DISABLED

    scan = client.post(
        "/scan",
        json={"url": "http://127.0.0.1/"},
        headers=_auth(token),
    )
    assert scan.status_code == 403
    stream = client.post(
        "/scan/stream",
        json={"url": "http://127.0.0.1/"},
        headers=_auth(token),
    )
    assert stream.status_code == 403
    stop = client.post("/scan/stop", json={"all": True}, headers=_auth(token))
    assert stop.status_code == 403


def test_leftover_demo_token_does_not_block_public_tier1(monkeypatch):
    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "1")
    monkeypatch.setenv("VULNSWARM_TIER1_PER_IP_LIMIT", "20")
    _install_public_scan(monkeypatch)
    client = TestClient(main.app)
    token = main.make_token("erwin@local")
    res = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers=_auth(token),
    )
    assert res.status_code == 200, res.text
    assert res.json()["mode"] == "tier1_passive"


# --- proxy-aware client IP ---------------------------------------------------

def test_trust_proxy_defaults_off_and_accepts_documented_values(monkeypatch):
    monkeypatch.delenv("VULNSWARM_TRUST_PROXY", raising=False)
    assert tier1_guard.trust_proxy_enabled() is False
    for value in ("1", "true", "yes", "on", "cloudflare", "xff", "TRUE"):
        monkeypatch.setenv("VULNSWARM_TRUST_PROXY", value)
        assert tier1_guard.trust_proxy_enabled() is True, value
    monkeypatch.setenv("VULNSWARM_TRUST_PROXY", "0")
    assert tier1_guard.trust_proxy_enabled() is False


def test_client_ip_ignores_spoofed_headers_when_trust_proxy_is_off(monkeypatch):
    monkeypatch.delenv("VULNSWARM_TRUST_PROXY", raising=False)
    req = _fake_request(
        host="198.51.100.10",
        headers={
            "cf-connecting-ip": "203.0.113.9",
            "fly-client-ip": "203.0.113.10",
            "x-forwarded-for": "203.0.113.11, 198.51.100.10",
        },
    )
    assert tier1_guard.client_ip(req) == "198.51.100.10"


def test_client_ip_prefers_cloudflare_then_fly_then_xff(monkeypatch):
    monkeypatch.setenv("VULNSWARM_TRUST_PROXY", "1")
    cf = _fake_request(
        headers={
            "cf-connecting-ip": "203.0.113.9",
            "fly-client-ip": "203.0.113.10",
            "x-forwarded-for": "203.0.113.11",
        }
    )
    assert tier1_guard.client_ip(cf) == "203.0.113.9"

    fly = _fake_request(
        headers={
            "cf-connecting-ip": "not-an-ip",
            "fly-client-ip": "2001:db8::10",
            "x-forwarded-for": "203.0.113.11",
        }
    )
    assert tier1_guard.client_ip(fly) == "2001:db8::10"

    xff = _fake_request(
        headers={
            "cf-connecting-ip": "garbage",
            "fly-client-ip": "",
            "x-forwarded-for": "also-bad, 203.0.113.11, 198.51.100.1",
        }
    )
    assert tier1_guard.client_ip(xff) == "203.0.113.11"

    fallback = _fake_request(
        host="198.51.100.10",
        headers={
            "cf-connecting-ip": "???",
            "x-forwarded-for": "nope, still-nope",
        },
    )
    assert tier1_guard.client_ip(fallback) == "198.51.100.10"


def test_rate_limiter_ignores_forwarded_headers_when_trust_proxy_is_off(monkeypatch):
    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "1")
    monkeypatch.delenv("VULNSWARM_TRUST_PROXY", raising=False)
    monkeypatch.setenv("VULNSWARM_TIER1_PER_IP_LIMIT", "1")
    monkeypatch.setenv("VULNSWARM_TIER1_GLOBAL_LIMIT", "20")
    _install_public_scan(monkeypatch)
    client = TestClient(main.app)

    first = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "203.0.113.9"},
    )
    spoofed = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={"CF-Connecting-IP": "198.51.100.20", "X-Forwarded-For": "198.51.100.20"},
    )
    assert first.status_code == 200, first.text
    assert spoofed.status_code == 429


def test_rate_limiter_uses_proxy_headers_when_trust_proxy_is_on(monkeypatch):
    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "1")
    monkeypatch.setenv("VULNSWARM_TRUST_PROXY", "cloudflare")
    monkeypatch.setenv("VULNSWARM_TIER1_PER_IP_LIMIT", "1")
    monkeypatch.setenv("VULNSWARM_TIER1_GLOBAL_LIMIT", "20")
    _install_public_scan(monkeypatch)
    client = TestClient(main.app)

    first = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={"CF-Connecting-IP": "203.0.113.9"},
    )
    other = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={"CF-Connecting-IP": "198.51.100.20"},
    )
    repeat = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={"CF-Connecting-IP": "203.0.113.9"},
    )
    assert first.status_code == 200, first.text
    assert other.status_code == 200, other.text
    assert repeat.status_code == 429

    fly = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={"Fly-Client-IP": "192.0.2.55"},
    )
    assert fly.status_code == 200, fly.text

    malformed = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={
            "CF-Connecting-IP": "not-an-ip",
            "X-Forwarded-For": "also-bad, 192.0.2.80",
        },
    )
    malformed_again = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True},
        headers={
            "CF-Connecting-IP": "??",
            "X-Forwarded-For": "192.0.2.80",
        },
    )
    assert malformed.status_code == 200, malformed.text
    assert malformed_again.status_code == 429


# --- same-origin dashboard and health ----------------------------------------

def test_root_serves_dashboard_html():
    client = TestClient(main.app)
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers.get("content-type", "")
    assert "SWARMAGEDDON" in res.text
    assert "defaultApiBase" in res.text


def test_root_returns_404_when_dashboard_file_is_absent(monkeypatch):
    monkeypatch.setattr(main, "_dashboard_index", lambda: None)
    client = TestClient(main.app)
    missing = client.get("/")
    assert missing.status_code == 404
    health = client.get("/health")
    assert health.status_code == 200
    tiers = client.get("/tiers")
    assert tiers.status_code == 200


def test_health_reports_status_and_public_tier1(monkeypatch):
    client = TestClient(main.app)
    monkeypatch.delenv("VULNSWARM_PUBLIC_TIER1", raising=False)
    off = client.get("/health")
    assert off.status_code == 200
    body = off.json()
    assert body["status"] == "ok"
    assert body["ok"] is True
    assert body["public_tier1"] is False

    healthz = client.get("/healthz")
    assert healthz.status_code == 200
    assert healthz.json()["status"] == "ok"

    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "1")
    on = client.get("/health")
    assert on.json()["public_tier1"] is True
    assert on.json()["status"] == "ok"


def test_dashboard_candidates_cover_repo_and_container_layouts():
    found = main._dashboard_index()
    assert found is not None
    assert found.name == "index.html"
    assert found.is_file()
    here = Path(main.__file__).resolve().parent
    assert found in {
        here.parent / "dashboard" / "index.html",
        here / "dashboard" / "index.html",
    }


def test_parse_ip_rejects_header_garbage():
    assert tier1_guard.parse_ip("203.0.113.9") == "203.0.113.9"
    assert tier1_guard.parse_ip("  2001:db8::1  ") == "2001:db8::1"
    assert tier1_guard.parse_ip("[2001:db8::1]") == "2001:db8::1"
    assert tier1_guard.parse_ip("not-an-ip") is None
    assert tier1_guard.parse_ip("203.0.113.9:443") is None
    assert tier1_guard.parse_ip("") is None
