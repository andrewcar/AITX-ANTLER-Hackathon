"""Tier 1 passive posture. These tests never contact a live external host."""
from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import audit
import auth
import control
import crawler
import dns_posture
import main
import orchestrator
import passive_http
import recon
import tier1_guard
import verifier
from agents import exposed_paths, injection, passive_posture
from agents.cve_checks import CHECKS, PASSIVE_CHECKS, client as cve_client
from agents.cve_checks.registry import plan_passive_units


PUBLIC_HOST = "example.test"
PUBLIC_URL = f"https://{PUBLIC_HOST}/"
PUBLIC_IP = "93.184.216.34"


def _login(client: TestClient) -> str:
    res = client.post("/auth/login", json={"email": "erwin@local", "password": "demo"})
    assert res.status_code == 200
    return res.json()["token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _obs(url, status=200, headers=None, body=b"<html>ok</html>", cookies=None, location=""):
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}
    if location:
        headers["location"] = location
    return {
        "url": url,
        "status": status,
        "headers": headers,
        "set_cookie": list(cookies or []),
        "body": body,
        "location": location or headers.get("location") or "",
        "content_type": (headers.get("content-type") or "text/html").lower(),
        "server": headers.get("server") or "",
    }


def _install_http(monkeypatch, handler):
    def fetch(url, timeout, max_bytes):
        return handler(url)

    passive_http.set_fetch(fetch)


def _install_tls(snapshot):
    passive_posture.set_tls_inspect(lambda host, port, timeout: dict(snapshot))


def _install_public_dns(mapping=None, addresses=None):
    mapping = mapping or {}
    addresses = addresses or {PUBLIC_HOST: [PUBLIC_IP]}

    def resolve(hostname):
        host = (hostname or "").lower()
        if host in addresses:
            return list(addresses[host])
        raise OSError("mocked nxdomain")

    def query(name, qtype):
        return list(mapping.get((name.lower(), qtype), []))

    dns_posture.set_resolve_host(resolve)
    dns_posture.set_query(query)


def _txt(text):
    return [{"type": dns_posture.QTYPE_TXT, "text": text}]


def _caa(tag="issue", value="letsencrypt.org"):
    return [{"type": dns_posture.QTYPE_CAA, "flags": 0, "tag": tag, "value": value}]


# --- CVE passive audit -------------------------------------------------------

def test_passive_flag_defaults_false_and_only_audited_checks_are_passive():
    assert all(hasattr(check, "passive") for check in CHECKS)
    passive_ids = {check.id for check in PASSIVE_CHECKS}
    assert passive_ids == {
        "php2shell",
        "php-nov2026",
        "nginx2root",
        "apache-mod-http2",
        "redcap",
        "apache-roller",
    }
    for check in CHECKS:
        if check.id in passive_ids:
            assert check.passive is True
        else:
            assert check.passive is False


def test_passive_checks_never_call_fetch_path_or_open_sockets(monkeypatch):
    calls = {"n": 0}

    def boom(*_a, **_k):
        calls["n"] += 1
        raise AssertionError("passive CVE check made an outbound request")

    monkeypatch.setattr(cve_client, "fetch_path", boom)
    monkeypatch.setattr(cve_client, "fetch_page", boom)
    monkeypatch.setattr(recon, "fetch", boom)
    monkeypatch.setattr(recon, "get", boom)
    monkeypatch.setattr(recon, "probe", boom)
    monkeypatch.setattr(recon, "send", boom)
    monkeypatch.setattr(recon, "_do", boom)
    monkeypatch.setattr(recon, "post_brotli_json", boom)

    ctx = SimpleNamespace(
        url="https://posture.example.test/",
        recon_root={
            "url": "https://posture.example.test/",
            "status": 200,
            "server": "nginx/1.31.8",
            "raw_headers": {
                "server": "nginx/1.31.8",
                "x-powered-by": "PHP/8.2.34",
            },
            "body_snippet": "<html>redcap_v16.0.1/ Apache Roller</html>",
            "set_cookie": [],
        },
        surface={},
        session=None,
        fingerprint={},
    )
    for check in PASSIVE_CHECKS:
        source = inspect.getsource(inspect.getmodule(check.run))
        assert "fetch_path" not in source
        assert "fetch_page" not in source
        assert "urllib" not in source
        check.run({}, ctx)
    assert calls["n"] == 0


def test_plan_passive_units_only_includes_passive_checks():
    ctx = SimpleNamespace(url=PUBLIC_URL)
    units = plan_passive_units(ctx)
    assert [u["section"]["check_id"] for u in units] == [c.id for c in PASSIVE_CHECKS]


# --- posture helpers ---------------------------------------------------------

def test_tls_findings_cover_weak_version_expiry_and_verify_error():
    weak = passive_posture.tls_findings({
        "version": "TLSv1.0", "cipher": "DES", "expired": False,
        "days_remaining": 80, "verify_error": "",
    })
    assert any("Weak TLS" in f["title"] and f["severity"] == "high" for f in weak)

    expired = passive_posture.tls_findings({
        "version": "TLSv1.2", "cipher": "AES", "expired": True,
        "not_after": "Jan  1 00:00:00 2020 GMT", "days_remaining": -10,
        "verify_error": "",
    })
    assert any(f["title"] == "TLS certificate is expired" and f["severity"] == "high" for f in expired)

    soon = passive_posture.tls_findings({
        "version": "TLSv1.3", "cipher": "AES", "expired": False,
        "not_after": "soon", "days_remaining": 10, "verify_error": "",
    })
    assert any("14 days" in f["title"] and f["severity"] == "medium" for f in soon)

    month = passive_posture.tls_findings({
        "version": "TLSv1.3", "cipher": "AES", "expired": False,
        "not_after": "later", "days_remaining": 20, "verify_error": "",
    })
    assert any("30 days" in f["title"] and f["severity"] == "low" for f in month)

    bad = passive_posture.tls_findings({
        "version": "", "cipher": "", "error": "handshake failed",
        "verify_error": "self-signed certificate",
    })
    assert any("verification failed" in f["title"] for f in bad)


def test_tls_inspect_error_handling_does_not_raise(monkeypatch):
    def explode(*_a, **_k):
        raise OSError("no route")

    monkeypatch.setattr(passive_posture.socket, "create_connection", explode)
    snap = passive_posture.inspect_tls("posture.example.test", 443, 0.1)
    assert snap["ok"] is False
    assert snap["error"]


def test_security_headers_and_cookie_flags():
    headers = {
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "server": "nginx/1.31.8",
        "x-powered-by": "PHP/8.2.34",
    }
    found = passive_posture.header_findings(headers, https=True, status=200)
    titles = [f["title"] for f in found]
    assert "Missing HSTS on HTTPS response" in titles
    assert "Missing security header: x-frame-options" in titles
    assert "Missing security header: permissions-policy" in titles
    assert "Server version disclosed" in titles
    assert "X-Powered-By header disclosed" in titles
    assert "Missing security header: content-security-policy" not in titles

    cookies = passive_posture.cookie_findings(
        ["sid=abc; Path=/", "ok=1; Secure; HttpOnly; SameSite=Lax"],
        https=True,
    )
    cookie_titles = [f["title"] for f in cookies]
    assert "Cookie 'sid' missing HttpOnly flag" in cookie_titles
    assert "Cookie 'sid' missing Secure flag" in cookie_titles
    assert "Cookie 'sid' missing SameSite flag" in cookie_titles
    assert not any("Cookie 'ok'" in t for t in cookie_titles)


def test_x_frame_options_covered_by_csp_frame_ancestors():
    found = passive_posture.header_findings(
        {
            "content-security-policy": "frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        },
        https=True,
        status=200,
    )
    assert not any("x-frame-options" in f["title"] for f in found)


def test_mixed_content_active_vs_passive_and_clean_https():
    html = """
    <html>
      <script src="http://cdn.example.test/a.js"></script>
      <img src="http://cdn.example.test/a.png">
      <link rel="stylesheet" href="http://cdn.example.test/a.css">
      <iframe src="http://cdn.example.test/frame"></iframe>
    </html>
    """
    found = passive_posture.mixed_content_findings(PUBLIC_URL, "text/html", html)
    active = [f for f in found if f["check"]["kind"] == "active"]
    passive = [f for f in found if f["check"]["kind"] == "passive"]
    assert active and all(f["severity"] == "medium" for f in active)
    assert passive and all(f["severity"] == "low" for f in passive)
    clean = passive_posture.mixed_content_findings(
        PUBLIC_URL, "text/html", "<html><script src='https://cdn.example.test/a.js'></script></html>",
    )
    assert clean == []
    http_page = passive_posture.mixed_content_findings(
        "http://posture.example.test/", "text/html", html,
    )
    assert http_page == []


def test_dns_posture_spf_dmarc_caa_and_failure():
    _install_public_dns({
        (PUBLIC_HOST, dns_posture.QTYPE_TXT): _txt("v=spf1 +all"),
        (f"_dmarc.{PUBLIC_HOST}", dns_posture.QTYPE_TXT): _txt("v=DMARC1; p=none"),
        (PUBLIC_HOST, dns_posture.QTYPE_CAA): [],
    })
    posture = dns_posture.lookup_posture(PUBLIC_HOST)
    assert posture["spf"]["policy"] == "+all"
    assert posture["dmarc"]["policy"] == "none"
    assert posture["caa"]["present"] is False
    titles = [f["title"] for f in passive_posture.dns_findings(posture)]
    assert any("Permissive SPF" in t for t in titles)
    assert any("p=none" in t for t in titles)
    assert any("Missing CAA" in t for t in titles)

    _install_public_dns({
        (PUBLIC_HOST, dns_posture.QTYPE_TXT): _txt("v=spf1 -all"),
        (f"_dmarc.{PUBLIC_HOST}", dns_posture.QTYPE_TXT): _txt("v=DMARC1; p=reject"),
        (PUBLIC_HOST, dns_posture.QTYPE_CAA): _caa(),
    })
    good = dns_posture.lookup_posture(PUBLIC_HOST)
    good_titles = [f["title"] for f in passive_posture.dns_findings(good)]
    assert not any("Missing SPF" in t or "Permissive SPF" in t for t in good_titles)
    assert not any("Missing DMARC" in t for t in good_titles)
    assert not any("Missing CAA" in t for t in good_titles)

    _install_public_dns({})  # empty mapping -> missing records
    missing = dns_posture.lookup_posture(PUBLIC_HOST)
    missing_titles = [f["title"] for f in passive_posture.dns_findings(missing)]
    assert "Missing SPF record" in missing_titles
    assert "Missing DMARC record" in missing_titles

    def boom(*_a, **_k):
        raise TimeoutError("dns timeout")

    dns_posture.set_query(boom)
    failed = dns_posture.lookup_posture(PUBLIC_HOST)
    assert failed["spf"]["error"]
    fail_titles = [f["title"] for f in passive_posture.dns_findings(failed)]
    assert any("did not complete" in t for t in fail_titles)


# --- pipeline zero-probe guarantee ------------------------------------------

def test_tier1_pipeline_makes_zero_active_probe_calls(monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("Tier 1 invoked an active probe")

    monkeypatch.setattr(auth, "maybe_login", boom)
    monkeypatch.setattr(crawler, "map_site", boom)
    monkeypatch.setattr(exposed_paths, "run", boom)
    monkeypatch.setattr(injection, "run", boom)
    monkeypatch.setattr(verifier, "verify_all", boom)
    monkeypatch.setattr(recon, "scan", boom)
    monkeypatch.setattr(recon, "fetch", boom)
    monkeypatch.setattr(recon, "get", boom)
    monkeypatch.setattr(recon, "probe", boom)
    monkeypatch.setattr(recon, "send", boom)
    monkeypatch.setattr(recon, "post_brotli_json", boom)
    monkeypatch.setattr(recon, "_do", boom)
    monkeypatch.setattr(cve_client, "fetch_path", boom)
    monkeypatch.setattr(cve_client, "fetch_page", boom)
    monkeypatch.setattr(orchestrator.auth, "maybe_login", boom)
    monkeypatch.setattr(orchestrator.crawler, "map_site", boom)
    monkeypatch.setattr(orchestrator.verifier, "verify_all", boom)

    seen = []

    def handler(url):
        seen.append(url)
        if url.startswith("http://"):
            return _obs(url, status=301, location=PUBLIC_URL, headers={"location": PUBLIC_URL})
        return _obs(
            url,
            headers={
                "server": "nginx/1.31.8",
                "content-type": "text/html",
                "x-powered-by": "PHP/8.2.34",
            },
            body=b"<html><body>ok</body></html>",
            cookies=["sid=abc"],
        )

    _install_http(monkeypatch, handler)
    _install_tls({
        "ok": True, "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
        "not_after": "Jan  1 00:00:00 2099 GMT", "days_remaining": 400,
        "verify_error": "", "expired": False,
    })
    _install_public_dns({
        (PUBLIC_HOST, dns_posture.QTYPE_TXT): _txt("v=spf1 -all"),
        (f"_dmarc.{PUBLIC_HOST}", dns_posture.QTYPE_TXT): _txt("v=DMARC1; p=reject"),
        (PUBLIC_HOST, dns_posture.QTYPE_CAA): _caa(),
    })

    result = orchestrator.run_passive_scan(PUBLIC_URL, public_mode=True)
    assert result["mode"] == "tier1_passive"
    assert result.get("status") != "cancelled"
    assert result["ai_available"] is False
    # HTTPS target: one GET of the URL, plus one HTTP→HTTPS check. No other paths.
    assert seen[0] == PUBLIC_URL
    assert all(url.split("?")[0].rstrip("/").endswith(PUBLIC_HOST) or PUBLIC_HOST in url for url in seen)
    assert all("/admin" not in url and "/wp-" not in url and "/.env" not in url for url in seen)
    assert any("PHP" in (f.get("title") or "") or "nginx" in (f.get("title") or "").lower()
               or "Missing" in (f.get("title") or "") for f in result["findings"])
    assert "posture" in result


def test_tier1_http_target_records_https_redirect(monkeypatch):
    def handler(url):
        if url.startswith("http://"):
            return _obs(url, status=301, location=PUBLIC_URL, headers={"location": PUBLIC_URL})
        return _obs(url, headers={"content-type": "text/html", "strict-transport-security": "max-age=31536000"})

    _install_http(monkeypatch, handler)
    _install_tls({
        "ok": True, "version": "TLSv1.2", "cipher": "AES", "days_remaining": 90,
        "expired": False, "verify_error": "",
    })
    _install_public_dns()
    result = orchestrator.run_passive_scan(f"http://{PUBLIC_HOST}/", public_mode=True)
    assert result["posture"]["http_redirect"]["redirects_to_https"] is True


# --- public-mode toggle and API ---------------------------------------------

def test_public_tier1_off_by_default_blocks_unauthenticated_and_off_allowlist(monkeypatch):
    monkeypatch.delenv("VULNSWARM_PUBLIC_TIER1", raising=False)
    client = TestClient(main.app)
    denied = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    assert denied.status_code == 403

    token = _login(client)
    off_list = client.post(
        "/scan",
        json={"url": PUBLIC_URL, "mode": "tier1_passive"},
        headers=_auth(token),
    )
    assert off_list.status_code == 403
    assert "allowlist" in off_list.json()["detail"]

    tiers = client.get("/tiers")
    assert tiers.status_code == 200
    assert tiers.json()["public_tier1_enabled"] is False


def test_public_mode_requires_consent_blocks_ssrf_and_rate_limits(monkeypatch):
    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "1")
    monkeypatch.setenv("VULNSWARM_TIER1_PER_IP_LIMIT", "20")
    monkeypatch.setenv("VULNSWARM_TIER1_GLOBAL_LIMIT", "40")
    _install_public_dns()
    _install_http(monkeypatch, lambda url: _obs(url, headers={"content-type": "text/html"}))
    _install_tls({
        "ok": True, "version": "TLSv1.3", "cipher": "AES", "days_remaining": 90,
        "expired": False, "verify_error": "",
    })

    client = TestClient(main.app)
    missing = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": False})
    assert missing.status_code == 403

    for bad in (
        "http://127.0.0.1/",
        "http://localhost/",
        "http://169.254.169.254/",
        "https://[::1]/",
        "http://metadata.internal/",
        "ftp://posture.example.test/",
        "https://user:pass@posture.example.test/",
        "https://posture.example.test:8443/",
        "http://intranet/",
    ):
        res = client.post("/public/tier1/scan", json={"url": bad, "consent": True})
        assert res.status_code in (400, 403), bad

    def resolve_private(hostname):
        return ["10.0.0.8"]

    dns_posture.set_resolve_host(resolve_private)
    private = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    assert private.status_code == 403

    def resolve_meta(hostname):
        return ["169.254.169.254"]

    dns_posture.set_resolve_host(resolve_meta)
    meta = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    assert meta.status_code == 403

    def resolve_cgnat(hostname):
        return ["100.64.1.2"]

    dns_posture.set_resolve_host(resolve_cgnat)
    cgnat = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    assert cgnat.status_code == 403

    _install_public_dns()
    ok = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["mode"] == "tier1_passive"
    assert body["ai_available"] is False
    assert "posture" in body

    monkeypatch.setenv("VULNSWARM_TIER1_PER_IP_LIMIT", "2")
    tier1_guard.testing_reset()
    _install_public_dns()
    first = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    second = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    limited = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    assert first.status_code == 200
    assert second.status_code == 200
    assert limited.status_code == 429

    rows = [row for row in audit.recent(80) if row.get("kind") == "scan"]
    assert any(row.get("detail") == "consent" for row in rows)
    assert any(row.get("status") == "rejected" for row in rows)


def test_public_mode_blocks_redirect_to_private_host(monkeypatch):
    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "true")
    _install_public_dns(addresses={
        PUBLIC_HOST: [PUBLIC_IP],
        "evil.example.test": ["192.168.0.20"],
    })

    def handler(url):
        if PUBLIC_HOST in url and url.startswith("https://"):
            return _obs(
                url, status=302,
                location="https://evil.example.test/",
                headers={"location": "https://evil.example.test/"},
            )
        raise AssertionError(f"followed a redirect onto a blocked host: {url}")

    _install_http(monkeypatch, handler)
    _install_tls({"ok": True, "version": "TLSv1.3", "days_remaining": 90, "expired": False, "verify_error": ""})
    client = TestClient(main.app)
    res = client.post("/public/tier1/scan", json={"url": PUBLIC_URL, "consent": True})
    assert res.status_code == 403


def test_public_mode_still_blocks_tier2_off_allowlist(monkeypatch):
    monkeypatch.setenv("VULNSWARM_PUBLIC_TIER1", "1")
    client = TestClient(main.app)
    # Demo login is refused in public mode; a previously issued demo token is too.
    token = main.make_token("erwin@local")
    denied = client.post(
        "/scan",
        json={"url": PUBLIC_URL, "mode": "tier2_active"},
        headers=_auth(token),
    )
    assert denied.status_code == 403

    override = client.post(
        "/public/tier1/scan",
        json={"url": PUBLIC_URL, "consent": True, "mode": "tier2_active"},
    )
    assert override.status_code == 403

    stream = client.post(
        "/scan/stream",
        json={"url": PUBLIC_URL},
        headers=_auth(token),
    )
    assert stream.status_code == 403


def test_authenticated_scan_without_mode_still_runs_tier2(monkeypatch):
    seen = {}

    def fake(url, on_event=None, should_stop=None, run_id=None):
        seen["url"] = url
        return {
            "run_id": run_id or "run_ok",
            "auth": {"authenticated": False, "scheme": "none"},
            "fingerprint": {"stack": "unknown", "lang": "unknown"},
            "surface": {"pages": 1, "forms": 0, "params": 0},
            "units": 0,
            "specialists_run": [],
            "recon": {"status": 200, "server": "stub", "scanned_internal": False},
            "model": "test-model",
            "ai_available": False,
            "findings": [],
            "summary": {"total": 0, "confirmed": 0, "unverified": 0, "rejected": 0},
        }

    monkeypatch.setattr(orchestrator, "run_scan", fake)
    monkeypatch.setattr(main, "_rev_dns", lambda _host: "")
    client = TestClient(main.app)
    token = _login(client)
    res = client.post("/scan", json={"url": "http://127.0.0.1/"}, headers=_auth(token))
    assert res.status_code == 200
    assert seen["url"] == "http://127.0.0.1/"
    assert res.json()["mode"] == "tier2_active"


def test_authenticated_tier1_on_allowlist_does_not_need_public_toggle(monkeypatch):
    monkeypatch.delenv("VULNSWARM_PUBLIC_TIER1", raising=False)
    _install_http(
        monkeypatch,
        lambda url: _obs(url, headers={"server": "lab", "content-type": "text/html"}),
    )
    client = TestClient(main.app)
    token = _login(client)
    res = client.post(
        "/scan",
        json={"url": "http://127.0.0.1/", "mode": "tier1_passive"},
        headers=_auth(token),
    )
    assert res.status_code == 200, res.text
    assert res.json()["mode"] == "tier1_passive"
    assert res.json()["auth"]["authenticated"] is False


def test_ssrf_helpers_flag_special_ranges():
    assert tier1_guard.is_blocked_ip("127.0.0.1")
    assert tier1_guard.is_blocked_ip("10.1.2.3")
    assert tier1_guard.is_blocked_ip("192.168.1.9")
    assert tier1_guard.is_blocked_ip("169.254.169.254")
    assert tier1_guard.is_blocked_ip("100.64.0.1")
    assert tier1_guard.is_blocked_ip("::1")
    assert tier1_guard.is_blocked_ip("fd00:ec2::254")
    assert not tier1_guard.is_blocked_ip(PUBLIC_IP)
    with pytest.raises(tier1_guard.GuardError):
        tier1_guard.validate_public_url("https://127.0.0.1/")
