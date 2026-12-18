"""Tier 1 passive posture checks.

Reads one already-fetched HTTP response, one TLS snapshot, and public DNS
records. Never crawls, never logs in, never requests extra paths, never
re-fetches for verification.
"""
from __future__ import annotations

import datetime as dt
import re
import socket
import ssl
from html.parser import HTMLParser
from urllib.parse import urlparse

import control
from agents.config_headers import HEADER_FIX

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

_WEAK_TLS = {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"}
_HSTS_MIN_AGE = 15552000  # 180 days

# Injectable TLS inspector for tests: (host, port, timeout) -> dict
_tls_inspect_impl = None


def set_tls_inspect(fn) -> None:
    global _tls_inspect_impl
    _tls_inspect_impl = fn


def testing_reset() -> None:
    set_tls_inspect(None)


def _finding(*, layer, severity, title, evidence, fix, check, verdict="unverified") -> dict:
    return {
        "layer": layer,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "fix": fix,
        "source": "deterministic",
        "check": check,
        "verified": verdict == "confirmed",
        "verdict": verdict,
        "verify_note": "observed on the passive snapshot; not re-fetched",
    }


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """One TLS handshake. Verification errors are recorded, never raised."""
    if _tls_inspect_impl is not None:
        return dict(_tls_inspect_impl(host, port, timeout))
    snapshot = {
        "ok": False,
        "host": host,
        "port": port,
        "version": "",
        "cipher": "",
        "not_after": "",
        "not_before": "",
        "subject": "",
        "issuer": "",
        "san": [],
        "verify_error": "",
        "error": "",
        "expired": False,
        "days_remaining": None,
        "hostname_ok": None,
    }
    control.checkpoint()
    pem_cert = None
    verified = False
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                verified = True
                snapshot["version"] = tls.version() or ""
                cipher = tls.cipher()
                snapshot["cipher"] = cipher[0] if cipher else ""
                pem_cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        snapshot["verify_error"] = str(e) or type(e).__name__
    except Exception as e:
        snapshot["error"] = f"{type(e).__name__}: {e}"
        snapshot["verify_error"] = snapshot["verify_error"] or snapshot["error"]

    if pem_cert is None:
        # Verification failed or the first handshake did not yield a cert.
        # One inspect-only handshake so expiry / hostname can still be reported.
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    snapshot["version"] = snapshot["version"] or (tls.version() or "")
                    cipher = tls.cipher()
                    snapshot["cipher"] = snapshot["cipher"] or (cipher[0] if cipher else "")
                    pem_cert = tls.getpeercert()
                    der = tls.getpeercert(binary_form=True)
                    if (not pem_cert) and der:
                        pem_cert = _decode_der_cert(der)
        except Exception as e:
            if not snapshot["error"]:
                snapshot["error"] = f"{type(e).__name__}: {e}"
            return snapshot

    snapshot["ok"] = verified and not snapshot["verify_error"]
    snapshot["hostname_ok"] = verified
    if isinstance(pem_cert, dict) and pem_cert:
        snapshot["not_after"] = pem_cert.get("notAfter") or ""
        snapshot["not_before"] = pem_cert.get("notBefore") or ""
        snapshot["subject"] = _name_tuple(pem_cert.get("subject"))
        snapshot["issuer"] = _name_tuple(pem_cert.get("issuer"))
        snapshot["san"] = [
            value for kind, value in (pem_cert.get("subjectAltName") or []) if kind == "DNS"
        ]
        remaining = _days_remaining(snapshot["not_after"])
        snapshot["days_remaining"] = remaining
        snapshot["expired"] = remaining is not None and remaining < 0
        if snapshot["san"] and host.lower() not in {n.lower() for n in snapshot["san"]}:
            # Wildcard: *.example.test matches foo.example.test
            if not _host_matches_san(host, snapshot["san"]):
                snapshot["hostname_ok"] = False
                snapshot["verify_error"] = snapshot["verify_error"] or "hostname mismatch"
    return snapshot


def _decode_der_cert(der: bytes) -> dict:
    """Decode a DER certificate with the stdlib helper used by CPython tests."""
    import os
    import tempfile

    pem = ssl.DER_cert_to_PEM_cert(der)
    path = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(pem)
            path = fh.name
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _name_tuple(value) -> str:
    if not value:
        return ""
    parts = []
    for rdn in value:
        for key, val in rdn:
            parts.append(f"{key}={val}")
    return ", ".join(parts)


def _parse_cert_time(raw: str) -> dt.datetime | None:
    if not raw:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            parsed = dt.datetime.strptime(raw, fmt)
            return parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def _days_remaining(not_after: str) -> int | None:
    parsed = _parse_cert_time(not_after)
    if parsed is None:
        return None
    now = dt.datetime.now(dt.timezone.utc)
    return int((parsed - now).total_seconds() // 86400)


def _host_matches_san(host: str, names: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for name in names:
        pattern = name.lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]  # .example.test
            if host.endswith(suffix) and host.count(".") == pattern.count("."):
                return True
    return False


def tls_findings(snapshot: dict) -> list[dict]:
    findings: list[dict] = []
    if not snapshot:
        return findings
    version = snapshot.get("version") or ""
    if version in _WEAK_TLS or version.startswith("TLSv1.0") or version.startswith("TLSv1.1"):
        sev = "high" if "1.0" in version or version in {"TLSv1", "SSLv3", "SSLv2"} else "medium"
        findings.append(_finding(
            layer="transport",
            severity=sev,
            title=f"Weak TLS protocol detected: {version or 'unknown'}",
            evidence=f"TLS handshake negotiated {version or 'an unknown protocol'}",
            fix="Disable TLS 1.0 and TLS 1.1. Prefer TLS 1.2+ and TLS 1.3.",
            check={"type": "tls_version", "version": version},
        ))
    elif version:
        findings.append(_finding(
            layer="transport",
            severity="info",
            title=f"TLS protocol {version}",
            evidence=f"TLS handshake negotiated {version}; cipher {snapshot.get('cipher') or 'unknown'}",
            fix="Keep TLS 1.2+ enabled and prefer TLS 1.3.",
            check={"type": "tls_version", "version": version},
            verdict="confirmed",
        ))
    if snapshot.get("expired"):
        findings.append(_finding(
            layer="transport",
            severity="high",
            title="TLS certificate is expired",
            evidence=f"Certificate notAfter={snapshot.get('not_after')}",
            fix="Renew the TLS certificate immediately.",
            check={"type": "tls_expiry", "state": "expired"},
        ))
    else:
        days = snapshot.get("days_remaining")
        if isinstance(days, int) and days <= 14:
            findings.append(_finding(
                layer="transport",
                severity="medium",
                title="TLS certificate expires within 14 days",
                evidence=f"Certificate notAfter={snapshot.get('not_after')} ({days} days remaining)",
                fix="Renew the TLS certificate before it expires.",
                check={"type": "tls_expiry", "state": "14d"},
            ))
        elif isinstance(days, int) and days <= 30:
            findings.append(_finding(
                layer="transport",
                severity="low",
                title="TLS certificate expires within 30 days",
                evidence=f"Certificate notAfter={snapshot.get('not_after')} ({days} days remaining)",
                fix="Renew the TLS certificate before it expires.",
                check={"type": "tls_expiry", "state": "30d"},
            ))
    if snapshot.get("verify_error"):
        findings.append(_finding(
            layer="transport",
            severity="high",
            title="TLS certificate verification failed",
            evidence=str(snapshot.get("verify_error")),
            fix="Serve a certificate from a trusted CA that matches the hostname.",
            check={"type": "tls_verify"},
        ))
    elif snapshot.get("error") and not snapshot.get("version"):
        findings.append(_finding(
            layer="transport",
            severity="medium",
            title="TLS handshake failed",
            evidence=str(snapshot.get("error")),
            fix="Confirm the host serves HTTPS with a valid certificate.",
            check={"type": "tls_error"},
        ))
    return findings


def header_findings(headers: dict, *, https: bool, status: int) -> list[dict]:
    raw = {str(k).lower(): v for k, v in (headers or {}).items()}
    findings: list[dict] = []
    for header in SECURITY_HEADERS:
        if header in raw and str(raw.get(header) or "").strip():
            continue
        if header == "x-frame-options":
            csp = str(raw.get("content-security-policy") or "")
            if re.search(r"frame-ancestors\s+", csp, re.I):
                continue
        severity = "low"
        title = f"Missing security header: {header}"
        evidence = f"HTTP {status} response had no '{header}' header"
        if header == "strict-transport-security" and https:
            severity = "medium"
            title = "Missing HSTS on HTTPS response"
        findings.append(_finding(
            layer="config",
            severity=severity,
            title=title,
            evidence=evidence,
            fix=HEADER_FIX.get(header, f"Set the '{header}' response header."),
            check={"type": "missing_header", "header": header},
        ))
    hsts = str(raw.get("strict-transport-security") or "")
    if https and hsts:
        match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if not match or int(match.group(1)) < _HSTS_MIN_AGE:
            findings.append(_finding(
                layer="config",
                severity="low",
                title="Weak HSTS max-age",
                evidence=f"Strict-Transport-Security: {hsts}",
                fix="Set Strict-Transport-Security with max-age of at least 15552000 (180 days).",
                check={"type": "weak_hsts"},
            ))
    xcto = str(raw.get("x-content-type-options") or "").lower()
    if "x-content-type-options" in raw and "nosniff" not in xcto:
        findings.append(_finding(
            layer="config",
            severity="low",
            title="X-Content-Type-Options is not nosniff",
            evidence=f"X-Content-Type-Options: {raw.get('x-content-type-options')}",
            fix="Set X-Content-Type-Options: nosniff.",
            check={"type": "xcto"},
        ))
    xfo = str(raw.get("x-frame-options") or "").split(",")[0].strip().lower()
    if xfo and xfo not in {"deny", "sameorigin"}:
        csp = str(raw.get("content-security-policy") or "")
        if not re.search(r"frame-ancestors\s+", csp, re.I):
            findings.append(_finding(
                layer="config",
                severity="low",
                title="X-Frame-Options is not DENY or SAMEORIGIN",
                evidence=f"X-Frame-Options: {raw.get('x-frame-options')}",
                fix="Set X-Frame-Options: DENY (or a CSP frame-ancestors policy).",
                check={"type": "xfo"},
            ))
    server = str(raw.get("server") or "")
    if server and re.search(r"\d", server):
        findings.append(_finding(
            layer="info",
            severity="info",
            title="Server version disclosed",
            evidence=f"Server: {server}",
            fix="Suppress version details in the Server header.",
            check={"type": "server_version"},
        ))
    powered = str(raw.get("x-powered-by") or "")
    if powered:
        findings.append(_finding(
            layer="info",
            severity="info",
            title="X-Powered-By header disclosed",
            evidence=f"X-Powered-By: {powered}",
            fix="Remove the X-Powered-By header.",
            check={"type": "x_powered_by"},
        ))
    return findings


def cookie_findings(set_cookie: list[str], *, https: bool) -> list[dict]:
    findings: list[dict] = []
    for raw in set_cookie or []:
        low = raw.lower()
        name = raw.split("=", 1)[0].strip()
        flags = [("httponly", "HttpOnly", "medium"), ("samesite", "SameSite", "low")]
        if https:
            flags.insert(1, ("secure", "Secure", "low"))
        else:
            flags.insert(1, ("secure", "Secure", "low"))
        for token, label, severity in flags:
            if token not in low:
                findings.append(_finding(
                    layer="cookie",
                    severity=severity,
                    title=f"Cookie '{name}' missing {label} flag",
                    evidence=f"Set-Cookie: {raw}",
                    fix=f"Add the {label} attribute to the '{name}' cookie.",
                    check={"type": "cookie_flag", "cookie": name, "flag": token},
                ))
    return findings


class _MixedParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hits: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag, attrs):
        mapping = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        candidates: list[tuple[str, str]] = []
        if tag in {"script", "img", "iframe", "audio", "video", "source", "embed", "object"}:
            attr = "data" if tag == "object" else "src"
            if mapping.get(attr):
                candidates.append((attr, mapping[attr]))
        if tag == "link" and mapping.get("href"):
            candidates.append(("href", mapping["href"]))
        if tag == "form" and mapping.get("action"):
            candidates.append(("action", mapping["action"]))
        rel = mapping.get("rel", "").lower()
        for attr, value in candidates:
            if value.strip().lower().startswith("http://"):
                kind = "active" if _is_active_mixed(tag, rel) else "passive"
                self.hits.append((kind, tag, value.strip()))


def _is_active_mixed(tag: str, rel: str) -> bool:
    if tag in {"script", "iframe", "object", "embed"}:
        return True
    if tag == "link" and "stylesheet" in rel:
        return True
    return False


def mixed_content_findings(page_url: str, content_type: str, body: str) -> list[dict]:
    parsed = urlparse(page_url or "")
    if parsed.scheme != "https":
        return []
    ctype = (content_type or "").lower()
    text = body or ""
    if "html" not in ctype and not text.lstrip()[:32].lower().startswith(("<!doctype", "<html")):
        return []
    parser = _MixedParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return []
    findings = []
    seen = set()
    for kind, tag, value in parser.hits:
        key = (kind, tag, value)
        if key in seen:
            continue
        seen.add(key)
        severity = "medium" if kind == "active" else "low"
        findings.append(_finding(
            layer="transport",
            severity=severity,
            title=f"{kind.capitalize()} mixed content: {tag} loads http://",
            evidence=f"<{tag}> references {value} on an HTTPS page",
            fix="Serve every subresource over HTTPS.",
            check={"type": "mixed_content", "kind": kind, "tag": tag, "url": value},
        ))
    return findings


def dns_findings(posture: dict) -> list[dict]:
    findings: list[dict] = []
    spf = posture.get("spf") or {}
    if spf.get("error"):
        findings.append(_finding(
            layer="dns",
            severity="info",
            title="SPF lookup did not complete",
            evidence=f"DNS error: {spf.get('error')}",
            fix="Retry the posture check when DNS is reachable.",
            check={"type": "dns_error", "record": "spf"},
        ))
    elif not spf.get("present"):
        findings.append(_finding(
            layer="dns",
            severity="medium",
            title="Missing SPF record",
            evidence=f"No TXT record starting with v=spf1 at {posture.get('domain')}",
            fix="Publish an SPF TXT record that ends with -all or ~all.",
            check={"type": "spf", "policy": "missing"},
        ))
    elif spf.get("policy") in {"+all", "?all"}:
        findings.append(_finding(
            layer="dns",
            severity=spf.get("severity") or "medium",
            title=f"Permissive SPF policy ({spf.get('policy')})",
            evidence=spf.get("record") or "",
            fix="Replace +all / ?all with ~all or -all after authorizing senders.",
            check={"type": "spf", "policy": spf.get("policy")},
        ))
    elif spf.get("policy") == "~all":
        findings.append(_finding(
            layer="dns",
            severity="low",
            title="SPF uses softfail (~all)",
            evidence=spf.get("record") or "",
            fix="Consider tightening SPF to -all once mail flow is confirmed.",
            check={"type": "spf", "policy": "~all"},
        ))

    dmarc = posture.get("dmarc") or {}
    domain = posture.get("domain") or ""
    if dmarc.get("error"):
        findings.append(_finding(
            layer="dns",
            severity="info",
            title="DMARC lookup did not complete",
            evidence=f"DNS error: {dmarc.get('error')}",
            fix="Retry the posture check when DNS is reachable.",
            check={"type": "dns_error", "record": "dmarc"},
        ))
    elif not dmarc.get("present"):
        findings.append(_finding(
            layer="dns",
            severity="medium",
            title="Missing DMARC record",
            evidence=f"No TXT record starting with v=DMARC1 at _dmarc.{domain}",
            fix="Publish a DMARC record and move toward p=quarantine or p=reject.",
            check={"type": "dmarc", "policy": "missing"},
        ))
    elif dmarc.get("policy") == "none":
        findings.append(_finding(
            layer="dns",
            severity="low",
            title="DMARC policy is monitoring-only (p=none)",
            evidence=dmarc.get("record") or "",
            fix="Move DMARC from p=none to p=quarantine or p=reject after reviewing reports.",
            check={"type": "dmarc", "policy": "none"},
        ))

    caa = posture.get("caa") or {}
    if caa.get("error"):
        findings.append(_finding(
            layer="dns",
            severity="info",
            title="CAA lookup did not complete",
            evidence=f"DNS error: {caa.get('error')}",
            fix="Retry the posture check when DNS is reachable.",
            check={"type": "dns_error", "record": "caa"},
        ))
    elif not caa.get("present"):
        findings.append(_finding(
            layer="dns",
            severity="low",
            title="Missing CAA record",
            evidence=f"No CAA records at {domain}",
            fix="Publish CAA records naming the certificate authorities you use.",
            check={"type": "caa", "present": False},
        ))
    return findings


def http_redirect_findings(info: dict) -> list[dict]:
    findings: list[dict] = []
    if not info:
        return findings
    if info.get("plaintext") and not info.get("redirects_to_https"):
        findings.append(_finding(
            layer="transport",
            severity="medium",
            title="Site serves plaintext HTTP without redirecting to HTTPS",
            evidence=info.get("evidence") or "HTTP response did not redirect to HTTPS",
            fix="Redirect HTTP to HTTPS with a 301 or 308 and enable HSTS.",
            check={"type": "http_https_redirect", "ok": False},
        ))
    elif info.get("redirects_to_https") and not info.get("permanent"):
        findings.append(_finding(
            layer="transport",
            severity="low",
            title="HTTP redirects to HTTPS without a permanent 301/308",
            evidence=info.get("evidence") or "",
            fix="Use a 301 or 308 redirect from HTTP to HTTPS.",
            check={"type": "http_https_redirect", "ok": False},
        ))
    return findings


def posture_summary(*, tls: dict, headers: dict, dns: dict, mixed: list, redirect: dict) -> dict:
    raw = {str(k).lower(): v for k, v in (headers or {}).items()}
    present = [h for h in SECURITY_HEADERS if str(raw.get(h) or "").strip()]
    return {
        "tls": {
            "version": (tls or {}).get("version") or "",
            "cipher": (tls or {}).get("cipher") or "",
            "not_after": (tls or {}).get("not_after") or "",
            "days_remaining": (tls or {}).get("days_remaining"),
            "verify_error": (tls or {}).get("verify_error") or "",
            "ok": bool((tls or {}).get("ok")),
        },
        "headers": {
            "present": present,
            "missing": [h for h in SECURITY_HEADERS if h not in present],
            "score": f"{len(present)}/{len(SECURITY_HEADERS)}",
        },
        "dns": dns or {},
        "mixed_content": mixed or [],
        "http_redirect": redirect or {},
    }
