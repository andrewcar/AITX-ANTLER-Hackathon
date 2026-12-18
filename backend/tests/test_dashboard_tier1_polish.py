"""Public Tier 1 dashboard polish. These tests never contact a live host."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

import main


DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard" / "index.html"


def _html() -> str:
    return DASHBOARD.read_text(encoding="utf-8")


def _script(html: str) -> str:
    match = re.search(r"<script>(.*)</script>", html, re.S)
    assert match, "dashboard is missing its inline script"
    return match.group(1)


def _extract_function(script: str, name: str) -> str:
    needle = f"function {name}("
    start = script.find(needle)
    assert start >= 0, f"missing function {name}"
    brace = script.find("{", start)
    depth = 0
    for idx in range(brace, len(script)):
        char = script[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return script[start : idx + 1]
    raise AssertionError(f"unterminated function {name}")


def _run_node(source: str) -> str:
    node = shutil.which("node")
    assert node, "node is required to evaluate dashboard helpers"
    proc = subprocess.run(
        [node, "-e", source],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return proc.stdout


def test_root_serves_updated_dashboard_html():
    client = TestClient(main.app)
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers.get("content-type", "")
    body = res.text
    assert "SWARMAGEDDON" in body
    assert "What it checks" in body
    assert "What it never does" in body
    assert "Check Posture" in body
    assert 'id="scanConsent"' in body
    assert 'id="publicHero"' in body
    assert 'id="tierRoadmap"' in body


def test_public_tier1_hooks_hide_lab_chrome_and_normalize_hosts():
    html = _html()
    script = _script(html)
    assert "function publicLandingWithoutDemo()" in script
    assert "function applyPublicChrome()" in script
    hide_src = _extract_function(script, "applyPublicChrome")
    for token in ("api", "projectorBtn", "stopAll", "logout", "limits", "who", "labSection", "loginView", "activity", "tierControls"):
        assert token in hide_src
    assert ' $("loginView")' in script or '$("loginView")' in script
    assert '$("labSection")' in script
    assert '$("tierControls")' in script
    assert '$("activity")' in script
    assert "https://example.com" in script
    assert "Check Posture" in script
    assert "Free Tier 1 · Passive Only" in html

    helpers = "\n".join(
        [
            _extract_function(script, "normalizeTargetUrl"),
            """
            const cases = [
              ["  example.com  ", true, "https://example.com"],
              ["https://example.com", true, "https://example.com"],
              ["http://example.com/path", true, "http://example.com/path"],
              ["example.com", false, "http://example.com"],
              ["  http://127.0.0.1/lab ", false, "http://127.0.0.1/lab"],
            ];
            for (const [raw, publicCheck, expected] of cases) {
              const got = normalizeTargetUrl(raw, publicCheck);
              if (got !== expected) {
                throw new Error(JSON.stringify({ raw, publicCheck, got, expected }));
              }
            }
            console.log("ok");
            """,
        ]
    )
    assert "ok" in _run_node(helpers)

    assert "hidden until a signed-in lab session" in hide_src


def test_tier1_report_rendering_has_scorecard_groups_and_trust_labels():
    html = _html()
    script = _script(html)
    report_src = _extract_function(script, "tier1ReportHTML")
    posture_src = _extract_function(script, "postureHTML")
    card_src = _extract_function(script, "findingCardHTML")
    render_src = _extract_function(script, "renderResult")

    assert "Posture scorecard" in posture_src
    assert "TLS &amp; HTTPS" in posture_src
    assert "Security Headers" in posture_src
    assert "Email &amp; DNS Auth" in posture_src
    assert "Cookies &amp; Mixed Content" in posture_src
    assert "score" in posture_src

    assert "Critical / High" in report_src
    assert "Medium" in report_src
    assert "Low" in report_src
    assert "Info" in report_src
    assert "Passive check · 1 GET · zero active probes" in report_src
    assert "All clear" in report_src
    assert "How to fix" in card_src
    assert "What we observed" in card_src
    assert "Confirmed check" in card_src
    assert "Unconfirmed · Version advisory" in card_src
    assert "cannot confirm exploitability" in card_src

    assert "tier1ReportHTML" in render_src
    assert "tier1_passive" in render_src
    assert "surface:" in render_src
    assert "rule-based (AI off)" in render_src
    assert "surface:" not in report_src
    assert "rule-based (AI off)" not in report_src
    assert "auth:" not in report_src

    helpers = "\n".join(
        [
            'const SEVS = ["critical", "high", "medium", "low", "info"];',
            'const SEV_LABEL = { critical: "CRITICAL", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" };',
            'const sevOf = (s) => { s = String(s || "info").toLowerCase(); return SEVS.includes(s) ? s : "info"; };',
            'const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",\'"\':"&quot;"}[c]));',
            "let publicMode = true;",
            _extract_function(script, "isVersionAdvisory"),
            _extract_function(script, "findingTrust"),
            _extract_function(script, "severityCounts"),
            _extract_function(script, "postureGrade"),
            _extract_function(script, "headerTone"),
            _extract_function(script, "tlsTone"),
            _extract_function(script, "dnsTone"),
            _extract_function(script, "cookieTone"),
            posture_src,
            card_src,
            report_src,
            """
            const sample = {
              mode: "tier1_passive",
              target: "https://example.com/",
              findings: [
                { severity: "medium", layer: "config", title: "Missing HSTS on HTTPS response",
                  evidence: "HTTP 200 response had no strict-transport-security header",
                  fix: "Set Strict-Transport-Security.", verdict: "unverified" },
                { severity: "high", layer: "config", title: "PHP CVE-2026-109618 version appears vulnerable (unconfirmed)",
                  evidence: "X-Powered-By: PHP/8.2.12", fix: "Upgrade PHP.", verdict: "unverified",
                  verify_note: "passive banner observation; not re-fetched" },
              ],
              posture: {
                tls: { version: "TLSv1.3", cipher: "TLS_AES_128_GCM_SHA256", ok: true },
                headers: { score: "4/6", present: ["a", "b", "c", "d"], missing: ["x-frame-options", "permissions-policy"] },
                dns: { spf: { present: true, policy: "-all" }, dmarc: { present: true, policy: "reject" }, caa: { present: true } },
                mixed_content: [],
                http_redirect: { redirects_to_https: true },
              },
            };
            const html = tier1ReportHTML("example.com", sample);
            const needed = [
              "Posture scorecard", "TLS &amp; HTTPS", "Security Headers", "4/6",
              "Email &amp; DNS Auth", "Cookies &amp; Mixed Content", "Critical / High",
              "Confirmed check", "Unconfirmed · Version advisory", "How to fix",
              "Passive check · 1 GET · zero active probes",
            ];
            for (const token of needed) {
              if (!html.includes(token)) throw new Error("missing " + token);
            }
            if (html.includes("surface:") || html.includes("rule-based (AI off)") || html.includes("triage:")) {
              throw new Error("tier 1 report leaked internal debug stats");
            }
            const empty = tier1ReportHTML("example.com", { mode: "tier1_passive", findings: [], posture: sample.posture });
            if (!empty.includes("All clear")) throw new Error("missing all-clear empty state");
            const grade = postureGrade(sample);
            if (!["A", "B", "C", "D", "F"].includes(grade.grade)) throw new Error("grade missing");
            console.log(JSON.stringify({ grade: grade.grade, score: grade.score }));
            """,
        ]
    )
    payload = json.loads(_run_node(helpers).strip().splitlines()[-1])
    assert payload["grade"] in {"A", "B", "C", "D", "F"}
    assert 0 <= payload["score"] <= 100


def test_inline_dashboard_script_parses():
    html = _html()
    script = _script(html)
    node = shutil.which("node")
    assert node, "node is required to syntax-check the dashboard script"
    proc = subprocess.run(
        [node, "--check", "-"],
        input=script,
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
