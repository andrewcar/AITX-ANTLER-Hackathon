"""
Orchestrator — the synchronized swarm.

Phases run as barriers (each completes before the next):

  AUTH   one shared session; log in if we recognize the target
  MAP    crawler discovers the site's sections
  PLAN   planner pairs sections with relevant specialists -> work units
  SWARM  specialists run the units IN PARALLEL, all writing to one shared context
  VERIFY verifier re-confirms every finding against a fresh observation
  REPORT reporter dedupes, ranks, summarizes

run_scan(url) is the blocking call behind POST /scan. Pass on_event to receive
JSON-ready snapshots as the scan moves (POST /scan/stream). Pass should_stop to
abandon the scan when the listener disconnects or the kill switch fires. The
flag is checked before every outbound request, not only between phases.
Neither argument changes the dict returned by a scan that runs to completion.

Breadth = register a specialist in SPECIALISTS and have the planner emit units for it.
Scale = replace the thread pool / in-process context with a Redis queue + worker
processes across machines; the phase logic is unchanged.
"""
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import auth
import control
import crawler
import fingerprint
import llm
import recon
import reporter
import verifier
from agents import config_headers, exposed_paths, injection
from agents.cve_checks import plan_passive_units, run as run_cve_check
from context import ScanContext
from planner import plan

SPECIALISTS = {
    "config_headers": config_headers.run,
    "exposed_paths": exposed_paths.run,
    "injection": injection.run,
    # CVE registry. The section's check_id selects the advisory; several
    # advisories share one specialist name.
    "misconfig": run_cve_check,
    "recon": run_cve_check,
    "auth": run_cve_check,
    "secrets": run_cve_check,
}

MAX_WORKERS = 8  # parallel specialists in the SWARM phase

PHASES = ("AUTH", "MAP", "PLAN", "SWARM", "VERIFY", "REPORT")
PASSIVE_PHASES = ("FETCH", "POSTURE", "REPORT")


def run_scan(url: str, on_event=None, should_stop=None, run_id: str | None = None) -> dict:
    """Run the barrier pipeline. See the module docstring for on_event / should_stop.

    on_event is invoked from the scan thread and from swarm worker threads. It
    must be thread-safe. Payloads are snapshots: later verification mutates the
    finding dicts in the context, not the events already emitted.
    """
    run_id = run_id or ("run_" + _new_run_suffix())
    lease = control.current_lease()
    seq = {"n": 0}
    seq_lock = threading.Lock()

    def emit(kind: str, **data):
        if on_event is None:
            return
        on_event({"type": kind, "ts": time.time(), **data})

    def phase(name: str, status: str, detail: dict | None = None):
        body = {"phase": name, "status": status}
        if detail:
            body["detail"] = detail
        emit("phase", **body)

    def next_id() -> int:
        with seq_lock:
            seq["n"] += 1
            return seq["n"]

    def stopped() -> bool:
        if lease is not None and lease.stopped():
            return True
        if control.stopped():
            return True
        return bool(should_stop and should_stop())

    def cancelled() -> dict:
        emit(
            "scan_complete",
            status="cancelled",
            run_id=run_id,
            target=url,
            summary={"total": 0, "confirmed": 0, "unverified": 0, "rejected": 0},
            findings=[],
            recon={"status": None, "server": "", "scanned_internal": False},
        )
        return {"run_id": run_id, "status": "cancelled"}

    def _pipeline() -> dict:
        emit("scan_started", url=url, run_id=run_id, agents=list(SPECIALISTS))
        if stopped():
            return cancelled()

        # AUTH — one shared session; log in if we recognize the target
        phase("AUTH", "started")
        session = recon.Session()
        with control.agent("auth"):
            auth_result = auth.maybe_login(url, session)
        phase("AUTH", "finished", {
            "authenticated": bool(auth_result.get("authenticated")),
            "scheme": auth_result.get("scheme") or "none",
            "note": auth_result.get("note") or "",
        })
        if stopped():
            return cancelled()

        # MAP — recon + crawl AS the logged-in session
        phase("MAP", "started")
        with control.agent("crawler"):
            root = recon.scan(url, session)
            ctx = ScanContext(url=url, recon_root=root, session=session, auth=auth_result, run_id=run_id)
            ctx.surface = crawler.map_site(url, session)
        ctx.fingerprint = fingerprint.detect(root, ctx.surface)
        surface_counts = {
            "pages": len(ctx.surface.get("pages", [])),
            "forms": len(ctx.surface.get("forms", [])),
            "params": len(ctx.surface.get("params", [])),
        }
        phase("MAP", "finished", {
            **surface_counts,
            "status": root.get("status"),
            "server": root.get("server") or "",
            "stack": ctx.fingerprint.get("stack") or "unknown",
            "lang": ctx.fingerprint.get("lang") or "unknown",
        })
        if stopped():
            return cancelled()

        # PLAN
        phase("PLAN", "started")
        units = plan(ctx)
        for i, unit in enumerate(units):
            unit.setdefault("id", f"u{i:03d}")
        counts = Counter(u["specialist"] for u in units)
        by_agent = {name: counts[name] for name in _agent_order(counts)}
        phase("PLAN", "finished", {"units": len(units), "by_agent": by_agent})
        if stopped():
            return cancelled()

        # SWARM — run units in parallel; each specialist appends to the shared context
        phase("SWARM", "started", {"units": len(units), "agents": list(by_agent)})

        def _run_unit(unit):
            with control.scope(lease):
                agent_name = unit["specialist"]
                with control.agent(agent_name):
                    if stopped():
                        return
                    section = unit.get("section") if isinstance(unit.get("section"), dict) else {}
                    unit_id = unit.get("id") or ""
                    label = _section_label(section)
                    brief = _section_brief(section)
                    emit(
                        "agent",
                        agent=agent_name,
                        status="started",
                        unit_id=unit_id,
                        section=brief,
                        label=label,
                    )
                    fn = SPECIALISTS.get(agent_name)
                    found: list = []
                    error = None
                    if not fn:
                        error = "unknown_specialist"
                    else:
                        try:
                            found = fn(section, ctx) or []
                            ctx.add(found, agent=agent_name, section=section)
                        except control.ScanStopped:
                            found = []
                            error = "stopped"
                        except Exception as e:
                            found = []
                            error = type(e).__name__
                        else:
                            for item in found:
                                if not isinstance(item, dict):
                                    continue
                                sid = next_id()
                                item["_stream_id"] = sid
                                emit("finding", unit_id=unit_id, **_public_finding(item, sid, label))
                    done = {
                        "agent": agent_name,
                        "status": "finished",
                        "unit_id": unit_id,
                        "section": brief,
                        "label": label,
                        "findings": len(found),
                    }
                    if error:
                        done["error"] = error
                    emit("agent", **done)

        pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
        try:
            futures = [pool.submit(_run_unit, unit) for unit in units]
            for fut in futures:
                if stopped():
                    break
                fut.result()
        finally:
            # cancel_futures drops units that have not started. In-flight units
            # see the stop flag on their next outbound request and return.
            pool.shutdown(wait=True, cancel_futures=True)

        phase("SWARM", "finished", {"findings": len(ctx.findings)})
        if stopped():
            return cancelled()

        # VERIFY
        phase("VERIFY", "started")

        def _on_verdict(finding: dict):
            emit(
                "verdict",
                stream_id=finding.get("_stream_id"),
                verdict=finding.get("verdict") or "unverified",
                verified=bool(finding.get("verified")),
                verify_note=finding.get("verify_note") or "",
                severity=str(finding.get("severity") or "info").lower(),
                title=finding.get("title") or "",
                agent=finding.get("agent") or "",
            )

        with control.agent("verifier"):
            verified = verifier.verify_all(ctx.findings, url, session, on_verdict=_on_verdict)
        tally = {"confirmed": 0, "unverified": 0, "rejected": 0}
        for finding in verified:
            bucket = finding.get("verdict") or "unverified"
            tally[bucket] = tally.get(bucket, 0) + 1
        phase("VERIFY", "finished", tally)
        if stopped():
            return cancelled()

        # REPORT
        phase("REPORT", "started")
        rep = reporter.report(verified)
        phase("REPORT", "finished", rep["summary"])

        specialists_run = sorted({u["specialist"] for u in units})
        result = {
            "run_id": ctx.run_id,
            "auth": ctx.auth,
            "fingerprint": ctx.fingerprint,
            "surface": surface_counts,
            "units": len(units),
            "specialists_run": specialists_run,
            "recon": {
                "status": root["status"],
                "server": root["server"],
                "scanned_internal": root["scanned_internal"],
            },
            "model": llm.MODEL,
            "ai_available": llm.available(),
            **rep,
        }
        emit("scan_complete", status="complete", target=url, **result)
        return result

    try:
        return _pipeline()
    except control.ScanStopped:
        return cancelled()


def run_passive_scan(
    url: str,
    on_event=None,
    should_stop=None,
    run_id: str | None = None,
    *,
    public_mode: bool = False,
    validate_hop=None,
) -> dict:
    """Tier 1 passive posture pipeline. Zero crawl, login, injection, or re-fetch.

    FETCH    one GET of the requested URL (bounded redirects), optional HTTP→HTTPS
             check, one TLS handshake for HTTPS, public DNS for SPF/DMARC/CAA
    POSTURE  headers, cookies, mixed content, TLS/DNS findings, passive CVE banners
    REPORT   dedupe and rank — findings come from the snapshot, not a second fetch
    """
    import dns_posture
    import passive_http
    import tier1_guard
    from agents import passive_posture
    from urllib.parse import urlparse

    run_id = run_id or ("run_" + _new_run_suffix())
    lease = control.current_lease()
    seq = {"n": 0}

    def emit(kind: str, **data):
        if on_event is None:
            return
        on_event({"type": kind, "ts": time.time(), **data})

    def phase(name: str, status: str, detail: dict | None = None):
        body = {"phase": name, "status": status}
        if detail:
            body["detail"] = detail
        emit("phase", **body)

    def next_id() -> int:
        seq["n"] += 1
        return seq["n"]

    def stopped() -> bool:
        if lease is not None and lease.stopped():
            return True
        if control.stopped():
            return True
        return bool(should_stop and should_stop())

    def cancelled() -> dict:
        emit(
            "scan_complete",
            status="cancelled",
            run_id=run_id,
            target=url,
            mode="tier1_passive",
            summary={"total": 0, "confirmed": 0, "unverified": 0, "rejected": 0},
            findings=[],
            recon={"status": None, "server": "", "scanned_internal": False},
            posture={},
        )
        return {"run_id": run_id, "status": "cancelled", "mode": "tier1_passive"}

    def _validate_hop(next_url: str) -> None:
        if validate_hop is not None:
            validate_hop(next_url)
            return
        if public_mode:
            tier1_guard.check_redirect_url(next_url)
            return
        parsed = urlparse(next_url)
        if parsed.scheme not in ("http", "https"):
            raise tier1_guard.GuardError(403, "redirect to a non-http(s) URL was refused", "redirect")
        import main
        try:
            main.allowlisted_host(next_url)
        except main.ScopeError as e:
            raise tier1_guard.GuardError(403, str(e), "allowlist")

    def _pipeline() -> dict:
        emit(
            "scan_started",
            url=url,
            run_id=run_id,
            mode="tier1_passive",
            agents=["passive_posture", "dns", "tls", "passive_cve"],
        )
        if stopped():
            return cancelled()

        phase("FETCH", "started")
        parsed = urlparse(url)
        host = parsed.hostname or ""
        findings: list[dict] = []

        def _mark(items, agent):
            out = []
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                item = dict(item)
                item.setdefault("agent", agent)
                sid = next_id()
                item["_stream_id"] = sid
                emit("finding", **_public_finding(item, sid, item.get("section") or ""))
                out.append(item)
            return out

        with control.agent("fetch"):
            observed = passive_http.fetch_following(url, _validate_hop)
        final_url = observed.get("final_url") or url
        final_parsed = urlparse(final_url)
        body_bytes = observed.get("body") or b""
        if isinstance(body_bytes, str):
            body_text = body_bytes
            body_bytes = body_text.encode("utf-8", "replace")
        else:
            body_text = body_bytes.decode("utf-8", "replace")
        headers = observed.get("headers") or {}
        status = int(observed.get("status") or 0)

        redirect_info = {}
        hops = observed.get("hops") or []
        if parsed.scheme == "http":
            redirected_https = final_parsed.scheme == "https"
            first_status = int((hops[0] or {}).get("status") or 0) if hops else status
            redirect_info = {
                "http_url": url,
                "status": first_status,
                "location": final_url if redirected_https else "",
                "redirects_to_https": redirected_https,
                "permanent": redirected_https and first_status in {301, 308},
                "plaintext": (not redirected_https) and status != 0,
                "evidence": f"GET {url} -> final {final_url} (HTTP {status})",
            }
        elif parsed.scheme == "https":
            try:
                redirect_info = passive_http.http_https_redirect_check(url, _validate_hop)
            except Exception as e:
                redirect_info = {
                    "plaintext": False,
                    "redirects_to_https": False,
                    "evidence": f"HTTP→HTTPS check skipped: {type(e).__name__}",
                }

        tls_snap = {}
        tls_host = final_parsed.hostname or host
        if (final_parsed.scheme == "https" or parsed.scheme == "https") and tls_host:
            port = final_parsed.port or parsed.port or 443
            with control.agent("tls"):
                tls_snap = passive_posture.inspect_tls(tls_host, port)

        dns_snap = {}
        dns_host = host
        if dns_host and dns_host not in {"localhost", "127.0.0.1"}:
            with control.agent("dns"):
                dns_snap = dns_posture.lookup_posture(dns_host)
        elif dns_host:
            dns_snap = {
                "domain": dns_host,
                "spf": {"present": False, "policy": "skipped", "error": "lab host", "severity": "info"},
                "dmarc": {"present": False, "policy": "skipped", "error": "lab host", "severity": "info"},
                "caa": {"present": False, "records": [], "error": "lab host", "severity": "info"},
            }

        phase("FETCH", "finished", {
            "status": status,
            "server": observed.get("server") or "",
            "final_url": final_url,
            "tls": (tls_snap or {}).get("version") or "",
        })
        if stopped():
            return cancelled()

        phase("POSTURE", "started")
        https = final_parsed.scheme == "https" or parsed.scheme == "https"
        posture_items = []
        posture_items.extend(passive_posture.tls_findings(tls_snap))
        posture_items.extend(passive_posture.header_findings(headers, https=https, status=status))
        posture_items.extend(passive_posture.cookie_findings(observed.get("set_cookie") or [], https=https))
        mixed = passive_posture.mixed_content_findings(
            final_url, observed.get("content_type") or "", body_text,
        )
        posture_items.extend(mixed)
        if dns_snap and (dns_snap.get("spf") or {}).get("policy") != "skipped":
            posture_items.extend(passive_posture.dns_findings(dns_snap))
        posture_items.extend(passive_posture.http_redirect_findings(redirect_info))
        findings.extend(_mark(posture_items, "passive_posture"))

        recon_root = {
            "url": final_url,
            "status": status,
            "server": observed.get("server") or headers.get("server") or "",
            "missing_security_headers": [
                h for h in passive_posture.SECURITY_HEADERS if h not in headers
            ],
            "set_cookie": observed.get("set_cookie") or [],
            "raw_headers": headers,
            "body_snippet": body_text[:32768],
            "scanned_internal": final_url,
        }
        ctx = ScanContext(url=url, recon_root=recon_root, run_id=run_id)
        units = plan_passive_units(ctx)
        cve_found = []
        for unit in units:
            if stopped():
                return cancelled()
            check_id = (unit.get("section") or {}).get("check_id") or ""
            emit("agent", agent=unit["specialist"], status="started", unit_id=check_id, label=check_id)
            try:
                found = run_cve_check(unit.get("section") or {}, ctx) or []
            except control.ScanStopped:
                return cancelled()
            except Exception:
                found = []
            marked = []
            for item in found:
                if not isinstance(item, dict):
                    continue
                item = dict(item)
                item.setdefault("verdict", "unverified")
                item.setdefault("verified", False)
                item.setdefault(
                    "verify_note",
                    "passive banner observation; not re-fetched",
                )
                marked.append(item)
            cve_found.extend(_mark(marked, unit["specialist"]))
            emit(
                "agent",
                agent=unit["specialist"],
                status="finished",
                unit_id=check_id,
                label=check_id,
                findings=len(marked),
            )
        findings.extend(cve_found)
        phase("POSTURE", "finished", {"findings": len(findings), "passive_checks": len(units)})
        if stopped():
            return cancelled()

        phase("REPORT", "started")
        # Snapshot findings are not re-fetched. Keep the verdicts assigned above.
        for item in findings:
            item.setdefault("verdict", "unverified")
            item.setdefault("verified", item.get("verdict") == "confirmed")
        rep = reporter.report(findings)
        # reporter drops verdict fields that were set; restore from original by title if needed
        phase("REPORT", "finished", rep["summary"])

        mixed_summary = [
            {"kind": (f.get("check") or {}).get("kind"), "tag": (f.get("check") or {}).get("tag")}
            for f in mixed
        ]
        posture = passive_posture.posture_summary(
            tls=tls_snap,
            headers=headers,
            dns=dns_snap,
            mixed=mixed_summary,
            redirect=redirect_info,
        )
        result = {
            "run_id": run_id,
            "mode": "tier1_passive",
            "auth": {"authenticated": False, "scheme": "none", "note": "Tier 1 does not log in"},
            "fingerprint": fingerprint.detect(recon_root, {"pages": []}),
            "surface": {"pages": 1 if status else 0, "forms": 0, "params": 0},
            "units": len(units),
            "specialists_run": ["passive_posture"] + sorted({u["specialist"] for u in units}),
            "recon": {
                "status": status,
                "server": recon_root["server"],
                "scanned_internal": final_url,
            },
            "model": llm.MODEL,
            "ai_available": False,
            "posture": posture,
            **rep,
        }
        emit("scan_complete", status="complete", target=url, **result)
        return result

    try:
        return _pipeline()
    except control.ScanStopped:
        return cancelled()
    except tier1_guard.GuardError:
        raise


def _new_run_suffix() -> str:
    import uuid
    return uuid.uuid4().hex[:10]


def _agent_order(names) -> list[str]:
    known = [name for name in SPECIALISTS if name in names]
    rest = sorted(name for name in names if name not in SPECIALISTS)
    return known + rest


def _section_brief(section: dict | None) -> dict:
    if not isinstance(section, dict):
        return {}
    brief = {}
    if section.get("check_id"):
        brief["check_id"] = section["check_id"]
    if section.get("kind"):
        brief["kind"] = section["kind"]
    if section.get("param"):
        brief["param"] = section["param"]
    if section.get("method"):
        brief["method"] = section["method"]
    return brief


def _section_label(section: dict | None) -> str:
    brief = _section_brief(section)
    if brief.get("check_id"):
        return str(brief["check_id"])
    if brief.get("param"):
        return str(brief["param"])
    return str(brief.get("kind") or "")


def _public_finding(finding: dict, stream_id: int, label: str) -> dict:
    """Fields the dashboard renders. The verifier `check` payload stays server-side."""
    return {
        "stream_id": stream_id,
        "agent": finding.get("agent") or "?",
        "layer": finding.get("layer") or "info",
        "severity": str(finding.get("severity") or "info").lower(),
        "title": finding.get("title") or "Untitled finding",
        "evidence": finding.get("evidence") or "",
        "fix": finding.get("fix") or "",
        "source": finding.get("source") or "",
        "section": label,
    }
