import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def _isolate_guardrails(monkeypatch, tmp_path):
    """Keep tests off the real audit file, the network pace, and a full slot table."""
    monkeypatch.setenv("VULNSWARM_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("VULNSWARM_MAX_CONCURRENT_SCANS", "8")
    monkeypatch.setenv("VULNSWARM_REQUEST_INTERVAL_MS", "0")
    monkeypatch.setenv("VULNSWARM_GLOBAL_REQUEST_INTERVAL_MS", "0")
    monkeypatch.delenv("VULNSWARM_PUBLIC_TIER1", raising=False)
    monkeypatch.delenv("VULNSWARM_TRUST_PROXY", raising=False)
    import control
    import dns_posture
    import passive_http
    import tier1_guard
    from agents import passive_posture

    control.testing_reset()
    tier1_guard.testing_reset()
    passive_http.testing_reset()
    passive_posture.testing_reset()

    def _no_live_resolve(hostname):
        host = (hostname or "").lower()
        if host in {"localhost", "127.0.0.1"}:
            return ["127.0.0.1"]
        raise AssertionError(f"live DNS resolve is not allowed in tests: {hostname}")

    dns_posture.set_query(lambda *_a, **_k: [])
    dns_posture.set_resolve_host(_no_live_resolve)
    yield
    control.testing_reset()
    tier1_guard.testing_reset()
    passive_http.testing_reset()
    passive_posture.testing_reset()
    dns_posture.testing_reset()
