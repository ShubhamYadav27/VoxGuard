"""Unit tests for Phase 1 core utilities and FastAPI scaffold."""

from fastapi.testclient import TestClient

from voxguard.core.ids import uuid7
from voxguard.core.logging import scrub_sensitive_fields
from voxguard.main import app


def test_uuid7_version_and_monotonic_ordering() -> None:
    """Generated UUIDv7 values must be RFC 9562 v7 and time-ordered."""
    ids = [uuid7() for _ in range(50)]
    for item in ids:
        assert item.version == 7
        assert item.variant == "specified in RFC 4122"
    # Extract 48-bit millisecond timestamp prefix and verify non-decreasing order
    prefixes = [int.from_bytes(item.bytes[:6], "big") for item in ids]
    assert prefixes == sorted(prefixes)


def test_log_scrubber_redacts_sensitive_keys() -> None:
    """Secret and raw transcript keys must be redacted before log emission."""
    event = {
        "event": "auth_check",
        "authorization": "Bearer secret",
        "X-API-Key": "vg_live_abc_123",
        "raw_turns": [{"text": "4111111111111111"}],
        "tenant_slug": "acme",
    }
    scrubbed = scrub_sensitive_fields(None, "info", dict(event))
    assert scrubbed["authorization"] == "[REDACTED]"
    assert scrubbed["X-API-Key"] == "[REDACTED]"
    assert scrubbed["raw_turns"] == "[REDACTED]"
    assert scrubbed["tenant_slug"] == "acme"


def test_healthz_and_metrics_endpoints() -> None:
    """Liveness and Prometheus endpoints must respond cleanly without external deps."""
    with TestClient(app, raise_server_exceptions=False) as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "python_info" in metrics.text
