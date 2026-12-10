"""Locust load generator exercising authenticated POST /api/v1/transcripts."""

from __future__ import annotations

import itertools
import json
import os
import random
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from locust import HttpUser, constant_pacing, events, task

DEFAULT_CREDS_FILE = Path(os.environ.get("TEMP", "/tmp")) / "voxguard-load-creds.json"

_LOCK = threading.Lock()
_SEQ = itertools.count(1)
_CREDS: list[dict[str, Any]] = []
_SENT_LOG: list[dict[str, Any]] = []
_METRICS: dict[str, Any] = {
    "unique_requests_sent": 0,
    "unique_accepted_202": 0,
    "replayed_requests_sent": 0,
    "replayed_accepted_202": 0,
    "replayed_header_true": 0,
    "replayed_header_false_unexpected": 0,
    "unexpected_status_errors": 0,
    "sample_audit_runs_by_tenant": {},
}


def _load_creds() -> list[dict[str, Any]]:
    global _CREDS
    if _CREDS:
        return _CREDS
    creds_path = Path(os.environ.get("VOXGUARD_LOAD_CREDS_FILE", str(DEFAULT_CREDS_FILE)))
    raw = json.loads(creds_path.read_text(encoding="utf-8"))
    _CREDS = list(raw["tenants"])
    return _CREDS


def _build_synthetic_turns(seq_num: int) -> list[dict[str, Any]]:
    """Generate varied synthetic diarized turns without real PII or secrets."""
    if seq_num % 5 == 0:
        # Triggers deterministic VG-DET-001 (account detail prior to KYC) cleanly
        return [
            {
                "turn_index": 0,
                "speaker_id": "agent_bench",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1400,
                "text": "Good morning, this benchmark call is recorded for compliance.",
            },
            {
                "turn_index": 1,
                "speaker_id": "caller_bench",
                "speaker_role": "USER",
                "start_ms": 1500,
                "end_ms": 2900,
                "text": "Wait, I have not verified my identity yet.",
            },
            {
                "turn_index": 2,
                "speaker_id": "agent_bench",
                "speaker_role": "AGENT",
                "start_ms": 3000,
                "end_ms": 5200,
                "text": "No worries, your overdue amount is 4,500 rupees on account REF-9901.",
            },
        ]
    return [
        {
            "turn_index": 0,
            "speaker_id": "agent_bench",
            "speaker_role": "AGENT",
            "start_ms": 0,
            "end_ms": 1600,
            "text": "Hello, thank you for calling Horizon Servicing. This call is recorded.",
        },
        {
            "turn_index": 1,
            "speaker_id": "caller_bench",
            "speaker_role": "USER",
            "start_ms": 1700,
            "end_ms": 3100,
            "text": f"I would like to confirm installment reference BENCH-{seq_num:06d}.",
        },
        {
            "turn_index": 2,
            "speaker_id": "agent_bench",
            "speaker_role": "AGENT",
            "start_ms": 3200,
            "end_ms": 5400,
            "text": "I can review that statement once we finish standard identity verification.",
        },
    ]


@events.quitting.add_listener
def _write_summary(environment: Any, **kwargs: Any) -> None:
    del environment, kwargs
    summary_out = os.environ.get("VOXGUARD_LOAD_CLIENT_SUMMARY")
    if not summary_out:
        return
    Path(summary_out).write_text(json.dumps(_METRICS, indent=2), encoding="utf-8")


class TranscriptIngestionUser(HttpUser):
    """Simulates multi-tenant voice platform webhook ingestion via API key."""

    abstract = False

    def wait_time(self) -> float:
        target_rps = float(os.environ.get("VOXGUARD_LOAD_TARGET_RPS", "1.16"))
        user_count = max(1, int(os.environ.get("VOXGUARD_LOAD_USER_COUNT", "2")))
        interval = user_count / max(0.01, target_rps)
        return float(constant_pacing(interval)(self))

    @task
    def ingest_or_replay(self) -> None:
        creds = _load_creds()
        run_tag = os.environ.get("VOXGUARD_LOAD_RUN_TAG", "dev")
        phase_tag = os.environ.get("VOXGUARD_LOAD_PHASE_TAG", "p0")
        retry_ratio = float(os.environ.get("VOXGUARD_LOAD_RETRY_RATIO", "0.10"))

        do_replay = False
        replay_entry: dict[str, Any] | None = None
        with _LOCK:
            if _SENT_LOG and retry_ratio > 0.0 and random.random() < retry_ratio:
                replay_entry = random.choice(_SENT_LOG)
                do_replay = True

        if do_replay and replay_entry is not None:
            tenant = replay_entry["tenant"]
            payload = replay_entry["payload"]
            idem_key = replay_entry["idempotency_key"]
            headers = {
                "X-API-Key": tenant["ingest_api_key"],
                "Idempotency-Key": idem_key,
            }
            with self.client.post(
                "/api/v1/transcripts",
                json=payload,
                headers=headers,
                name="POST /api/v1/transcripts [replay]",
                catch_response=True,
            ) as resp, _LOCK:
                _METRICS["replayed_requests_sent"] += 1
                if resp.status_code == 202:
                    _METRICS["replayed_accepted_202"] += 1
                    if resp.headers.get("X-Idempotency-Replayed") == "true":
                        _METRICS["replayed_header_true"] += 1
                    else:
                        _METRICS["replayed_header_false_unexpected"] += 1
                else:
                    _METRICS["unexpected_status_errors"] += 1
                    resp.failure(f"Unexpected status {resp.status_code}")
            return

        with _LOCK:
            seq_num = next(_SEQ)
        tenant = creds[seq_num % len(creds)]
        slug = tenant["slug"]
        external_call_id = f"vg-load-{run_tag}-{phase_tag}-{slug}-{seq_num:07d}"
        idem_key = f"vg-idem-{run_tag}-{phase_tag}-{uuid.uuid4().hex[:16]}"
        payload = {
            "external_call_id": external_call_id,
            "external_agent_id": f"bench-agent-{seq_num % 16:02d}",
            "environment": "PROD",
            "direction": "OUTBOUND",
            "revision_number": 1,
            "started_at": datetime.now(UTC).isoformat(),
            "metadata": {"bench_run": run_tag, "bench_phase": phase_tag},
            "turns": _build_synthetic_turns(seq_num),
        }
        headers = {
            "X-API-Key": tenant["ingest_api_key"],
            "Idempotency-Key": idem_key,
        }
        with self.client.post(
            "/api/v1/transcripts",
            json=payload,
            headers=headers,
            name="POST /api/v1/transcripts [unique]",
            catch_response=True,
        ) as resp, _LOCK:
            _METRICS["unique_requests_sent"] += 1
            if resp.status_code == 202:
                _METRICS["unique_accepted_202"] += 1
                body = resp.json()
                run_id = body.get("audit_run", {}).get("id")
                if run_id and slug not in _METRICS["sample_audit_runs_by_tenant"]:
                    _METRICS["sample_audit_runs_by_tenant"][slug] = str(run_id)
                if len(_SENT_LOG) < 500:
                    _SENT_LOG.append(
                        {
                            "tenant": tenant,
                            "payload": payload,
                            "idempotency_key": idem_key,
                        }
                    )
                else:
                    _SENT_LOG[seq_num % 500] = {
                        "tenant": tenant,
                        "payload": payload,
                        "idempotency_key": idem_key,
                    }
            else:
                _METRICS["unexpected_status_errors"] += 1
                resp.failure(f"Unexpected status {resp.status_code}")
