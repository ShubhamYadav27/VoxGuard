"""Progressive empirical load-test runner for Locust, Docker stats, and DB verification."""

from __future__ import annotations

import argparse
import csv
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from tests.load.setup_tenants import DEFAULT_CREDS_PATH, provision_benchmark_tenants
from tests.load.verify_run import verify_phase_and_drain

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True, slots=True)
class LoadPhaseSpec:
    """Single step in the progressive capacity escalation plan."""

    tag: str
    label: str
    target_rps: float
    users: int
    spawn_rate: int
    duration_seconds: int
    max_drain_seconds: float


DEFAULT_PHASES: tuple[LoadPhaseSpec, ...] = (
    LoadPhaseSpec(
        tag="p0_smoke",
        label="Phase 0 Smoke (100k/day avg = 1.16 RPS)",
        target_rps=1.16,
        users=2,
        spawn_rate=2,
        duration_seconds=15,
        max_drain_seconds=45.0,
    ),
    LoadPhaseSpec(
        tag="p1_1x",
        label="Step 1 Baseline Daily Avg (1.16 RPS)",
        target_rps=1.16,
        users=2,
        spawn_rate=2,
        duration_seconds=45,
        max_drain_seconds=60.0,
    ),
    LoadPhaseSpec(
        tag="p2_4x",
        label="Step 2 Peak Diurnal 4x (4.63 RPS)",
        target_rps=4.63,
        users=6,
        spawn_rate=6,
        duration_seconds=45,
        max_drain_seconds=90.0,
    ),
    LoadPhaseSpec(
        tag="p3_10x",
        label="Step 3 Sustained 10x Avg (11.57 RPS)",
        target_rps=11.57,
        users=12,
        spawn_rate=12,
        duration_seconds=45,
        max_drain_seconds=120.0,
    ),
    LoadPhaseSpec(
        tag="p4_burst",
        label="Step 4 Microburst 10x (46.30 RPS)",
        target_rps=46.30,
        users=32,
        spawn_rate=32,
        duration_seconds=25,
        max_drain_seconds=150.0,
    ),
)


def _sample_docker_stats() -> dict[str, dict[str, str]]:
    """Capture a single non-blocking docker stats snapshot if docker CLI is available."""
    try:
        proc = subprocess.run(
            [
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except OSError:
        return {}
    if proc.returncode != 0:
        return {}
    out: dict[str, dict[str, str]] = {}
    for line in proc.stdout.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 4 and "voxguard" in parts[0]:
            out[parts[0]] = {
                "cpu_pct": parts[1],
                "mem_usage": parts[2],
                "mem_pct": parts[3],
            }
    return out


def _parse_cpu_float(val: str) -> float:
    cleaned = val.strip().rstrip("%")
    try:
        return float(cleaned)
    except ValueError:
        return 0.0


def _parse_locust_stats_csv(csv_path: Path) -> dict[str, Any]:
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
    agg = next((r for r in rows if r.get("Name") == "Aggregated"), None)
    if agg is None and rows:
        agg = rows[-1]
    if agg is None:
        return {}

    def _num(key: str) -> float | None:
        raw = agg.get(key)
        if raw in (None, "", "N/A"):
            return None
        try:
            return round(float(raw), 3)
        except ValueError:
            return None

    return {
        "total_requests": int(float(agg.get("Request Count", "0") or 0)),
        "failures": int(float(agg.get("Failure Count", "0") or 0)),
        "achieved_rps": _num("Requests/s"),
        "latency_ms_p50": _num("50%") or _num("Median Response Time"),
        "latency_ms_p95": _num("95%"),
        "latency_ms_p99": _num("99%"),
        "latency_ms_mean": _num("Average Response Time"),
        "latency_ms_max": _num("Max Response Time"),
    }


def _sampler_worker(
    stop_ev: threading.Event,
    out_samples: list[dict[str, dict[str, str]]],
) -> None:
    while not stop_ev.is_set():
        snap = _sample_docker_stats()
        if snap:
            out_samples.append(snap)
        stop_ev.wait(5.0)


def _check_readyz(base_url: str) -> dict[str, Any]:
    with httpx.Client(base_url=base_url, timeout=10.0) as client:
        resp = client.get("/readyz")
        is_json = resp.headers.get("content-type", "").startswith("application/json")
        return {
            "status_code": resp.status_code,
            "body": resp.json() if is_json else resp.text,
        }


def run_progressive_suite(
    *,
    base_url: str,
    phase_tags: set[str] | None = None,
    creds_path: Path = DEFAULT_CREDS_PATH,
    report_out: Path | None = None,
) -> dict[str, Any]:
    """Execute health check, provisioning, progressive load steps, and DB verification."""
    ready_before = _check_readyz(base_url)
    if ready_before["status_code"] != 200:
        raise RuntimeError(f"Target {base_url}/readyz is not healthy: {ready_before}")

    prov = provision_benchmark_tenants(creds_path)
    run_tag = f"{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(2)}"
    selected_phases = [
        p for p in DEFAULT_PHASES if phase_tags is None or p.tag in phase_tags
    ]
    if not selected_phases:
        raise ValueError("No matching phases selected.")

    phase_reports: list[dict[str, Any]] = []
    halted_reason: str | None = None

    with tempfile.TemporaryDirectory(prefix="vg-locust-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        for phase in selected_phases:
            csv_prefix = tmp_dir / phase.tag
            client_summary_path = tmp_dir / f"{phase.tag}_client.json"
            env = dict(os.environ)
            env.update(
                {
                    "VOXGUARD_LOAD_CREDS_FILE": str(creds_path),
                    "VOXGUARD_LOAD_RUN_TAG": run_tag,
                    "VOXGUARD_LOAD_PHASE_TAG": phase.tag,
                    "VOXGUARD_LOAD_TARGET_RPS": str(phase.target_rps),
                    "VOXGUARD_LOAD_USER_COUNT": str(phase.users),
                    "VOXGUARD_LOAD_RETRY_RATIO": "0.10",
                    "VOXGUARD_LOAD_CLIENT_SUMMARY": str(client_summary_path),
                }
            )

            stats_samples: list[dict[str, dict[str, str]]] = []
            stop_sampler = threading.Event()
            sampler_thread = threading.Thread(
                target=_sampler_worker,
                args=(stop_sampler, stats_samples),
                daemon=True,
            )
            sampler_thread.start()
            cmd = [
                sys.executable,
                "-m",
                "locust",
                "-f",
                str(REPO_ROOT / "tests" / "load" / "locustfile.py"),
                "--headless",
                "--host",
                base_url,
                "-u",
                str(phase.users),
                "-r",
                str(phase.spawn_rate),
                "-t",
                f"{phase.duration_seconds}s",
                "--stop-timeout",
                "10",
                "--only-summary",
                "--csv",
                str(csv_prefix),
            ]
            t0 = time.monotonic()
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
            wall_s = round(time.monotonic() - t0, 3)
            stop_sampler.set()
            sampler_thread.join(timeout=2.0)

            csv_stats_file = Path(f"{csv_prefix}_stats.csv")
            locust_api_stats = (
                _parse_locust_stats_csv(csv_stats_file) if csv_stats_file.exists() else {}
            )
            client_summary = (
                json.loads(client_summary_path.read_text(encoding="utf-8"))
                if client_summary_path.exists()
                else {}
            )

            db_report = verify_phase_and_drain(
                run_tag=run_tag,
                phase_tag=phase.tag,
                creds_path=creds_path,
                base_url=base_url,
                max_drain_seconds=phase.max_drain_seconds,
                sample_audit_runs=client_summary.get("sample_audit_runs_by_tenant"),
            )

            peak_container_stats: dict[str, dict[str, str]] = {}
            for snap in stats_samples:
                for cname, vals in snap.items():
                    prev = peak_container_stats.get(cname)
                    if prev is None or _parse_cpu_float(vals["cpu_pct"]) >= _parse_cpu_float(
                        prev["cpu_pct"]
                    ):
                        peak_container_stats[cname] = vals

            unique_accepted = int(client_summary.get("unique_accepted_202", 0))
            persisted_runs = int(db_report["audit_runs_persisted"])
            lost_accepted = max(0, unique_accepted - persisted_runs)

            ready_after = _check_readyz(base_url)

            step_result = {
                "tag": phase.tag,
                "label": phase.label,
                "target_rps": phase.target_rps,
                "users": phase.users,
                "duration_seconds": phase.duration_seconds,
                "locust_exit_code": proc.returncode,
                "wall_seconds": wall_s,
                "api_acceptance": locust_api_stats,
                "client_checks": {
                    "unique_sent": client_summary.get("unique_requests_sent", 0),
                    "unique_accepted_202": unique_accepted,
                    "replayed_sent": client_summary.get("replayed_requests_sent", 0),
                    "replayed_accepted_202": client_summary.get("replayed_accepted_202", 0),
                    "replayed_header_true": client_summary.get("replayed_header_true", 0),
                    "unexpected_status_errors": client_summary.get("unexpected_status_errors", 0),
                    "lost_accepted_requests": lost_accepted,
                },
                "async_worker_and_db": db_report,
                "peak_docker_stats": peak_container_stats,
                "readyz_after": ready_after["status_code"],
            }
            phase_reports.append(step_result)
            ach = locust_api_stats.get("achieved_rps")
            p50 = locust_api_stats.get("latency_ms_p50")
            p95 = locust_api_stats.get("latency_ms_p95")
            errs = locust_api_stats.get("failures")
            srps = db_report.get("completed_audit_throughput_rps")
            print(
                f"[{phase.tag}] target={phase.target_rps} achieved={ach} "
                f"p50={p50}ms p95={p95}ms errors={errs} "
                f"persisted={persisted_runs}/{unique_accepted} "
                f"settled_rps={srps} drained={db_report['drained']}",
                flush=True,
            )

            total_reqs = max(1, int(locust_api_stats.get("total_requests") or 1))
            error_rate = int(locust_api_stats.get("failures") or 0) / total_reqs
            if (
                proc.returncode not in (0, 1)
                or error_rate > 0.05
                or ready_after["status_code"] != 200
            ):
                halted_reason = (
                    f"Halted after {phase.tag}: error_rate={error_rate:.3f}, "
                    f"readyz={ready_after['status_code']}, locust_rc={proc.returncode}"
                )
                break
            if not db_report["drained"]:
                halted_reason = (
                    f"Halted after {phase.tag}: worker backlog did not drain within "
                    f"{phase.max_drain_seconds}s"
                )
                break

    final_report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "base_url": base_url,
        "run_tag": run_tag,
        "tenants": prov["tenants"],
        "halted_reason": halted_reason,
        "phases": phase_reports,
    }
    if report_out is not None:
        report_out.parent.mkdir(parents=True, exist_ok=True)
        report_out.write_text(json.dumps(final_report, indent=2), encoding="utf-8")
    return final_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run reproducible progressive Locust load tests against VoxGuard.",
    )
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument(
        "--phases",
        default="",
        help="Comma-separated phase tags (default: all 5 progressive phases).",
    )
    parser.add_argument(
        "--out",
        default="",
        help="Optional output path for full JSON benchmark report.",
    )
    args = parser.parse_args(argv)
    tags = {t.strip() for t in args.phases.split(",") if t.strip()} if args.phases.strip() else None
    out_path = Path(args.out) if args.out.strip() else None
    report = run_progressive_suite(
        base_url=args.base_url,
        phase_tags=tags,
        report_out=out_path,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["halted_reason"] is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
