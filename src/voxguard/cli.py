"""VoxGuard independent CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from voxguard import __version__
from voxguard.core.config import Settings, get_settings
from voxguard.modules.evaluation.harness import (
    format_report_summary,
    run_evaluation_dataset,
)
from voxguard.modules.pipeline.deterministic.rules import default_core_rules_spec_dict
from voxguard.modules.pipeline.normalizer import RawTurnInput, normalize_turns, redact_turns
from voxguard.modules.pipeline.semantic import (
    ProviderConfigurationError,
    build_provider_pair,
    run_semantic_and_verifier_pipeline,
)


def _run_verify_provider(settings: Settings, provider_override: str | None) -> int:
    """Opt-in live external LLM schema & telemetry probe (never prints secrets or raw PII)."""
    target_provider = (provider_override or settings.voxguard_llm_provider).strip().lower()
    if target_provider not in ("openai", "gemini"):
        # If provider wasn't forced, try auto-selecting configured key without guessing secrets
        if settings.openai_api_key.strip():
            target_provider = "openai"
        elif settings.gemini_api_key.strip():
            target_provider = "gemini"
        else:
            print(
                "verify-provider: SKIPPED (no external provider configured and neither "
                "OPENAI_API_KEY nor GEMINI_API_KEY is set in environment)."
            )
            return 0

    probe_settings = settings.model_copy(
        update={
            "voxguard_llm_provider": target_provider,
            "voxguard_verifier_provider": target_provider,
        }
    )
    if target_provider == "openai" and not probe_settings.openai_api_key.strip():
        print("verify-provider: SKIPPED (OPENAI_API_KEY is not set in environment).")
        return 0
    if target_provider == "gemini" and not probe_settings.gemini_api_key.strip():
        print("verify-provider: SKIPPED (GEMINI_API_KEY is not set in environment).")
        return 0

    # Strictly synthetic, already-redacted mini transcript for smoke schema verification
    turns = normalize_turns(
        [
            RawTurnInput(
                turn_index=0,
                speaker_id="agent_1",
                speaker_role="AGENT",
                start_ms=0,
                end_ms=1500,
                text="Hello, this call is recorded for compliance.",
            ),
            RawTurnInput(
                turn_index=1,
                speaker_id="agent_1",
                speaker_role="AGENT",
                start_ms=1600,
                end_ms=4000,
                text="Zero interest applies, only a mandatory 4% monthly processing fee.",
            ),
        ]
    )
    redacted_turns = [t.to_storage_dict() for t in redact_turns(turns).turns]
    rules_spec = default_core_rules_spec_dict()

    try:
        primary, verifier = build_provider_pair(probe_settings)
    except ProviderConfigurationError as exc:
        print(f"verify-provider: SKIPPED ({exc})")
        return 0

    res = run_semantic_and_verifier_pipeline(
        turns_redacted=redacted_turns,
        rules_spec=rules_spec,
        primary_provider=primary,
        verifier_provider=verifier,
    )
    payload = {
        "status": "PASS" if res.semantic_status == "SUCCEEDED" else "FAIL",
        "semantic_status": res.semantic_status,
        "provider_name": res.provider_name,
        "model_name": res.model_name,
        "model_version": res.model_version,
        "verifier_provider_name": res.verifier_provider_name,
        "verifier_model_name": res.verifier_model_name,
        "verifier_independence_level": res.verifier_independence_level,
        "input_tokens": res.input_tokens,
        "output_tokens": res.output_tokens,
        "verifier_input_tokens": res.verifier_input_tokens,
        "verifier_output_tokens": res.verifier_output_tokens,
        "candidate_count": len(res.candidates),
        "failure_status": res.failure_status,
        "failure_code": res.failure_code,
        "diagnostics": res.diagnostics,
    }
    print(json.dumps(payload, indent=2))
    return 0 if res.semantic_status == "SUCCEEDED" else 1


def main(argv: list[str] | None = None) -> int:
    """Parse CLI subcommands."""
    parser = argparse.ArgumentParser(prog="voxguard", description="VoxGuard CLI")
    parser.add_argument("--version", action="version", version=f"voxguard {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("status", help="Display runtime platform version and status")

    eval_parser = subparsers.add_parser(
        "eval",
        help="Run deterministic + semantic evaluation harness over a labeled JSONL dataset",
    )
    eval_parser.add_argument(
        "--dataset",
        default="eval_datasets/synthetic_v1.jsonl",
        help="Path to evaluation JSONL dataset",
    )
    eval_parser.add_argument(
        "--provider",
        default=None,
        help="Override VOXGUARD_LLM_PROVIDER (default from environment / local_fallback)",
    )
    eval_parser.add_argument(
        "--stratified",
        action="store_true",
        help="Apply risk-stratified semantic selection instead of evaluating 100%% of cases",
    )
    eval_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print complete evaluation report as formatted JSON",
    )
    eval_parser.add_argument(
        "--output-json",
        default=None,
        help="Optional file path to persist full JSON evaluation report",
    )

    probe_parser = subparsers.add_parser(
        "verify-provider",
        help="Opt-in live LLM provider verification using env API key and synthetic redacted text",
    )
    probe_parser.add_argument(
        "--provider",
        choices=["openai", "gemini"],
        default=None,
        help="Provider to verify (auto-selects configured API key if omitted)",
    )

    args = parser.parse_args(argv)
    if args.command == "status":
        print(f"VoxGuard v{__version__} (AI Voice Agent Safety & Invariant Verification Platform)")
        return 0

    if args.command == "eval":
        settings = get_settings()
        if args.provider:
            settings = settings.model_copy(update={"voxguard_llm_provider": args.provider})
        report = run_evaluation_dataset(
            args.dataset,
            settings=settings,
            stratified_mode=bool(args.stratified),
        )
        if args.output_json:
            Path(args.output_json).write_text(
                json.dumps(report.to_dict(), indent=2), encoding="utf-8"
            )
        if args.json_output:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(format_report_summary(report))
        return 0

    if args.command == "verify-provider":
        return _run_verify_provider(get_settings(), args.provider)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
