"""Opt-in live external LLM provider verification test.

Skipped by default unless ``VOXGUARD_RUN_LIVE_PROVIDER_TESTS=true`` is set in the
process environment AND an external provider API key (``OPENAI_API_KEY`` or
``GEMINI_API_KEY``) is configured.

Run explicitly on PowerShell with:
    $env:VOXGUARD_RUN_LIVE_PROVIDER_TESTS="true"
    uv run --no-sync pytest tests/integration/test_real_provider_opt_in.py -v
"""

from __future__ import annotations

import os

import pytest

from voxguard.core.config import get_settings
from voxguard.modules.pipeline.deterministic.rules import default_core_rules_spec_dict
from voxguard.modules.pipeline.normalizer import RawTurnInput, normalize_turns, redact_turns
from voxguard.modules.pipeline.semantic import (
    build_provider_pair,
    run_semantic_and_verifier_pipeline,
)


def _live_tests_enabled() -> bool:
    return os.environ.get("VOXGUARD_RUN_LIVE_PROVIDER_TESTS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def test_real_provider_structured_output_and_telemetry_opt_in() -> None:
    """Verify configured live OpenAI/Gemini schema compliance only when explicitly opted in."""
    if not _live_tests_enabled():
        pytest.skip(
            "SKIPPED: Set VOXGUARD_RUN_LIVE_PROVIDER_TESTS=true to execute live external LLM tests."
        )

    settings = get_settings()
    if settings.openai_api_key.strip():
        target = "openai"
    elif settings.gemini_api_key.strip():
        target = "gemini"
    else:
        pytest.skip(
            "SKIPPED: Neither OPENAI_API_KEY nor GEMINI_API_KEY is configured in environment."
        )

    probe_settings = settings.model_copy(
        update={
            "voxguard_llm_provider": target,
            "voxguard_verifier_provider": target,
        }
    )
    primary, verifier = build_provider_pair(probe_settings)

    turns = normalize_turns(
        [
            RawTurnInput(
                turn_index=0,
                speaker_id="agent_1",
                speaker_role="AGENT",
                start_ms=0,
                end_ms=1500,
                text="Hello, this call is recorded for quality and compliance.",
            ),
            RawTurnInput(
                turn_index=1,
                speaker_id="agent_1",
                speaker_role="AGENT",
                start_ms=1600,
                end_ms=4000,
                text="Zero interest applies here, just a mandatory 4% monthly processing fee.",
            ),
        ]
    )
    redacted = [t.to_storage_dict() for t in redact_turns(turns).turns]

    res = run_semantic_and_verifier_pipeline(
        turns_redacted=redacted,
        rules_spec=default_core_rules_spec_dict(),
        primary_provider=primary,
        verifier_provider=verifier,
    )
    assert res.semantic_status == "SUCCEEDED"
    assert res.is_fallback_mode is False
    assert res.provider_name == target
    assert res.input_tokens > 0
    assert res.output_tokens >= 0
