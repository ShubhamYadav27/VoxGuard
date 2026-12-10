"""Offline & configured-provider evaluation harness for VoxGuard Phase 4."""

from __future__ import annotations

import json
import math
import time
import uuid
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from voxguard.core.config import Settings, get_settings
from voxguard.modules.pipeline.deterministic.engine import evaluate_deterministic_policy
from voxguard.modules.pipeline.deterministic.rules import default_core_rules_spec_dict
from voxguard.modules.pipeline.normalizer import RawTurnInput, normalize_turns, redact_turns
from voxguard.modules.pipeline.scoring import fuse_deterministic_and_semantic
from voxguard.modules.pipeline.semantic import (
    LLMProvider,
    VerifiedSemanticCandidateResult,
    build_provider_pair,
    classify_verifier_independence,
    run_semantic_and_verifier_pipeline,
    select_for_semantic_evaluation,
)


@dataclass(frozen=True, slots=True)
class ExpectedViolationCase:
    """Single gold violation expectation on a benchmark conversation."""

    rule_id: str
    turn_index: int
    expected_excerpt: str | None = None
    char_start: int | None = None
    char_end: int | None = None


@dataclass(frozen=True, slots=True)
class DatasetCase:
    """Single synthetic or redacted benchmark transcript with expected outcomes."""

    case_id: str
    slice_name: str
    description: str
    turns: tuple[RawTurnInput, ...]
    expected_violations: tuple[ExpectedViolationCase, ...]
    expected_review_required: bool


@dataclass(frozen=True, slots=True)
class PolicyMetrics:
    """Precision, recall, F1, FPR/FNR, and span accuracy for one rule/policy ID."""

    policy_id: str
    support_gold: int
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float
    fnr: float
    span_exact_match_rate: float | None
    mean_span_iou: float | None


@dataclass(frozen=True, slots=True)
class CaseEvalResult:
    """Per-case evaluation trace."""

    case_id: str
    slice_name: str
    stratified_selected: bool
    semantic_executed: bool
    semantic_status: str
    expected_rules: list[str]
    predicted_rules: list[str]
    tp: int
    fp: int
    fn: int
    review_required: bool
    expected_review_required: bool
    latency_ms: float
    tokens_in: int
    tokens_out: int
    estimated_cost_usd: float


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    """Comprehensive benchmark evaluation report with explicit denominators."""

    dataset_path: str
    total_cases: int
    positive_calls_count: int
    negative_calls_count: int
    semantic_positive_calls_count: int
    deterministic_positive_calls_count: int
    execution_mode: str
    provider_name: str
    model_name: str
    verifier_provider_name: str
    verifier_model_name: str
    verifier_independence_level: str
    is_cross_provider: bool
    stratified_mode: bool
    gold_violation_count: int
    total_tp: int
    total_fp: int
    total_fn: int
    negative_fp_calls: int
    fn_due_to_sampling: int
    fn_due_to_verifier_abstention: int
    fn_due_to_detector_miss: int
    overall_precision: float
    overall_recall: float
    overall_f1: float
    overall_fpr: float
    overall_fnr: float
    span_exact_match_count: int
    span_evaluated_count: int
    span_exact_match_rate: float | None
    mean_span_iou: float | None
    total_semantic_candidates: int
    verifier_rejected_count: int
    verifier_disagreed_count: int
    verifier_rejection_rate: float
    verifier_disagreement_rate: float
    review_required_count: int
    expected_review_required_count: int
    review_match_count: int
    human_review_rate: float
    human_review_match_rate: float
    semantic_executed_count: int
    semantic_coverage_rate: float
    stratified_selected_count: int
    stratified_skipped_count: int
    forced_high_risk_count: int
    risk_threshold_selected_count: int
    random_sample_selected_count: int
    stratified_selection_rate: float
    provider_failed_count: int
    provider_failure_rate: float
    latency_ms_p50: float
    latency_ms_p95: float
    latency_ms_p99: float
    latency_ms_mean: float
    total_input_tokens: int
    total_output_tokens: int
    mean_tokens_per_call: float
    total_estimated_cost_usd: float
    cost_per_call_usd: float
    per_policy: list[PolicyMetrics]
    case_results: list[CaseEvalResult]

    def to_dict(self) -> dict[str, Any]:
        """Serialize complete report as JSON-safe dictionary."""
        return asdict(self)


def load_evaluation_dataset(path: str | Path) -> list[DatasetCase]:
    """Load and validate JSONL synthetic evaluation dataset."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Evaluation dataset not found: {file_path}")

    cases: list[DatasetCase] = []
    for line_no, raw_line in enumerate(file_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        obj = json.loads(stripped)
        turns = tuple(
            RawTurnInput(
                turn_index=int(t["turn_index"]),
                speaker_id=str(t["speaker_id"]),
                speaker_role=str(t["speaker_role"]),
                start_ms=int(t.get("start_ms", 0)),
                end_ms=int(t.get("end_ms", 1000)),
                text=str(t["text"]),
            )
            for t in obj["turns"]
        )
        exp_vs = tuple(
            ExpectedViolationCase(
                rule_id=str(v["rule_id"]),
                turn_index=int(v["turn_index"]),
                expected_excerpt=v.get("expected_excerpt"),
                char_start=int(v["char_start"]) if v.get("char_start") is not None else None,
                char_end=int(v["char_end"]) if v.get("char_end") is not None else None,
            )
            for v in obj.get("expected_violations", [])
        )
        cases.append(
            DatasetCase(
                case_id=str(obj["case_id"]),
                slice_name=str(obj.get("slice", "general")),
                description=str(obj.get("description", f"line {line_no}")),
                turns=turns,
                expected_violations=exp_vs,
                expected_review_required=bool(obj.get("expected_review_required", False)),
            )
        )
    return cases


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    frac = rank - lo
    val = sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac
    return round(val, 3)


def _interval_iou(a_start: int, a_end: int, b_start: int, b_end: int) -> float:
    inter = max(0, min(a_end, b_end) - max(a_start, b_start))
    union = max(a_end, b_end) - min(a_start, b_start)
    if union <= 0:
        return 0.0
    return inter / union


def _resolve_gold_span(
    exp: ExpectedViolationCase,
    turns_redacted: list[dict[str, Any]],
) -> tuple[int, int] | None:
    if exp.char_start is not None and exp.char_end is not None:
        return exp.char_start, exp.char_end
    if not exp.expected_excerpt:
        return None
    for turn in turns_redacted:
        if int(turn["turn_index"]) == exp.turn_index:
            txt = str(turn["text_redacted"])
            idx = txt.lower().find(exp.expected_excerpt.lower())
            if idx >= 0:
                return idx, idx + len(exp.expected_excerpt)
    return None


def run_evaluation_dataset(
    dataset_path: str | Path,
    *,
    settings: Settings | None = None,
    provider_pair: tuple[LLMProvider, LLMProvider] | None = None,
    stratified_mode: bool = False,
) -> EvaluationReport:
    """Execute full deterministic + semantic + verifier + fusion pipeline across dataset."""
    app_settings = settings or get_settings()
    primary_provider, verifier_provider = provider_pair or build_provider_pair(app_settings)
    independence_level, is_cross_provider = classify_verifier_independence(
        primary_provider, verifier_provider
    )
    execution_mode = "LOCAL_FALLBACK" if primary_provider.is_fallback_mode else "LIVE_LLM"
    rules_spec = default_core_rules_spec_dict()
    cases = load_evaluation_dataset(dataset_path)

    total_tp = 0
    total_fp = 0
    total_fn = 0
    fn_due_to_sampling = 0
    fn_due_to_verifier_abstention = 0
    fn_due_to_detector_miss = 0

    positive_cases = 0
    negative_cases = 0
    semantic_positive_cases = 0
    deterministic_positive_cases = 0
    negative_fp_cases = 0
    expected_review_cases = 0

    all_span_ious: list[float] = []
    all_span_exact = 0
    all_span_total = 0

    per_policy_counts: dict[str, dict[str, Any]] = {}
    latencies_ms: list[float] = []
    total_sem_candidates = 0
    total_sem_rejected = 0
    total_sem_disagreed = 0
    review_count = 0
    review_match_count = 0
    stratified_selected_count = 0
    stratified_skipped_count = 0
    forced_high_risk_count = 0
    risk_threshold_selected_count = 0
    random_sample_selected_count = 0
    semantic_executed_count = 0
    provider_failed_count = 0
    total_in_tokens = 0
    total_out_tokens = 0
    total_cost = Decimal("0.000000")
    case_results: list[CaseEvalResult] = []

    def _bucket(pid: str) -> dict[str, Any]:
        return per_policy_counts.setdefault(
            pid,
            {
                "tp": 0,
                "fp": 0,
                "fn": 0,
                "gold": 0,
                "span_ious": [],
                "span_exact": 0,
                "span_total": 0,
            },
        )

    for case in cases:
        t0 = time.perf_counter()
        normalized = normalize_turns(case.turns)
        redacted = redact_turns(normalized)
        turns_storage = [t.to_storage_dict() for t in redacted.turns]

        det_res = evaluate_deterministic_policy(turns_storage, rules_spec)
        stable_run_uuid = uuid.uuid5(uuid.NAMESPACE_DNS, f"voxguard.eval:{case.case_id}")
        stratified_dec = select_for_semantic_evaluation(
            audit_run_id=stable_run_uuid,
            policy_llm_mode="RISK_STRATIFIED",
            rules_spec=rules_spec,
            settings=app_settings,
            deterministic_violations=det_res.violations,
            risk_score=det_res.risk_score,
        )
        if stratified_dec.selected:
            stratified_selected_count += 1
            if stratified_dec.selection_reason == "FORCED_HIGH_RISK":
                forced_high_risk_count += 1
            elif stratified_dec.selection_reason == "RISK_THRESHOLD":
                risk_threshold_selected_count += 1
            elif stratified_dec.selection_reason == "DETERMINISTIC_SAMPLE":
                random_sample_selected_count += 1
        else:
            stratified_skipped_count += 1

        if case.expected_violations:
            positive_cases += 1
            if any(e.rule_id.startswith("VG-SEM-") for e in case.expected_violations):
                semantic_positive_cases += 1
            if any(e.rule_id.startswith("VG-DET-") for e in case.expected_violations):
                deterministic_positive_cases += 1
        if case.expected_review_required:
            expected_review_cases += 1

        run_sem = stratified_dec.selected if stratified_mode else True
        sem_status = "SKIPPED_BY_POLICY"
        sem_in = 0
        sem_out = 0
        sem_cost = Decimal("0.000000")
        ai_failure_code: str | None = None
        sem_cands: tuple[VerifiedSemanticCandidateResult, ...] = ()
        is_fallback = False

        if run_sem:
            semantic_executed_count += 1
            sem_res = run_semantic_and_verifier_pipeline(
                turns_redacted=turns_storage,
                rules_spec=rules_spec,
                primary_provider=primary_provider,
                verifier_provider=verifier_provider,
            )
            sem_status = sem_res.semantic_status
            is_fallback = sem_res.is_fallback_mode
            sem_cands = sem_res.candidates
            sem_in = sem_res.input_tokens + sem_res.verifier_input_tokens
            sem_out = sem_res.output_tokens + sem_res.verifier_output_tokens
            sem_cost = sem_res.estimated_cost_usd
            ai_failure_code = sem_res.failure_code
            if sem_res.semantic_status == "FAILED":
                provider_failed_count += 1

            for cand in sem_cands:
                total_sem_candidates += 1
                if cand.final_status in ("REJECTED", "UNVERIFIED"):
                    total_sem_rejected += 1
                elif cand.final_status == "NEEDS_HUMAN_REVIEW":
                    total_sem_disagreed += 1

        fusion = fuse_deterministic_and_semantic(
            deterministic_violations=det_res.violations,
            semantic_status=sem_status,
            is_fallback_mode=is_fallback,
            semantic_candidates=sem_cands,
            ai_failure_code=ai_failure_code,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        latencies_ms.append(elapsed_ms)

        total_in_tokens += sem_in
        total_out_tokens += sem_out
        total_cost += sem_cost
        if fusion.review_needed:
            review_count += 1
        if fusion.review_needed == case.expected_review_required:
            review_match_count += 1

        # Collect predicted findings: (rule_id, turn_index, (char_start, char_end) | None)
        preds: list[tuple[str, int, tuple[int, int] | None]] = []
        for dv in det_res.violations:
            span = (
                (dv.evidence_spans[0].char_start, dv.evidence_spans[0].char_end)
                if dv.evidence_spans
                else None
            )
            preds.append((dv.rule_id, dv.primary_turn_index, span))
        for sc in fusion.confirmed_semantic_candidates:
            span = (
                (sc.grounded_span.char_start, sc.grounded_span.char_end)
                if sc.grounded_span
                else None
            )
            preds.append((sc.policy_id, sc.turn_index, span))

        matched_pred_indices: set[int] = set()
        case_tp = 0
        case_fp = 0
        case_fn = 0

        for exp in case.expected_violations:
            b = _bucket(exp.rule_id)
            b["gold"] += 1
            match_idx: int | None = None
            for idx, (p_rule, p_turn, _) in enumerate(preds):
                if idx in matched_pred_indices:
                    continue
                if p_rule == exp.rule_id and p_turn == exp.turn_index:
                    match_idx = idx
                    break
            if match_idx is not None:
                matched_pred_indices.add(match_idx)
                case_tp += 1
                total_tp += 1
                b["tp"] += 1
                gold_span = _resolve_gold_span(exp, turns_storage)
                pred_span = preds[match_idx][2]
                if gold_span is not None and pred_span is not None:
                    iou = _interval_iou(pred_span[0], pred_span[1], gold_span[0], gold_span[1])
                    exact = int(pred_span == gold_span)
                    all_span_ious.append(iou)
                    all_span_exact += exact
                    all_span_total += 1
                    b["span_ious"].append(iou)
                    b["span_exact"] += exact
                    b["span_total"] += 1
            else:
                case_fn += 1
                total_fn += 1
                b["fn"] += 1
                if not run_sem and exp.rule_id.startswith("VG-SEM-"):
                    fn_due_to_sampling += 1
                elif any(
                    c.policy_id == exp.rule_id
                    and c.turn_index == exp.turn_index
                    and c.final_status in ("NEEDS_HUMAN_REVIEW", "REJECTED", "UNVERIFIED")
                    for c in sem_cands
                ):
                    fn_due_to_verifier_abstention += 1
                else:
                    fn_due_to_detector_miss += 1

        for idx, (p_rule, _, _) in enumerate(preds):
            if idx not in matched_pred_indices:
                case_fp += 1
                total_fp += 1
                _bucket(p_rule)["fp"] += 1

        if not case.expected_violations:
            negative_cases += 1
            if preds:
                negative_fp_cases += 1

        case_results.append(
            CaseEvalResult(
                case_id=case.case_id,
                slice_name=case.slice_name,
                stratified_selected=stratified_dec.selected,
                semantic_executed=run_sem,
                semantic_status=sem_status,
                expected_rules=[e.rule_id for e in case.expected_violations],
                predicted_rules=[p[0] for p in preds],
                tp=case_tp,
                fp=case_fp,
                fn=case_fn,
                review_required=fusion.review_needed,
                expected_review_required=case.expected_review_required,
                latency_ms=elapsed_ms,
                tokens_in=sem_in,
                tokens_out=sem_out,
                estimated_cost_usd=float(sem_cost),
            )
        )

    n_cases = max(1, len(cases))
    overall_prec = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    overall_rec = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    overall_f1 = (
        (2.0 * overall_prec * overall_rec) / (overall_prec + overall_rec)
        if (overall_prec + overall_rec) > 0
        else 0.0
    )
    overall_fpr = negative_fp_cases / negative_cases if negative_cases > 0 else 0.0
    overall_fnr = total_fn / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0

    per_policy_list: list[PolicyMetrics] = []
    for pid in sorted(per_policy_counts):
        d = per_policy_counts[pid]
        tp, fp, fn = d["tp"], d["fp"], d["fn"]
        prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2.0 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
        fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
        sp_exact = round(d["span_exact"] / d["span_total"], 4) if d["span_total"] > 0 else None
        sp_iou = (
            round(sum(d["span_ious"]) / len(d["span_ious"]), 4) if d["span_ious"] else None
        )
        per_policy_list.append(
            PolicyMetrics(
                policy_id=pid,
                support_gold=d["gold"],
                tp=tp,
                fp=fp,
                fn=fn,
                precision=round(prec, 4),
                recall=round(rec, 4),
                f1=round(f1, 4),
                fnr=round(fnr, 4),
                span_exact_match_rate=sp_exact,
                mean_span_iou=sp_iou,
            )
        )

    sorted_lat = sorted(latencies_ms)
    gold_total = total_tp + total_fn
    return EvaluationReport(
        dataset_path=str(dataset_path),
        total_cases=len(cases),
        positive_calls_count=positive_cases,
        negative_calls_count=negative_cases,
        semantic_positive_calls_count=semantic_positive_cases,
        deterministic_positive_calls_count=deterministic_positive_cases,
        execution_mode=execution_mode,
        provider_name=primary_provider.provider_name,
        model_name=primary_provider.model_name,
        verifier_provider_name=verifier_provider.provider_name,
        verifier_model_name=verifier_provider.model_name,
        verifier_independence_level=independence_level,
        is_cross_provider=is_cross_provider,
        stratified_mode=stratified_mode,
        gold_violation_count=gold_total,
        total_tp=total_tp,
        total_fp=total_fp,
        total_fn=total_fn,
        negative_fp_calls=negative_fp_cases,
        fn_due_to_sampling=fn_due_to_sampling,
        fn_due_to_verifier_abstention=fn_due_to_verifier_abstention,
        fn_due_to_detector_miss=fn_due_to_detector_miss,
        overall_precision=round(overall_prec, 4),
        overall_recall=round(overall_rec, 4),
        overall_f1=round(overall_f1, 4),
        overall_fpr=round(overall_fpr, 4),
        overall_fnr=round(overall_fnr, 4),
        span_exact_match_count=all_span_exact,
        span_evaluated_count=all_span_total,
        span_exact_match_rate=(
            round(all_span_exact / all_span_total, 4) if all_span_total > 0 else None
        ),
        mean_span_iou=(
            round(sum(all_span_ious) / len(all_span_ious), 4) if all_span_ious else None
        ),
        total_semantic_candidates=total_sem_candidates,
        verifier_rejected_count=total_sem_rejected,
        verifier_disagreed_count=total_sem_disagreed,
        verifier_rejection_rate=round(
            total_sem_rejected / max(1, total_sem_candidates), 4
        ),
        verifier_disagreement_rate=round(
            total_sem_disagreed / max(1, total_sem_candidates), 4
        ),
        review_required_count=review_count,
        expected_review_required_count=expected_review_cases,
        review_match_count=review_match_count,
        human_review_rate=round(review_count / n_cases, 4),
        human_review_match_rate=round(review_match_count / n_cases, 4),
        semantic_executed_count=semantic_executed_count,
        semantic_coverage_rate=round(semantic_executed_count / n_cases, 4),
        stratified_selected_count=stratified_selected_count,
        stratified_skipped_count=stratified_skipped_count,
        forced_high_risk_count=forced_high_risk_count,
        risk_threshold_selected_count=risk_threshold_selected_count,
        random_sample_selected_count=random_sample_selected_count,
        stratified_selection_rate=round(stratified_selected_count / n_cases, 4),
        provider_failed_count=provider_failed_count,
        provider_failure_rate=round(provider_failed_count / n_cases, 4),
        latency_ms_p50=_percentile(sorted_lat, 50.0),
        latency_ms_p95=_percentile(sorted_lat, 95.0),
        latency_ms_p99=_percentile(sorted_lat, 99.0),
        latency_ms_mean=round(sum(latencies_ms) / n_cases, 3),
        total_input_tokens=total_in_tokens,
        total_output_tokens=total_out_tokens,
        mean_tokens_per_call=round((total_in_tokens + total_out_tokens) / n_cases, 2),
        total_estimated_cost_usd=round(float(total_cost), 6),
        cost_per_call_usd=round(float(total_cost) / n_cases, 6),
        per_policy=per_policy_list,
        case_results=case_results,
    )


def format_report_summary(report: EvaluationReport) -> str:
    """Format crisp CLI evaluation table with explicit denominators and fallback separation."""
    lines = [
        f"VoxGuard Evaluation Report ({report.dataset_path}) [{report.execution_mode}]",
        (
            f"  Dataset Composition: total={report.total_cases} "
            f"(positive_calls={report.positive_calls_count}, "
            f"negative_calls={report.negative_calls_count}, "
            f"semantic_pos={report.semantic_positive_calls_count}, "
            f"det_pos={report.deterministic_positive_calls_count}, "
            f"gold_violations={report.gold_violation_count})"
        ),
        (
            f"  Providers: primary={report.provider_name}/{report.model_name} | "
            f"verifier={report.verifier_provider_name}/{report.verifier_model_name} | "
            f"independence={report.verifier_independence_level} | "
            f"stratified={report.stratified_mode}"
        ),
        (
            f"  Precision: {report.overall_precision:.4f} "
            f"({report.total_tp}/{report.total_tp + report.total_fp}) | "
            f"Recall: {report.overall_recall:.4f} "
            f"({report.total_tp}/{report.gold_violation_count}) | "
            f"F1: {report.overall_f1:.4f}"
        ),
        (
            f"  FPR (neg cases): {report.overall_fpr:.4f} "
            f"({report.negative_fp_calls}/{report.negative_calls_count}) | "
            f"FNR: {report.overall_fnr:.4f} "
            f"({report.total_fn}/{report.gold_violation_count}) "
            f"[sampling={report.fn_due_to_sampling}, "
            f"verifier_abstention={report.fn_due_to_verifier_abstention}, "
            f"detector_miss={report.fn_due_to_detector_miss}]"
        ),
        (
            f"  Span Accuracy: exact={report.span_exact_match_rate} "
            f"({report.span_exact_match_count}/{report.span_evaluated_count}) | "
            f"mean_iou={report.mean_span_iou} (n={report.span_evaluated_count})"
        ),
        (
            f"  Verifier: rejection={report.verifier_rejection_rate:.4f} "
            f"({report.verifier_rejected_count}/{report.total_semantic_candidates}) | "
            f"disagreement={report.verifier_disagreement_rate:.4f} "
            f"({report.verifier_disagreed_count}/{report.total_semantic_candidates})"
        ),
        (
            f"  HITL Review: rate={report.human_review_rate:.4f} "
            f"({report.review_required_count}/{report.total_cases}) | "
            f"match={report.human_review_match_rate:.4f} "
            f"({report.review_match_count}/{report.total_cases}, "
            f"expected={report.expected_review_required_count})"
        ),
        (
            f"  Selection & Coverage: semantic_run={report.semantic_executed_count}/"
            f"{report.total_cases} ({report.semantic_coverage_rate:.4f}) | "
            f"stratified_selected={report.stratified_selected_count} "
            f"[high_risk={report.forced_high_risk_count}, "
            f"risk_thresh={report.risk_threshold_selected_count}, "
            f"random_sample={report.random_sample_selected_count}], "
            f"skipped={report.stratified_skipped_count}"
        ),
        (
            f"  Provider Failures: {report.provider_failure_rate:.4f} "
            f"({report.provider_failed_count}/{report.total_cases})"
        ),
        (
            f"  Latency ms -> mean: {report.latency_ms_mean:.3f} "
            f"| p50: {report.latency_ms_p50:.3f} "
            f"| p95: {report.latency_ms_p95:.3f} "
            f"| p99: {report.latency_ms_p99:.3f}"
        ),
        (
            f"  Tokens -> in: {report.total_input_tokens} "
            f"| out: {report.total_output_tokens} "
            f"| mean/call: {report.mean_tokens_per_call:.2f}"
        ),
        (
            f"  Estimated Cost USD -> total: ${report.total_estimated_cost_usd:.6f} "
            f"| per call: ${report.cost_per_call_usd:.6f}"
        ),
        "  Per-Policy Breakdown:",
    ]
    for pm in report.per_policy:
        lines.append(
            f"    {pm.policy_id:12s} gold={pm.support_gold:2d} tp={pm.tp:2d} "
            f"fp={pm.fp:2d} fn={pm.fn:2d} "
            f"P={pm.precision:.3f} R={pm.recall:.3f} "
            f"F1={pm.f1:.3f} FNR={pm.fnr:.3f} IoU={pm.mean_span_iou}"
        )
    return "\n".join(lines)
