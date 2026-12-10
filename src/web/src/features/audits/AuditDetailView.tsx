"use client";

import Link from "next/link";
import React, { useCallback, useEffect, useState } from "react";

import {
  EmptyState,
  ErrorState,
  LoadingState,
  UnauthorizedState,
} from "@/components/StatePanels";
import {
  SeverityBadge,
  StatusBadge,
  VerificationTruthBadge,
} from "@/components/StatusPill";
import { TranscriptEvidenceViewer } from "@/features/audits/TranscriptEvidenceViewer";
import { useAuth } from "@/features/auth/auth-context";
import { independenceLabel } from "@/features/verification/truthful-status";
import { ApiError } from "@/lib/api/client";
import type {
  AuditRunDetailResponse,
  SemanticFindingsResponse,
  TranscriptRevisionResponse,
} from "@/lib/types/api";
import {
  formatCostUsd,
  formatDurationMs,
  formatScore,
  formatTimestamp,
  shortUuid,
} from "@/lib/utils/format";

export function AuditDetailView({ auditRunId }: { auditRunId: string }) {
  const { api } = useAuth();
  const [audit, setAudit] = useState<AuditRunDetailResponse | null>(null);
  const [semantic, setSemantic] = useState<SemanticFindingsResponse | null>(null);
  const [transcript, setTranscript] = useState<TranscriptRevisionResponse | null>(null);
  const [transcriptError, setTranscriptError] = useState<string | null>(null);
  const [focusedTurn, setFocusedTurn] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError(null);
    setTranscriptError(null);
    try {
      const [auditData, semData] = await Promise.all([
        api.getAuditDetail(auditRunId),
        api.getSemanticFindings(auditRunId),
      ]);
      setAudit(auditData);
      setSemantic(semData);

      try {
        const revData = await api.getTranscriptRevision(
          auditData.transcript_revision_id,
        );
        setTranscript(revData);
      } catch (tErr) {
        setTranscript(null);
        setTranscriptError(
          tErr instanceof Error
            ? tErr.message
            : "Transcript snapshot unavailable for this account.",
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to load audit detail."));
    } finally {
      setLoading(false);
    }
  }, [api, auditRunId]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  if (loading) {
    return <LoadingState label="Loading audit detail, evidence spans, and telemetry…" />;
  }

  if (error) {
    if (error instanceof ApiError && error.status === 403) {
      return <UnauthorizedState detail={error.detail} />;
    }
    return (
      <ErrorState
        title={error instanceof ApiError && error.status === 404 ? "Audit Not Found" : "Audit Load Error"}
        detail={error.message}
        onRetry={() => void loadDetail()}
      />
    );
  }

  if (!audit) {
    return null;
  }

  const semEval = semantic?.evaluation ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Link href="/audits" className="hover:text-emerald-300">
              ← Audit Explorer
            </Link>
            <span>/</span>
            <span className="font-mono text-slate-300">{audit.id}</span>
          </div>
          <h1 className="mt-2 text-2xl font-semibold text-white">
            Audit Verification Inspection
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadDetail()}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Refresh Audit
        </button>
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <VerificationTruthBadge
              status={audit.status}
              verificationScope={audit.verification_scope}
              semanticStatus={audit.semantic_status}
              isFallbackMode={audit.is_fallback_mode}
              isSafeVerified={audit.is_safe_verified}
            />
            <SeverityBadge severity={audit.overall_severity} />
            <StatusBadge status={audit.status} />
            <StatusBadge status={audit.review_status} />
          </div>
          {audit.review_status !== "NOT_REQUIRED" ? (
            <Link
              href="/reviews"
              className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/25"
            >
              Open Human Review Center →
            </Link>
          ) : null}
        </div>

        <dl className="mt-4 grid grid-cols-2 gap-4 border-t border-slate-800 pt-4 text-xs sm:grid-cols-4 lg:grid-cols-6">
          <div>
            <dt className="text-slate-400">Verification Scope</dt>
            <dd className="mt-1 font-mono text-slate-100">{audit.verification_scope}</dd>
          </div>
          <div>
            <dt className="text-slate-400">Semantic Status</dt>
            <dd className="mt-1 font-mono text-slate-100">{audit.semantic_status}</dd>
          </div>
          <div>
            <dt className="text-slate-400">Violations / Risk</dt>
            <dd className="mt-1 font-mono text-slate-100">
              {audit.violation_count} ({formatScore(audit.risk_score)})
            </dd>
          </div>
          <div>
            <dt className="text-slate-400">Safe Verified</dt>
            <dd className="mt-1 font-mono text-slate-100">
              {audit.is_safe_verified ? "true" : "false"}
            </dd>
          </div>
          <div>
            <dt className="text-slate-400">Failure Code</dt>
            <dd className="mt-1 font-mono text-rose-300">
              {audit.failure_code ?? semantic?.ai_failure_code ?? "None"}
            </dd>
          </div>
          <div>
            <dt className="text-slate-400">Completed At</dt>
            <dd className="mt-1 text-slate-200">{formatTimestamp(audit.completed_at)}</dd>
          </div>
        </dl>
      </section>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="xl:col-span-7">
          {transcript ? (
            <TranscriptEvidenceViewer
              transcript={transcript}
              violations={audit.violations}
              highlightedTurnIndex={focusedTurn}
            />
          ) : (
            <EmptyState
              title="Transcript revision unavailable"
              description={transcriptError ?? "Unable to load frozen redacted turns."}
            />
          )}
        </div>

        <div className="space-y-6 xl:col-span-5">
          <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">
              Grounded Violations ({audit.violations.length})
            </h2>
            {audit.violations.length === 0 ? (
              <p className="mt-3 text-xs text-slate-400">
                No violations persisted for this audit run.
              </p>
            ) : (
              <div className="mt-4 space-y-3">
                {audit.violations.map((v) => (
                  <div
                    key={v.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-white">
                        {v.rule_id} · {v.category}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge severity={v.severity} />
                        <StatusBadge status={v.verification_status} />
                      </div>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-300">
                      {v.rationale}
                    </p>
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                      <span>
                        Detector: <code className="font-mono">{v.detector_type}</code> ·
                        cal_conf {formatScore(v.calibrated_confidence)}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setFocusedTurn(v.primary_turn_index);
                          document
                            .getElementById(`transcript-turn-${v.primary_turn_index}`)
                            ?.scrollIntoView({ behavior: "smooth", block: "center" });
                        }}
                        className="font-mono text-emerald-300 hover:underline"
                      >
                        Jump to Turn #{v.primary_turn_index}
                      </button>
                    </div>
                    {v.evidence_segments.map((seg) => (
                      <div
                        key={seg.id}
                        className="mt-2 rounded border border-rose-500/25 bg-rose-950/20 p-2 text-[11px]"
                      >
                        <div className="font-mono text-rose-200">
                          Turn #{seg.turn_index} [{seg.char_start}:{seg.char_end}] ·{" "}
                          {seg.speaker_role} · sha256:{shortUuid(seg.excerpt_hash)}
                        </div>
                        <blockquote className="mt-1 italic text-slate-200">
                          &ldquo;{seg.excerpt_redacted}&rdquo;
                        </blockquote>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">
              Stage 2 Semantic &amp; Verifier Audit
            </h2>
            {!semEval ? (
              <p className="mt-3 text-xs text-slate-400">
                No Stage 2 semantic evaluation record was created (run stayed deterministic
                or queued).
              </p>
            ) : (
              <div className="mt-3 space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div>
                    <span className="text-slate-400">Selection Reason</span>
                    <div className="mt-0.5 font-mono text-slate-100">
                      {semEval.selection_reason}
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-400">Verifier Independence</span>
                    <div className="mt-0.5 font-medium text-amber-200">
                      {independenceLabel(semEval.verifier_independence_level)}
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-400">Primary Model</span>
                    <div className="mt-0.5 font-mono text-slate-200">
                      {semEval.provider_name ?? "—"} / {semEval.model_name ?? "—"}
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-400">Verifier Model</span>
                    <div className="mt-0.5 font-mono text-slate-200">
                      {semEval.verifier_provider_name ?? "—"} /{" "}
                      {semEval.verifier_model_name ?? "—"}
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-400">Tokens (Primary / Verifier)</span>
                    <div className="mt-0.5 font-mono text-slate-200">
                      {semEval.input_tokens + semEval.output_tokens} /{" "}
                      {semEval.verifier_input_tokens + semEval.verifier_output_tokens}
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-400">Latency &amp; Est. Cost</span>
                    <div className="mt-0.5 font-mono text-slate-200">
                      {formatDurationMs(semEval.execution_duration_ms)} ·{" "}
                      {formatCostUsd(semEval.estimated_cost_usd)}
                    </div>
                  </div>
                </div>

                {semEval.failure_status ? (
                  <div className="rounded border border-rose-500/35 bg-rose-950/30 p-2.5 font-mono text-rose-200">
                    Provider failure_status: {semEval.failure_status}
                  </div>
                ) : null}

                {semantic && semantic.candidates.length > 0 ? (
                  <div className="space-y-2">
                    <h3 className="text-xs font-semibold text-slate-300">
                      Semantic Candidates ({semantic.candidates.length})
                    </h3>
                    {semantic.candidates.map((cand) => (
                      <div
                        key={cand.id}
                        className="rounded-lg border border-slate-800 bg-slate-950/70 p-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-white">
                            {cand.policy_id} · Turn #{cand.turn_index}
                          </span>
                          <StatusBadge status={cand.final_status} />
                        </div>
                        <p className="mt-1.5 text-slate-300">{cand.explanation}</p>
                        <div className="mt-1.5 font-mono text-[10px] text-slate-400">
                          Evidence: {cand.evidence_verified ? "VERIFIED" : "FAILED"}{" "}
                          {cand.evidence_failure_reason
                            ? `(${cand.evidence_failure_reason})`
                            : ""}{" "}
                          · Verifier: {cand.verifier_decision}
                        </div>
                        {cand.verifier_reason ? (
                          <div className="mt-1 text-[11px] text-slate-400">
                            Verifier rationale: {cand.verifier_reason}
                          </div>
                        ) : null}
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            )}
          </section>
        </div>
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <h2 className="text-sm font-semibold text-white">
          Immutable Hash-Chained Processing Timeline ({audit.processing_events.length})
        </h2>
        <div className="mt-4 space-y-2">
          {audit.processing_events.map((ev) => (
            <div
              key={ev.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2 text-xs"
            >
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono text-slate-500">#{ev.seq_no}</span>
                <StatusBadge status={ev.event_type} />
                <span className="font-mono text-slate-300">{ev.stage}</span>
                <span className="text-slate-400">
                  {ev.actor_type}:{ev.actor_id}
                </span>
              </div>
              <div className="flex items-center gap-3 font-mono text-[11px] text-slate-500">
                <span>hash:{shortUuid(ev.event_hash)}</span>
                <span>{formatTimestamp(ev.created_at)}</span>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
