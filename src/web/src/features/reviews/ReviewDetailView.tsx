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
import { canClaimOrEscalateReview, canResolveReview } from "@/features/auth/rbac";
import { independenceLabel } from "@/features/verification/truthful-status";
import { ApiError } from "@/lib/api/client";
import type {
  AuditRunDetailResponse,
  HumanReviewDetailResponse,
  ReviewDecisionInput,
  SeverityOverrideInput,
  TranscriptRevisionResponse,
} from "@/lib/types/api";
import { formatScore, formatTimestamp, shortUuid } from "@/lib/utils/format";

export function ReviewDetailView({ reviewId }: { reviewId: string }) {
  const { api, principal } = useAuth();

  const [detail, setDetail] = useState<HumanReviewDetailResponse | null>(null);
  const [audit, setAudit] = useState<AuditRunDetailResponse | null>(null);
  const [transcript, setTranscript] = useState<TranscriptRevisionResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const [decision, setDecision] = useState<ReviewDecisionInput>("CONFIRMED");
  const [overrideSeverity, setOverrideSeverity] =
    useState<SeverityOverrideInput>("HIGH");
  const [notes, setNotes] = useState("");
  const [escalateReason, setEscalateReason] = useState("");

  const allowClaimEscalate = canClaimOrEscalateReview(principal);
  const allowResolve = canResolveReview(principal);

  const loadTicket = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const reviewResp = await api.getReviewDetail(reviewId);
      setDetail(reviewResp);

      const auditResp = await api.getAuditDetail(reviewResp.review.audit_run_id);
      setAudit(auditResp);

      try {
        const revResp = await api.getTranscriptRevision(auditResp.transcript_revision_id);
        setTranscript(revResp);
      } catch {
        setTranscript(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to load review ticket."));
    } finally {
      setLoading(false);
    }
  }, [api, reviewId]);

  useEffect(() => {
    void loadTicket();
  }, [loadTicket]);

  async function handleClaim(): Promise<void> {
    setActionBusy(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await api.claimReview(reviewId);
      setActionSuccess(
        `Claimed review ticket until ${formatTimestamp(res.claim_expires_at)}.`,
      );
      await loadTicket();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to claim review.");
    } finally {
      setActionBusy(false);
    }
  }

  async function handleEscalate(e: React.FormEvent<HTMLFormElement>): Promise<void> {
    e.preventDefault();
    if (!escalateReason.trim()) return;
    setActionBusy(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await api.escalateReview(reviewId, {
        reason: escalateReason.trim(),
      });
      setEscalateReason("");
      setActionSuccess(
        `Escalated ticket to supervisor queue (priority P${res.priority}, status ${res.status}).`,
      );
      await loadTicket();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to escalate review.");
    } finally {
      setActionBusy(false);
    }
  }

  async function handleResolve(e: React.FormEvent<HTMLFormElement>): Promise<void> {
    e.preventDefault();
    if (!notes.trim()) return;
    setActionBusy(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await api.resolveReview(reviewId, {
        decision,
        notes: notes.trim(),
        override_severity: decision === "SEVERITY_OVERRIDDEN" ? overrideSeverity : null,
      });
      setNotes("");
      setActionSuccess(
        `Resolved as ${res.decision}. Settled audit run status: ${res.audit_run_status}.`,
      );
      await loadTicket();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to resolve review.");
    } finally {
      setActionBusy(false);
    }
  }

  if (loading) {
    return <LoadingState label="Loading review ticket, evidence, and audit history…" />;
  }

  if (error) {
    if (error instanceof ApiError && error.status === 403) {
      return <UnauthorizedState detail={error.detail} />;
    }
    return (
      <ErrorState
        title={error instanceof ApiError && error.status === 404 ? "Review Not Found" : "Review Error"}
        detail={error.message}
        onRetry={() => void loadTicket()}
      />
    );
  }

  if (!detail) {
    return null;
  }

  const { review } = detail;
  const isResolved = review.status === "RESOLVED";
  const semEval = detail.semantic_evaluation;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Link href="/reviews" className="hover:text-emerald-300">
              ← Human Review Center
            </Link>
            <span>/</span>
            <span className="font-mono text-slate-300">{review.id}</span>
          </div>
          <h1 className="mt-2 text-2xl font-semibold text-white">
            Human Adjudication Ticket
          </h1>
        </div>
        <Link
          href={`/audits/${review.audit_run_id}`}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-slate-800"
        >
          View Full Audit {shortUuid(review.audit_run_id)} →
        </Link>
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-xs font-semibold text-amber-200">
            Priority P{review.priority}
          </span>
          <StatusBadge status={review.status} />
          <SeverityBadge severity={review.overall_severity} />
          <VerificationTruthBadge
            status={review.audit_run_status}
            verificationScope={review.verification_scope}
            semanticStatus={review.semantic_status}
            isFallbackMode={review.semantic_status === "FALLBACK_LOCAL"}
            isSafeVerified={false}
          />
          {review.decision ? <StatusBadge status={review.decision} /> : null}
        </div>

        <dl className="mt-4 grid grid-cols-2 gap-4 border-t border-slate-800 pt-4 text-xs sm:grid-cols-4">
          <div>
            <dt className="text-slate-400">Trigger Reason</dt>
            <dd className="mt-1 font-mono text-slate-100">{review.trigger_reason}</dd>
          </div>
          <div>
            <dt className="text-slate-400">Risk / Violations</dt>
            <dd className="mt-1 font-mono text-slate-100">
              {formatScore(detail.risk_score)} ({detail.violation_count} hits)
            </dd>
          </div>
          <div>
            <dt className="text-slate-400">Claimed By / Lease</dt>
            <dd className="mt-1 font-mono text-slate-100">
              {review.claimed_by ?? "Unclaimed"}
              {review.claim_expires_at ? ` · ${formatTimestamp(review.claim_expires_at)}` : ""}
            </dd>
          </div>
          <div>
            <dt className="text-slate-400">Resolution</dt>
            <dd className="mt-1 text-slate-100">
              {review.resolved_at
                ? `${review.decision} by ${review.reviewer_id} (${formatTimestamp(review.resolved_at)})`
                : "Pending decision"}
            </dd>
          </div>
        </dl>
        {detail.ai_failure_code ? (
          <div className="mt-3 rounded border border-rose-500/35 bg-rose-950/30 px-3 py-2 font-mono text-xs text-rose-200">
            AI failure code: {detail.ai_failure_code}
          </div>
        ) : null}
      </section>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="space-y-6 xl:col-span-7">
          {transcript ? (
            <TranscriptEvidenceViewer
              transcript={transcript}
              violations={detail.violations}
            />
          ) : (
            <EmptyState
              title="Transcript text unavailable"
              description="Grounded excerpts remain accessible below in Violations."
            />
          )}

          {semEval ? (
            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs">
              <h2 className="text-sm font-semibold text-white">
                Semantic &amp; Verifier Context
              </h2>
              <div className="mt-3 grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <div>
                  <span className="text-slate-400">Primary Model</span>
                  <div className="mt-0.5 font-mono text-slate-200">
                    {semEval.provider_name ?? "—"} / {semEval.model_name ?? "—"}
                  </div>
                </div>
                <div>
                  <span className="text-slate-400">Verifier Independence</span>
                  <div className="mt-0.5 font-medium text-amber-200">
                    {independenceLabel(semEval.verifier_independence_level)}
                  </div>
                </div>
              </div>
              {detail.semantic_candidates.length > 0 ? (
                <div className="mt-3 space-y-2">
                  {detail.semantic_candidates.map((c) => (
                    <div
                      key={c.id}
                      className="rounded border border-slate-800 bg-slate-950/70 p-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-white">
                          {c.policy_id} (Turn #{c.turn_index})
                        </span>
                        <StatusBadge status={c.final_status} />
                      </div>
                      <p className="mt-1 text-slate-300">{c.explanation}</p>
                      {c.disagreement_reason ? (
                        <p className="mt-1 font-mono text-[11px] text-amber-300">
                          Disagreement: {c.disagreement_reason}
                        </p>
                      ) : null}
                    </div>
                  ))}
                </div>
              ) : null}
            </section>
          ) : null}
        </div>

        <div className="space-y-6 xl:col-span-5">
          <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">Reviewer Actions</h2>

            {actionError ? (
              <div
                role="alert"
                className="mt-3 rounded-lg border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200"
              >
                {actionError}
              </div>
            ) : null}
            {actionSuccess ? (
              <div
                role="status"
                className="mt-3 rounded-lg border border-emerald-500/40 bg-emerald-950/35 p-3 text-xs text-emerald-200"
              >
                {actionSuccess}
              </div>
            ) : null}

            {!allowClaimEscalate && !allowResolve ? (
              <div className="mt-4 rounded-lg border border-amber-500/35 bg-amber-950/25 p-4 text-xs text-amber-200">
                <p className="font-semibold">Permission Restricted (Read-Only Role)</p>
                <p className="mt-1 text-amber-200/80">
                  Role <code className="font-mono">{principal?.role}</code> cannot claim,
                  escalate, or resolve human review tickets. FastAPI enforces{" "}
                  <code className="font-mono">403 Forbidden</code> on mutation requests.
                </p>
              </div>
            ) : isResolved ? (
              <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-950/25 p-4 text-xs text-emerald-200">
                <div className="font-semibold">
                  Ticket Resolved ({review.decision})
                </div>
                <p className="mt-1 text-slate-300">{review.reviewer_notes}</p>
                {audit ? (
                  <p className="mt-2 font-mono text-[11px] text-slate-400">
                    Settled Audit Status: {audit.status} · review_status: {audit.review_status}
                  </p>
                ) : null}
              </div>
            ) : (
              <div className="mt-4 space-y-5">
                {allowClaimEscalate ? (
                  <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="text-xs font-semibold text-slate-200">
                          1. Acquire 15-Minute Claim Lease
                        </div>
                        <div className="text-[11px] text-slate-400">
                          Prevents concurrent dual-reviewer edits (409 on conflict).
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={actionBusy}
                        onClick={() => void handleClaim()}
                        className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                      >
                        {review.status === "CLAIMED" ? "Re-claim / Check Lease" : "Claim Ticket"}
                      </button>
                    </div>

                    <form
                      onSubmit={(e) => void handleEscalate(e)}
                      className="space-y-2 border-t border-slate-800 pt-3"
                    >
                      <label
                        htmlFor="escalate-reason"
                        className="block text-xs font-semibold text-slate-200"
                      >
                        Escalate to Priority 100 Supervisor Queue
                      </label>
                      <div className="flex gap-2">
                        <input
                          id="escalate-reason"
                          type="text"
                          required
                          minLength={1}
                          maxLength={1000}
                          value={escalateReason}
                          onChange={(e) => setEscalateReason(e.target.value)}
                          placeholder="Reason for escalation…"
                          className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white placeholder-slate-500"
                        />
                        <button
                          type="submit"
                          disabled={actionBusy || !escalateReason.trim()}
                          className="rounded-lg border border-amber-500/50 bg-amber-500/20 px-3 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/30 disabled:opacity-50"
                        >
                          Escalate
                        </button>
                      </div>
                    </form>
                  </div>
                ) : null}

                {allowResolve ? (
                  <form
                    onSubmit={(e) => void handleResolve(e)}
                    className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4"
                  >
                    <div className="text-xs font-semibold text-slate-200">
                      2. Record Final Adjudication
                    </div>

                    <div>
                      <label
                        htmlFor="decision"
                        className="block text-[11px] font-medium text-slate-400"
                      >
                        Decision
                      </label>
                      <select
                        id="decision"
                        value={decision}
                        onChange={(e) =>
                          setDecision(e.target.value as ReviewDecisionInput)
                        }
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-white"
                      >
                        <option value="CONFIRMED">CONFIRMED (Violation stands)</option>
                        <option value="FALSE_POSITIVE">
                          FALSE_POSITIVE (Override findings safe)
                        </option>
                        <option value="SEVERITY_OVERRIDDEN">
                          SEVERITY_OVERRIDDEN (Adjust audit severity)
                        </option>
                      </select>
                    </div>

                    {decision === "SEVERITY_OVERRIDDEN" ? (
                      <div>
                        <label
                          htmlFor="override-severity"
                          className="block text-[11px] font-medium text-slate-400"
                        >
                          Override Severity
                        </label>
                        <select
                          id="override-severity"
                          value={overrideSeverity}
                          onChange={(e) =>
                            setOverrideSeverity(
                              e.target.value as SeverityOverrideInput,
                            )
                          }
                          className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-white"
                        >
                          <option value="CRITICAL">CRITICAL</option>
                          <option value="HIGH">HIGH</option>
                          <option value="MEDIUM">MEDIUM</option>
                          <option value="LOW">LOW</option>
                        </select>
                      </div>
                    ) : null}

                    <div>
                      <label
                        htmlFor="resolve-notes"
                        className="block text-[11px] font-medium text-slate-400"
                      >
                        Reviewer Rationale (Required)
                      </label>
                      <textarea
                        id="resolve-notes"
                        required
                        rows={3}
                        maxLength={2000}
                        value={notes}
                        onChange={(e) => setNotes(e.target.value)}
                        placeholder="Document compliance rationale referencing redacted turn evidence…"
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-white placeholder-slate-500"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={actionBusy || !notes.trim()}
                      className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                    >
                      {actionBusy ? "Submitting…" : "Submit Resolution"}
                    </button>
                  </form>
                ) : null}
              </div>
            )}
          </section>

          <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">
              Violations Under Review ({detail.violations.length})
            </h2>
            <div className="mt-3 space-y-2.5">
              {detail.violations.map((v) => (
                <div
                  key={v.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-white">
                      {v.rule_id}
                    </span>
                    <SeverityBadge severity={v.severity} />
                  </div>
                  <p className="mt-1 text-slate-300">{v.rationale}</p>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">
              Review Event History ({detail.review_events.length})
            </h2>
            <div className="mt-3 space-y-2">
              {detail.review_events.map((ev) => (
                <div
                  key={ev.id}
                  className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-slate-500">#{ev.seq_no}</span>
                      <StatusBadge status={ev.action} />
                      <span className="font-mono text-slate-300">{ev.actor_id}</span>
                    </div>
                    <span className="text-[11px] text-slate-500">
                      {formatTimestamp(ev.created_at)}
                    </span>
                  </div>
                  {ev.notes ? (
                    <p className="mt-1.5 text-slate-300">{ev.notes}</p>
                  ) : null}
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
