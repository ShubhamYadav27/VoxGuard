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
import { useAuth } from "@/features/auth/auth-context";
import { canAccessReviews } from "@/features/auth/rbac";
import { ApiError } from "@/lib/api/client";
import type {
  AuditSummaryResponse,
  HumanReviewSummaryResponse,
} from "@/lib/types/api";
import { formatScore, formatTimestamp, shortUuid } from "@/lib/utils/format";

function DistributionCard({
  title,
  counts,
  total,
}: {
  title: string;
  counts: Record<string, number>;
  total: number;
}) {
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <h2 className="text-sm font-semibold text-white">{title}</h2>
      {entries.length === 0 ? (
        <p className="mt-4 text-xs text-slate-400">No recorded audit distribution yet.</p>
      ) : (
        <div className="mt-4 space-y-3">
          {entries.map(([key, count]) => {
            const pct = total > 0 ? Math.round((count / total) * 100) : 0;
            return (
              <div key={key}>
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-200">{key}</span>
                  <span className="text-slate-400">
                    {count} ({pct}%)
                  </span>
                </div>
                <div className="mt-1 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-emerald-500/75"
                    style={{ width: `${Math.max(pct, count > 0 ? 4 : 0)}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

export function DashboardView() {
  const { api, principal } = useAuth();
  const [summary, setSummary] = useState<AuditSummaryResponse | null>(null);
  const [pendingReviews, setPendingReviews] = useState<HumanReviewSummaryResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumData, reviewsData] = await Promise.all([
        api.getAuditSummary(),
        canAccessReviews(principal)
          ? api.listReviews({ status: "PENDING", limit: 5, offset: 0 })
          : Promise.resolve(null),
      ]);
      setSummary(sumData);
      setPendingReviews(reviewsData?.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to load operations dashboard."));
    } finally {
      setLoading(false);
    }
  }, [api, principal]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  if (loading) {
    return <LoadingState label="Loading tenant safety telemetry and review queue…" />;
  }

  if (error) {
    if (error instanceof ApiError && error.status === 403) {
      return <UnauthorizedState detail={error.detail} />;
    }
    return (
      <ErrorState
        title="Dashboard Telemetry Error"
        detail={error.message}
        onRetry={() => void loadDashboard()}
      />
    );
  }

  if (!summary) {
    return null;
  }

  const nonHybridCount =
    summary.deterministic_only_count + summary.fallback_mode_count;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Operations Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Real-time post-call audit metrics scoped strictly to tenant{" "}
            <span className="font-mono text-emerald-300">{principal?.tenant_slug}</span>.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadDashboard()}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Refresh Metrics
          </button>
          <Link
            href="/audits"
            className="rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Explore Audits
          </Link>
        </div>
      </div>

      {nonHybridCount > 0 || summary.failed_count > 0 ? (
        <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-200">
          <span className="font-semibold">Verification Honesty Notice:</span>{" "}
          Only runs with <code className="font-mono">COMPLETED + SUCCEEDED</code> live LLM
          verification (<span className="font-semibold">{summary.fully_verified_count}</span>)
          count as fully verified. Deterministic-only (
          <span className="font-semibold">{summary.deterministic_only_count}</span>), local
          fallback (<span className="font-semibold">{summary.fallback_mode_count}</span>), and
          failed (<span className="font-semibold">{summary.failed_count}</span>) audits are
          reported separately.
        </div>
      ) : null}

      {summary.total_audits === 0 ? (
        <EmptyState
          title="No audit runs recorded for this tenant yet"
          description="Ingest a speaker-diarized transcript via POST /api/v1/transcripts to populate audit KPIs, evidence spans, and HITL queues."
        />
      ) : (
        <>
          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <div className="text-xs font-medium text-slate-400">Total Audits</div>
              <div className="mt-2 text-3xl font-semibold text-white">
                {summary.total_audits}
              </div>
              <div className="mt-2 text-xs text-slate-400">
                In progress: <span className="text-sky-300">{summary.in_progress_count}</span> ·
                Failed: <span className="text-rose-300">{summary.failed_count}</span>
              </div>
            </div>

            <div className="rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-5">
              <div className="text-xs font-medium text-emerald-300">
                Fully Verified (Live Hybrid)
              </div>
              <div className="mt-2 text-3xl font-semibold text-white">
                {summary.fully_verified_count}
              </div>
              <div className="mt-2 text-xs text-emerald-200/80">
                Excludes FALLBACK_LOCAL &amp; DETERMINISTIC_ONLY runs
              </div>
            </div>

            <div className="rounded-xl border border-sky-500/25 bg-sky-950/15 p-5">
              <div className="text-xs font-medium text-sky-300">
                Partially Verified / Fallback
              </div>
              <div className="mt-2 text-3xl font-semibold text-white">
                {summary.partially_verified_count}
              </div>
              <div className="mt-2 text-xs text-slate-300">
                Deterministic-only scope: {summary.deterministic_only_count} · Local fallback:{" "}
                <span className="text-amber-300">{summary.fallback_mode_count}</span>
              </div>
            </div>

            <div className="rounded-xl border border-rose-500/30 bg-rose-950/20 p-5">
              <div className="text-xs font-medium text-rose-300">Critical Violations</div>
              <div className="mt-2 text-3xl font-semibold text-white">
                {summary.critical_violations_count}
              </div>
              <div className="mt-2 text-xs text-rose-200/80">
                Across {summary.critical_audits_count} critical-severity audit runs
              </div>
            </div>

            <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-5">
              <div className="text-xs font-medium text-amber-300">Pending Human Reviews</div>
              <div className="mt-2 text-3xl font-semibold text-white">
                {summary.pending_reviews_count}
              </div>
              <div className="mt-2 text-xs text-amber-200/80">
                Claimed active leases: {summary.claimed_reviews_count} · Total{" "}
                <code className="font-mono">REVIEW_REQUIRED</code>:{" "}
                {summary.review_required_count}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <div className="text-xs font-medium text-slate-400">Semantic Outcomes</div>
              <div className="mt-2 space-y-1 text-xs text-slate-300">
                <div>
                  Live SUCCEEDED:{" "}
                  <span className="font-mono text-emerald-300">
                    {summary.semantic_status_counts["SUCCEEDED"] ?? 0}
                  </span>
                </div>
                <div>
                  Skipped by Policy:{" "}
                  <span className="font-mono text-sky-300">
                    {summary.semantic_status_counts["SKIPPED_BY_POLICY"] ?? 0}
                  </span>
                </div>
                <div>
                  Fallback / Failed:{" "}
                  <span className="font-mono text-amber-300">
                    {(summary.semantic_status_counts["FALLBACK_LOCAL"] ?? 0) +
                      (summary.semantic_status_counts["FAILED"] ?? 0)}
                  </span>
                </div>
              </div>
            </div>
          </section>

          <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <DistributionCard
              title="Audit Status Distribution"
              counts={summary.status_counts}
              total={summary.total_audits}
            />
            <DistributionCard
              title="Overall Severity Distribution"
              counts={summary.severity_counts}
              total={summary.total_audits}
            />
            <DistributionCard
              title="Verification Scope Distribution"
              counts={summary.verification_scope_counts}
              total={summary.total_audits}
            />
          </section>

          <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">
                  Recent Critical Audits
                </h2>
                <Link
                  href="/audits?overall_severity=CRITICAL"
                  className="text-xs text-emerald-300 hover:underline"
                >
                  View all critical →
                </Link>
              </div>
              {summary.recent_critical_audits.length === 0 ? (
                <p className="mt-4 text-xs text-slate-400">
                  No critical audits recorded in this tenant.
                </p>
              ) : (
                <div className="mt-4 space-y-3">
                  {summary.recent_critical_audits.map((run) => (
                    <Link
                      key={run.id}
                      href={`/audits/${run.id}`}
                      className="block rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 transition hover:border-slate-700"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-white">
                          {run.external_call_id}
                        </span>
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={run.overall_severity} />
                          <StatusBadge status={run.status} />
                        </div>
                      </div>
                      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                        <span>
                          Agent <code className="font-mono">{run.external_agent_id}</code> ·{" "}
                          {run.violation_count} violation(s) · risk {formatScore(run.risk_score)}
                        </span>
                        <span>{formatTimestamp(run.created_at)}</span>
                      </div>
                      <div className="mt-2">
                        <VerificationTruthBadge
                          status={run.status}
                          verificationScope={run.verification_scope}
                          semanticStatus={run.semantic_status}
                          isFallbackMode={run.is_fallback_mode}
                          isSafeVerified={run.is_safe_verified}
                        />
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">
                  Pending Human Review Queue
                </h2>
                {canAccessReviews(principal) ? (
                  <Link
                    href="/reviews"
                    className="text-xs text-emerald-300 hover:underline"
                  >
                    Open Review Center →
                  </Link>
                ) : null}
              </div>
              {pendingReviews.length === 0 ? (
                <p className="mt-4 text-xs text-slate-400">
                  No pending review tickets awaiting triage.
                </p>
              ) : (
                <div className="mt-4 space-y-3">
                  {pendingReviews.map((rev) => (
                    <Link
                      key={rev.id}
                      href={`/reviews/${rev.id}`}
                      className="block rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 transition hover:border-slate-700"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs text-white">
                          Ticket {shortUuid(rev.id)}
                        </span>
                        <div className="flex items-center gap-2">
                          <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                            P{rev.priority}
                          </span>
                          <SeverityBadge severity={rev.overall_severity} />
                        </div>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                        <span className="font-mono text-slate-300">{rev.trigger_reason}</span>
                        <span>{formatTimestamp(rev.created_at)}</span>
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
