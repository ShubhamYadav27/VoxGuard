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
import { canClaimOrEscalateReview, canResolveReview } from "@/features/auth/rbac";
import { ApiError } from "@/lib/api/client";
import type {
  HumanReviewSummaryResponse,
  ReviewTicketStatus,
} from "@/lib/types/api";
import { formatTimestamp, shortUuid } from "@/lib/utils/format";

const PAGE_SIZE = 25;

const TRIGGER_OPTIONS = [
  "CRITICAL_SEVERITY",
  "UNCERTAINTY_BAND",
  "VERIFIER_DISAGREEMENT",
  "LLM_UNAVAILABLE",
  "MANUAL_FLAG",
];

export function ReviewQueueView() {
  const { api, principal } = useAuth();
  const [statusFilter, setStatusFilter] = useState<ReviewTicketStatus | "">("PENDING");
  const [triggerFilter, setTriggerFilter] = useState("");
  const [offset, setOffset] = useState(0);

  const [items, setItems] = useState<HumanReviewSummaryResponse[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const canMutate =
    canClaimOrEscalateReview(principal) || canResolveReview(principal);

  const loadQueue = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await api.listReviews({
        status: statusFilter,
        trigger_reason: triggerFilter,
        limit: PAGE_SIZE,
        offset,
      });
      setItems(resp.items);
      setTotal(resp.total);
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to load review queue."));
    } finally {
      setLoading(false);
    }
  }, [api, statusFilter, triggerFilter, offset]);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Human Review Center
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Priority-ordered HITL escalation queue (priority DESC, created ASC) under tenant RLS.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadQueue()}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Refresh Queue
        </button>
      </div>

      {!canMutate ? (
        <div className="rounded-xl border border-slate-700 bg-slate-900/70 px-4 py-3 text-xs text-slate-300">
          <span className="font-semibold text-white">Read-Only Queue Access:</span>{" "}
          Role <code className="font-mono">{principal?.role}</code> can inspect review tickets
          and evidence, while claim, escalate, and resolve operations require{" "}
          <code className="font-mono">REVIEWER</code> or{" "}
          <code className="font-mono">TENANT_ADMIN</code>.
        </div>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
        <div className="flex flex-wrap gap-1.5">
          {(["PENDING", "CLAIMED", "RESOLVED", ""] as const).map((tab) => {
            const label = tab === "" ? "ALL" : tab;
            const active = statusFilter === tab;
            return (
              <button
                key={label}
                type="button"
                onClick={() => {
                  setOffset(0);
                  setStatusFilter(tab);
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-emerald-500 text-slate-950"
                    : "border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <select
          aria-label="Filter by trigger reason"
          value={triggerFilter}
          onChange={(e) => {
            setOffset(0);
            setTriggerFilter(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Trigger Reasons</option>
          {TRIGGER_OPTIONS.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      </div>

      {loading ? (
        <LoadingState label="Loading prioritized review tickets…" />
      ) : error ? (
        error instanceof ApiError && error.status === 403 ? (
          <UnauthorizedState detail={error.detail} />
        ) : (
          <ErrorState
            title="Review Queue Error"
            detail={error.message}
            onRetry={() => void loadQueue()}
          />
        )
      ) : items.length === 0 ? (
        <EmptyState
          title="No human review tickets in this filter"
          description="Escalated critical findings, uncertainty-band semantic findings, and verifier disagreements appear here."
        />
      ) : (
        <>
          <div className="space-y-3">
            {items.map((rev) => (
              <div
                key={rev.id}
                className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 transition hover:border-slate-700"
              >
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-xs font-semibold text-amber-200">
                      P{rev.priority}
                    </span>
                    <StatusBadge status={rev.status} />
                    <SeverityBadge severity={rev.overall_severity} />
                    <span className="font-mono text-xs font-medium text-white">
                      {rev.trigger_reason}
                    </span>
                    {rev.decision ? <StatusBadge status={rev.decision} /> : null}
                  </div>

                  <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                    <span>
                      Ticket <code className="font-mono text-slate-200">{shortUuid(rev.id)}</code>
                    </span>
                    <span>
                      Audit{" "}
                      <Link
                        href={`/audits/${rev.audit_run_id}`}
                        className="font-mono text-emerald-300 hover:underline"
                      >
                        {shortUuid(rev.audit_run_id)}
                      </Link>
                    </span>
                    <span>Created {formatTimestamp(rev.created_at)}</span>
                    {rev.claimed_by ? (
                      <span className="font-mono text-sky-300">
                        Claimed by {rev.claimed_by}
                        {rev.claim_expires_at
                          ? ` (expires ${formatTimestamp(rev.claim_expires_at)})`
                          : ""}
                      </span>
                    ) : null}
                  </div>

                  <div>
                    <VerificationTruthBadge
                      status={rev.audit_run_status}
                      verificationScope={rev.verification_scope}
                      semanticStatus={rev.semantic_status}
                      isFallbackMode={rev.semantic_status === "FALLBACK_LOCAL"}
                      isSafeVerified={false}
                    />
                  </div>
                </div>

                <Link
                  href={`/reviews/${rev.id}`}
                  className="rounded-lg bg-slate-800 px-3.5 py-2 text-xs font-semibold text-white ring-1 ring-slate-700 hover:bg-emerald-500 hover:text-slate-950 hover:ring-emerald-400"
                >
                  Open Ticket →
                </Link>
              </div>
            ))}
          </div>

          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>
              Showing {offset + 1}–{Math.min(offset + items.length, total)} of {total} tickets
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset((p) => Math.max(0, p - PAGE_SIZE))}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={offset + items.length >= total}
                onClick={() => setOffset((p) => p + PAGE_SIZE)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
