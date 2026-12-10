"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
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
import { ApiError } from "@/lib/api/client";
import type {
  AuditRunSummaryItem,
  AuditStatus,
  ReviewStatus,
  SemanticStatus,
  SeverityLevel,
  VerificationScope,
} from "@/lib/types/api";
import { formatScore, formatTimestamp, shortUuid } from "@/lib/utils/format";

const PAGE_SIZE = 20;

const STATUS_OPTIONS: AuditStatus[] = [
  "QUEUED",
  "RUNNING",
  "SEMANTIC_QUEUED",
  "COMPLETED",
  "PARTIALLY_VERIFIED",
  "REVIEW_REQUIRED",
  "FAILED",
  "SUPERSEDED",
];

const SEVERITY_OPTIONS: SeverityLevel[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"];

const SCOPE_OPTIONS: VerificationScope[] = [
  "FULL_HYBRID",
  "DETERMINISTIC_ONLY",
  "DETERMINISTIC_ONLY_LLM_DEGRADED",
  "PENDING",
];

const SEMANTIC_OPTIONS: SemanticStatus[] = [
  "SUCCEEDED",
  "SKIPPED_BY_POLICY",
  "FALLBACK_LOCAL",
  "FAILED",
  "PENDING",
];

const REVIEW_OPTIONS: ReviewStatus[] = [
  "NOT_REQUIRED",
  "PENDING_REVIEW",
  "IN_REVIEW",
  "RESOLVED",
];

export function AuditExplorerView() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { api } = useAuth();

  const [searchInput, setSearchInput] = useState(searchParams.get("search") ?? "");
  const [appliedSearch, setAppliedSearch] = useState(searchParams.get("search") ?? "");
  const [statusFilter, setStatusFilter] = useState<AuditStatus | "">(
    (searchParams.get("status") as AuditStatus | null) ?? "",
  );
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | "">(
    (searchParams.get("overall_severity") as SeverityLevel | null) ?? "",
  );
  const [scopeFilter, setScopeFilter] = useState<VerificationScope | "">(
    (searchParams.get("verification_scope") as VerificationScope | null) ?? "",
  );
  const [semanticFilter, setSemanticFilter] = useState<SemanticStatus | "">(
    (searchParams.get("semantic_status") as SemanticStatus | null) ?? "",
  );
  const [reviewFilter, setReviewFilter] = useState<ReviewStatus | "">(
    (searchParams.get("review_status") as ReviewStatus | null) ?? "",
  );
  const [offset, setOffset] = useState(0);

  const [items, setItems] = useState<AuditRunSummaryItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const fetchAudits = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await api.listAudits({
        status: statusFilter,
        overall_severity: severityFilter,
        verification_scope: scopeFilter,
        semantic_status: semanticFilter,
        review_status: reviewFilter,
        search: appliedSearch,
        limit: PAGE_SIZE,
        offset,
      });
      setItems(resp.items);
      setTotal(resp.total);
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to load tenant audits."));
    } finally {
      setLoading(false);
    }
  }, [
    api,
    statusFilter,
    severityFilter,
    scopeFilter,
    semanticFilter,
    reviewFilter,
    appliedSearch,
    offset,
  ]);

  useEffect(() => {
    void fetchAudits();
  }, [fetchAudits]);

  function handleSearchSubmit(e: React.FormEvent<HTMLFormElement>): void {
    e.preventDefault();
    setOffset(0);
    setAppliedSearch(searchInput.trim());
  }

  function clearFilters(): void {
    setSearchInput("");
    setAppliedSearch("");
    setStatusFilter("");
    setSeverityFilter("");
    setScopeFilter("");
    setSemanticFilter("");
    setReviewFilter("");
    setOffset(0);
    router.replace("/audits");
  }

  const pageStart = total === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + items.length, total);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Audit Explorer
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Search and filter deterministic and semantic evaluations under tenant RLS.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void fetchAudits()}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Refresh List
        </button>
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <form onSubmit={handleSearchSubmit} className="flex flex-wrap gap-2">
          <input
            type="search"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search by external_call_id, agent ID, or audit run UUID…"
            className="min-w-64 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="submit"
            className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Search
          </button>
          <button
            type="button"
            onClick={clearFilters}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            Reset
          </button>
        </form>

        <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          <select
            aria-label="Filter by audit status"
            value={statusFilter}
            onChange={(e) => {
              setOffset(0);
              setStatusFilter(e.target.value as AuditStatus | "");
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200"
          >
            <option value="">All Statuses</option>
            {STATUS_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by overall severity"
            value={severityFilter}
            onChange={(e) => {
              setOffset(0);
              setSeverityFilter(e.target.value as SeverityLevel | "");
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200"
          >
            <option value="">All Severities</option>
            {SEVERITY_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by verification scope"
            value={scopeFilter}
            onChange={(e) => {
              setOffset(0);
              setScopeFilter(e.target.value as VerificationScope | "");
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200"
          >
            <option value="">All Verification Scopes</option>
            {SCOPE_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by semantic status"
            value={semanticFilter}
            onChange={(e) => {
              setOffset(0);
              setSemanticFilter(e.target.value as SemanticStatus | "");
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200"
          >
            <option value="">All Semantic States</option>
            {SEMANTIC_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by review status"
            value={reviewFilter}
            onChange={(e) => {
              setOffset(0);
              setReviewFilter(e.target.value as ReviewStatus | "");
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200"
          >
            <option value="">All Review States</option>
            {REVIEW_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>
        </div>
      </section>

      {loading ? (
        <LoadingState label="Querying tenant audit runs…" />
      ) : error ? (
        error instanceof ApiError && error.status === 403 ? (
          <UnauthorizedState detail={error.detail} />
        ) : (
          <ErrorState
            title="Audit Explorer Error"
            detail={error.message}
            onRetry={() => void fetchAudits()}
          />
        )
      ) : items.length === 0 ? (
        <EmptyState
          title="No audit runs match the active filters"
          description="Try clearing search keywords or adjusting status, severity, or verification scope filters."
          action={
            <button
              type="button"
              onClick={clearFilters}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
            >
              Reset all filters
            </button>
          }
        />
      ) : (
        <>
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/50">
            <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
              <thead className="bg-slate-900/90 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Call / Agent</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Truthful Verification</th>
                  <th className="px-4 py-3">Severity &amp; Risk</th>
                  <th className="px-4 py-3">Review</th>
                  <th className="px-4 py-3">Created</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((run) => (
                  <tr
                    key={run.id}
                    className="transition-colors hover:bg-slate-900/80"
                  >
                    <td className="px-4 py-3">
                      <div className="font-mono font-semibold text-white">
                        {run.external_call_id}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-400">
                        {run.external_agent_id} · rev {run.revision_number} ·{" "}
                        <span className="font-mono">{shortUuid(run.id)}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={run.status} />
                      <div className="mt-1 font-mono text-[10px] text-slate-400">
                        sem: {run.semantic_status}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <VerificationTruthBadge
                        status={run.status}
                        verificationScope={run.verification_scope}
                        semanticStatus={run.semantic_status}
                        isFallbackMode={run.is_fallback_mode}
                        isSafeVerified={run.is_safe_verified}
                      />
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={run.overall_severity} />
                        <span className="font-mono text-slate-300">
                          {run.violation_count} hits
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-400">
                        risk {formatScore(run.risk_score)}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={run.review_status} />
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatTimestamp(run.created_at)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/audits/${run.id}`}
                        className="inline-flex items-center rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 font-medium text-slate-100 hover:border-emerald-500/50 hover:text-emerald-300"
                      >
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <span>
              Showing {pageStart}–{pageEnd} of {total} audits
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={offset + items.length >= total}
                onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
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
