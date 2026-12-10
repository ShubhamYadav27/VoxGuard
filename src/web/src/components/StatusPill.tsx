import React from "react";

import {
  classifyVerificationTruth,
  severityBadgeClass,
} from "@/features/verification/truthful-status";
import type {
  AuditStatus,
  SemanticStatus,
  SeverityLevel,
  VerificationScope,
} from "@/lib/types/api";

const TONE_MAP = {
  emerald: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
  sky: "border-sky-500/40 bg-sky-500/15 text-sky-200",
  amber: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  rose: "border-rose-500/40 bg-rose-500/15 text-rose-200",
  slate: "border-slate-700 bg-slate-800/80 text-slate-300",
} as const;

export function VerificationTruthBadge({
  status,
  verificationScope,
  semanticStatus,
  isFallbackMode,
  isSafeVerified,
}: {
  status: AuditStatus;
  verificationScope: VerificationScope;
  semanticStatus: SemanticStatus;
  isFallbackMode: boolean;
  isSafeVerified: boolean;
}) {
  const truth = classifyVerificationTruth({
    status,
    verificationScope,
    semanticStatus,
    isFallbackMode,
    isSafeVerified,
  });

  return (
    <span
      title={truth.explanation}
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${TONE_MAP[truth.tone]}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          truth.isFullyVerified
            ? "bg-emerald-400"
            : truth.tone === "rose"
              ? "bg-rose-400"
              : truth.tone === "amber"
                ? "bg-amber-400"
                : "bg-sky-400"
        }`}
      />
      {truth.label}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: SeverityLevel | string }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tracking-wide ${severityBadgeClass(severity)}`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const cls =
    status === "COMPLETED" || status === "RESOLVED" || status === "CONFIRMED"
      ? TONE_MAP.emerald
      : status === "FAILED" || status === "REJECTED"
        ? TONE_MAP.rose
        : status === "REVIEW_REQUIRED" ||
            status === "PENDING" ||
            status === "PENDING_REVIEW" ||
            status === "CLAIMED" ||
            status === "IN_REVIEW" ||
            status === "FALLBACK_LOCAL"
          ? TONE_MAP.amber
          : status === "PARTIALLY_VERIFIED" ||
              status === "RUNNING" ||
              status === "SEMANTIC_QUEUED" ||
              status === "QUEUED"
            ? TONE_MAP.sky
            : TONE_MAP.slate;

  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${cls}`}
    >
      {status}
    </span>
  );
}
