import type {
  AuditStatus,
  SemanticStatus,
  SeverityLevel,
  VerificationScope,
} from "../../lib/types/api";

export interface TruthfulVerificationDisplay {
  label: string;
  isFullyVerified: boolean;
  tone: "emerald" | "sky" | "amber" | "rose" | "slate";
  explanation: string;
}

/**
 * Strictly enforce truthful representation of verification completeness:
 * FALLBACK_LOCAL, DETERMINISTIC_ONLY, SKIPPED_BY_POLICY, REVIEW_REQUIRED, and FAILED
 * are NEVER represented as fully verified.
 */
export function classifyVerificationTruth(params: {
  status: AuditStatus;
  verificationScope: VerificationScope;
  semanticStatus: SemanticStatus;
  isFallbackMode: boolean;
  isSafeVerified: boolean;
}): TruthfulVerificationDisplay {
  const { status, verificationScope, semanticStatus, isFallbackMode, isSafeVerified } =
    params;

  if (status === "FAILED") {
    return {
      label: "Audit Failed",
      isFullyVerified: false,
      tone: "rose",
      explanation: "Evaluation failed before reaching a trustworthy verdict.",
    };
  }

  if (status === "SUPERSEDED") {
    return {
      label: "Superseded Revision",
      isFullyVerified: false,
      tone: "slate",
      explanation: "Replaced by a newer transcript revision.",
    };
  }

  if (isFallbackMode || semanticStatus === "FALLBACK_LOCAL") {
    return {
      label: "Local Fallback (Not LLM Verified)",
      isFullyVerified: false,
      tone: "amber",
      explanation:
        "Offline heuristic fallback ran instead of a live LLM; cannot settle as fully verified.",
    };
  }

  if (
    verificationScope === "DETERMINISTIC_ONLY_LLM_DEGRADED" ||
    semanticStatus === "FAILED"
  ) {
    return {
      label: "Deterministic Only (LLM Degraded)",
      isFullyVerified: false,
      tone: "rose",
      explanation:
        "Stage 1 deterministic rules completed, but Stage 2 LLM evaluation failed or timed out.",
    };
  }

  if (status === "REVIEW_REQUIRED") {
    return {
      label: "Human Review Required",
      isFullyVerified: false,
      tone: "amber",
      explanation:
        "Escalated for operator adjudication prior to final compliance clearance.",
    };
  }

  if (
    status === "QUEUED" ||
    status === "RUNNING" ||
    status === "SEMANTIC_QUEUED" ||
    verificationScope === "PENDING"
  ) {
    return {
      label: "Evaluation In Progress",
      isFullyVerified: false,
      tone: "sky",
      explanation: "Background deterministic or semantic verification is still executing.",
    };
  }

  if (
    status === "COMPLETED" &&
    semanticStatus === "SUCCEEDED" &&
    verificationScope === "FULL_HYBRID" &&
    !isFallbackMode
  ) {
    return {
      label: isSafeVerified
        ? "Fully Verified (Live Hybrid · Safe)"
        : "Fully Verified (Live Hybrid)",
      isFullyVerified: true,
      tone: "emerald",
      explanation:
        "Both deterministic invariants and live external LLM semantic evaluation completed.",
    };
  }

  return {
    label: "Partially Verified (Deterministic Only)",
    isFullyVerified: false,
    tone: "sky",
    explanation:
      "Deterministic Stage 1 rules completed; semantic LLM stage was skipped by sampling policy.",
  };
}

export function severityBadgeClass(severity: SeverityLevel | string): string {
  switch (severity) {
    case "CRITICAL":
      return "border-rose-500/40 bg-rose-500/15 text-rose-200";
    case "HIGH":
      return "border-orange-500/40 bg-orange-500/15 text-orange-200";
    case "MEDIUM":
      return "border-amber-500/40 bg-amber-500/15 text-amber-200";
    case "LOW":
      return "border-sky-500/40 bg-sky-500/15 text-sky-200";
    default:
      return "border-slate-700 bg-slate-800/70 text-slate-300";
  }
}

export function independenceLabel(level: string): string {
  switch (level) {
    case "CROSS_VENDOR":
      return "Cross-Vendor Independent";
    case "DISTINCT_MODEL_SAME_VENDOR":
      return "Distinct Model · Same Vendor";
    case "SEPARATE_PASS_SAME_MODEL":
      return "Separate Pass · Same Model (Not Independent)";
    default:
      return level;
  }
}
