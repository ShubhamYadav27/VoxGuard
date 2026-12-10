import type {
  AuditRunDetailResponse,
  AuditRunListResponse,
  AuditStatus,
  AuditSummaryResponse,
  HumanReviewDetailResponse,
  HumanReviewListResponse,
  PrincipalProfile,
  ProblemDetail,
  ReviewClaimResponse,
  ReviewEscalateRequest,
  ReviewEscalateResponse,
  ReviewResolveRequest,
  ReviewResolveResponse,
  ReviewStatus,
  ReviewTicketStatus,
  SemanticFindingsResponse,
  SemanticStatus,
  SeverityLevel,
  TranscriptRevisionResponse,
  VerificationScope,
} from "@/lib/types/api";

export const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000"
).replace(/\/+$/, "");

export class ApiError extends Error {
  public readonly status: number;
  public readonly errorCode: string;
  public readonly title: string;
  public readonly detail: string;

  constructor(params: {
    status: number;
    errorCode?: string;
    title: string;
    detail: string;
  }) {
    super(params.detail);
    this.name = "ApiError";
    this.status = params.status;
    this.errorCode = params.errorCode ?? `http-${params.status}`;
    this.title = params.title;
    this.detail = params.detail;
  }
}

export async function parseApiError(response: Response): Promise<ApiError> {
  const status = response.status;
  let title = response.statusText || `HTTP ${status}`;
  let detail = `Request failed with status ${status}.`;
  let errorCode: string | undefined;

  try {
    const raw = (await response.json()) as ProblemDetail & {
      detail?: string | Array<{ msg?: string; loc?: Array<string | number> }>;
    };
    if (typeof raw.title === "string" && raw.title.trim()) {
      title = raw.title;
    }
    if (typeof raw.type === "string" && raw.type.includes("/")) {
      errorCode = raw.type.split("/").pop();
    }
    if (typeof raw.detail === "string" && raw.detail.trim()) {
      detail = raw.detail;
    } else if (Array.isArray(raw.detail) && raw.detail.length > 0) {
      const first = raw.detail[0];
      const field = first?.loc?.slice(1).join(".") ?? "request";
      detail = `${field}: ${first?.msg ?? "validation error"}`;
    } else if (Array.isArray(raw.errors) && raw.errors.length > 0) {
      detail = raw.errors
        .slice(0, 3)
        .map((e) => (e.field ? `${e.field}: ${e.message}` : e.message))
        .join("; ");
    }
  } catch {
    // Preserve status-based fallback message if non-JSON response body.
  }

  return new ApiError({ status, errorCode, title, detail });
}

export interface ListAuditsQuery {
  status?: AuditStatus | "";
  verification_scope?: VerificationScope | "";
  semantic_status?: SemanticStatus | "";
  review_status?: ReviewStatus | "";
  overall_severity?: SeverityLevel | "";
  search?: string;
  limit?: number;
  offset?: number;
}

export interface ListReviewsQuery {
  status?: ReviewTicketStatus | "";
  trigger_reason?: string;
  limit?: number;
  offset?: number;
}

export interface ApiClientDeps {
  getAccessToken: () => string | null;
  refreshAccessToken: () => Promise<string | null>;
  onSessionExpired: () => void;
}

export class VoxGuardApiClient {
  private readonly deps: ApiClientDeps;

  constructor(deps: ApiClientDeps) {
    this.deps = deps;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const token = this.deps.getAccessToken();
    const headers = new Headers(init.headers);
    if (!headers.has("Content-Type") && init.body !== undefined) {
      headers.set("Content-Type", "application/json");
    }
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }

    let response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers,
      cache: "no-store",
    });

    if (response.status === 401) {
      const refreshedToken = await this.deps.refreshAccessToken();
      if (!refreshedToken) {
        this.deps.onSessionExpired();
        throw await parseApiError(response);
      }
      const retryHeaders = new Headers(init.headers);
      if (!retryHeaders.has("Content-Type") && init.body !== undefined) {
        retryHeaders.set("Content-Type", "application/json");
      }
      retryHeaders.set("Authorization", `Bearer ${refreshedToken}`);
      response = await fetch(`${API_BASE_URL}${path}`, {
        ...init,
        headers: retryHeaders,
        cache: "no-store",
      });
      if (response.status === 401) {
        this.deps.onSessionExpired();
        throw await parseApiError(response);
      }
    }

    if (!response.ok) {
      throw await parseApiError(response);
    }

    return (await response.json()) as T;
  }

  getMe(): Promise<PrincipalProfile> {
    return this.request<PrincipalProfile>("/api/v1/auth/me");
  }

  getAuditSummary(): Promise<AuditSummaryResponse> {
    return this.request<AuditSummaryResponse>("/api/v1/audits/summary");
  }

  listAudits(query: ListAuditsQuery = {}): Promise<AuditRunListResponse> {
    const params = new URLSearchParams();
    if (query.status) params.set("status", query.status);
    if (query.verification_scope) {
      params.set("verification_scope", query.verification_scope);
    }
    if (query.semantic_status) params.set("semantic_status", query.semantic_status);
    if (query.review_status) params.set("review_status", query.review_status);
    if (query.overall_severity) {
      params.set("overall_severity", query.overall_severity);
    }
    if (query.search?.trim()) params.set("search", query.search.trim());
    if (query.limit !== undefined) params.set("limit", String(query.limit));
    if (query.offset !== undefined) params.set("offset", String(query.offset));
    const qs = params.toString();
    return this.request<AuditRunListResponse>(
      `/api/v1/audits${qs ? `?${qs}` : ""}`,
    );
  }

  getAuditDetail(auditRunId: string): Promise<AuditRunDetailResponse> {
    return this.request<AuditRunDetailResponse>(
      `/api/v1/audits/${encodeURIComponent(auditRunId)}`,
    );
  }

  getSemanticFindings(auditRunId: string): Promise<SemanticFindingsResponse> {
    return this.request<SemanticFindingsResponse>(
      `/api/v1/audits/${encodeURIComponent(auditRunId)}/semantic-findings`,
    );
  }

  getTranscriptRevision(transcriptId: string): Promise<TranscriptRevisionResponse> {
    return this.request<TranscriptRevisionResponse>(
      `/api/v1/transcripts/${encodeURIComponent(transcriptId)}`,
    );
  }

  listReviews(query: ListReviewsQuery = {}): Promise<HumanReviewListResponse> {
    const params = new URLSearchParams();
    if (query.status) params.set("status", query.status);
    if (query.trigger_reason) params.set("trigger_reason", query.trigger_reason);
    if (query.limit !== undefined) params.set("limit", String(query.limit));
    if (query.offset !== undefined) params.set("offset", String(query.offset));
    const qs = params.toString();
    return this.request<HumanReviewListResponse>(
      `/api/v1/reviews${qs ? `?${qs}` : ""}`,
    );
  }

  getReviewDetail(reviewId: string): Promise<HumanReviewDetailResponse> {
    return this.request<HumanReviewDetailResponse>(
      `/api/v1/reviews/${encodeURIComponent(reviewId)}`,
    );
  }

  claimReview(reviewId: string): Promise<ReviewClaimResponse> {
    return this.request<ReviewClaimResponse>(
      `/api/v1/reviews/${encodeURIComponent(reviewId)}/claim`,
      { method: "POST" },
    );
  }

  escalateReview(
    reviewId: string,
    body: ReviewEscalateRequest,
  ): Promise<ReviewEscalateResponse> {
    return this.request<ReviewEscalateResponse>(
      `/api/v1/reviews/${encodeURIComponent(reviewId)}/escalate`,
      { method: "POST", body: JSON.stringify(body) },
    );
  }

  resolveReview(
    reviewId: string,
    body: ReviewResolveRequest,
  ): Promise<ReviewResolveResponse> {
    return this.request<ReviewResolveResponse>(
      `/api/v1/reviews/${encodeURIComponent(reviewId)}/resolve`,
      { method: "POST", body: JSON.stringify(body) },
    );
  }
}
