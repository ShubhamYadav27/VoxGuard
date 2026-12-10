/**
 * Strict TypeScript contracts mirroring VoxGuard FastAPI Pydantic v2 schemas.
 * Field names and status literals match src/voxguard/modules/{identity,ingestion,audit,reviews}/schemas.py.
 */

export type PrincipalType = "USER_JWT" | "API_KEY";

export type Role =
  | "TENANT_ADMIN"
  | "AUDITOR"
  | "REVIEWER"
  | "READ_ONLY_OPERATOR"
  | "INGEST_SERVICE";

export type Permission =
  | "identity:read"
  | "tenant:users:read"
  | "tenant:users:manage"
  | "tenant:api_keys:read"
  | "tenant:api_keys:manage"
  | "agents:read"
  | "agents:write"
  | "policies:read"
  | "policies:write"
  | "policies:publish"
  | "conversations:ingest"
  | "conversations:read"
  | "audit_runs:read"
  | "audit_runs:reaudit"
  | "audit_runs:retry"
  | "reviews:read"
  | "reviews:claim"
  | "reviews:resolve"
  | "analytics:read";

export interface PrincipalProfile {
  principal_type: PrincipalType;
  tenant_id: string;
  tenant_slug: string;
  role: Role;
  permissions: Permission[];
  user_id: string | null;
  email: string | null;
  full_name: string | null;
  api_key_id: string | null;
}

export interface ClientSessionBundle {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  principal: PrincipalProfile;
}

export interface LoginCredentials {
  email: string;
  password: string;
  tenant_slug?: string | null;
}

export interface ProblemValidationError {
  field?: string;
  code?: string;
  message: string;
}

export interface ProblemDetail {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  instance?: string;
  errors?: ProblemValidationError[];
}

export type AuditStatus =
  | "QUEUED"
  | "RUNNING"
  | "SEMANTIC_QUEUED"
  | "COMPLETED"
  | "PARTIALLY_VERIFIED"
  | "REVIEW_REQUIRED"
  | "FAILED"
  | "SUPERSEDED";

export type VerificationScope =
  | "PENDING"
  | "FULL_HYBRID"
  | "DETERMINISTIC_ONLY"
  | "DETERMINISTIC_ONLY_LLM_DEGRADED";

export type SemanticStatus =
  | "PENDING"
  | "SKIPPED_BY_POLICY"
  | "SUCCEEDED"
  | "FALLBACK_LOCAL"
  | "FAILED";

export type ReviewStatus =
  | "NOT_REQUIRED"
  | "PENDING_REVIEW"
  | "IN_REVIEW"
  | "RESOLVED";

export type SeverityLevel = "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type ReviewTicketStatus = "PENDING" | "CLAIMED" | "RESOLVED" | "EXPIRED";

export type ReviewDecisionInput =
  | "CONFIRMED"
  | "FALSE_POSITIVE"
  | "SEVERITY_OVERRIDDEN";

export type SeverityOverrideInput = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type NumericString = string | number;

export interface EvidenceSegmentResponse {
  id: string;
  turn_index: number;
  char_start: number;
  char_end: number;
  speaker_role: string;
  excerpt_redacted: string;
  excerpt_hash: string;
}

export interface ViolationResponse {
  id: string;
  rule_id: string;
  category: string;
  severity: string;
  confidence: NumericString;
  calibrated_confidence: NumericString;
  detector_type: string;
  verification_status: string;
  primary_turn_index: number;
  rationale: string;
  detector_metadata: Record<string, unknown>;
  evidence_segments: EvidenceSegmentResponse[];
  created_at: string;
}

export interface ProcessingEventResponse {
  id: string;
  seq_no: number;
  event_type: string;
  stage: string;
  actor_type: string;
  actor_id: string;
  payload: Record<string, unknown>;
  prev_event_hash: string;
  event_hash: string;
  created_at: string;
}

export interface AuditRunDetailResponse {
  id: string;
  conversation_id: string;
  transcript_revision_id: string;
  policy_version_id: string;
  attempt_group: number;
  status: AuditStatus;
  verification_scope: VerificationScope;
  semantic_status: SemanticStatus;
  review_status: ReviewStatus;
  is_safe_verified: boolean;
  is_fallback_mode: boolean;
  overall_severity: SeverityLevel;
  risk_score: NumericString;
  violation_count: number;
  llm_invoked: boolean;
  retry_count: number;
  failure_code: string | NoneOrString;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
  violations: ViolationResponse[];
  processing_events: ProcessingEventResponse[];
}

type NoneOrString = string | null;

export interface AuditRunSummaryItem {
  id: string;
  conversation_id: string;
  transcript_revision_id: string;
  policy_version_id: string;
  external_call_id: string;
  external_agent_id: string;
  revision_number: number;
  attempt_group: number;
  status: AuditStatus;
  verification_scope: VerificationScope;
  semantic_status: SemanticStatus;
  review_status: ReviewStatus;
  is_safe_verified: boolean;
  is_fallback_mode: boolean;
  overall_severity: SeverityLevel;
  risk_score: NumericString;
  violation_count: number;
  llm_invoked: boolean;
  failure_code: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface AuditRunListResponse {
  items: AuditRunSummaryItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditSummaryResponse {
  total_audits: number;
  fully_verified_count: number;
  partially_verified_count: number;
  deterministic_only_count: number;
  fallback_mode_count: number;
  review_required_count: number;
  in_progress_count: number;
  failed_count: number;
  critical_audits_count: number;
  critical_violations_count: number;
  pending_reviews_count: number;
  claimed_reviews_count: number;
  status_counts: Record<string, number>;
  severity_counts: Record<string, number>;
  verification_scope_counts: Record<string, number>;
  semantic_status_counts: Record<string, number>;
  recent_critical_audits: AuditRunSummaryItem[];
}

export interface SemanticEvaluationResponse {
  id: string;
  selected_for_semantic: boolean;
  selection_reason: string;
  configured_sample_rate: NumericString;
  provider_name: string | null;
  model_name: string | null;
  model_version: string | null;
  verifier_provider_name: string | null;
  verifier_model_name: string | null;
  verifier_model_version: string | null;
  verification_mode: string;
  verifier_independence_level: string;
  is_cross_provider: boolean;
  prompt_version: string;
  input_tokens: number;
  output_tokens: number;
  verifier_input_tokens: number;
  verifier_output_tokens: number;
  estimated_cost_usd: NumericString;
  execution_duration_ms: number;
  failure_status: string | null;
  created_at: string;
}

export interface SemanticCandidateSupportingRef {
  turn_index?: number;
  reason?: string;
}

export interface SemanticCandidateResponse {
  id: string;
  policy_id: string;
  policy_version: string;
  claimed_severity: string;
  confidence: NumericString;
  turn_index: number;
  char_start: number | null;
  char_end: number | null;
  quoted_excerpt: string;
  explanation: string;
  reasoning_summary: string;
  supporting_context_refs: SemanticCandidateSupportingRef[];
  evidence_verified: boolean;
  evidence_failure_reason: string | null;
  verifier_decision: string;
  verifier_confidence: NumericString | null;
  verifier_reason: string | NoneOrString;
  disagreement_reason: string | NoneOrString;
  final_status: string;
  persisted_violation_id: string | null;
  created_at: string;
}

export interface SemanticFindingsResponse {
  audit_run_id: string;
  status: AuditStatus;
  verification_scope: VerificationScope;
  semantic_status: SemanticStatus;
  is_safe_verified: boolean;
  is_fallback_mode: boolean;
  ai_failure_code: string | null;
  evaluation: SemanticEvaluationResponse | null;
  candidates: SemanticCandidateResponse[];
}

export interface RedactedTurnResponse {
  turn_index: number;
  speaker_id: string;
  role: string;
  start_ms: number;
  end_ms: number;
  text_redacted: string;
}

export interface TranscriptRevisionResponse {
  transcript_id: string;
  conversation_id: string;
  external_call_id: string;
  agent_id: string;
  external_agent_id: string;
  revision_number: number;
  external_revision_id: string | null;
  ingest_order_status: string;
  is_latest: boolean;
  content_hash: string;
  turn_count: number;
  pii_redaction_summary: Record<string, number>;
  metadata: Record<string, unknown>;
  turns_redacted: RedactedTurnResponse[];
  latest_audit_run: {
    id: string;
    policy_version_id: string;
    status: string;
    verification_scope: string;
    semantic_status: string;
    created_at: string;
  } | null;
  created_at: string;
}

export interface HumanReviewEventResponse {
  id: string;
  seq_no: number;
  action: string;
  actor_id: string;
  decision: string | null;
  notes: string | null;
  created_at: string;
}

export interface HumanReviewSummaryResponse {
  id: string;
  audit_run_id: string;
  violation_id: string | null;
  priority: number;
  trigger_reason: string;
  status: ReviewTicketStatus;
  claimed_by: string | null;
  claim_expires_at: string | null;
  decision: string | null;
  reviewer_id: string | null;
  reviewer_notes: string | null;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
  audit_run_status: AuditStatus;
  overall_severity: SeverityLevel;
  verification_scope: VerificationScope;
  semantic_status: SemanticStatus;
}

export interface HumanReviewListResponse {
  items: HumanReviewSummaryResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface HumanReviewDetailResponse {
  review: HumanReviewSummaryResponse;
  risk_score: NumericString;
  violation_count: number;
  ai_failure_code: string | null;
  violations: ViolationResponse[];
  semantic_evaluation: SemanticEvaluationResponse | null;
  semantic_candidates: SemanticCandidateResponse[];
  review_events: HumanReviewEventResponse[];
}

export interface ReviewClaimResponse {
  id: string;
  audit_run_id: string;
  status: ReviewTicketStatus;
  claimed_by: string;
  claim_expires_at: string;
  audit_review_status: ReviewStatus;
}

export interface ReviewResolveRequest {
  decision: ReviewDecisionInput;
  notes: string;
  override_severity?: SeverityOverrideInput | null;
}

export interface ReviewResolveResponse {
  id: string;
  audit_run_id: string;
  status: ReviewTicketStatus;
  decision: string;
  reviewer_id: string;
  reviewer_notes: string | null;
  resolved_at: string;
  audit_run_status: AuditStatus;
  audit_review_status: ReviewStatus;
  is_safe_verified: boolean;
}

export interface ReviewEscalateRequest {
  reason: string;
}

export interface ReviewEscalateResponse {
  id: string;
  audit_run_id: string;
  status: ReviewTicketStatus;
  priority: number;
  audit_run_status: AuditStatus;
  audit_review_status: ReviewStatus;
}
