import assert from "node:assert/strict";
import test from "node:test";

import { isTrustedSameOrigin } from "../src/lib/auth/origin-check.ts";
import { sliceTurnWithEvidence } from "../src/features/audits/evidence-highlight.ts";
import {
  canAccessReviews,
  canClaimOrEscalateReview,
  canResolveReview,
} from "../src/features/auth/rbac.ts";
import { classifyVerificationTruth } from "../src/features/verification/truthful-status.ts";
import type { PrincipalProfile } from "../src/lib/types/api.ts";

test("truthful verification never marks FALLBACK_LOCAL or DETERMINISTIC_ONLY as fully verified", () => {
  const fb = classifyVerificationTruth({
    status: "PARTIALLY_VERIFIED",
    verificationScope: "DETERMINISTIC_ONLY",
    semanticStatus: "FALLBACK_LOCAL",
    isFallbackMode: true,
    isSafeVerified: false,
  });
  assert.equal(fb.isFullyVerified, false);
  assert.match(fb.label, /Local Fallback/i);

  const detOnly = classifyVerificationTruth({
    status: "PARTIALLY_VERIFIED",
    verificationScope: "DETERMINISTIC_ONLY",
    semanticStatus: "SKIPPED_BY_POLICY",
    isFallbackMode: false,
    isSafeVerified: false,
  });
  assert.equal(detOnly.isFullyVerified, false);
  assert.match(detOnly.label, /Deterministic Only/i);

  const degraded = classifyVerificationTruth({
    status: "REVIEW_REQUIRED",
    verificationScope: "DETERMINISTIC_ONLY_LLM_DEGRADED",
    semanticStatus: "FAILED",
    isFallbackMode: false,
    isSafeVerified: false,
  });
  assert.equal(degraded.isFullyVerified, false);

  const live = classifyVerificationTruth({
    status: "COMPLETED",
    verificationScope: "FULL_HYBRID",
    semanticStatus: "SUCCEEDED",
    isFallbackMode: false,
    isSafeVerified: true,
  });
  assert.equal(live.isFullyVerified, true);
  assert.match(live.label, /Fully Verified/i);
});

test("evidence slicer highlights exact char offsets and rejects mismatched offsets", () => {
  const turnText = "Hello caller, please share your CVV number now.";
  const excerpt = "please share your CVV";
  const start = turnText.indexOf(excerpt);
  const end = start + excerpt.length;

  const ok = sliceTurnWithEvidence(turnText, [
    {
      segmentId: "seg-1",
      ruleId: "VG-DET-002",
      severity: "CRITICAL",
      charStart: start,
      charEnd: end,
      excerptRedacted: excerpt,
    },
  ]);
  assert.equal(ok.invalidOffsets.length, 0);
  const highlighted = ok.pieces.filter((p) => p.highlighted);
  assert.equal(highlighted.length, 1);
  assert.equal(highlighted[0]?.text, excerpt);

  const bad = sliceTurnWithEvidence(turnText, [
    {
      segmentId: "seg-bad",
      ruleId: "VG-DET-002",
      severity: "CRITICAL",
      charStart: 0,
      charEnd: 10,
      excerptRedacted: "FABRICATED EXCERPT",
    },
  ]);
  assert.equal(bad.invalidOffsets.length, 1);
  assert.equal(
    bad.pieces.some((p) => p.highlighted),
    false,
  );
});

test("RBAC helpers block read-only roles and API keys from review mutations", () => {
  const readOnly: PrincipalProfile = {
    principal_type: "USER_JWT",
    tenant_id: "00000000-0000-0000-0000-000000000001",
    tenant_slug: "alpha",
    role: "READ_ONLY_OPERATOR",
    permissions: [
      "identity:read",
      "conversations:read",
      "audit_runs:read",
      "reviews:read",
      "analytics:read",
    ],
    user_id: "u1",
    email: "viewer@alpha.test",
    full_name: "Viewer",
    api_key_id: null,
  };
  assert.equal(canAccessReviews(readOnly), true);
  assert.equal(canClaimOrEscalateReview(readOnly), false);
  assert.equal(canResolveReview(readOnly), false);

  const reviewer: PrincipalProfile = {
    ...readOnly,
    role: "REVIEWER",
    permissions: [...readOnly.permissions, "reviews:claim", "reviews:resolve"],
  };
  assert.equal(canClaimOrEscalateReview(reviewer), true);
  assert.equal(canResolveReview(reviewer), true);
});

test("session Origin validator enforces strict same-origin and rejects untrusted/missing origins", () => {
  assert.equal(
    isTrustedSameOrigin({
      nextUrlOrigin: "http://0.0.0.0:3000",
      hostHeader: "localhost:3000",
      originHeader: "http://localhost:3000",
    }),
    true,
  );
  assert.equal(
    isTrustedSameOrigin({
      nextUrlOrigin: "http://localhost:3000",
      hostHeader: "localhost:3000",
      originHeader: null,
      refererHeader: "http://localhost:3000/audits",
    }),
    true,
  );
  assert.equal(
    isTrustedSameOrigin({
      nextUrlOrigin: "http://localhost:3000",
      hostHeader: "localhost:3000",
      originHeader: "https://evil.example",
    }),
    false,
  );
  assert.equal(
    isTrustedSameOrigin({
      nextUrlOrigin: "http://localhost:3000",
      hostHeader: "localhost:3000",
      originHeader: "null",
    }),
    false,
  );
  assert.equal(
    isTrustedSameOrigin({
      nextUrlOrigin: "http://localhost:3000",
      hostHeader: "localhost:3000",
      originHeader: null,
      refererHeader: null,
    }),
    false,
  );
});
