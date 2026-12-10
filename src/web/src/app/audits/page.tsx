"use client";

import React, { Suspense } from "react";

import { AuthGuard } from "@/components/AuthGuard";
import { LoadingState } from "@/components/StatePanels";
import { AuditExplorerView } from "@/features/audits/AuditExplorerView";

export default function AuditsPage() {
  return (
    <AuthGuard requiredPermissions={["audit_runs:read"]}>
      <Suspense fallback={<LoadingState label="Loading Audit Explorer…" />}>
        <AuditExplorerView />
      </Suspense>
    </AuthGuard>
  );
}
