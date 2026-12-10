"use client";

import { useParams } from "next/navigation";
import React from "react";

import { AuthGuard } from "@/components/AuthGuard";
import { AuditDetailView } from "@/features/audits/AuditDetailView";

export default function AuditDetailPage() {
  const params = useParams<{ id: string }>();
  const auditRunId = typeof params.id === "string" ? params.id : "";

  return (
    <AuthGuard requiredPermissions={["audit_runs:read"]}>
      <AuditDetailView auditRunId={auditRunId} />
    </AuthGuard>
  );
}
