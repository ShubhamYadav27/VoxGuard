"use client";

import React from "react";

import { AuthGuard } from "@/components/AuthGuard";
import { DashboardView } from "@/features/dashboard/DashboardView";

export default function HomePage() {
  return (
    <AuthGuard requiredPermissions={["audit_runs:read", "analytics:read"]}>
      <DashboardView />
    </AuthGuard>
  );
}
