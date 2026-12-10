"use client";

import { useRouter } from "next/navigation";
import React, { useEffect } from "react";

import { AppShell } from "@/components/AppShell";
import { LoadingState, UnauthorizedState } from "@/components/StatePanels";
import { useAuth } from "@/features/auth/auth-context";
import { hasPermission } from "@/features/auth/rbac";
import type { Permission } from "@/lib/types/api";

export function AuthGuard({
  requiredPermissions = [],
  children,
}: {
  requiredPermissions?: Permission[];
  children: React.ReactNode;
}) {
  const router = useRouter();
  const { status, principal } = useAuth();

  useEffect(() => {
    if (status === "unauthenticated") {
      router.replace("/login");
    } else if (status === "expired") {
      router.replace("/login?reason=expired");
    }
  }, [status, router]);

  if (status === "initializing") {
    return (
      <div className="mx-auto max-w-2xl px-4 py-20">
        <LoadingState label="Restoring verified operator session…" />
      </div>
    );
  }

  if (status !== "authenticated" || !principal) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-20">
        <LoadingState label="Redirecting to operator sign-in…" />
      </div>
    );
  }

  const missing = requiredPermissions.filter((perm) => !hasPermission(principal, perm));
  if (missing.length > 0) {
    return (
      <AppShell>
        <UnauthorizedState
          detail={`Role ${principal.role} lacks required permission(s): ${missing.join(", ")}.`}
        />
      </AppShell>
    );
  }

  return <AppShell>{children}</AppShell>;
}
