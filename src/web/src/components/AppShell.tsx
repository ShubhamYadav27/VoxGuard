"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import React from "react";

import { useAuth } from "@/features/auth/auth-context";
import {
  canAccessReviews,
  canClaimOrEscalateReview,
  canResolveReview,
  hasPermission,
} from "@/features/auth/rbac";
import { shortUuid } from "@/lib/utils/format";

interface NavItem {
  href: string;
  label: string;
  visible: boolean;
  matches: (pathname: string) => boolean;
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { principal, logout } = useAuth();

  const baseNavItems: NavItem[] = [
    {
      href: "/",
      label: "Operations Dashboard",
      visible: hasPermission(principal, "audit_runs:read"),
      matches: (p: string) => p === "/",
    },
    {
      href: "/audits",
      label: "Audit Explorer",
      visible: hasPermission(principal, "audit_runs:read"),
      matches: (p: string) => p === "/audits" || p.startsWith("/audits/"),
    },
    {
      href: "/reviews",
      label: "Human Review Center",
      visible: canAccessReviews(principal),
      matches: (p: string) => p === "/reviews" || p.startsWith("/reviews/"),
    },
  ];
  const navItems = baseNavItems.filter((item) => item.visible);

  async function handleLogout(allSessions: boolean): Promise<void> {
    await logout(allSessions);
    router.replace("/login");
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-6">
            <Link href="/" className="flex items-center gap-2.5">
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 font-mono text-sm font-bold text-emerald-300">
                VG
              </span>
              <div>
                <div className="text-sm font-semibold tracking-tight text-white">
                  VoxGuard
                </div>
                <div className="text-[11px] text-slate-400">
                  Safety &amp; Invariant Console
                </div>
              </div>
            </Link>

            <nav aria-label="Primary navigation" className="flex items-center gap-1">
              {navItems.map((item) => {
                const active = item.matches(pathname);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                      active
                        ? "bg-slate-800 text-white"
                        : "text-slate-300 hover:bg-slate-900 hover:text-white"
                    }`}
                  >
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          </div>

          {principal ? (
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <div
                title={`Tenant bound strictly by JWT claim: ${principal.tenant_id}`}
                className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/90 px-2.5 py-1.5"
              >
                <span className="text-slate-400">Tenant</span>
                <span className="font-mono font-medium text-emerald-300">
                  {principal.tenant_slug}
                </span>
                <span className="hidden font-mono text-slate-500 sm:inline">
                  ({shortUuid(principal.tenant_id)})
                </span>
              </div>

              <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/90 px-2.5 py-1.5">
                <span className="font-medium text-slate-200">
                  {principal.full_name ?? principal.email ?? "Operator"}
                </span>
                <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-200">
                  {principal.role}
                </span>
                {!canClaimOrEscalateReview(principal) && !canResolveReview(principal) ? (
                  <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                    Read-Only Review
                  </span>
                ) : null}
              </div>

              <button
                type="button"
                onClick={() => void handleLogout(false)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800"
              >
                Sign out
              </button>
            </div>
          ) : null}
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">{children}</main>
    </div>
  );
}
