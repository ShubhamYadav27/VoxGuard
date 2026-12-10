import React from "react";

export function LoadingState({ label = "Loading data…" }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-900/50 px-6 py-12 text-center"
    >
      <div className="h-6 w-6 animate-spin rounded-full border-2 border-slate-700 border-t-emerald-400" />
      <p className="mt-3 text-sm text-slate-300">{label}</p>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/30 px-6 py-10 text-center">
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="mt-1.5 text-sm text-slate-400">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  title = "Unable to load data",
  detail,
  onRetry,
}: {
  title?: string;
  detail: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="rounded-xl border border-rose-500/30 bg-rose-950/30 p-5 text-rose-100"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-rose-200">{title}</h3>
          <p className="mt-1 text-sm text-rose-300/90">{detail}</p>
        </div>
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className="rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 text-xs font-medium text-rose-100 hover:bg-rose-500/30"
          >
            Retry
          </button>
        ) : null}
      </div>
    </div>
  );
}

export function UnauthorizedState({
  title = "Access Denied",
  detail = "Your current tenant role does not grant permission for this resource.",
}: {
  title?: string;
  detail?: string;
}) {
  return (
    <div className="rounded-xl border border-amber-500/30 bg-amber-950/25 p-6 text-amber-100">
      <span className="inline-block rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-xs font-medium text-amber-200">
        403 · RBAC Restricted
      </span>
      <h2 className="mt-3 text-base font-semibold text-white">{title}</h2>
      <p className="mt-1 text-sm text-amber-200/80">{detail}</p>
    </div>
  );
}
