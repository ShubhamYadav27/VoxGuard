import type { NumericString } from "@/lib/types/api";

export function toNumeric(value: NumericString | null | undefined): number {
  if (value === null || value === undefined) {
    return 0;
  }
  const parsed = typeof value === "number" ? value : Number.parseFloat(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

export function formatScore(value: NumericString | null | undefined, digits = 2): string {
  return toNumeric(value).toFixed(digits);
}

export function formatPercent(value: NumericString | null | undefined, digits = 0): string {
  return `${(toNumeric(value) * 100).toFixed(digits)}%`;
}

export function formatCostUsd(value: NumericString | null | undefined): string {
  return `$${toNumeric(value).toFixed(6)}`;
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) {
    return "—";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleString("en-US", {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) {
    return "—";
  }
  if (ms < 1000) {
    return `${ms} ms`;
  }
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatTurnWindowMs(startMs: number, endMs: number): string {
  const fmt = (val: number): string => {
    const totalSec = Math.max(0, Math.floor(val / 1000));
    const min = Math.floor(totalSec / 60);
    const sec = totalSec % 60;
    const remMs = Math.max(0, val % 1000);
    return `${String(min).padStart(2, "0")}:${String(sec).padStart(2, "0")}.${String(remMs).padStart(3, "0")}`;
  };
  return `${fmt(startMs)} - ${fmt(endMs)}`;
}

export function shortUuid(id: string | null | undefined): string {
  if (!id) {
    return "—";
  }
  if (id.length <= 13) {
    return id;
  }
  return `${id.slice(0, 8)}…${id.slice(-4)}`;
}
