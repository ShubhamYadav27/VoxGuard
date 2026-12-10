"use client";

import React, { useMemo } from "react";

import {
  mapEvidenceByTurn,
  sliceTurnWithEvidence,
} from "@/features/audits/evidence-highlight";
import type {
  TranscriptRevisionResponse,
  ViolationResponse,
} from "@/lib/types/api";
import { formatTurnWindowMs, shortUuid } from "@/lib/utils/format";

export function TranscriptEvidenceViewer({
  transcript,
  violations,
  highlightedTurnIndex,
}: {
  transcript: TranscriptRevisionResponse;
  violations: ViolationResponse[];
  highlightedTurnIndex?: number | null;
}) {
  const evidenceByTurn = useMemo(() => mapEvidenceByTurn(violations), [violations]);
  const piiEntries = Object.entries(transcript.pii_redaction_summary);

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-sm font-semibold text-white">
            Frozen Redacted Transcript (Rev {transcript.revision_number})
          </h2>
          <p className="mt-1 font-mono text-xs text-slate-400">
            Call {transcript.external_call_id} · Agent {transcript.external_agent_id} ·
            Hash {shortUuid(transcript.content_hash)} · {transcript.ingest_order_status}
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {piiEntries.length === 0 ? (
            <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
              No PII patterns redacted
            </span>
          ) : (
            piiEntries.map(([entity, count]) => (
              <span
                key={entity}
                className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-200"
              >
                {entity}: {count}
              </span>
            ))
          )}
        </div>
      </div>

      <div className="mt-4 space-y-3">
        {transcript.turns_redacted.map((turn) => {
          const turnAnns = evidenceByTurn.get(turn.turn_index) ?? [];
          const { pieces, invalidOffsets } = sliceTurnWithEvidence(
            turn.text_redacted,
            turnAnns,
          );
          const isFocused = highlightedTurnIndex === turn.turn_index;
          const isAgent = turn.role.toUpperCase() === "AGENT";

          return (
            <div
              key={turn.turn_index}
              id={`transcript-turn-${turn.turn_index}`}
              className={`rounded-lg border p-3.5 transition ${
                isFocused
                  ? "border-emerald-500/60 bg-emerald-950/15"
                  : turnAnns.length > 0
                    ? "border-rose-500/35 bg-slate-950/90"
                    : "border-slate-800 bg-slate-950/60"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-slate-500">#{turn.turn_index}</span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono font-semibold ${
                      isAgent
                        ? "bg-indigo-500/20 text-indigo-200"
                        : "bg-slate-800 text-slate-300"
                    }`}
                  >
                    {turn.role}
                  </span>
                  <span className="font-mono text-slate-400">{turn.speaker_id}</span>
                </div>
                <span className="font-mono text-slate-500">
                  {formatTurnWindowMs(turn.start_ms, turn.end_ms)}
                </span>
              </div>

              <p className="mt-2 whitespace-pre-wrap text-sm leading-relaxed text-slate-100">
                {pieces.map((piece, idx) =>
                  piece.highlighted ? (
                    <mark
                      key={`${turn.turn_index}-${idx}`}
                      title={piece.annotations
                        .map(
                          (a) =>
                            `${a.ruleId} [${a.charStart}:${a.charEnd}] (${a.severity})`,
                        )
                        .join(" | ")}
                      className="rounded bg-rose-500/30 px-1 py-0.5 text-rose-100 ring-1 ring-rose-400/50"
                    >
                      {piece.text}
                    </mark>
                  ) : (
                    <React.Fragment key={`${turn.turn_index}-${idx}`}>
                      {piece.text}
                    </React.Fragment>
                  ),
                )}
              </p>

              {turnAnns.length > 0 ? (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {turnAnns.map((ann) => (
                    <span
                      key={ann.segmentId}
                      className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[10px] text-rose-200"
                    >
                      {ann.ruleId} [{ann.charStart}:{ann.charEnd}]
                    </span>
                  ))}
                </div>
              ) : null}

              {invalidOffsets.length > 0 ? (
                <div className="mt-2 rounded border border-amber-500/40 bg-amber-950/30 px-2.5 py-1.5 text-[11px] text-amber-200">
                  Evidence offset check mismatch on {invalidOffsets.length} span(s); exact
                  unhighlighted backend excerpts remain listed in the Violations panel.
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </section>
  );
}
