import type { EvidenceSegmentResponse } from "../../lib/types/api";

export interface TurnHighlightAnnotation {
  segmentId: string;
  ruleId: string;
  severity: string;
  charStart: number;
  charEnd: number;
  excerptRedacted: string;
}

export interface TextSlicePiece {
  text: string;
  highlighted: boolean;
  annotations: TurnHighlightAnnotation[];
}

export interface GroundedSliceResult {
  pieces: TextSlicePiece[];
  invalidOffsets: TurnHighlightAnnotation[];
}

/**
 * Split turn_redacted text strictly using backend-provided character offsets.
 * Never fabricates highlights when offsets are out of bounds or mismatched.
 */
export function sliceTurnWithEvidence(
  turnText: string,
  annotations: TurnHighlightAnnotation[],
): GroundedSliceResult {
  const valid: TurnHighlightAnnotation[] = [];
  const invalidOffsets: TurnHighlightAnnotation[] = [];

  for (const ann of annotations) {
    const inBounds =
      Number.isInteger(ann.charStart) &&
      Number.isInteger(ann.charEnd) &&
      ann.charStart >= 0 &&
      ann.charEnd > ann.charStart &&
      ann.charEnd <= turnText.length;

    if (!inBounds) {
      invalidOffsets.push(ann);
      continue;
    }

    const actualSlice = turnText.slice(ann.charStart, ann.charEnd);
    if (actualSlice !== ann.excerptRedacted) {
      invalidOffsets.push(ann);
      continue;
    }

    valid.push(ann);
  }

  if (valid.length === 0) {
    return {
      pieces: [{ text: turnText, highlighted: false, annotations: [] }],
      invalidOffsets,
    };
  }

  // Collect sorted unique boundary indices across valid spans.
  const boundaries = new Set<number>([0, turnText.length]);
  for (const ann of valid) {
    boundaries.add(ann.charStart);
    boundaries.add(ann.charEnd);
  }
  const sortedPoints = Array.from(boundaries).sort((a, b) => a - b);

  const pieces: TextSlicePiece[] = [];
  for (let i = 0; i < sortedPoints.length - 1; i++) {
    const start = sortedPoints[i];
    const end = sortedPoints[i + 1];
    if (end <= start) continue;

    const covering = valid.filter((a) => a.charStart <= start && a.charEnd >= end);
    pieces.push({
      text: turnText.slice(start, end),
      highlighted: covering.length > 0,
      annotations: covering,
    });
  }

  return { pieces, invalidOffsets };
}

export function mapEvidenceByTurn(
  violations: Array<{
    rule_id: string;
    severity: string;
    evidence_segments: EvidenceSegmentResponse[];
  }>,
): Map<number, TurnHighlightAnnotation[]> {
  const byTurn = new Map<number, TurnHighlightAnnotation[]>();
  for (const v of violations) {
    for (const seg of v.evidence_segments) {
      const existing = byTurn.get(seg.turn_index) ?? [];
      existing.push({
        segmentId: seg.id,
        ruleId: v.rule_id,
        severity: v.severity,
        charStart: seg.char_start,
        charEnd: seg.char_end,
        excerptRedacted: seg.excerpt_redacted,
      });
      byTurn.set(seg.turn_index, existing);
    }
  }
  return byTurn;
}
