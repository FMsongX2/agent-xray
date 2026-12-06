// Splits a file into plain text and hidden runs for the side-by-side X-ray view.

import type { RevealEntry, Span } from '../core/index.ts';
import { codepointLabel } from '../core/index.ts';

export type XraySegment =
  | { kind: 'text'; text: string }
  | {
      kind: 'hidden';
      /** Index of the run in RevealEntry.hidden. */
      index: number;
      span: Span;
      /** What the agent reads in place of the run: decoded text or character names. */
      label: string;
      codepoints: number[];
    };

/**
 * Segments of `content` with each hidden span of `entry` replaced by its
 * agent-view label. Labels are taken from entry.agentView, which renders each
 * run as ⟦label⟧ between the unchanged text around it.
 */
export function buildXray(content: string, entry: RevealEntry): XraySegment[] {
  const spans = entry.hidden;
  const view = entry.agentView;
  const out: XraySegment[] = [];
  let pos = 0;
  let q = 0;
  spans.forEach((span, i) => {
    const before = content.slice(pos, span.start);
    if (before) out.push({ kind: 'text', text: before });
    q += before.length;
    if (view[q] === '⟦') q++;
    const next = spans[i + 1];
    const after = content.slice(span.end, next ? next.start : content.length);
    let close: number;
    if (next) {
      close = view.indexOf('⟧' + after + '⟦', q);
      if (close < 0) close = view.indexOf('⟧', q);
    } else {
      close = view.length - after.length - 1;
    }
    if (close < q) close = q;
    const raw = content.slice(span.start, span.end);
    out.push({ kind: 'hidden', index: i, span, label: view.slice(q, close), codepoints: [...raw].map((c) => c.codePointAt(0)!) });
    q = close + 1;
    pos = span.end;
  });
  const tail = content.slice(pos);
  if (tail) out.push({ kind: 'text', text: tail });
  return out;
}

/** 'U+E004E U+E006F ... (335 code points)' for a chip tooltip or the codepoint view. */
export function codepointSummary(codepoints: number[], max = 8): string {
  const head = codepoints.slice(0, max).map((cp) => 'U+' + cp.toString(16).toUpperCase().padStart(4, '0'));
  const more = codepoints.length > max ? ` ... (${codepoints.length} code points)` : '';
  return head.join(' ') + more;
}

/** Distinct character names in a run, for example 'TAG U+E0041, ZWSP U+200B'. */
export function codepointNames(codepoints: number[], max = 4): string {
  const names = [...new Set(codepoints.map(codepointLabel))];
  return names.slice(0, max).join(', ') + (names.length > max ? ', ...' : '');
}
