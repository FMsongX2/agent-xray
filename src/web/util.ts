// Small display helpers shared by the web components.

import type { Capability, Finding, Report, Severity, ToolNode } from '../core/index.ts';

export const CAP_LABEL: Record<Capability, string> = {
  untrusted_content: 'Reads untrusted content',
  private_data: 'Touches private data',
  exfiltration: 'Can send data out',
};

export const CAP_SHORT: Record<Capability, string> = {
  untrusted_content: 'untrusted content',
  private_data: 'private data',
  exfiltration: 'sends data out',
};

export const CAP_COLOR: Record<Capability, string> = {
  untrusted_content: '#f59e0b',
  private_data: '#a78bfa',
  exfiltration: '#f43f5e',
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: '#ff4d6d',
  high: '#ff8c42',
  medium: '#ffd166',
  low: '#7dd3fc',
  info: '#94a3b8',
};

export const CAPS: Capability[] = ['untrusted_content', 'private_data', 'exfiltration'];

// Line-start offsets per text, so a list of findings costs one pass per file instead of one per finding.
const lineStartCache = new Map<string, number[]>();

/** 1-based line and column of a UTF-16 offset. */
export function lineCol(text: string | undefined, offset: number): { line: number; col: number } {
  if (!text) return { line: 1, col: offset + 1 };
  let starts = lineStartCache.get(text);
  if (!starts) {
    starts = [0];
    for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
    if (lineStartCache.size >= 16) lineStartCache.clear();
    lineStartCache.set(text, starts);
  }
  const at = Math.min(offset, text.length);
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= at) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, col: offset - starts[lo]! + 1 };
}

/** Make hidden and control characters visible in evidence strings. */
export function printable(s: string): string {
  return s.replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/gu,
    (ch) => `<U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`,
  );
}

/** 'server · tool' with wildcard nodes spelled out. */
export function toolLabel(id: string): string {
  const i = id.indexOf('/');
  if (i < 0) return id;
  const tool = id.slice(i + 1);
  return `${id.slice(0, i)} · ${tool === '*' ? 'all tools' : tool}`;
}

export function shortTool(id: string): string {
  const i = id.indexOf('/');
  return i < 0 ? id : id.slice(i + 1) === '*' ? id.slice(0, i) : id.slice(i + 1);
}

export function plural(n: number, word: string, many = word + 's'): string {
  return `${n} ${n === 1 ? word : many}`;
}

/** Findings that are the injected instruction behind a flow edge (high or above). */
export function instructionFindings(report: Report, ids: string[]): Finding[] {
  const byId = new Map(report.findings.map((f) => [f.id, f]));
  return [...new Set(ids)]
    .map((id) => byId.get(id))
    .filter((f): f is Finding => !!f && f.rule !== 'graph.trifecta' && (f.severity === 'critical' || f.severity === 'high'));
}

/** Column of a tool in the attack graph: its most dangerous capability. */
export function toolColumn(t: ToolNode): 0 | 1 | 2 {
  if (t.capabilities.includes('exfiltration')) return 2;
  if (t.capabilities.includes('private_data')) return 1;
  return 0;
}

/** Strip the trailing '(... knowledge base)' or '(heuristic)' marker from a capability reason. */
export function reasonText(reason: string): { cap: Capability | undefined; text: string; source: string } {
  const m = /^(untrusted_content|private_data|exfiltration):\s*(.*?)(?:\s*\(((?:[^()]*)knowledge base|heuristic)\))?$/.exec(reason);
  if (!m) return { cap: undefined, text: reason, source: '' };
  return { cap: m[1] as Capability, text: m[2] ?? '', source: m[3] ?? '' };
}
