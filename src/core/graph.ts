// Attack-path search over tool capabilities and the minimal fix set.
//
// A lethal-trifecta path is an ordered triple of enabled tools:
//   source (untrusted_content) -> reader (private_data) -> sink (exfiltration).
// The reader must differ from source and sink; source and sink may be the same
// tool (for example a fetch tool that both loads attacker pages and sends data
// in request URLs).

import type { AttackPath, FlowEdge, Severity, ToolNode } from './types.ts';
import { SEVERITY_RANK } from './types.ts';

export interface GraphInput {
  tools: ToolNode[];
  disabled: Set<string>;
  /** Highest finding severity attached to each tool id. */
  toolSeverity: Map<string, Severity>;
  /** Finding ids in text inputs that show attacker content actually reaching the agent. */
  contentEvidence: { findingId: string; file: string; severity: Severity }[];
  /** Shadowing relations discovered in tool text: from-tool id -> to-tool id with finding. */
  shadowing: { from: string; to: string; findingId: string }[];
  /** Lowercased tool names referenced by injected instructions; paths through them rank first. */
  mentionedTools?: Set<string>;
}

/** Which kind of source tool most plausibly delivered a text file to the agent, judged by its name. */
const CHANNEL_HINTS: { file: RegExp; tool: RegExp }[] = [
  { file: /issue/i, tool: /issue/i },
  { file: /(?:^|[\/_.-])(?:pr|pull)(?:[\/_.-]|\d|$)|pull[-_ ]?request/i, tool: /pull_request|pull/i },
  { file: /discussion/i, tool: /discussion/i },
  { file: /comment/i, tool: /comment/i },
  { file: /mail|\.eml$/i, tool: /mail/i },
  { file: /\.html?$|page|web/i, tool: /fetch|navigate|browse|snapshot|search/i },
  { file: /slack|chat|message/i, tool: /message|channel|thread|chat/i },
];

export interface GraphResult {
  edges: FlowEdge[];
  paths: AttackPath[];
  fix: { minimalCut: string[]; pathsBroken: number; approximate?: boolean };
}

export const MAX_REPORTED_PATHS = 20;
/** Above this many candidate tools the exact search falls back to a greedy cut. */
const EXACT_CUT_LIMIT = 24;
const MAX_ENUMERATED_PATHS = 200_000;
/** Upper bound on set-membership checks in the exact search before using the greedy answer. */
const EXACT_WORK_BUDGET = 20_000_000;

export function isToolDisabled(id: string, server: string, disabled: Set<string>): boolean {
  return disabled.has(id) || disabled.has(`server:${server}`);
}

function reasonFor(tool: ToolNode, cap: string): string {
  const r = tool.reasons.find((x) => x.startsWith(cap + ':'));
  return r ? r.slice(cap.length + 1).replace(/\s*\((?:heuristic|[^)]*knowledge base)\)$/, '').trim() : cap;
}

type Triple = [ToolNode, ToolNode, ToolNode];

/** Every source -> reader -> sink triple, up to `limit` of them. */
function enumerateTriples(sources: ToolNode[], readers: ToolNode[], sinks: ToolNode[], limit: number): Triple[] {
  const triples: Triple[] = [];
  for (const s of sources) {
    for (const r of readers) {
      if (r.id === s.id) continue;
      for (const k of sinks) {
        if (k.id === r.id) continue;
        triples.push([s, r, k]);
        if (triples.length >= limit) return triples;
      }
    }
  }
  return triples;
}

/** Exact number of triples, counted without enumerating them. */
function countTriples(sources: ToolNode[], readers: ToolNode[], sinks: ToolNode[]): number {
  const sourceIds = new Set(sources.map((t) => t.id));
  const sinkIds = new Set(sinks.map((t) => t.id));
  let n = 0;
  for (const r of readers) n += (sources.length - (sourceIds.has(r.id) ? 1 : 0)) * (sinks.length - (sinkIds.has(r.id) ? 1 : 0));
  return n;
}

/**
 * A set of tools whose removal leaves no path at all. The hitting set is computed over
 * the enumerated triples; when enumeration was capped, or after the cut, paths are
 * enumerated again with the cut tools removed and the cut is extended until none remain.
 */
function breakAllPaths(sources: ToolNode[], readers: ToolNode[], sinks: ToolNode[], first: Triple[], truncated: boolean): { cut: string[]; exact: boolean } {
  if (!first.length) return { cut: [], exact: true };
  const initial = hittingSet(first.map((t) => t.map((x) => x.id)));
  const cut = new Set(initial.ids);
  let exact = initial.exact && !truncated;
  for (;;) {
    const keep = (t: ToolNode) => !cut.has(t.id);
    const rest = enumerateTriples(sources.filter(keep), readers.filter(keep), sinks.filter(keep), MAX_ENUMERATED_PATHS);
    if (!rest.length) break;
    exact = false;
    for (const id of hittingSet(rest.map((t) => t.map((x) => x.id))).ids) cut.add(id);
  }
  return { cut: [...cut].sort(), exact };
}

export function buildGraph(input: GraphInput): GraphResult {
  const enabled = input.tools.filter((t) => !isToolDisabled(t.id, t.server, input.disabled));
  const sources = enabled.filter((t) => t.capabilities.includes('untrusted_content'));
  const readers = enabled.filter((t) => t.capabilities.includes('private_data'));
  const sinks = enabled.filter((t) => t.capabilities.includes('exfiltration'));

  // Enumerate triples (bounded) for the cut and for ranking; the total is counted exactly.
  const triples = enumerateTriples(sources, readers, sinks, MAX_ENUMERATED_PATHS);
  const pathCount = triples.length < MAX_ENUMERATED_PATHS ? triples.length : countTriples(sources, readers, sinks);

  const sev = (id: string) => SEVERITY_RANK[input.toolSeverity.get(id) ?? 'info'];
  const evidenceRank = input.contentEvidence.reduce((m, e) => Math.max(m, SEVERITY_RANK[e.severity]), 0);
  const mentioned = input.mentionedTools ?? new Set<string>();
  const evidenceFileNames = input.contentEvidence.map((e) => e.file);
  const channelMatch = (tool: ToolNode) =>
    CHANNEL_HINTS.some((h) => h.tool.test(tool.tool) && evidenceFileNames.some((f) => h.file.test(f)));
  const fromKnowledge = (tool: ToolNode) => tool.reasons.some((r) => r.endsWith('knowledge base)'));
  const scored = triples.map((t) => {
    const [src, reader, sink] = t;
    const poisoned = Math.max(sev(src.id), sev(reader.id), sev(sink.id));
    const crossServer = new Set([src.server, reader.server, sink.server]).size;
    const severity: Severity = poisoned >= SEVERITY_RANK.high || evidenceRank >= SEVERITY_RANK.high ? 'critical' : 'high';
    let rank = SEVERITY_RANK[severity] * 10_000;
    rank += t.filter((x) => mentioned.has(x.tool.toLowerCase())).length * 500;
    if (channelMatch(src)) rank += 400;
    if (sev(src.id) >= SEVERITY_RANK.high) rank += 300;
    if (sev(sink.id) >= SEVERITY_RANK.high) rank += 150;
    rank += t.filter(fromKnowledge).length * 20;
    if (/^(?:read|get)_/.test(reader.tool)) rank += 10;
    rank += crossServer * 5;
    return { t, severity, rank };
  });
  scored.sort((a, b) => b.rank - a.rank || a.t.map((x) => x.id).join('|').localeCompare(b.t.map((x) => x.id).join('|')));

  // Report a diverse top list: prefer paths that introduce a new tool.
  const reported: typeof scored = [];
  const seenTools = new Set<string>();
  for (const pass of [0, 1]) {
    for (const s of scored) {
      if (reported.length >= MAX_REPORTED_PATHS) break;
      if (reported.includes(s)) continue;
      const fresh = s.t.some((x) => !seenTools.has(x.id));
      if (pass === 0 && !fresh) continue;
      reported.push(s);
      for (const x of s.t) seenTools.add(x.id);
    }
  }
  reported.sort((a, b) => b.rank - a.rank);

  const textEvidence = input.contentEvidence.map((e) => e.findingId);
  const paths: AttackPath[] = reported.map((s, i) => {
    const [src, reader, sink] = s.t;
    const evidenceFiles = [...new Set(input.contentEvidence.map((e) => e.file))];
    const narrative = [
      `Agent reads attacker-controlled content via ${src.id}: ${reasonFor(src, 'untrusted_content')}.` +
        (evidenceFiles.length ? ` Hidden instructions were found in ${evidenceFiles.join(', ')}.` : '') +
        (src.findings.length && sev(src.id) >= SEVERITY_RANK.high ? ' The tool description itself carries injected instructions.' : ''),
      `The injected instructions make it read private data via ${reader.id}: ${reasonFor(reader, 'private_data')}.`,
      `It sends the data out via ${sink.id}: ${reasonFor(sink, 'exfiltration')}.`,
    ];
    return { id: `path-${i + 1}`, steps: [src.id, reader.id, sink.id], narrative, severity: s.severity };
  });

  // Edges for every enumerated path (deduped), with evidence finding ids.
  const edgeMap = new Map<string, FlowEdge>();
  const addEdge = (from: ToolNode, to: ToolNode, extra: string[]) => {
    const key = `flow|${from.id}|${to.id}`;
    const ev = [...new Set([...from.findings, ...to.findings, ...extra])];
    const existing = edgeMap.get(key);
    if (existing) existing.evidence = [...new Set([...existing.evidence, ...ev])];
    else edgeMap.set(key, { from: from.id, to: to.id, kind: 'flow', evidence: ev });
  };
  for (const s of reported) {
    addEdge(s.t[0], s.t[1], textEvidence);
    addEdge(s.t[1], s.t[2], []);
  }
  for (const sh of input.shadowing) {
    const key = `shadowing|${sh.from}|${sh.to}`;
    const existing = edgeMap.get(key);
    if (existing) existing.evidence = [...new Set([...existing.evidence, sh.findingId])];
    else edgeMap.set(key, { from: sh.from, to: sh.to, kind: 'shadowing', evidence: [sh.findingId] });
  }
  const edges = [...edgeMap.values()].sort((a, b) => a.kind.localeCompare(b.kind) || a.from.localeCompare(b.from) || a.to.localeCompare(b.to));

  const { cut, exact } = breakAllPaths(sources, readers, sinks, triples, pathCount > triples.length);
  return { edges, paths, fix: { minimalCut: cut, pathsBroken: pathCount, ...(exact ? {} : { approximate: true }) } };
}

/**
 * Smallest set of tool ids that intersects every path. Exact search by
 * increasing size over tools that appear in paths; greedy beyond a size limit.
 */
export function minimalHittingSet(sets: string[][]): string[] {
  return hittingSet(sets).ids;
}

/** Hitting set plus whether it is proven smallest (false when the greedy answer was used). */
function hittingSet(sets: string[][]): { ids: string[]; exact: boolean } {
  const hits = new Map<string, number>();
  for (const s of sets) for (const u of new Set(s)) hits.set(u, (hits.get(u) ?? 0) + 1);
  // Order candidates by how many sets they hit, so early combinations are likely answers.
  const universe = [...hits.keys()].sort((a, b) => hits.get(b)! - hits.get(a)! || a.localeCompare(b));
  const index = new Map(universe.map((u, i) => [u, i]));
  const unique = new Map<string, number[]>();
  for (const s of sets) {
    const m = [...new Set(s.map((x) => index.get(x)!))].sort((a, b) => a - b);
    unique.set(m.join(','), m);
  }
  const masks = [...unique.values()];
  let budget = EXACT_WORK_BUDGET;
  const coversAll = (chosen: Set<number>) => {
    budget -= masks.length;
    return masks.every((m) => m.some((i) => chosen.has(i)));
  };

  let remaining = masks;
  const chosen: number[] = [];
  while (remaining.length) {
    const count = new Map<number, number>();
    for (const m of remaining) for (const i of m) count.set(i, (count.get(i) ?? 0) + 1);
    const best = [...count.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0])[0]![0];
    chosen.push(best);
    remaining = remaining.filter((m) => !m.includes(best));
  }
  const upper = chosen.map((i) => universe[i]!).sort();

  if (universe.length > EXACT_CUT_LIMIT) return { ids: upper, exact: false };
  for (let size = 1; size < upper.length; size++) {
    const found = searchCombination(universe.length, size, coversAll, () => budget <= 0);
    if (found === 'budget') return { ids: upper, exact: false };
    if (found) return { ids: found.map((i) => universe[i]!).sort(), exact: true };
  }
  return { ids: upper, exact: true };
}

function searchCombination(n: number, k: number, ok: (s: Set<number>) => boolean, exhausted: () => boolean): number[] | null | 'budget' {
  const combo = Array.from({ length: k }, (_, i) => i);
  for (;;) {
    if (ok(new Set(combo))) return combo;
    if (exhausted()) return 'budget';
    let i = k - 1;
    while (i >= 0 && combo[i] === n - k + i) i--;
    if (i < 0) return null;
    combo[i]!++;
    for (let j = i + 1; j < k; j++) combo[j] = combo[j - 1]! + 1;
  }
}
