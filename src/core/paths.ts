// Groups attack paths into routes a person can read.
//
// The path search enumerates every (source, reader, sink) triple, so one
// over-privileged server easily yields dozens of paths that differ only in
// which private-data tool is read. A route collapses those: it is keyed by the
// source tool, the sink tool and the server of the private-data tool, and lists
// every enabled private-data tool of that server that completes the triple.

import type { AttackPath, Report, Severity, ToolNode } from './types.ts';
import { maxSeverity } from './types.ts';

export interface AttackRoute {
  /** 'route-<n>', in the order of the best-ranked path of each route. */
  id: string;
  /** Stable identity across analyses: '<source>|<sink>|<private-data server>'. */
  key: string;
  /** Tool id that brings attacker content into the context. */
  source: string;
  /** Tool id that sends the data out. */
  sink: string;
  /** Server of the private-data tools on this route. */
  privateServer: string;
  /** Private-data tool ids that complete the route; reported readers first, in rank order. */
  readers: string[];
  /** Collapsed reader list, e.g. 'filesystem: read_file, read_text_file +4'. */
  readersLabel: string;
  severity: Severity;
  /** Best-ranked reported path of this route. */
  representativePathId: string;
  /** Every reported path that belongs to this route. */
  pathIds: string[];
  /** Number of (source, reader, sink) combinations on this route. */
  pathCount: number;
  /** Three sentences for people: source, private-data read, exfiltration. Finding ids are removed. */
  narrative: string[];
}

export function routeKey(source: string, sink: string, privateServer: string): string {
  return `${source}|${sink}|${privateServer}`;
}

/** 'filesystem: read_file, read_text_file +4' for tool ids on one server. */
export function collapseTools(server: string, toolIds: string[], shown = 2): string {
  const names = toolIds.map((id) => (id.startsWith(server + '/') ? id.slice(server.length + 1) : id));
  const head = names.slice(0, shown).join(', ');
  return `${server}: ${head}${names.length > shown ? ` +${names.length - shown}` : ''}`;
}

/** A finding id such as 'pin.changed@tool-poisoning/math.tools.json:55' or '...:55#2'. */
const FINDING_ID = String.raw`[a-z][\w-]*\.[\w-]+@[^\s,()]+:\d+(?:#\d+)?`;
const FINDING_REFS = new RegExp(String.raw`\s*\(\s*${FINDING_ID}(?:\s*,\s*${FINDING_ID})*\s*\)`, 'g');

/**
 * Remove parenthesized finding-id lists from text meant for people, for
 * example path narratives and capability reasons. Reports keep the ids; the
 * CLI text output and the web UI show evidence as a separate list instead.
 */
export function stripFindingRefs(text: string): string {
  return text.replace(FINDING_REFS, '');
}

/**
 * Group the reported attack paths of a report into routes. Readers are
 * completed from the tool inventory: every private-data tool on the route's
 * server that appears in some reported path (so it is known to be enabled)
 * counts, even when the path cap left its own triple unreported.
 */
export function groupPaths(report: Pick<Report, 'paths' | 'tools'>): AttackRoute[] {
  const byId = new Map<string, ToolNode>(report.tools.map((t) => [t.id, t]));
  const enabled = new Set(report.paths.flatMap((p) => p.steps));
  const serverOf = (id: string) => byId.get(id)?.server ?? id.slice(0, Math.max(0, id.indexOf('/')));

  const order: string[] = [];
  const members = new Map<string, AttackPath[]>();
  for (const p of report.paths) {
    const [source, reader, sink] = p.steps;
    if (!source || !reader || !sink) continue;
    const key = routeKey(source, sink, serverOf(reader));
    const list = members.get(key);
    if (list) list.push(p);
    else {
      members.set(key, [p]);
      order.push(key);
    }
  }

  return order.map((key, i) => {
    const paths = members.get(key)!;
    const rep = paths[0]!;
    const [source, repReader, sink] = rep.steps as [string, string, string];
    const server = serverOf(repReader);
    const readers = [...new Set(paths.map((p) => p.steps[1]!))];
    const extra = report.tools
      .filter((t) => t.server === server && t.capabilities.includes('private_data') && enabled.has(t.id) && t.id !== source && t.id !== sink && !readers.includes(t.id))
      .map((t) => t.id)
      .sort();
    readers.push(...extra);
    const severity = paths.reduce<Severity>((s, p) => maxSeverity(s, p.severity), 'info');
    const narrative = rep.narrative.map(stripFindingRefs);
    if (readers.length > 1 && narrative[1]) {
      const others = readers.filter((r) => r !== repReader);
      narrative[1] += ` ${others.length} other ${server} tool${others.length === 1 ? '' : 's'} can do the same (${others.map((r) => r.slice(server.length + 1)).join(', ')}).`;
    }
    return {
      id: `route-${i + 1}`,
      key,
      source,
      sink,
      privateServer: server,
      readers,
      readersLabel: collapseTools(server, readers),
      severity,
      representativePathId: rep.id,
      pathIds: paths.map((p) => p.id),
      pathCount: readers.length,
      narrative,
    };
  });
}

/** Routes of `before` that no longer exist in `after` (for example after disabling tools). */
export function brokenRoutes(before: AttackRoute[], after: AttackRoute[]): AttackRoute[] {
  const still = new Set(after.map((r) => r.key));
  return before.filter((r) => !still.has(r.key));
}
