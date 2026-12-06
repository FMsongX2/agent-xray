// Attack-graph model for the web view.
//
// A tool gets one node per role it plays on an attack route, so every route
// reads left to right: '<tool>#untrusted' (column 0) -> '<tool>#private'
// (column 1) -> '<tool>#exfil' (column 2). A tool that is on no route appears
// once, in the column of its most dangerous capability.

import type { AttackRoute, Capability, FlowEdge, Report, ToolNode } from '../core/index.ts';

export type Role = 'untrusted' | 'private' | 'exfil';

export const ROLES: Role[] = ['untrusted', 'private', 'exfil'];

export const ROLE_CAP: Record<Role, Capability> = {
  untrusted: 'untrusted_content',
  private: 'private_data',
  exfil: 'exfiltration',
};

export interface GraphNode {
  /** '<tool id>#<role>' */
  id: string;
  tool: string;
  role: Role;
  column: 0 | 1 | 2;
  /** The tool's own definition carries a high or critical finding. */
  poisoned: boolean;
  /** Show the 'poisoned description' badge on this node (one node per poisoned tool). */
  badge: boolean;
}

export interface GraphEdge {
  /** '<kind>|<from node>|<to node>' */
  id: string;
  kind: FlowEdge['kind'];
  /** For flow edges: 'read' = source -> private-data tool, 'send' = private-data tool -> sink. */
  step?: 'read' | 'send';
  from: string;
  to: string;
  fromTool: string;
  toTool: string;
  /** Finding ids that justify the edge. */
  evidence: string[];
}

export interface GraphModel {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export function roleNodeId(tool: string, role: Role): string {
  return `${tool}#${role}`;
}

/** Role of a tool that is on no route: its most dangerous capability. */
function primaryRole(t: ToolNode): Role {
  if (t.capabilities.includes('exfiltration')) return 'exfil';
  if (t.capabilities.includes('private_data')) return 'private';
  return 'untrusted';
}

/** Edge ids of a route in the model (every reader). */
export function routeEdgeIds(route: AttackRoute | undefined): Set<string> {
  const ids = new Set<string>();
  if (!route) return ids;
  for (const reader of route.readers) {
    ids.add(`flow|${roleNodeId(route.source, 'untrusted')}|${roleNodeId(reader, 'private')}`);
    ids.add(`flow|${roleNodeId(reader, 'private')}|${roleNodeId(route.sink, 'exfil')}`);
  }
  return ids;
}

/** Node ids of a route in the model. */
export function routeNodeIds(route: AttackRoute | undefined): Set<string> {
  if (!route) return new Set();
  return new Set([roleNodeId(route.source, 'untrusted'), ...route.readers.map((r) => roleNodeId(r, 'private')), roleNodeId(route.sink, 'exfil')]);
}

export function buildGraphModel(report: Report, routes: AttackRoute[]): GraphModel {
  const roles = new Map<string, Set<Role>>();
  const addRole = (tool: string, role: Role) => {
    const set = roles.get(tool) ?? new Set<Role>();
    set.add(role);
    roles.set(tool, set);
  };
  for (const r of routes) {
    addRole(r.source, 'untrusted');
    for (const reader of r.readers) addRole(reader, 'private');
    addRole(r.sink, 'exfil');
  }
  const shadowing = report.edges.filter((e) => e.kind === 'shadowing');
  const shadowTools = new Set(shadowing.flatMap((e) => [e.from, e.to]));
  const findingById = new Map(report.findings.map((f) => [f.id, f]));

  const nodes: GraphNode[] = [];
  for (const t of report.tools) {
    if (!roles.has(t.id) && (t.capabilities.length || shadowTools.has(t.id))) addRole(t.id, primaryRole(t));
    const own = roles.get(t.id);
    if (!own) continue;
    const poisoned = t.findings.some((id) => {
      const f = findingById.get(id);
      return !!f && (f.severity === 'critical' || f.severity === 'high');
    });
    const ordered = ROLES.filter((r) => own.has(r));
    const badgeRole = own.has('untrusted') ? 'untrusted' : ordered[0];
    for (const role of ordered) {
      nodes.push({ id: roleNodeId(t.id, role), tool: t.id, role, column: ROLES.indexOf(role) as 0 | 1 | 2, poisoned, badge: poisoned && role === badgeRole });
    }
  }

  const reportEdge = new Map(report.edges.filter((e) => e.kind === 'flow').map((e) => [`${e.from}|${e.to}`, e.evidence]));
  const edges = new Map<string, GraphEdge>();
  const addFlow = (fromTool: string, fromRole: Role, toTool: string, toRole: Role, step: 'read' | 'send') => {
    const from = roleNodeId(fromTool, fromRole);
    const to = roleNodeId(toTool, toRole);
    const id = `flow|${from}|${to}`;
    if (!edges.has(id)) edges.set(id, { id, kind: 'flow', step, from, to, fromTool, toTool, evidence: [...(reportEdge.get(`${fromTool}|${toTool}`) ?? [])] });
  };
  for (const r of routes) {
    for (const reader of r.readers) {
      addFlow(r.source, 'untrusted', reader, 'private', 'read');
      addFlow(reader, 'private', r.sink, 'exfil', 'send');
    }
  }

  // A poisoned description that names another server's tool: from the describing
  // tool's untrusted node (its text is what the agent reads) to the named tool's
  // most dangerous node.
  for (const e of shadowing) {
    const fromRoles = roles.get(e.from);
    const toRoles = roles.get(e.to);
    if (!fromRoles || !toRoles) continue;
    const from = roleNodeId(e.from, fromRoles.has('untrusted') ? 'untrusted' : ROLES.find((r) => fromRoles.has(r))!);
    const to = roleNodeId(e.to, [...ROLES].reverse().find((r) => toRoles.has(r))!);
    const id = `shadowing|${from}|${to}`;
    const existing = edges.get(id);
    if (existing) existing.evidence = [...new Set([...existing.evidence, ...e.evidence])];
    else edges.set(id, { id, kind: 'shadowing', from, to, fromTool: e.from, toTool: e.to, evidence: [...e.evidence] });
  }

  return { nodes, edges: [...edges.values()] };
}
