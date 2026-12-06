// Shared type contract for the AgentXray core. The web UI, CLI, GitHub Action
// and benchmark all consume these shapes through analyze(bundle) -> Report.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface InputFile {
  name: string;
  kind: 'text' | 'mcp-config' | 'tools';
  content: string;
  server?: string;
}

export interface InputBundle {
  files: InputFile[];
  /** ToolNode.id values or 'server:<name>' entries to treat as switched off. */
  disabled?: string[];
  /** Inputs that could not be read, or were read only in part; each becomes an input.* finding. */
  unread?: UnreadInput[];
}

export interface UnreadInput {
  /** File path as shown to the user. */
  name: string;
  /** Why it was not (fully) scanned. */
  reason: string;
  /** 'partial': only the start of the file was scanned; 'unscanned': none of it; 'limit': left out by the file-count limit. */
  kind: 'partial' | 'unscanned' | 'limit';
}

/** Character range in a file, in UTF-16 code units (String.prototype indexes), end exclusive. */
export interface Span {
  file: string;
  start: number;
  end: number;
}

export interface Finding {
  id: string;
  rule: string;
  severity: Severity;
  title: string;
  message: string;
  span?: Span;
  evidence?: string;
  decoded?: string;
  server?: string;
  tool?: string;
}

export type Capability = 'private_data' | 'untrusted_content' | 'exfiltration';

export interface ToolNode {
  /** '<server>/<tool>' */
  id: string;
  server: string;
  tool: string;
  capabilities: Capability[];
  /** One human-readable reason per capability, prefixed with the capability name. */
  reasons: string[];
  /** Finding ids attached to this tool. */
  findings: string[];
}

export interface FlowEdge {
  from: string;
  to: string;
  kind: 'flow' | 'shadowing';
  /** Finding ids that justify this edge. */
  evidence: string[];
}

export interface AttackPath {
  id: string;
  /** Tool ids in order: untrusted source, private-data reader, exfiltration sink. */
  steps: string[];
  narrative: string[];
  severity: Severity;
}

export interface RevealEntry {
  file: string;
  /** What a human sees: flagged hidden characters removed. */
  visible: string;
  /** What the agent receives: hidden runs rendered as decoded text in ⟦ ⟧ brackets. */
  agentView: string;
  /** Spans of hidden runs in the original text. */
  hidden: Span[];
}

export interface Report {
  findings: Finding[];
  tools: ToolNode[];
  edges: FlowEdge[];
  paths: AttackPath[];
  reveal: RevealEntry[];
  /**
   * A set of tools whose removal breaks every attack path, and the exact number of paths.
   * approximate: the set breaks every path but is not proven to be the smallest one
   * (too many tools or paths for the exact search).
   */
  fix: { minimalCut: string[]; pathsBroken: number; approximate?: boolean };
  summary: { counts: Record<Severity, number>; trifecta: boolean };
}

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export function severityAtLeast(a: Severity, b: Severity): boolean {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b];
}

export function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

/**
 * A finding before the analyzer assigns its stable id. Modules return drafts;
 * analyze() sorts them and assigns ids deterministically.
 */
export type FindingDraft = Omit<Finding, 'id'> & { span: Span; evidence: string };
