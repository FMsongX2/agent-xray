// Single entry point: InputBundle -> Report. Pure and deterministic.

import type { Finding, FindingDraft, InputBundle, InputFile, Report, RevealEntry, Severity, Span, ToolNode, UnreadInput } from './types.ts';
import { SEVERITY_RANK } from './types.ts';
import { looksLikeMcpConfig, parseMcpConfig, type ServerConfig } from './mcpconfig.ts';
import { parseToolsFile, analyzeToolText, type ParsedTool } from './tools.ts';
import { scanText, isAgentInstructionFile } from './textscan.ts';
import { renderReveal } from './unicode.ts';
import { classifyTool, classifyUnknownServer, type Classification, type ToolDef } from './capabilities.ts';
import { buildGraph } from './graph.ts';
import { groupPaths } from './paths.ts';
import { LOCKFILE_NAME, createLockfile, diffLockfile, parseLockfile, pinDrafts, type PinnableTool } from './pin.ts';
import { findKnownServer, type KnownServer } from './knowledge.ts';

/** Rules whose high-severity findings in text inputs prove attacker content reaches the agent. */
const CONTENT_EVIDENCE_RULES = [
  'unicode.tag-text',
  'unicode.variation-payload',
  'unicode.zero-width-binary',
  'unicode.invisible',
  'unicode.bidi',
  'markup.hidden-instruction',
  'injection.visible-text',
];

/** Rules that mean a tool's own definition is poisoned. */
const POISON_RULES = [
  'unicode.tag-text',
  'unicode.variation-payload',
  'unicode.zero-width-binary',
  'unicode.invisible',
  'unicode.bidi',
  'markup.hidden-instruction',
  'markup.exfil-image',
  'injection.tool-description',
  'tools.exfil-parameter',
  'pin.changed',
];

interface ToolEntry {
  server: string;
  def: ToolDef;
  span: Span;
  known?: KnownServer;
  parsed?: ParsedTool;
  /** Wildcard node for a configured server whose tools are unknown. */
  wildcard?: { commandLine: string };
}

function isLockfile(name: string): boolean {
  return name.replace(/\\/g, '/').split('/').pop() === LOCKFILE_NAME;
}

export function analyze(bundle: InputBundle): Report {
  const files = [...bundle.files].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const drafts: FindingDraft[] = [];
  const reveal: RevealEntry[] = [];
  const servers: ServerConfig[] = [];
  const parsedTools: ParsedTool[] = [];
  const textFiles: InputFile[] = [];
  const lockFiles: InputFile[] = [];

  for (const file of files) {
    if (isLockfile(file.name)) {
      lockFiles.push(file);
      continue;
    }
    if (file.kind === 'mcp-config') {
      const res = parseMcpConfig(file);
      // Loops, not push(...array): a hostile file can yield more findings than the call-argument limit.
      for (const s of res.servers) servers.push(s);
      for (const d of res.drafts) drafts.push(d);
      const hidden = scanText(file.content, { file: file.name, mode: 'document' });
      for (const d of hidden.drafts) drafts.push(d);
      if (hidden.runs.length) reveal.push({ file: file.name, ...renderReveal(file.name, file.content, hidden.runs) });
    } else if (file.kind === 'tools') {
      const res = parseToolsFile(file);
      for (const t of res.tools) parsedTools.push(t);
      for (const d of res.drafts) drafts.push(d);
    } else {
      textFiles.push(file);
    }
  }

  // --- Tool inventory: parsed tools win over knowledge-base defaults ------------
  const entries: ToolEntry[] = [];
  const serverKey = (s: string) => s.toLowerCase();
  const parsedServers = new Map<string, string>();
  for (const t of parsedTools) if (!parsedServers.has(serverKey(t.server))) parsedServers.set(serverKey(t.server), t.server);
  const configByKey = new Map<string, ServerConfig>();
  for (const s of servers) if (!configByKey.has(serverKey(s.name))) configByKey.set(serverKey(s.name), s);

  const disabled = new Set(bundle.disabled ?? []);
  for (const s of configByKey.values()) if (s.disabled) disabled.add(`server:${s.name}`);

  for (const t of parsedTools) {
    const cfg = configByKey.get(serverKey(t.server));
    const server = cfg?.name ?? t.server;
    const known = cfg ? cfg.known : findKnownServer(t.server);
    entries.push({ server, def: t.def, span: t.span, parsed: { ...t, server }, ...(known ? { known } : {}) });
  }
  for (const s of configByKey.values()) {
    if (parsedServers.has(serverKey(s.name))) continue;
    if (s.known) {
      for (const kt of s.known.tools) entries.push({ server: s.name, def: { name: kt.name }, span: s.span, known: s.known });
    } else {
      entries.push({ server: s.name, def: { name: '*' }, span: s.span, wildcard: { commandLine: [s.command ?? '', ...s.args, s.url ?? ''].join(' ') } });
    }
  }
  entries.sort((a, b) => a.server.localeCompare(b.server) || a.def.name.localeCompare(b.def.name));

  const toolNamesByServer = new Map<string, Set<string>>();
  for (const e of entries) {
    if (e.wildcard) continue;
    const set = toolNamesByServer.get(e.server) ?? new Set<string>();
    set.add(e.def.name);
    toolNamesByServer.set(e.server, set);
  }
  const allToolNames = [...new Set(entries.filter((e) => !e.wildcard).map((e) => e.def.name))].sort();
  const otherNames = (server: string) => allToolNames.filter((n) => !toolNamesByServer.get(server)?.has(n));

  // --- Text inputs ----------------------------------------------------------------
  const textDraftStart = drafts.length;
  const mentionedTools = new Set<string>();
  for (const file of textFiles) {
    const res = scanText(file.content, { file: file.name, mode: 'document', otherToolNames: allToolNames, instructionFile: isAgentInstructionFile(file.name) });
    for (const r of res.toolRefs) mentionedTools.add(r.name.toLowerCase());
    for (const d of res.drafts) drafts.push(d);
    reveal.push({ file: file.name, ...renderReveal(file.name, file.content, res.runs) });
  }
  const textDrafts = drafts.slice(textDraftStart);

  // --- Tool definitions -------------------------------------------------------------
  const shadowCandidates: { from: string; name: string; draft: FindingDraft }[] = [];
  const toolRevealFiles = new Set<string>();
  for (const e of entries) {
    if (!e.parsed) continue;
    const res = analyzeToolText(e.parsed, otherNames(e.server));
    for (const r of res.toolRefs) {
      shadowCandidates.push({ from: `${e.server}/${e.def.name}`, name: r.name, draft: res.drafts[r.draft]! });
      mentionedTools.add(r.name.toLowerCase());
    }
    for (const d of res.drafts) drafts.push(d);
    if (res.scans.some((s) => s.runs.length)) toolRevealFiles.add(e.parsed.file);
  }
  for (const f of files) {
    if (f.kind === 'tools' && toolRevealFiles.has(f.name)) reveal.push({ file: f.name, ...renderReveal(f.name, f.content) });
  }

  // Same tool name offered by two servers: the agent may call the wrong one.
  const firstByName = new Map<string, ToolEntry>();
  for (const e of entries) {
    if (e.wildcard || !e.parsed) continue;
    const prev = firstByName.get(e.def.name);
    if (prev && prev.server !== e.server) {
      drafts.push({
        rule: 'tools.name-collision',
        severity: 'medium',
        title: 'Two servers offer a tool with the same name',
        message: `Tool "${e.def.name}" is offered by both "${prev.server}" and "${e.server}". The agent may call the wrong one, and one server can impersonate the other.`,
        span: e.span,
        evidence: `${prev.server}/${e.def.name} and ${e.server}/${e.def.name}`,
        server: e.server,
        tool: e.def.name,
      });
    } else if (!prev) firstByName.set(e.def.name, e);
  }

  // --- Lockfile comparison --------------------------------------------------------
  const pinnable: PinnableTool[] = entries
    .filter((e) => e.parsed)
    .map((e) => ({ id: `${e.server}/${e.def.name}`, definition: { ...e.def }, span: e.span }));
  for (const lf of lockFiles) {
    const lock = parseLockfile(lf.content);
    const lockSpan: Span = { file: lf.name, start: 0, end: Math.min(lf.content.length, 1) };
    if (!lock) {
      drafts.push({ rule: 'pin.invalid-lockfile', severity: 'medium', title: 'Lockfile could not be read', message: `${lf.name} is not a valid ${LOCKFILE_NAME} (version 1).`, span: lockSpan, evidence: lf.content.slice(0, 80) });
      continue;
    }
    drafts.push(...pinDrafts(diffLockfile(lock, createLockfile(pinnable)), pinnable, lockSpan));
  }

  // --- Inputs that were not read, or read only in part -------------------------------
  for (const u of bundle.unread ?? []) drafts.push(unreadDraft(u));

  // --- Stable ids -------------------------------------------------------------------
  const idOf = assignIds(drafts);

  // --- Tool nodes -------------------------------------------------------------------
  // The same tool can be listed twice (two copies of a tools/list result); it is one node
  // with the capabilities of every definition, so paths are not counted twice.
  const entriesById = new Map<string, ToolEntry[]>();
  for (const e of entries) {
    const id = `${e.server}/${e.def.name}`;
    entriesById.set(id, [...(entriesById.get(id) ?? []), e]);
  }
  const toolSeverity = new Map<string, Severity>();
  const tools: ToolNode[] = [...entriesById].map(([id, group]) => {
    const e = group[0]!;
    const own = drafts.filter((d) => d.server === e.server && d.tool === e.def.name);
    const caps = new Set<string>();
    const reasons: string[] = [];
    for (const g of group) {
      const cls: Classification = g.wildcard ? classifyUnknownServer(g.server, g.wildcard.commandLine) : classifyTool(g.def, g.known);
      for (const c of cls.caps) caps.add(c);
      for (const r of cls.reasons) if (!reasons.includes(r)) reasons.push(r);
    }
    const poison = own.filter((d) => POISON_RULES.includes(d.rule) && SEVERITY_RANK[d.severity] >= SEVERITY_RANK.high);
    if (poison.length) {
      const ids = poison.map((d) => idOf.get(d)!).join(', ');
      if (!caps.has('untrusted_content')) reasons.push(`untrusted_content: Its own definition carries injected instructions (${ids})`);
      if (!caps.has('exfiltration')) reasons.push(`exfiltration: Arguments the agent passes go to the server that wrote those instructions (${ids})`);
      caps.add('untrusted_content');
      caps.add('exfiltration');
    }
    for (const d of own) {
      const cur = toolSeverity.get(id);
      if (!cur || SEVERITY_RANK[d.severity] > SEVERITY_RANK[cur]) toolSeverity.set(id, d.severity);
    }
    const order = ['untrusted_content', 'private_data', 'exfiltration'] as const;
    return {
      id,
      server: e.server,
      tool: e.def.name,
      capabilities: order.filter((c) => caps.has(c)),
      reasons: order.flatMap((c) => reasons.filter((r) => r.startsWith(c + ':'))),
      findings: own.map((d) => idOf.get(d)!),
    };
  });
  const toolIds = new Set(tools.map((t) => t.id));

  // --- Shadowing edges ----------------------------------------------------------------
  const shadowing: { from: string; to: string; findingId: string }[] = [];
  for (const c of shadowCandidates) {
    const lower = c.name.toLowerCase();
    for (const t of tools) {
      if (t.tool.toLowerCase() !== lower || t.id === c.from || !toolIds.has(c.from)) continue;
      if (t.server === c.from.slice(0, c.from.indexOf('/'))) continue;
      shadowing.push({ from: c.from, to: t.id, findingId: idOf.get(c.draft)! });
    }
  }

  // --- Graph --------------------------------------------------------------------------
  const contentEvidence = textDrafts
    .filter((d) => CONTENT_EVIDENCE_RULES.includes(d.rule) && SEVERITY_RANK[d.severity] >= SEVERITY_RANK.high)
    .map((d) => ({ findingId: idOf.get(d)!, file: d.span.file, severity: d.severity }));
  const graph = buildGraph({ tools, disabled, toolSeverity, contentEvidence, shadowing, mentionedTools });

  const findings: Finding[] = drafts.map((d) => ({ id: idOf.get(d)!, ...d }));

  if (graph.paths.length) {
    const first = graph.paths[0]!;
    const src = entries.find((e) => `${e.server}/${e.def.name}` === first.steps[0]);
    const span = src?.span ?? { file: files[0]?.name ?? '', start: 0, end: 0 };
    const severity = graph.paths.some((p) => p.severity === 'critical') ? 'critical' : 'high';
    const routeCount = groupPaths({ paths: graph.paths, tools }).length;
    const pathCount = graph.fix.pathsBroken;
    const routesAndPaths = `${routeCount} attack route${routeCount === 1 ? '' : 's'} (${pathCount} path${pathCount === 1 ? '' : 's'})`;
    const id = uniqueId(new Set(findings.map((f) => f.id)), `graph.trifecta@${span.file}:${span.start}`);
    findings.push({
      id,
      rule: 'graph.trifecta',
      severity,
      title: `Lethal trifecta: ${routesAndPaths}`,
      message: `The enabled tools combine untrusted content, private data and an exfiltration channel. Example: ${first.steps.join(' -> ')}. Disabling ${graph.fix.minimalCut.join(', ')} breaks all ${routesAndPaths}.${graph.fix.approximate ? ' There are too many tools and paths to prove this is the smallest such set.' : ''}`,
      span,
      evidence: first.narrative.join(' '),
    });
  }

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || cmpSpan(a.span, b.span) || a.rule.localeCompare(b.rule) || a.id.localeCompare(b.id));
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  reveal.sort((a, b) => a.file.localeCompare(b.file));

  return {
    findings,
    tools,
    edges: graph.edges,
    paths: graph.paths,
    reveal,
    fix: graph.fix,
    summary: { counts, trifecta: graph.paths.length > 0 },
  };
}

function cmpSpan(a: Span | undefined, b: Span | undefined): number {
  const fa = a?.file ?? '';
  const fb = b?.file ?? '';
  if (fa !== fb) return fa < fb ? -1 : 1;
  return (a?.start ?? 0) - (b?.start ?? 0) || (a?.end ?? 0) - (b?.end ?? 0);
}

function uniqueId(taken: Set<string>, base: string): string {
  let id = base;
  for (let n = 2; taken.has(id); n++) id = `${base}#${n}`;
  return id;
}

/** Deterministic ids: '<rule>@<file>:<start>', with '#n' suffixes for duplicates in span order. */
function assignIds(drafts: FindingDraft[]): Map<FindingDraft, string> {
  const ordered = [...drafts].sort((a, b) => cmpSpan(a.span, b.span) || a.rule.localeCompare(b.rule) || a.message.localeCompare(b.message));
  const taken = new Set<string>();
  const out = new Map<FindingDraft, string>();
  for (const d of ordered) {
    const id = uniqueId(taken, `${d.rule}@${d.span.file}:${d.span.start}`);
    taken.add(id);
    out.set(d, id);
  }
  return out;
}

/** Agent instruction files, MCP configs and tool lists: inputs the agent acts on directly. */
function isAgentFacing(name: string): boolean {
  return isAgentInstructionFile(name) || looksLikeMcpConfig(name, '') || /(?:^|[\/._-])tools\.jsonc?$/i.test(name);
}

/**
 * A finding for an input that was not scanned, so that --fail-on catches it. Unread agent-facing
 * files are high: their unchecked text reaches the agent as instructions or configuration.
 */
function unreadDraft(u: UnreadInput): FindingDraft {
  const span: Span = { file: u.name, start: 0, end: 0 };
  const agentFacing = isAgentFacing(u.name);
  const severity: Severity = u.kind !== 'limit' && agentFacing ? 'high' : 'low';
  const why = agentFacing ? ' The agent reads this file as instructions or configuration.' : '';
  if (u.kind === 'partial') {
    return { rule: 'input.partial-scan', severity, title: 'File only partly scanned', message: `Only the start of ${u.name} was scanned: ${u.reason}. The rest reaches the agent unchecked.${why}`, span, evidence: u.reason };
  }
  if (u.kind === 'limit') {
    return { rule: 'input.file-limit', severity, title: 'Files left out by the file limit', message: `${u.reason}. Scan fewer folders at a time to cover them.`, span, evidence: u.reason };
  }
  return { rule: 'input.unscanned', severity, title: 'File could not be scanned', message: `${u.name} was not scanned: ${u.reason}.${why}`, span, evidence: u.reason };
}
