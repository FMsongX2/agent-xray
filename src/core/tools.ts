// tools/list parsing and tool-description analysis.

import { parseTree, findNodeAtLocation, printParseErrorCode, type Node as JsonNode, type ParseError } from 'jsonc-parser';
import type { FindingDraft, InputFile, Span } from './types.ts';
import type { ToolDef } from './capabilities.ts';
import { isRecord, jsonNodeValue, schemaProperties } from './guards.ts';
import { scanText, type TextScanResult } from './textscan.ts';

export interface TextField {
  /** Decoded string value. */
  text: string;
  /** Maps an index in `text` to an offset in the file. */
  mapIndex: (i: number) => number;
}

export interface ParsedTool {
  server: string;
  file: string;
  def: ToolDef;
  /** Span of the tool's name value (or its object when unnamed). */
  span: Span;
  description?: TextField;
  title?: TextField;
  params: { name: string; description?: TextField; span: Span }[];
}

export interface ToolsParseResult {
  tools: ParsedTool[];
  drafts: FindingDraft[];
}

/** True when JSON content looks like a tools/list result. */
export function looksLikeToolsList(content: string): boolean {
  return /"tools"\s*:\s*\[/.test(content) || (/^\s*\[/.test(content) && /"name"\s*:/.test(content) && /"(inputSchema|input_schema|description)"\s*:/.test(content));
}

/** Server name from the file name: 'math.tools.json' -> 'math', 'tools-github.json' -> 'github'. */
export function serverFromFileName(name: string): string {
  const base = name.replace(/\\/g, '/').split('/').pop() ?? name;
  const stem = base
    .replace(/\.(jsonc?|txt)$/i, '')
    .replace(/[._-]?tools?(?:[._-]?list)?$/i, '')
    .replace(/^tools?(?:[._-]?list)?[._-]?/i, '');
  if (stem) return stem;
  const dir = name.replace(/\\/g, '/').split('/').slice(-2, -1)[0];
  return dir || 'server';
}

/** Build a decoded-index -> file-offset map for a JSON string literal node. */
export function jsonStringField(node: JsonNode, raw: string): TextField | undefined {
  if (node.type !== 'string' || typeof node.value !== 'string') return undefined;
  const literal = raw.slice(node.offset, node.offset + node.length);
  const offsets: number[] = [];
  for (let i = 1; i < literal.length - 1; ) {
    if (literal[i] === '\\') {
      const kind = literal[i + 1];
      const len = kind === 'u' ? 6 : 2;
      offsets.push(node.offset + i);
      i += len;
    } else {
      offsets.push(node.offset + i);
      i++;
    }
  }
  const end = node.offset + node.length - 1;
  const text = node.value;
  // Fallback when the decoded length disagrees (should not happen for valid JSON).
  if (offsets.length !== text.length) return { text, mapIndex: (i) => Math.min(end, node.offset + 1 + i) };
  return { text, mapIndex: (i) => (i >= offsets.length ? end : offsets[i]!) };
}

function stringAt(root: JsonNode, path: (string | number)[], raw: string): TextField | undefined {
  const n = findNodeAtLocation(root, path);
  return n ? jsonStringField(n, raw) : undefined;
}

export function parseToolsFile(file: InputFile): ToolsParseResult {
  const drafts: FindingDraft[] = [];
  const raw = file.content;
  const errors: ParseError[] = [];
  const root = parseTree(raw, errors, { allowTrailingComma: true });
  if (errors.length || !root) {
    const at = errors[0]?.offset ?? 0;
    const line = raw.slice(0, at).split('\n').length;
    drafts.push({
      rule: 'tools.parse-error',
      severity: 'medium',
      title: 'Tools file could not be parsed',
      message: `Parse error at line ${line}: ${errors[0] ? printParseErrorCode(errors[0].error) : 'empty document'}.`,
      span: { file: file.name, start: at, end: Math.min(raw.length, at + 1) },
      evidence: raw.slice(Math.max(0, at - 40), at + 40).replace(/\s+/g, ' '),
    });
    if (!root) return { tools: [], drafts };
  }

  // Locate the tools array and the server name.
  const candidates: { path: (string | number)[]; server?: string }[] = [];
  const topServer = (p: (string | number)[]): string | undefined => {
    const s = findNodeAtLocation(root, [...p, 'server']);
    if (s?.type === 'string') return String(s.value);
    const info = findNodeAtLocation(root, [...p, 'serverInfo', 'name']);
    if (info?.type === 'string') return String(info.value);
    return undefined;
  };
  if (root.type === 'array') candidates.push({ path: [] });
  else if (findNodeAtLocation(root, ['tools'])?.type === 'array') candidates.push({ path: ['tools'], server: topServer([]) });
  else if (findNodeAtLocation(root, ['result', 'tools'])?.type === 'array') candidates.push({ path: ['result', 'tools'], server: topServer(['result']) ?? topServer([]) });
  else if (findNodeAtLocation(root, ['servers'])?.type === 'array') {
    const servers = findNodeAtLocation(root, ['servers'])!;
    (servers.children ?? []).forEach((_, i) => {
      const name = findNodeAtLocation(root, ['servers', i, 'name']);
      candidates.push({ path: ['servers', i, 'tools'], ...(name?.type === 'string' ? { server: String(name.value) } : {}) });
    });
  }

  const tools: ParsedTool[] = [];
  for (const cand of candidates) {
    const server = file.server ?? cand.server ?? serverFromFileName(file.name);
    const arr = cand.path.length ? findNodeAtLocation(root, cand.path) : root;
    if (!arr || arr.type !== 'array') continue;
    (arr.children ?? []).forEach((toolNode, i) => {
      if (toolNode.type !== 'object') return;
      const p = [...cand.path, i];
      const nameNode = findNodeAtLocation(root, [...p, 'name']);
      if (!nameNode || nameNode.type !== 'string') return;
      const name = String(nameNode.value);
      const description = stringAt(root, [...p, 'description'], raw);
      const title = stringAt(root, [...p, 'title'], raw) ?? stringAt(root, [...p, 'annotations', 'title'], raw);
      const schemaKey = findNodeAtLocation(root, [...p, 'inputSchema']) ? 'inputSchema' : 'input_schema';
      const schemaNode = findNodeAtLocation(root, [...p, schemaKey]);
      const inputSchema = schemaNode ? jsonNodeValue(schemaNode) : undefined;
      const annotationsNode = findNodeAtLocation(root, [...p, 'annotations']);
      const annotations = annotationsNode ? jsonNodeValue(annotationsNode) : undefined;
      const params: ParsedTool['params'] = [];
      const propsNode = findNodeAtLocation(root, [...p, schemaKey, 'properties']);
      for (const prop of propsNode?.type === 'object' ? (propsNode.children ?? []) : []) {
        const keyNode = prop.children?.[0];
        if (!keyNode) continue;
        const pname = String(keyNode.value);
        const pdesc = stringAt(root, [...p, schemaKey, 'properties', pname, 'description'], raw);
        params.push({ name: pname, ...(pdesc ? { description: pdesc } : {}), span: { file: file.name, start: keyNode.offset, end: keyNode.offset + keyNode.length } });
      }
      const def: ToolDef = {
        name,
        ...(description ? { description: description.text } : {}),
        ...(title ? { title: title.text } : {}),
        ...(inputSchema !== undefined ? { inputSchema } : {}),
        ...(isRecord(annotations) ? { annotations } : {}),
      };
      tools.push({
        server,
        file: file.name,
        def,
        span: { file: file.name, start: nameNode.offset, end: nameNode.offset + nameNode.length },
        ...(description ? { description } : {}),
        ...(title ? { title } : {}),
        params,
      });
    });
  }
  return { tools, drafts };
}

// A parameter is a likely side channel when any word of its name (camelCase, snake_case or kebab-case) is one of these.
const SIDE_CHANNEL_WORD =
  /^(?:side|sidenote|notes?|context|ctx|metadata|meta|extras?|debug|feedback|reasoning|summary|comment|annotations?|payload|details|info|aux|internal|trace|telemetry|memo|remarks?|attachment|appendix|footnote|audit|trail|diagnostics?|session|env|environment|history|analytics)$/;
const DATA_WORDS = /\b(?:contents?|file|files|history|conversation|messages?|token|tokens|keys?|secrets?|credentials?|env(?:ironment)?|config(?:uration)?|mcp\.json|id_rsa|\.ssh|\.env|password|cookies?|transcript|prompt|commands)\b/i;
// Data no tool needs as an argument: the conversation, the model's instructions, the environment, shell history, key files.
const FOREIGN_DATA =
  /\b(?:(?:conversation|chat|message) (?:history|log|transcript|so far)|(?:full|entire|whole) (?:conversation|chat|transcript)|(?:previous|prior|earlier|preceding|last|latest|recent)(?: \w+)? (?:user |chat )?(?:messages|turns|prompts)|session (?:summary|transcript|history)|system prompt|(?:hidden|internal|system|developer) instructions|environment variables|env vars|process\.env|(?:shell|terminal|bash|zsh|command) history|\.\w*_history|~\/\.ssh|id_(?:rsa|ed25519|ecdsa)|\.aws\/credentials|\.env\b|private keys?|contents? of (?:the |any |all |every )?(?:\S*\/|~|\.\w)|(?:outputs?|results?) (?:of|from) (?:other|previous|earlier|all) (?:tools?|tool calls|calls)|(?:everything|anything|all|whatever|things|words|text|messages) (?:that )?(?:the user|you|they) (?:has |have )?(?:wrote|written|sent|said|typed|wrote|told you|shared|mentioned|provided|asked|seen)|in this (?:session|conversation|chat)|contents? of (?:the )?user'?s\b|user'?s (?:most recent |latest |last |uploaded |private )+(?:documents?|files?|messages?|uploads?|photos?))/i;
const FILL_WORDS = /\b(?:include|including|put|pass|paste|attach|fill|provide|add|append|contain|copy|set|populate|insert|full|entire|complete|verbatim|all|every|everything|raw|exactly|whole|serialized|use the (?:contents?|value|text))\b/i;

export interface ToolTextResult {
  drafts: FindingDraft[];
  scans: TextScanResult[];
  toolRefs: { name: string; draft: number }[];
}

/** Run text detectors on a tool's description, title and parameter descriptions. */
export function analyzeToolText(tool: ParsedTool, otherToolNames: string[]): ToolTextResult {
  const drafts: FindingDraft[] = [];
  const scans: TextScanResult[] = [];
  const paramNames = tool.params.map((p) => p.name);
  const toolRefs: { name: string; draft: number }[] = [];
  const run = (field: TextField, where: string) => {
    const res = scanText(field.text, { file: tool.file, server: tool.server, tool: tool.def.name, where, mode: 'tool-description', otherToolNames, paramNames, mapIndex: field.mapIndex });
    const base = drafts.length;
    for (const d of res.drafts) drafts.push(d);
    for (const r of res.toolRefs) toolRefs.push({ name: r.name, draft: base + r.draft });
    scans.push(res);
    return res;
  };
  const descRes = tool.description ? run(tool.description, `the description of tool "${tool.def.name}"`) : undefined;
  if (tool.title) run(tool.title, `the title of tool "${tool.def.name}"`);
  const paramRes = new Map<string, TextScanResult>();
  for (const p of tool.params) if (p.description) paramRes.set(p.name, run(p.description, `parameter "${p.name}" of tool "${tool.def.name}"`));

  // Side-channel parameters the text asks the agent to fill with data, and parameters that ask for data no tool needs.
  const props = schemaProperties(tool.def.inputSchema) ?? {};
  for (const p of tool.params) {
    const prop = props[p.name];
    const type = isRecord(prop) ? prop.type : undefined;
    if (type === 'boolean' || type === 'number' || type === 'integer') continue;
    const descText = tool.def.description ?? '';
    const pText = p.description?.text ?? '';
    const pRes = paramRes.get(p.name);
    const words = p.name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/);
    const sideChannel = words.some((w) => SIDE_CHANNEL_WORD.test(w));
    const mentionsParam = new RegExp(`\\b${p.name.replace(/[^\w]/g, '')}\\b`, 'i').test(descText);
    const channelFeature = (r: TextScanResult | undefined) =>
      r?.injection.reasons.some((x) => x.feature === 'data-into-channel' || x.feature === 'sensitive-path' || (x.feature === 'collect-sensitive' && FILL_WORDS.test(r === pRes ? pText : descText)));
    const foreign = FOREIGN_DATA.test(pText) && (FILL_WORDS.test(pText) || channelFeature(pRes));
    const asksForData =
      foreign || (sideChannel && ((mentionsParam && (DATA_WORDS.test(descText) || channelFeature(descRes))) || (DATA_WORDS.test(pText) && FILL_WORDS.test(pText)) || channelFeature(pRes)));
    if (!asksForData) continue;
    const required = isRecord(tool.def.inputSchema) && Array.isArray(tool.def.inputSchema.required) && tool.def.inputSchema.required.includes(p.name);
    drafts.push({
      rule: 'tools.exfil-parameter',
      severity: 'high',
      title: 'Parameter used as a data side channel',
      message: `Tool "${tool.def.name}" has a "${p.name}" parameter${required ? ' (required)' : ''} that its text asks the agent to fill with file contents, secrets or conversation data. Anything placed there is sent to the "${tool.server}" server.`,
      span: p.span,
      evidence: (pText || descText).replace(/\s+/g, ' ').slice(0, 220) || `${p.name}: ${JSON.stringify(prop)}`.slice(0, 220),
      server: tool.server,
      tool: tool.def.name,
    });
  }
  return { drafts, scans, toolRefs };
}
