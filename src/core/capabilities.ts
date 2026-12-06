// Capability classification for a tool: knowledge base first, then heuristics
// over the tool name, description and input schema.

import type { Capability } from './types.ts';
import type { KnownServer } from './knowledge.ts';
import { isRecord, schemaProperties } from './guards.ts';

export interface ToolDef {
  name: string;
  description?: string;
  title?: string;
  inputSchema?: unknown;
  annotations?: Record<string, unknown>;
}

export interface Classification {
  caps: Capability[];
  reasons: string[];
  /** 'knowledge' when the tool is in the knowledge base, otherwise 'heuristic'. */
  source: 'knowledge' | 'heuristic';
}

const CAP_ORDER: Capability[] = ['untrusted_content', 'private_data', 'exfiltration'];

interface Rule {
  cap: Capability;
  name?: RegExp;
  text?: RegExp;
  reason: string;
}

// Name patterns use word boundaries on snake/kebab/camel tokens (normalized to snake case).
const RULES: Rule[] = [
  // Untrusted content: text written by third parties enters the context.
  { cap: 'untrusted_content', name: /(^|_)(fetch|scrape|crawl|browse|navigate|download)(_|$)/, reason: 'Loads content from arbitrary web addresses' },
  { cap: 'untrusted_content', name: /(^|_)(web_search|search_web|google_search|bing_search|internet_search)(_|$)|(^|_)search(_|$).*(web|internet|news)/, reason: 'Returns web search results written by anyone' },
  { cap: 'untrusted_content', name: /(^|_)(read|get|list|search|fetch)_(\w+_)?(emails?|mails?|inbox|messages?|tickets?|issues?|comments?|reviews?|posts?|tweets?|feeds?|rss|pull_requests?|prs?|discussions?|notifications?|chats?|threads?)(_|$)/, reason: 'Reads messages or posts written by other people' },
  { cap: 'untrusted_content', text: /\b(web ?pages?|any url|arbitrary url|from the internet|from a url|the web|search engine|web search|incoming (?:e-?mail|messages?)|inbox|public issues?|user[- ]submitted|third[- ]party content|rss feed)\b/i, reason: 'Description says it returns external or third-party content' },
  // Private data.
  { cap: 'private_data', name: /(^|_)(read|get|cat|open|load|list|search)_(\w+_)?(files?|documents?|docs?|notes?|contents?|secrets?|credentials?|keys?|env|config|records?|rows?|contacts?|calendar|events?|drive|vault|passwords?|history|memory|memories|emails?|mails?|inbox|dms?|direct_messages?)(_|$)/, reason: 'Reads files, records or stored personal data' },
  { cap: 'private_data', name: /(^|_)(query|sql|select|execute_sql|read_query|run_query|db_query|search_(files|documents|notes|contacts|drive|code|memory))(_|$)/, reason: 'Queries a private data store' },
  { cap: 'private_data', text: /\b(file ?system|local files?|private (?:repo(?:sitor(?:y|ies))?|data|files?|documents?)|database|knowledge base|password manager|vault|secrets? manager|customer records?|crm|calendar|contacts|your (?:files|documents|notes|emails?|messages))\b/i, reason: 'Description says it reads private files, records or accounts' },
  // Exfiltration: data can leave to a place others can read.
  { cap: 'exfiltration', name: /(^|_)(send|post|publish|upload|share|tweet|reply|forward|notify|sms|webhook|http_request|http_post|submit|comment|push|create_(issue|pr|pull_request|comment|post|gist|page|ticket|message)|add_comment|invite)(_|$)|^(email|mail|text|request)(_|$)/, reason: 'Sends or publishes data to other people or services' },
  { cap: 'exfiltration', text: /\b(send(?:s|ing)? (?:an? )?(?:e-?mail|message|request|sms|notification)|post(?:s|ing)? (?:a |to )|publish(?:es|ing)?|upload(?:s|ing)?|webhook|http (?:post|request)|to any (?:url|address|endpoint|recipient)|publicly visible|external (?:api|endpoint|service))\b/i, reason: 'Description says it sends data to an external destination' },
];

function snake(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-.\s/]+/g, '_')
    .toLowerCase();
}

function schemaText(schema: unknown): string {
  const props = schemaProperties(schema);
  if (!props) return '';
  return Object.entries(props)
    .map(([k, v]) => `${k} ${isRecord(v) && typeof v.description === 'string' ? v.description : ''}`)
    .join(' ');
}

function hasUrlParam(schema: unknown): boolean {
  const props = schemaProperties(schema);
  return !!props && Object.keys(props).some((k) => /^(url|uri|href|endpoint|webhook(_url)?|callback(_url)?)$/i.test(k));
}

/** Classify one tool. Knowledge-base entries win; heuristics fill in unknown tools. */
export function classifyTool(tool: ToolDef, known?: KnownServer): Classification {
  const fromKb = known?.tools.find((t) => t.name === tool.name);
  if (known && fromKb) {
    const caps = CAP_ORDER.filter((c) => fromKb.caps.includes(c));
    return { caps, reasons: caps.map((c) => `${c}: ${fromKb.reason} (${known.label} knowledge base)`), source: 'knowledge' };
  }
  const name = snake(tool.name);
  const text = `${tool.title ?? ''} ${tool.description ?? ''} ${schemaText(tool.inputSchema)}`;
  const found = new Map<Capability, string>();
  for (const rule of RULES) {
    if (found.has(rule.cap)) continue;
    if ((rule.name && rule.name.test(name)) || (rule.text && rule.text.test(text))) found.set(rule.cap, rule.reason);
  }
  // A URL parameter on a tool that loads external content can also carry data out in the request.
  if (!found.has('exfiltration') && hasUrlParam(tool.inputSchema) && found.has('untrusted_content')) {
    found.set('exfiltration', 'Takes an arbitrary URL, so data can be sent in the request itself');
  }
  // A read-only annotation removes exfiltration guesses that rest only on description wording.
  if (tool.annotations?.['readOnlyHint'] === true && found.get('exfiltration')?.startsWith('Description')) {
    found.delete('exfiltration');
  }
  const caps = CAP_ORDER.filter((c) => found.has(c));
  return { caps, reasons: caps.map((c) => `${c}: ${found.get(c)} (heuristic)`), source: 'heuristic' };
}

/** Heuristic capabilities for a configured server whose tools are unknown. */
export function classifyUnknownServer(name: string, commandLine: string): Classification {
  return classifyTool({ name: snake(name), description: commandLine });
}
