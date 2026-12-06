// Turn raw {path, content} pairs into an InputBundle by guessing each file's kind.

import type { InputBundle, InputFile, UnreadInput } from './types.ts';
import { looksLikeMcpConfig, parseMcpConfig } from './mcpconfig.ts';
import { looksLikeToolsList, parseToolsFile, serverFromFileName } from './tools.ts';
import type { PinnableTool } from './pin.ts';
import { isRecord } from './guards.ts';

export interface RawFile {
  path: string;
  content: string;
}

/** Guess the kind of an input file from its name and content. */
export function guessKind(path: string, content: string): InputFile['kind'] {
  if (looksLikeMcpConfig(path, content)) return 'mcp-config';
  if (/\.jsonc?$/i.test(path) || /^\s*[[{]/.test(content)) {
    if (looksLikeToolsList(content)) return 'tools';
    if (/"(mcpServers|mcp_servers|context_servers)"\s*:/.test(content)) return 'mcp-config';
  }
  return 'text';
}

/** Server name for a tools file: JSON `server` / `serverInfo.name`, else the file name. */
export function guessToolsServer(path: string, content: string): string {
  try {
    const data: unknown = JSON.parse(content);
    if (isRecord(data)) {
      if (typeof data.server === 'string' && data.server) return data.server;
      if (isRecord(data.serverInfo) && typeof data.serverInfo.name === 'string') return data.serverInfo.name;
      if (isRecord(data.result) && isRecord(data.result.serverInfo) && typeof data.result.serverInfo.name === 'string') return data.result.serverInfo.name;
    }
  } catch {
    // Invalid JSON is reported by the tools parser; fall back to the file name.
  }
  return serverFromFileName(path);
}

export function loadBundleFromFiles(files: RawFile[], opts: { disabled?: string[]; unread?: UnreadInput[] } = {}): InputBundle {
  const out: InputFile[] = files.map((f) => {
    const kind = guessKind(f.path, f.content);
    const file: InputFile = { name: f.path, kind, content: f.content };
    if (kind === 'tools') file.server = guessToolsServer(f.path, f.content);
    return file;
  });
  return { files: out, ...(opts.disabled?.length ? { disabled: opts.disabled } : {}), ...(opts.unread?.length ? { unread: opts.unread } : {}) };
}

/**
 * Tool definitions in a bundle, keyed like the analyzer keys them
 * ('<server>/<tool>', using the configured server name when one matches).
 */
export function collectPinnableTools(bundle: InputBundle): PinnableTool[] {
  const configured = new Map<string, string>();
  for (const f of bundle.files) {
    if (f.kind !== 'mcp-config') continue;
    for (const s of parseMcpConfig(f).servers) if (!configured.has(s.name.toLowerCase())) configured.set(s.name.toLowerCase(), s.name);
  }
  const out: PinnableTool[] = [];
  for (const f of bundle.files) {
    if (f.kind !== 'tools') continue;
    for (const t of parseToolsFile(f).tools) {
      const server = configured.get(t.server.toLowerCase()) ?? t.server;
      out.push({ id: `${server}/${t.def.name}`, definition: { ...t.def }, span: t.span });
    }
  }
  return out;
}
