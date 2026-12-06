// The only network code in AgentXray.
//
// When the user enters a public GitHub repository, this module reads the files
// an AI coding agent would load from it (agent instructions, rules, MCP
// configs, README) through GitHub's public REST API, without a token. Nothing
// else is requested and nothing is sent anywhere: the files are analyzed in the
// browser afterwards.

import type { RawFile } from '../core/index.ts';

const API = 'https://api.github.com';

export const MAX_FILES = 40;
export const MAX_TOTAL_BYTES = 1_000_000;

export interface RepoRef {
  owner: string;
  repo: string;
  branch?: string;
}

export interface TreeEntry {
  path: string;
  type: string;
  size?: number;
}

export type ProgressStatus = 'pending' | 'fetching' | 'done' | 'skipped' | 'error';

export interface ProgressItem {
  path: string;
  status: ProgressStatus;
  note?: string;
}

export interface RepoScan {
  ref: Required<RepoRef>;
  files: RawFile[];
  /** Files that matched but were left out (size or count limit, fetch error). */
  skipped: ProgressItem[];
  /** GitHub truncated the recursive tree listing (very large repository). */
  truncated: boolean;
}

export type GitHubErrorKind = 'invalid-url' | 'not-found' | 'rate-limit' | 'network' | 'http';

export class GitHubError extends Error {
  readonly kind: GitHubErrorKind;
  readonly resetAt?: Date;
  constructor(kind: GitHubErrorKind, message: string, resetAt?: Date) {
    super(message);
    this.name = 'GitHubError';
    this.kind = kind;
    if (resetAt) this.resetAt = resetAt;
  }
}

const NAME = /^[A-Za-z0-9_.-]+$/;

/**
 * Parse 'https://github.com/owner/repo', 'github.com/owner/repo/tree/branch',
 * 'owner/repo' and similar forms. Returns null for anything else.
 */
export function parseRepoUrl(input: string): RepoRef | null {
  let s = input.trim();
  if (!s) return null;
  s = s.replace(/^git\+/, '').replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//i, '').replace(/^git@github\.com:/i, '');
  if (/^[a-z]+:\/\//i.test(s)) return null;
  s = s.replace(/[?#].*$/, '').replace(/\/+$/, '');
  const parts = s.split('/');
  const owner = parts[0] ?? '';
  const repo = (parts[1] ?? '').replace(/\.git$/i, '');
  if (!NAME.test(owner) || !NAME.test(repo) || repo === '.' || repo === '..') return null;
  // '/tree/<branch>' may contain slashes in the branch name; '/blob/<branch>/<path>' names a file.
  // Other sub-pages (issues, pulls) still identify the repository.
  const branch = parts[2] === 'tree' ? parts.slice(3).join('/') : parts[2] === 'blob' ? (parts[3] ?? '') : '';
  return branch ? { owner, repo, branch: decodeURIComponent(branch) } : { owner, repo };
}

/** Lower number = fetched first. Undefined = not a file an agent loads. */
export function agentFilePriority(path: string): number | undefined {
  const p = path.replace(/^\/+/, '');
  const lower = p.toLowerCase();
  const base = lower.split('/').pop() ?? lower;
  const atRoot = !p.includes('/');
  if (lower === '.mcp.json' || lower === '.cursor/mcp.json' || lower === '.vscode/mcp.json') return 0;
  if (atRoot && (base === 'agents.md' || base === 'claude.md' || base === 'gemini.md')) return 1;
  if (lower === '.github/copilot-instructions.md') return 1;
  if (atRoot && (base === '.cursorrules' || base === '.windsurfrules' || base === '.clinerules')) return 1;
  if (lower.startsWith('.cursor/rules/') || lower.startsWith('.github/instructions/') || lower.startsWith('.clinerules/')) return 2;
  if (base === 'agents.md' || base === 'claude.md' || base === 'gemini.md') return 3;
  if (atRoot && /^readme(?:\.(?:md|markdown|mdx|txt|rst|adoc))?$/.test(base)) return 4;
  return undefined;
}

/** Pick the files to fetch from a tree listing, within the file-count and byte limits. */
export function selectAgentFiles(tree: TreeEntry[], limits = { maxFiles: MAX_FILES, maxBytes: MAX_TOTAL_BYTES }): { selected: TreeEntry[]; skipped: ProgressItem[] } {
  const candidates = tree
    .filter((e) => e.type === 'blob')
    .map((e) => ({ e, prio: agentFilePriority(e.path) }))
    .filter((x): x is { e: TreeEntry; prio: number } => x.prio !== undefined)
    .sort((a, b) => a.prio - b.prio || a.e.path.localeCompare(b.e.path));
  const selected: TreeEntry[] = [];
  const skipped: ProgressItem[] = [];
  let bytes = 0;
  for (const { e } of candidates) {
    const size = e.size ?? 0;
    if (selected.length >= limits.maxFiles) skipped.push({ path: e.path, status: 'skipped', note: `over the ${limits.maxFiles}-file limit` });
    else if (bytes + size > limits.maxBytes) skipped.push({ path: e.path, status: 'skipped', note: 'over the 1 MB total size limit' });
    else {
      selected.push(e);
      bytes += size;
    }
  }
  return { selected, skipped };
}

export interface FetchOptions {
  /** Injected for tests; defaults to the global fetch. */
  fetch?: typeof fetch;
  signal?: AbortSignal;
  onProgress?: (items: ProgressItem[]) => void;
}

async function request(url: string, opts: FetchOptions, accept: string): Promise<Response> {
  const f = opts.fetch ?? globalThis.fetch.bind(globalThis);
  let res: Response;
  try {
    res = await f(url, { headers: { Accept: accept }, ...(opts.signal ? { signal: opts.signal } : {}) });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    throw new GitHubError('network', 'Could not reach api.github.com. Check your connection, or paste or drop the files instead.');
  }
  if (res.ok) return res;
  const remaining = res.headers.get('x-ratelimit-remaining');
  const reset = Number(res.headers.get('x-ratelimit-reset'));
  if (res.status === 429 || (res.status === 403 && (remaining === '0' || /rate limit/i.test(await res.clone().text().catch(() => ''))))) {
    const resetAt = Number.isFinite(reset) && reset > 0 ? new Date(reset * 1000) : undefined;
    const when = resetAt ? ` It resets at ${resetAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.` : '';
    throw new GitHubError(
      'rate-limit',
      `GitHub allows 60 requests per hour without signing in, and that limit is used up for your network.${when} Meanwhile, paste the files or drag and drop them into the input panel.`,
      resetAt,
    );
  }
  if (res.status === 404) throw new GitHubError('not-found', 'Repository or branch not found. Only public repositories can be scanned.');
  throw new GitHubError('http', `GitHub answered with HTTP ${res.status}.`);
}

/** Fetch the agent-facing files of a public repository. */
export async function fetchRepoFiles(input: RepoRef, opts: FetchOptions = {}): Promise<RepoScan> {
  const base = `${API}/repos/${encodeURIComponent(input.owner)}/${encodeURIComponent(input.repo)}`;
  let branch = input.branch;
  if (!branch) {
    const meta: unknown = await (await request(base, opts, 'application/vnd.github+json')).json();
    branch = typeof meta === 'object' && meta && 'default_branch' in meta && typeof meta.default_branch === 'string' ? meta.default_branch : 'main';
  }
  const treeRes: unknown = await (await request(`${base}/git/trees/${encodeURIComponent(branch)}?recursive=1`, opts, 'application/vnd.github+json')).json();
  const tree = readTree(treeRes);
  const { selected, skipped } = selectAgentFiles(tree.entries);
  const items: ProgressItem[] = [...selected.map((e) => ({ path: e.path, status: 'pending' as ProgressStatus })), ...skipped];
  const emit = () => opts.onProgress?.(items.map((i) => ({ ...i })));
  emit();

  const files: RawFile[] = [];
  for (let i = 0; i < selected.length; i++) {
    const entry = selected[i]!;
    items[i] = { path: entry.path, status: 'fetching' };
    emit();
    const encodedPath = entry.path.split('/').map(encodeURIComponent).join('/');
    // The raw media type returns the file bytes directly; ref pins the exact commit of the tree.
    const res = await request(`${base}/contents/${encodedPath}?ref=${encodeURIComponent(tree.sha || branch)}`, opts, 'application/vnd.github.raw+json').catch((e: unknown) => {
      if (e instanceof GitHubError && e.kind !== 'not-found') throw e;
      return null;
    });
    if (!res) {
      items[i] = { path: entry.path, status: 'error', note: 'could not be read' };
      emit();
      continue;
    }
    const content = await res.text();
    files.push({ path: `${input.repo}/${entry.path}`, content });
    items[i] = { path: entry.path, status: 'done' };
    emit();
  }
  return {
    ref: { owner: input.owner, repo: input.repo, branch },
    files,
    skipped: items.filter((i) => i.status === 'skipped' || i.status === 'error'),
    truncated: tree.truncated,
  };
}

function readTree(data: unknown): { sha: string; truncated: boolean; entries: TreeEntry[] } {
  if (typeof data !== 'object' || data === null) return { sha: '', truncated: false, entries: [] };
  const d = data as { sha?: unknown; truncated?: unknown; tree?: unknown };
  const entries: TreeEntry[] = [];
  if (Array.isArray(d.tree)) {
    for (const t of d.tree) {
      if (typeof t !== 'object' || t === null) continue;
      const e = t as { path?: unknown; type?: unknown; size?: unknown };
      if (typeof e.path !== 'string' || typeof e.type !== 'string') continue;
      entries.push({ path: e.path, type: e.type, ...(typeof e.size === 'number' ? { size: e.size } : {}) });
    }
  }
  return { sha: typeof d.sha === 'string' ? d.sha : '', truncated: d.truncated === true, entries };
}
