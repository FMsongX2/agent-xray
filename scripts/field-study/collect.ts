// Field study, step 1: collect agent-facing files from public GitHub repositories.
//
// Runs GitHub code searches for MCP client configs and agent instruction files,
// keeps exact file-name matches from non-fork repositories, draws a seeded random
// sample per query from the result pool, and downloads each file through the Git
// blobs API. Everything fetched is written under .private/field-study/ (git-ignored);
// nothing from third-party repositories is written inside app/.
//
// Usage: node scripts/field-study/collect.ts [--pages N] [--seed N]
// Token: GITHUB_TOKEN, else `gh auth token`.
//
// Sampling caveat: code search ranks by relevance, not at random, and returns at
// most 1000 results per query. The pool is the first --pages pages (100 results
// each) of every query, so the sample is random within relevance-ranked results,
// not across all of GitHub.

import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { setTimeout as sleep } from 'node:timers/promises';

const here = dirname(fileURLToPath(import.meta.url));
export const PRIVATE_DIR = resolve(here, '../../../.private/field-study');
const MAX_BYTES = 1024 * 1024;
const PER_REPO_PER_QUERY = 1;

export type Category = 'config' | 'instruction';

export interface QuerySpec {
  id: string;
  category: Category;
  q: string;
  /** Files to keep from this query. */
  quota: number;
  /** Repository path must end with this (case-insensitive). */
  pathSuffix: string;
}

export const QUERIES: QuerySpec[] = [
  { id: 'mcp-json-root', category: 'config', q: 'filename:.mcp.json', quota: 50, pathSuffix: '.mcp.json' },
  { id: 'cursor-mcp', category: 'config', q: 'filename:mcp.json path:.cursor', quota: 35, pathSuffix: '.cursor/mcp.json' },
  { id: 'vscode-mcp', category: 'config', q: 'filename:mcp.json path:.vscode', quota: 35, pathSuffix: '.vscode/mcp.json' },
  { id: 'claude-desktop', category: 'config', q: 'filename:claude_desktop_config.json', quota: 30, pathSuffix: 'claude_desktop_config.json' },
  { id: 'agents-md', category: 'instruction', q: 'filename:AGENTS.md', quota: 75, pathSuffix: 'agents.md' },
  { id: 'claude-md', category: 'instruction', q: 'filename:CLAUDE.md', quota: 75, pathSuffix: 'claude.md' },
  { id: 'cursorrules', category: 'instruction', q: 'filename:.cursorrules', quota: 75, pathSuffix: '.cursorrules' },
  { id: 'copilot-instructions', category: 'instruction', q: 'filename:copilot-instructions.md', quota: 75, pathSuffix: 'copilot-instructions.md' },
];

export interface ManifestEntry {
  id: string;
  query: string;
  category: Category;
  repo: string;
  path: string;
  sha: string;
  size: number;
  /** Local path relative to PRIVATE_DIR/files. */
  local: string;
}

export interface Manifest {
  collectedAt: string;
  seed: number;
  pagesPerQuery: number;
  perRepoPerQuery: number;
  maxBytes: number;
  queries: {
    id: string;
    q: string;
    category: Category;
    totalCount: number;
    incomplete: boolean;
    pagesFetched: number;
    resultsSeen: number;
    pool: number;
    dropped: Record<string, number>;
    kept: number;
  }[];
  files: ManifestEntry[];
}

interface SearchItem {
  path: string;
  sha: string;
  repository: { full_name: string; fork: boolean };
}

function token(): string {
  if (process.env.GITHUB_TOKEN) return process.env.GITHUB_TOKEN;
  return execFileSync('gh', ['auth', 'token'], { encoding: 'utf8' }).trim();
}

/** mulberry32: small seeded PRNG so the sample is reproducible from the same pool. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function shuffle<T>(items: T[], rand: () => number): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [out[i], out[j]] = [out[j]!, out[i]!];
  }
  return out;
}

async function gh(url: string, auth: string, attempt = 0): Promise<unknown> {
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${auth}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'agent-xray-field-study' },
  });
  if (res.ok) return res.json();
  if ((res.status === 403 || res.status === 429) && attempt < 6) {
    const retryAfter = Number(res.headers.get('retry-after'));
    const reset = Number(res.headers.get('x-ratelimit-reset'));
    const remaining = res.headers.get('x-ratelimit-remaining');
    let wait = 15_000 * 2 ** attempt;
    if (retryAfter > 0) wait = retryAfter * 1000 + 1000;
    else if (remaining === '0' && reset > 0) wait = Math.max(1000, reset * 1000 - Date.now() + 1000);
    process.stderr.write(`  rate limited (${res.status}), waiting ${Math.round(wait / 1000)}s\n`);
    await sleep(wait);
    return gh(url, auth, attempt + 1);
  }
  if (res.status >= 500 && attempt < 3) {
    await sleep(5000 * (attempt + 1));
    return gh(url, auth, attempt + 1);
  }
  throw new Error(`GitHub API ${res.status} for ${url.replace(/\?.*$/, '')}`);
}

/** Search requests are limited to about 10 per minute; space them out. */
const SEARCH_GAP_MS = 6500;

function safeLocalPath(id: string, repoPath: string): string {
  const segs = repoPath.split('/').filter((s) => s && s !== '.' && s !== '..').map((s) => s.replace(/[^\w.@+-]/g, '_'));
  return [id, ...segs].join('/');
}

async function main(): Promise<void> {
  const { values } = parseArgs({ options: { pages: { type: 'string', default: '4' }, seed: { type: 'string', default: '20261206' } } });
  const pages = Math.max(1, Math.min(10, Number(values.pages)));
  const seed = Number(values.seed);
  const auth = token();
  const filesDir = join(PRIVATE_DIR, 'files');
  if (existsSync(filesDir)) rmSync(filesDir, { recursive: true });
  mkdirSync(join(PRIVATE_DIR, 'search'), { recursive: true });
  mkdirSync(filesDir, { recursive: true });

  const manifest: Manifest = { collectedAt: new Date().toISOString(), seed, pagesPerQuery: pages, perRepoPerQuery: PER_REPO_PER_QUERY, maxBytes: MAX_BYTES, queries: [], files: [] };
  const seenKeys = new Set<string>();
  const rand = rng(seed);
  let counter = 0;

  for (const spec of QUERIES) {
    process.stderr.write(`query ${spec.id}: ${spec.q}\n`);
    const items: SearchItem[] = [];
    let totalCount = 0;
    let incomplete = false;
    let pagesFetched = 0;
    for (let page = 1; page <= pages; page++) {
      const url = `https://api.github.com/search/code?q=${encodeURIComponent(spec.q)}&per_page=100&page=${page}`;
      const data = (await gh(url, auth)) as { total_count: number; incomplete_results: boolean; items: SearchItem[] };
      writeFileSync(join(PRIVATE_DIR, 'search', `${spec.id}-p${page}.json`), JSON.stringify(data));
      pagesFetched++;
      totalCount = data.total_count;
      incomplete ||= data.incomplete_results;
      items.push(...data.items);
      await sleep(SEARCH_GAP_MS);
      if (data.items.length < 100) break;
    }

    const dropped: Record<string, number> = {};
    const drop = (why: string) => (dropped[why] = (dropped[why] ?? 0) + 1);
    const perRepo = new Map<string, number>();
    const pool: SearchItem[] = [];
    for (const it of items) {
      const key = `${it.repository.full_name}/${it.path}`.toLowerCase();
      if (it.repository.fork) drop('fork');
      else if (!it.path.toLowerCase().endsWith(spec.pathSuffix) || !(it.path.length === spec.pathSuffix.length || it.path[it.path.length - spec.pathSuffix.length - 1] === '/')) drop('name-mismatch');
      else if (seenKeys.has(key)) drop('duplicate');
      else if ((perRepo.get(it.repository.full_name) ?? 0) >= PER_REPO_PER_QUERY) drop('same-repo');
      else {
        seenKeys.add(key);
        perRepo.set(it.repository.full_name, (perRepo.get(it.repository.full_name) ?? 0) + 1);
        pool.push(it);
      }
    }

    let kept = 0;
    for (const it of shuffle(pool, rand)) {
      if (kept >= spec.quota) break;
      const [owner, repo] = it.repository.full_name.split('/');
      const blob = (await gh(`https://api.github.com/repos/${encodeURIComponent(owner!)}/${encodeURIComponent(repo!)}/git/blobs/${it.sha}`, auth)) as { size: number; encoding: string; content: string };
      if (blob.size > MAX_BYTES) {
        drop('too-large');
        continue;
      }
      const buf = Buffer.from(blob.content, blob.encoding === 'base64' ? 'base64' : 'utf8');
      if (buf.subarray(0, 8192).includes(0)) {
        drop('binary');
        continue;
      }
      const id = `${spec.category === 'config' ? 'c' : 'i'}${String(++counter).padStart(4, '0')}`;
      const local = safeLocalPath(id, it.path);
      mkdirSync(dirname(join(filesDir, local)), { recursive: true });
      writeFileSync(join(filesDir, local), buf);
      manifest.files.push({ id, query: spec.id, category: spec.category, repo: it.repository.full_name, path: it.path, sha: it.sha, size: blob.size, local });
      kept++;
    }
    manifest.queries.push({ id: spec.id, q: spec.q, category: spec.category, totalCount, incomplete, pagesFetched, resultsSeen: items.length, pool: pool.length, dropped, kept });
    process.stderr.write(`  total ${totalCount}, seen ${items.length}, pool ${pool.length}, kept ${kept}\n`);
  }

  writeFileSync(join(PRIVATE_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  process.stderr.write(`wrote ${manifest.files.length} files and manifest.json to ${PRIVATE_DIR}\n`);
}

if (fileURLToPath(import.meta.url) === resolve(process.argv[1] ?? '')) await main();
