// File collection for the CLI: walks folders, skips dependency and VCS
// directories, binary files and files above a size cap.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import type { RawFile } from '../core/index.ts';

export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_FILES = 5000;

const SKIP_DIRS = ['node_modules', '.git', '.hg', '.svn', '.venv', 'venv', '__pycache__', '.next', '.turbo', '.cache'];
const BINARY_EXT = /\.(?:png|jpe?g|gif|webp|bmp|ico|icns|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|so|dylib|dll|exe|bin|o|a|wasm|woff2?|ttf|otf|eot|mp[34]|mov|avi|mkv|webm|wav|flac|ogg|sqlite|db|psd|ai|sketch|fig)$/i;

export interface CollectResult {
  files: RawFile[];
  skipped: { path: string; reason: string }[];
}

function displayPath(abs: string, cwd: string): string {
  const rel = relative(cwd, abs) || abs;
  return rel.split(sep).join('/');
}

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

export function collectFiles(paths: string[], cwd: string = process.cwd()): CollectResult {
  const files: RawFile[] = [];
  const skipped: CollectResult['skipped'] = [];
  const visit = (abs: string, explicit: boolean) => {
    if (files.length >= MAX_FILES) return;
    let st;
    try {
      st = statSync(abs);
    } catch (e) {
      skipped.push({ path: displayPath(abs, cwd), reason: e instanceof Error ? e.message : 'cannot read' });
      return;
    }
    if (st.isDirectory()) {
      const name = abs.split(sep).pop() ?? '';
      if (!explicit && SKIP_DIRS.includes(name)) return;
      for (const entry of readdirSync(abs).sort()) visit(join(abs, entry), false);
      return;
    }
    if (!st.isFile()) return;
    const shown = displayPath(abs, cwd);
    if (!explicit && BINARY_EXT.test(abs)) return;
    if (st.size > MAX_FILE_BYTES) {
      skipped.push({ path: shown, reason: `larger than ${MAX_FILE_BYTES} bytes` });
      return;
    }
    const buf = readFileSync(abs);
    if (looksBinary(buf)) {
      if (explicit) skipped.push({ path: shown, reason: 'binary file' });
      return;
    }
    files.push({ path: shown, content: buf.toString('utf8') });
  };
  for (const p of paths) visit(resolve(cwd, p), true);
  if (files.length >= MAX_FILES) skipped.push({ path: '...', reason: `stopped after ${MAX_FILES} files` });
  return { files, skipped };
}
