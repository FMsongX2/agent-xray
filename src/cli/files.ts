// File collection for the CLI: walks folders, skips dependency and VCS
// directories and binary files, and reports every file it could not read in full.
//
// Symbolic links are followed only when their target stays inside the folder
// being scanned, and each directory and file is visited once (by device and
// inode), so link loops cannot hang the walk or duplicate results.

import { closeSync, lstatSync, openSync, readdirSync, readSync, realpathSync, statSync, type Stats } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { isAgentInstructionFile, looksLikeMcpConfig, type RawFile, type UnreadInput } from '../core/index.ts';

export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_FILES = 5000;

const SKIP_DIRS = ['node_modules', '.git', '.hg', '.svn', '.venv', 'venv', '__pycache__', '.next', '.turbo', '.cache'];
const BINARY_EXT = /\.(?:png|jpe?g|gif|webp|bmp|ico|icns|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|so|dylib|dll|exe|bin|o|a|wasm|woff2?|ttf|otf|eot|mp[34]|mov|avi|mkv|webm|wav|flac|ogg|sqlite|db|psd|ai|sketch|fig)$/i;

export interface CollectResult {
  files: RawFile[];
  /** Files scanned only in part or not at all; analyze() turns them into findings. */
  unread: UnreadInput[];
  /** Notes for the text report that are not findings (links left out of the scan). */
  notes: { path: string; reason: string }[];
  /** Explicitly named paths that do not exist. */
  missing: string[];
  /** Paths that failed with an I/O error (permission denied, read error). */
  ioErrors: { path: string; reason: string }[];
}

function displayPath(abs: string, cwd: string): string {
  const rel = relative(cwd, abs) || abs;
  return rel.split(sep).join('/');
}

function errorText(e: unknown): string {
  if (e instanceof Error && 'code' in e && typeof e.code === 'string') {
    const code = e.code;
    if (code === 'EACCES' || code === 'EPERM') return 'permission denied';
    if (code === 'ENOENT') return 'no such file or directory';
    if (code === 'ELOOP') return 'too many levels of symbolic links';
    return code;
  }
  return e instanceof Error ? e.message : 'cannot read';
}

function isInside(path: string, root: string): boolean {
  return path === root || path.startsWith(root.endsWith(sep) ? root : root + sep);
}

/** Files an agent loads without being asked; they are still read after the file limit is reached. */
function isAgentFacing(path: string): boolean {
  return isAgentInstructionFile(path) || looksLikeMcpConfig(path, '');
}

/**
 * Decode file bytes as text: UTF-8, or UTF-16 by its byte-order mark or, without one, by the
 * pattern of zero bytes. Returns null for binary data.
 */
export function decodeText(buf: Buffer): string | null {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(0, buf.length & ~1).toString('utf16le');
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return swapBytes(buf).toString('utf16le');
  const n = Math.min(buf.length, 8192);
  let evenZeros = 0;
  let oddZeros = 0;
  for (let i = 0; i < n; i++) {
    if (buf[i] !== 0) continue;
    if (i % 2 === 0) evenZeros++;
    else oddZeros++;
  }
  if (evenZeros + oddZeros === 0) return buf.toString('utf8');
  // ASCII-heavy UTF-16 has a zero in nearly every other byte and almost none in the rest.
  const half = n / 2;
  if (oddZeros > half * 0.3 && evenZeros < half * 0.02) return buf.subarray(0, buf.length & ~1).toString('utf16le');
  if (evenZeros > half * 0.3 && oddZeros < half * 0.02) return swapBytes(buf).toString('utf16le');
  return null;
}

function swapBytes(buf: Buffer): Buffer {
  const out = Buffer.from(buf.subarray(0, buf.length & ~1));
  out.swap16();
  return out;
}

function readHead(abs: string, bytes: number): Buffer {
  const fd = openSync(abs, 'r');
  try {
    const buf = Buffer.alloc(bytes);
    const n = readSync(fd, buf, 0, bytes, 0);
    return buf.subarray(0, n);
  } finally {
    closeSync(fd);
  }
}

export function collectFiles(paths: string[], cwd: string = process.cwd()): CollectResult {
  const result: CollectResult = { files: [], unread: [], notes: [], missing: [], ioErrors: [] };
  const seen = new Set<string>();
  let overLimit = 0;
  let firstOverLimit = '';

  const readFile = (abs: string, shown: string, st: Stats, explicit: boolean) => {
    if (result.files.length >= MAX_FILES && !isAgentFacing(shown)) {
      if (!overLimit++) firstOverLimit = shown;
      return;
    }
    let buf: Buffer;
    try {
      buf = readHead(abs, Math.min(st.size, MAX_FILE_BYTES));
    } catch (e) {
      const reason = errorText(e);
      result.ioErrors.push({ path: shown, reason });
      result.unread.push({ name: shown, reason: `read error: ${reason}`, kind: 'unscanned' });
      return;
    }
    let content = decodeText(buf);
    if (content === null) {
      // An agent still reads a NUL-padded instruction file as text: scan it, and the control characters are reported.
      if (isAgentFacing(shown)) content = buf.toString('utf8');
      else {
        if (explicit) result.unread.push({ name: shown, reason: 'binary content (not UTF-8 or UTF-16 text)', kind: 'unscanned' });
        return;
      }
    }
    if (st.size > MAX_FILE_BYTES) {
      // The cut may split a multi-byte character; drop the partial one.
      content = content.replace(/\uFFFD$/, '');
      result.unread.push({ name: shown, reason: `the file is ${st.size} bytes and only the first ${MAX_FILE_BYTES} were read`, kind: 'partial' });
    }
    result.files.push({ path: shown, content });
  };

  const visit = (abs: string, root: string, explicit: boolean) => {
    const shown = displayPath(abs, cwd);
    let st: Stats;
    try {
      st = lstatSync(abs);
      if (st.isSymbolicLink()) {
        const target = realpathSync(abs);
        if (!explicit && !isInside(target, root)) {
          result.notes.push({ path: shown, reason: 'symbolic link to a path outside the scanned folder, not followed' });
          return;
        }
        st = statSync(target);
      }
    } catch (e) {
      const reason = errorText(e);
      if (explicit && reason === 'no such file or directory') result.missing.push(shown);
      else if (reason === 'no such file or directory') result.notes.push({ path: shown, reason: 'broken symbolic link' });
      else {
        result.ioErrors.push({ path: shown, reason });
        result.unread.push({ name: shown, reason, kind: 'unscanned' });
      }
      return;
    }
    const key = `${st.dev}:${st.ino}`;
    if (seen.has(key)) return;
    seen.add(key);

    if (st.isDirectory()) {
      const name = abs.split(sep).pop() ?? '';
      if (!explicit && SKIP_DIRS.includes(name)) return;
      let entries: string[];
      try {
        entries = readdirSync(abs).sort();
      } catch (e) {
        const reason = errorText(e);
        result.ioErrors.push({ path: shown, reason });
        result.unread.push({ name: shown, reason: `folder could not be listed: ${reason}`, kind: 'unscanned' });
        return;
      }
      for (const entry of entries) visit(join(abs, entry), root, false);
      return;
    }
    if (!st.isFile()) return;
    if (!explicit && BINARY_EXT.test(abs)) return;
    readFile(abs, shown, st, explicit);
  };

  for (const p of paths) {
    const abs = resolve(cwd, p);
    let root = abs;
    try {
      root = realpathSync(abs);
    } catch {
      // A missing path is reported by visit().
    }
    visit(abs, root, true);
  }
  if (overLimit) {
    result.unread.push({
      name: firstOverLimit,
      reason: `${overLimit} file${overLimit === 1 ? ' was' : 's were'} not scanned because the scan stops reading ordinary files after ${MAX_FILES} (agent instruction files and MCP configs are still read)`,
      kind: 'limit',
    });
  }
  return result;
}
