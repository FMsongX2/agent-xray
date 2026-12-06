// Shareable report links without a server.
//
// The input files, the switched-off tools and the open tab are serialized to
// JSON, compressed with deflate (CompressionStream) and base64url-encoded into
// the URL hash: '#share=d.<data>'. Browsers without CompressionStream write
// plain JSON instead: '#share=j.<data>'. Opening the link decodes the payload
// and analyzes it locally; nothing is sent to a server, but the link itself
// contains the file contents.

import type { RawFile } from '../core/index.ts';
import { TABS, type TabId } from './hash.ts';

export interface SharePayload {
  files: RawFile[];
  disabled: string[];
  tab?: TabId;
}

/** Longest '#share=...' hash we create: about 60 KB. */
export const MAX_SHARE_HASH = 60_000;
/** Largest decoded payload we accept from a link, which also bounds decompression. */
const MAX_DECODED_BYTES = 8_000_000;
const MAX_FILES = 500;

export const TOO_LARGE_MESSAGE = 'This input is too large to share as a link; share the files instead.';
export const DAMAGED_MESSAGE = 'This share link is damaged or incomplete, so nothing was loaded.';

export class ShareError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ShareError';
  }
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new ShareError(DAMAGED_MESSAGE);
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  let binary: string;
  try {
    binary = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  } catch {
    throw new ShareError(DAMAGED_MESSAGE);
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** Read a byte stream to the end, failing once it exceeds `limit` bytes. */
async function readAll(stream: ReadableStream<Uint8Array>, limit: number): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new ShareError(DAMAGED_MESSAGE);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

function streamOf(bytes: Uint8Array<ArrayBuffer>): ReadableStream<BufferSource> {
  return new ReadableStream<BufferSource>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

export function compressionAvailable(): boolean {
  return typeof CompressionStream === 'function' && typeof DecompressionStream === 'function';
}

/**
 * Encode a payload as the value of the 'share' hash parameter. Throws
 * ShareError(TOO_LARGE_MESSAGE) when the hash would exceed MAX_SHARE_HASH.
 */
export async function encodeShare(payload: SharePayload, opts: { compress?: boolean } = {}): Promise<string> {
  const json = JSON.stringify({ v: 1, files: payload.files.map((f) => ({ path: f.path, content: f.content })), disabled: payload.disabled, ...(payload.tab ? { tab: payload.tab } : {}) });
  const bytes = new TextEncoder().encode(json);
  let token: string;
  if (opts.compress ?? compressionAvailable()) {
    const packed = await readAll(streamOf(bytes).pipeThrough(new CompressionStream('deflate-raw')), Number.MAX_SAFE_INTEGER);
    token = 'd.' + toBase64Url(packed);
  } else {
    token = 'j.' + toBase64Url(bytes);
  }
  if ('#share='.length + token.length > MAX_SHARE_HASH) throw new ShareError(TOO_LARGE_MESSAGE);
  return token;
}

/** Decode and validate the value of the 'share' hash parameter. */
export async function decodeShare(token: string): Promise<SharePayload> {
  const m = /^([dj])\.([A-Za-z0-9_-]+)$/.exec(token);
  if (!m) throw new ShareError(DAMAGED_MESSAGE);
  const raw = fromBase64Url(m[2]!);
  let bytes: Uint8Array;
  if (m[1] === 'd') {
    if (!compressionAvailable()) throw new ShareError('This browser cannot open compressed share links. Try a current version of Chrome, Edge, Firefox or Safari.');
    try {
      bytes = await readAll(streamOf(raw).pipeThrough(new DecompressionStream('deflate-raw')), MAX_DECODED_BYTES);
    } catch {
      throw new ShareError(DAMAGED_MESSAGE);
    }
  } else {
    if (raw.length > MAX_DECODED_BYTES) throw new ShareError(DAMAGED_MESSAGE);
    bytes = raw;
  }
  let data: unknown;
  try {
    data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new ShareError(DAMAGED_MESSAGE);
  }
  return validatePayload(data);
}

function validatePayload(data: unknown): SharePayload {
  if (typeof data !== 'object' || data === null) throw new ShareError(DAMAGED_MESSAGE);
  const d = data as { v?: unknown; files?: unknown; disabled?: unknown; tab?: unknown };
  if (d.v !== 1 || !Array.isArray(d.files) || d.files.length > MAX_FILES) throw new ShareError(DAMAGED_MESSAGE);
  const files: RawFile[] = [];
  const seen = new Set<string>();
  for (const f of d.files) {
    if (typeof f !== 'object' || f === null) throw new ShareError(DAMAGED_MESSAGE);
    const { path, content } = f as { path?: unknown; content?: unknown };
    if (typeof path !== 'string' || !path || typeof content !== 'string' || seen.has(path)) throw new ShareError(DAMAGED_MESSAGE);
    seen.add(path);
    files.push({ path, content });
  }
  const disabled = Array.isArray(d.disabled) ? d.disabled.filter((x): x is string => typeof x === 'string') : [];
  const tab = typeof d.tab === 'string' && (TABS as readonly string[]).includes(d.tab) ? (d.tab as TabId) : undefined;
  return { files, disabled: [...new Set(disabled)].sort(), ...(tab ? { tab } : {}) };
}
