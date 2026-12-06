// Share links: pure encode/decode helpers (Node provides CompressionStream).

import { describe, expect, it } from 'vitest';
import { SAMPLES } from '../src/samples.ts';
import { formatHash, parseHash } from '../src/web/hash.ts';
import { DAMAGED_MESSAGE, decodeShare, encodeShare, fromBase64Url, MAX_SHARE_HASH, ShareError, toBase64Url, TOO_LARGE_MESSAGE } from '../src/web/share.ts';

const files = SAMPLES.find((s) => s.id === 'github-mcp-leak')!.files.map((f) => ({ path: f.path, content: f.content }));

describe('share links', () => {
  it('round-trips files, disabled tools and tab through a compressed link', async () => {
    const token = await encodeShare({ files, disabled: ['github/get_file_contents', 'server:x'], tab: 'simulation' });
    expect(token).toMatch(/^d\.[A-Za-z0-9_-]+$/);
    const back = await decodeShare(token);
    expect(back).toEqual({ files, disabled: ['github/get_file_contents', 'server:x'], tab: 'simulation' });
    // Hidden tag characters in the issue survive the trip exactly.
    expect(back.files.find((f) => f.path.endsWith('issue-17.md'))!.content).toBe(files.find((f) => f.path.endsWith('issue-17.md'))!.content);
  });

  it('falls back to plain base64url JSON without compression', async () => {
    const token = await encodeShare({ files, disabled: [] }, { compress: false });
    expect(token.startsWith('j.')).toBe(true);
    expect(await decodeShare(token)).toEqual({ files, disabled: [] });
    const compressed = await encodeShare({ files, disabled: [] }, { compress: true });
    expect(compressed.length).toBeLessThan(token.length);
  });

  it('works inside the URL hash next to the tab', async () => {
    const token = await encodeShare({ files, disabled: [] });
    const hash = formatHash({ share: token, tab: 'graph' });
    expect(parseHash(hash)).toEqual({ share: token, tab: 'graph' });
    expect(parseHash('#share=x.abc')).toEqual({});
  });

  it('refuses links over the size limit', async () => {
    // Random content does not compress, so this exceeds 60 KB.
    const bytes = crypto.getRandomValues(new Uint8Array(60_000));
    const s = Array.from(bytes, (b) => String.fromCharCode(33 + (b % 90))).join('');
    const err = await encodeShare({ files: [{ path: 'big.md', content: s }], disabled: [] }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ShareError);
    expect((err as Error).message).toBe(TOO_LARGE_MESSAGE);
    expect(TOO_LARGE_MESSAGE).toContain('too large to share as a link; share the files instead');
    expect(MAX_SHARE_HASH).toBe(60_000);
  });

  it('rejects damaged or malformed links', async () => {
    const bad = async (token: string) => (await decodeShare(token).catch((e: unknown) => e)) as Error;
    expect((await bad('d.AAAA')).message).toBe(DAMAGED_MESSAGE);
    expect((await bad('j.' + toBase64Url(new TextEncoder().encode('{"v":2,"files":[]}')))).message).toBe(DAMAGED_MESSAGE);
    expect((await bad('j.' + toBase64Url(new TextEncoder().encode('{"v":1,"files":[{"path":1,"content":"x"}]}')))).message).toBe(DAMAGED_MESSAGE);
    expect((await bad('j.' + toBase64Url(new TextEncoder().encode('{"v":1,"files":[{"path":"a","content":"x"},{"path":"a","content":"y"}]}')))).message).toBe(DAMAGED_MESSAGE);
    expect((await bad('j.not base64')).message).toBe(DAMAGED_MESSAGE);
    // Unknown tabs and non-string disabled entries are dropped, not trusted.
    const odd = await decodeShare('j.' + toBase64Url(new TextEncoder().encode('{"v":1,"files":[],"disabled":["a",3,"a"],"tab":"evil"}')));
    expect(odd).toEqual({ files: [], disabled: ['a'] });
  });

  it('stops decompressing oversized payloads', async () => {
    const zeros = new Uint8Array(9_000_000);
    const packed = new Uint8Array(await new Response(new Blob([zeros]).stream().pipeThrough(new CompressionStream('deflate-raw'))).arrayBuffer());
    expect((await decodeShare('d.' + toBase64Url(packed)).catch((e: unknown) => e)) as Error).toBeInstanceOf(ShareError);
  });

  it('encodes base64url without padding', () => {
    const bytes = new Uint8Array([251, 255, 0, 1]);
    expect(toBase64Url(bytes)).toBe('-_8AAQ');
    expect([...fromBase64Url('-_8AAQ')]).toEqual([...bytes]);
  });
});
