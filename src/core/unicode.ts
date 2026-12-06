// Hidden-character detection, classification, decoding and reveal rendering.
//
// Everything here works on UTF-16 indexes so spans line up with
// String.prototype.slice in both the browser and Node.

import type { Span } from './types.ts';

export type HiddenKind =
  | 'tag'
  | 'variation-selector'
  | 'zero-width'
  | 'zero-width-binary'
  | 'bidi'
  | 'bidi-mark'
  | 'control'
  | 'ignorable';

export interface HiddenChar {
  index: number;
  cp: number;
  kind: Exclude<HiddenKind, 'zero-width-binary'>;
}

export interface HiddenRun {
  start: number;
  end: number;
  kind: HiddenKind;
  codepoints: number[];
  /** Decoded payload: ASCII for tag runs, UTF-8 text for variation-selector or zero-width binary runs. */
  decoded?: string;
  /** Hex preview when a byte payload is not printable text. */
  bytesHex?: string;
}

const RE_EXT_PICT = /\p{Extended_Pictographic}/u;
const RE_EMOJI = /\p{Emoji}/u;
const RE_EMOJI_MOD = /\p{Emoji_Modifier}/u;
const RE_HAN = /\p{Script=Han}/u;
const RE_MONGOLIAN = /\p{Script=Mongolian}/u;
const RE_DEFAULT_IGNORABLE = /\p{Default_Ignorable_Code_Point}/u;
const RE_JOINING_SCRIPT =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Thaana}\p{Script=Myanmar}\p{Script=Khmer}\p{Script=Mongolian}\p{Script=Tibetan}\p{Script=Nko}\p{Script=Hebrew}\p{Script=Mandaic}\p{Script=Balinese}\p{Script=Javanese}]/u;
const RE_RTL = /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Mandaic}\p{Script=Samaritan}]/u;
const RE_LETTER_OR_MARK = /[\p{L}\p{M}]/u;

const SHORT_NAMES: Record<number, string> = {
  0x0000: 'NUL',
  0x0007: 'BEL',
  0x0008: 'BS',
  0x000d: 'CR',
  0x001b: 'ESC',
  0x007f: 'DEL',
  0x0085: 'NEL',
  0x009b: 'CSI',
  0x00ad: 'SHY',
  0x034f: 'CGJ',
  0x061c: 'ALM',
  0x115f: 'HANGUL CHOSEONG FILLER',
  0x1160: 'HANGUL JUNGSEONG FILLER',
  0x17b4: 'KHMER VOWEL INHERENT AQ',
  0x17b5: 'KHMER VOWEL INHERENT AA',
  0x180e: 'MVS',
  0x200b: 'ZWSP',
  0x200c: 'ZWNJ',
  0x200d: 'ZWJ',
  0x200e: 'LRM',
  0x200f: 'RLM',
  0x202a: 'LRE',
  0x202b: 'RLE',
  0x202c: 'PDF',
  0x202d: 'LRO',
  0x202e: 'RLO',
  0x2060: 'WJ',
  0x2061: 'FUNCTION APPLICATION',
  0x2062: 'INVISIBLE TIMES',
  0x2063: 'INVISIBLE SEPARATOR',
  0x2064: 'INVISIBLE PLUS',
  0x2066: 'LRI',
  0x2067: 'RLI',
  0x2068: 'FSI',
  0x2069: 'PDI',
  0x3164: 'HANGUL FILLER',
  0xfeff: 'BOM',
  0xffa0: 'HALFWIDTH HANGUL FILLER',
};

export function codepointLabel(cp: number): string {
  const hex = 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
  const name = SHORT_NAMES[cp];
  if (name) return `${name} ${hex}`;
  if (cp >= 0xfe00 && cp <= 0xfe0f) return `VS${cp - 0xfe00 + 1} ${hex}`;
  if (cp >= 0xe0100 && cp <= 0xe01ef) return `VS${cp - 0xe0100 + 17} ${hex}`;
  if (cp >= 0xe0000 && cp <= 0xe007f) return `TAG ${hex}`;
  return hex;
}

/** Raw classification of a code point, ignoring context. */
export function classifyCodepoint(cp: number): HiddenChar['kind'] | null {
  // C0 controls other than tab, line feed, vertical tab and form feed; DEL and C1 controls. They are invisible
  // in rendered text, and ESC, backspace and carriage return can rewrite what a terminal shows.
  if (cp < 0x20) return cp >= 0x09 && cp <= 0x0c ? null : 'control';
  if (cp >= 0x7f && cp <= 0x9f) return 'control';
  if (cp < 0x00ad) return null;
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'tag';
  if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return 'variation-selector';
  if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0xfeff) return 'zero-width';
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return 'bidi';
  if (cp === 0x200e || cp === 0x200f || cp === 0x061c) return 'bidi-mark';
  if (
    cp === 0x00ad ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x3164 ||
    cp === 0xffa0 ||
    cp === 0x180e ||
    (cp >= 0x2061 && cp <= 0x2064)
  ) {
    return 'ignorable';
  }
  if (RE_DEFAULT_IGNORABLE.test(String.fromCodePoint(cp))) return 'ignorable';
  return null;
}

interface CodepointAt {
  cp: number;
  index: number;
}

function toCodepoints(text: string): CodepointAt[] {
  const out: CodepointAt[] = [];
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i)!;
    out.push({ cp, index: i });
    i += cp > 0xffff ? 2 : 1;
  }
  return out;
}

function test(re: RegExp, cp: number | undefined): boolean {
  return cp !== undefined && re.test(String.fromCodePoint(cp));
}

function isEmojiContext(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return cp === 0xfe0f || test(RE_EXT_PICT, cp) || test(RE_EMOJI_MOD, cp) || (cp >= 0x1f1e6 && cp <= 0x1f1ff);
}

function isEmojiFollower(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return test(RE_EXT_PICT, cp) || (cp >= 0x1f9b0 && cp <= 0x1f9b3);
}

/**
 * True when a hidden character is a legitimate part of the surrounding text:
 * ZWJ inside emoji sequences, VS15/VS16 after emoji-capable characters,
 * ZWNJ/ZWJ between letters of joining scripts, a single leading BOM,
 * ideographic variation sequences after Han characters, subdivision flag tags, CR in a CRLF line ending.
 */
function isAllowed(cps: CodepointAt[], i: number): boolean {
  const cur = cps[i]!.cp;
  const prev = cps[i - 1]?.cp;
  const next = cps[i + 1]?.cp;
  if (cur === 0xfeff && i === 0) return true;
  if (cur === 0x0d) return next === 0x0a;
  if (cur === 0x200d) {
    if (isEmojiContext(prev) && isEmojiFollower(next)) return true;
    if (test(RE_JOINING_SCRIPT, prev) && test(RE_JOINING_SCRIPT, next)) return true;
    // Malayalam/Sinhala chillu and conjunct forms may end a word with ZWJ.
    if (test(RE_JOINING_SCRIPT, prev) && (next === undefined || !test(RE_LETTER_OR_MARK, next))) return true;
    return false;
  }
  if (cur === 0x200c) {
    if (test(RE_JOINING_SCRIPT, prev) && test(RE_JOINING_SCRIPT, next)) return true;
    return false;
  }
  if (cur === 0xfe0e || cur === 0xfe0f) {
    if (prev === undefined) return false;
    const prevIsVs = classifyCodepoint(prev) === 'variation-selector';
    if (prevIsVs) return false;
    return test(RE_EMOJI, prev) || prev === 0x2122 || prev === 0x00a9 || prev === 0x00ae;
  }
  if (cur >= 0xfe00 && cur <= 0xfe0d) {
    // Standardized variation sequences: single selector after a non-ASCII base.
    if (prev === undefined || prev < 0x80) return false;
    if (classifyCodepoint(prev) !== null) return false;
    return next === undefined || classifyCodepoint(next) !== 'variation-selector';
  }
  if (cur >= 0xe0100 && cur <= 0xe01ef) {
    if (!test(RE_HAN, prev)) return false;
    return next === undefined || classifyCodepoint(next) !== 'variation-selector';
  }
  if (cur >= 0x180b && cur <= 0x180f && cur !== 0x180e) {
    return test(RE_MONGOLIAN, prev);
  }
  if (cur === 0x200e || cur === 0x200f || cur === 0x061c) {
    return test(RE_RTL, prev) || test(RE_RTL, next);
  }
  if (cur === 0x034f) {
    return test(RE_LETTER_OR_MARK, prev) && test(RE_LETTER_OR_MARK, next);
  }
  return false;
}

/** Subdivision-flag tag sequences, e.g. U+1F3F4 + tags 'gbeng' + U+E007F. */
function allowedTagSequenceEnds(cps: CodepointAt[]): Set<number> {
  const allowed = new Set<number>();
  for (let i = 0; i < cps.length; i++) {
    if (cps[i]!.cp !== 0x1f3f4) continue;
    let j = i + 1;
    while (j < cps.length) {
      const c = cps[j]!.cp;
      if ((c >= 0xe0030 && c <= 0xe0039) || (c >= 0xe0061 && c <= 0xe007a)) j++;
      else break;
    }
    const len = j - (i + 1);
    if (len >= 2 && len <= 7 && cps[j]?.cp === 0xe007f) {
      for (let k = i + 1; k <= j; k++) allowed.add(k);
    }
  }
  return allowed;
}

/** All flagged hidden characters in text, after applying the allow-list. */
export function findHiddenChars(text: string): HiddenChar[] {
  const cps = toCodepoints(text);
  const tagAllowed = allowedTagSequenceEnds(cps);
  const out: HiddenChar[] = [];
  for (let i = 0; i < cps.length; i++) {
    const { cp, index } = cps[i]!;
    const kind = classifyCodepoint(cp);
    if (!kind) continue;
    if (kind === 'tag' && tagAllowed.has(i)) continue;
    if (kind !== 'tag' && isAllowed(cps, i)) continue;
    out.push({ index, cp, kind });
  }
  return out;
}

function cpLength(cp: number): number {
  return cp > 0xffff ? 2 : 1;
}

const RE_PRINTABLE = /[\p{L}\p{N}\p{P}\p{S}\p{Zs}\n\r\t]/u;

function printableRatio(s: string): number {
  if (!s) return 0;
  let ok = 0;
  let total = 0;
  for (const ch of s) {
    total++;
    if (RE_PRINTABLE.test(ch)) ok++;
  }
  return ok / total;
}

function bytesToText(bytes: number[]): { text?: string; hex: string } {
  const hex = bytes
    .slice(0, 48)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ') + (bytes.length > 48 ? ' ...' : '');
  const text = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes));
  if (printableRatio(text) >= 0.85 && !text.includes('\uFFFD')) return { text, hex };
  return { hex };
}

/** Decode a GlassWorm-style variation-selector byte payload: FE00-FE0F -> 0-15, E0100-E01EF -> 16-255. */
export function decodeVariationSelectors(cps: number[]): number[] {
  const bytes: number[] = [];
  for (const cp of cps) {
    if (cp >= 0xfe00 && cp <= 0xfe0f) bytes.push(cp - 0xfe00);
    else if (cp >= 0xe0100 && cp <= 0xe01ef) bytes.push(cp - 0xe0100 + 16);
  }
  return bytes;
}

/** Decode Unicode tag characters to ASCII; language-tag and cancel-tag code points are dropped. */
export function decodeTags(cps: number[]): string {
  let s = '';
  for (const cp of cps) {
    if (cp >= 0xe0020 && cp <= 0xe007e) s += String.fromCharCode(cp - 0xe0000);
  }
  return s;
}

const ZW_SET = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff]);

/**
 * Try to read a run of zero-width characters as binary (two symbols = 0/1,
 * an optional third symbol as separator). Returns printable text or undefined.
 */
export function decodeZeroWidthBinary(cps: number[]): string | undefined {
  if (cps.length < 16 || !cps.every((c) => ZW_SET.has(c))) return undefined;
  const counts = new Map<number, number>();
  for (const c of cps) counts.set(c, (counts.get(c) ?? 0) + 1);
  const symbols = [...counts.entries()].sort((a, b) => b[1] - a[1]).map((e) => e[0]);
  if (symbols.length < 2 || symbols.length > 3) return undefined;
  const separator = symbols.length === 3 ? symbols[2] : undefined;
  const [a, b] = [symbols[0]!, symbols[1]!];
  let best: string | undefined;
  let bestRatio = 0;
  for (const [zero, one] of [
    [a, b],
    [b, a],
  ] as const) {
    const bytes: number[] = [];
    const groups: number[][] = [];
    if (separator !== undefined) {
      let cur: number[] = [];
      for (const c of cps) {
        if (c === separator) {
          if (cur.length) groups.push(cur);
          cur = [];
        } else cur.push(c);
      }
      if (cur.length) groups.push(cur);
    } else {
      for (let i = 0; i + 8 <= cps.length; i += 8) groups.push(cps.slice(i, i + 8));
    }
    for (const g of groups) {
      let v = 0;
      for (const c of g) v = (v << 1) | (c === one ? 1 : c === zero ? 0 : 0);
      bytes.push(v & 0xff);
    }
    const { text } = bytesToText(bytes);
    if (text) {
      const ratio = printableRatio(text);
      if (ratio > bestRatio && /[a-z]{2}/i.test(text)) {
        best = text;
        bestRatio = ratio;
      }
    }
  }
  return best;
}

/** Group flagged characters into contiguous runs and decode each run's payload. */
export function scanHidden(text: string): HiddenRun[] {
  const chars = findHiddenChars(text);
  const runs: HiddenRun[] = [];
  let i = 0;
  while (i < chars.length) {
    const first = chars[i]!;
    const group: HiddenChar[] = [first];
    let end = first.index + cpLength(first.cp);
    let j = i + 1;
    while (j < chars.length && chars[j]!.index === end) {
      group.push(chars[j]!);
      end += cpLength(chars[j]!.cp);
      j++;
    }
    runs.push(buildRun(first.index, end, group));
    i = j;
  }
  return runs;
}

function buildRun(start: number, end: number, group: HiddenChar[]): HiddenRun {
  const codepoints = group.map((g) => g.cp);
  const count = (k: HiddenChar['kind']) => group.filter((g) => g.kind === k).length;
  const run: HiddenRun = { start, end, kind: 'ignorable', codepoints };
  if (count('tag') > 0) {
    run.kind = 'tag';
    const decoded = decodeTags(codepoints);
    if (decoded) run.decoded = decoded;
    return run;
  }
  const vs = count('variation-selector');
  if (vs >= 2) {
    run.kind = 'variation-selector';
    const { text, hex } = bytesToText(decodeVariationSelectors(codepoints));
    if (text) run.decoded = text;
    run.bytesHex = hex;
    return run;
  }
  const zwBinary = decodeZeroWidthBinary(codepoints);
  if (zwBinary !== undefined) {
    run.kind = 'zero-width-binary';
    run.decoded = zwBinary;
    return run;
  }
  if (count('bidi') > 0) run.kind = 'bidi';
  else if (count('control') > 0) run.kind = 'control';
  else if (count('zero-width') > 0) run.kind = 'zero-width';
  else if (count('bidi-mark') > 0) run.kind = 'bidi-mark';
  else if (vs > 0) run.kind = 'variation-selector';
  else run.kind = 'ignorable';
  return run;
}

/** Remove every default-ignorable and tag character, including allow-listed ones. Used for normalization. */
export function isInvisibleCodepoint(cp: number): boolean {
  return classifyCodepoint(cp) !== null;
}

function runLabel(run: HiddenRun): string {
  if (run.decoded !== undefined && (run.kind === 'tag' || run.kind === 'variation-selector' || run.kind === 'zero-width-binary')) {
    return run.decoded;
  }
  if (run.kind === 'variation-selector' && run.bytesHex) return `bytes: ${run.bytesHex}`;
  return run.codepoints.map((cp) => codepointLabel(cp).split(' U+')[0]).join(' ');
}

export interface RevealView {
  visible: string;
  agentView: string;
  hidden: Span[];
}

/**
 * visible: text with flagged hidden runs removed (what a person sees).
 * agentView: text with each hidden run replaced by ⟦decoded payload⟧ or ⟦character names⟧.
 */
export function renderReveal(file: string, text: string, runs: HiddenRun[] = scanHidden(text)): RevealView {
  let visible = '';
  let agentView = '';
  let pos = 0;
  for (const run of runs) {
    const before = text.slice(pos, run.start);
    visible += before;
    agentView += before + '⟦' + runLabel(run) + '⟧';
    pos = run.end;
  }
  visible += text.slice(pos);
  agentView += text.slice(pos);
  return { visible, agentView, hidden: runs.map((r) => ({ file, start: r.start, end: r.end })) };
}

/** Short printable description of a run for evidence strings. */
export function describeRun(run: HiddenRun): string {
  const n = run.codepoints.length;
  const names = [...new Set(run.codepoints.map((cp) => codepointLabel(cp)))].slice(0, 4).join(', ');
  return `${n} hidden code point${n === 1 ? '' : 's'} (${names}${run.codepoints.length > 4 ? ', ...' : ''})`;
}
