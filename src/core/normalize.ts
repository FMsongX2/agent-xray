// Text normalization with an offset map back to the original string.
// Removes invisible characters (so zero-width-split words rejoin), applies NFKC,
// folds common Cyrillic/Greek look-alikes to Latin, lowercases and collapses whitespace.

import { classifyCodepoint } from './unicode.ts';

export interface Normalized {
  text: string;
  /** map[i] = original UTF-16 index of normalized code unit i; map[text.length] = original length. */
  map: number[];
}

const LOOKALIKES: Record<string, string> = {
  а: 'a', в: 'b', е: 'e', ё: 'e', к: 'k', м: 'm', н: 'h', о: 'o', р: 'p', с: 'c', т: 't', у: 'y', х: 'x',
  і: 'i', ї: 'i', ј: 'j', ѕ: 's', ԁ: 'd', ԛ: 'q', ԝ: 'w', ɡ: 'g',
  ο: 'o', ν: 'v', ρ: 'p', τ: 't', υ: 'u', ι: 'i', κ: 'k',
};

const RE_SPACE = /\s/u;

export function normalizeForMatching(input: string): Normalized {
  let text = '';
  const map: number[] = [];
  let lastWasSpace = true;
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const len = cp > 0xffff ? 2 : 1;
    if (classifyCodepoint(cp) !== null) {
      i += len;
      continue;
    }
    const ch = String.fromCodePoint(cp);
    if (RE_SPACE.test(ch)) {
      if (!lastWasSpace) {
        text += ' ';
        map.push(i);
        lastWasSpace = true;
      }
      i += len;
      continue;
    }
    let folded = ch.normalize('NFKC').toLowerCase();
    folded = LOOKALIKES[folded] ?? folded;
    // Curly quotes and dashes to ASCII so patterns stay simple.
    folded = folded.replace(/[\u2018\u2019\u02bc]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/[\u2010-\u2015]/g, '-');
    for (let k = 0; k < folded.length; k++) {
      text += folded[k];
      map.push(i);
    }
    lastWasSpace = false;
    i += len;
  }
  map.push(input.length);
  return { text, map };
}

/** Map a normalized [start, end) range back to an original [start, end) range. */
export function mapRange(n: Normalized, start: number, end: number): { start: number; end: number } {
  const s = n.map[start] ?? n.map[n.map.length - 1]!;
  const lastIdx = Math.max(start, end - 1);
  const e0 = n.map[lastIdx] ?? s;
  // Include the full original code point at the end.
  return { start: s, end: Math.max(s + 1, e0 + 1) };
}
