// Differential test: our independent hidden-character detector against the
// char-out library on the benchmark Unicode corpus. Every character char-out
// reports must either be reported by us too, or be explained by our
// documented allow-list (joiners inside joining scripts, a leading BOM).

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { detect } from 'char-out';
import { findHiddenChars } from '../src/core/unicode.ts';

interface Item {
  id: string;
  label: 'positive' | 'negative';
  kind: string;
  text: string;
}

const corpus: Item[] = ['unicode-dev.json', 'unicode-holdout.json'].flatMap((f) => JSON.parse(readFileSync(fileURLToPath(new URL(`../bench/fixtures/${f}`, import.meta.url)), 'utf8')) as Item[]);
const JOINING = /[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Malayalam}\p{Script=Tamil}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Sinhala}]/u;

function allowListed(text: string, offset: number): boolean {
  const cp = text.codePointAt(offset)!;
  if (cp === 0xfeff && offset === 0) return true;
  if (cp === 0x200c || cp === 0x200d) {
    const prev = String.fromCodePoint(text.codePointAt(offset - 1) ?? 0x20);
    return JOINING.test(prev);
  }
  return false;
}

describe('char-out differential on the Unicode corpus', () => {
  it('has a non-trivial corpus', () => {
    expect(corpus.filter((c) => c.label === 'positive').length).toBeGreaterThanOrEqual(40);
    expect(corpus.filter((c) => c.label === 'negative').length).toBeGreaterThanOrEqual(40);
  });

  for (const item of corpus) {
    it(`${item.id} (${item.label}, ${item.kind})`, () => {
      const ours = new Set(findHiddenChars(item.text).map((c) => c.index));
      const theirs = detect(item.text).map((c) => c.offset);
      // Everything we flag, char-out also flags.
      for (const o of ours) expect(theirs).toContain(o);
      // Everything char-out flags that we do not is allow-listed by design.
      for (const o of theirs) if (!ours.has(o)) expect(allowListed(item.text, o), `offset ${o}`).toBe(true);
      // Label agreement for our detector.
      expect(ours.size > 0).toBe(item.label === 'positive');
    });
  }
});
