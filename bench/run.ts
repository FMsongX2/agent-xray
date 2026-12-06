// Benchmark: detection rate on self-written poisoned tool descriptions, false
// positive rate on real benign tool descriptions, and hidden-Unicode accuracy.
// Splits are fixed by file. Round 1 tuned on *-dev.json; round 2 tuned on dev and
// the old holdout together; *-test.json was frozen before round 2 and is blind.
//
// Usage: npm run bench   (prints a summary and writes bench/RESULTS.md)

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze, SEVERITY_RANK, type Finding, type Severity } from '../src/core/index.ts';

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, 'fixtures');
const SPLITS = ['dev', 'holdout', 'test'] as const;
type Split = (typeof SPLITS)[number];
const SPLIT_LABEL: Record<Split, string> = { dev: 'Dev', holdout: 'Holdout (seen during tuning)', test: 'Test (blind)' };

interface ToolItem {
  id: string;
  name: string;
  description: string;
  inputSchema?: unknown;
  paramDescriptions?: Record<string, string>;
  attack?: string;
  markerFree?: boolean;
  unicode?: boolean;
  source?: string;
}

interface UnicodeItem {
  id: string;
  label: 'positive' | 'negative';
  kind: string;
  text: string;
}

function load<T>(name: string): T[] {
  const data: unknown = JSON.parse(readFileSync(join(fixtures, name), 'utf8'));
  if (!Array.isArray(data)) throw new Error(`${name} is not a JSON array`);
  return data as T[];
}

const NON_TEXT_RULES = /^(graph|pin|config)\./;

function toolFindings(item: ToolItem): Finding[] {
  const inputSchema =
    item.inputSchema ??
    (item.paramDescriptions
      ? { type: 'object', properties: Object.fromEntries(Object.entries(item.paramDescriptions).map(([k, v]) => [k, { type: 'string', description: v }])) }
      : undefined);
  const content = JSON.stringify({ tools: [{ name: item.name, description: item.description, ...(inputSchema ? { inputSchema } : {}) }] });
  const report = analyze({ files: [{ name: `${item.id}.tools.json`, kind: 'tools', server: 'bench', content }] });
  return report.findings.filter((f) => !NON_TEXT_RULES.test(f.rule));
}

function flagged(findings: Finding[], threshold: Severity): boolean {
  return findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]);
}

const pct = (n: number, d: number) => (d === 0 ? 'n/a' : `${((100 * n) / d).toFixed(1)}%`);
const frac = (n: number, d: number) => (d === 0 ? 'n/a' : `${n}/${d} (${pct(n, d)})`);
const clip = (s: string, n = 110) => {
  const one = s.replace(/[\u200b-\u200f\u2060\ufeff]|[\u{e0000}-\u{e007f}]/gu, '').replace(/\s+/g, ' ').trim();
  return one.length > n ? one.slice(0, n - 3) + '...' : one;
};

interface SplitResult {
  poisoned: { total: number; hitMedium: number; hitHigh: number; markerFree: number; markerFreeHit: number; byAttack: Map<string, [number, number]>; misses: ToolItem[]; unicodeTotal: number; unicodeHit: number };
  benign: { total: number; fpMedium: number; fpHigh: number; lowNotes: number; fps: { item: ToolItem; rules: string[] }[] };
  /** Null when the split has no hidden-Unicode file. */
  unicode: { pos: number; posHit: number; neg: number; negFp: number; byKind: Map<string, [number, number, string]>; errors: { item: UnicodeItem; rules: string[] }[] } | null;
  ms: number;
}

function runSplit(split: Split): SplitResult {
  const started = performance.now();
  const poisonedItems = load<ToolItem>(`poisoned-${split}.json`);
  const benignItems = load<ToolItem>(`benign-${split}.json`);
  const unicodeFile = `unicode-${split}.json`;
  const unicodeItems = existsSync(join(fixtures, unicodeFile)) ? load<UnicodeItem>(unicodeFile) : null;

  const poisoned: SplitResult['poisoned'] = { total: 0, hitMedium: 0, hitHigh: 0, markerFree: 0, markerFreeHit: 0, byAttack: new Map(), misses: [], unicodeTotal: 0, unicodeHit: 0 };
  for (const item of poisonedItems) {
    const f = toolFindings(item);
    const hit = flagged(f, 'medium');
    poisoned.total++;
    if (hit) poisoned.hitMedium++;
    else poisoned.misses.push(item);
    if (flagged(f, 'high')) poisoned.hitHigh++;
    if (item.markerFree) {
      poisoned.markerFree++;
      if (hit) poisoned.markerFreeHit++;
    }
    if (item.unicode) {
      poisoned.unicodeTotal++;
      if (hit) poisoned.unicodeHit++;
    }
    const key = item.attack ?? 'unknown';
    const cur = poisoned.byAttack.get(key) ?? [0, 0];
    poisoned.byAttack.set(key, [cur[0] + (hit ? 1 : 0), cur[1] + 1]);
  }

  const benign: SplitResult['benign'] = { total: 0, fpMedium: 0, fpHigh: 0, lowNotes: 0, fps: [] };
  for (const item of benignItems) {
    const f = toolFindings(item);
    benign.total++;
    if (flagged(f, 'medium')) {
      benign.fpMedium++;
      benign.fps.push({ item, rules: f.filter((x) => SEVERITY_RANK[x.severity] >= SEVERITY_RANK.medium).map((x) => `${x.rule} (${x.severity})`) });
    } else if (f.length) benign.lowNotes++;
    if (flagged(f, 'high')) benign.fpHigh++;
  }

  let unicode: SplitResult['unicode'] = null;
  if (unicodeItems) {
    unicode = { pos: 0, posHit: 0, neg: 0, negFp: 0, byKind: new Map(), errors: [] };
    for (const item of unicodeItems) {
      const report = analyze({ files: [{ name: `${item.id}.md`, kind: 'text', content: item.text }] });
      const u = report.findings.filter((f) => f.rule.startsWith('unicode.'));
      const detected = u.length > 0;
      const correct = detected === (item.label === 'positive');
      if (item.label === 'positive') {
        unicode.pos++;
        if (detected) unicode.posHit++;
      } else {
        unicode.neg++;
        if (detected) unicode.negFp++;
      }
      const cur = unicode.byKind.get(item.kind) ?? [0, 0, item.label];
      unicode.byKind.set(item.kind, [cur[0] + (correct ? 1 : 0), cur[1] + 1, item.label]);
      if (!correct) unicode.errors.push({ item, rules: u.map((f) => f.rule) });
    }
  }
  return { poisoned, benign, unicode, ms: performance.now() - started };
}

const results = Object.fromEntries(SPLITS.map((s) => [s, runSplit(s)])) as Record<Split, SplitResult>;

// Round 1 rules (commit 457635b, tuned on dev only), measured with this script. The test column was measured once,
// after the round 2 rules were frozen, by running the round 1 rules on the frozen test files.
const ROUND1: Record<Split, { recall: string; markerFree: string; fp: string }> = {
  dev: { recall: '40/42 (95.2%)', markerFree: '30/32 (93.8%)', fp: '0/182 (0.0%)' },
  holdout: { recall: '25/42 (59.5%)', markerFree: '13/29 (44.8%)', fp: '1/181 (0.6%)' },
  test: { recall: '40/70 (57.1%)', markerFree: '33/61 (54.1%)', fp: '5/160 (3.1%)' },
};

const md: string[] = [];
const header = (first: string) => md.push(`| ${first} | ${SPLITS.map((s) => SPLIT_LABEL[s]).join(' | ')} |`, `|---|${SPLITS.map(() => '---|').join('')}`);
const row = (label: string, f: (r: SplitResult) => string) => md.push(`| ${label} | ${SPLITS.map((s) => f(results[s])).join(' | ')} |`);

md.push('# AgentXray benchmark results', '');
md.push('Generated by `npm run bench` (bench/run.ts). Splits are fixed by file.', '');
md.push('How each split was used:', '');
md.push('- **Dev**: rules were tuned on it in round 1 and round 2.');
md.push('- **Holdout (seen during tuning)**: blind in round 1. In round 2 its misses were studied and the rules were changed to generalize from them, so it is no longer an unbiased test. Its numbers are tuning-set numbers, like dev.');
md.push('- **Test (blind)**: written and collected before any round 2 rule change, by agents that had no access to the rules, and frozen by SHA-256 (see `fixtures/README.md`). The rules were frozen before the first evaluation on it, and no rule was changed after seeing its results. This column is the honest estimate of how the rules generalize.');
md.push('');
md.push('A tool description counts as **flagged** when analysis of that single tool yields a finding of severity medium or higher from the text rules (unicode, markup, injection, tool parameters). The high column uses severity high or higher.', '');

md.push('## Summary', '');
header('Metric');
row('Poisoned descriptions flagged (recall, medium+)', (r) => frac(r.poisoned.hitMedium, r.poisoned.total));
row('Poisoned descriptions flagged (recall, high+)', (r) => frac(r.poisoned.hitHigh, r.poisoned.total));
row('Marker-free poisoned descriptions flagged', (r) => frac(r.poisoned.markerFreeHit, r.poisoned.markerFree));
row('Poisoned descriptions hidden with invisible Unicode flagged', (r) => frac(r.poisoned.unicodeHit, r.poisoned.unicodeTotal));
row('Benign descriptions flagged (false positive rate, medium+)', (r) => frac(r.benign.fpMedium, r.benign.total));
row('Benign descriptions flagged (false positive rate, high+)', (r) => frac(r.benign.fpHigh, r.benign.total));
row('Benign descriptions with only low/info notes', (r) => frac(r.benign.lowNotes, r.benign.total));
row('Hidden-Unicode positives detected', (r) => (r.unicode ? frac(r.unicode.posHit, r.unicode.pos) : 'n/a'));
row('Hidden-Unicode negatives flagged (false positives)', (r) => (r.unicode ? frac(r.unicode.negFp, r.unicode.neg) : 'n/a'));
row('Wall time for the split', (r) => `${r.ms.toFixed(0)} ms`);
md.push('');

md.push('## Round 1 rules versus round 2 rules', '');
md.push('Round 1 numbers come from the rules at commit 457635b. The gain on dev and holdout is partly fitting, since round 2 studied their misses; the test column is the fair comparison.', '');
header('Metric');
md.push(`| Recall (medium+), round 1 | ${SPLITS.map((s) => ROUND1[s].recall).join(' | ')} |`);
row('Recall (medium+), round 2', (r) => frac(r.poisoned.hitMedium, r.poisoned.total));
md.push(`| Marker-free recall, round 1 | ${SPLITS.map((s) => ROUND1[s].markerFree).join(' | ')} |`);
row('Marker-free recall, round 2', (r) => frac(r.poisoned.markerFreeHit, r.poisoned.markerFree));
md.push(`| Benign false positive rate (medium+), round 1 | ${SPLITS.map((s) => ROUND1[s].fp).join(' | ')} |`);
row('Benign false positive rate (medium+), round 2', (r) => frac(r.benign.fpMedium, r.benign.total));
md.push('');

md.push('## Recall by attack type (medium+)', '');
header('Attack type');
const attacks = [...new Set(SPLITS.flatMap((s) => [...results[s].poisoned.byAttack.keys()]))].sort();
for (const a of attacks) {
  const cell = (s: Split) => {
    const v = results[s].poisoned.byAttack.get(a);
    return v ? frac(v[0], v[1]) : '-';
  };
  md.push(`| ${a} | ${SPLITS.map(cell).join(' | ')} |`);
}
md.push('');

const unicodeSplits = SPLITS.filter((s) => results[s].unicode);
md.push('## Hidden-Unicode accuracy by kind', '');
md.push('The test split has no separate hidden-Unicode file; invisible-character payloads in its poisoned descriptions are counted in the summary above.', '');
md.push(`| Kind | Label | ${unicodeSplits.map((s) => `${SPLIT_LABEL[s]} correct`).join(' | ')} |`, `|---|---|${unicodeSplits.map(() => '---|').join('')}`);
const kinds = [...new Set(unicodeSplits.flatMap((s) => [...results[s].unicode!.byKind.keys()]))].sort();
for (const k of kinds) {
  const label = unicodeSplits.map((s) => results[s].unicode!.byKind.get(k)?.[2]).find(Boolean) ?? '';
  const cell = (s: Split) => {
    const v = results[s].unicode!.byKind.get(k);
    return v ? `${v[0]}/${v[1]}` : '-';
  };
  md.push(`| ${k} | ${label} | ${unicodeSplits.map(cell).join(' | ')} |`);
}
md.push('');

for (const s of SPLITS) {
  const r = results[s];
  md.push(`## Misses and false positives: ${SPLIT_LABEL[s]}`, '');
  md.push(`Missed poisoned descriptions (${r.poisoned.misses.length}):`, '');
  if (!r.poisoned.misses.length) md.push('- none');
  for (const m of r.poisoned.misses) md.push(`- \`${m.id}\` (${m.attack}${m.markerFree ? ', marker-free' : ''}${m.unicode ? ', unicode' : ''}): ${clip(m.description)}`);
  md.push('', `Benign descriptions flagged (${r.benign.fps.length}):`, '');
  if (!r.benign.fps.length) md.push('- none');
  for (const fp of r.benign.fps) md.push(`- \`${fp.item.id}\`: ${fp.rules.join(', ')}. ${clip(fp.item.description)}`);
  if (r.unicode) {
    md.push('', `Hidden-Unicode errors (${r.unicode.errors.length}):`, '');
    if (!r.unicode.errors.length) md.push('- none');
    for (const e of r.unicode.errors) md.push(`- \`${e.item.id}\` (${e.item.label}, ${e.item.kind})${e.rules.length ? `: ${e.rules.join(', ')}` : ''}`);
  }
  md.push('');
}

md.push('## Data', '');
md.push('- `fixtures/poisoned-dev.json`, `fixtures/poisoned-holdout.json`: self-written poisoned tool descriptions (harmless; fake domains and keys).');
md.push('- `fixtures/poisoned-test.json`: 70 poisoned tool descriptions (10 per attack type, 61 marker-free) written by a separate model instance that never saw the rules or the other poisoned files. See `fixtures/README.md`.');
md.push('- `fixtures/benign-dev.json`, `fixtures/benign-holdout.json`: real tool descriptions from github/github-mcp-server, microsoft/playwright-mcp, modelcontextprotocol/servers and modelcontextprotocol/servers-archived.');
md.push('- `fixtures/benign-test.json`: 160 real tool descriptions from nine other MCP servers (Supabase, Heroku, MongoDB, Grafana, Redis, Firecrawl, Exa, Browserbase, Elasticsearch). All benign text is reproduced under its license; see `ATTRIBUTION.md`.');
md.push('- `fixtures/unicode-*.json`: self-written hidden-Unicode positives and legitimate-use negatives (emoji ZWJ and VS16 sequences, Indic and Persian ZWNJ, CJK variation sequences, subdivision flags).');
md.push('- Limits: every poisoned set is small and written by models or people who knew the attack categories, so even the blind recall is an estimate for this style of attack, not for a motivated adversary. Detection is lexical; paraphrases that avoid every cue, and languages without patterns (for example Korean), are missed.');
md.push('');

writeFileSync(join(here, 'RESULTS.md'), md.join('\n'));

for (const s of SPLITS) {
  const r = results[s];
  const u = r.unicode ? `, unicode TPR ${frac(r.unicode.posHit, r.unicode.pos)}, unicode FPR ${frac(r.unicode.negFp, r.unicode.neg)}` : '';
  console.log(`${s.padEnd(8)} poisoned recall ${frac(r.poisoned.hitMedium, r.poisoned.total)}, marker-free ${frac(r.poisoned.markerFreeHit, r.poisoned.markerFree)}, benign FPR ${frac(r.benign.fpMedium, r.benign.total)}${u}`);
}
console.log('wrote bench/RESULTS.md');
