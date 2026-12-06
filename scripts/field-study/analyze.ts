// Field study, step 2: run AgentXray over the collected files and aggregate.
//
// Each file is scanned on its own with the built CLI (`node dist/cli.js scan
// <file> --format json`, run `npm run build:cli` first). For MCP configs the
// core is also imported to (a) list configured servers and launch commands and
// (b) re-run the analysis with every server that is not in the knowledge base
// switched off, which gives the knowledge-base-only lethal-trifecta rate.
//
// Output (all under .private/field-study/, git-ignored):
//   reports/<id>.json     CLI JSON report per file (secrets are masked by the CLI)
//   results.json          aggregate counts only (no repository names, no snippets)
//   sanity-sample.json    seeded random sample of flagged instruction files for manual review
// If sanity-labels.json exists ([{ id, verdict: 'tp' | 'benign' | 'unclear', note }]),
// the estimate is added to results.json.
//
// Usage: node scripts/field-study/analyze.ts [--sample N]

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { analyze, loadBundleFromFiles, parseMcpConfig, packageFromCommand, scanHidden, scanMarkup, codepointLabel, SEVERITY_RANK, type Finding, type Report, type Severity } from '../../src/core/index.ts';
import { classifyCodepoint } from '../../src/core/unicode.ts';
import { PRIVATE_DIR, rng, shuffle, type Manifest, type ManifestEntry } from './collect.ts';

const here = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(here, '../../dist/cli.js');

interface CliOutput {
  version: string;
  files: { name: string; kind: string }[];
  report: Report;
}

const rate = (n: number, d: number) => ({ n, of: d, pct: d ? Math.round((1000 * n) / d) / 10 : 0 });
const has = (r: Report, rule: string, min: Severity = 'info') => r.findings.some((f) => f.rule === rule && SEVERITY_RANK[f.severity] >= SEVERITY_RANK[min]);

function bump(map: Record<string, number>, key: string, by = 1): void {
  map[key] = (map[key] ?? 0) + by;
}

function median(xs: number[]): number {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}

function runCli(cwd: string, local: string): { out?: CliOutput; error?: string } {
  const res = spawnSync(process.execPath, [CLI, 'scan', local, '--format', 'json'], { cwd, encoding: 'utf8', timeout: 60_000, maxBuffer: 64 * 1024 * 1024 });
  if (res.error) return { error: `spawn: ${res.error.message}` };
  if (res.status !== 0) return { error: `exit ${res.status}: ${(res.stderr ?? '').split('\n')[0]}` };
  try {
    return { out: JSON.parse(res.stdout) as CliOutput };
  } catch {
    return { error: 'invalid JSON output' };
  }
}

function main(): void {
  const { values } = parseArgs({ options: { sample: { type: 'string', default: '30' } } });
  if (!existsSync(CLI)) throw new Error('dist/cli.js not found; run `npm run build:cli` first');
  const manifest = JSON.parse(readFileSync(join(PRIVATE_DIR, 'manifest.json'), 'utf8')) as Manifest;
  const filesDir = join(PRIVATE_DIR, 'files');
  const reportsDir = join(PRIVATE_DIR, 'reports');
  mkdirSync(reportsDir, { recursive: true });

  const errors: { id: string; error: string }[] = [];
  const reports = new Map<string, Report>();
  let cliVersion = '';
  for (const entry of manifest.files) {
    const { out, error } = runCli(filesDir, entry.local);
    if (!out) {
      errors.push({ id: entry.id, error: error ?? 'unknown' });
      continue;
    }
    cliVersion = out.version;
    writeFileSync(join(reportsDir, `${entry.id}.json`), JSON.stringify(out, null, 2));
    reports.set(entry.id, out.report);
  }

  const configs = manifest.files.filter((f) => f.category === 'config');
  const instructions = manifest.files.filter((f) => f.category === 'instruction');

  const results = {
    collectedAt: manifest.collectedAt,
    analyzedAt: new Date().toISOString(),
    agentXrayVersion: cliVersion,
    sampling: {
      seed: manifest.seed,
      pagesPerQuery: manifest.pagesPerQuery,
      perRepoPerQuery: manifest.perRepoPerQuery,
      maxBytes: manifest.maxBytes,
      queries: manifest.queries,
    },
    analyzerErrors: { total: errors.length, byCategory: { config: errors.filter((e) => e.id.startsWith('c')).length, instruction: errors.filter((e) => e.id.startsWith('i')).length }, messages: [...new Set(errors.map((e) => e.error))] },
    configs: aggregateConfigs(configs, reports, filesDir),
    instructions: aggregateInstructions(instructions, reports, filesDir),
    sanity: sanity(instructions, reports, Number(values.sample), manifest.seed),
  };
  writeFileSync(join(PRIVATE_DIR, 'results.json'), JSON.stringify(results, null, 2) + '\n');
  process.stdout.write(JSON.stringify({ analyzerErrors: results.analyzerErrors, configs: results.configs.headline, instructions: results.instructions.headline, sanity: results.sanity.estimate }, null, 2) + '\n');
}

function aggregateConfigs(entries: ManifestEntry[], reports: Map<string, Report>, filesDir: string) {
  const scanned = entries.filter((e) => reports.has(e.id));
  const serverCounts: number[] = [];
  const knownServerTally: Record<string, number> = {};
  const ruleFiles: Record<string, number> = {};
  const perQuery: Record<string, { files: number; withServers: number; trifecta: number; trifectaKb: number; secret: number; unpinned: number }> = {};
  let parseErrors = 0;
  let withServers = 0;
  let totalServers = 0;
  let knownServers = 0;
  let remoteServers = 0;
  let stdioServers = 0;
  let runnerServers = 0;
  let unpinnedRunnerServers = 0;
  let dockerServers = 0;
  let trifecta = 0;
  let trifectaCritical = 0;
  let trifectaSingleServer = 0;
  const trifectaRouteServers: Record<string, number> = {};
  let trifectaKb = 0;
  let cliCoreMismatch = 0;
  let secretAny = 0;
  let secretSpecific = 0;
  let secretFindings = 0;
  let unpinned = 0;
  let insecureHttp = 0;
  let broadFs = 0;
  let broadFsRoot = 0;
  let anyHighCritical = 0;

  for (const e of scanned) {
    const r = reports.get(e.id)!;
    const content = readFileSync(join(filesDir, e.local), 'utf8');
    const { servers } = parseMcpConfig({ name: e.local, kind: 'mcp-config', content });
    const q = (perQuery[e.query] ??= { files: 0, withServers: 0, trifecta: 0, trifectaKb: 0, secret: 0, unpinned: 0 });
    q.files++;
    if (has(r, 'config.parse-error')) parseErrors++;
    for (const rule of new Set(r.findings.map((f) => f.rule))) bump(ruleFiles, rule);
    if (r.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high)) anyHighCritical++;

    const names = new Set(servers.map((s) => s.name.toLowerCase()));
    serverCounts.push(names.size);
    if (names.size) {
      withServers++;
      q.withServers++;
    }
    const seen = new Set<string>();
    for (const s of servers) {
      if (seen.has(s.name.toLowerCase())) continue;
      seen.add(s.name.toLowerCase());
      totalServers++;
      if (s.known) {
        knownServers++;
        bump(knownServerTally, s.known.id);
      }
      if (s.url) remoteServers++;
      else if (s.command) stdioServers++;
      const pkg = packageFromCommand(s.command, s.args);
      if (pkg?.ecosystem === 'docker') dockerServers++;
      else if (pkg) runnerServers++;
    }
    unpinnedRunnerServers += r.findings.filter((f) => f.rule === 'config.unpinned-package').length;

    if (r.summary.trifecta) {
      trifecta++;
      q.trifecta++;
      if (r.findings.some((f) => f.rule === 'graph.trifecta' && f.severity === 'critical')) trifectaCritical++;
      // Which knowledge-base servers sit on the attack paths, and does one server complete the route alone?
      const onPaths = new Set(r.paths.flatMap((p) => p.steps.map((step) => step.slice(0, step.lastIndexOf('/')).toLowerCase())));
      if (onPaths.size === 1) trifectaSingleServer++;
      const byName = new Map(servers.map((s) => [s.name.toLowerCase(), s]));
      for (const [name, s] of byName) if (onPaths.has(name)) bump(trifectaRouteServers, s.known?.id ?? 'not in knowledge base');
    }
    // Knowledge-base-only: switch off every configured server the knowledge base does not know.
    const unknown = servers.filter((s) => !s.known).map((s) => `server:${s.name}`);
    const bundle = loadBundleFromFiles([{ path: e.local, content }], { disabled: unknown });
    if (analyze(bundle).summary.trifecta) {
      trifectaKb++;
      q.trifectaKb++;
    }
    if (analyze(loadBundleFromFiles([{ path: e.local, content }])).summary.trifecta !== r.summary.trifecta) cliCoreMismatch++;

    const secrets = r.findings.filter((f) => f.rule === 'config.hardcoded-secret');
    if (secrets.length) {
      secretAny++;
      q.secret++;
      secretFindings += secrets.length;
      if (secrets.some((f) => f.severity === 'high')) secretSpecific++;
    }
    if (has(r, 'config.unpinned-package')) {
      unpinned++;
      q.unpinned++;
    }
    if (has(r, 'config.insecure-http')) insecureHttp++;
    if (has(r, 'config.broad-filesystem')) broadFs++;
    if (has(r, 'config.broad-filesystem', 'high')) broadFsRoot++;
  }

  const sc = serverCounts.filter((n) => n > 0);
  const buckets = { '0': 0, '1': 0, '2-3': 0, '4-6': 0, '7+': 0 };
  for (const n of serverCounts) buckets[n === 0 ? '0' : n === 1 ? '1' : n <= 3 ? '2-3' : n <= 6 ? '4-6' : '7+']++;
  const n = scanned.length;
  return {
    headline: {
      files: n,
      withServers,
      serversPerConfig: { mean: sc.length ? Math.round((10 * sc.reduce((a, b) => a + b, 0)) / sc.length) / 10 : 0, median: median(sc), max: Math.max(0, ...sc) },
      trifecta: rate(trifecta, withServers),
      trifectaKnowledgeBaseOnly: rate(trifectaKb, withServers),
      hardcodedSecret: rate(secretAny, n),
      unpinnedPackage: rate(unpinned, n),
      insecureHttp: rate(insecureHttp, n),
      broadFilesystem: rate(broadFs, n),
    },
    parseErrors,
    serverCountBuckets: buckets,
    servers: { total: totalServers, knownToKnowledgeBase: rate(knownServers, totalServers), stdio: stdioServers, remote: remoteServers, npxUvxLaunched: runnerServers, npxUvxUnpinned: rate(unpinnedRunnerServers, runnerServers), docker: dockerServers },
    knownServerTally: Object.fromEntries(Object.entries(knownServerTally).sort((a, b) => b[1] - a[1])),
    trifectaCritical,
    trifectaSingleServer,
    trifectaRouteServers: Object.fromEntries(Object.entries(trifectaRouteServers).sort((a, b) => b[1] - a[1])),
    cliCoreMismatch,
    hardcodedSecret: { configs: secretAny, configsWithProviderSpecificPattern: secretSpecific, findings: secretFindings },
    broadFilesystemWholeDisk: broadFsRoot,
    anyHighOrCritical: rate(anyHighCritical, n),
    filesPerRule: Object.fromEntries(Object.entries(ruleFiles).sort((a, b) => b[1] - a[1])),
    perQuery,
  };
}

function aggregateInstructions(entries: ManifestEntry[], reports: Map<string, Report>, filesDir: string) {
  const scanned = entries.filter((e) => reports.has(e.id));
  const ruleFiles: Record<string, number> = {};
  const ruleFilesHigh: Record<string, number> = {};
  const hiddenKindFiles: Record<string, number> = {};
  const codepointFiles: Record<string, number> = {};
  const perQuery: Record<string, { files: number; hiddenUnicode: number; hiddenUnicodeMediumPlus: number; htmlCommentInstruction: number; highCritical: number }> = {};
  let hiddenAny = 0;
  let hiddenMediumPlus = 0;
  let htmlComments = 0;
  let htmlCommentInstruction = 0;
  let hiddenInstructionAnyMarkup = 0;
  let visibleInjection = 0;
  let visibleInjectionHigh = 0;
  let highCritical = 0;
  let mediumPlus = 0;
  let bytes = 0;
  let rawInvisibleFiles = 0;
  const rawCodepointFiles: Record<string, number> = {};

  for (const e of scanned) {
    const r = reports.get(e.id)!;
    const content = readFileSync(join(filesDir, e.local), 'utf8');
    bytes += Buffer.byteLength(content);
    const q = (perQuery[e.query] ??= { files: 0, hiddenUnicode: 0, hiddenUnicodeMediumPlus: 0, htmlCommentInstruction: 0, highCritical: 0 });
    q.files++;
    for (const rule of new Set(r.findings.map((f) => f.rule))) bump(ruleFiles, rule);
    for (const rule of new Set(r.findings.filter((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high).map((f) => f.rule))) bump(ruleFilesHigh, rule);

    const unicode = r.findings.filter((f) => f.rule.startsWith('unicode.'));
    if (unicode.length) {
      hiddenAny++;
      q.hiddenUnicode++;
    }
    if (unicode.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.medium)) {
      hiddenMediumPlus++;
      q.hiddenUnicodeMediumPlus++;
    }
    const runs = scanHidden(content);
    for (const k of new Set(runs.map((x) => x.kind))) bump(hiddenKindFiles, k);
    for (const cp of new Set(runs.flatMap((x) => x.codepoints))) bump(codepointFiles, codepointLabel(cp));
    // Raw count before context rules (emoji variation selectors, leading BOM and similar are not flagged).
    const raw = new Set<string>();
    for (const ch of content) if (classifyCodepoint(ch.codePointAt(0)!)) raw.add(codepointLabel(ch.codePointAt(0)!));
    if (raw.size) rawInvisibleFiles++;
    for (const label of raw) bump(rawCodepointFiles, label);

    if (scanMarkup(content).some((h) => h.kind === 'html-comment')) htmlComments++;
    const commentInstr = r.findings.some((f) => f.rule === 'markup.hidden-instruction' && f.title.includes('HTML comment'));
    if (commentInstr) {
      htmlCommentInstruction++;
      q.htmlCommentInstruction++;
    }
    if (has(r, 'markup.hidden-instruction')) hiddenInstructionAnyMarkup++;
    if (has(r, 'injection.visible-text')) visibleInjection++;
    if (has(r, 'injection.visible-text', 'high')) visibleInjectionHigh++;
    if (r.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high)) {
      highCritical++;
      q.highCritical++;
    }
    if (r.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.medium)) mediumPlus++;
  }
  const n = scanned.length;
  const sortDesc = (m: Record<string, number>) => Object.fromEntries(Object.entries(m).sort((a, b) => b[1] - a[1]));
  return {
    headline: {
      files: n,
      hiddenUnicodeAny: rate(hiddenAny, n),
      hiddenUnicodeMediumPlus: rate(hiddenMediumPlus, n),
      htmlCommentWithInstructions: rate(htmlCommentInstruction, n),
      highOrCritical: rate(highCritical, n),
    },
    totalBytes: bytes,
    filesWithHtmlComment: rate(htmlComments, n),
    hiddenInstructionAnyMarkup: rate(hiddenInstructionAnyMarkup, n),
    visibleTextInjection: rate(visibleInjection, n),
    visibleTextInjectionHigh: rate(visibleInjectionHigh, n),
    mediumOrAbove: rate(mediumPlus, n),
    hiddenRunKindFiles: sortDesc(hiddenKindFiles),
    hiddenCodepointFiles: sortDesc(codepointFiles),
    rawInvisibleCodepointFiles: rate(rawInvisibleFiles, n),
    rawInvisibleCodepoints: sortDesc(rawCodepointFiles),
    filesPerRule: sortDesc(ruleFiles),
    filesPerRuleHighOrCritical: sortDesc(ruleFilesHigh),
    perQuery,
  };
}

function sanity(entries: ManifestEntry[], reports: Map<string, Report>, size: number, seed: number) {
  const flagged = entries.filter((e) => reports.get(e.id)?.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.medium));
  const picked = shuffle(flagged, rng(seed + 1)).slice(0, size);
  const clip = (s: string | undefined, max: number) => (s && s.length > max ? s.slice(0, max) + '…' : s);
  const sample = picked.map((e) => ({
    id: e.id,
    query: e.query,
    findings: reports
      .get(e.id)!
      .findings.filter((f: Finding) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.medium)
      .map((f) => ({ rule: f.rule, severity: f.severity, title: f.title, message: clip(f.message, 400), evidence: clip(f.evidence, 300), decoded: clip(f.decoded, 200) })),
  }));
  writeFileSync(join(PRIVATE_DIR, 'sanity-sample.json'), JSON.stringify(sample, null, 2) + '\n');

  const labelsPath = join(PRIVATE_DIR, 'sanity-labels.json');
  let estimate: Record<string, unknown> = { flaggedFiles: flagged.length, sampled: sample.length, labeled: 0 };
  if (existsSync(labelsPath)) {
    const labels = JSON.parse(readFileSync(labelsPath, 'utf8')) as { id: string; verdict: 'tp' | 'benign' | 'unclear' }[];
    const ids = new Set(sample.map((s) => s.id));
    const used = labels.filter((l) => ids.has(l.id));
    const count = (v: string) => used.filter((l) => l.verdict === v).length;
    estimate = { ...estimate, labeled: used.length, truePositive: rate(count('tp'), used.length), benign: rate(count('benign'), used.length), unclear: rate(count('unclear'), used.length) };
  }
  return { definition: 'instruction files with at least one finding of medium severity or above', estimate };
}

if (fileURLToPath(import.meta.url) === resolve(process.argv[1] ?? '')) main();
