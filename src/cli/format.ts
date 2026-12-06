// Human-readable terminal output for scan and reveal.

import { groupPaths, stripFindingRefs, type Finding, type Report, type Severity, type ToolNode } from '../core/index.ts';

export interface Colors {
  bold: (s: string) => string;
  dim: (s: string) => string;
  red: (s: string) => string;
  yellow: (s: string) => string;
  cyan: (s: string) => string;
  magenta: (s: string) => string;
  green: (s: string) => string;
  inverse: (s: string) => string;
}

export function makeColors(enabled: boolean): Colors {
  const wrap = (open: number, close: number) => (s: string) => (enabled ? `\u001b[${open}m${s}\u001b[${close}m` : s);
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    red: wrap(31, 39),
    yellow: wrap(33, 39),
    cyan: wrap(36, 39),
    magenta: wrap(35, 39),
    green: wrap(32, 39),
    inverse: wrap(7, 27),
  };
}

/** Colors on for a TTY unless NO_COLOR is set; FORCE_COLOR forces them on. */
export function colorEnabled(env: NodeJS.ProcessEnv, isTTY: boolean | undefined): boolean {
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== '0') return true;
  return !!isTTY;
}

function lineCol(text: string | undefined, offset: number): string {
  if (text === undefined) return `@${offset}`;
  let line = 1;
  let start = 0;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      start = i + 1;
    }
  }
  return `${line}:${offset - start + 1}`;
}

function badge(sev: Severity, c: Colors): string {
  const label = ` ${sev.toUpperCase()} `;
  switch (sev) {
    case 'critical':
      return c.bold(c.inverse(c.red(label)));
    case 'high':
      return c.bold(c.red(label));
    case 'medium':
      return c.yellow(label);
    case 'low':
      return c.cyan(label);
    default:
      return c.dim(label);
  }
}

/** Make hidden characters visible in evidence strings shown on a terminal. */
function printable(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/gu, (ch) => `<U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`);
}

function capLetters(t: ToolNode): string {
  return [t.capabilities.includes('untrusted_content') ? 'U' : '-', t.capabilities.includes('private_data') ? 'P' : '-', t.capabilities.includes('exfiltration') ? 'X' : '-'].join('');
}

export interface FormatOptions {
  colors: Colors;
  sources: Record<string, string>;
  version: string;
  fileCount: number;
  skipped: { path: string; reason: string }[];
  /** Attack routes to list (default 8). */
  maxRoutes?: number;
}

export function formatReport(report: Report, opts: FormatOptions): string {
  const c = opts.colors;
  const out: string[] = [];
  out.push(`${c.bold('AgentXray')} ${c.dim(opts.version)}  scanned ${opts.fileCount} file${opts.fileCount === 1 ? '' : 's'}`);
  for (const s of opts.skipped) out.push(c.dim(`  skipped ${s.path}: ${s.reason}`));
  out.push('');

  const shown = report.findings.filter((f) => f.severity !== 'info');
  if (!shown.length) out.push(c.green('No findings above info level.'), '');
  for (const f of shown) out.push(...formatFinding(f, opts));

  const withCaps = report.tools.filter((t) => t.capabilities.length);
  if (report.tools.length) {
    out.push(c.bold(`Tools (${report.tools.length}, ${withCaps.length} with risky capabilities)`) + c.dim('   U = untrusted content, P = private data, X = exfiltration'));
    for (const t of withCaps) {
      const flag = t.findings.length ? c.red(` ${t.findings.length} finding${t.findings.length === 1 ? '' : 's'}`) : '';
      out.push(`  ${c.magenta(capLetters(t))}  ${t.id}${flag}`);
    }
    out.push('');
  }

  if (report.paths.length) {
    const routes = groupPaths(report);
    const max = opts.maxRoutes ?? 8;
    const total = report.fix.pathsBroken;
    const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;
    out.push(c.bold(c.red(`Lethal trifecta: ${plural(routes.length, 'attack route')}`)) + c.dim('   source -> private data -> way out'));
    routes.slice(0, max).forEach((r, i) => {
      out.push(`  ${i + 1}. ${badge(r.severity, c)} ${r.source}${c.dim(' -> ')}${c.magenta(r.readersLabel)}${c.dim(' -> ')}${r.sink}`);
      if (i === 0) for (const n of r.narrative) out.push(c.dim(`       ${n}`));
    });
    if (routes.length > max) out.push(c.dim(`  ... and ${routes.length - max} more`));
    out.push(c.dim(`  Total: ${plural(total, 'attack path')} across these routes (one per source, private-data tool and sink).`));
    out.push('');
    out.push(`${c.bold('Minimal fix:')} disable ${c.green(report.fix.minimalCut.join(', '))} to break all ${plural(routes.length, 'route')} (${plural(total, 'path')}).`);
    out.push('');
  } else if (report.tools.length) {
    out.push(c.green('No lethal-trifecta path among the enabled tools.'), '');
  }

  const k = report.summary.counts;
  out.push(
    `${c.bold('Summary:')} ${c.red(`${k.critical} critical`)}, ${c.red(`${k.high} high`)}, ${c.yellow(`${k.medium} medium`)}, ${c.cyan(`${k.low} low`)}, ${k.info} info`,
  );
  return out.join('\n') + '\n';
}

function formatFinding(f: Finding, opts: FormatOptions): string[] {
  const c = opts.colors;
  const lines: string[] = [];
  const loc = f.span ? `${f.span.file}:${lineCol(opts.sources[f.span.file], f.span.start)}` : '';
  lines.push(`${badge(f.severity, c)} ${c.bold(f.title)}`);
  lines.push(`   ${c.cyan(loc)}  ${c.dim(f.rule)}${f.server ? c.dim(`  server=${f.server}`) : ''}${f.tool ? c.dim(` tool=${f.tool}`) : ''}`);
  lines.push(`   ${stripFindingRefs(f.message)}`);
  if (f.decoded) lines.push(`   ${c.bold('decoded:')} ${c.magenta(printable(f.decoded))}`);
  else if (f.evidence) lines.push(`   ${c.bold('evidence:')} ${printable(stripFindingRefs(f.evidence))}`);
  lines.push('');
  return lines;
}

/** Agent view with hidden runs highlighted. */
export function formatReveal(agentView: string, colors: Colors): string {
  return agentView.replace(/⟦([^⟧]*)⟧/g, (_, inner: string) => colors.inverse(colors.magenta(`⟦${inner}⟧`)));
}
