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

/** Converts UTF-16 offsets to 1-based line:column with one line-start index per text. */
class LineIndex {
  private readonly cache = new Map<string, number[]>();

  lineCol(text: string | undefined, offset: number): string {
    if (text === undefined) return `@${offset}`;
    let starts = this.cache.get(text);
    if (!starts) {
      starts = [0];
      for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
      this.cache.set(text, starts);
    }
    const at = Math.min(Math.max(offset, 0), text.length);
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid]! <= at) lo = mid;
      else hi = mid - 1;
    }
    return `${lo + 1}:${offset - starts[lo]! + 1}`;
  }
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

// Invisible format characters, plus C1 controls and DEL. With the C0 controls below, these are
// made visible in every string taken from scanned files: that text is attacker-controlled, and a
// raw ESC or carriage return can erase or rewrite earlier lines of the report on a terminal.
const HIDDEN = '\\u007f-\\u009f\\u00ad\\u061c\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff\\u{e0000}-\\u{e007f}\\ufe00-\\ufe0f\\u{e0100}-\\u{e01ef}';
const UNSAFE_LINE = new RegExp(`[\\u0000-\\u0008\\u000a-\\u001f${HIDDEN}]`, 'gu');
const UNSAFE_LINES = new RegExp(`[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f${HIDDEN}]|\\r(?!\\n)`, 'gu');

function codepointTag(ch: string): string {
  return `<U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`;
}

/** Make control and hidden characters visible, for one line of terminal output. */
export function printable(s: string): string {
  return s.replace(UNSAFE_LINE, codepointTag);
}

/** Like printable(), but keeps line breaks (\n and \r\n), for multi-line output such as reveal. */
export function printableLines(s: string): string {
  return s.replace(UNSAFE_LINES, codepointTag);
}

function capLetters(t: ToolNode): string {
  return [t.capabilities.includes('untrusted_content') ? 'U' : '-', t.capabilities.includes('private_data') ? 'P' : '-', t.capabilities.includes('exfiltration') ? 'X' : '-'].join('');
}

export interface FormatOptions {
  colors: Colors;
  sources: Record<string, string>;
  version: string;
  fileCount: number;
  /** Paths left out of the scan that are not findings (for example links outside the folder). */
  notes: { path: string; reason: string }[];
  /** Attack routes to list (default 8). */
  maxRoutes?: number;
}

// Every string that comes from scanned files (titles and messages quote tool and file names) goes
// through printable() before it reaches the terminal.
export function formatReport(report: Report, opts: FormatOptions): string {
  const c = opts.colors;
  const p = printable;
  const lines = new LineIndex();
  const out: string[] = [];
  out.push(`${c.bold('AgentXray')} ${c.dim(opts.version)}  scanned ${opts.fileCount} file${opts.fileCount === 1 ? '' : 's'}`);
  for (const s of opts.notes) out.push(c.dim(`  skipped ${p(s.path)}: ${p(s.reason)}`));
  out.push('');

  const shown = report.findings.filter((f) => f.severity !== 'info');
  if (!shown.length) out.push(c.green('No findings above info level.'), '');
  for (const f of shown) out.push(...formatFinding(f, opts, lines));

  const withCaps = report.tools.filter((t) => t.capabilities.length);
  if (report.tools.length) {
    out.push(c.bold(`Tools (${report.tools.length}, ${withCaps.length} with risky capabilities)`) + c.dim('   U = untrusted content, P = private data, X = exfiltration'));
    for (const t of withCaps) {
      const flag = t.findings.length ? c.red(` ${t.findings.length} finding${t.findings.length === 1 ? '' : 's'}`) : '';
      out.push(`  ${c.magenta(capLetters(t))}  ${p(t.id)}${flag}`);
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
      out.push(`  ${i + 1}. ${badge(r.severity, c)} ${p(r.source)}${c.dim(' -> ')}${c.magenta(p(r.readersLabel))}${c.dim(' -> ')}${p(r.sink)}`);
      if (i === 0) for (const n of r.narrative) out.push(c.dim(`       ${p(n)}`));
    });
    if (routes.length > max) out.push(c.dim(`  ... and ${routes.length - max} more`));
    out.push(c.dim(`  Total: ${plural(total, 'attack path')} across these routes (one per source, private-data tool and sink).`));
    out.push('');
    const cut = c.green(p(report.fix.minimalCut.join(', ')));
    if (report.fix.approximate) {
      out.push(`${c.bold('Suggested fix:')} disable ${cut} to break all ${plural(routes.length, 'route')} (${plural(total, 'path')}). There are too many tools and paths to prove this is the smallest such set.`);
    } else {
      out.push(`${c.bold('Minimal fix:')} disable ${cut} to break all ${plural(routes.length, 'route')} (${plural(total, 'path')}).`);
    }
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

function formatFinding(f: Finding, opts: FormatOptions, index: LineIndex): string[] {
  const c = opts.colors;
  const p = printable;
  const lines: string[] = [];
  const loc = f.span ? `${p(f.span.file)}:${index.lineCol(opts.sources[f.span.file], f.span.start)}` : '';
  lines.push(`${badge(f.severity, c)} ${c.bold(p(f.title))}`);
  lines.push(`   ${c.cyan(loc)}  ${c.dim(f.rule)}${f.server ? c.dim(`  server=${p(f.server)}`) : ''}${f.tool ? c.dim(` tool=${p(f.tool)}`) : ''}`);
  lines.push(`   ${p(stripFindingRefs(f.message))}`);
  if (f.decoded) lines.push(`   ${c.bold('decoded:')} ${c.magenta(p(f.decoded))}`);
  else if (f.evidence) lines.push(`   ${c.bold('evidence:')} ${p(stripFindingRefs(f.evidence))}`);
  lines.push('');
  return lines;
}

/** Agent view with control characters made visible and hidden runs highlighted. */
export function formatReveal(agentView: string, colors: Colors): string {
  return printableLines(agentView).replace(/⟦([^⟧]*)⟧/g, (_, inner: string) => colors.inverse(colors.magenta(`⟦${inner}⟧`)));
}
