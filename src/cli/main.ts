// agent-xray command-line interface: scan, pin, reveal.

import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  analyze,
  loadBundleFromFiles,
  collectPinnableTools,
  createLockfile,
  serializeLockfile,
  parseLockfile,
  diffLockfile,
  renderReveal,
  scanHidden,
  toSarif,
  LOCKFILE_NAME,
  SEVERITY_RANK,
  type Severity,
} from '../core/index.ts';
import { collectFiles, decodeText, type CollectResult } from './files.ts';
import { colorEnabled, formatReport, formatReveal, makeColors, printable } from './format.ts';
import pkg from '../../package.json' with { type: 'json' };

const VERSION: string = pkg.version;

const HELP = `agent-xray ${VERSION}
Show what an AI coding agent sees: hidden instructions, poisoned MCP tools,
risky MCP configs and lethal-trifecta attack paths. Nothing is executed or sent.

Usage:
  agent-xray scan [paths...] [options]
      --format text|json|sarif   output format (default: text)
      --out <file>               write output to a file instead of stdout
      --fail-on <severity>       exit 1 if a finding is at or above: critical|high|medium|low|none (default: none);
                                 exit 2 if a named path is missing or a file cannot be read
      --disable <id>             treat a tool ('server/tool') or server ('server:<name>') as switched off; repeatable
  agent-xray pin [paths...] [--lock <file>] [--check]
      write tool-definition hashes to ${LOCKFILE_NAME}, or with --check compare and exit 1 on changes
  agent-xray reveal <file>
      print the file as the agent reads it, with hidden text decoded in ⟦ ⟧

Options:
  -h, --help       show this help
  -v, --version    show the version
`;

class UsageError extends Error {}

export interface CliIO {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
  env: NodeJS.ProcessEnv;
  isTTY: boolean | undefined;
}

export function run(argv: string[], io: CliIO): number {
  const [command, ...rest] = argv;
  try {
    switch (command) {
      case 'scan':
        return scan(rest, io);
      case 'pin':
        return pin(rest, io);
      case 'reveal':
        return reveal(rest, io);
      case '-v':
      case '--version':
        io.stdout(VERSION + '\n');
        return 0;
      case undefined:
      case '-h':
      case '--help':
      case 'help':
        io.stdout(HELP);
        return command === undefined ? 2 : 0;
      default:
        throw new UsageError(`unknown command "${command}"`);
    }
  } catch (e) {
    if (e instanceof UsageError || (e instanceof TypeError && 'code' in e && String(e.code).startsWith('ERR_PARSE_ARGS'))) {
      io.stderr(`agent-xray: ${printable(e.message)}\nRun "agent-xray --help" for usage.\n`);
      return 2;
    }
    throw e;
  }
}

const FAIL_LEVELS = ['critical', 'high', 'medium', 'low', 'none'];

function scan(args: string[], io: CliIO): number {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      format: { type: 'string', default: 'text' },
      out: { type: 'string' },
      'fail-on': { type: 'string', default: 'none' },
      disable: { type: 'string', multiple: true },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    io.stdout(HELP);
    return 0;
  }
  const format = values.format;
  if (!['text', 'json', 'sarif'].includes(format)) throw new UsageError(`--format must be text, json or sarif, got "${format}"`);
  const failOn = values['fail-on'];
  if (!FAIL_LEVELS.includes(failOn)) throw new UsageError(`--fail-on must be one of ${FAIL_LEVELS.join(', ')}, got "${failOn}"`);

  const collected = collectFiles(positionals.length ? positionals : ['.'], io.cwd);
  if (reportMissing(collected, io)) return 2;
  const { files } = collected;
  const bundle = loadBundleFromFiles(files, { disabled: values.disable ?? [], unread: collected.unread });
  const report = analyze(bundle);
  const sources = Object.fromEntries(files.map((f) => [f.path, f.content]));

  let output: string;
  if (format === 'json') output = JSON.stringify({ version: VERSION, files: bundle.files.map((f) => ({ name: f.name, kind: f.kind, ...(f.server ? { server: f.server } : {}) })), report }, null, 2) + '\n';
  else if (format === 'sarif') output = JSON.stringify(toSarif(report, { toolVersion: VERSION, sources }), null, 2) + '\n';
  else {
    const colors = makeColors(values.out ? false : colorEnabled(io.env, io.isTTY));
    output = formatReport(report, { colors, sources, version: VERSION, fileCount: files.length, notes: collected.notes });
  }
  if (values.out) {
    try {
      writeFileSync(resolve(io.cwd, values.out), output);
    } catch (e) {
      io.stderr(`agent-xray: cannot write ${printable(values.out)}: ${e instanceof Error ? printable(e.message) : 'write failed'}\n`);
      return 2;
    }
    io.stderr(`agent-xray: wrote ${format} report to ${printable(values.out)}\n`);
  } else io.stdout(output);

  // A scan that could not read its input must not pass: exit 2 is distinct from 1 (findings).
  if (reportIoErrors(collected, io)) return 2;
  if (failOn === 'none') return 0;
  const threshold = SEVERITY_RANK[failOn as Severity];
  return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
}

/** Explicitly named paths that do not exist; returns true when there were any. */
function reportMissing(collected: CollectResult, io: CliIO): boolean {
  for (const m of collected.missing) io.stderr(`agent-xray: no such file or directory: ${printable(m)}\n`);
  return collected.missing.length > 0;
}

function reportIoErrors(collected: CollectResult, io: CliIO): boolean {
  for (const e of collected.ioErrors) io.stderr(`agent-xray: cannot read ${printable(e.path)}: ${printable(e.reason)}\n`);
  return collected.ioErrors.length > 0;
}

function pin(args: string[], io: CliIO): number {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      lock: { type: 'string', default: LOCKFILE_NAME },
      check: { type: 'boolean', default: false },
    },
  });
  const lockPath = resolve(io.cwd, values.lock);
  const collected = collectFiles(positionals.length ? positionals : ['.'], io.cwd);
  // A lockfile written from a partial read would pin an incomplete tool set.
  if (reportMissing(collected, io) || reportIoErrors(collected, io)) return 2;
  const tools = collectPinnableTools(loadBundleFromFiles(collected.files));
  const current = createLockfile(tools);
  if (!values.check) {
    try {
      writeFileSync(lockPath, serializeLockfile(current));
    } catch (e) {
      io.stderr(`agent-xray: cannot write ${printable(values.lock)}: ${e instanceof Error ? printable(e.message) : 'write failed'}\n`);
      return 2;
    }
    io.stdout(`Pinned ${tools.length} tool definition${tools.length === 1 ? '' : 's'} to ${values.lock}\n`);
    return 0;
  }
  if (!existsSync(lockPath)) throw new UsageError(`lockfile ${values.lock} not found; run "agent-xray pin" first`);
  let lockText: string;
  try {
    lockText = readFileSync(lockPath, 'utf8');
  } catch (e) {
    io.stderr(`agent-xray: cannot read ${printable(values.lock)}: ${e instanceof Error ? printable(e.message) : 'read failed'}\n`);
    return 2;
  }
  const lock = parseLockfile(lockText);
  if (!lock) throw new UsageError(`${values.lock} is not a valid ${LOCKFILE_NAME}`);
  const diff = diffLockfile(lock, current);
  const lines: string[] = [];
  for (const c of diff.changed) lines.push(`changed  ${printable(c.id)}  (${c.fields.map(printable).join(', ')})`);
  for (const id of diff.added) lines.push(`added    ${printable(id)}`);
  for (const id of diff.removed) lines.push(`removed  ${printable(id)}`);
  if (!lines.length) {
    io.stdout(`All ${tools.length} tool definitions match ${values.lock}\n`);
    return 0;
  }
  io.stdout(lines.join('\n') + '\n');
  return 1;
}

function reveal(args: string[], io: CliIO): number {
  const { positionals } = parseArgs({ args, allowPositionals: true, options: {} });
  const file = positionals[0];
  if (!file) throw new UsageError('reveal needs a file');
  const path = resolve(io.cwd, file);
  if (!existsSync(path)) throw new UsageError(`file not found: ${printable(file)}`);
  let text: string;
  try {
    const buf = readFileSync(path);
    text = decodeText(buf) ?? buf.toString('utf8');
  } catch (e) {
    io.stderr(`agent-xray: cannot read ${printable(file)}: ${e instanceof Error ? printable(e.message) : 'read failed'}\n`);
    return 2;
  }
  const runs = scanHidden(text);
  const view = renderReveal(file, text, runs);
  const colors = makeColors(colorEnabled(io.env, io.isTTY));
  io.stdout(formatReveal(view.agentView, colors));
  if (!view.agentView.endsWith('\n')) io.stdout('\n');
  io.stderr(`agent-xray: ${runs.length} hidden run${runs.length === 1 ? '' : 's'} in ${printable(file)}\n`);
  return 0;
}
