// SARIF 2.1.0 export for code-scanning integrations (GitHub, Azure DevOps, IDEs).

import type { Finding, Report, Severity } from './types.ts';
import { sha256Hex } from './pin.ts';
import { stripFindingRefs } from './paths.ts';

export interface SarifOptions {
  toolVersion?: string;
  /** File contents by name, used to convert offsets into line/column regions. */
  sources?: Record<string, string>;
  informationUri?: string;
}

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

/** GitHub code scanning reads properties.security-severity (0-10). */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '3.0',
  info: '1.0',
};

/** Line-start offsets of a text, for binary-search line/column lookups. */
function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}

function lineCol(starts: number[], textLength: number, offset: number): { line: number; column: number } {
  const end = Math.min(offset, textLength);
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= end) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: end - starts[lo]! + 1 };
}

function region(f: Finding, sources: Record<string, string> | undefined, index: Map<string, number[]>) {
  const span = f.span!;
  const r: Record<string, number> = { charOffset: span.start, charLength: Math.max(0, span.end - span.start) };
  const text = sources?.[span.file];
  if (text !== undefined) {
    let starts = index.get(span.file);
    if (!starts) {
      starts = lineStarts(text);
      index.set(span.file, starts);
    }
    const s = lineCol(starts, text.length, span.start);
    const e = lineCol(starts, text.length, Math.max(span.start, span.end));
    r.startLine = s.line;
    r.startColumn = s.column;
    r.endLine = e.line;
    r.endColumn = e.column;
  } else {
    r.startLine = 1;
  }
  return r;
}

/** A relative file path as a URI reference: each segment percent-encoded (spaces, '#', '?', '%'). */
function fileUri(path: string): string {
  return path.replace(/\\/g, '/').split('/').map(encodeURIComponent).join('/');
}

export function toSarif(report: Report, opts: SarifOptions = {}) {
  const ruleIds = [...new Set(report.findings.map((f) => f.rule))].sort();
  const firstByRule = new Map<string, Finding>();
  for (const f of report.findings) if (!firstByRule.has(f.rule)) firstByRule.set(f.rule, f);
  const rules = ruleIds.map((id) => {
    const sample = firstByRule.get(id)!;
    return {
      id,
      name: id.replace(/[^A-Za-z0-9]+(.)/g, (_, c: string) => c.toUpperCase()),
      shortDescription: { text: sample.title },
      defaultConfiguration: { level: LEVEL[sample.severity] },
      properties: { tags: ['security', id.split('.')[0]!] },
    };
  });
  const ruleIndex = new Map(ruleIds.map((id, i) => [id, i]));

  // Fingerprints must survive edits elsewhere in the file, so they use the rule, file, tool and a hash of
  // the evidence (finding references stripped, since those carry offsets), never the character offset.
  // Identical findings in one file are told apart by their order.
  const seen = new Map<string, number>();
  const lineIndex = new Map<string, number[]>();
  const results = report.findings.map((f) => {
    const message = [f.message, f.decoded ? `Decoded: ${f.decoded}` : '', f.evidence ? `Evidence: ${f.evidence}` : ''].filter(Boolean).join('\n');
    const basis = [f.rule, f.span?.file ?? '', f.server ?? '', f.tool ?? '', stripFindingRefs(f.decoded ?? f.evidence ?? f.message)].join('\u0000');
    const hash = sha256Hex(basis).slice(0, 32);
    const n = (seen.get(hash) ?? 0) + 1;
    seen.set(hash, n);
    return {
      ruleId: f.rule,
      ruleIndex: ruleIndex.get(f.rule)!,
      level: LEVEL[f.severity],
      message: { text: message },
      ...(f.span
        ? {
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: fileUri(f.span.file) },
                  region: region(f, opts.sources, lineIndex),
                },
              },
            ],
          }
        : {}),
      partialFingerprints: { 'agentXrayFinding/v1': `${hash}:${n}` },
      properties: {
        severity: f.severity,
        findingId: f.id,
        'security-severity': SECURITY_SEVERITY[f.severity],
        ...(f.server ? { server: f.server } : {}),
        ...(f.tool ? { tool: f.tool } : {}),
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0' as const,
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentXray',
            ...(opts.toolVersion ? { version: opts.toolVersion, semanticVersion: opts.toolVersion } : {}),
            informationUri: opts.informationUri ?? 'https://github.com/FMsongX2/agent-xray',
            rules,
          },
        },
        results,
        properties: {
          trifecta: report.summary.trifecta,
          attackPaths: report.paths.map((p) => ({ id: p.id, steps: p.steps, severity: p.severity })),
          minimalCut: report.fix.minimalCut,
          pathsBroken: report.fix.pathsBroken,
          ...(report.fix.approximate ? { minimalCutApproximate: true } : {}),
        },
      },
    ],
  };
}
