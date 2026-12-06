// SARIF 2.1.0 export for code-scanning integrations (GitHub, Azure DevOps, IDEs).

import type { Finding, Report, Severity } from './types.ts';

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

function lineCol(text: string, offset: number): { line: number; column: number } {
  let line = 1;
  let lineStart = 0;
  const end = Math.min(offset, text.length);
  for (let i = 0; i < end; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lineStart = i + 1;
    }
  }
  return { line, column: end - lineStart + 1 };
}

function region(f: Finding, sources: Record<string, string> | undefined) {
  const span = f.span!;
  const r: Record<string, number> = { charOffset: span.start, charLength: Math.max(0, span.end - span.start) };
  const text = sources?.[span.file];
  if (text !== undefined) {
    const s = lineCol(text, span.start);
    const e = lineCol(text, Math.max(span.start, span.end));
    r.startLine = s.line;
    r.startColumn = s.column;
    r.endLine = e.line;
    r.endColumn = e.column;
  } else {
    r.startLine = 1;
  }
  return r;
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

  const results = report.findings.map((f) => {
    const message = [f.message, f.decoded ? `Decoded: ${f.decoded}` : '', f.evidence ? `Evidence: ${f.evidence}` : ''].filter(Boolean).join('\n');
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
                  artifactLocation: { uri: f.span.file.replace(/\\/g, '/') },
                  region: region(f, opts.sources),
                },
              },
            ],
          }
        : {}),
      partialFingerprints: { agentXrayFindingId: f.id },
      properties: {
        severity: f.severity,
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
        },
      },
    ],
  };
}
