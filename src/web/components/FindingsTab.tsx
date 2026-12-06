import { SEVERITIES, type Finding } from '../../core/index.ts';
import type { Analysis } from '../model.ts';
import { FindingCard, SeverityBadge, type FindingAction } from './common.tsx';
import type { GraphFocus } from './GraphTab.tsx';
import type { XrayTarget } from './XrayTab.tsx';

/** Where a finding appears in the attack graph, if anywhere. */
export function graphFocusFor(f: Finding, analysis: Analysis): GraphFocus | null {
  const { baseline, graph } = analysis;
  const inGraph = new Set(graph.nodes.map((n) => n.tool));
  const tool = baseline.tools.find((t) => t.findings.includes(f.id) && inGraph.has(t.id));
  if (tool) return { kind: 'node', id: tool.id };
  const edge = graph.edges.find((e) => e.evidence.includes(f.id));
  if (edge) return { kind: 'edge', id: edge.id };
  if (f.rule === 'graph.trifecta' && baseline.paths[0]) return { kind: 'node', id: baseline.paths[0].steps[0]! };
  if (f.server) {
    const t = baseline.tools.find((x) => x.server === f.server && inGraph.has(x.id));
    if (t) return { kind: 'node', id: t.id };
  }
  return null;
}

export function FindingsTab({ analysis, onShowInGraph, onShowInXray }: { analysis: Analysis; onShowInGraph: (f: GraphFocus) => void; onShowInXray: (t: XrayTarget) => void }) {
  const findings = analysis.current.findings;
  if (!findings.length) {
    return (
      <div class="tab-empty">
        <p>No findings. Nothing hidden, no risky configuration and no complete attack path in this input.</p>
      </div>
    );
  }
  const revealFiles = new Set(analysis.baseline.reveal.filter((r) => r.hidden.length).map((r) => r.file));
  return (
    <div class="findings scroll">
      {SEVERITIES.map((sev) => {
        const group = findings.filter((f) => f.severity === sev);
        if (!group.length) return null;
        return (
          <section key={sev} class="finding-group" aria-label={`${sev} findings`}>
            <h3 class="group-title">
              <SeverityBadge severity={sev} /> <span>{group.length}</span>
            </h3>
            {group.map((f) => {
              const actions: FindingAction[] = [];
              const focus = graphFocusFor(f, analysis);
              if (focus) actions.push({ label: 'Show in graph', onClick: () => onShowInGraph(focus) });
              if (f.span && revealFiles.has(f.span.file) && (f.rule.startsWith('unicode.') || f.decoded)) {
                const span = f.span;
                actions.push({ label: 'Show in X-ray', onClick: () => onShowInXray({ file: span.file, offset: span.start }) });
              }
              return <FindingCard key={f.id} finding={f} sources={analysis.sources} actions={actions} />;
            })}
          </section>
        );
      })}
    </div>
  );
}
