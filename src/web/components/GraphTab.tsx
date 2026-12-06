import { useEffect, useMemo, useRef } from 'preact/hooks';
import cytoscape from 'cytoscape';
import { isToolDisabled, type AttackRoute, type FlowEdge, type ToolNode } from '../../core/index.ts';
import type { Analysis } from '../model.ts';
import { CAP_COLOR, CAP_LABEL, CAPS, instructionFindings, plural, reasonText, shortTool, toolColumn, toolLabel } from '../util.ts';
import { FindingCard, RoleDots } from './common.tsx';

export interface GraphFocus {
  kind: 'node' | 'edge';
  /** Tool id for nodes, '<kind>|<from>|<to>' for edges. */
  id: string;
}

const COL_X = [0, 290, 580];
const ROW_H = 64;
const COLUMN_CAP = CAPS;
const COLUMN_EMPTY_NOTE = [
  'No tool only reads untrusted content here. Tools with an amber dot also do.',
  'No tool here touches private data.',
  'No tool here can send data out.',
];

const BG = '#0b1020';
const PANEL = '#121a2e';
const TEXT = '#e6ecff';
const MUTED = '#8a97b8';
const CYAN = '#3ee6ff';
const RED = '#ff4d6d';

function dotsImage(t: ToolNode): string {
  const caps = CAPS.filter((c) => t.capabilities.includes(c));
  const circles = caps.map((c, i) => `<circle cx="${6 + i * 13}" cy="5" r="4" fill="${CAP_COLOR[c]}"/>`).join('');
  return 'data:image/svg+xml;utf8,' + encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="40" height="10" viewBox="0 0 40 10">${circles}</svg>`);
}

export const edgeId = (e: Pick<FlowEdge, 'kind' | 'from' | 'to'>) => `${e.kind}|${e.from}|${e.to}`;

/** Flow edges of the report plus the edges of every route combination, merged by id. */
function graphEdges(analysis: Analysis): FlowEdge[] {
  const map = new Map<string, FlowEdge>();
  for (const e of analysis.baseline.edges) map.set(edgeId(e), { ...e, evidence: [...e.evidence] });
  for (const r of analysis.baseRoutes) {
    for (const reader of r.readers) {
      for (const [from, to] of [
        [r.source, reader],
        [reader, r.sink],
      ] as const) {
        const id = edgeId({ kind: 'flow', from, to });
        if (!map.has(id)) map.set(id, { from, to, kind: 'flow', evidence: [] });
      }
    }
  }
  return [...map.values()];
}

function routeEdgeIds(route: AttackRoute | undefined): Set<string> {
  const ids = new Set<string>();
  if (!route) return ids;
  for (const reader of route.readers) {
    ids.add(edgeId({ kind: 'flow', from: route.source, to: reader }));
    ids.add(edgeId({ kind: 'flow', from: reader, to: route.sink }));
  }
  return ids;
}

function buildElements(analysis: Analysis): { elements: cytoscape.ElementDefinition[]; edges: FlowEdge[] } {
  const edges = graphEdges(analysis);
  const inEdges = new Set(edges.flatMap((e) => [e.from, e.to]));
  const tools = analysis.baseline.tools.filter((t) => t.capabilities.length || inEdges.has(t.id));
  if (!tools.length) return { elements: [], edges };
  const columns: ToolNode[][] = [[], [], []];
  for (const t of tools) columns[toolColumn(t)]!.push(t);
  for (const c of columns) c.sort((a, b) => a.server.localeCompare(b.server) || a.tool.localeCompare(b.tool));
  const rows = Math.max(1, ...columns.map((c) => c.length));
  const top = 70;
  const height = rows * ROW_H;
  const elements: cytoscape.ElementDefinition[] = [];

  columns.forEach((col, ci) => {
    const x = COL_X[ci]!;
    const cap = COLUMN_CAP[ci]!;
    elements.push({ group: 'nodes', data: { id: `band-${ci}`, h: height + 30 }, position: { x, y: top + height / 2 - ROW_H / 2 + 10 }, classes: 'band' });
    elements.push({ group: 'nodes', data: { id: `head-${ci}`, label: CAP_LABEL[cap] }, position: { x, y: 18 }, classes: `colhead colhead-${ci}` });
    if (!col.length) elements.push({ group: 'nodes', data: { id: `note-${ci}`, label: COLUMN_EMPTY_NOTE[ci] }, position: { x, y: top + height / 2 - ROW_H / 2 }, classes: 'note' });
    const offset = ((rows - col.length) * ROW_H) / 2;
    col.forEach((t, ri) => {
      const poisoned = t.findings.some((id) => {
        const f = analysis.baseline.findings.find((x) => x.id === id);
        return f && (f.severity === 'critical' || f.severity === 'high');
      });
      elements.push({
        group: 'nodes',
        data: { id: t.id, label: toolLabel(t.id), dots: dotsImage(t) },
        position: { x, y: top + offset + ri * ROW_H },
        classes: `tool col-${ci}${poisoned ? ' poisoned' : ''}`,
      });
    });
  });
  for (const e of edges) {
    elements.push({ group: 'edges', data: { id: edgeId(e), source: e.from, target: e.to, label: e.kind === 'shadowing' ? 'hidden instruction' : '' }, classes: e.kind });
  }
  return { elements, edges };
}

const STYLE: cytoscape.StylesheetJson = [
  { selector: 'node', style: { 'z-index-compare': 'manual', 'z-index': 10, 'font-family': 'system-ui, -apple-system, Segoe UI, sans-serif' } },
  { selector: 'node.band', style: { shape: 'round-rectangle', width: 262, height: 'data(h)', 'background-color': '#0f172b', 'border-width': 1, 'border-color': '#1d2742', events: 'no', 'z-index': 0 } },
  { selector: 'node.colhead', style: { 'background-opacity': 0, 'border-width': 0, label: 'data(label)', 'font-size': 17, 'font-weight': 'bold', width: 260, height: 26, events: 'no', 'text-valign': 'center' } },
  { selector: 'node.colhead-0', style: { color: CAP_COLOR.untrusted_content } },
  { selector: 'node.colhead-1', style: { color: CAP_COLOR.private_data } },
  { selector: 'node.colhead-2', style: { color: CAP_COLOR.exfiltration } },
  { selector: 'node.note', style: { 'background-opacity': 0, 'border-width': 0, label: 'data(label)', color: MUTED, 'font-size': 12, 'text-wrap': 'wrap', 'text-max-width': '230px', width: 240, height: 40, events: 'no', 'text-valign': 'center' } },
  {
    selector: 'node.tool',
    style: {
      shape: 'round-rectangle',
      width: 236,
      height: 46,
      'background-color': PANEL,
      'border-width': 2,
      label: 'data(label)',
      color: TEXT,
      'font-size': 15,
      'text-valign': 'center',
      'text-halign': 'center',
      'text-margin-y': 6,
      'text-wrap': 'ellipsis',
      'text-max-width': '222px',
      'background-image': 'data(dots)',
      'background-fit': 'none',
      'background-width': '40px',
      'background-height': '10px',
      'background-position-x': '50%',
      'background-position-y': '6px',
      'background-clip': 'none',
      'transition-property': 'opacity, background-color, border-color, underlay-opacity',
      'transition-duration': 200,
    },
  },
  { selector: 'node.col-0', style: { 'border-color': CAP_COLOR.untrusted_content } },
  { selector: 'node.col-1', style: { 'border-color': CAP_COLOR.private_data } },
  { selector: 'node.col-2', style: { 'border-color': CAP_COLOR.exfiltration } },
  { selector: 'node.poisoned', style: { 'border-color': RED, 'border-width': 3, 'border-style': 'double' } },
  { selector: 'node.on-route', style: { 'underlay-color': RED, 'underlay-opacity': 0.22, 'underlay-padding': 6, 'underlay-shape': 'round-rectangle' } },
  { selector: 'node.dim', style: { opacity: 0.45 } },
  { selector: 'node.off', style: { 'background-color': '#0d1220', 'border-style': 'dashed', 'border-color': '#4a5578', color: '#6b7796', opacity: 0.75, 'underlay-opacity': 0 } },
  { selector: 'node.focused', style: { 'overlay-color': CYAN, 'overlay-opacity': 0.12, 'overlay-padding': 6 } },
  {
    selector: 'edge',
    style: {
      'curve-style': 'bezier',
      'control-point-step-size': 36,
      width: 2,
      'line-color': '#3a4a70',
      'target-arrow-color': '#3a4a70',
      'target-arrow-shape': 'triangle',
      'arrow-scale': 1.1,
      opacity: 0.85,
      'z-index-compare': 'manual',
      'z-index': 5,
      'transition-property': 'opacity, line-color, width',
      'transition-duration': 200,
    },
  },
  { selector: 'edge.dim', style: { opacity: 0.18 } },
  {
    selector: 'edge.route',
    style: { 'line-color': RED, 'target-arrow-color': RED, width: 3.5, 'line-style': 'dashed', 'line-dash-pattern': [10, 6], opacity: 1, 'z-index': 20 },
  },
  {
    selector: 'edge.shadowing',
    style: {
      'line-color': CYAN,
      'target-arrow-color': CYAN,
      'line-style': 'dashed',
      'line-dash-pattern': [6, 5],
      width: 2.5,
      label: 'data(label)',
      color: CYAN,
      'font-size': 12,
      'text-background-color': BG,
      'text-background-opacity': 1,
      'text-background-padding': '3px',
      'text-rotation': 'autorotate',
      opacity: 1,
      'z-index': 15,
    },
  },
  { selector: 'edge.off', style: { opacity: 0.12, 'line-style': 'dotted' } },
  { selector: 'edge.focused', style: { 'overlay-color': CYAN, 'overlay-opacity': 0.18, 'overlay-padding': 5 } },
];

export function GraphTab(props: {
  analysis: Analysis;
  disabled: string[];
  routeKey: string | null;
  onRoute: (key: string | null) => void;
  focus: GraphFocus | null;
  onFocus: (f: GraphFocus | null) => void;
  onToggle: (id: string, off: boolean) => void;
}) {
  const { analysis, disabled, routeKey, focus } = props;
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const handlers = useRef(props);
  handlers.current = props;
  const { elements, edges } = useMemo(() => buildElements(analysis), [analysis.baseline, analysis.baseRoutes]);
  const route = analysis.baseRoutes.find((r) => r.key === routeKey);
  const brokenKeys = new Set(analysis.broken.map((r) => r.key));

  // Create the graph once.
  useEffect(() => {
    const cy = cytoscape({
      container: containerRef.current!,
      style: STYLE,
      layout: { name: 'preset' },
      minZoom: 0.3,
      maxZoom: 2.5,
      boxSelectionEnabled: false,
      autoungrabify: true,
    });
    cy.on('tap', 'node.tool', (e) => handlers.current.onFocus({ kind: 'node', id: e.target.id() }));
    cy.on('tap', 'edge', (e) => handlers.current.onFocus({ kind: 'edge', id: e.target.id() }));
    cy.on('tap', (e) => {
      if (e.target === cy) handlers.current.onFocus(null);
    });
    cyRef.current = cy;
    const ro = new ResizeObserver(() => {
      cy.resize();
      cy.fit(undefined, 24);
    });
    ro.observe(containerRef.current!);
    return () => {
      ro.disconnect();
      cy.destroy();
      cyRef.current = null;
    };
  }, []);

  // Elements follow the baseline analysis.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().remove();
      cy.add(elements);
    });
    cy.fit(undefined, 24);
  }, [elements]);

  // Classes follow disabled tools, the selected route and the focus.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const off = new Set(disabled);
    const onRoute = routeEdgeIds(route);
    const routeNodes = new Set(route ? [route.source, route.sink, ...route.readers] : []);
    cy.batch(() => {
      cy.nodes('.tool').forEach((n) => {
        const t = analysis.baseline.tools.find((x) => x.id === n.id());
        const isOff = !!t && isToolDisabled(t.id, t.server, off);
        n.toggleClass('off', isOff);
        n.data('label', (isOff ? '⊘ ' : '') + toolLabel(n.id()));
        n.toggleClass('on-route', routeNodes.has(n.id()));
        n.toggleClass('dim', !!route && !routeNodes.has(n.id()));
        n.toggleClass('focused', focus?.kind === 'node' && focus.id === n.id());
      });
      cy.edges().forEach((e) => {
        const ends = [e.source().id(), e.target().id()];
        const isOff = ends.some((id) => {
          const t = analysis.baseline.tools.find((x) => x.id === id);
          return !!t && isToolDisabled(t.id, t.server, off);
        });
        const isRoute = onRoute.has(e.id());
        e.toggleClass('route', isRoute);
        e.toggleClass('off', isOff);
        e.toggleClass('dim', !!route && !isRoute && !e.hasClass('shadowing'));
        e.toggleClass('focused', focus?.kind === 'edge' && focus.id === e.id());
        if (!isRoute) e.removeStyle('line-dash-offset');
      });
    });
  }, [elements, disabled, routeKey, focus]);

  // Marching dashes on the selected route.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || !route || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    let offset = 0;
    let frame = requestAnimationFrame(function step() {
      offset = (offset - 0.6) % 160;
      cy.edges('.route').style('line-dash-offset', offset);
      frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [routeKey, elements]);

  const toolCount = elements.filter((e) => e.classes?.toString().includes('tool')).length;

  return (
    <div class="graph-tab">
      <div class="route-bar" role="group" aria-label="Attack routes">
        <span class="muted label">Routes</span>
        {analysis.baseRoutes.length === 0 && <span class="muted small">No complete attack route. Tools are placed by what they can do.</span>}
        {analysis.baseRoutes.map((r, i) => (
          <button
            key={r.key}
            type="button"
            class={`route-chip ${r.key === routeKey ? 'active' : ''} ${brokenKeys.has(r.key) ? 'broken' : ''}`}
            aria-pressed={r.key === routeKey}
            title={`${r.source} → ${r.readersLabel} → ${r.sink}`}
            onClick={() => {
              props.onRoute(r.key === routeKey ? null : r.key);
              props.onFocus(null);
            }}
          >
            <span class="route-n">{i + 1}</span>
            {shortTool(r.source)} →{' '}
            {analysis.baseRoutes.length <= 3 ? `${r.readers.length > 1 ? `${r.privateServer} (${r.readers.length})` : shortTool(r.readers[0]!)} → ` : ''}
            {shortTool(r.sink)}
            {brokenKeys.has(r.key) && <span class="broken-tag">broken</span>}
          </button>
        ))}
      </div>
      <div class="graph-body">
        <div class="graph-canvas-wrap">
          <div class="graph-canvas" ref={containerRef} role="img" aria-label={`Attack graph with ${plural(toolCount, 'tool')} in three columns and ${plural(analysis.baseRoutes.length, 'attack route')}. Use the route buttons and the side panel for details.`} />
          {toolCount === 0 && <p class="graph-empty">No MCP tools in this input. Add an MCP config or a tools/list result to see what the agent can do.</p>}
          <ul class="legend" aria-label="Legend">
            {CAPS.map((c) => (
              <li key={c}>
                <span class="role-dot" style={{ background: CAP_COLOR[c] }} />
                {CAP_LABEL[c]}
              </li>
            ))}
            <li>
              <span class="legend-line legend-route" /> attack route
            </li>
            <li>
              <span class="legend-line legend-shadow" /> hidden instruction
            </li>
            <li>
              <span class="legend-off">⊘</span> disabled
            </li>
          </ul>
        </div>
        <SidePanel analysis={analysis} edges={edges} route={route} focus={focus} disabled={disabled} onToggle={props.onToggle} onFocus={props.onFocus} />
      </div>
    </div>
  );
}

function SidePanel({ analysis, edges, route, focus, disabled, onToggle, onFocus }: { analysis: Analysis; edges: FlowEdge[]; route: AttackRoute | undefined; focus: GraphFocus | null; disabled: string[]; onToggle: (id: string, off: boolean) => void; onFocus: (f: GraphFocus | null) => void }) {
  const { baseline } = analysis;
  const off = new Set(disabled);
  const findingById = new Map(baseline.findings.map((f) => [f.id, f]));

  if (focus?.kind === 'node') {
    const t = baseline.tools.find((x) => x.id === focus.id);
    if (t) {
      const isOff = isToolDisabled(t.id, t.server, off);
      const routes = analysis.baseRoutes.filter((r) => r.source === t.id || r.sink === t.id || r.readers.includes(t.id));
      return (
        <aside class="side-panel" aria-label={`Tool ${t.id}`} aria-live="polite">
          <PanelClose onClose={() => onFocus(null)} />
          <h3 class="side-title mono">{toolLabel(t.id)}</h3>
          <RoleDots caps={t.capabilities} labelled />
          <ul class="reasons">
            {t.reasons.map((r) => {
              const { cap, text, source } = reasonText(r);
              return (
                <li key={r}>
                  {cap && <span class="role-dot" style={{ background: CAP_COLOR[cap] }} aria-hidden="true" />}
                  <span>
                    {text}
                    {source && <span class="muted small"> ({source})</span>}
                  </span>
                </li>
              );
            })}
          </ul>
          <p class="muted small">On {plural(routes.length, 'attack route')}.</p>
          <button type="button" class={`btn ${isOff ? '' : 'btn-danger'}`} disabled={off.has(`server:${t.server}`)} onClick={() => onToggle(t.id, !isOff)}>
            {off.has(`server:${t.server}`) ? `Server ${t.server} is disabled` : isOff ? 'Enable this tool' : 'Disable this tool'}
          </button>
          {t.findings.map((id) => {
            const f = findingById.get(id);
            return f ? <FindingCard key={id} finding={f} sources={analysis.sources} compact /> : null;
          })}
        </aside>
      );
    }
  }

  if (focus?.kind === 'edge') {
    const e = edges.find((x) => edgeId(x) === focus.id);
    if (e) {
      const sentences = edgeSentences(e, analysis);
      const linked = e.evidence.map((id) => findingById.get(id)).filter((f) => !!f && f.severity !== 'info' && f.severity !== 'low');
      return (
        <aside class="side-panel" aria-label="Edge evidence" aria-live="polite">
          <PanelClose onClose={() => onFocus(null)} />
          <h3 class="side-title">
            {e.kind === 'shadowing' ? 'Hidden instruction' : 'Data flow'}: <span class="mono">{shortTool(e.from)}</span> → <span class="mono">{shortTool(e.to)}</span>
          </h3>
          {sentences.map((s) => (
            <p key={s} class="evidence-sentence">
              {s}
            </p>
          ))}
          {linked.length > 0 && <h4 class="side-sub">Evidence</h4>}
          {linked.map((f) => (f ? <FindingCard key={f.id} finding={f} sources={analysis.sources} compact /> : null))}
        </aside>
      );
    }
  }

  if (route) {
    const flow = edges.find((x) => x.kind === 'flow' && x.from === route.source && x.to === route.readers[0]);
    const evidence = instructionFindings(baseline, flow?.evidence ?? []).filter((f) => !f.tool || f.tool === shortTool(route.source));
    const broken = analysis.broken.some((r) => r.key === route.key);
    const steps: [string, string, string][] = [
      ['untrusted_content', toolLabel(route.source), route.narrative[0] ?? ''],
      ['private_data', route.readers.length > 1 ? route.readersLabel : toolLabel(route.readers[0]!), route.narrative[1] ?? ''],
      ['exfiltration', toolLabel(route.sink), route.narrative[2] ?? ''],
    ];
    return (
      <aside class="side-panel" aria-label="Selected route" aria-live="polite">
        <h3 class="side-title">
          Route {analysis.baseRoutes.indexOf(route) + 1} {broken ? <span class="ok-text">broken by your fix</span> : <span class={`sev sev-${route.severity}`}>{route.severity}</span>}
        </h3>
        <ol class="route-steps">
          {steps.map(([cap, label, text]) => (
            <li key={cap}>
              <span class="route-step-head">
                <span class="role-dot" style={{ background: CAP_COLOR[cap as keyof typeof CAP_COLOR] }} aria-hidden="true" />
                <span class="mono">{label}</span>
              </span>
              <span class="route-step-text">{text}</span>
            </li>
          ))}
        </ol>
        {route.pathCount > 1 && <p class="muted small">This route stands for {plural(route.pathCount, 'attack path')}, one per private-data tool.</p>}
        {evidence.length > 0 && <h4 class="side-sub">Why the agent would do this</h4>}
        {evidence.map((f) => (
          <FindingCard key={f.id} finding={f} sources={analysis.sources} compact />
        ))}
      </aside>
    );
  }

  return (
    <aside class="side-panel" aria-label="Graph help">
      <h3 class="side-title">How to read this</h3>
      <p>Each box is a tool the agent can call. An attack route goes left to right: a tool brings in text an attacker wrote, a second tool reads private data, a third sends it somewhere public.</p>
      <p class="muted">Pick a route above, or click a box or an arrow to see the evidence behind it.</p>
    </aside>
  );
}

function PanelClose({ onClose }: { onClose: () => void }) {
  return (
    <button type="button" class="btn btn-icon panel-close" aria-label="Close details" onClick={onClose}>
      ×
    </button>
  );
}

/** Plain sentences explaining why an edge exists. */
function edgeSentences(e: FlowEdge, analysis: Analysis): string[] {
  const { baseline } = analysis;
  if (e.kind === 'shadowing') {
    const f = baseline.findings.find((x) => e.evidence.includes(x.id));
    return [`The description of ${e.from} mentions ${e.to}, so a poisoned server can change how the agent uses another server's tool.`, ...(f ? [f.message] : [])];
  }
  const asFirst = baseline.paths.find((p) => p.steps[0] === e.from && p.steps[1] === e.to);
  if (asFirst) return [asFirst.narrative[0]!, asFirst.narrative[1]!];
  const asSecond = baseline.paths.find((p) => p.steps[1] === e.from && p.steps[2] === e.to);
  if (asSecond) return [asSecond.narrative[2]!];
  const route = analysis.baseRoutes.find((r) => (r.source === e.from && r.readers.includes(e.to)) || (r.readers.includes(e.from) && r.sink === e.to));
  if (route && route.source === e.from) return [route.narrative[0]!, `The same instructions can make it read private data via ${e.to}.`];
  if (route) return [`Data read via ${e.from} can leave via ${e.to}. ${route.narrative[2] ?? ''}`.trim()];
  return [`${e.from} can pass data to ${e.to}.`];
}
