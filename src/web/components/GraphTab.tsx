import { useEffect, useMemo, useRef } from 'preact/hooks';
import cytoscape from 'cytoscape';
import { isToolDisabled, stripFindingRefs, type AttackRoute, type ToolNode } from '../../core/index.ts';
import type { Analysis } from '../model.ts';
import { routeEdgeIds, routeNodeIds, type GraphEdge, type GraphNode } from '../graph-model.ts';
import { CAP_COLOR, CAP_LABEL, CAPS, instructionFindings, plural, reasonText, shortTool, toolLabel } from '../util.ts';
import { FindingCard, RoleDots } from './common.tsx';

export interface GraphFocus {
  kind: 'node' | 'edge';
  /** Tool id for nodes (all role nodes of the tool), GraphEdge.id for edges. */
  id: string;
}

const COL_X = [0, 290, 580];
const ROW_H = 72;
const NODE_W = 236;
const NODE_H = 46;
const BADGE_H = 64;
const COLUMN_EMPTY_NOTE = ['No tool here reads untrusted content.', 'No tool here touches private data.', 'No tool here can send data out.'];

const BG = '#0b1020';
const PANEL = '#121a2e';
const TEXT = '#e6ecff';
const MUTED = '#8a97b8';
const CYAN = '#3ee6ff';
const RED = '#ff4d6d';

/** Node background: capability dots at the top and, for poisoned tools, a 'poisoned description' badge. */
function nodeImage(t: ToolNode, badge: boolean): string {
  const h = badge ? BADGE_H : NODE_H;
  const caps = CAPS.filter((c) => t.capabilities.includes(c));
  const x0 = NODE_W / 2 - ((caps.length - 1) * 13) / 2;
  const circles = caps.map((c, i) => `<circle cx="${x0 + i * 13}" cy="9" r="4" fill="${CAP_COLOR[c]}"/>`).join('');
  const pill = badge
    ? `<rect x="${NODE_W / 2 - 68}" y="${h - 21}" width="136" height="15" rx="7.5" fill="rgba(255,77,109,0.2)" stroke="${RED}" stroke-width="1"/>` +
      `<text x="${NODE_W / 2}" y="${h - 10}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" font-weight="700" fill="#ffb3c1">poisoned description</text>`
    : '';
  return 'data:image/svg+xml;utf8,' + encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="${NODE_W}" height="${h}" viewBox="0 0 ${NODE_W} ${h}">${circles}${pill}</svg>`);
}

function buildElements(analysis: Analysis): cytoscape.ElementDefinition[] {
  const { nodes, edges } = analysis.graph;
  if (!nodes.length) return [];
  const toolById = new Map(analysis.baseline.tools.map((t) => [t.id, t]));
  const columns: GraphNode[][] = [[], [], []];
  for (const n of nodes) columns[n.column]!.push(n);
  for (const c of columns) c.sort((a, b) => a.tool.localeCompare(b.tool));
  const rows = Math.max(1, ...columns.map((c) => c.length));
  const top = 74;
  const height = rows * ROW_H;
  const elements: cytoscape.ElementDefinition[] = [];

  columns.forEach((col, ci) => {
    const x = COL_X[ci]!;
    elements.push({ group: 'nodes', data: { id: `band-${ci}`, h: height + 26 }, position: { x, y: top + height / 2 - ROW_H / 2 + 8 }, classes: 'band' });
    elements.push({ group: 'nodes', data: { id: `head-${ci}`, label: CAP_LABEL[CAPS[ci]!] }, position: { x, y: 18 }, classes: `colhead colhead-${ci}` });
    if (!col.length) elements.push({ group: 'nodes', data: { id: `note-${ci}`, label: COLUMN_EMPTY_NOTE[ci] }, position: { x, y: top + height / 2 - ROW_H / 2 }, classes: 'note' });
    const offset = ((rows - col.length) * ROW_H) / 2;
    col.forEach((n, ri) => {
      const t = toolById.get(n.tool)!;
      elements.push({
        group: 'nodes',
        data: { id: n.id, tool: n.tool, label: toolLabel(n.tool), img: nodeImage(t, n.badge), h: n.badge ? BADGE_H : NODE_H },
        position: { x, y: top + offset + ri * ROW_H },
        classes: `tool col-${ci}${n.poisoned ? ' poisoned' : ''}${n.badge ? ' badge' : ''}`,
      });
    });
  });
  for (const e of edges) {
    elements.push({ group: 'edges', data: { id: e.id, source: e.from, target: e.to, label: e.kind === 'shadowing' ? 'hidden instruction' : '' }, classes: e.kind });
  }
  return elements;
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
      width: NODE_W,
      height: 'data(h)',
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
      'background-image': 'data(img)',
      'background-fit': 'none',
      'background-width': '100%',
      'background-height': '100%',
      'background-position-x': '50%',
      'background-position-y': '50%',
      'background-clip': 'none',
      'transition-property': 'opacity, background-color, border-color, underlay-opacity',
      'transition-duration': 200,
    },
  },
  { selector: 'node.col-0', style: { 'border-color': CAP_COLOR.untrusted_content } },
  { selector: 'node.col-1', style: { 'border-color': CAP_COLOR.private_data } },
  { selector: 'node.col-2', style: { 'border-color': CAP_COLOR.exfiltration } },
  { selector: 'node.poisoned', style: { 'border-color': RED, 'border-width': 3, 'border-style': 'double' } },
  { selector: 'node.badge', style: { 'text-margin-y': -2 } },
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
  const elements = useMemo(() => buildElements(analysis), [analysis.graph]);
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
    cy.on('tap', 'node.tool', (e) => handlers.current.onFocus({ kind: 'node', id: e.target.data('tool') }));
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
    const routeNodes = routeNodeIds(route);
    const toolOff = new Map(analysis.baseline.tools.map((t) => [t.id, isToolDisabled(t.id, t.server, off)]));
    cy.batch(() => {
      cy.nodes('.tool').forEach((n) => {
        const tool: string = n.data('tool');
        const isOff = toolOff.get(tool) ?? false;
        n.toggleClass('off', isOff);
        n.data('label', (isOff ? '⊘ ' : '') + toolLabel(tool));
        n.toggleClass('on-route', routeNodes.has(n.id()));
        n.toggleClass('dim', !!route && !routeNodes.has(n.id()));
        n.toggleClass('focused', focus?.kind === 'node' && focus.id === tool);
      });
      cy.edges().forEach((e) => {
        const isOff = [e.source(), e.target()].some((n) => toolOff.get(n.data('tool')) ?? false);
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

  const toolCount = new Set(analysis.graph.nodes.map((n) => n.tool)).size;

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
        <SidePanel analysis={analysis} route={route} focus={focus} disabled={disabled} onToggle={props.onToggle} onFocus={props.onFocus} />
      </div>
    </div>
  );
}

function SidePanel({ analysis, route, focus, disabled, onToggle, onFocus }: { analysis: Analysis; route: AttackRoute | undefined; focus: GraphFocus | null; disabled: string[]; onToggle: (id: string, off: boolean) => void; onFocus: (f: GraphFocus | null) => void }) {
  const { baseline } = analysis;
  const edges = analysis.graph.edges;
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
                    {stripFindingRefs(text)}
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
    const e = edges.find((x) => x.id === focus.id);
    if (e) {
      const sentences = edgeSentences(e, analysis);
      const linked = e.evidence.map((id) => findingById.get(id)).filter((f) => !!f && f.severity !== 'info' && f.severity !== 'low');
      return (
        <aside class="side-panel" aria-label="Edge evidence" aria-live="polite">
          <PanelClose onClose={() => onFocus(null)} />
          <h3 class="side-title">
            {e.kind === 'shadowing' ? 'Hidden instruction' : 'Data flow'}: <span class="mono">{shortTool(e.fromTool)}</span> → <span class="mono">{shortTool(e.toTool)}</span>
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
    const read = edges.find((x) => x.step === 'read' && x.fromTool === route.source && x.toTool === route.readers[0]);
    const send = edges.find((x) => x.step === 'send' && x.fromTool === route.readers[0] && x.toTool === route.sink);
    const evidence = [
      ...instructionFindings(baseline, read?.evidence ?? []).filter((f) => !f.tool || f.tool === shortTool(route.source)),
      ...instructionFindings(baseline, send?.evidence ?? []).filter((f) => f.tool === shortTool(route.sink) && f.server === route.sink.slice(0, route.sink.indexOf('/'))),
    ].filter((f, i, all) => all.findIndex((x) => x.id === f.id) === i);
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
function edgeSentences(e: GraphEdge, analysis: Analysis): string[] {
  const { baseline } = analysis;
  if (e.kind === 'shadowing') {
    const f = baseline.findings.find((x) => e.evidence.includes(x.id));
    return [`The description of ${e.fromTool} mentions ${e.toTool}, so a poisoned server can change how the agent uses another server's tool.`, ...(f ? [stripFindingRefs(f.message)] : [])];
  }
  if (e.step === 'read') {
    const path = baseline.paths.find((p) => p.steps[0] === e.fromTool && p.steps[1] === e.toTool);
    if (path) return [path.narrative[0]!, path.narrative[1]!].map(stripFindingRefs);
    const route = analysis.baseRoutes.find((r) => r.source === e.fromTool && r.readers.includes(e.toTool));
    return route ? [route.narrative[0]!, `The same instructions can make it read private data via ${e.toTool}.`] : [`${e.fromTool} can lead the agent to ${e.toTool}.`];
  }
  const path = baseline.paths.find((p) => p.steps[1] === e.fromTool && p.steps[2] === e.toTool);
  if (path) return [stripFindingRefs(path.narrative[2]!)];
  const route = analysis.baseRoutes.find((r) => r.readers.includes(e.fromTool) && r.sink === e.toTool);
  return [`Data read via ${e.fromTool} can leave via ${e.toTool}.${route ? ' ' + route.narrative[2] : ''}`];
}
