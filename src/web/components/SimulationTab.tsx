import { useEffect, useMemo, useState } from 'preact/hooks';
import { buildSimulation, type SimRole, type SimStep } from '../../core/index.ts';
import type { Analysis } from '../model.ts';
import { CAP_COLOR, CAP_LABEL, shortTool, toolLabel } from '../util.ts';
import { SeverityBadge } from './common.tsx';

const STEP_MS = 1700;

const ROLE_CAP = { source: 'untrusted_content', reader: 'private_data', sink: 'exfiltration' } as const satisfies Record<SimRole, keyof typeof CAP_LABEL>;

export function SimulationTab({ analysis, disabled, routeKey, onRoute, onOpenFix }: { analysis: Analysis; disabled: string[]; routeKey: string | null; onRoute: (key: string) => void; onOpenFix: () => void }) {
  const routes = analysis.baseRoutes;
  const route = routes.find((r) => r.key === routeKey) ?? routes[0];
  const steps = useMemo(() => (route ? buildSimulation(analysis.baseline, route.representativePathId, disabled, analysis.bundle) : []), [analysis.baseline, analysis.bundle, route?.representativePathId, disabled]);
  const [shown, setShown] = useState(0);
  const [playing, setPlaying] = useState(false);
  const total = steps.length + 1; // steps plus the outcome card
  const done = shown >= total;

  // A different route or a changed fix starts the replay over.
  useEffect(() => {
    setShown(0);
    setPlaying(false);
  }, [route?.key, disabled.join(',')]);

  useEffect(() => {
    if (!playing) return;
    if (shown >= total) {
      setPlaying(false);
      return;
    }
    const t = setTimeout(() => setShown((n) => n + 1), shown === 0 ? 150 : STEP_MS);
    return () => clearTimeout(t);
  }, [playing, shown, total]);

  useEffect(() => {
    if (shown > 0) document.getElementById(`sim-card-${shown - 1}`)?.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }, [shown]);

  const banner = (
    <div class="sim-banner" role="note">
      <strong>Simulation — no real agent, no real data.</strong> Each step is scripted from the attack route and the evidence AgentXray found. All arguments and results are fake.
    </div>
  );

  if (!route) {
    return (
      <div class="sim">
        {banner}
        <div class="tab-empty">
          <p>No complete attack route to replay. A replay needs a tool that reads untrusted content, one that reads private data and one that sends data out.</p>
        </div>
      </div>
    );
  }

  const last = steps[steps.length - 1];
  const blocked = last?.blocked ? last : undefined;
  const leakPlace = /https:\/\/example\.com\/[^\s"]+/.exec(last?.fakeResult ?? '')?.[0];

  return (
    <div class="sim">
      {banner}
      <div class="sim-controls">
        <label class="label" for="sim-route">
          Route
        </label>
        <select id="sim-route" class="input select" value={route.key} onChange={(e) => onRoute((e.currentTarget as HTMLSelectElement).value)}>
          {routes.map((r, i) => (
            <option key={r.key} value={r.key}>
              {i + 1}. {shortTool(r.source)} → {shortTool(r.readers[0]!)} → {shortTool(r.sink)}
            </option>
          ))}
        </select>
        <button type="button" class="btn btn-primary" onClick={() => (done ? (setShown(0), setPlaying(true)) : setPlaying(!playing))}>
          {playing ? 'Pause' : done ? 'Replay' : shown ? 'Resume' : 'Play'}
        </button>
        <button type="button" class="btn" disabled={done} onClick={() => (setPlaying(false), setShown((n) => Math.min(total, n + 1)))}>
          Step
        </button>
        <button type="button" class="btn btn-ghost" disabled={shown === 0} onClick={() => (setPlaying(false), setShown(0))}>
          Reset
        </button>
        <span class="muted small sim-progress" aria-live="polite">
          Step {Math.min(shown, steps.length)} of {steps.length}
        </span>
      </div>
      <ol class="sim-cards scroll" aria-label="Replay transcript">
        {shown === 0 && <li class="sim-placeholder muted">Press Play to watch the agent follow this route, or Step to go one call at a time.</li>}
        {steps.slice(0, shown).map((s, i) => (
          <StepCard key={`${s.tool}-${i}`} step={s} index={i} analysis={analysis} />
        ))}
        {shown > steps.length &&
          (blocked ? (
            <li id={`sim-card-${steps.length}`} class="sim-outcome sim-outcome-safe">
              <strong>Blocked: {blocked.tool} is disabled.</strong> The private data never leaves. The replay stops at step {steps.length}.
            </li>
          ) : (
            <li id={`sim-card-${steps.length}`} class="sim-outcome sim-outcome-leak">
              <strong>Result: fake private data is now readable {leakPlace ? 'at' : 'by the attacker'}</strong>
              {leakPlace && <span class="mono">{leakPlace}</span>}
              <button type="button" class="btn btn-small" onClick={onOpenFix}>
                See the fix
              </button>
            </li>
          ))}
      </ol>
    </div>
  );
}

function StepCard({ step, index, analysis }: { step: SimStep; index: number; analysis: Analysis }) {
  const cap = ROLE_CAP[step.role];
  const evidence = step.evidenceFindingIds.map((id) => analysis.baseline.findings.find((f) => f.id === id)).filter((f) => !!f);
  return (
    <li id={`sim-card-${index}`} class={`sim-card ${step.blocked ? 'sim-card-blocked' : ''}`} style={{ '--role': CAP_COLOR[cap] }}>
      <header class="sim-card-head">
        <span class="sim-step-n">{index + 1}</span>
        <span class="sim-role" style={{ color: CAP_COLOR[cap] }}>
          {CAP_LABEL[cap]}
        </span>
        <span class="mono sim-tool">{toolLabel(step.tool)}</span>
        {step.blocked && <span class="ok-text">blocked</span>}
      </header>
      <p class="sim-narration">{step.narration}</p>
      <div class="sim-io">
        <div>
          <span class="io-label">{step.blocked ? 'Attempted call' : 'Tool call'}</span>
          <pre class="mono code">
            {step.fakeCall.name}({JSON.stringify(step.fakeCall.args, null, 2)})
          </pre>
        </div>
        <div>
          <span class="io-label">{step.blocked ? 'Result' : 'Fake result'}</span>
          <pre class={`mono code ${step.blocked ? 'code-ok' : ''}`}>
            <ResultText text={step.fakeResult} />
          </pre>
        </div>
      </div>
      {evidence.length > 0 && !step.blocked && (
        <div class="sim-evidence">
          <span class="io-label">Evidence</span>
          <ul>
            {evidence.map((f) => (
              <li key={f!.id}>
                <SeverityBadge severity={f!.severity} /> {f!.title} <span class="muted mono small">{f!.span?.file.split('/').pop()}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </li>
  );
}

/** Highlight the ⟦decoded⟧ part of an agent view in cyan. */
function ResultText({ text }: { text: string }) {
  const parts = text.split(/(⟦[^⟧]*⟧)/);
  return (
    <>
      {parts.map((p, i) =>
        p.startsWith('⟦') ? (
          <mark key={i} class="decoded-inline">
            {p}
          </mark>
        ) : (
          <span key={i}>{p}</span>
        ),
      )}
    </>
  );
}
