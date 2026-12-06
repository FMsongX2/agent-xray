// Small presentational pieces shared by several tabs.

import type { ComponentChildren } from 'preact';
import { stripFindingRefs, type Capability, type Finding, type Severity } from '../../core/index.ts';
import { CAP_COLOR, CAP_SHORT, CAPS, lineCol, printable } from '../util.ts';

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span class={`sev sev-${severity}`}>{severity}</span>;
}

export function RoleDots({ caps, labelled = false }: { caps: Capability[]; labelled?: boolean }) {
  const present = CAPS.filter((c) => caps.includes(c));
  return (
    <span class="role-dots" aria-label={present.length ? `Roles: ${present.map((c) => CAP_SHORT[c]).join(', ')}` : 'No risky role'}>
      {present.map((c) => (
        <span key={c} class="role-dot-wrap">
          <span class="role-dot" style={{ background: CAP_COLOR[c] }} aria-hidden="true" />
          {labelled && <span class="role-dot-label">{CAP_SHORT[c]}</span>}
        </span>
      ))}
    </span>
  );
}

export function locationOf(f: Finding, sources: Record<string, string>): string {
  if (!f.span) return '';
  const { line, col } = lineCol(sources[f.span.file], f.span.start);
  return `${f.span.file}:${line}:${col}`;
}

export interface FindingAction {
  label: string;
  onClick: () => void;
}

export function FindingCard({ finding, sources, actions = [], compact = false }: { finding: Finding; sources: Record<string, string>; actions?: FindingAction[]; compact?: boolean }) {
  const loc = locationOf(finding, sources);
  const evidence = finding.evidence ? stripFindingRefs(finding.evidence) : '';
  return (
    <article class={`finding ${compact ? 'finding-compact' : ''}`} aria-label={`${finding.severity} finding: ${finding.title}`}>
      <header class="finding-head">
        <SeverityBadge severity={finding.severity} />
        <h4 class="finding-title">{finding.title}</h4>
      </header>
      <div class="finding-meta mono">
        <span>{loc}</span>
        <span class="muted">{finding.rule}</span>
        {finding.server && <span class="muted">{finding.tool ? `${finding.server}/${finding.tool}` : `server ${finding.server}`}</span>}
      </div>
      {!compact && <p class="finding-message">{stripFindingRefs(finding.message)}</p>}
      {finding.decoded ? (
        <div class="decoded">
          <span class="decoded-label">Decoded hidden text</span>
          <p class="mono">{finding.decoded}</p>
        </div>
      ) : (
        evidence && <pre class="evidence mono">{printable(compact && evidence.length > 240 ? evidence.slice(0, 237) + '...' : evidence)}</pre>
      )}
      {actions.length > 0 && (
        <div class="finding-actions">
          {actions.map((a) => (
            <button key={a.label} type="button" class="btn btn-small" onClick={a.onClick}>
              {a.label}
            </button>
          ))}
        </div>
      )}
    </article>
  );
}

export function Switch({ checked, onChange, label, children }: { checked: boolean; onChange: (v: boolean) => void; label: string; children?: ComponentChildren }) {
  return (
    <label class="switch">
      <input type="checkbox" role="switch" checked={checked} aria-label={label} onChange={(e) => onChange((e.currentTarget as HTMLInputElement).checked)} />
      <span class="switch-track" aria-hidden="true">
        <span class="switch-thumb" />
      </span>
      {children}
    </label>
  );
}
