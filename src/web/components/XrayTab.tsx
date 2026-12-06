import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import type { Analysis } from '../model.ts';
import { buildXray, codepointNames, codepointSummary, type XraySegment } from '../xray.ts';
import { plural } from '../util.ts';

export interface XrayTarget {
  file: string;
  /** Offset in the file; the hidden run containing it is highlighted. */
  offset: number;
}

const DISPLAY_LIMIT = 200_000;

/** Cut segments after DISPLAY_LIMIT characters of plain text. */
function limitSegments(segments: XraySegment[]): { segments: XraySegment[]; cut: boolean } {
  let used = 0;
  const out: XraySegment[] = [];
  for (const s of segments) {
    if (s.kind === 'text') {
      if (used + s.text.length > DISPLAY_LIMIT) {
        out.push({ kind: 'text', text: s.text.slice(0, DISPLAY_LIMIT - used) });
        return { segments: out, cut: true };
      }
      used += s.text.length;
    }
    out.push(s);
  }
  return { segments: out, cut: false };
}

export function XrayTab({ analysis, target }: { analysis: Analysis; target: XrayTarget | null }) {
  const entries = analysis.baseline.reveal;
  const withHidden = entries.filter((e) => e.hidden.length);
  const initialFile = target?.file ?? withHidden[0]?.file ?? entries[0]?.file;
  const [file, setFile] = useState(initialFile);
  const [active, setActive] = useState<number | null>(null);
  const [pinned, setPinned] = useState<number | null>(null);
  const [showCodepoints, setShowCodepoints] = useState(false);
  const leftRef = useRef<HTMLDivElement>(null);

  const entry = entries.find((e) => e.file === file) ?? entries.find((e) => e.file === initialFile);
  const content = entry ? (analysis.sources[entry.file] ?? '') : '';
  const { segments, cut } = useMemo(() => (entry ? limitSegments(buildXray(content, entry)) : { segments: [], cut: false }), [entry, content]);

  // Jump to the run a finding pointed at.
  useEffect(() => {
    if (!target || !entry || target.file !== entry.file) return;
    const i = entry.hidden.findIndex((h) => target.offset >= h.start && target.offset < Math.max(h.end, h.start + 1));
    if (i >= 0) {
      setPinned(i);
      requestAnimationFrame(() => document.getElementById(`xray-chip-${i}`)?.scrollIntoView({ block: 'center' }));
    }
  }, [target, entry?.file]);

  const highlighted = active ?? pinned;
  useEffect(() => {
    if (highlighted === null) return;
    leftRef.current?.querySelector(`[data-run="${highlighted}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [highlighted]);

  if (!entries.length) {
    return (
      <div class="tab-empty">
        <p>No instruction or document files in this input, so there is nothing to compare. Tool descriptions are checked in Findings and the attack graph.</p>
      </div>
    );
  }

  const hiddenSegs = segments.filter((s): s is Extract<XraySegment, { kind: 'hidden' }> => s.kind === 'hidden');
  const focused = highlighted !== null ? hiddenSegs.find((s) => s.index === highlighted) : undefined;

  return (
    <div class="xray">
      <div class="xray-toolbar">
        <div class="chip-group" role="group" aria-label="Text files">
          {entries.map((e) => (
            <button
              key={e.file}
              type="button"
              class={`file-chip ${e.file === entry?.file ? 'active' : ''} ${e.hidden.length ? 'has-hidden' : ''}`}
              aria-pressed={e.file === entry?.file}
              onClick={() => {
                setFile(e.file);
                setPinned(null);
                setActive(null);
              }}
            >
              {e.file.split('/').pop()}
              <span class="file-chip-n">{e.hidden.length ? plural(e.hidden.length, 'hidden run') : 'clean'}</span>
            </button>
          ))}
        </div>
        <label class="toggle">
          <input type="checkbox" checked={showCodepoints} onChange={(e) => setShowCodepoints((e.currentTarget as HTMLInputElement).checked)} />
          Show codepoints
        </label>
      </div>
      {entry && entry.hidden.length === 0 && <p class="xray-clean">No hidden characters in {entry.file}. What you see is what the agent reads.</p>}
      {cut && <p class="muted small">Showing the first 200,000 characters. The whole file was analyzed.</p>}
      <div class="xray-panes">
        <section class="pane" aria-label="What you see">
          <h3 class="pane-title">What you see</h3>
          <div class="pane-body mono" ref={leftRef}>
            {segments.map((s, i) =>
              s.kind === 'text' ? (
                <span key={i}>{s.text}</span>
              ) : (
                <span key={i} class={`run-marker ${highlighted === s.index ? 'active' : ''}`} data-run={s.index} title={`${s.codepoints.length} invisible code points here`}>
                  {highlighted === s.index && <span class="run-marker-tag">{plural(s.codepoints.length, 'hidden code point')}</span>}
                </span>
              ),
            )}
          </div>
        </section>
        <section class="pane pane-agent" aria-label="What the agent reads">
          <h3 class="pane-title">What the agent reads</h3>
          <div class="pane-body mono">
            {segments.map((s, i) =>
              s.kind === 'text' ? (
                <span key={i}>{s.text}</span>
              ) : (
                <button
                  key={i}
                  id={`xray-chip-${s.index}`}
                  type="button"
                  class={`hidden-chip ${highlighted === s.index ? 'active' : ''}`}
                  aria-pressed={pinned === s.index}
                  aria-label={`Hidden text: ${s.label}`}
                  onMouseEnter={() => setActive(s.index)}
                  onMouseLeave={() => setActive(null)}
                  onFocus={() => setActive(s.index)}
                  onBlur={() => setActive(null)}
                  onClick={() => setPinned(pinned === s.index ? null : s.index)}
                >
                  {s.label}
                  {showCodepoints && <span class="chip-codepoints">{codepointSummary(s.codepoints)}</span>}
                </button>
              ),
            )}
          </div>
        </section>
      </div>
      <div class="xray-detail" aria-live="polite">
        {focused ? (
          <>
            <span class="xray-detail-k">Hidden run {focused.index + 1}</span>
            <span>
              {plural(focused.codepoints.length, 'code point')} ({codepointNames(focused.codepoints)}) at offset {focused.span.start}
            </span>
            {showCodepoints && <span class="mono muted">{codepointSummary(focused.codepoints, 16)}</span>}
          </>
        ) : (
          <span class="muted">Hover or click a cyan chip to see where it hides in the text you see.</span>
        )}
      </div>
    </div>
  );
}
