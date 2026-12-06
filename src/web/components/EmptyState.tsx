import type { Sample } from '../../samples.ts';

export function EmptyState({ samples, onSample, pending }: { samples: Sample[]; onSample: (id: string) => void; pending: boolean }) {
  if (pending) {
    return (
      <div class="empty" aria-live="polite">
        <p class="muted">Analyzing...</p>
      </div>
    );
  }
  return (
    <div class="empty">
      <div class="empty-card">
        <h2>Try a sample</h2>
        <p class="muted">Each one rebuilds a real, publicly reported attack on AI coding agents with fake data.</p>
        <div class="empty-samples">
          {samples.map((s) => (
            <button key={s.id} type="button" class="sample-card" onClick={() => onSample(s.id)}>
              <span class="sample-card-title">{s.title}</span>
              <span class="sample-card-text">{s.summary}</span>
            </button>
          ))}
        </div>
        <dl class="definitions">
          <div>
            <dt>MCP</dt>
            <dd>The plug-in standard that gives agents tools, such as reading GitHub issues or local files.</dd>
          </div>
          <div>
            <dt>Lethal trifecta</dt>
            <dd>Private data + untrusted content + a way to send data out, in one agent.</dd>
          </div>
        </dl>
        <p class="muted small">Or paste, drop, or scan your own files: agent instructions (AGENTS.md, .cursorrules), MCP configs, and tools/list JSON.</p>
      </div>
    </div>
  );
}
