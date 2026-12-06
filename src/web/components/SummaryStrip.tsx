import { SEVERITIES } from '../../core/index.ts';
import type { Analysis } from '../model.ts';
import { plural, shortTool } from '../util.ts';

export function SummaryStrip({ analysis, disabled, onOpenFix, onOpenGraph }: { analysis: Analysis; disabled: string[]; onOpenFix: () => void; onOpenGraph: () => void }) {
  const { current, baseline, baseRoutes, routes } = analysis;
  const counts = current.summary.counts;
  const cut = baseline.fix.minimalCut;
  const allBroken = baseRoutes.length > 0 && routes.length === 0;

  let verdict;
  if (routes.length) {
    verdict = (
      <button type="button" class="verdict verdict-yes" onClick={onOpenGraph} aria-label={`Lethal trifecta: yes, ${plural(routes.length, 'attack route')}. Open the attack graph.`}>
        <span class="verdict-k">Lethal trifecta</span>
        <span class="verdict-v">YES</span>
        <span class="verdict-n">({plural(routes.length, 'route')})</span>
      </button>
    );
  } else if (allBroken) {
    verdict = (
      <span class="verdict verdict-safe" role="status">
        <span class="verdict-k">All {plural(baseRoutes.length, 'route')} broken</span>
        <span class="verdict-n">by {plural(disabled.length, 'disabled tool or server', 'disabled tools or servers')}</span>
      </span>
    );
  } else {
    verdict = <span class="verdict verdict-none">No complete attack path</span>;
  }

  return (
    <div class="summary" role="region" aria-label="Summary">
      <ul class="sev-counts" aria-label="Findings by severity">
        {SEVERITIES.map((s) => (
          <li key={s} class={`sev-count ${counts[s] ? '' : 'zero'}`}>
            <span class={`sev-dot sev-bg-${s}`} aria-hidden="true" />
            <span class="sev-count-n">{counts[s]}</span>
            <span class="sev-count-l">{s}</span>
          </li>
        ))}
      </ul>
      {verdict}
      {baseRoutes.length > 0 && (
        <button type="button" class="fix-sentence" onClick={onOpenFix}>
          {allBroken ? (
            <>Fix applied. Open the fix plan to review or undo.</>
          ) : (
            <>
              {baseline.fix.approximate ? 'Suggested fix' : 'Minimal fix'}: disable {plural(cut.length, 'tool')} to break {baseRoutes.length === 1 ? 'the attack route' : `all ${baseRoutes.length} routes`}
              <span class="mono fix-tools"> {cut.map(shortTool).join(', ')}</span>
            </>
          )}
        </button>
      )}
    </div>
  );
}
