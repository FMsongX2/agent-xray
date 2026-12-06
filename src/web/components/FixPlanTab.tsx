import { isToolDisabled, type ToolNode } from '../../core/index.ts';
import type { Analysis } from '../model.ts';
import { plural, shortTool, toolLabel } from '../util.ts';
import { FindingCard, RoleDots, Switch } from './common.tsx';

/** Suggested fix for each configuration finding rule. */
const SUGGESTED_FIX: Record<string, string> = {
  'config.hardcoded-secret': 'Move the value into an environment variable or secret store and reference it from the config. Rotate the exposed token.',
  'config.unpinned-image': 'Pin the image to a version tag, or better a digest (image@sha256:...), so an update cannot change tools without review.',
  'config.unpinned-package': 'Pin an exact package version (for example name@1.2.3) so an update cannot change tools without review.',
  'config.typosquat': 'Check the package name. Replace it with the official package and remove the look-alike.',
  'config.broad-filesystem': 'Give the server only the project folder, not your home directory or the file system root.',
  'config.insecure-http': 'Use an https:// address so the connection cannot be read or changed in transit.',
  'config.privileged-container': 'Drop --privileged and host mounts; mount only the folder the server needs.',
  'config.shell-launcher': 'Start the server binary directly instead of through a shell command string.',
  'config.disabled-server': 'Remove the entry if you no longer use this server.',
  'config.parse-error': 'Fix the syntax at the reported line; until then the agent client may ignore the whole file.',
  'pin.changed': 'Review the new definition. If the change is expected, run "agent-xray pin" to update the lockfile; otherwise remove the server.',
  'pin.added': 'Review the new tool, then run "agent-xray pin" to record it.',
  'pin.removed': 'Check why the tool disappeared, then run "agent-xray pin" to record it.',
  'pin.invalid-lockfile': 'Regenerate the lockfile with "agent-xray pin".',
  'tools.name-collision': 'Disable or rename one of the two tools so the agent cannot call the wrong one.',
};

export function FixPlanTab({ analysis, disabled, onToggle, onSet, onReplay }: { analysis: Analysis; disabled: string[]; onToggle: (id: string, off: boolean) => void; onSet: (d: string[]) => void; onReplay: () => void }) {
  const { baseline, baseRoutes, routes, broken, current } = analysis;
  const cut = baseline.fix.minimalCut;
  const off = new Set(disabled);
  const applied = cut.length > 0 && cut.every((id) => off.has(id));
  const total = baseRoutes.length;
  const pct = total ? Math.round((broken.length / total) * 100) : 0;
  const byId = new Map(baseline.tools.map((t) => [t.id, t]));

  const servers = [...new Set(baseline.tools.map((t) => t.server))].sort();
  const configFindings = current.findings.filter((f) => f.rule in SUGGESTED_FIX);
  const remainingCut = routes.length ? current.fix.minimalCut : [];

  return (
    <div class="fix scroll">
      <section class="fix-card fix-main" aria-label="Minimal fix">
        {total ? (
          <>
            <div class="fix-score" aria-live="polite">
              <span class={`fix-big ${broken.length === total ? 'ok-text' : ''}`}>
                {broken.length} of {total}
              </span>
              <span class="fix-big-l">routes broken</span>
              <div class="meter" role="progressbar" aria-label="Routes broken" aria-valuemin={0} aria-valuemax={total} aria-valuenow={broken.length}>
                <span class="meter-fill" style={{ width: `${pct}%` }} />
              </div>
            </div>
            <div class="fix-body">
              <h3>
                {baseline.fix.approximate ? 'Suggested fix' : 'Minimal fix'}: disable {plural(cut.length, 'tool')}
              </h3>
              <p class="muted">
                {baseline.fix.approximate
                  ? `A set of tools whose removal breaks every attack route (${plural(baseline.fix.pathsBroken, 'path')} in total). There are too many tools and paths to prove it is the smallest such set. Other tools keep working.`
                  : `The smallest set of tools whose removal breaks every attack route (${plural(baseline.fix.pathsBroken, 'path')} in total). Other tools keep working.`}
              </p>
              <ul class="cut-list">
                {cut.map((id) => {
                  const t = byId.get(id);
                  return (
                    <li key={id} class={off.has(id) || (t && off.has(`server:${t.server}`)) ? 'cut-off' : ''}>
                      <span class="mono">{toolLabel(id)}</span>
                      {t && <RoleDots caps={t.capabilities} />}
                    </li>
                  );
                })}
              </ul>
              <div class="row">
                {applied ? (
                  <button type="button" class="btn" onClick={() => onSet(disabled.filter((d) => !cut.includes(d)))}>
                    Undo fix
                  </button>
                ) : (
                  <button type="button" class="btn btn-primary" onClick={() => onSet([...new Set([...disabled, ...cut])].sort())}>
                    Apply fix
                  </button>
                )}
                {disabled.length > 0 && (
                  <button type="button" class="btn btn-ghost" onClick={() => onSet([])}>
                    Enable everything
                  </button>
                )}
                <button type="button" class="btn btn-ghost" onClick={onReplay}>
                  Replay the attack
                </button>
              </div>
              {routes.length > 0 && disabled.length > 0 && remainingCut.length > 0 && (
                <p class="muted small">
                  Still open: {plural(routes.length, 'route')}. Disabling {remainingCut.map(shortTool).join(', ')} would close them.
                </p>
              )}
            </div>
          </>
        ) : (
          <div class="fix-body">
            <h3>No attack route to break</h3>
            <p class="muted">No combination of the enabled tools reads untrusted content, touches private data and sends data out.{servers.length ? ' The toggles below still let you explore what each tool can do.' : ' This input has no MCP tools.'}</p>
          </div>
        )}
      </section>

      {servers.length > 0 && (
        <section class="fix-card" aria-label="Tools and servers">
          <h3>Tools and servers</h3>
          <p class="muted small">Switch a tool or a whole server off to see which routes remain. The same switches drive the graph and the simulation.</p>
          <div class="server-list">
            {servers.map((server) => {
              const tools = baseline.tools.filter((t) => t.server === server);
              const serverOff = off.has(`server:${server}`);
              return (
                <div key={server} class={`server ${serverOff ? 'server-off' : ''}`}>
                  <div class="server-head">
                    <Switch checked={!serverOff} onChange={(on) => onToggle(`server:${server}`, !on)} label={`Server ${server} enabled`}>
                      <span class="server-name mono">{server}</span>
                    </Switch>
                    <span class="muted small">{plural(tools.length, 'tool')}</span>
                  </div>
                  <ul class="tool-toggles">
                    {tools.map((t) => (
                      <ToolToggle key={t.id} tool={t} off={off} serverOff={serverOff} inCut={cut.includes(t.id)} onToggle={onToggle} />
                    ))}
                  </ul>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {configFindings.length > 0 && (
        <section class="fix-card" aria-label="Configuration findings">
          <h3>Configuration fixes</h3>
          {configFindings.map((f) => (
            <div key={f.id} class="config-fix">
              <FindingCard finding={f} sources={analysis.sources} compact />
              <p class="suggested">
                <span class="io-label">Suggested fix</span> {SUGGESTED_FIX[f.rule]}
              </p>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}

function ToolToggle({ tool, off, serverOff, inCut, onToggle }: { tool: ToolNode; off: Set<string>; serverOff: boolean; inCut: boolean; onToggle: (id: string, off: boolean) => void }) {
  const isOff = isToolDisabled(tool.id, tool.server, off);
  return (
    <li class={`tool-toggle ${isOff ? 'is-off' : ''}`}>
      <Switch checked={!isOff} onChange={(on) => onToggle(tool.id, !on)} label={`Tool ${tool.id} enabled`}>
        <span class="mono">{tool.tool === '*' ? 'all tools' : tool.tool}</span>
      </Switch>
      <RoleDots caps={tool.capabilities} />
      {inCut && <span class="cut-tag">in minimal fix</span>}
      {serverOff && <span class="muted small">server off</span>}
    </li>
  );
}
