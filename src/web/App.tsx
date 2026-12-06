import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import type { RawFile } from '../core/index.ts';
import { SAMPLES } from '../samples.ts';
import { formatHash, parseHash, TABS, type TabId } from './hash.ts';
import { baselineOf, buildAnalysis, defaultTab } from './model.ts';
import { fetchRepoFiles, GitHubError, parseRepoUrl, type ProgressItem } from './github.ts';
import { decodeShare, ShareError } from './share.ts';
import { Header } from './components/Header.tsx';
import { InputPanel } from './components/InputPanel.tsx';
import { SummaryStrip } from './components/SummaryStrip.tsx';
import { XrayTab, type XrayTarget } from './components/XrayTab.tsx';
import { FindingsTab } from './components/FindingsTab.tsx';
import { GraphTab, type GraphFocus } from './components/GraphTab.tsx';
import { SimulationTab } from './components/SimulationTab.tsx';
import { FixPlanTab } from './components/FixPlanTab.tsx';
import { EmptyState } from './components/EmptyState.tsx';
import { ShareControl } from './components/ShareControl.tsx';

const TAB_LABEL: Record<TabId, string> = {
  xray: 'X-ray',
  findings: 'Findings',
  graph: 'Attack graph',
  simulation: 'Simulation',
  fix: 'Fix plan',
};

const ANALYZE_DELAY_MS = 350;

export interface GitHubState {
  status: 'idle' | 'loading' | 'done' | 'error';
  repo?: string;
  items: ProgressItem[];
  message?: string;
}

export function App() {
  const initial = useMemo(() => parseHash(location.hash), []);
  const [files, setFiles] = useState<RawFile[]>([]);
  const [analyzedFiles, setAnalyzedFiles] = useState<RawFile[]>([]);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [disabled, setDisabled] = useState<string[]>([]);
  const [tab, setTab] = useState<TabId>(initial.tab ?? 'xray');
  const [sampleId, setSampleId] = useState<string | null>(null);
  const [routeKey, setRouteKey] = useState<string | null>(null);
  const [focus, setFocus] = useState<GraphFocus | null>(null);
  const [xrayTarget, setXrayTarget] = useState<XrayTarget | null>(null);
  const [github, setGithub] = useState<GitHubState>({ status: 'idle', items: [] });
  const [inputOpen, setInputOpen] = useState(true);
  /** Encoded input of a share link, kept in the hash until the files are edited. */
  const [shareToken, setShareToken] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const pendingRoute = useRef<number | undefined>(initial.route);
  const githubAbort = useRef<AbortController | null>(null);

  // Debounced auto-analysis of edits.
  useEffect(() => {
    if (files === analyzedFiles) return;
    const t = setTimeout(() => setAnalyzedFiles(files), ANALYZE_DELAY_MS);
    return () => clearTimeout(t);
  }, [files]);

  const base = useMemo(() => (analyzedFiles.length ? baselineOf(analyzedFiles) : null), [analyzedFiles]);
  const analysis = useMemo(() => (base ? buildAnalysis(analyzedFiles, base, disabled) : null), [base, disabled]);

  // Keep a valid route selected: the one from the URL, else the first route.
  useEffect(() => {
    if (!analysis) return;
    const routes = analysis.baseRoutes;
    if (pendingRoute.current !== undefined) {
      const r = routes[pendingRoute.current - 1];
      pendingRoute.current = undefined;
      if (r) {
        setRouteKey(r.key);
        return;
      }
    }
    if (!routeKey || !routes.some((r) => r.key === routeKey)) setRouteKey(routes[0]?.key ?? null);
  }, [analysis?.baseRoutes]);

  // Reflect sample, tab and route in the URL hash so a view can be linked.
  useEffect(() => {
    const routeIndex = analysis && routeKey ? analysis.baseRoutes.findIndex((r) => r.key === routeKey) : -1;
    const hash = formatHash({
      ...(sampleId ? { sample: sampleId } : {}),
      ...(shareToken ? { share: shareToken } : {}),
      ...(files.length ? { tab } : {}),
      ...(routeIndex > 0 ? { route: routeIndex + 1 } : {}),
    });
    if (hash !== location.hash) history.replaceState(null, '', hash || location.pathname + location.search);
  }, [sampleId, shareToken, tab, routeKey, files.length]);

  function loadFiles(next: RawFile[], opts: { sample?: string; share?: string; disabled?: string[]; tab?: TabId; route?: number } = {}) {
    setFiles(next);
    setAnalyzedFiles(next);
    setDisabled(opts.disabled ?? []);
    setShareToken(opts.share ?? null);
    setLoadError(null);
    setFocus(null);
    setXrayTarget(null);
    setRouteKey(null);
    setSampleId(opts.sample ?? null);
    pendingRoute.current = opts.route;
    const report = next.length ? baselineOf(next).report : null;
    const firstHidden = report?.reveal.find((r) => r.hidden.length)?.file;
    setSelectedFile(firstHidden ?? next[0]?.path ?? null);
    setTab(opts.tab ?? (report ? defaultTab(report) : 'xray'));
  }

  function loadSample(id: string, opts: { tab?: TabId; route?: number } = {}) {
    const sample = SAMPLES.find((s) => s.id === id);
    if (!sample) return;
    githubAbort.current?.abort();
    setGithub({ status: 'idle', items: [] });
    loadFiles(
      sample.files.map((f) => ({ path: f.path, content: f.content })),
      { sample: id, ...opts },
    );
  }

  /** Restore the files, switched-off tools and tab of a share link, then analyze locally. */
  async function loadShared(token: string, tabOverride?: TabId) {
    try {
      const payload = await decodeShare(token);
      githubAbort.current?.abort();
      setGithub({ status: 'idle', items: [] });
      const tabToOpen = tabOverride ?? payload.tab;
      loadFiles(payload.files, { share: token, disabled: payload.disabled, ...(tabToOpen ? { tab: tabToOpen } : {}) });
    } catch (e) {
      setLoadError(e instanceof ShareError ? e.message : 'This share link could not be opened.');
    }
  }

  const shareRef = useRef(shareToken);
  shareRef.current = shareToken;
  const sampleRef = useRef(sampleId);
  sampleRef.current = sampleId;

  // Initial hash and later manual hash edits.
  useEffect(() => {
    if (initial.share) void loadShared(initial.share, initial.tab);
    else if (initial.sample) loadSample(initial.sample, { ...(initial.tab ? { tab: initial.tab } : {}), ...(initial.route ? { route: initial.route } : {}) });
    const onHash = () => {
      const h = parseHash(location.hash);
      if (h.share && h.share !== shareRef.current) void loadShared(h.share, h.tab);
      else if (h.sample && h.sample !== sampleRef.current) loadSample(h.sample, { ...(h.tab ? { tab: h.tab } : {}), ...(h.route ? { route: h.route } : {}) });
      else if (h.tab) setTab(h.tab);
    };
    addEventListener('hashchange', onHash);
    return () => removeEventListener('hashchange', onHash);
  }, []);

  async function scanRepo(input: string) {
    const ref = parseRepoUrl(input);
    if (!ref) {
      setGithub({ status: 'error', items: [], message: 'Enter a public GitHub repository, for example https://github.com/owner/repo.' });
      return;
    }
    githubAbort.current?.abort();
    const ctrl = new AbortController();
    githubAbort.current = ctrl;
    const repo = `${ref.owner}/${ref.repo}`;
    setGithub({ status: 'loading', repo, items: [] });
    setInputOpen(true);
    try {
      const scan = await fetchRepoFiles(ref, { signal: ctrl.signal, onProgress: (items) => setGithub({ status: 'loading', repo, items }) });
      if (ctrl.signal.aborted) return;
      const notes = [
        scan.files.length ? `Fetched ${scan.files.length} file${scan.files.length === 1 ? '' : 's'} from ${repo}@${scan.ref.branch}.` : `No agent instruction, rules, MCP config or README files found in ${repo}@${scan.ref.branch}.`,
        scan.truncated ? 'GitHub truncated the file listing of this large repository, so some files may be missing.' : '',
        scan.rateLimited ? `GitHub's rate limit stopped the download part-way, so the files marked skipped were not scanned. ${scan.rateLimited.message}` : '',
      ].filter(Boolean);
      setGithub((g) => ({ status: 'done', repo, items: g.items, message: notes.join(' ') }));
      if (scan.files.length) loadFiles(scan.files);
    } catch (e) {
      if (ctrl.signal.aborted) return;
      const message = e instanceof GitHubError ? e.message : 'The repository could not be read.';
      setGithub((g) => ({ status: 'error', repo, items: g.items, message }));
    }
  }

  function updateFile(path: string, content: string) {
    setShareToken(null);
    setFiles((fs) => fs.map((f) => (f.path === path ? { path, content } : f)));
  }

  function addFiles(added: RawFile[]) {
    setShareToken(null);
    setFiles((fs) => {
      const taken = new Set(fs.map((f) => f.path));
      const unique = added.map((f) => {
        let path = f.path;
        for (let n = 2; taken.has(path); n++) path = f.path.replace(/(\.[^./]*)?$/, `-${n}$1`);
        taken.add(path);
        return { path, content: f.content };
      });
      if (unique[0]) setSelectedFile(unique[0].path);
      return [...fs, ...unique];
    });
  }

  function removeFile(path: string) {
    setShareToken(null);
    setFiles((fs) => {
      const next = fs.filter((f) => f.path !== path);
      if (selectedFile === path) setSelectedFile(next[0]?.path ?? null);
      return next;
    });
  }

  function toggleDisabled(id: string, off: boolean) {
    setDisabled((d) => {
      const set = new Set(d);
      if (off) set.add(id);
      else set.delete(id);
      return [...set].sort();
    });
  }

  function onTabKey(e: KeyboardEvent) {
    const i = TABS.indexOf(tab);
    let next: number | undefined;
    if (e.key === 'ArrowRight') next = (i + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = TABS.length - 1;
    if (next === undefined) return;
    e.preventDefault();
    const id = TABS[next]!;
    setTab(id);
    document.getElementById(`tab-${id}`)?.focus();
  }

  const sample = SAMPLES.find((s) => s.id === sampleId);
  const hasInput = files.length > 0;

  return (
    <div class={`app ${inputOpen ? '' : 'input-closed'}`}>
      <Header samples={SAMPLES} activeSample={sampleId} onSample={(id) => loadSample(id)} onScanRepo={scanRepo} githubBusy={github.status === 'loading'} />
      {analysis ? (
        <SummaryStrip analysis={analysis} disabled={disabled} onOpenFix={() => setTab('fix')} onOpenGraph={() => setTab('graph')} />
      ) : (
        <div class="summary summary-empty" aria-hidden="true" />
      )}
      <main class="main">
        <InputPanel
          open={inputOpen}
          onToggleOpen={() => setInputOpen((o) => !o)}
          files={files}
          selected={selectedFile}
          onSelect={setSelectedFile}
          onChange={updateFile}
          onAdd={addFiles}
          onRemove={removeFile}
          onClear={() => loadFiles([])}
          onAnalyze={() => setAnalyzedFiles(files)}
          pending={files !== analyzedFiles}
          analysis={analysis}
          sample={sample}
          github={github}
        />
        <section class="workspace" aria-label="Results">
          {loadError && (
            <p class="load-error" role="alert">
              {loadError}
              <button type="button" class="btn btn-icon" aria-label="Dismiss" onClick={() => setLoadError(null)}>
                ×
              </button>
            </p>
          )}
          {hasInput && analysis ? (
            <>
              <div class="tabs-row">
                <div class="tabs" role="tablist" aria-label="Result views" onKeyDown={onTabKey}>
                  {TABS.map((id) => (
                    <button
                      key={id}
                      id={`tab-${id}`}
                      type="button"
                      role="tab"
                      class="tab"
                      aria-selected={tab === id}
                      aria-controls={`panel-${id}`}
                      tabIndex={tab === id ? 0 : -1}
                      onClick={() => setTab(id)}
                    >
                      {TAB_LABEL[id]}
                      {id === 'findings' && <span class="tab-count">{analysis.current.findings.length}</span>}
                      {id === 'graph' && analysis.baseRoutes.length > 0 && <span class="tab-count tab-count-danger">{analysis.routes.length}</span>}
                    </button>
                  ))}
                </div>
                <ShareControl files={files} disabled={disabled} tab={tab} onShared={setShareToken} />
              </div>
              <div class="panel" id={`panel-${tab}`} role="tabpanel" aria-labelledby={`tab-${tab}`} key={tab}>
                {tab === 'xray' && <XrayTab analysis={analysis} target={xrayTarget} />}
                {tab === 'findings' && (
                  <FindingsTab
                    analysis={analysis}
                    onShowInGraph={(f) => {
                      setFocus(f);
                      setTab('graph');
                    }}
                    onShowInXray={(t) => {
                      setXrayTarget(t);
                      setTab('xray');
                    }}
                  />
                )}
                {tab === 'graph' && (
                  <GraphTab analysis={analysis} disabled={disabled} routeKey={routeKey} onRoute={setRouteKey} focus={focus} onFocus={setFocus} onToggle={toggleDisabled} />
                )}
                {tab === 'simulation' && <SimulationTab analysis={analysis} disabled={disabled} routeKey={routeKey} onRoute={setRouteKey} onOpenFix={() => setTab('fix')} />}
                {tab === 'fix' && <FixPlanTab analysis={analysis} disabled={disabled} onToggle={toggleDisabled} onSet={setDisabled} onReplay={() => setTab('simulation')} />}
              </div>
            </>
          ) : (
            <EmptyState samples={SAMPLES} onSample={(id) => loadSample(id)} pending={hasInput} />
          )}
        </section>
      </main>
      <footer class="footer">
        <span>AgentXray · static analysis in your browser</span>
        <nav aria-label="Project links">
          <a href="https://github.com/FMsongX2/agent-xray">GitHub repository</a>
          <a href="https://github.com/FMsongX2/agent-xray#how-it-works">How it works</a>
          <a href="https://github.com/FMsongX2/agent-xray#limitations">Limitations</a>
          <a href="https://github.com/FMsongX2/agent-xray/blob/main/LICENSE">MIT license</a>
        </nav>
      </footer>
    </div>
  );
}
