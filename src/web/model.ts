// Analysis state shared by every tab: the baseline report (nothing switched
// off by the user) and the current report (with the user's disabled tools).

import { analyze, brokenRoutes, groupPaths, loadBundleFromFiles, type AttackRoute, type InputBundle, type RawFile, type Report } from '../core/index.ts';
import type { TabId } from './hash.ts';

export interface Analysis {
  /** The file snapshot the reports were computed from. */
  files: RawFile[];
  /** File contents by path, for line/column display. */
  sources: Record<string, string>;
  bundle: InputBundle;
  baseline: Report;
  current: Report;
  baseRoutes: AttackRoute[];
  routes: AttackRoute[];
  broken: AttackRoute[];
}

export function baselineOf(files: RawFile[]): { bundle: InputBundle; report: Report } {
  const bundle = loadBundleFromFiles(files);
  return { bundle, report: analyze(bundle) };
}

export function buildAnalysis(files: RawFile[], base: { bundle: InputBundle; report: Report }, disabled: string[]): Analysis {
  const current = disabled.length ? analyze({ ...base.bundle, disabled }) : base.report;
  const baseRoutes = groupPaths(base.report);
  const routes = disabled.length ? groupPaths(current) : baseRoutes;
  return {
    files,
    sources: Object.fromEntries(files.map((f) => [f.path, f.content])),
    bundle: base.bundle,
    baseline: base.report,
    current,
    baseRoutes,
    routes,
    broken: brokenRoutes(baseRoutes, routes),
  };
}

/** The tab a freshly loaded input is about. */
export function defaultTab(report: Report): TabId {
  if (report.paths.length) return 'graph';
  if (report.reveal.some((r) => r.hidden.length)) return 'xray';
  return 'findings';
}
