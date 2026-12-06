// Analysis state shared by every tab: the baseline report (nothing switched
// off by the user) and the current report (with the user's disabled tools).

import { analyze, brokenRoutes, groupPaths, loadBundleFromFiles, type AttackRoute, type InputBundle, type RawFile, type Report } from '../core/index.ts';
import type { TabId } from './hash.ts';
import { buildGraphModel, type GraphModel } from './graph-model.ts';

export interface Analysis {
  /** The file snapshot the reports were computed from. */
  files: RawFile[];
  /** File contents by path, for line/column display. */
  sources: Record<string, string>;
  bundle: InputBundle;
  baseline: Report;
  current: Report;
  baseRoutes: AttackRoute[];
  /** Attack graph of the baseline; stable while tools are switched on and off. */
  graph: GraphModel;
  routes: AttackRoute[];
  broken: AttackRoute[];
}

export interface Baseline {
  bundle: InputBundle;
  report: Report;
  routes: AttackRoute[];
  graph: GraphModel;
}

/** Analysis of the files with nothing switched off by the user. */
export function baselineOf(files: RawFile[]): Baseline {
  const bundle = loadBundleFromFiles(files);
  const report = analyze(bundle);
  const routes = groupPaths(report);
  return { bundle, report, routes, graph: buildGraphModel(report, routes) };
}

export function buildAnalysis(files: RawFile[], base: Baseline, disabled: string[]): Analysis {
  const current = disabled.length ? analyze({ ...base.bundle, disabled }) : base.report;
  const routes = disabled.length ? groupPaths(current) : base.routes;
  return {
    files,
    sources: Object.fromEntries(files.map((f) => [f.path, f.content])),
    bundle: base.bundle,
    baseline: base.report,
    current,
    baseRoutes: base.routes,
    graph: base.graph,
    routes,
    broken: brokenRoutes(base.routes, routes),
  };
}

/** The tab a freshly loaded input is about. */
export function defaultTab(report: Report): TabId {
  if (report.paths.length) return 'graph';
  if (report.reveal.some((r) => r.hidden.length)) return 'xray';
  return 'findings';
}
