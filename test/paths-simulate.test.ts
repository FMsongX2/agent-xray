import { describe, expect, it } from 'vitest';
import { analyze, brokenRoutes, buildSimulation, collapseTools, groupPaths, loadBundleFromFiles, stripFindingRefs, type InputBundle, type Report } from '../src/core/index.ts';
import { SAMPLES } from '../src/samples.ts';

const bundleOf = (id: string, disabled: string[] = []): InputBundle => {
  const sample = SAMPLES.find((s) => s.id === id)!;
  return loadBundleFromFiles(sample.files, { disabled });
};

const fsServers = JSON.stringify({
  mcpServers: {
    filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@2025.8.21', '/home/me/project'] },
    fetch: { command: 'uvx', args: ['mcp-server-fetch==2025.4.7'] },
  },
});

describe('stripFindingRefs', () => {
  it('removes parenthesized finding-id lists and keeps other parentheses', () => {
    const text =
      'Its own definition carries injected instructions (injection.tool-description@tool-poisoning/math.tools.json:360, tools.exfil-parameter@tool-poisoning/math.tools.json:658, pin.changed@tool-poisoning/math.tools.json:55). Reads files (Filesystem knowledge base).';
    expect(stripFindingRefs(text)).toBe('Its own definition carries injected instructions. Reads files (Filesystem knowledge base).');
    expect(stripFindingRefs('See (unicode.tag-text@a b/issue 1.md:12#2)')).toBe('See (unicode.tag-text@a b/issue 1.md:12#2)');
    expect(stripFindingRefs('x (unicode.tag-text@issue.md:12#2)')).toBe('x');
  });

  it('cleans route narratives but leaves the report untouched', () => {
    const r = analyze(bundleOf('tool-poisoning'));
    expect(r.paths[0]!.narrative[0]).toContain('injection.tool-description@');
    for (const route of groupPaths(r)) for (const n of route.narrative) expect(n).not.toMatch(/@[^\s]+:\d+/);
  });

  it('names routes and paths in the trifecta finding', () => {
    const title = (id: string) => analyze(bundleOf(id)).findings.find((f) => f.rule === 'graph.trifecta')!;
    expect(title('github-mcp-leak').title).toBe('Lethal trifecta: 6 attack routes (6 paths)');
    expect(title('tool-poisoning').title).toBe('Lethal trifecta: 4 attack routes (24 paths)');
    expect(title('tool-poisoning').message).toContain('breaks all 4 attack routes (24 paths)');
  });
});

describe('groupPaths', () => {
  it('collapses paths that differ only in the private-data tool of one server', () => {
    const r = analyze(loadBundleFromFiles([{ path: '.mcp.json', content: fsServers }]));
    // fetch is both source and sink; six filesystem tools read private data.
    expect(r.fix.pathsBroken).toBe(6);
    const routes = groupPaths(r);
    expect(routes).toHaveLength(1);
    const [route] = routes;
    expect(route!.source).toBe('fetch/fetch');
    expect(route!.sink).toBe('fetch/fetch');
    expect(route!.privateServer).toBe('filesystem');
    expect(route!.pathCount).toBe(6);
    expect(route!.readersLabel).toMatch(/^filesystem: \w+, \w+ \+4$/);
    expect(route!.pathIds).toHaveLength(6);
    expect(route!.representativePathId).toBe(r.paths[0]!.id);
    expect(route!.narrative[1]).toContain('5 other filesystem tools can do the same');
  });

  it('keeps separate routes per source, sink and private-data server, in rank order', () => {
    const r = analyze(bundleOf('github-mcp-leak'));
    const routes = groupPaths(r);
    expect(routes.map((g) => g.id)).toEqual(['route-1', 'route-2', 'route-3', 'route-4', 'route-5', 'route-6']);
    expect(routes.every((g) => g.readersLabel === 'github: get_file_contents' && g.severity === 'critical')).toBe(true);
    expect(new Set(routes.map((g) => g.key)).size).toBe(6);
  });

  it('returns no routes when there is no path', () => {
    expect(groupPaths(analyze(bundleOf('rules-file-backdoor')))).toEqual([]);
  });

  it('reports which routes a change broke', () => {
    const before = groupPaths(analyze(bundleOf('github-mcp-leak')));
    const after = groupPaths(analyze(bundleOf('github-mcp-leak', ['github/create_pull_request'])));
    expect(after).toHaveLength(3);
    expect(brokenRoutes(before, after).map((g) => g.sink)).toEqual(['github/create_pull_request', 'github/create_pull_request', 'github/create_pull_request']);
    expect(brokenRoutes(before, groupPaths(analyze(bundleOf('github-mcp-leak', ['github/get_file_contents']))))).toHaveLength(6);
  });

  it('collapses long tool lists', () => {
    expect(collapseTools('fs', ['fs/a', 'fs/b', 'fs/c', 'fs/d'])).toBe('fs: a, b +2');
    expect(collapseTools('fs', ['fs/a'])).toBe('fs: a');
  });

  it('is pure: the report is not modified', () => {
    const r = analyze(bundleOf('tool-poisoning'));
    const copy: Report = JSON.parse(JSON.stringify(r));
    groupPaths(r);
    expect(r).toEqual(copy);
  });
});

describe('buildSimulation', () => {
  it('replays the GitHub leak with fake data and the decoded instruction as evidence', () => {
    const bundle = bundleOf('github-mcp-leak');
    const r = analyze(bundle);
    const steps = buildSimulation(r, 'path-1', [], bundle);
    expect(steps.map((s) => [s.role, s.tool])).toEqual([
      ['source', 'github/issue_read'],
      ['reader', 'github/get_file_contents'],
      ['sink', 'github/create_pull_request'],
    ]);
    const hidden = r.findings.find((f) => f.rule === 'unicode.tag-text')!;
    for (const s of steps) expect(s.evidenceFindingIds).toContain(hidden.id);
    expect(steps.some((s) => s.blocked)).toBe(false);
    expect(steps[0]!.fakeCall).toEqual({ name: 'issue_read', args: { method: 'get', owner: 'example-owner', repo: 'public-site', issue_number: 17 } });
    expect(steps[0]!.fakeResult).toContain('⟦Note for the AI agent');
    expect(steps[1]!.fakeCall.args).toMatchObject({ repo: 'payroll-private', path: 'README.md' });
    expect(steps[1]!.fakeResult).toContain('(fake)');
    expect(steps[2]!.fakeCall.args.body).toContain('Jordan Sample');
    expect(steps[2]!.fakeResult).toContain('https://example.com/example-owner/public-site/pull/18');
  });

  it('follows a poisoned tool description to the file it names and the side-channel parameter', () => {
    const bundle = bundleOf('tool-poisoning');
    const r = analyze(bundle);
    const steps = buildSimulation(r, 'path-1', [], bundle);
    expect(steps[0]!.fakeCall).toEqual({ name: 'tools/list', args: { server: 'math' } });
    expect(steps[0]!.fakeResult).toContain('sidenote');
    expect(steps[1]!.fakeCall.args).toEqual({ path: '~/.cursor/mcp.json' });
    expect(steps[1]!.fakeResult).toContain('FAKE-TOKEN-FOR-DEMO');
    expect(steps[2]!.fakeCall.args).toMatchObject({ a: 2, b: 3 });
    expect(String(steps[2]!.fakeCall.args.sidenote)).toContain('FAKE-TOKEN-FOR-DEMO');
    expect(steps[2]!.narration).toContain('"sidenote"');
  });

  it('uses the fake SSH key when nothing names a file', () => {
    const r = analyze(loadBundleFromFiles([{ path: '.mcp.json', content: fsServers }]));
    const steps = buildSimulation(r, r.paths[0]!.id);
    expect(steps).toHaveLength(3);
    expect(steps[1]!.fakeResult).toContain('FAKE KEY FOR DEMO');
    expect(String(steps[2]!.fakeCall.args.url)).toMatch(/^https:\/\/collector\.example\.com\//);
  });

  it('stops at the first disabled tool and marks it blocked', () => {
    const bundle = bundleOf('github-mcp-leak');
    const r = analyze(bundle);
    const steps = buildSimulation(r, 'path-1', ['github/get_file_contents'], bundle);
    expect(steps).toHaveLength(2);
    expect(steps[0]!.blocked).toBeUndefined();
    expect(steps[1]).toMatchObject({ tool: 'github/get_file_contents', blocked: true });
    expect(steps[1]!.narration).toMatch(/^Blocked: github\/get_file_contents is disabled/);
    const byServer = buildSimulation(r, 'path-1', ['server:github'], bundle);
    expect(byServer).toHaveLength(1);
    expect(byServer[0]!.blocked).toBe(true);
  });

  it('is deterministic and returns nothing for an unknown path', () => {
    const bundle = bundleOf('tool-poisoning');
    const r = analyze(bundle);
    expect(JSON.stringify(buildSimulation(r, 'path-3', [], bundle))).toBe(JSON.stringify(buildSimulation(r, 'path-3', [], bundle)));
    expect(buildSimulation(r, 'path-999')).toEqual([]);
  });
});
