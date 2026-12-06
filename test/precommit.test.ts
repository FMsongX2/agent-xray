// The pre-commit hook definition: id, entry and the files it selects.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('..', import.meta.url));
const hooks = readFileSync(`${root}.pre-commit-hooks.yaml`, 'utf8');

/** The `files:` block scalar, compiled the way pre-commit (Python re, verbose mode, re.search) would. */
function filesPattern(): RegExp {
  const m = /^ {2}files: \|\n((?: {4}.*\n?)+)/m.exec(hooks);
  if (!m) throw new Error('files pattern not found');
  const verbose = m[1]!.trim();
  expect(verbose.startsWith('(?x)')).toBe(true);
  return new RegExp(verbose.slice(4).replace(/\s+/g, ''));
}

describe('.pre-commit-hooks.yaml', () => {
  it('defines the agent-xray node hook', () => {
    expect(hooks).toMatch(/^- id: agent-xray$/m);
    expect(hooks).toMatch(/^ {2}entry: agent-xray scan --fail-on high$/m);
    expect(hooks).toMatch(/^ {2}language: node$/m);
    const pkg = JSON.parse(readFileSync(`${root}package.json`, 'utf8'));
    expect(pkg.bin['agent-xray']).toBe('dist/cli.js');
    expect(pkg.scripts.prepare).toBe('node scripts/prepare.mjs');
    expect(pkg.files).toContain('dist');
  });

  it('selects agent instruction files and MCP configs only', () => {
    const re = filesPattern();
    const selected = [
      'AGENTS.md',
      'packages/web/AGENTS.md',
      'CLAUDE.md',
      'GEMINI.md',
      '.cursorrules',
      '.windsurfrules',
      '.clinerules',
      '.clinerules/style.md',
      '.github/copilot-instructions.md',
      '.cursor/rules/react.mdc',
      '.github/instructions/ts.instructions.md',
      'mcp.json',
      '.mcp.json',
      '.vscode/mcp.json',
      '.cursor/mcp.json',
      'claude_desktop_config.json',
    ];
    const ignored = ['README.md', 'src/agents.ts', 'MY_AGENTS.md', 'notmcp.json', 'servers/math.tools.json', 'tools.json', 'docs/cursor/rules.md', '.cursorrules.bak', 'package.json'];
    for (const p of selected) expect(re.test(p), p).toBe(true);
    for (const p of ignored) expect(re.test(p), p).toBe(false);
  });
});
