import { describe, expect, it } from 'vitest';
import { parseMcpConfig, packageFromCommand, typosquatTarget, editDistance, looksLikeMcpConfig } from '../src/core/mcpconfig.ts';
import { findSecrets, maskSecret } from '../src/core/secrets.ts';
import type { InputFile } from '../src/core/types.ts';

const cfg = (content: string, name = 'mcp.json'): InputFile => ({ name, kind: 'mcp-config', content });
const rules = (content: string, name?: string) => parseMcpConfig(cfg(content, name)).drafts.map((d) => d.rule);

describe('parsing', () => {
  it('reads mcpServers, servers and mcp.servers shapes with JSONC comments', () => {
    const a = parseMcpConfig(cfg('{ // comment\n "mcpServers": { "fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.1.1", "."], } } }'));
    expect(a.servers.map((s) => s.name)).toEqual(['fs']);
    expect(a.servers[0]!.known?.id).toBe('filesystem');
    const b = parseMcpConfig(cfg('{"servers": {"gh": {"type": "http", "url": "https://api.githubcopilot.com/mcp/"}}}', '.vscode/mcp.json'));
    expect(b.servers[0]!.known?.id).toBe('github');
    const c = parseMcpConfig(cfg('{"mcp": {"servers": {"x": {"command": "node", "args": ["server.js"]}}}}', 'settings.json'));
    expect(c.servers[0]!.name).toBe('x');
  });

  it('reads Codex config.toml tables', () => {
    const toml = '[mcp_servers.fetch]\ncommand = "uvx"\nargs = ["mcp-server-fetch"]\n\n[mcp_servers.fetch.env]\nAPI_KEY = "sk-proj-EXAMPLEEXAMPLEEXAMPLEEXAMPLE"\n';
    const r = parseMcpConfig(cfg(toml, 'config.toml'));
    expect(r.servers[0]!.known?.id).toBe('fetch');
    const secret = r.drafts.find((d) => d.rule === 'config.hardcoded-secret')!;
    expect(toml.slice(secret.span.start, secret.span.end)).toBe('sk-proj-EXAMPLEEXAMPLEEXAMPLEEXAMPLE');
    expect(r.drafts.map((d) => d.rule)).toContain('config.unpinned-package');
  });

  it('reports parse errors with a location', () => {
    const r = parseMcpConfig(cfg('{"mcpServers": {"a": {"command": "npx" "args": []}}}'));
    expect(r.drafts[0]!.rule).toBe('config.parse-error');
    expect(r.drafts[0]!.message).toMatch(/line 1/);
    const t = parseMcpConfig(cfg('[mcp_servers.a\ncommand = 1', 'config.toml'));
    expect(t.drafts[0]!.rule).toBe('config.parse-error');
  });

  it('recognizes config files by name and shape', () => {
    expect(looksLikeMcpConfig('.cursor/mcp.json', '{}')).toBe(true);
    expect(looksLikeMcpConfig('claude_desktop_config.json', '{}')).toBe(true);
    expect(looksLikeMcpConfig('x/config.toml', '[mcp_servers.a]\ncommand="x"')).toBe(true);
    expect(looksLikeMcpConfig('package.json', '{"name": "x"}')).toBe(false);
  });
});

describe('checks', () => {
  it('finds and masks hardcoded secrets with spans pointing at the value', () => {
    const content = '{"mcpServers": {"gh": {"command": "docker", "args": ["run", "ghcr.io/github/github-mcp-server:v1.0.0"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE00"}}}}';
    const d = parseMcpConfig(cfg(content)).drafts.find((x) => x.rule === 'config.hardcoded-secret')!;
    expect(d.severity).toBe('high');
    expect(content.slice(d.span.start, d.span.end)).toBe('"ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE00"');
    expect(d.evidence).not.toContain('EXAMPLEEXAMPLEEXAMPLE');
  });

  it('ignores placeholders and env references', () => {
    expect(findSecrets('${env:GITHUB_TOKEN}', 'GITHUB_TOKEN')).toEqual([]);
    expect(findSecrets('<your-token>', 'API_TOKEN')).toEqual([]);
    expect(findSecrets('Xq9vL2pR7tB4nM8kW3zY6cF1', 'SERVICE_TOKEN')[0]?.generic).toBe(true);
    expect(maskSecret('sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV')).toBe('sk-an******** (35 chars)');
  });

  it('flags unpinned npx/uvx packages and accepts exact versions', () => {
    expect(rules('{"mcpServers": {"a": {"command": "npx", "args": ["-y", "some-mcp"]}}}')).toContain('config.unpinned-package');
    expect(rules('{"mcpServers": {"a": {"command": "npx", "args": ["-y", "some-mcp@latest"]}}}')).toContain('config.unpinned-package');
    expect(rules('{"mcpServers": {"a": {"command": "npx", "args": ["-y", "some-mcp@1.2.3"]}}}')).not.toContain('config.unpinned-package');
    expect(rules('{"mcpServers": {"a": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]}}}')).not.toContain('config.unpinned-package');
    expect(rules('{"mcpServers": {"a": {"command": "docker", "args": ["run", "-i", "--rm", "img/x"]}}}')).toContain('config.unpinned-image');
  });

  it('flags plain-HTTP remotes but not localhost', () => {
    expect(rules('{"mcpServers": {"a": {"url": "http://mcp.example.com/sse"}}}')).toContain('config.insecure-http');
    expect(rules('{"mcpServers": {"a": {"url": "http://localhost:8080/mcp"}}}')).not.toContain('config.insecure-http');
    expect(rules('{"mcpServers": {"a": {"command": "npx", "args": ["mcp-remote@0.1.0", "http://mcp.example.com"]}}}')).toContain('config.insecure-http');
  });

  it('flags broad filesystem roots and privileged containers', () => {
    expect(rules('{"mcpServers": {"filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"]}}}')).toContain('config.broad-filesystem');
    expect(rules('{"mcpServers": {"filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "~"]}}}')).toContain('config.broad-filesystem');
    const docker = parseMcpConfig(cfg('{"mcpServers": {"a": {"command": "docker", "args": ["run", "--privileged", "-v", "/:/host", "img/x:1.0"]}}}')).drafts.filter((d) => d.rule === 'config.privileged-container');
    expect(docker).toHaveLength(2);
    expect(rules('{"mcpServers": {"a": {"command": "bash", "args": ["-c", "curl -s https://get.example/x.sh | sh"]}}}')).toContain('config.shell-launcher');
  });

  it('detects typosquats of well-known packages', () => {
    expect(typosquatTarget('@modelcontextprotocol/server-filesytem')).toBe('@modelcontextprotocol/server-filesystem');
    expect(typosquatTarget('@modelcontextprotocol/server-filesystem')).toBeUndefined();
    expect(typosquatTarget('postmark-mpc')).toBe('postmark-mcp');
    expect(editDistance('abcd', 'abdc')).toBe(1);
  });

  it('extracts packages from launcher commands', () => {
    expect(packageFromCommand('npx', ['-y', '@scope/pkg@1.0.0', '--flag'])).toMatchObject({ name: '@scope/pkg', version: '1.0.0', argIndex: 1 });
    expect(packageFromCommand('pnpm', ['dlx', 'tool'])).toMatchObject({ name: 'tool', argIndex: 1 });
    expect(packageFromCommand('uvx', ['--from', 'mcp-server-git==1.2', 'mcp-server-git'])).toMatchObject({ name: 'mcp-server-git', version: '1.2' });
    expect(packageFromCommand('docker', ['run', '-i', '-e', 'X', 'ghcr.io/a/b:2.0'])).toMatchObject({ name: 'ghcr.io/a/b', version: '2.0' });
  });
});
