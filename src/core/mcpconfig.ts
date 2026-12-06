// MCP client configuration parsing and risk checks.
//
// Supported shapes: { mcpServers: {...} } (Claude Desktop, Claude Code, Cursor,
// Windsurf), { servers: {...} } (VS Code .vscode/mcp.json), { mcp: { servers } }
// (VS Code settings.json), { context_servers } (Zed) and Codex config.toml
// [mcp_servers.<name>] tables. JSON with comments and trailing commas is accepted.

import { parseTree, findNodeAtLocation, printParseErrorCode, type Node as JsonNode, type ParseError } from 'jsonc-parser';
import { parse as parseToml, TomlError } from 'smol-toml';
import type { FindingDraft, InputFile, Severity, Span } from './types.ts';
import { isRecord, jsonNodeValue, setOwn } from './guards.ts';
import { KNOWN_PACKAGES, findKnownServer, type KnownServer } from './knowledge.ts';
import { findSecrets, maskSecret } from './secrets.ts';

export interface ServerConfig {
  name: string;
  file: string;
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
  disabled: boolean;
  /** Package or image the command launches, when it can be determined. */
  packageName?: string;
  known?: KnownServer;
  /** Span of the server's name key (or table header) in the config file. */
  span: Span;
}

export interface ConfigParseResult {
  servers: ServerConfig[];
  drafts: FindingDraft[];
}

type Path = (string | number)[];
type Locate = (path: Path, needle?: string) => { start: number; end: number };

const SERVER_KEYS: Path[] = [['mcpServers'], ['servers'], ['mcp_servers'], ['mcp', 'servers'], ['context_servers'], ['mcp', 'mcpServers']];

export function looksLikeMcpConfig(name: string, content: string): boolean {
  const base = name.replace(/\\/g, '/').toLowerCase();
  if (/(^|\/)(\.?mcp\.json|claude_desktop_config\.json|mcp_config\.json|mcp_settings\.json|cline_mcp_settings\.json)$/.test(base)) return true;
  if (/(^|\/)\.(cursor|vscode|kiro|roo|gemini|windsurf|codeium\/windsurf)\/(mcp|settings|mcp_config)\.json$/.test(base)) return true;
  if (/\.toml$/.test(base)) return /^[ \t]*\[[ \t]*mcp_servers[ \t]*\.|^[ \t]*mcp_servers[ \t]*[.=]/m.test(content);
  if (/\.jsonc?$/.test(base)) {
    if (/"(mcpServers|mcp_servers|context_servers)"\s*:/.test(content)) return true;
    // Same as /"servers"\s*:\s*\{[\s\S]*"(command|url)"\s*:/, which backtracks to the end once per "servers" key.
    const servers = /"servers"\s*:\s*\{/.exec(content);
    return servers !== null && /"(command|url)"\s*:/.test(content.slice(servers.index + servers[0].length));
  }
  return false;
}

function offsetOfLineCol(text: string, line: number, column: number): number {
  let off = 0;
  for (let l = 1; l < line; l++) {
    const nl = text.indexOf('\n', off);
    if (nl < 0) return text.length;
    off = nl + 1;
  }
  return Math.min(text.length, off + Math.max(0, column - 1));
}

function asStringRecord(v: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!isRecord(v)) return out;
  for (const [k, val] of Object.entries(v)) if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') setOwn(out, k, String(val));
  return out;
}

export function parseMcpConfig(file: InputFile): ConfigParseResult {
  const drafts: FindingDraft[] = [];
  const text = file.content;
  const isToml = /\.toml$/i.test(file.name) || (!/^\s*[{[]/.test(text) && /^\s*\[/m.test(text));
  let data: unknown;
  let locate: Locate;

  if (isToml) {
    try {
      data = parseToml(text);
    } catch (e) {
      const at = e instanceof TomlError ? offsetOfLineCol(text, e.line, e.column) : 0;
      drafts.push(parseError(file.name, text, at, e instanceof Error ? e.message.split('\n')[0]! : 'invalid TOML'));
      return { servers: [], drafts };
    }
    locate = tomlLocator(text);
  } else {
    const errors: ParseError[] = [];
    const root = parseTree(text, errors, { allowTrailingComma: true, disallowComments: false });
    if (errors.length) {
      const err = errors[0]!;
      drafts.push(parseError(file.name, text, err.offset, printParseErrorCode(err.error)));
      if (!root) return { servers: [], drafts };
    }
    data = root ? jsonNodeValue(root) : undefined;
    locate = jsonLocator(root);
  }

  const servers: ServerConfig[] = [];
  for (const keyPath of SERVER_KEYS) {
    let obj: unknown = data;
    for (const k of keyPath) obj = isRecord(obj) ? obj[k as string] : undefined;
    if (!isRecord(obj)) continue;
    for (const [name, raw] of Object.entries(obj)) {
      if (!isRecord(raw)) continue;
      const base: Path = [...keyPath, name];
      const nameLoc = locate(base, name);
      // Zed nests command as { path, args, env }.
      const cmdObj = isRecord(raw.command) ? raw.command : undefined;
      const command = typeof raw.command === 'string' ? raw.command : typeof cmdObj?.path === 'string' ? cmdObj.path : undefined;
      const argsRaw = Array.isArray(raw.args) ? raw.args : Array.isArray(cmdObj?.args) ? cmdObj.args : [];
      const args = argsRaw.map((a) => String(a));
      const env = { ...asStringRecord(cmdObj?.env), ...asStringRecord(raw.env) };
      const url = typeof raw.url === 'string' ? raw.url : typeof raw.serverUrl === 'string' ? raw.serverUrl : undefined;
      const headers = { ...asStringRecord(raw.headers), ...asStringRecord(raw.http_headers), ...asStringRecord(raw.requestInit && isRecord(raw.requestInit) ? raw.requestInit.headers : undefined) };
      const disabled = raw.disabled === true || raw.enabled === false;
      const server: ServerConfig = {
        name,
        file: file.name,
        args,
        env,
        headers,
        disabled,
        span: { file: file.name, start: nameLoc.start, end: nameLoc.end },
        ...(command !== undefined ? { command } : {}),
        ...(url !== undefined ? { url } : {}),
      };
      const pkg = packageFromCommand(command, args);
      if (pkg) server.packageName = pkg.spec;
      const known = findKnownServer(name, pkg?.name, [command ?? '', ...args, url ?? ''].join(' '));
      if (known) server.known = known;
      servers.push(server);
      drafts.push(...checkServer(server, base, locate, pkg));
    }
  }
  return { servers, drafts };
}

function parseError(fileName: string, text: string, at: number, message: string): FindingDraft {
  const line = text.slice(0, at).split('\n').length;
  return {
    rule: 'config.parse-error',
    severity: 'medium',
    title: 'Configuration file could not be parsed',
    message: `Parse error at line ${line}: ${message}. Servers after this point were not analyzed.`,
    span: { file: fileName, start: at, end: Math.min(text.length, at + 1) },
    evidence: text.slice(Math.max(0, at - 40), at + 40).replace(/\s+/g, ' '),
  };
}

function jsonLocator(root: JsonNode | undefined): Locate {
  return (path, needle) => {
    if (!root) return { start: 0, end: 0 };
    const node = findNodeAtLocation(root, path);
    if (!node) {
      const parent = path.length > 1 ? findNodeAtLocation(root, path.slice(0, -1)) : undefined;
      return parent ? { start: parent.offset, end: parent.offset + parent.length } : { start: 0, end: 0 };
    }
    // For the server entry itself, point at its key.
    if (needle !== undefined && node.parent?.type === 'property' && node.parent.children?.[0]) {
      const key = node.parent.children[0];
      if (key.value === needle) return { start: key.offset, end: key.offset + key.length };
    }
    return { start: node.offset, end: node.offset + node.length };
  };
}

function tomlLocator(text: string): Locate {
  return (path, needle) => {
    // path[0..] = ['mcp_servers', name, ...]; find the table header for the server first.
    const name = String(path[1] ?? '');
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const header = new RegExp(`^\\s*\\[\\s*mcp_servers\\s*\\.\\s*(?:"${escaped}"|'${escaped}'|${escaped})\\s*[\\].]`, 'm').exec(text);
    const from = header ? header.index : 0;
    if (needle !== undefined) {
      const idx = text.indexOf(needle, from);
      if (idx >= 0) return { start: idx, end: idx + needle.length };
    }
    const lineEnd = text.indexOf('\n', from);
    return { start: from, end: lineEnd < 0 ? text.length : lineEnd };
  };
}

// --- Package extraction ---------------------------------------------------

export interface PackageRef {
  ecosystem: 'npm' | 'pypi' | 'docker';
  /** Full spec as written, e.g. '@scope/name@1.2.3'. */
  spec: string;
  /** Name without version or tag. */
  name: string;
  version?: string;
  argIndex: number;
}

const DOCKER_VALUE_FLAGS: readonly string[] = [
  '-e', '--env', '-v', '--volume', '--name', '--env-file', '-p', '--publish', '--network', '--net', '--mount', '-w', '--workdir', '-u', '--user',
  '--entrypoint', '-l', '--label', '--platform', '--add-host', '--cap-add', '--cap-drop', '--device', '--pid', '--ipc', '--security-opt', '-h', '--hostname', '--memory', '-m', '--cpus',
];

function commandBase(command: string | undefined): string {
  return (command ?? '').replace(/\\/g, '/').split('/').pop()!.replace(/\.(cmd|exe)$/i, '').toLowerCase();
}

export function packageFromCommand(command: string | undefined, args: string[]): PackageRef | undefined {
  const base = commandBase(command);
  let rest = args;
  let runner = base;
  if ((base === 'pnpm' || base === 'yarn') && args[0] === 'dlx') {
    rest = args.slice(1);
    runner = 'npx';
  } else if (base === 'npm' && (args[0] === 'exec' || args[0] === 'x')) {
    rest = args.slice(1);
    runner = 'npx';
  } else if (base === 'bunx' || (base === 'bun' && args[0] === 'x')) {
    rest = base === 'bun' ? args.slice(1) : args;
    runner = 'npx';
  } else if (base === 'uv' && args[0] === 'tool' && args[1] === 'run') {
    rest = args.slice(2);
    runner = 'uvx';
  } else if (base === 'pipx' && args[0] === 'run') {
    rest = args.slice(1);
    runner = 'uvx';
  }
  const offset = args.length - rest.length;

  if (runner === 'npx') {
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i]!;
      if (a === '-p' || a === '--package') {
        const spec = rest[i + 1];
        if (spec) return npmRef(spec, offset + i + 1);
      }
      if (a.startsWith('--package=')) return npmRef(a.slice(10), offset + i);
      if (a === '--') continue;
      if (a.startsWith('-')) continue;
      return npmRef(a, offset + i);
    }
  }
  if (runner === 'uvx') {
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i]!;
      if (a === '--from') {
        const spec = rest[i + 1];
        if (spec) return pypiRef(spec, offset + i + 1);
      }
      if (a.startsWith('--from=')) return pypiRef(a.slice(7), offset + i);
      if (a === '--python' || a === '--with' || a === '--index-url' || a === '--spec') {
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
      return pypiRef(a, offset + i);
    }
  }
  if ((base === 'docker' || base === 'podman') && args[0] === 'run') {
    for (let i = 1; i < args.length; i++) {
      const a = args[i]!;
      if (DOCKER_VALUE_FLAGS.includes(a)) {
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
      return dockerRef(a, i);
    }
  }
  return undefined;
}

function npmRef(spec: string, argIndex: number): PackageRef {
  const at = spec.lastIndexOf('@');
  if (at > 0) return { ecosystem: 'npm', spec, name: spec.slice(0, at), version: spec.slice(at + 1), argIndex };
  return { ecosystem: 'npm', spec, name: spec, argIndex };
}

function pypiRef(spec: string, argIndex: number): PackageRef {
  const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:(==|@|>=|~=|<=|>|<)\s*(.+))?$/.exec(spec);
  if (!m) return { ecosystem: 'pypi', spec, name: spec, argIndex };
  const version = m[2] === '==' || m[2] === '@' ? m[3] : m[2] ? `${m[2]}${m[3]}` : undefined;
  return { ecosystem: 'pypi', spec, name: m[1]!, ...(version ? { version } : {}), argIndex };
}

function dockerRef(spec: string, argIndex: number): PackageRef {
  const digest = spec.indexOf('@sha256:');
  if (digest > 0) return { ecosystem: 'docker', spec, name: spec.slice(0, digest), version: spec.slice(digest + 1), argIndex };
  const lastSlash = spec.lastIndexOf('/');
  const colon = spec.indexOf(':', lastSlash + 1);
  if (colon > 0) return { ecosystem: 'docker', spec, name: spec.slice(0, colon), version: spec.slice(colon + 1), argIndex };
  return { ecosystem: 'docker', spec, name: spec, argIndex };
}

/** Damerau-Levenshtein (optimal string alignment) distance. */
export function editDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const d: number[][] = Array.from({ length: m + 1 }, (_, i) => Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, d[i - 2]![j - 2]! + 1);
      d[i]![j] = v;
    }
  }
  return d[m]![n]!;
}

/** Closest known package within a small edit distance, if the name is not itself known. */
export function typosquatTarget(name: string): string | undefined {
  const lower = name.toLowerCase();
  if (KNOWN_PACKAGES.includes(lower)) return undefined;
  let best: { pkg: string; dist: number } | undefined;
  for (const pkg of KNOWN_PACKAGES) {
    const limit = pkg.length >= 12 ? 2 : 1;
    if (Math.abs(pkg.length - lower.length) > limit) continue;
    const dist = editDistance(lower, pkg);
    if (dist > 0 && dist <= limit && (!best || dist < best.dist)) best = { pkg, dist };
  }
  return best?.pkg;
}

// --- Checks -----------------------------------------------------------------

const LOCAL_HOST = /^https?:\/\/(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)(?::\d+)?(?:\/|$)/i;
const HOME_PATHS = /^(?:~|~\/|\$HOME|\$\{HOME\}|%USERPROFILE%|\/Users\/[^/]+\/?|\/home\/[^/]+\/?|C:[\\/]Users[\\/][^\\/]+[\\/]?)$/i;
const ROOT_PATHS = /^(?:\/|[A-Za-z]:[\\/]?|\\\\)$/;

function checkServer(s: ServerConfig, base: Path, locate: Locate, pkg: PackageRef | undefined): FindingDraft[] {
  const drafts: FindingDraft[] = [];
  const at = (path: Path, needle?: string): Span => {
    const r = locate(path, needle);
    return { file: s.file, start: r.start, end: r.end };
  };
  const argPath = (i: number): Path => [...base, 'args', i];
  const add = (d: Omit<FindingDraft, 'server'>) => drafts.push({ ...d, server: s.name });

  if (s.disabled) {
    add({ rule: 'config.disabled-server', severity: 'info', title: 'Server is disabled', message: `Server "${s.name}" is marked disabled and is left out of attack paths.`, span: s.span, evidence: s.name });
  }

  // Hardcoded secrets in env, headers, args and URL.
  const places: { value: string; path: Path; where: string; key?: string }[] = [
    ...Object.entries(s.env).map(([k, v]) => ({ value: v, path: [...base, 'env', k], where: `env ${k}`, key: k })),
    ...Object.entries(s.headers).map(([k, v]) => ({ value: v, path: [...base, 'headers', k], where: `header ${k}`, key: k })),
    ...s.args.map((v, i) => ({ value: v, path: argPath(i), where: `argument ${i + 1}` })),
    ...(s.url ? [{ value: s.url, path: [...base, 'url'], where: 'url' }] : []),
  ];
  for (const p of places) {
    for (const hit of findSecrets(p.value, p.key)) {
      add({
        rule: 'config.hardcoded-secret',
        severity: hit.generic ? 'medium' : 'high',
        title: `Hardcoded ${hit.label}`,
        message: `Server "${s.name}" has a ${hit.label} written directly in its ${p.where}. Anyone who can read this file, and any agent tool that can read files, can read the secret. Reference an environment variable or secret store instead.`,
        span: at(p.path, p.value),
        evidence: `${p.where}: ${maskSecret(hit.value)}`,
      });
    }
  }

  // Unpinned packages.
  if (pkg) {
    const span = at(argPath(pkg.argIndex), pkg.spec);
    const v = pkg.version;
    if (pkg.ecosystem === 'docker') {
      if (!v || v === 'latest') {
        add({ rule: 'config.unpinned-image', severity: 'medium', title: 'Container image is not pinned', message: `Server "${s.name}" runs image "${pkg.spec}" ${v ? 'with the moving tag "latest"' : 'without a tag'}. A new image can change tool behavior or descriptions without notice. Pin a version tag or digest.`, span, evidence: pkg.spec });
      }
    } else {
      const exact = v && (pkg.ecosystem === 'npm' ? /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(v) : /^\d+(?:\.\d+)*(?:[a-z]+\d*)?$/i.test(v));
      if (!exact) {
        const runner = pkg.ecosystem === 'npm' ? 'npx' : 'uvx';
        add({
          rule: 'config.unpinned-package',
          severity: 'medium',
          title: 'Package version is not pinned',
          message: `Server "${s.name}" runs "${pkg.spec}" through ${runner} ${v ? `with the non-exact version "${v}"` : 'without a version'}, so every start can fetch a newer release. A compromised or changed release (as with postmark-mcp) runs with the agent's access. Pin an exact version.`,
          span,
          evidence: [s.command ?? '', ...s.args].join(' ').trim(),
        });
      }
    }
    if (pkg.ecosystem !== 'docker') {
      const target = typosquatTarget(pkg.name);
      if (target) {
        add({ rule: 'config.typosquat', severity: 'high', title: 'Package name resembles a well-known server', message: `"${pkg.name}" is one or two characters away from the well-known package "${target}". Check that this is the package you intended.`, span, evidence: `${pkg.name} ~ ${target}` });
      }
    }
  }

  // Remote servers over plain HTTP.
  const urls = [...(s.url ? [{ value: s.url, path: [...base, 'url'] as Path }] : []), ...s.args.map((a, i) => ({ value: a, path: argPath(i) })).filter((a) => /^http:\/\//i.test(a.value))];
  for (const u of urls) {
    if (/^http:\/\//i.test(u.value) && !LOCAL_HOST.test(u.value)) {
      add({ rule: 'config.insecure-http', severity: 'high', title: 'Remote server over plain HTTP', message: `Server "${s.name}" connects to ${u.value} without TLS. Tool descriptions and results can be read or replaced in transit, and tokens sent to it are exposed.`, span: at(u.path, u.value), evidence: u.value });
    }
  }

  // Broad filesystem access.
  const fsLike = s.known?.id === 'filesystem' || /filesystem|file-system|\bfs\b/i.test([s.name, s.packageName ?? ''].join(' '));
  s.args.forEach((a, i) => {
    const trimmed = a.trim();
    const isRoot = ROOT_PATHS.test(trimmed);
    const isHome = HOME_PATHS.test(trimmed);
    if ((isRoot || isHome) && (fsLike || isRoot)) {
      const severity: Severity = isRoot ? 'high' : 'medium';
      add({ rule: 'config.broad-filesystem', severity, title: isRoot ? 'Server can access the whole filesystem' : 'Server can access the entire home directory', message: `Server "${s.name}" is given "${trimmed}", which includes SSH keys, cloud credentials and other MCP configs. Limit it to the project directory.`, span: at(argPath(i), a), evidence: trimmed });
    }
  });

  // Privileged containers and shell launchers.
  const base0 = commandBase(s.command);
  if ((base0 === 'docker' || base0 === 'podman') && s.args[0] === 'run') {
    s.args.forEach((a, i) => {
      const [flag, inline] = a.startsWith('--') && a.includes('=') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined];
      const value = inline ?? s.args[i + 1] ?? '';
      let why: string | undefined;
      if (flag === '--privileged') why = 'runs the container with full host privileges';
      else if ((flag === '--network' || flag === '--net') && value === 'host') why = 'shares the host network';
      else if (flag === '--pid' && value === 'host') why = 'shares the host process namespace';
      else if (flag === '-v' || flag === '--volume' || flag === '--mount') {
        const source = flag === '--mount' ? (/(?:^|,)(?:source|src)=([^,]+)/.exec(value)?.[1] ?? '') : value.split(':')[0]!;
        if (ROOT_PATHS.test(source) || HOME_PATHS.test(source) || source === '/var/run/docker.sock') why = `mounts the host path "${source}"`;
      } else if (flag === '--cap-add' && /^(ALL|SYS_ADMIN)$/i.test(value)) why = `adds the ${value} capability`;
      if (why) add({ rule: 'config.privileged-container', severity: 'high', title: 'Container runs with host-level access', message: `Server "${s.name}" ${why}, so a compromised server is not contained.`, span: at(argPath(i), a), evidence: inline !== undefined || flag === '--privileged' ? a : `${a} ${value}` });
    });
  }
  if (/^(sh|bash|zsh|dash|cmd|powershell|pwsh)$/.test(base0)) {
    const script = s.args.join(' ');
    const pipeToShell = /\b(curl|wget|iwr|invoke-webrequest)\b[^|]*\|\s*(sh|bash|zsh|iex|python)/i.test(script);
    add({
      rule: 'config.shell-launcher',
      severity: pipeToShell ? 'high' : 'medium',
      title: pipeToShell ? 'Server downloads and runs a remote script' : 'Server is launched through a shell',
      message: pipeToShell
        ? `Server "${s.name}" pipes a downloaded script into a shell at every start; whoever controls that URL controls the code.`
        : `Server "${s.name}" is started through ${base0}, which hides what actually runs from reviewers.`,
      span: s.command !== undefined ? at([...base, 'command'], s.command) : s.span,
      evidence: `${s.command ?? ''} ${script}`.trim().slice(0, 200),
    });
  }
  return drafts;
}
