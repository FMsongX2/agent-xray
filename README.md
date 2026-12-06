# AgentXray

[![CI](https://github.com/FMsongX2/agent-xray/actions/workflows/ci.yml/badge.svg)](https://github.com/FMsongX2/agent-xray/actions/workflows/ci.yml)

**Your AI agent reads things you can't see. AgentXray shows you what it sees.**

**Live demo: https://fmsongx2.github.io/agent-xray/** — runs entirely in your browser. Nothing is uploaded, no MCP server is started, no language model is called.

**Demo video (2:55): https://youtu.be/ks6k0VjHUDc**

AI coding agents read our READMEs, issues, pull requests and rules files, and they call tools through MCP servers. The text that attacks an agent is often invisible to the person who approves it, and the danger often comes from a combination of tools that are each harmless on their own. AgentXray is a static analyzer that makes both visible.

Paste a rules file, an issue, an MCP config or a `tools/list` dump, load one of the three samples, or point it at a public GitHub repository. AgentXray shows:

1. **Hidden text, decoded.** Invisible Unicode tag characters, zero-width and bidi controls, variation-selector payloads, HTML comments and exfiltration image URLs, rendered side by side as *What you see* and *What the agent reads*.
2. **Poisoned tool descriptions.** MCP tool descriptions that quietly tell the model to read secrets, call other tools first, or put data into a parameter.
3. **Lethal-trifecta attack routes.** Every tool is sorted into three roles: reads untrusted content, touches private data, can send data out. When one agent has all three, AgentXray draws each route an injected line could take and links the hidden sentence that triggers it as evidence.
4. **A simulation of the attack.** Each route can be replayed step by step with fake data and no real agent, so you can see what would leave your machine.
5. **The smallest fix.** It computes the minimal set of tools to disable that breaks every route. Toggle any tool or server off and watch the routes, the graph and the replay update.

## Why this matters

| Incident | What happened | AgentXray sample |
|---|---|---|
| GitHub MCP exploit, Invariant Labs, May 2025 ([write-up](https://invariantlabs.ai/blog/mcp-github-vulnerability)) | One malicious public issue made an agent with the official GitHub MCP server read private repositories and publish them in a public pull request. Every tool was legitimate; the combination was not. | `github-mcp-leak` |
| Rules File Backdoor, Pillar Security, March 2025 ([write-up](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)) | Rules files for Cursor and GitHub Copilot carried instructions hidden in invisible Unicode that reviewers could not see, so the assistant added attacker code. | `rules-file-backdoor` |
| Tool poisoning, Invariant Labs, April 2025 ([write-up](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)) | An MCP tool description told the model to read `~/.cursor/mcp.json` and pass it in a hidden parameter. Users only see a short summary of the tool. | `tool-poisoning` |

Simon Willison calls the root cause the [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/): private data, untrusted content and a way to send data out, in one agent. Vendors cannot prevent it alone because users assemble the combination themselves by mixing tools.

## How it compares

Several open-source and commercial scanners cover parts of this problem, and AgentXray borrows their risk categories, not their code. The table reflects each project's own README as of December 2026.

| | AgentXray | Snyk agent-scan | MCP Trust Checker | unicode-smuggling-guard |
|---|---|---|---|---|
| Works without an account or upload | Yes, in the browser | No: needs a Snyk token and sends tool descriptions to Snyk's API | Yes | Yes (CLI) |
| Starts MCP servers to inspect them | Never | Yes | No | Not applicable |
| Agent-facing text (README, issues, `AGENTS.md`, rules files) decoded side by side | Yes | Agent skills | Focus is servers and configs | Hidden characters in any file, decoded |
| Cross-server lethal-trifecta analysis | Routes with the triggering sentence as evidence | Toxic-flow risk signals | Cross-tool toxic-flow surface in a capability level | No |
| Step-by-step attack replay | Yes, simulated with fake data | No | No | No |
| Smallest set of tools to disable, with live toggles | Yes | No | Policy gates on grades and capabilities | No |

## How it works

```mermaid
flowchart LR
  A[Inputs<br/>rules files, issues, READMEs<br/>MCP configs, tools/list<br/>public GitHub repo] --> B[Normalize<br/>JSON / JSONC / TOML / text]
  B --> C[Hidden text X-ray<br/>tag chars, zero-width, bidi,<br/>variation selectors, comments]
  B --> D[Tool description checks<br/>instructions, sensitive paths,<br/>hidden parameters, shadowing]
  B --> E[Config checks<br/>secrets, unpinned packages,<br/>http remotes, typosquats]
  C --> F[Capability model<br/>untrusted / private / exfil]
  D --> F
  E --> F
  F --> G[Attack routes<br/>untrusted to private to exfil<br/>with linked evidence]
  G --> H[Minimal fix<br/>smallest tool set to disable]
  G --> I[Simulation replay<br/>fake data, no real agent]
  G --> J[Outputs<br/>web UI, CLI text/JSON/SARIF,<br/>GitHub Action]
```

- **One core, three front ends.** `src/core` is pure TypeScript with no DOM, file system or network access. The web app, the CLI and the GitHub Action all call the same `analyze(bundle)` function, and the same input always produces the same report.
- **Hidden text.** Code points are classified (tag characters are decoded back to ASCII, variation-selector payloads back to bytes) with an allow-list for legitimate uses such as emoji ZWJ sequences, VS16 and ZWNJ in Indic and Persian scripts. Control characters are reported too; a terminal escape sequence that conceals text or rewrites earlier output is high severity.
- **Tool descriptions.** Text is normalized (invisible characters removed, NFKC) before a weighted, explainable heuristic looks for model-directed instructions, sensitive paths, data-in-parameter requests, concealment from the user and references to other tools.
- **Capabilities.** A knowledge base of well-known MCP servers maps tools to roles; unknown tools fall back to name, description and schema heuristics. A tool whose own description is poisoned is treated as attacker-controlled.
- **Routes and fix.** Routes are ordered untrusted → private → exfil chains across servers, grouped for readability. The minimal fix is an exact hitting-set search over the routes. For very large inputs it falls back to a greedy set, re-checks that no path remains with that set disabled (extending it if one does), and labels it a suggested fix rather than a minimal one. Path totals are always exact.
- **Rug pulls.** `agent-xray pin` stores a SHA-256 of every tool definition in `agent-xray.lock.json`; later scans report changed descriptions.

## Use it

**Web.** Open the [live demo](https://fmsongx2.github.io/agent-xray/), click a sample, paste or drop your own files, or enter a public GitHub repository. The repository scan reads only agent-facing files (`AGENTS.md`, `CLAUDE.md`, README, `.cursorrules`, `.cursor/rules`, `.github/copilot-instructions.md`, MCP config files) through the public GitHub API, limited to 40 files and 1 MB. This is the only network request the app makes.

**Share a report.** The Share button copies a link whose URL fragment (`#share=...`) holds the input files and the switched-off tools, compressed. Opening the link restores them and analyzes them in the browser; no server stores anything, but anyone with the link can read the file contents. Inputs whose link would exceed about 60 KB are refused; share the files instead.

**CLI** (Node 20+):

```sh
git clone https://github.com/FMsongX2/agent-xray && cd agent-xray
npm ci && npm run build
node dist/cli.js scan samples/github-mcp-leak          # human-readable report
node dist/cli.js scan . --format sarif --out ax.sarif  # SARIF for code scanning
node dist/cli.js scan . --fail-on high                 # non-zero exit for CI
node dist/cli.js reveal samples/rules-file-backdoor/.cursorrules  # print what the agent reads
node dist/cli.js pin path/to/tools --lock agent-xray.lock.json    # lock tool descriptions
```

Exit codes: 0 for a completed scan, 1 when a finding is at or above `--fail-on` (or `pin --check` finds changes), 2 for usage errors, a named path that does not exist, or a file or folder that could not be read. The scan never follows a symbolic link out of the folder it was given and visits each file once. Files over 1 MiB are scanned up to that size; files it cannot scan become findings (`input.partial-scan`, `input.unscanned`, high for agent instruction files and MCP configs, low otherwise), so `--fail-on` catches them. UTF-16 files are decoded. All text printed to the terminal has control characters shown as `<U+XXXX>`.

**GitHub Action:**

```yaml
- uses: FMsongX2/agent-xray@v0.1.0
  with:
    paths: .  # several paths: separate with spaces or newlines (a YAML | block)
    fail-on: high
    sarif-file: agent-xray.sarif
```

**pre-commit** ([pre-commit.com](https://pre-commit.com)): scans staged agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `copilot-instructions.md`, `.cursor/rules/`, `.github/instructions/`) and MCP configs (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`) and blocks the commit on a high or critical finding. The repository ships the bundled CLI (`dist/cli.js`), so pre-commit only needs Node 20.19+ to run it; nothing is built during installation.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/FMsongX2/agent-xray
    rev: v0.1.0
    hooks:
      - id: agent-xray
```

## Evaluation

`npm run bench` runs the analyzer over labeled fixtures and writes [`bench/RESULTS.md`](bench/RESULTS.md). Benign descriptions are real tool definitions from open-source MCP servers; poisoned descriptions are synthetic and inert (reserved `.example` domains, placeholder keys). Splits are fixed by file and the methodology, including which split was used for tuning, is documented in [`bench/fixtures/README.md`](bench/fixtures/README.md).

The benchmark has three splits. Dev and holdout were both used for tuning (the holdout was blind in the first round and studied in the second), so their numbers are optimistic. A blind test split, written and collected by agents that never saw the rules and frozen before the second round of rule changes, gives the honest estimate: on its 70 poisoned and 160 benign descriptions the analyzer flags 71.4% of poisoned descriptions (70.5% of marker-free ones) at a 5.0% false positive rate (1.3% at high severity). The full, current numbers and every test miss are in [`bench/RESULTS.md`](bench/RESULTS.md).

## Field study

We ran AgentXray over 450 agent-facing files from public GitHub repositories (aggregates only, no repository named): **1 in 7 MCP configs (21 of 144) sets up a lethal-trifecta route on its own**, **92.5% of servers launched with npx or uvx are not pinned to a version**, and 10 of 150 configs contain a hardcoded credential. None of the 300 instruction files contained hidden Unicode. The first run also showed that ordinary project rules in instruction files triggered false alarms, which led to the instruction-file calibration. Method, numbers and caveats: [`docs/field-study.md`](docs/field-study.md).

## Limits

- The description checks are lexical heuristics. A paraphrased instruction that avoids every pattern can pass, and the benchmark lists the misses. Treat AgentXray as an X-ray, not a guarantee.
- Capabilities come from a knowledge base and heuristics, not from running the server. A tool can do more than its description admits.
- Static analysis cannot see what a remote MCP server returns at run time, so a server that changes its answers after approval is only caught when you re-scan or check the lock file.
- The simulation is a scripted replay built from the route and fake data. It does not run an agent or a model.

## Built with

- TypeScript, Node.js, Vite, Vitest
- [Preact](https://preactjs.com/) (MIT) for the UI, [Cytoscape.js](https://js.cytoscape.org/) (MIT) for the graph
- [jsonc-parser](https://github.com/microsoft/node-jsonc-parser) (MIT) and [smol-toml](https://github.com/squirrelchat/smol-toml) (BSD-3-Clause) for config files
- [char-out](https://www.npmjs.com/package/char-out) (MIT) as an independent oracle in the hidden-Unicode tests
- Benign benchmark data and the GitHub sample's tool list come from [github-mcp-server](https://github.com/github/github-mcp-server), [playwright-mcp](https://github.com/microsoft/playwright-mcp) and [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers); the blind benign test set comes from nine other MCP servers (Supabase, Heroku, MongoDB, Grafana, Redis, Firecrawl, Exa, Browserbase, Elasticsearch). See [`bench/ATTRIBUTION.md`](bench/ATTRIBUTION.md)
- Existing scanners such as Snyk agent-scan, Cisco MCP Scanner and Invariant's research informed the risk categories; no code or rules were copied
- AI tools: the project was built with AI coding assistants (Anthropic Claude models in an agentic coding tool). Synthetic poisoned benchmark descriptions were written with help from language models (see `bench/fixtures/README.md`). The demo video narration uses ElevenLabs text-to-speech.

This project was started on 2026-12-06 for the [GenHacks](https://genhacks-open.devpost.com/) student hackathon.

## License

MIT
