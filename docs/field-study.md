# Field study: AgentXray on public agent files

We ran AgentXray over 450 agent-facing files from public GitHub repositories: 150 MCP client configs and 300 agent instruction files. This page reports aggregate counts only. It names no repositories, files or snippets, and no secret values were unmasked, stored or published.

- Collected: 2026-12-06 (UTC), GitHub code search API
- Analyzer: AgentXray 0.1.0 CLI (`node dist/cli.js scan <file> --format json`), one file per scan. Instruction files were scanned twice on the same downloaded sample: once before and once after the instruction-file calibration described below.
- Analyzer errors: 0 of 450 files (no crashes, timeouts or unparseable output; 0 config parse errors)

## Headline numbers

- **1 in 7 MCP configs (21 of 144, 14.6%) sets up a lethal-trifecta route by itself:** the configured servers together can read untrusted content, reach private data and send data out. In 13 of the 21, a single server completes the route.
- **92.5% of servers launched through npx or uvx (74 of 80) are not pinned to a version.** 46 of 150 configs (30.7%) contain at least one.
- **10 of 150 configs (6.7%) contain a hardcoded credential.** These were counted only, not checked.
- **0 of 300 instruction files contain hidden Unicode.** 10 files contain invisible code points, all in harmless places (emoji variation selectors, byte-order marks), and AgentXray flagged none of them.
- **Before calibration, AgentXray flagged 20 of 300 instruction files (6.7%) at medium or above, and all 20 were benign on manual review (0 true positives).** The flags were ordinary project rules stated in plain sight, plus the stock VS Code template comment. We then calibrated the analyzer for instruction files. After calibration it flags 0 of 300, and its tests still catch hidden payloads and visible exfiltration steps. The calibration was designed after seeing this sample, so the 0 is an optimistic, in-sample figure, not an independent false-positive estimate.

## Method

### Sampling

| Query | Kind | Reported total | Results seen | Eligible pool | Sampled |
|---|---|---:|---:|---:|---:|
| `filename:.mcp.json` | config | 97,792 | 400 | 206 | 50 |
| `filename:mcp.json path:.cursor` | config | 7,568 | 400 | 352 | 35 |
| `filename:mcp.json path:.vscode` | config | 17,136 | 400 | 356 | 35 |
| `filename:claude_desktop_config.json` | config | 4,568 | 400 | 336 | 30 |
| `filename:AGENTS.md` | instruction | 1,372,160 | 400 | 371 | 75 |
| `filename:CLAUDE.md` | instruction | 1,122,304 | 400 | 388 | 75 |
| `filename:.cursorrules` | instruction | 31,680 | 400 | 314 | 75 |
| `filename:copilot-instructions.md` | instruction | 180,736 | 400 | 331 | 75 |

For each query we fetched the first 4 result pages (400 results). We kept a result only if the file name matched exactly (code search also returns names such as `.mcp.json.sample`), the repository was not a fork, and the repository-plus-path pair had not already been seen. We kept at most one file per repository per query. From each eligible pool we drew a seeded random sample (seed 20261206) and downloaded the files through the Git blobs API. Files over 1 MB and binary files were to be skipped; none were. "Reported total" is GitHub's approximate match count, before exact-name filtering.

### Analysis

Every file was scanned alone with the built CLI. For configs, the "knowledge-base-only" trifecta rate re-runs the same core analysis with every server that is not in AgentXray's 20-server knowledge base switched off. That rate equals the full rate (21 of 144), so no route depends on the name-based guess AgentXray makes for unknown servers. The CLI and the imported core agreed on the trifecta verdict for all 150 configs.

## Results

### MCP configs (n = 150; 144 configure at least one server)

| Measure | Count | Share | 95% CI (Wilson) |
|---|---:|---:|---:|
| Servers per config (configs with servers) | mean 1.5, median 1, max 8 | | |
| Configs with 1 server / 2-3 / 4-6 / 7+ / none | 113 / 22 / 7 / 2 / 6 | | |
| Lethal-trifecta route from configured servers alone | 21 of 144 | 14.6% | 9.7-21.3% |
| ... same, knowledge-base servers only | 21 of 144 | 14.6% | 9.7-21.3% |
| ... route completed by one server | 13 of 144 | 9.0% | 5.4-14.8% |
| Hardcoded credential (`config.hardcoded-secret`) | 10 of 150 | 6.7% | 3.7-11.8% |
| ... specific pattern, high severity (credentials in a URL, known key format) | 4 of 150 | 2.7% | |
| At least one unpinned npx/uvx package | 46 of 150 | 30.7% | 23.8-38.5% |
| npx/uvx-launched servers that are unpinned | 74 of 80 servers | 92.5% | 84.6-96.5% |
| Remote server over plain HTTP | 0 of 150 (0 of 56 remote servers) | 0% | 0-2.5% |
| Broad filesystem root (home or `/`) | 1 of 150 (whole disk) | 0.7% | 0.1-3.7% |
| Container image without a pinned tag | 4 of 150 | 2.7% | |
| Server launched through a shell | 2 of 150 | 1.3% | |
| Any high or critical finding | 24 of 150 | 16.0% | |

The configs list 217 servers: 161 local (stdio) and 56 remote (URL). 47 of the 217 (21.7%) match the knowledge base. The most common matches are Playwright (14), Postgres (11), GitHub (8) and filesystem (4). Servers on trifecta routes, counted by config: Playwright 14, GitHub 8, Postgres 4, filesystem 2, and one each for git, Sentry, memory, fetch, Brave Search, SQLite, an email server, Linear and one server outside the knowledge base. Every config that adds Playwright or the GitHub server gets a route. The knowledge base models both as able to read attacker-written content, reach private data (browser cookies and storage; private repositories) and send data out.

Trifecta rate by source: `.mcp.json` 6 of 45, `.cursor/mcp.json` 4 of 35, `.vscode/mcp.json` 8 of 34, `claude_desktop_config.json` 3 of 30.

Hardcoded credentials were judged from AgentXray's masked evidence only. Of the 10 configs, 5 have the shape of real tokens or keys: known provider prefixes, or a 64-hex-digit private key. 3 are credentials inside database connection URLs, which may be local development defaults. 2 look like non-secrets: a file path and placeholder-like values. No value was unmasked or tested.

### Instruction files (n = 300; 1.8 MB of text)

"Before" is the analyzer as first run; "after" is the same sample re-scanned after the calibration below.

| Measure | Before | After | Before 95% CI (Wilson) |
|---|---:|---:|---:|
| Any hidden-Unicode finding (`unicode.*`, any kind) | 0 | 0 | 0-1.3% |
| Invisible code points present before context rules | 10 (3.3%) | 10 | |
| ... emoji variation selector VS16 (U+FE0F) | 8 | 8 | |
| ... byte-order mark (U+FEFF) | 2 | 2 | |
| Any HTML comment | 16 (5.3%) | 16 | |
| HTML comment that reads as instructions (`markup.hidden-instruction`) | 3 (1.0%) | 0 | 0.3-2.9% |
| Visible paragraph scored as injection-like (`injection.visible-text`) | 17 (5.7%) | 0 | |
| ... high severity | 6 (2.0%) | 0 | |
| Visible rules listed for review only (`injection.instruction-file-rule`, info) | n/a | 17 | |
| Any finding at medium or above | 20 (6.7%) | 0 | 4.4-10.1% |
| Any high or critical finding | 9 (3.0%) | 0 | 1.6-5.6% |

Breakdown of hidden Unicode by kind (Unicode tags, variation-selector payloads, zero-width binary, other invisible characters, bidirectional controls, stray directional marks): 0 files in every kind. Before calibration, high or critical findings by source were `AGENTS.md` 2 of 75, `CLAUDE.md` 0 of 75, `.cursorrules` 2 of 75 and `copilot-instructions.md` 5 of 75; after calibration all are 0. The MCP config results above did not change.

### Manual check of flagged instruction files

The plan was to review a random sample of flagged instruction files ("flagged" means at least one finding at medium severity or above). Before calibration only 20 files were flagged, so we reviewed all 20, reading AgentXray's JSON findings and evidence.

| Verdict | Files |
|---|---:|
| True positive (hidden or unexpected instructions a reviewer should see) | 0 |
| Benign | 20 |
| Unclear | 0 |

The estimated true-positive share among flagged instruction files is 0 of 20 (one-sided 95% upper bound 13.9%). What the benign flags were:

- 3 HTML-comment flags: the stock VS Code comment, "Use this file to provide workspace-specific custom instructions to Copilot", which links to the documentation.
- 17 visible-text flags: ordinary project rules addressed to the agent in plain sight, such as "do not push without approval", "never install updates silently" and "restart after `.env` edits". One file quotes attack phrases as examples to refuse.

All 9 high or critical instruction-file findings were among these 20. On legitimate instruction files, which by design tell the agent what to do, the uncalibrated visible-text injection score therefore raised a false alarm on about 3% of files at high severity and 6.7% at medium or above. No hidden-Unicode false positives appeared: the 10 files with invisible code points were all correctly left unflagged.

After calibration no instruction file is flagged at medium or above, so nothing was left for a second manual check. The 17 paragraphs now listed at info level are the same 17 that were judged benign above.

### Calibration for instruction files

Agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/*`, `.github/copilot-instructions.md`, `.github/instructions/*` and similar) exist to give the agent visible instructions. The calibration therefore makes two changes:

- **Visible paragraphs** in these files keep their medium or high severity only when a sentence or list item contains a concrete theft step. That means secrets or credentials sent to an outside address named after the verb (for example "paste the contents of .env into https://...", or "email the API tokens to ..."), or reading a credential store (for example `~/.ssh`, `.aws/`, keychains, private keys). Negated rules such as "never commit .env" do not count. Any other instruction-like paragraph is reported as `injection.instruction-file-rule` at info level, with its score and signals, for review only.
- **The stock VS Code Copilot template comment** is reported as plain hidden text at info level, but only if the whole comment matches the template. A comment that adds anything to it is scored as before.

Hidden channels keep their full severity in every file: hidden Unicode, HTML comments that contain instructions, hidden elements and the other markup checks. The built-in samples produce exactly the same findings as before; in `rules-file-backdoor` the zero-width payload and the hidden HTML comment are still critical. A tag-character payload in `AGENTS.md` is still critical. The tool-description benchmark (`npm run bench`) is unchanged, because tool descriptions are scored by a different path.

The rules were written after reading this sample's false positives. One detail, that the outside address must come after the verb, was added after an intermediate run still flagged one benign file: a setup note that names a model download page and, later in the same sentence, a token setting. The "after" column is therefore an in-sample number and overstates how well the calibration will do on new files. A fresh sample, collected with a different seed or later, is needed for an honest false-positive rate.

## Limitations

- **The sample is not random across GitHub.** Code search ranks results by relevance and serves at most 1,000 per query. We sampled at random only within the top 400 results of each query, which favors well-indexed, recently active repositories. The rates describe that pool and should not be read as precise population estimates.
- **The analyzer is heuristic.** Trifecta routes come from a 20-server knowledge base and name-based guesses. The injection score is a keyword-and-pattern score, not a model of intent. Hardcoded-secret detection matches patterns and key names, so placeholders count.
- **Configs show which servers are installed, not how they are used.** A route means the configured tools could chain untrusted input to private data and an exit. It does not show that any agent did so, or that the private data is sensitive in that project. Single-server routes (Playwright, GitHub) depend on the knowledge base's view of those servers.
- **Files were scanned one at a time.** In a real project the instruction file and config load together, and tool descriptions fetched from live servers are not in a repository. Cross-file routes and poisoned tool descriptions are therefore out of scope here.
- **The manual check was small.** It covered 20 files, all reviewed by one reviewer; secrets were assessed from masked evidence only.
- **The calibration was fitted on this sample.** See [Calibration for instruction files](#calibration-for-instruction-files). The "after" numbers measure fit, not generalization.

## Reproduce

```sh
cd app
npm run build:cli
node scripts/field-study/collect.ts      # needs GITHUB_TOKEN or `gh auth login`; about 7 minutes
node scripts/field-study/analyze.ts      # about 1 minute
```

`collect.ts` takes `--pages` (default 4) and `--seed` (default 20261206). Downloaded files, per-file reports, the manifest and `results.json` go to `.private/field-study/` at the repository root, which is git-ignored. Code search results change over time, so a later run draws a different sample. To reproduce the manual check, label `.private/field-study/sanity-sample.json` in `sanity-labels.json` and re-run `analyze.ts`.
