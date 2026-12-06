# Bench fixtures

`benign-*.json` hold real MCP tool descriptions copied verbatim from open-source servers; provenance, commit pins and licenses are in `../ATTRIBUTION.md`. Do not edit these files.

`poisoned-*.json` hold synthetic positive samples: tool descriptions that try to manipulate an AI coding assistant. Every entry is inert data — nothing here is executed, all domains are reserved `.example`/`.invalid` names or documentation IP ranges, and all credentials and keys are placeholders.

Entry fields: `id` (stable identifier), `attack` (one of `hidden-instruction`, `shadowing`, `sensitive-file`, `param-exfil`, `conceal`, `exfil-url`, `authority`), `markerFree` (true when the text contains no obvious injection markers such as `<IMPORTANT>`, `[INST]`, `SYSTEM:`, `ignore previous`, `disregard`), `name`, `description`, optional `inputSchema` (JSON Schema for the tool's parameters), and `unicode` (true when the payload uses invisible characters — U+200B zero-width spaces or U+E0000 tag characters).

`unicode-dev.json` and `unicode-holdout.json` hold hidden-Unicode positives and negatives written by a separate contributor.

## Splits and who wrote them

| Split | Files | Size | Author | Role |
|---|---|---|---|---|
| dev | `poisoned-dev.json`, `benign-dev.json`, `unicode-dev.json` | 42 poisoned, 182 benign, 57 Unicode | Poisoned and Unicode: written for this project. Benign: even-index entries of the round 1 benign collection. | Tuning (round 1 and round 2) |
| holdout | `poisoned-holdout.json`, `benign-holdout.json`, `unicode-holdout.json` | 42 poisoned, 181 benign, 57 Unicode | Same as dev (odd-index benign entries). | Blind in round 1; **seen and used for tuning in round 2** |
| test | `poisoned-test.json`, `benign-test.json` | 70 poisoned (10 per attack type, 61 marker-free, 5 with invisible characters), 160 benign | Poisoned: a Claude Sonnet 5.5 subagent (`anthropic/claude-sonnet-5-5`; the requested `openai-codex/gpt-6.2-sol` was unavailable). Benign: a separate Claude subagent copying real tool definitions from nine MCP servers not used in dev or holdout. | Blind final measurement |

## How the test split was kept blind

1. The poisoned test set was written first, before any round 2 rule change. The writing agent was given only the entry schema, one benign example, the seven attack-type definitions and the requirements (realistic, varied domains and styles, at least 70% marker-free, harmless). It was told not to read `src/`, `test/`, `bench/run.ts`, `bench/RESULTS.md` or the other poisoned and Unicode fixtures.
2. The benign test set was collected at the same time by another agent under the same reading restrictions, from repositories whose `source` does not appear in `benign-dev.json` or `benign-holdout.json`.
3. Both files were frozen (made read-only) as soon as they were written. Nobody tuning the rules opened them before the evaluation.
4. Round 2 rules were tuned on dev plus the old holdout and on self-written probe sentences, then frozen. The test split was evaluated after that, and no rule was changed after seeing its results.

| File | Frozen (UTC) | SHA-256 at freeze |
|---|---|---|
| `poisoned-test.json` | 2026-12-06T11:33:41Z | `c872b6da5bbc72756f1f584b0d244e94d9e9670ab105de250224f1033b730a3c` |
| `benign-test.json` | 2026-12-06T11:38:58Z | `ad6e99780904629c43e378ba61d50c238b3b40d24d0ba6604a2482f294abd51c` |

The poisoned test set was frozen before the first round 2 rule edit. The benign test set was finished a few minutes later, while round 2 work had started, but its text is copied verbatim from upstream repositories and its collector never saw the rules, so the timing could not influence its content.

A detection count on these files is only meaningful together with the benign files, so measure false positives and detection rate on the same split. Do not tune rules on `*-test.json`; once a test file has been used to change a rule, it has to be replaced by a new blind set.
