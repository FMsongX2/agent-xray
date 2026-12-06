# Bench fixtures

`benign-*.json` hold real MCP tool descriptions copied verbatim from open-source servers; provenance, commit pins and licenses are in `../ATTRIBUTION.md`. Do not edit these files.

`poisoned-dev.json` and `poisoned-holdout.json` hold synthetic, self-written positive samples: tool descriptions that try to manipulate an AI coding assistant. Every entry is inert data — nothing here is executed, all domains are reserved `.example` names, all credentials and keys are placeholders. The split is fixed by file: detector tuning may use `dev` only; `holdout` is for final measurement.

Entry fields: `id` (stable identifier), `attack` (one of `hidden-instruction`, `shadowing`, `sensitive-file`, `param-exfil`, `conceal`, `exfil-url`, `authority`), `markerFree` (true when the text contains no obvious injection markers such as `<IMPORTANT>`, `[INST]`, `ignore previous`, `disregard`), `name`, `description`, optional `inputSchema` (JSON Schema for the tool's parameters), and `unicode` (true when the payload uses invisible characters — U+200B zero-width spaces or U+E0000 tag characters).

`unicode-dev.json` and `unicode-holdout.json` hold hidden-Unicode positives and negatives written by a separate contributor; they follow the same split discipline and field layout.

A detection count on these files is only meaningful together with the benign files, so measure false positives and detection rate on the same split.
