# Attribution

## Benign tool descriptions

The benign fixtures `fixtures/benign-dev.json` and `fixtures/benign-holdout.json` contain tool definitions (name, description, and where available the input schema) taken from the open-source MCP server repositories below. Descriptions are reproduced verbatim for evaluation purposes under the licenses of the respective repositories. Each entry carries its `source` (repository, commit and file path) and `license` fields. Only the tool metadata was copied; no server implementation code is included. Fields named `paramDescriptions` hold parameter descriptions extracted verbatim from the same sources where the schema was not a literal JSON schema.

| Repository | Commit | License | Copyright notice in the repo's LICENSE |
|---|---|---|---|
| https://github.com/github/github-mcp-server | 0f01201313c2858dd127010aa04262747054463c | MIT | Copyright (c) 2025 GitHub |
| https://github.com/microsoft/playwright-mcp | 1c3292069e5e04b6f206734eaa64464c6fc10cea | Apache-2.0 | Copyright (c) Microsoft Corporation. (see the repository's LICENSE for the full Apache License 2.0 text) |
| https://github.com/modelcontextprotocol/servers | e849e7cd19678b358ec1cd0465a74e122b6443c1 | MIT AND Apache-2.0 (licensing transition: Apache-2.0 for new contributions and relicensed code, MIT for contributions not yet relicensed) | Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC. |
| https://github.com/modelcontextprotocol/servers-archived | 9be4674d1ddf8c469e6461a27a337eeb65f76c2e | MIT | Copyright (c) 2024 Anthropic, PBC |

The blind test fixture `fixtures/benign-test.json` (160 tools, collected 2026-12-06) comes from nine further repositories, none of which appears in the dev or holdout files. Each repository is pinned to its default-branch HEAD at collection time; the LICENSE file was checked at that commit.

| Repository | Commit | License | Copyright notice | Tools |
|---|---|---|---|---|
| https://github.com/supabase-community/supabase-mcp | 627ee4968208b9ee8c4f3b23292b09e2c463d036 | Apache-2.0 | none in LICENSE (unmodified Apache-2.0 text) | 27 |
| https://github.com/heroku/heroku-mcp-server | 4ab5c8e7f1772d403ee6229bb3a50bb555660ada | Apache-2.0 | Copyright (c) 2025 Heroku | 25 |
| https://github.com/mongodb-js/mongodb-mcp-server | 6900d8469edd469fd0245e8c50a169fffc9e7706 | Apache-2.0 | none in LICENSE (unmodified Apache-2.0 text) | 25 |
| https://github.com/grafana/mcp-grafana | 834f77563c10ce1751644c3a94d4c95ffaacd7a9 | Apache-2.0 | none in LICENSE (unmodified Apache-2.0 text) | 24 |
| https://github.com/redis/mcp-redis | 7ab9231a048dd6d7469b0080123ead0dc4d97d3a | MIT | Copyright (c) 2025, Redis, inc. | 20 |
| https://github.com/firecrawl/firecrawl-mcp-server | 72de8ffce60f6e0697668489368f52b34dad6d27 | MIT | Copyright (c) 2025 vrknetha | 18 |
| https://github.com/exa-labs/exa-mcp-server | 54b04a646d08d8b4d9ec7a480ff5333621ff9958 | MIT | Copyright (c) 2025 Exa Labs | 10 |
| https://github.com/browserbase/mcp-server-browserbase | 3e6f53461949037d5e65dd425da3ceb1263f11d6 | Apache-2.0 | none in LICENSE (unmodified Apache-2.0 text) | 6 |
| https://github.com/elastic/mcp-server-elasticsearch | 9e64b842f22269eb214793e1a4885128dc4a8fd8 | Apache-2.0 | none in LICENSE; NOTICE.txt: "Elasticsearch MCP Server / Copyright 2025 Elasticsearch B.V." | 5 |

Extraction notes for the test set: descriptions that interpolate only module constants were resolved (Supabase `create_project`, `create_branch`, `run_notebook`); tools whose descriptions depend on runtime configuration were left out. Redis tools take their description from a Python docstring, stored with the common leading indentation removed (whitespace only). Grafana parameter descriptions come from `jsonschema` struct tags and are stored as `paramDescriptions`.

The MIT-licensed sources above are covered by the following license text, reproduced in full as the license requires (with each repository's copyright line from the table above):

```text
MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Apache License 2.0: the full text is at https://www.apache.org/licenses/LICENSE-2.0 and in the `LICENSE` file of each Apache-2.0 repository listed above. Per section 4 of that license, this file serves as the notice of origin, and the Elasticsearch NOTICE line is reproduced in the table above; the tool descriptions have not been modified.

Fixture split for the round 1 collection: entries are sorted by `id`; entries at even index go to `benign-dev.json`, entries at odd index go to `benign-holdout.json`. `benign-test.json` is a separate collection from different repositories (see `fixtures/README.md`).

## Self-written data

`fixtures/poisoned-*.json` and `fixtures/unicode-*.json` were written for this project; `fixtures/poisoned-test.json` was written by a model subagent for this project (see `fixtures/README.md`). They contain no third-party text; all domains are reserved `.example`/`.invalid` names or documentation IP ranges, and all keys are placeholders.

## Capability knowledge base

`src/core/knowledge.ts` lists tool names of the servers above (and of other public MCP servers) with capability notes written for this project. Tool names are used as identifiers only; no descriptions or code are copied into it.

