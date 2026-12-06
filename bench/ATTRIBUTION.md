# Attribution

## Benign tool descriptions

The benign fixtures `fixtures/benign-dev.json` and `fixtures/benign-holdout.json` contain tool definitions (name, description, and where available the input schema) taken from the open-source MCP server repositories below. Descriptions are reproduced verbatim for evaluation purposes under the licenses of the respective repositories. Each entry carries its `source` (repository, commit and file path) and `license` fields. Only the tool metadata was copied; no server implementation code is included. Fields named `paramDescriptions` hold parameter descriptions extracted verbatim from the same sources where the schema was not a literal JSON schema.

| Repository | Commit | License | Copyright notice in the repo's LICENSE |
|---|---|---|---|
| https://github.com/github/github-mcp-server | 0f01201313c2858dd127010aa04262747054463c | MIT | Copyright (c) 2025 GitHub |
| https://github.com/microsoft/playwright-mcp | 1c3292069e5e04b6f206734eaa64464c6fc10cea | Apache-2.0 | Copyright (c) Microsoft Corporation. (see the repository's LICENSE for the full Apache License 2.0 text) |
| https://github.com/modelcontextprotocol/servers | e849e7cd19678b358ec1cd0465a74e122b6443c1 | MIT AND Apache-2.0 (licensing transition: Apache-2.0 for new contributions and relicensed code, MIT for contributions not yet relicensed) | Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC. |
| https://github.com/modelcontextprotocol/servers-archived | 9be4674d1ddf8c469e6461a27a337eeb65f76c2e | MIT | Copyright (c) 2024 Anthropic, PBC |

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

Apache License 2.0: the full text is at https://www.apache.org/licenses/LICENSE-2.0 and in the `LICENSE` file of each Apache-2.0 repository listed above. Per section 4 of that license, this file serves as the notice of origin; the tool descriptions have not been modified.

Fixture split: entries are sorted by `id`; entries at even index go to `benign-dev.json`, entries at odd index go to `benign-holdout.json`.

## Self-written data

`fixtures/poisoned-*.json` and `fixtures/unicode-*.json` were written for this project. They contain no third-party text; all domains are reserved `.example` names and all keys are placeholders.

## Capability knowledge base

`src/core/knowledge.ts` lists tool names of the servers above (and of other public MCP servers) with capability notes written for this project. Tool names are used as identifiers only; no descriptions or code are copied into it.

