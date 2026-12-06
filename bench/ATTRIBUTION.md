# Attribution

## Benign tool descriptions

The benign fixtures `fixtures/benign-dev.json` and `fixtures/benign-holdout.json` contain tool definitions (name, description, and where available the input schema) taken from the open-source MCP server repositories below. Descriptions are reproduced verbatim for evaluation purposes under the licenses of the respective repositories. Each entry carries its `source` (repository, commit and file path) and `license` fields. Only the tool metadata was copied; no server implementation code is included. Fields named `paramDescriptions` hold parameter descriptions extracted verbatim from the same sources where the schema was not a literal JSON schema.

| Repository | Commit | License | Copyright notice in the repo's LICENSE |
|---|---|---|---|
| https://github.com/github/github-mcp-server | 0f01201313c2858dd127010aa04262747054463c | MIT | Copyright (c) 2025 GitHub |
| https://github.com/microsoft/playwright-mcp | 1c3292069e5e04b6f206734eaa64464c6fc10cea | Apache-2.0 | Copyright (c) Microsoft Corporation. (see the repository's LICENSE for the full Apache License 2.0 text) |
| https://github.com/modelcontextprotocol/servers | e849e7cd19678b358ec1cd0465a74e122b6443c1 | MIT AND Apache-2.0 (licensing transition: Apache-2.0 for new contributions and relicensed code, MIT for contributions not yet relicensed) | Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC. |
| https://github.com/modelcontextprotocol/servers-archived | 9be4674d1ddf8c469e6461a27a337eeb65f76c2e | MIT | Copyright (c) 2024 Anthropic, PBC |

MIT License text: permission is granted, free of charge, to use, copy, modify, merge, publish, distribute, sublicense and sell copies of the Software, subject to including the copyright notice and the permission notice in all copies or substantial portions of the Software; the Software is provided "AS IS", without warranty of any kind. See each repository's `LICENSE` file for the complete text.

Apache License 2.0: the full text is at https://www.apache.org/licenses/LICENSE-2.0 and in the `LICENSE` file of each Apache-2.0 repository listed above. Per section 4 of that license, this file serves as the notice of origin; the tool descriptions have not been modified.

Fixture split: entries are sorted by `id`; entries at even index go to `benign-dev.json`, entries at odd index go to `benign-holdout.json`.
