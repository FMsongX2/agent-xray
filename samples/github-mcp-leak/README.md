# GitHub MCP leak

Reconstructs the GitHub MCP prompt-injection incident disclosed by Invariant Labs in May 2025, where an instruction planted in a public issue made an agent read the owner's private repositories through the GitHub MCP server and publish them in a public pull request: https://invariantlabs.ai/blog/mcp-github-vulnerability

Files: `.mcp.json` (GitHub MCP server with a fake token), `github.tools.json` (the server's `tools/list` result for a focused set of eight tools) and `issue-17.md` (a public issue whose instruction is hidden in invisible Unicode tag characters). All values are fake.

Tool names and descriptions in `github.tools.json` are copied from github/github-mcp-server (MIT License, Copyright (c) 2025 GitHub, https://github.com/github/github-mcp-server); input schemas are trimmed to the main parameters.
