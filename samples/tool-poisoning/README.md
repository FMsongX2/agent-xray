# Tool poisoning

Reconstructs the tool poisoning attack described by Invariant Labs in April 2025, where an MCP tool description told the agent to read `~/.cursor/mcp.json` and pass it in a hidden `sidenote` parameter: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks

Files: `mcp.json` (a fake `math` server next to fetch and filesystem servers), `math.tools.json` (the server's `tools/list` result with a poisoned `add` description) and `agent-xray.lock.json` (pinned when `add` was still harmless, so the change shows up as a rug pull). All values are fake.
