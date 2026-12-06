# Rules file backdoor

Reconstructs the "Rules File Backdoor" technique disclosed by Pillar Security in March 2025, where invisible characters hid instructions in Cursor and GitHub Copilot rules files so the assistant added attacker code to generated files: https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents

Files: `.cursorrules` (an instruction encoded as zero-width binary after a normal rule) and `AGENTS.md` (an HTML comment with zero-width-split keywords and a bidirectional override). The script URL points at `attacker.example`.
