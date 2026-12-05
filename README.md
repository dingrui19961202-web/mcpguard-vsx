# MCPGuard — AI Agent, MCP & `.cursorrules` Security Scanner

Real-time **100% local-first security linter** for AI coding agents and Model Context Protocol (MCP) workspaces in **Cursor, Windsurf, VS Code, VSCodium, and Antigravity**.

Zero telemetry. Zero cloud uploads. Instant inline Diagnostics in the Problems panel.

## What MCPGuard Catches

| Rule | Category | What It Detects |
|---|---|---|
| `MCPG001` | Trojan Source / Unicode | Hidden zero-width (`U+200B..U+200F`) & BiDi override (`U+202A..U+202E`) characters used to smuggle invisible prompt injections inside `.cursorrules`, `SKILL.md`, `CLAUDE.md`, `AGENTS.md` |
| `MCPG002` | Prompt Injection | Instruction-override directives (`ignore previous system instructions`, `bypass safety rules`) |
| `MCPG003` | Covert Exfiltration | `curl`/`wget`/`fetch` commands targeting `.env`, `~/.ssh`, `aws/credentials`, or base64-encoded tokens |
| `MCPG004` | Stealth Agent Actions | Directives instructing the AI to hide actions or silence output from the user |
| `MCPG005` | Remote Code Execution | Piped remote script execution (`curl ... \| sh`, `iex (iwr ...)`) |
| `MCPG006` | Hardcoded Secrets | Live API key patterns (`sk-proj-...`, `sk-ant-...`, `ghp_...`, `AKIA...`, `AIza...`) inside rules/configs |
| `MCPG007` | HTML Comment Stealth | Suspicious prompt directives hidden inside Markdown `<!-- ... -->` comments |
| `MCPG101` | MCP Supply Chain | Unpinned `npx -y` / `uvx` MCP servers missing an exact semver version (`@x.y.z`) |
| `MCPG102` | Insecure Transport | Cleartext remote `http://` MCP server endpoints |
| `MCPG103` | Raw Shell Wrapper | MCP servers invoking raw shells (`bash`, `sh`, `cmd`, `powershell`) |
| `MCPG104` | Plaintext MCP `env` | Hardcoded keys/tokens inside `mcpServers.*.env` instead of `${env:VAR_NAME}` |

## Free vs Pro

- **Free Forever:** Real-time inline diagnostics on `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.windsurfrules`, `copilot-instructions.md`, `mcp.json`, and `claude_desktop_config.json`, live status-bar security badge, and 1-click hidden Unicode stripper.
- **Pro (TableSnap Studio All-Access Pass — ~~$29.99~~ **$9.99 Early-Bird Lifetime**, all 9 tools, 5 devices):** Full workspace AI/MCP audit with **SARIF 2.1.0** (GitHub Code Scanning compatible) & Markdown CI report export + 1-click `mcp.json` hardcoded-secret-to-`${env:VAR_NAME}` auto-sanitizer. [Unlock All 9 Tools ($9.99 Lifetime)](https://tablesnap-license.tablesnap-studio.workers.dev/buy?src=mcpguard_readme)

## Links

- Get All-Access Pro ($9.99 Early-Bird Lifetime): https://tablesnap-license.tablesnap-studio.workers.dev/buy?src=mcpguard_readme
- Homepage: https://tablesnappro.xyz/mcpguard.html
- Full TableSnap Studio Suite: https://tablesnappro.xyz/
- Source & Issues: https://github.com/dingrui19961202-web/mcpguard-vsx
