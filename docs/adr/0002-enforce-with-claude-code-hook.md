# ADR-0002: Enforce with a Claude Code PreToolUse hook, not the stdio proxy

- **Status:** Accepted, 26 December 2026
- **Decided by:** the project owner, as part of approving Plan 2. Codex agreed.

## Context

- v0.1 enforces through a stdio proxy that sits in front of one MCP server (`src/ai_guardian/proxy.py`). A proxy has three limits:
  - It cannot see shell commands.
  - It cannot sit in front of remote (HTTP) MCP servers, such as Supabase's hosted server.
  - It cannot remove Claude Code's permission prompts.
- Claude Code runs a PreToolUse hook before tool calls, including Bash and MCP tools. MCP tools are named `mcp__<server>__<tool>`, or `mcp__plugin_<plugin>_<server>__<tool>` for servers bundled in a plugin.
- The hook receives `tool_input` and can return allow, deny, ask or defer. Allow skips the prompt, but deny and ask rules in settings still apply.
- A hook that fails or times out lets the call through, unless it sets `onFailure: "block"` (`research/mcp-permissions-claude-code.md`).
- Plugins can ship hooks in `hooks/hooks.json`.
- Codex's review: tool-definition pinning "can produce unexplained outages when definitions vary; it does not establish what a tool actually does."

## Decision

- Ship v1 as a Claude Code plugin whose PreToolUse hook covers MCP SQL tools and Bash.
- The hook sets `onFailure: "block"` and a short timeout (ADR-0007).
- These leave v1's critical path, and their code stays in `src/` for later phases:
  - the stdio proxy
  - the config installer
  - the inventory and review commands
  - the Cisco adapter
  - tool-definition pinning

## Consequences

- One mechanism covers both routes, and both local and remote MCP servers.
- Allowing reads removes prompts. That everyday benefit is why people would install it.
- v1 works only in Claude Code.
- We depend on Claude Code's hook contract. The docs say a hook's `ask` is shown in Manual and auto mode. They don't cover `bypassPermissions`, or MCP tool calls specifically, so release testing checks `ask` in each mode (ADR-0003). *Updated 27 December 2026. The original note said this was undocumented and that destructive statements would therefore be denied.*
- Organisations that set `allowManagedHooksOnly` turn off plugin hooks, unless they force-enable the plugin.
