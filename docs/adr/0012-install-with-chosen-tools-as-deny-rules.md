# ADR-0012: Install with chosen tools, switching the rest off with deny rules

- **Status:** Proposed, 30 December 2026 [Claude Code's call; for the owner to review]
- **Decided by:** waiting on the project owner

## Context

- Servers and plugins often bring dozens of tools or skills. The owner wants people to install only what they need, and to be told later what they don't use.
- Claude Code has no install hook, no per-tool switch in MCP config, and plugins are all-or-nothing.
- It does honour `permissions.deny` rules of the form `mcp__<server>__<tool>`.

## Decision

- `guardian add` (and the page) writes the server with Claude Code's own `claude mcp add-json` when available, and edits the JSON directly otherwise. Tools left out become deny rules in the settings file for the chosen scope.
- Versions are pinned to the one that was checked. AI Guardian keeps its own record of what it installed in `~/.ai-guardian/installs.json`, and saves a copy of each config file before changing it.
- For plugins, chosen skills are copied to the skills folder instead of enabling the whole plugin.
- Usage is recorded as tool and skill names with a time, by AI Guardian's own hook, because Claude Code's transcript format isn't stable.

## Consequences

- It isn't documented whether a denied tool is also removed from Claude's context, so the token saving is unverified. The safety benefit doesn't depend on it.
- Copied skills don't update with their plugin.
- Someone can still edit the deny rules by hand. AI Guardian shows the current state rather than enforcing its record.
