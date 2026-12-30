# ADR-0009: The agent cannot loosen AI Guardian without asking

- **Status:** Proposed, 27 December 2026 [Claude Code's call, made overnight; for the owner to review]
- **Decided by:** waiting on the project owner

## Context

AI Guardian's settings decide what runs without asking: which databases are marked as development, and whether strict mode is on. An agent that is blocked or asked could try to change those settings itself, for example by running `guardian dev add` on a production host, editing the config file or uninstalling the plugin. The research found the same pattern in Desktop Commander, whose `set_config_value` tool lets an agent remove its own limits (`research/mcp-permissions-demand.md`). The plugin's `bin/` folder is on the Bash tool's PATH, so the agent can run `guardian` directly.

## Decision

- These always get `ask`, on every database and in every mode:
  - Bash commands that run `guardian dev`, `guardian strict` or `guardian config`;
  - Bash commands that write into AI Guardian's home folder;
  - `claude plugin uninstall`, `claude plugin disable` or `claude plugin remove` for `ai-guardian`;
  - Edit, Write and MultiEdit calls whose file path is inside AI Guardian's home folder.
- Messages never suggest marking a database as development as a way past a prompt.

## Consequences

- The user approves any change to AI Guardian's settings that comes from the agent. Commands the user types in their own terminal are unaffected.
- This does not stop a determined agent that writes a script to do the change. Like other scripts (ADR-0004), that is out of reach.
