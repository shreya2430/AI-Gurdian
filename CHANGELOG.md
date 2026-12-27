# Changes

## 0.2.0: the Postgres guard (not yet released)

AI Guardian becomes a Claude Code plugin that stops coding agents from wrecking a Postgres database, including Supabase and Neon. Built on the `feat/postgres-guard-v1` branch, 27 December 2026.

### Added

- **The guard.** A PreToolUse hook reads every database MCP tool call and recognised shell command before it runs.
  - Reads run without a prompt.
  - Changes ask.
  - Destructive SQL and commands ask, with a ⚠ warning that names the database, quotes the SQL and says what will be lost.
  - It asks in every permission mode, so an "always allow" rule or `bypassPermissions` no longer lets a `DROP` through unseen.
  - SQL is parsed with libpg_query (pglast), and every statement in a call is checked.
- **Development databases** (`guardian dev add|remove|list`): changes run without asking there, and destructive SQL still asks.
- **Strict mode** (`guardian strict on`): destructive SQL on other databases is blocked instead of asked.
- **Self-protection:** an agent's attempt to change AI Guardian's settings or uninstall it always asks.
- **Commands** in a session (`/ai-guardian:check`, `explain`, `dev`, `strict`, `log`) and in a terminal (`guardian …`).
- **`guardian check`:** finds database MCP servers in your Claude Code configuration and the risky settings around them. First written by Codex.
- **`guardian explain`:** shows the decision and the exact message for any SQL or command.
- **`guardian ui`:** a page on your machine with the setup check, a box to try SQL and a box to check a pasted MCP config.
- **A decision log** without SQL text or secrets (`~/.ai-guardian/decisions.jsonl`).
- **Automatic setup:** the plugin builds its own Python environment in the background on the first session, with uv or Python 3.11+. It was checked on macOS and on Linux (arm64 with pip, x86-64 with uv).
- **Tests:** 1,000+ automated tests, including an independent attack corpus written by Codex (195 SQL, 331 shell and 51 MCP tool cases).
- **A real-world test** with Claude Code, three real Postgres MCP servers, `psql` and Prisma: see `reports/2026-12-27-real-world-test.md`.
- **Docs:** [how it decides](docs/how-it-decides.md), the v1 design, decision records 0001–0010, and the security page.

### Changed

- The README now covers the plugin. The v0.1 review and proxy tools moved to [their own page](docs/v0.1-tools.md); they still work.

## 0.1.0: review and proxy tools (December 2026)

- `guardian scan` and `guardian inventory` review MCP configurations, Claude-style plugins and Agent Skills, with an HTML report.
- `guardian discover`, `policy`, `report`, `install`, `uninstall` and `run` route a local stdio MCP server through a policy proxy.
- An optional Cisco MCP scanner adapter.
