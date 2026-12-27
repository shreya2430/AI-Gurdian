# ADR-0001: v1 guards Postgres databases against accidental destruction by coding agents

- **Status:** Accepted, 26 December 2026
- **Decided by:** the project owner. Claude Code proposed it, and Codex agreed after a read-only review.
- **Replaces:** the MVP scope in `docs/superpowers/specs/2026-12-22-ai-guardian-design.md` (plan v2)

## Context

- Plan v2 set out to answer four questions about every plugin, MCP server and skill: who made it, whether it is known to be bad, what it can do and what changed. Cisco's open-source DefenseClaw already scans skills, MCP servers and plugins when they are installed (`research/defenseclaw-comparison.md`). The gaps it leaves came from comparing products, not from what users asked for.
- The demand research ranks databases first among MCP pain points (`research/mcp-permissions-demand.md`):
  - Read-only modes were bypassed or silently ignored in five database MCP servers: the reference Postgres server, AWS's Postgres server, Supabase, Google's MCP Toolbox and DBHub.
  - 429 public Claude Code settings files list Supabase's `execute_sql`. Spot checks found it in the allow list 13 times out of 15.
  - The worst incidents came through shell commands such as `prisma migrate reset` and `drizzle-kit push`.
- No coding agent's approval step understands SQL. Claude Code's parameter rules match text patterns (`research/mcp-permissions-claude-code.md`). Supabase's own check for destructive SQL is a regex, and its docs warn that it can miss destructive operations.
- Evidence against:
  - Explicit requests for argument-level rules get few reactions.
  - Auto mode is now the default.
  - Teams that use read-only roles or replicas are already covered.

## Decision

- AI Guardian remains the product. Its v1 does one job: stop coding agents in Claude Code from accidentally destroying a Postgres database, including Supabase and Neon databases.
- Two routes are in scope:
  - MCP tools that run SQL, local or remote (ADR-0002, ADR-0003)
  - recognisable shell commands (ADR-0004)
- The promise is a guard against common accidental destruction, not a security boundary. The docs will recommend least-privilege database roles and development credentials alongside it.
- Out of scope for v1:
  - other databases
  - other agents, such as Cursor and Codex
  - browser tools
  - identity and inventory scanning
  - supply-chain review
  - sandboxed test runs
  - automatic detection of which database is production
  - controls against data leaking out
- Plan v2's checks move to later phases.

## Consequences

- The promise is specific enough to test with specific users.
- v0.1's use of PostgreSQL's own parser carries over.
- The first audience is narrower: Claude Code users who work with Postgres.
- Shell coverage is partial. A script can hide what it does to the database.
- Adoption is unproven. A trial with 5 to 10 developers is an early release gate.
