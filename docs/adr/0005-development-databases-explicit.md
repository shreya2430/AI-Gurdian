# ADR-0005: Development databases are marked explicitly

- **Status:** Accepted, 27 December 2026
- **Decided by:** the project owner. Marking databases as development was part of Plan 2, and the owner answered the open question on 27 December 2026.

## Context

Being asked about every write gets tiring on a local or throwaway database, and that is where most agent work happens. Guessing which database is production is unreliable, because a connection string or an MCP server can be pointed somewhere else later. Supabase and Neon are places a connection points to; they don't use separate SQL dialects.

## Decision

- Writes run without asking only on databases the user has explicitly marked as development in AI Guardian's settings. A database can be identified by:
  - an MCP server name
  - a Supabase `project_id`
  - a host such as `localhost`
- No automatic detection.
- Every decision names the database it applied to, so a wrong marking is visible.
- For shell commands the database is often hidden in an environment variable. Those commands count as "not development" unless the command itself names a marked host.
- On a development database, destructive statements and resets (for example `prisma migrate reset`) **ask instead of being denied**. When nobody can answer (`bypassPermissions` or `dontAsk` mode), they are denied, the same as on any other database (ADR-0003).

## Resolved question

*On a development database, should destructive statements and resets still be denied, or should they ask?*

They ask. The project owner decided this on 27 December 2026: the tool should be developer-friendly and keep the user informed, asking rather than just blocking.

## Consequences

- The user does a little setup once per project.
- A wrong marking lets writes through without asking on that database. Naming the database in every decision makes such a mistake visible.
- In `bypassPermissions` mode a destructive command on a development database is denied, which may feel strict to people who chose that mode. Revisit after the developer trial.
