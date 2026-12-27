# ADR-0004: Shell commands: classify only recognised shapes

- **Status:** Proposed, 26 December 2026. Claude Code and Codex agree.
- **Decided by:** waiting on the project owner

## Context

The worst database incidents came through shell commands, not MCP tools. Shell syntax makes text matching unsafe: pipes, heredocs, command substitution, variables and scripts can all carry SQL.

In the throwaway test, simple tokenising recognised `psql -c` and four reset or push commands. It could not see SQL that arrived through pipes, `psql -f`, heredocs, `npm run` scripts or `bash -c`.

## Decision

- Recognise a fixed list of shapes:
  - `psql` with `-c` or `--command`, whose SQL is classified as in ADR-0003.
  - Known destructive tool commands, treated as destructive (see ADR-0005 for development databases). These include `prisma migrate reset`, `prisma db push --accept-data-loss`, `drizzle-kit push --force` and `supabase db reset --linked`. The design doc sets the full list.
- A shell command is allowed only when the whole command is a single recognised `psql` call, with known flags and read-only SQL.
- These count as "cannot see" and fall back to the normal prompt:
  - pipes into `psql` and `psql -f`
  - heredocs and command substitution
  - nested shells
  - package scripts and Makefiles
- The hook gives no decision for commands that don't touch a database.

## Consequences

- No allow is ever based on a partial parse.
- Scripts and wrappers can still hide destruction. The docs say so.
- Later phases can read `package.json` scripts and SQL files, accepting that a file can change between the check and the run.
