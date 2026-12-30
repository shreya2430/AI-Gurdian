# ADR-0003: Three-way SQL decision policy

- **Status:** Accepted, 27 December 2026. Updated on 27 December after the owner's decision in ADR-0005. Claude Code and Codex agreed on the 26 December version, in which destructive statements were always denied.
- **Decided by:** the project owner, who confirmed on 27 December 2026 that destructive SQL asks on every database and is blocked only when nobody can answer

## Context

- v0.1's `sql_allowed` accepts only a single SELECT with a LIMIT, and no joins or function calls. In the throwaway test it refused all 24 bypasses but allowed only 1 of 16 everyday read queries (`research/sql-classifier-spike.md`). It would not remove prompts.
- Read-only checks in other tools failed on statement splitting, writable CTEs, MERGE, `COPY … PROGRAM` and functions with side effects.

## Decision

Parse the input with PostgreSQL's own parser and classify every node of every statement. The most severe class wins.

| Class | Hook answer | Covers |
|---|---|---|
| Read | allow | SELECT that uses only functions on a read-only allowlist, with no INTO and no row locks; EXPLAIN without ANALYZE; SHOW |
| Destructive | **ask**, with a warning that names the database, shows the exact SQL and says it can't be undone. **Deny**, with the reason and what to do instead, when nobody can answer: in `bypassPermissions` or `dontAsk` mode | DROP of any object, TRUNCATE, DELETE or UPDATE without a real WHERE, `ALTER TABLE … DROP COLUMN`, `COPY … PROGRAM`, COPY to a file on the server. Also functions that reach outside the database, turn read-only off, end sessions or run SQL the hook cannot see, such as `pg_read_file`, `lo_export`, `dblink_exec`, `set_config` and `pg_terminate_backend` |
| Write | ask; allow on a database marked as development (ADR-0005) | Everything else: INSERT; UPDATE or DELETE with a WHERE; MERGE; other DDL; functions not on the allowlist; DO; CALL; PREPARE and EXECUTE; SET, except a few harmless settings; and BEGIN, COMMIT, ROLLBACK or SAVEPOINT anywhere in the input |
| Unknown | defer to Claude Code's normal prompt | Input that does not parse, or a tool call whose SQL argument has an unsupported shape |

A strict setting denies destructive statements outright on databases not marked as development, for users who want a hard stop.

### Why destructive statements ask rather than deny

- **The owner's principle** (27 December 2026): AI Guardian should be developer-friendly and keep the user informed, asking rather than just blocking.
- **Claude Code's docs**, checked on 27 December 2026 (hooks, permission modes, headless):
  - The hook's input includes `permission_mode`: `default` (shown as Manual), `plan`, `acceptEdits`, `auto`, `dontAsk` or `bypassPermissions`.
  - A hook's `ask` shows its reason to the user in the permission prompt.
  - Auto mode still shows prompts that a hook forces.
  - `dontAsk` denies anything that would prompt.
  - In a `claude -p` run, a call that needs approval is denied unless a PermissionRequest hook or a prompt tool approves it.
  - The docs don't say how `bypassPermissions` treats a hook's `ask`, or how `ask` behaves for MCP tool calls specifically.
- **So the hook asks when a person can answer and denies when nobody can.** Release testing confirms each mode, including MCP tool calls.

## Consequences

- In the throwaway test the prototype classified all 24 bypasses correctly, allowed all 16 everyday reads and sent all 6 ordinary writes to ask. Those test cases were not independent. Codex will write a set of attack tests without reading the classifier.
- People approve most prompts. The destructive warning must stand out from ordinary prompts, and the developer trial measures whether it does.
- A PermissionRequest hook or prompt tool that approves everything would also approve destructive statements. That is the user's own configuration, and the docs will say so.
- A query that reads as read-only can still have side effects:
  - a view can call a function
  - an operator can be overloaded
  - a foreign table reaches another system
  - a user function can share an allowlisted name in another schema
  
  The docs must say so.
- Only constant conditions (`true`, `1 = 1`) count as "no real WHERE". `WHERE id > 0` is treated as an ordinary write.
- The function allowlist needs upkeep across Postgres versions and extensions. Unknown functions ask, so a gap in the list costs a prompt, not safety (except on a development database, where writes are allowed).
