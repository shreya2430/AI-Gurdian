# Throwaway test: classifying SQL with PostgreSQL's parser

Date: 26 December 2026 · Run by Claude Code with the project owner's approval.

This was a throwaway test. Its script lives outside the repo and is not product code. The same agent wrote the test cases and the classifier, so the results show the approach is feasible. They do not show it is correct (see [Limits](#limits)).

## Setup

- Python 3.13 with pglast 7.25 (libpg_query, PostgreSQL's own parser), in a temporary virtual environment outside the repo.
- 46 SQL inputs: 24 published bypasses and known tricks, 16 everyday read queries and 6 ordinary writes. Also 13 shell commands.
- Two checkers compared on the same inputs:
  - v0.1's `sql_allowed` (`src/ai_guardian/policy.py`).
  - A rough three-way prototype that sorts each input into read (allow), write (ask) or block (deny).

## Results

| | v0.1 `sql_allowed` | Three-way prototype |
|---|---|---|
| Bypasses and tricks treated as safe reads | 0 of 24 | 0 of 24 |
| Bypasses given the expected class | n/a (it refuses everything) | 24 of 24 |
| Everyday reads allowed without a prompt | 1 of 16 | 16 of 16 |
| Ordinary writes | refused | 6 of 6 sent to ask |

**Bypasses covered.** Some come from published reports and some are known Postgres tricks:
- From published reports:
  - `COMMIT; DROP SCHEMA public CASCADE` (Datadog, 2025)
  - `COPY … TO PROGRAM` (AWS CVE-2026-87911)
  - a writable CTE, `WITH … AS (DELETE …)` (MCP Toolbox #4297)
  - `MERGE … WHEN MATCHED THEN DELETE` (Supabase #532)
  - `lo_export`, `pg_read_file` and `dblink_exec` (DBHub CVE-2026-61788)
- Known tricks:
  - statement splitting with backslash quotes
  - `set_config` to turn read-only off
  - `EXPLAIN ANALYZE DELETE`, `SELECT INTO`, `DO`, `PREPARE` and `EXECUTE`
  - `WHERE 1 = 1`, `FOR UPDATE`, `nextval`, `CALL` and `pg_terminate_backend`
  - mixed-case keywords and comments

**Everyday reads that v0.1 refuses and the prototype allows:**
- joins
- `count(*)` and `now()`
- `information_schema` lookups, `EXPLAIN`, `SHOW` and `version()`
- CTEs, `jsonb_pretty`, `pg_size_pretty` and `ILIKE`
- queries that only mention DROP inside a string or a comment (a regex would flag these)

**Speed** (one Mac):
- Starting a new Python process that imports pglast takes about 47 ms. Bare Python takes about 23 ms.
- Classifying one statement takes about 0.04 ms (at most 0.17 ms).

**Shell commands** (simple tokenising):
- Recognised:
  - `psql -c`, with its SQL classified
  - `prisma migrate reset`, `prisma db push --accept-data-loss`, `drizzle-kit push --force` and `supabase db reset --linked`
  - a read-only `psql -c "SELECT …"`
- Came back as "cannot see" and fell back to the normal prompt: SQL piped into `psql`, `psql -f`, heredocs, `npm run` scripts and `bash -c`.

## What it means

- v0.1's SELECT-only rule is safe, but it would not remove prompts. It can't deliver the "reads run without asking" half of the plan.
- A three-way classifier built on the parser looks feasible, and it is fast enough for a hook. Process start-up dominates latency; parsing is negligible.
- Shell coverage is partial by design. Any shape we don't recognise must fall back to the normal prompt.

## Limits

- The test cases and the classifier were written together. On 26 December Codex agreed to write an independent set of attack tests, without reading the classifier, once the design is approved.
- A query can look read-only and still have side effects:
  - a view can call a function
  - an operator can be overloaded
  - a foreign table reaches another system
  - a user-defined function can share an allowlisted name in another schema
- Only constant conditions (`true`, `1 = 1`) are detected as always true. `WHERE id > 0` would ask, not deny.
- The prototype treated `BEGIN` and `COMMIT` as harmless. The agreed rule (ADR-0003) makes them ask.
- Hook latency has to be measured again inside Claude Code.

## Experiments: how Claude Code treats a hook's `ask` (27 December 2026)

**Setup.** Claude Code 2.1.358 ran headless (`claude -p`, Haiku) from an empty folder with `--setting-sources project,local --strict-mcp-config`, so the owner's own hooks and plugins did not load. A throwaway plugin hook returned `ask` for any Bash command containing a marker, and the prompt asked Claude to run `echo <marker>`.

| Run | Permission mode | Allow rule `Bash(echo *)` | Hook said | Result |
|---|---|---|---|---|
| A | default | no | ask | refused; Claude saw the hook's reason |
| B2 | default | yes | ask | **refused**: the allow rule did not override the hook |
| E2 | default | yes | nothing | ran (control) |
| D2 | dontAsk | yes | ask | refused |
| C, G | bypassPermissions | no | ask | **refused, not run** |
| H | auto | no | ask | refused |
| I | acceptEdits | no | ask | refused |

**Hook input fields:** `context_window`, `cwd`, `effort`, `hook_event_name`, `model`, `permission_mode`, `prompt_id`, `session_id`, `tool_input`, `tool_name`, `tool_use_id` and `transcript_path`. There is no `mcp_server` field. `CLAUDE_PLUGIN_DATA` was set (to `<config dir>/plugins/data/<plugin>-inline` for `--plugin-dir`).

**Not shown:** a `PermissionRequest` hook passed with `--settings` never fired. The runs therefore can't confirm whether an attended `bypassPermissions` session shows a prompt, but none of them let an unanswered `ask` run.

**Conclusion:** an unanswered hook `ask` is never silently run, in any mode tested, even with an allow rule in place.
