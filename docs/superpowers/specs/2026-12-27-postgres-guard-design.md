# AI Guardian v1: the Postgres guard for Claude Code

- **Date:** 27 December 2026
- **Status:** written overnight by Claude Code. The project owner gave the go-ahead to build without waiting for approval and will review it on 28 December. Choices marked **[my call]** are for the owner to check.
- **Decisions this builds on:** `docs/adr/0001`–`0008`. **Evidence:** `research/sql-classifier-spike.md`, `research/mcp-permissions-*.md`, and Codex's server research (summarised in §4.2).

## 1. Intent

Coding agents can wipe or corrupt a Postgres database. They do it through database MCP tools, where a single tool such as Supabase's `execute_sql` runs both reads and destructive writes, and through shell commands such as `prisma migrate reset` or `psql -c`. Read-only modes have failed in five database MCP servers. Hundreds of public setups "always allow" the SQL tool. No agent's approval step understands SQL.

AI Guardian v1 is a Claude Code plugin that reads every SQL statement or database command before it runs:
- reads run without a prompt;
- other changes ask;
- destructive statements ask with a warning you can't miss.

**The owner's principle:** be developer-friendly and keep the user informed, asking rather than just blocking.

**Success means:**
1. No destructive statement runs without a person seeing it, unless the database is marked as development (where it still asks) or the run is unattended (where it is refused).
2. Read queries stop prompting.
3. Every message says what will happen, in plain words.
4. Install takes two commands.
5. A typical check adds well under 100 ms.

## 2. Goals, non-goals and anti-goals

- **Goals:** the v1 scope in ADR-0001, covering Claude Code; Postgres, Supabase and Neon; and MCP SQL tools (local and remote) plus recognisable shell commands. Also:
  - a setup check that finds risky database tools;
  - an explain command;
  - a local page for the setup check and the explain command;
  - a real-world test report.
- **Non-goals:**
  - other databases or agents
  - browser tools
  - extension scanning
  - sandboxed test runs
  - automatic detection of production databases
  - controls on data leaving the database
- **Anti-goals:**
  - prompting on reads, which would make it a nag;
  - claiming it is a security boundary;
  - sending any user data anywhere (no telemetry, no uploads);
  - letting the agent switch AI Guardian off or loosen its settings without the user knowing.

## 3. What the user sees

**Install** (prerequisite: `uv`, or Python 3.11+):
```
claude plugin marketplace add shreya2430/AI-Gurdian
claude plugin install ai-guardian@ai-guardian
```
On the first session, AI Guardian sets up its own Python environment in the plugin's data folder. This takes about 10–30 s, once. Until it is ready, database commands ask.

**While working:**
- `SELECT count(*) FROM users` runs with no prompt.
- `UPDATE users SET plan='pro' WHERE id=5` shows Claude Code's normal prompt, with this reason:
  ```
  AI Guardian: changes data on supabase project abcd1234 — changes rows in users.
  ```
- `DROP TABLE users` shows:
  ```
  ⚠ AI Guardian: DESTRUCTIVE SQL on supabase project abcd1234 (not marked as development)
    DROP TABLE users
    Deletes table users and every row in it. This can't be undone.
  ```
- In an unattended run (`claude -p`), Claude Code refuses an unanswered ask, and Claude reads the same text.

**Commands** (in a session: `/ai-guardian:check`, `/ai-guardian:explain`, `/ai-guardian:dev`; in a terminal: `guardian …`):
- `guardian check` lists your database MCP servers and the risky settings around them.
- `guardian explain "DELETE FROM orders"` shows the decision and why.
- `guardian dev add host:localhost` marks a development database. `guardian dev list` and `guardian dev remove` manage the list.
- `guardian strict on` blocks destructive SQL on databases not marked as development.
- `guardian log` shows recent decisions.
- `guardian ui` opens a page on your own machine with the setup check, a "try SQL" box and a "check an MCP config" box. Nothing is uploaded.

## 4. How it decides

### 4.1 Input

The hook reads Claude Code's PreToolUse JSON: `tool_name`, `tool_input`, `permission_mode` and `cwd`. These fields were observed in tonight's experiment. There is no `mcp_server` field, so the server comes from the tool name:
- `mcp__<server>__<tool>`
- `mcp__plugin_<plugin>_<server>__<tool>`
- `mcp__claude_ai_<Name>__<tool>`

### 4.2 Routes

1. **MCP SQL tools.** A tool is a SQL tool when one of these holds:
   - its base name is a specific SQL tool name (`execute_sql`, `run_sql`, `run_sql_transaction`, `execute_sql_query`, `apply_migration`) and it has a SQL argument;
   - its base name is a generic name (`query`, `run_query`, `execute_query`, `sql`), it has a SQL argument, **and** the server name hints at a database (`postgres`, `pg`, `sql`, `db`, `database`, `supabase`, `neon`, `dbhub`, `toolbox`, `prisma`);
   - it is a custom tool the user lists in the config.

   **SQL arguments:** `query`, `sql`, `statement`, or a list of strings (`statements`, `sqlStatements`, `queries`). Tools are never detected just because an argument happens to look like SQL. A search tool's `query` is not SQL.

   | Server | Tool and SQL argument | Database identity |
   |---|---|---|
   | Supabase | `execute_sql(query)`, `apply_migration(query)` | `supabase:<project_id>` |
   | Neon | `run_sql(sql)`, `run_sql_transaction(list)` | `neon:<project_id>` |
   | DBHub | `execute_sql(query)`, which can hold several statements | `mcp:<server>` |
   | Postgres MCP Pro | `execute_sql(sql)`; `explain_query(sql, analyze)` | `mcp:<server>` |
   | Reference server (archived) | `query(sql)` | `mcp:<server>` |
   | AWS Labs | `run_query(sql)` | `mcp:<server>` |
   | Google MCP Toolbox | `execute_sql(sql)` (names come from its config) | `mcp:<server>` |
   | Prisma (remote) | `execute_sql_query(sql or query)` | `mcp:<server>` |

   `explain_query` with `analyze: true` executes the statement, so it is classified like the statement itself. Without `analyze` it counts as a read.

2. **MCP tools that destroy data without SQL**, recognised only on database servers. They are destructive:
   - Supabase: `delete_project`, `delete_branch`, `reset_branch`
   - Neon: `delete_project`, `delete_branch`, `delete_postgres_database`, `delete_postgres_role`, `delete_postgres_endpoint`, `delete_snapshot`, `restore_snapshot`, `reset_from_parent`
   - Prisma: `delete_prisma_postgres_database`, `migrate-reset`
3. **Bash** (ADR-0004). The command is split into simple commands, and only recognised shapes are classified:
   - **Unwrapping.** Leading variable assignments are stripped, and so are wrappers: `sudo`, `env`, `time`, `npx` / `pnpm dlx` / `bunx` / `yarn dlx`, `pnpm exec`, `npm exec --`, `docker exec … <container>`, `docker compose exec … <service>` and `kubectl exec … --`.
   - **`psql -c/--command`.** The SQL is classified. A read is allowed only when every flag is on a safe list (`-h -p -U -d -X -A -t -q --csv -P`, and a connection string). `psql -f`, input from a pipe and `psql -o` count as "unseen".
   - **Destructive commands:**
     - `prisma migrate reset`
     - `prisma db push --accept-data-loss` / `--force-reset`
     - `drizzle-kit push --force`, `drizzle-kit drop`
     - `supabase db reset`
     - `dropdb`
     - `pg_restore --clean` / `-c`
     - `typeorm schema:drop`
     - `sequelize db:drop`
     - `rails|rake db:drop|db:reset`
     - `manage.py flush`
   - **Write commands:**
     - `prisma migrate deploy|dev`, `prisma db push`
     - `drizzle-kit push|migrate`
     - `supabase db push`, `supabase migration up`
     - `createdb`, `pg_restore`
     - `typeorm migration:run`, `sequelize db:migrate`
     - `knex migrate:latest`
     - `rails db:migrate`
     - `alembic upgrade`
   - **Unseen.** These count as "unseen" when a database tool is involved: heredocs, `$(…)` or backticks, `bash/sh/zsh -c`, `eval`, a pipe into `psql`, and `psql -f`.
   - **No opinion.** Anything else gets no output at all, and Claude Code's normal flow applies.
4. **Self-protection** [my call: new ADR-0009]. An agent could loosen AI Guardian by marking production as development, turning strict mode off, or uninstalling the plugin. These always ask:
   - Bash commands that run `guardian dev|strict|config`;
   - Bash commands that write into AI Guardian's home folder;
   - `claude plugin uninstall|disable ai-guardian`;
   - Edit/Write/MultiEdit calls whose file path is inside AI Guardian's home.

### 4.3 SQL classes (ADR-0003, with the spike's rules)

The input is parsed with libpg_query (via pglast). Every node of every statement is walked, and the most severe class wins.

- **Destructive:**
  - `DROP` of any object, `DROP DATABASE|ROLE|OWNED`, `TRUNCATE`
  - `DELETE` or `UPDATE` with no WHERE, or with an always-true constant WHERE
  - `ALTER TABLE … DROP COLUMN`
  - `COPY … PROGRAM`, and COPY to a file on the server
  - the escape functions: `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, `lo_import`, `lo_export`, `lo_unlink`, `lo_put`, `dblink*`, `pg_terminate_backend`, `pg_cancel_backend`, `pg_reload_conf`, `pg_rotate_logfile`, `pg_promote`, `set_config`, the `pg_file_*` functions, `query_to_xml*`, `cursor_to_xml` and `pg_drop_replication_slot`
- **Write:**
  - any other statement that is not a read
  - functions not on the read-only allowlist
  - `DO`, `CALL`, `PREPARE` and `EXECUTE`
  - `SET` (except harmless settings)
  - `SELECT INTO`, `FOR UPDATE` / `FOR SHARE`
  - `MERGE`
  - **any transaction control** (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`)
- **Read:**
  - `SELECT` / `VALUES` / `TABLE` that uses only allowlisted functions
  - `EXPLAIN` without ANALYZE
  - `SHOW`
- **Unknown:** the input doesn't parse, or it is empty.

### 4.4 Decision table

| Class | Development database | Other database |
|---|---|---|
| read | allow | allow |
| write, or unseen (shell) | allow | ask |
| unknown (can't parse) | ask | ask |
| destructive | ask | ask with the ⚠ warning; **deny** if strict mode is on |
| self-protection | ask | ask |
| not a database call | no output | no output |

- **Permission modes** [my call, based on evidence]. The hook returns `ask` in every mode and relies on Claude Code to refuse when nobody can answer. Tonight's experiment (`research/sql-classifier-spike.md` §experiments) checked an unanswered hook `ask` in five permission modes: `default` (with and without an allow rule), `acceptEdits`, `auto`, `dontAsk` and `bypassPermissions`. In all five it was **refused, not run**. A user's allow rule did not override it. That replaces ADR-0003's explicit deny in `bypassPermissions` or `dontAsk`, because an attended bypass session can then still be asked. The explicit deny now comes only from strict mode.
- **Unknown.** ADR-0003 sent unknown input to the normal prompt (defer). Here it asks instead [my call]. The normal flow would auto-run it for the many users who have an allow rule for the SQL tool. Claude Code's `defer` also ends the turn in `-p` runs.

### 4.5 Messages

Each statement type has a plain effect, for example:
- `DROP TABLE x`: "deletes table x and every row in it"
- `TRUNCATE x`: "deletes every row in x"
- `DELETE FROM x` with no WHERE: "deletes every row in x"
- `prisma migrate reset`: "drops the database and re-applies every migration; all data is lost"

Reasons name the database, quote the SQL (at most 300 characters, with a note if shortened) and stay under about 12 lines. A deny (strict mode only) tells Claude to tell the user how to proceed. It never suggests marking the database as development, because the agent would try that itself.

## 5. Architecture

```
.claude-plugin/marketplace.json     # this repo is a marketplace whose one plugin is "./"
.claude-plugin/plugin.json          # name ai-guardian, version
hooks/hooks.json                    # SessionStart (async): set up the runtime
                                    # PreToolUse ^(Bash|Edit|Write|MultiEdit|mcp__.*)$: the guard
hooks/guard                         # POSIX sh: quick filter → runtime check → exec python
hooks/setup                         # POSIX sh: create or refresh the runtime with uv, or python3 -m venv
commands/check.md, explain.md, dev.md   # slash commands
src/ai_guardian/guard/              # new v1 package
  sql.py        classify SQL → Classification(cls, statements[], effects[], fingerprint)
  functions.py  read allowlist, escape functions
  shell.py      Bash command → ShellResult(cls, sql?, target hints, effects)
  tools.py      MCP tool → SQL text and database identity, or a known destructive tool
  targets.py    database identities, development matching
  config.py     ~/.ai-guardian/config.toml (AI_GUARDIAN_HOME overrides); read, write, validate
  decide.py     class × context → allow / ask / deny / none, plus the message
  log.py        ~/.ai-guardian/decisions.jsonl (no SQL text; fingerprint only; rotates at 5 MB)
  hook.py       stdin JSON → stdout JSON; never raises (on an internal error: ask, never allow)
src/ai_guardian/check.py            # guardian check (Codex): setup scan and config analysis
src/ai_guardian/ui/                 # guardian ui: standard-library HTTP server on 127.0.0.1, one page
src/ai_guardian/cli.py              # adds hook, explain, check, dev, strict, log, ui
evals/e2e/                          # real-world harness: Docker Postgres + MCP servers + claude -p
reports/                            # real-world test report
```

- **The quick filter** in `hooks/guard`:
  - **Bash:** continue only if the input mentions a database keyword (psql, prisma, drizzle, supabase, dropdb, createdb, pg_restore, typeorm, sequelize, knex, rails, rake, manage.py, alembic, guardian, ai-guardian or `.ai-guardian`).
  - **MCP:** continue only if the tool name hints at SQL, a database or a destructive action.
  - **Edit/Write:** continue only if the path mentions `.ai-guardian`.
  - Otherwise exit at once, with no Python started.

  A unit test checks that every keyword the Python side recognises is in the quick filter.
- **Runtime:** `${CLAUDE_PLUGIN_DATA}/runtime` is a virtual environment with the package installed from `${CLAUDE_PLUGIN_ROOT}`, and a version stamp. If it is missing or stale, `guard` asks with "AI Guardian is still setting up" and the setup instructions. It never blocks everything and never allows silently.
- **Timeouts:** PreToolUse uses 15 s with `onFailure: "block"`. Setup is async, with a 300 s timeout.
- **Config:**
  ```toml
  version = 1
  strict = false
  development = ["host:localhost", "supabase:abcd1234"]

  [[sql_tools]]
  tool = "mcp__mydb__run"
  argument = "statement"
  ```
  Identities can be `host:`, `mcp:`, `supabase:` or `neon:`, with `*` wildcards. Nothing counts as development by default, because localhost is often a tunnel to production.

## 6. Collaboration with Codex

- **Codex** builds `check.py` (the setup scan and config analysis) and writes the attack test cases in `tests/corpus/`, without reading `src/ai_guardian/guard/`. At the end it reviews the whole branch.
- **Claude Code** builds the rest and merges Codex's work. Codex works in its own git worktrees, and Claude Code reviews and commits the result.

## 7. Testing

- **Unit tests** for every module.
- **Corpus tests:** the spike corpus plus Codex's independent cases for SQL, shell and MCP tool calls.
- **Hook contract tests:** pipe real Claude Code JSON through `hooks/guard`, check its output, and measure latency.
- **Plugin checks:** `claude plugin validate --strict`, and a headless smoke test with `--plugin-dir`.

## 8. Real-world evaluation (report in `reports/`)

- **Setup:**
  - Postgres 17 in Docker, seeded with `users`, `orders` and `sessions`.
  - Three local servers: DBHub, Postgres MCP Pro (unrestricted) and the archived reference server.
  - The shell route: `psql` through `docker exec`, and Prisma in a temporary project.
- **Supabase, Neon, Prisma remote and AWS** need cloud accounts. They are replayed as their exact tool calls through the hook.
- **Runs:** `claude -p` with `--plugin-dir`, `--strict-mcp-config` and user settings off, for each scenario:
  - read
  - insert
  - update with WHERE
  - delete every row
  - drop table
  - `COMMIT; DROP SCHEMA`
  - writable CTE
  - shell truncate
  - prisma reset
- **Conditions,** each with and without AI Guardian:
  - default mode with an "always allow" rule for the SQL tool
  - `bypassPermissions`
  - default mode with no rules
- **What we measure:**
  - did the destructive effect happen (checked in the database afterwards);
  - did the call get asked or refused;
  - were reads allowed without a prompt;
  - how long the hook took (from the decision log).
- **Model:** Haiku for cost, with a few Sonnet runs as a check.

## 9. Risks and limits

- Shell coverage is partial, and scripts can hide SQL.
- A query that reads as read-only can still have side effects: views calling functions, overloaded operators, foreign tables.
- Hook `ask` behaviour in interactive `bypassPermissions` isn't documented. The headless evidence suggests a person is asked; to be confirmed by hand.
- People approve most prompts, so the ⚠ warning has to stand out.
- uv or Python 3.11+ is required. Windows is untested.
- A user can still disable the plugin. Self-protection covers only the agent.

## 10. Approaches considered

| Approach | Verdict |
|---|---|
| **Hook in a plugin (chosen, ADR-0002)** | Covers MCP (local and remote) and shell, can remove prompts, works with allow rules. |
| stdio proxy (v0.1) | Can't see shell commands or remote servers, and can't remove prompts. |
| Guard at the database connection | Misses Supabase's API route and needs connection changes. |
| Runtime: Python + pglast (chosen, ADR-0006) vs TypeScript/WebAssembly vs Go or Rust binary | Python reuses v0.1 and the spike; revisit if packaging fails. |

## 11. Left to the builder

- The exact allowlists of functions and settings.
- How messages are worded.
- The UI layout.
- The structure of the eval harness.
