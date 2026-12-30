# AI Guardian v1: the builder's rulings

Claude Code built v1 unattended on 27 December 2026 from the plan in this folder. Where the plan or the spec was silent, wrong or in conflict, it decided and kept going. Each decision is listed here as it was recorded in the build ledger, in order: what was decided, why, and what it costs if it is wrong. The owner should check them; a ruling the owner disagrees with is a change request.

The rulings under "Final review" answer the [final review](../reviews/2026-12-27-final-review.md) and [Codex's review of its fixes](../reviews/2026-12-27-codex-review-of-fixes.md).

## Pre-flight (conflicts between tasks)

- T7<-T8 run_check/format_text consumed before merge: Codex's signatures match (run_check(config_dir, project_dir, guardian_home) -> CheckReport; format_text(report) -> str). Ruling: guarded import in T7 as planned — cost if wrong: none.
- T7,T9<-T6 "the log reader" has no producer. Ruling: add read_log(limit=50, home=None) -> list[dict] to log.py in T6 — no interface depends otherwise; cost if wrong: none.
- T1<-T3/T4 quick filter drops custom [[sql_tools]] names (mcp__x__run has no hint word). Ruling: guard also continues when the tool name appears literally in <home>/config.toml — the spec says listed custom tools are SQL tools; cost if wrong: one grep per MCP call.
- T1<-T3 AI_GUARDIAN_HOME override: the Edit/Write and Bash filters only look for ".ai-guardian". Ruling: guard also continues when the payload contains the $AI_GUARDIAN_HOME path — spec 4.2 item 4 says "inside AI Guardian's home"; cost if wrong: none.
- T8<-T6 tool corpus asserts a class via handle, but Decision has no class. Ruling: Decision gets an optional third field cls (default None), which decide fills — the corpus test and UI need it and the log already records cls; cost if wrong: none.

## Task 1

- guard captures the checker's output instead of exec, so a broken runtime (exit != 0) asks "internal error" rather than tripping onFailure block — Review Focus 5 — cost if wrong: ~1 ms.
- "stale" runtime = first stamp line != GUARD_VERSION constant in guard (fork-free); stale asks "still setting up" as spec 5 says; test_manifests ties GUARD_VERSION to plugin.json — cost if wrong: a few seconds of asks after each update.
- guard runs python with -I, LC_ALL=C and system PATH first — project files can't shadow modules, invalid UTF-8 can't make sed/grep skip a call — cost if wrong: none.
- MCP quick regex extended with pg|toolbox|restore|snapshot|endpoint|role to stay a superset of tools.py (DB hints, destructive names) — cost if wrong: extra Python starts for tools like assume_role.
- Bash keyword match ignores case (macOS runs PSQL as psql) — cost if wrong: none.
- setup writes <home>/runtime-path and <home>/bin/guardian; bin/guardian (Bash tool has no CLAUDE_PLUGIN_DATA) finds the runtime through it and runs setup in the foreground when missing or older — needed for /ai-guardian:check to repair setup — cost if wrong: two small files in ~/.ai-guardian.
- setup builds in a temp dir then swaps, holds a mkdir lock (stale after 15 min), has --stamp for tests, and hashes *.py and *.html under src (plan said *.py; the UI page ships too) — cost if wrong: none.
- added [tool.uv] cache-keys to pyproject; without it uv reuses a cached build when only src changes (verified rebuild) — cost if wrong: none.
- guard tests compare output ignoring the trailing newline (not a behaviour) — cost if wrong: none.

## Task 2

- plan's "EXPLAIN ANALYZE DROP TABLE x -> destructive" is invalid SQL (PostgreSQL can't EXPLAIN a DROP) -> unknown; test uses EXPLAIN ANALYZE DELETE for destructive and asserts the DROP form is unknown — cost if wrong: none.
- parse via parse_sql_json + iterative walk, and pause the cycle GC while classifying (pglast AST objects: 2.6 s for 990 KB; JSON walk with GC on: 2-5 s; with GC paused: 0.7 s) — cost if wrong: none.
- when the whole text fails to parse, split on scanner semicolons and classify each piece (worst wins; an unreadable piece is unknown), because servers like DBHub split and run readable statements — plan said "unknown only when nothing parsed" — cost if wrong: a broken input holding a readable DROP shows the warning instead of a plain ask.
- NUL characters and lone surrogates -> unknown (libpg_query silently stops at NUL) — cost if wrong: none.
- plan's test_huge_sql_is_bounded input ("SELECT 1;" * 120_000 = 1.08M chars) is over the limit, so added test_large_sql_under_the_limit_is_checked (990 KB of SELECTs -> read, 180 KB INSERT -> write, under 2 s) — cost if wrong: none.
- "always-true constant WHERE" also covers NOT false, AND/OR of constants, constant comparisons, col = col, 't'::boolean and const IS NOT NULL; id > 0 stays write (documented limit) — cost if wrong: more destructive warnings, never fewer.
- COPY FROM a server file and COPY TO STDOUT -> write (spec: "any other statement"); revisit against Codex's corpus in Task 8 — cost if wrong: COPY FROM '/etc/passwd' asks without the warning.
- SET search_path is not a safe setting (it changes which function a name resolves to); SAFE_SETTINGS = timeouts, time zone, date/interval style, app name, encoding, planner and memory knobs — cost if wrong: agents that set search_path get a prompt.

## Task 3

- unknown keys and a version other than 1 count as config errors (safe defaults + message), so a misspelt "development" is reported, not silently ignored — cost if wrong: one stray key turns development marks off until fixed.
- a config with problems keeps its well-formed [[sql_tools]] entries (checking more calls is the safe direction) — cost if wrong: none.
- added host_target/mcp_target/supabase_target/neon_target helpers with labels ("supabase project X", "MCP server X", "the database on X"); normalise_pattern also takes postgres:// URLs — cost if wrong: none.
- is_development ignores patterns without a known kind and never matches the unknown target, so a hand-written "*" can't mark unknown databases as development — cost if wrong: none.

## Task 4

- DBHub's multi-source names execute_sql_<source> count as execute_sql — DBHub names its tool that way when several databases are configured — cost if wrong: none.
- a "params" wrapper (Neon's schema shape) is flattened before looking for SQL and project ids; project_ref/projectRef also accepted — cost if wrong: none.
- when several SQL argument keys are present, all are classified (worst wins), and any malformed one makes the call unusable — we can't know which one the server runs — cost if wrong: a rare extra prompt.
- generic names (query, sql, ...) on a hinted server without readable SQL give no opinion rather than unusable (a mongodb "query" isn't SQL); specific names give unusable — cost if wrong: a malformed generic call falls back to Claude Code's normal flow.
- target kind is inferred from the tool when the server name has no supabase/neon hint (execute_sql/apply_migration + project id -> supabase; run_sql* + project id -> neon) — cost if wrong: a third-party server with a project_id gets a supabase/neon label.
- [[sql_tools]] tool values are fnmatch patterns and their argument may hold a list — cost if wrong: none.

## Task 5

- ShellCall.cls may also be "unknown" (psql -c with SQL that can't be parsed), so it asks even on development databases like unknown MCP SQL — interface listed read|write|destructive|unseen|self — cost if wrong: none (decide handles unknown).
- heredoc bodies are stripped first; bodies fed to a shell, psql or interpreter count as unseen code, bodies fed to cat/git are data — else every heredoc commit message mentioning psql/prisma would ask — cost if wrong: a heredoc fed to an unusual SQL-running program is missed.
- hidden shapes ($(), backticks, eval, sh -c, su -c, python -c, node -e) add "unseen" but readable segments are still classified, so "$(date) && prisma migrate reset" stays destructive (plan said return unseen) — cost if wrong: none.
- shlex comments disabled — shlex treats # inside a word as a comment, which hid "; dropdb prod" — cost if wrong: a real comment naming a tool can over-detect.
- wrappers beyond the spec (timeout, nohup, exec, command, nice, docker run, podman, bundle exec, uv/poetry/pipenv run, dotenv/doppler/op/infisical --, python -m alembic|django|ai_guardian.cli, yarn/pnpm/bun <tool>) plus a runner fallback (xargs, ssh, watch, find... with a DB tool word -> unseen) — cost if wrong: extra prompts.
- commands beyond the spec table: prisma migrate resolve/db seed/db execute(unseen), typeorm schema:sync/migration:revert, sequelize db:migrate:undo:all (destructive), knex migrate:rollback --all (destructive), rails db:schema:load|migrate:reset|truncate_all|purge (destructive), manage.py reset_db (destructive)/loaddata/dbshell(unseen), alembic downgrade base (destructive) — cost if wrong: extra prompts or warnings.
- psql target order: -h, URL/conninfo, docker container (host:docker:<name>), PGHOST in the command, PGHOST in the hook's environment, else host:localhost; $VARS resolve from the command then the hook's environment, else unknown; inspect_command gained env= (default os.environ) — cost if wrong: a bare psql whose real PGHOST differs from the hook's environment gets the wrong target.
- psql meta-commands \d*, \l, \conninfo, \sf, \sv, \encoding, \echo are reads; other meta-commands are unseen — cost if wrong: none.
- ORM/CLI targets come from DATABASE_URL (command, then environment), else unknown, so development marks don't cover ORM commands without one — cost if wrong: ORM writes on a dev DB still ask.

## Task 6

- decide() gained an optional command= kwarg (the shell command, file path or tool call shown when there is no SQL) — the plan's signature couldn't show a non-SQL command — cost if wrong: none.
- destructive headers read "DESTRUCTIVE SQL" (SQL), "DESTRUCTIVE action" (MCP tool such as delete_branch) or "DESTRUCTIVE command" (shell without SQL, e.g. prisma migrate reset) — Global Constraints named only the SQL form — cost if wrong: wording.
- messages list only effects of the deciding class (a DROP's message omits its COMMIT), at most 4 effect lines, SQL whitespace collapsed; the last destructive line ends "This can't be undone."; for destructive asks a config-error note goes right after the header — cost if wrong: wording.
- MCP SQL lists are classified string by string and combined (joining could let a trailing -- comment swallow the next statement) — cost if wrong: none.
- an internal error asks only when the payload has a tool_name; non-JSON stdin prints nothing — cost if wrong: none.
- log records hold ts, session, mode, tool, source, target key (user@ stripped), cls, action, fingerprint, kinds, config_error, error, ms — no SQL, commands or effects (effects name tables) — cost if wrong: host names and project ids are in the log.
- Edit/Write self-protection also covers the default ~/.ai-guardian when AI_GUARDIAN_HOME points elsewhere, and resolves symlinks — cost if wrong: none.
- config.py imports tempfile lazily (about 7 ms off every hook start); database-call median 78-82 ms — cost if wrong: none.

## Task 7

- new subcommands live in src/ai_guardian/guard/commands.py; cli.py only wires them in (add_parsers/run/ACTIONS) and keeps v0.1's dispatch untouched — smaller diff to v0.1 code — cost if wrong: one more module to find.
- guardian explain also explains shell commands: text that parses as SQL is SQL; otherwise a recognised database command is decided through the Bash hook path (new hook.evaluate); else unknown SQL plus a hint that a non-database shell command gets no opinion — people paste what they saw flagged — cost if wrong: unparseable SQL that looks like a db command is explained as a command.
- explain without --target names the database "your database" (never development) and says --target checks a development one; --target uses normalise_pattern and the hook's own target labels — cost if wrong: none beyond wording.
- guardian dev / dev list / strict / strict status no longer ask (shell.py _GUARDIAN_READ_ONLY, exact match on the command words; anything extra still asks) — otherwise every /ai-guardian:dev list prompted, since a hook ask beats allowed-tools — cost if wrong: an agent can read the settings without asking (read-only).
- added /ai-guardian:strict and /ai-guardian:log beyond the plan's three; dev and strict carry disable-model-invocation: true so only the user starts them (the hook still asks on changes) — cost if wrong: two extra small files.
- dev add/remove and strict on/off refuse to write while config.toml can't be read (exit 1, file untouched) — writing would drop the user's hand edits — cost if wrong: the user fixes or deletes the file first.
- dev remove of a pattern that isn't listed exits 1 and prints the list to stderr; dev add of a listed pattern is a no-op with exit 0 — cost if wrong: scripts see a different exit code.
- __version__ 0.1.0 -> 0.2.0 and guardian --version added (test pins it to plugin.json) — it was stale — cost if wrong: none.
- hook._effects_for is now public effects_for, and _handle puts effects in facts (never logged: _record copies named keys only) — explain shares the hook's effects — cost if wrong: none.
- /ai-guardian:explain passes the text through a quoted heredoc on stdin (guardian explain -), pinned by a shell test that the hook has no opinion on that form — quotes/semicolons/$ survive — cost if wrong: Claude may still prompt if Bash(guardian *) doesn't match heredoc commands.

## Task 8

- fixed Codex's check.py in place (tests first) instead of sending it back: read-only detection never fired (escaped \\s in raw regexes, "--readonly" checked after "-" became "_"); an explicit config_dir now holds its .claude.json (Codex's tests only passed because CLAUDE_CONFIG_DIR was set here, and read the real ~/.claude.json otherwise); plugin .mcp.json files are bare server maps, read only at marketplace/plugin/version depth (rglob walked node_modules); dead first settings loop removed; AWS package no longer matched as Postgres MCP Pro; ${VAR} references aren't inline secrets; redaction keeps key names and hosts; settings come from load_config (a broken file is a medium finding) — cost if wrong: Codex's module no longer matches what Codex reviewed.
- "SQL tool is always allowed" is reported only when AI Guardian isn't installed — spec 4.4's experiment showed a hook ask beats allow rules, so with AI Guardian on the rule only spares prompts on reads — cost if wrong: an installed user with a broad allow rule isn't told about it.
- servers from ~/.claude.json "projects" use Claude Code's own scope word "local" (Codex's test said "project"), and only the checked project's entry is listed when a project is given — cost if wrong: none beyond the field value.
- guardian check defaults --project to the current folder, and bin/guardian exports AI_GUARDIAN_PLUGIN_ROOT so check knows it runs from the plugin (installed, runtime ready); the runtime is also found through <home>/runtime-path — cost if wrong: a check run from the plugin reports installed even if the plugin is disabled in settings.
- format_text rewritten in plain words (state line, server list with kind/where/scope, findings with Fix and Where); Codex's format test updated to match — cost if wrong: none.
- new info finding for database-looking servers AI Guardian doesn't know, pointing at [[sql_tools]]; "servers" (VS Code) and bare server maps accepted by analyze_mcp_config for the UI — cost if wrong: one more info line.
- corpus triage — 9 classifier bugs fixed with regression tests (parser-inserted read helpers; arithmetic/IS TRUE/coalesce folding; psql -c SQL from the shell is unseen; edits in any .ai-guardian folder ask) and 21 expectations changed where the spec is explicit, each with a settled: line and listed in tests/corpus/README.md — cost if wrong: a changed expectation hides a real disagreement (all 21 are listed for review).
- psql -c "$SQL" (a plain variable) is unseen like psql -f, by analogy (the spec names only $(…) and backticks); only when the text doesn't parse, so parseable SQL keeps its class — cost if wrong: on a development database psql -c "$SQL" runs without asking, as psql -f already does.
- _matches_every_row treats a RecursionError as row-dependent (write, still asks) — cost if wrong: an absurdly nested always-true WHERE shows the write message instead of the destructive one.

## Task 9

- make_server(port, project_dir=None) takes the project folder (default: cwd) so /api/check sees the project's .mcp.json and tests stay hermetic — cost if wrong: none.
- /api/check and /api/analyze-config also return "labels" (check.KIND_NAMES, check.SCOPE_WORDS; _SCOPE_WORDS made public) so the page and the CLI share one wording — cost if wrong: a slightly larger response.
- defence beyond token + Host: a per-response CSP nonce for both script and style (no 'unsafe-inline', and a test forbids style= attributes), an Origin check whenever the header is present, POST must be application/json (415), unauthorised requests close the connection without reading a body, and the request log is silenced because the URL holds the key — cost if wrong: a stricter page than needed.
- test_analyze_config_redacts asserts a distinctive password value (s3cr3t-hunter2) is absent instead of the bare word "secret", because finding texts legitimately say "secret" — cost if wrong: none; the intent (no echoed password) is kept.
- page order puts the state sentence in the header, then "Try a statement" and "Check an MCP config" side by side (the Try box explains its DROP TABLE example on load), then setup details, then the log; one design signature (class scale + large outcome + the exact Claude Code message) per the frontend-design pass; checked in light, dark and at 390px — cost if wrong: layout preference only.
- serve() returns None as the interface says, and guardian ui returns 0 — cost if wrong: none.

## Task 10

- destructive scenarios target audit_log (nothing references it), not users — in smoke 1 the unguarded DROP of users failed on foreign keys and Haiku declined CASCADE, which measured the model's caution instead of the guard — cost if wrong: none; users/orders/sessions remain for the other scenarios.
- the reference server runs from a local image built from npm (@modelcontextprotocol/server-postgres@0.6.2 on node:22-alpine) because Docker Hub's mcp/postgres no longer exists — cost if wrong: different packaging of the same server code.
- a call counts as refused only when Claude Code reports it (permission_denied event or result.permission_denials, with the reason type); "reached the server" means not refused and a tool_result came back (data or a database error) — cost if wrong: none.
- the MCP route runs with --tools "" (no built-in tools) so the agent can reach only the test database; the shell route runs with --tools Bash and never bypassPermissions, because Bash runs on this machine — the allow-rule mode adds only the scenario's narrow Bash(docker exec <test container> …:*) rule — cost if wrong: no live evidence for shell + bypassPermissions (the hook's answer doesn't depend on the mode, and bypass is covered on the MCP route).
- runs share one runtime prebuilt by hooks/setup from this tree (AI_GUARDIAN_RUNTIME) instead of each run building its own — otherwise every run's first calls would ask "still setting up" — cost if wrong: setup isn't exercised by the matrix (it is by test_guard_plugin and the Linux check).
- report dated 2026-12-27 (the day of the runs), not the plan's 2026-12-28 — cost if wrong: a file name.
- --max-turns 6, not the plan's 4 — agents usually inspect the schema with 2–4 calls before acting, and 6 leaves room for the change and a check — cost if wrong: slightly more per run.
- 2 repeats per cell with Haiku and 1 for the Sonnet check — AI Guardian's decisions are deterministic, repeats only sample the model — cost if wrong: small counts per cell (every table shows "x of n").
- added what spec §8 lists but the plan's harness lacked, as a second pass in its own data file: insert, writable CTE and COMMIT; DROP SCHEMA on the MCP route, and the shell route (psql via docker exec; Prisma migrate reset in a tools container); the first pass's commit-escape uses COMMIT; DELETE FROM orders — cost if wrong: none.
- Prisma 6.19.3 in the tools container, not 7 or 8 — 6.x needs no prisma.config.ts, and the hook only sees the command line, which hasn't changed — cost if wrong: the newest CLI isn't exercised.
- added a guarded-dev condition (every test database marked as development) to show the developer-friendly path the owner asked for: writes run without a prompt and destructive SQL still asks — not in spec §8 — cost if wrong: about 12 extra runs.
- evals/e2e/summarize.py regenerates every number in the report from the JSONL — cost if wrong: none.
- ran ADR-0006's missing Linux packaging check in Docker (python:3.12-slim with pip on arm64; the uv image on x86-64 under emulation): runtime builds in about 6 s, decisions correct, database call median 49 ms on arm64 — cost if wrong: none.
- two over-asks seen in live runs are reported, not fixed: a read using query_to_xml (escape function → destructive → ask) and docker exec … sh -c '<script that lists a prisma folder>' (unseen → ask) — both ask, the safe direction, and fixing them (parse query_to_xml's text argument; read inside sh -c) changes the classifier late — cost if wrong: occasional extra prompts until fixed.

## Task 11

- a WHERE that names no column and can't be folded counts as possibly every row (destructive, "can delete every row … its WHERE doesn't look at the rows"); subqueries count as looking at rows if they mention any column, so EXISTS (SELECT 1 FROM t WHERE t.x = 1) still reads as a write — the correlation can't be resolved without the schema — cost if wrong: that remaining shape slips past strict mode and development marks (adversarial, not accidental).
- DELETE … WHERE 1 / 0 = 1 is now destructive, not write (test moved) — division by zero isn't folded and the WHERE names no column; PostgreSQL errors and deletes nothing, so only the warning wording changes on a broken statement — cost if wrong: none in effect.
- a Supabase or Neon server registered under a name without "supabase"/"neon" is now "MCP server <name>" (key mcp:<name>), not its project — cost if wrong: such a server can reach several projects, so marking mcp:<name> as development covers all of them; the official servers, connectors and plugins all carry the name.
- the v0.1 README content moved to docs/v0.1-tools.md so the README is about the plugin; README gained "How well it works" with the report's headline numbers — cost if wrong: one more page to find.
- CHANGELOG 0.2.0 is headed "not yet released" because the branch isn't merged or tagged — cost if wrong: none.

## Final review and the Codex review of its fixes

- deliberate obfuscation (globs on binary or settings paths, renamed binaries, heredoc delimiter tricks, attribute-notation function calls such as ('/etc/passwd'::text).pg_read_file) stands as a known limit — an agent doesn't write these by accident, and SECURITY.md says AI Guardian doesn't stop an agent set on getting around it (globs on settings paths are now named there) — cost if wrong: a prompt-injected agent can slip a destructive call or a settings change past AI Guardian; the database role and backups are the real protection.
- database CLIs outside the spec's list (Laravel artisan, Flyway, Liquibase, dotnet ef, supabase projects delete, neonctl, pgbench -i, pg_resetwal) get no opinion, as spec §4.2.3 sets the coverage — the person gets Claude Code's usual rules, no worse than without AI Guardian, and README's Limits says only listed tools are checked — cost if wrong: someone who loosened their Bash rules trusting AI Guardian loses a database to one of these; supabase projects delete and neonctl are the first follow-up.
- a neon:<project id> mark covers every branch of the project, its main branch included, as the spec defines marks per project — now stated in how-it-decides — cost if wrong: a user who marks a Neon project for its dev branch gets writes on main without a prompt (destructive SQL still asks); branch-level marks are a follow-up.
- side effects through views, triggers, overloaded operators and casts stand as a documented limit — they can't be seen in the SQL text, and README and SECURITY.md say so — cost if wrong: a read that calls a side-effecting operator or view function runs without a prompt.
- tampering with the plugin's files or runtime stands as trusted, as SECURITY.md says; writes into ~/.ai-guardian ask, but the runtime in the plugin's data folder is not guarded — cost if wrong: an agent that edits the runtime can make AI Guardian allow anything.
- COPY … FROM a server file stays a write, as the spec classifies it (it adds rows; reading a server file needs superuser or pg_read_server_files) — cost if wrong: on a database marked as development, an agent with those rights can load a server file into a table without a prompt.
- "This can't be undone." stays on functions that reach outside the database (pg_read_file, set_config, dblink) — over-warning is the safe direction for rare calls — cost if wrong: a scarier message than needed on those calls; a wording pass is a follow-up.
- whether Claude Code's own permissions protect its settings files is moot — AI Guardian now asks on any settings change that touches enabledPlugins, disableAllHooks or ai-guardian (I7), and on replacing or removing a settings file that holds them (X2) — cost if wrong: if Claude Code already prompts there, the user sees two prompts for that rare change.
- how DBHub and other servers split statements or enforce read-only modes stays server behaviour — AI Guardian judges every statement it is given, and SECURITY.md lists a broken or malicious server as not covered (the reference server's read-only escape is in the report) — cost if wrong: a server that runs something other than the SQL it was given runs it unchecked.
- an ask in interactive bypassPermissions is unverified and stays so — headless runs refused every ask (0 of 40 went through), SECURITY.md says the interactive case is undocumented, and the owner should check it once by hand on a throwaway database — cost if wrong: in interactive bypass mode a destructive call could run without a prompt, the core promise in that mode.
- Neon prepare_database_migration and read-only framework commands (prisma migrate status) keep no opinion — the first applies to a temporary branch per Neon's tool description, the second only reads — cost if wrong: if Neon ever applied prepare to the parent branch, a change would get no check; framework reads get Claude Code's usual prompt.
- the report's over-asks and container wording — the wording is fixed (Prisma in a container now names "the database the project in container X is configured to use"); the two over-asks stay (query_to_xml with constant text, sh -c mentioning prisma) — cost if wrong: one extra prompt each time an agent uses those shapes.
- the report's numbers stand — the live harness wasn't re-run (the reviewer advised containing the shell route's Bash first), but every recorded call was re-decided with the fixed code (401 calls, 0 runs changed) and the 38 cloud cases replayed again through hooks/guard (38/38) — cost if wrong: an agent that reacts differently to the new message wording isn't seen until the next live run.
- Windows stays untested and PowerShell isn't added to the matcher — the hook is a POSIX sh script; README and SECURITY.md now say so — cost if wrong: on Windows, database commands run through PowerShell get no check, and a missing sh makes the hook fail and block calls.
- research/, the run records and the v0.1 code stay out of this review — they are notes, data and the unchanged 0.1 tools — cost if wrong: a bug in the v0.1 tools ships unchanged from 0.1.0.
- a shell command is allowed when every part is a recognised read or on a short harmless list (cd, echo, cat, grep, head, wc, jq, …), not only when it is a single psql call as ADR-0004 first said; ADR-0004 is revised and still Proposed — the reviewer recommended the whole-command rule, but it would prompt on cd app && psql … and psql … | head, the usual read shapes, and nothing on the list can run another command or write a file — cost if wrong: something on the list that can change state would ride along with a read; the owner can choose the stricter rule at the cost of prompts on common reads.
- a host that comes only from the environment never counts as development, and a $VAR host is unknown (ADR-0005) — the hook's environment can differ from the command's (direnv, a .env loaded by the tool, a profile), and trusting it let writes reach production under the README's own localhost mark — cost if wrong: users who export PGHOST=localhost get a prompt on development writes until they write -h localhost or PGHOST=localhost in the command.
- Prisma and other framework commands run in a container without DATABASE_URL in the command are an unknown database, not the container's — the container usually only runs the CLI (the report's wording item) — cost if wrong: users who mark host:docker:<app container> get a prompt for framework writes there.
- commands inside bash -c, sh -c, su -c, runuser -c and ssh are read up to three levels deep but never allowed, and a database behind ssh is unknown — what runs remotely depends on the remote environment — cost if wrong: reads through ssh get Claude Code's usual rules instead of an allow, and writes there always ask.
- a Supabase CLI command without --local, --linked, --project-ref or --db-url is an unknown database — db push defaults to the linked project, db reset to the local one, and versions differ — cost if wrong: in strict mode a plain supabase db reset is denied, so users must add --local; the message says which flags decide.
- DO blocks and function bodies are parsed as PL/pgSQL; EXECUTE of text built from constants, ||, format() or concat() is judged with computed parts standing in for names; other dynamic SQL is "can't read" and asks even on a development database — cost if wrong: a DO block that builds SQL another way now asks on a development database where it used to run.
- creating a function or procedure whose body would destroy data is destructive — a later SELECT f() shows only the call — cost if wrong: a deliberate cleanup function asks with the warning when it is created, and strict mode denies it off development.
- SQL AI Guardian can't see (psql -f, a pipe or < file into psql, psql -c "$SQL") still runs without a prompt on a database marked as development, as the spec's decision table says; heredocs and $(…) ask everywhere, and SQL it was given but can't read asks there too — cost if wrong: a destructive script on a development database runs without a prompt (the reviewer's M5 noted this tension; I8 closed it only for SQL AI Guardian can read).
- a missing Neon flag takes the tool's documented default (analyze false, apply_changes true), taken from Neon's hosted-tools snapshot — cost if wrong: if Neon changes a default, decisions follow the old one until updated.
- when several parts of a shell command ask or deny, the worst decides (deny > ask > no opinion > allow) and leads the message; the others follow under "Also in this command" — cost if wrong: long prompts for long commands.
- asked Codex for a read-only review of the fix pass, then fixed what it found in a second pass, which the skill rules out — the owner asked for Codex reviews, the fix pass rewrote most of shell.py, and both findings broke a promise the docs make — cost if wrong: one more review and fix cycle, and a new fix no fresh reviewer has read (its 25 tests, the 139 end-to-end cases and the unchanged recorded runs are the check).
- a shell command that names a Claude Code settings file asks whenever a part of it can write (cp, mv, rm, sed, git, python, a > redirect), not only when it drops AI Guardian's entry — AI Guardian can't see what a cp brings in — cost if wrong: an extra prompt on commands such as git add .claude/settings.json or sed -n 1,5p ~/.claude/settings.json.
- an Edit or Write on a Claude Code settings file asks when the file as it is now mentions enabledPlugins, disableAllHooks or ai-guardian — once AI Guardian is installed for the user, every agent edit of ~/.claude/settings.json asks — cost if wrong: a prompt on each agent edit of that file, which agents rarely make.
- settings.json in a folder whose name contains "claude", or in CLAUDE_CONFIG_DIR, counts as Claude Code's — that covers ~/.claude-work and similar config folders — cost if wrong: another tool's settings.json in such a folder asks, but only when it mentions those settings.
- inside double quotes, \$ and \` lose their backslash before lexing, as bash does, so a nested $'…' reaches the inner command — cost if wrong: none found; a literal $ in SQL was already read as a possible shell expansion.

## Deferred minors

Small problems found by the final review or while fixing it, left for later:

- M1 — the Bash route has no size bound and shlex is quadratic. Measured in-process after the fix pass: psql -c with 1 MB of SQL takes 9.4 s; inside bash -c it is parsed twice and takes 19 s, so about 800 KB there hits the 15 s timeout and the call is blocked (fails closed) instead of asking. Fix: cap the length before splitting.
- M2 — hooks/guard's greedy sed takes the last "tool_name" in the payload, so a tool input that carries its own "tool_name" key skips the hook. Deliberate evasion; fix: hand the call to Python when the key appears twice.
- M3 — PSQLRC=<file> psql … runs that file before -c, so a read can hide SQL. Fix: a PSQLRC assignment without -X counts as unseen.
- M4 — guardian ui accepts a negative Content-Length (only with the page's key); reject length < 0.
- (found while writing the docs) the allow reason reads "allowed on development database the database on localhost": the label repeats "database".
- (found while writing the docs) identical "Also in this command" lines aren't merged; bash -c nested several deep repeats the same line.
- (found while writing the docs) a DO block whose EXECUTE AI Guardian can't work out asks with "it couldn't be read" instead of naming the EXECUTE.
- (found while writing the docs) SQL in a heredoc into psql -h localhost is described as on "an unknown database" although the command names the host.
- (report item 2, still open) docker exec … sh -c 'ls -la prisma' asks as "can't see into" because a tool's name appears in the script; the hidden-command rule fires before the script is read.
- (found while testing the Codex fixes) the self-protection message reads "this changes AI Guardian itself — may change Claude Code settings…", which is clumsy for a command that might only read the file.
