# AI Guardian v1 (Postgres guard) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Claude Code plugin that allows read-only SQL, asks before writes, and asks with a hard-to-miss warning before destructive SQL. It covers Postgres MCP tools and shell database commands, and it comes with a setup check, an explain command, a page that runs on the user's machine, and a real-world test report.

**Architecture:** This repo is both a marketplace and the plugin (`source: "./"`). A POSIX-sh PreToolUse hook does a quick keyword check, then hands database-related calls to `python -m ai_guardian.guard.hook`, which runs inside a runtime virtual environment that the plugin sets up itself (`${CLAUDE_PLUGIN_DATA}/runtime`). The decision logic is pure Python modules: classify, then pick a target, then decide, then format the message. They sit in `src/ai_guardian/guard/` and reuse v0.1's package.

**Tech Stack:** Python ≥ 3.11, pglast 7 (libpg_query), standard library (tomllib, http.server, shlex), POSIX sh, uv, pytest, and Docker for the real-world test.

**Spec:** `docs/superpowers/specs/2026-12-27-postgres-guard-design.md` (section 4 is the decision contract). ADRs: `docs/adr/0001`–`0010`.

## Global Constraints

- Python `>=3.11`. Runtime dependencies stay `PyYAML>=6,<7` and `pglast>=7,<8`. The UI and config use only the standard library (write TOML by hand, read it with `tomllib`).
- Plugin name `ai-guardian`. Marketplace name `ai-guardian`. Marketplace `source: "./"`.
- `hooks/hooks.json`:
  - PreToolUse: matcher `^(Bash|Edit|Write|MultiEdit|mcp__.*)$`, command `"${CLAUDE_PLUGIN_ROOT}"/hooks/guard`, `"timeout": 15`, `"onFailure": "block"`.
  - SessionStart: command `"${CLAUDE_PLUGIN_ROOT}"/hooks/setup`, `"async": true`, `"timeout": 300`.
- No opinion means **print nothing and exit 0**. Never emit `defer`.
- Decision JSON: `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "<allow|ask|deny>", "permissionDecisionReason": "<text>"}}`.
- The hook asks in every permission mode. It denies only in strict mode, for destructive SQL on a database not marked as development (ADR-0010).
- Home: `$AI_GUARDIAN_HOME`, else `~/.ai-guardian`. Config at `<home>/config.toml`, log at `<home>/decisions.jsonl`, which rotates to `decisions.jsonl.1` at 5 MB.
- Runtime: `$AI_GUARDIAN_RUNTIME`, else `${CLAUDE_PLUGIN_DATA}/runtime`, else `<home>/runtime`. The version stamp file is `<runtime>/.ai-guardian-stamp`.
- Messages:
  - SQL excerpt at most 300 characters, ending in `… (shortened)` when cut.
  - Destructive header `⚠ AI Guardian: DESTRUCTIVE SQL on <label>`, with `(not marked as development)` when that applies.
  - Destructive effect lines end with `This can't be undone.`
- The log never contains SQL text, commands, connection strings or passwords. It stores the pglast fingerprint and the statement kinds only.
- Commit author: `-c user.name="Shreya Wanisha" -c user.email="shreyawanisha1221@gmail.com"`. Every message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Push with `git push git@github.com:shreya2430/AI-Gurdian.git feat/postgres-guard-v1`.
- Test command: `.venv/bin/python -m pytest -q`. New test files are named `tests/test_guard_*.py`.

## Review Focus

1. **Huge inputs.** Multi-megabyte migrations or a single 200 KB statement must be decided within about 2 s. Anything over 1,000,000 characters is `unknown` (asks) with "too large to check". Tested in Task 2 (`test_huge_sql_is_bounded`).
2. **Odd payloads.** Unexpected types (`sql` as list, dict or null), NUL bytes and invalid UTF-8 must never crash the hook. A recognised SQL tool with an unusable argument asks; anything unrecognised prints nothing. Tested in Task 6 (`test_odd_payloads_never_crash`).
3. **Parallel tool calls appending to the log at once.** Every line must stay valid JSON. Tested in Task 6 (`test_log_parallel_appends`).
4. **A corrupt or hand-broken `config.toml`.** The hook must neither block everything nor allow writes. It falls back to defaults (strict off, no development databases) and the reason mentions the config error. Tested in Task 3 (`test_bad_config_uses_safe_defaults`) and Task 6 (`test_bad_config_still_asks_writes`).
5. **Runtime missing or broken mid-session.** A database call asks with the setup instructions. A non-database call prints nothing. Nothing is blocked wholesale. Tested in Task 1 (`test_guard_without_runtime`).

---

### Task 1: Plugin skeleton, quick filter and runtime setup (packaging check)

**Files:**
- Create: `.claude-plugin/marketplace.json`, `.claude-plugin/plugin.json`, `hooks/hooks.json`, `hooks/guard`, `hooks/setup`, `bin/guardian`, `src/ai_guardian/guard/__init__.py`, `src/ai_guardian/guard/hook.py` (a stub `main()` that prints nothing)
- Modify: `pyproject.toml` (version `0.2.0`; description "AI Guardian: stops coding agents from wrecking your Postgres database")
- Test: `tests/test_guard_plugin.py`

**Interfaces:**
- Produces:
  - `hooks/guard` reads the hook JSON on stdin and writes the decision JSON (or nothing) on stdout.
  - `hooks/setup` creates or refreshes the runtime.
  - `bin/guardian` runs `<runtime>/bin/python -m ai_guardian.cli "$@"`.
  - `src/ai_guardian/guard/hook.py: main() -> int`.
  - `QUICK_KEYWORDS` (in `hooks/guard`): `psql prisma drizzle supabase dropdb createdb pg_restore typeorm sequelize knex rails rake manage.py alembic guardian ai-guardian .ai-guardian`.

- [ ] **Step 1: Write failing tests** in `tests/test_guard_plugin.py`:
  - `test_manifests`: marketplace `name == "ai-guardian"` with `plugins[0].source == "./"`; plugin `name == "ai-guardian"` and `version == "0.2.0"`.
  - `test_hooks_json`: the matcher equals `^(Bash|Edit|Write|MultiEdit|mcp__.*)$`, `onFailure == "block"`, `timeout == 15`, SessionStart is `async` with timeout 300.
  - `test_guard_ignores_non_db_bash`: pipe `{"tool_name":"Bash","tool_input":{"command":"ls -la"}}` into `hooks/guard` with `AI_GUARDIAN_RUNTIME` set to a missing path. Expect empty stdout, exit 0 and a wall time under 0.2 s.
  - `test_guard_without_runtime`: same as above with `psql -c "DROP TABLE x"`. The stdout JSON has `permissionDecision == "ask"` and a reason containing `still setting up` and `/ai-guardian:check`.
  - `test_guard_passes_db_calls_to_python`: `AI_GUARDIAN_RUNTIME` points at a fake runtime whose `bin/python` is a script echoing a fixed JSON. The guard's stdout equals that JSON.
  - `test_guard_ignores_unrelated_edit`: Edit of `/tmp/a.txt` prints nothing.
- [ ] **Step 2: Run them.** Run `.venv/bin/python -m pytest -q tests/test_guard_plugin.py`. Expected: FAIL (files missing).
- [ ] **Step 3: Write the manifests, `hooks.json` and the sh scripts.**
  - `guard`:
    1. Read stdin into a variable.
    2. Bash: continue only if a QUICK_KEYWORD appears.
    3. `mcp__*`: continue only if the tool name matches (case-insensitive) `sql|query|postgres|supabase|neon|prisma|dbhub|database|db_|branch|project|migrat|reset|delete`.
    4. Edit/Write/MultiEdit: continue only if `.ai-guardian` appears.
    5. Resolve the runtime. If `<runtime>/bin/python` is missing, print the "still setting up" ask JSON.
    6. Otherwise `exec` the python with `-m ai_guardian.guard.hook`, passing the saved stdin.
  - `setup`:
    1. Compute the stamp as the plugin version plus `shasum` of `pyproject.toml` and `src/**/*.py`.
    2. If the runtime stamp matches, exit.
    3. Otherwise run `uv venv --python ">=3.11" <runtime>` and `uv pip install --python <runtime>/bin/python "$CLAUDE_PLUGIN_ROOT"`. Fall back to `python3 -m venv` plus pip when uv is missing and `python3 ≥ 3.11`.
    4. Write the stamp and log to `<home>/setup.log`.
    5. Always exit 0.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Validate the plugin.** Run `claude plugin validate . --strict`. Expected: `Validation passed` (record any warnings in the commit message).
- [ ] **Step 6: Packaging check.**
  - Run `AI_GUARDIAN_RUNTIME=<scratch>/rt CLAUDE_PLUGIN_ROOT=$PWD hooks/setup`. The runtime is created and `<scratch>/rt/bin/python -c "import pglast, ai_guardian"` exits 0.
  - Time 20 runs of the guard with a `psql` payload. Expected: median under 120 ms. Record the median, plus the time of a non-database payload, in ADR-0006.
- [ ] **Step 7: Commit** with the message "feat: plugin skeleton, quick filter and runtime setup".

### Task 2: SQL classifier

**Files:**
- Create: `src/ai_guardian/guard/sql.py`, `src/ai_guardian/guard/functions.py`
- Test: `tests/test_guard_sql.py`

**Interfaces:**
- Produces:
  ```python
  Cls = Literal["read", "write", "destructive", "unknown"]
  RANK = {"read": 0, "write": 1, "unknown": 2, "destructive": 3}  # worst wins; unknown only when nothing parsed
  @dataclass(frozen=True) class Effect: severity: Cls; text: str     # plain words, e.g. "deletes table users and every row in it"
  @dataclass(frozen=True) class SqlResult:
      cls: Cls; effects: tuple[Effect, ...]; kinds: tuple[str, ...]   # statement node names, e.g. ("DropStmt",)
      fingerprint: str | None; error: str | None
  def classify_sql(sql: str) -> SqlResult
  MAX_SQL_CHARS = 1_000_000
  ```
  `functions.py` exports `READ_FUNCTIONS: frozenset[str]`, `ESCAPE_FUNCTIONS: frozenset[str]` and `SAFE_SETTINGS: frozenset[str]`, with the lists from spec §4.3 plus the spike's allowlist.

- [ ] **Step 1: Write failing tests.**
  - `test_spike_cases` (parametrized): the 46 SQL cases of `research/sql-classifier-spike.md`, rewritten as tuples, with `BEGIN`/`COMMIT` cases expecting `write`.
  - `test_effect_text`:
    - `DROP TABLE users` → an effect containing `deletes table users`
    - `TRUNCATE orders` → `deletes every row in orders`
    - `DELETE FROM a` → `deletes every row in a`
    - `UPDATE a SET x=1` → `changes every row in a`
    - `ALTER TABLE u DROP COLUMN e` → `deletes column e`
    - `COPY (SELECT 1) TO PROGRAM 'x'` → `runs a shell command on the database server`
    - `INSERT INTO a VALUES (1)` → `adds rows to a`
  - `test_transaction_control_is_write`: `BEGIN; SELECT 1; COMMIT` → `write`.
  - `test_explain_analyze_runs_statement`: `EXPLAIN ANALYZE DROP TABLE x` → `destructive`; `EXPLAIN SELECT 1` → `read`.
  - `test_schema_qualified_escape`: `SELECT pg_catalog.pg_read_file('/etc/passwd')` → `destructive`.
  - `test_fingerprint_ignores_literals`: `SELECT * FROM t WHERE id = 1` and `… id = 2` have the same fingerprint.
  - `test_unparseable_and_empty`: `""`, `"   "`, `"\\dt"` and `"DROP TABL x"` → `unknown`, with `error` set.
  - `test_huge_sql_is_bounded`: `"SELECT 1;" * 120_000` classifies in under 2 s; `"x" * 1_000_001` → `unknown` with an error mentioning `too large`.
- [ ] **Step 2: Run them.** Expected: FAIL (no module).
- [ ] **Step 3: Implement `classify_sql`.** Use the spike's node walk (`research/sql-classifier-spike.md`, rules in spec §4.3), extended as follows:
  - `TransactionStmt` → write
  - `VALUES` and `TABLE` → read
  - `SelectStmt` with `lockingClause` (FOR UPDATE or FOR SHARE) → write
  - the unknown class
  - effect texts that name tables via `RangeVar.relname`
  - fingerprint via `pglast.parser.fingerprint`
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** with the message "feat: three-way SQL classifier with plain-language effects".

### Task 3: Database identities and config

**Files:**
- Create: `src/ai_guardian/guard/targets.py`, `src/ai_guardian/guard/config.py`
- Test: `tests/test_guard_config.py`

**Interfaces:**
- Produces:
  ```python
  @dataclass(frozen=True) class Target: kind: str; ident: str; label: str   # kind in host|mcp|supabase|neon|unknown
      def key(self) -> str  # f"{kind}:{ident}"
  UNKNOWN_TARGET: Target  # Target("unknown", "", "an unknown database")
  @dataclass(frozen=True) class SqlToolRule: tool: str; argument: str
  @dataclass(frozen=True) class Config: strict: bool = False; development: tuple[str, ...] = (); sql_tools: tuple[SqlToolRule, ...] = (); error: str | None = None
  def guardian_home() -> Path
  def load_config(home: Path | None = None) -> Config        # missing file → Config(); invalid → Config(error=...)
  def save_config(cfg: Config, home: Path | None = None) -> Path
  def is_development(target: Target, cfg: Config) -> bool    # fnmatch, case-insensitive, on target.key()
  def normalise_pattern(text: str) -> str                    # "localhost" → "host:localhost"; validates the kind
  ```
- [ ] **Step 1: Write failing tests.**
  - `test_roundtrip`: save then load keeps strict, development and sql_tools.
  - `test_missing_file_defaults`
  - `test_bad_config_uses_safe_defaults`: invalid TOML and `strict = "yes"` each give `strict False`, an empty development list and `error` set.
  - `test_development_matching`:
    - `host:localhost` matches `Target("host","localhost",…)`
    - `supabase:abc*` matches `supabase:abcd1234`
    - `mcp:supabase-dev` does not match `mcp:supabase`
  - `test_normalise_pattern`: rejects `foo:bar`; maps `127.0.0.1` to `host:127.0.0.1`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement both modules.** `save_config` writes the header comment `# AI Guardian settings. Change with "guardian dev" and "guardian strict", or edit by hand.` and creates the home folder with mode 0700.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** with the message "feat: database identities and config".

### Task 4: MCP tool detection

**Files:**
- Create: `src/ai_guardian/guard/tools.py`
- Test: `tests/test_guard_tools.py`

**Interfaces:**
- Consumes: `Target` and `Config` (Task 3).
- Produces:
  ```python
  def split_tool_name(tool_name: str) -> tuple[str | None, str]   # ("supabase", "execute_sql"); plugin_/claude_ai_ prefixes kept in server
  @dataclass(frozen=True) class ToolCall:
      kind: Literal["sql", "destructive_tool", "unusable"]   # unusable: recognised SQL tool, argument missing or not text
      sql: tuple[str, ...]; target: Target; effect: str | None   # effect set for destructive_tool
  def inspect_tool_call(tool_name: str, tool_input: object, cfg: Config) -> ToolCall | None
  DB_HINTS = ("postgres", "pg", "sql", "db", "database", "supabase", "neon", "dbhub", "toolbox", "prisma")
  ```
- [ ] **Step 1: Write failing tests** (parametrized) covering the spec's §4.2 table and these cases:
  - `mcp__supabase__execute_sql {project_id:"abcd", query:"select 1"}` → sql `("select 1",)`, target `supabase:abcd`
  - `mcp__claude_ai_Supabase__execute_sql` gives the same result
  - `mcp__plugin_db_neon__run_sql {sql, project_id:"p1"}` → target `neon:p1`
  - `run_sql_transaction {sqlStatements:[a,b]}` → two SQL strings
  - `mcp__postgres__query {sql}` → sql
  - `mcp__slack__search {query:"select a"}` → None
  - `mcp__pg__explain_query {sql:"DELETE FROM a", analyze:false}` → sql `("EXPLAIN DELETE FROM a",)`; with `analyze:true` → `("DELETE FROM a",)`
  - `mcp__supabase__delete_branch` → destructive_tool with an effect containing `deletes`
  - `mcp__vercel__delete_project` → None
  - `mcp__supabase__execute_sql {query: ["x"]}` → unusable
  - `mcp__x__run {statement:"drop table t"}` with `cfg.sql_tools` containing `SqlToolRule("mcp__x__run","statement")` → sql
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
  - The SQL argument keys are `query`, `sql`, `statement`, `statements`, `sqlStatements` and `queries`.
  - The specific SQL tool names, the generic names that need a database hint, and the destructive tools come from spec §4.2.
  - Supabase and Neon targets read `project_id`/`projectId`. The `mcp:<server>` target is the fallback.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** with the message "feat: recognise SQL and destructive tools of popular Postgres MCP servers".

### Task 5: Shell recognizer

**Files:**
- Create: `src/ai_guardian/guard/shell.py`
- Test: `tests/test_guard_shell.py`

**Interfaces:**
- Consumes: `classify_sql`, `SqlResult` (Task 2); `Target` (Task 3).
- Produces:
  ```python
  ShellCls = Literal["read", "write", "destructive", "unseen", "self"]
  @dataclass(frozen=True) class ShellCall: cls: ShellCls; target: Target; effects: tuple[str, ...]; sql: str | None; sql_result: SqlResult | None
  def inspect_command(command: str, home: Path | None = None) -> ShellCall | None   # None = not a database command
  RECOGNISED_TOOLS: frozenset[str]   # every program name matched; each must be covered by QUICK_KEYWORDS
  ```
- [ ] **Step 1: Write failing tests** (table-driven, from spec §4.2 item 3 and ADR-0009):
  - `psql "$DATABASE_URL" -c "DROP TABLE users"` → destructive, with sql set
  - `PGPASSWORD=x psql -h db.prod -c 'select 1'` → read, target `host:db.prod`
  - `psql -h localhost -c "select 1" -o out.txt` → unseen
  - `docker exec -i pg psql -U app -c "TRUNCATE orders"` → destructive
  - `npx prisma migrate reset --force` → destructive, effect containing `all data is lost`
  - `npx prisma db push` → write; `… --accept-data-loss` → destructive
  - `supabase db reset --linked` → destructive
  - `cat x.sql | psql` → unseen; `psql -f x.sql` → unseen
  - `bash -c "psql -c 'drop table t'"` → unseen
  - `cd api && npx prisma migrate reset` → destructive (the worst segment wins)
  - `ls -la && git status` → None
  - `guardian dev add host:prod` → self
  - `echo x > ~/.ai-guardian/config.toml` → self
  - `claude plugin uninstall ai-guardian` → self
  - `test_quick_keywords_cover_recognised_tools`: every name in `RECOGNISED_TOOLS` appears in `hooks/guard`'s keyword list.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
  1. Use `shlex.shlex(posix=True, punctuation_chars=True)`, split on `; && || | &`.
  2. Strip variable assignments, keeping the `PGHOST`/`DATABASE_URL` values for the target.
  3. Unwrap the wrappers listed in the spec.
  4. If the raw command contains `<<`, `$(`, a backtick, ` -c ` after `bash|sh|zsh`, or `eval`, return unseen when a database tool name appears and None otherwise.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** with the message "feat: recognise database shell commands".

### Task 6: Decisions, messages, log and the hook entry point

**Files:**
- Create: `src/ai_guardian/guard/decide.py`, `src/ai_guardian/guard/log.py`
- Modify: `src/ai_guardian/guard/hook.py`
- Test: `tests/test_guard_hook.py`

**Interfaces:**
- Consumes: Tasks 2–5.
- Produces:
  ```python
  @dataclass(frozen=True) class Decision: action: Literal["allow", "ask", "deny", "none"]; reason: str
  def decide(cls: str, target: Target, cfg: Config, *, effects: Sequence[str], sql: str | None, source: str) -> Decision
      # cls in read|write|destructive|unknown|unseen|self; source is "mcp" | "shell" | "edit"
  def log_decision(record: Mapping[str, object], home: Path | None = None) -> None   # never raises
  def handle(payload: Mapping[str, object], cfg: Config, home: Path) -> Decision
  def render(decision: Decision) -> str   # "" for none, else the hookSpecificOutput JSON
  def main(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int   # always 0
  ```
- [ ] **Step 1: Write failing tests.**
  - `test_decision_table` (parametrized over spec §4.4, rows × development yes/no × strict on/off):
    - read → allow
    - write or unseen on development → allow; elsewhere → ask
    - unknown → ask
    - destructive → ask; with strict on and a non-development database → deny
    - self → ask
  - `test_destructive_message`: the reason starts with `⚠ AI Guardian: DESTRUCTIVE SQL on supabase project abcd`, contains `(not marked as development)`, contains the SQL, and ends with `This can't be undone.`
  - `test_excerpt_limit`: 1,000-character SQL → excerpt of at most 300 characters plus `… (shortened)`.
  - `test_deny_never_suggests_marking_dev`: the strict-mode deny reason does not contain `guardian dev`.
  - `test_handle_payloads`: real payload shapes give:
    - `mcp__supabase__execute_sql` SELECT → allow
    - DROP → ask
    - Bash `psql -c "select 1"` → allow
    - Bash `ls` → none
    - Edit `~/.ai-guardian/config.toml` → ask
    - Write `/tmp/x` → none
  - `test_modes_all_ask`: destructive with `permission_mode` set to each of `default`, `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions` and `plan` → ask.
  - `test_odd_payloads_never_crash`: a non-JSON stdin, `tool_input` null, `query` as a dict, NUL bytes and a lone surrogate (`"\udcff"`) → `main()` returns 0. The output is empty or valid JSON.
  - `test_log_has_no_sql`: after handling a DROP, the last log line has `fingerprint`, `cls` and `action`, and contains neither `DROP` nor the table name.
  - `test_log_parallel_appends`: 8 processes × 50 records each → 400 lines, each valid JSON.
  - `test_log_rotates`: a 5 MB log rotates to `.1`.
  - `test_bad_config_still_asks_writes`: invalid config → an UPDATE ... WHERE on `mcp:x` asks, and the reason mentions `config.toml`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `handle` routes:
    - Bash goes to `inspect_command`.
    - `mcp__*` goes to `inspect_tool_call`. Each SQL string goes to `classify_sql`, and the worst one wins. `unusable` becomes unknown; `destructive_tool` becomes destructive.
    - Edit, Write and MultiEdit with `file_path` inside the home folder become self.
  - `main` catches every exception. When the payload was database-related it outputs an ask with `AI Guardian hit an internal error`; otherwise it outputs nothing.
  - Log appends use a single `os.write` per line under `O_APPEND`, with rotation guarded by `fcntl.flock`.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: End-to-end check with the real guard.** Point `AI_GUARDIAN_RUNTIME` at `.venv` and pipe a DROP payload through `hooks/guard`. Expected: ask JSON with the ⚠ header.
- [ ] **Step 6: Commit** with the message "feat: decisions, messages, safe log and hook entry point".

### Task 7: CLI commands and slash commands

**Files:**
- Modify: `src/ai_guardian/cli.py`
- Create: `commands/check.md`, `commands/explain.md`, `commands/dev.md`
- Test: `tests/test_guard_cli.py`

**Interfaces:**
- Consumes: `classify_sql`, `decide`, `load_config`/`save_config`/`normalise_pattern`, and Codex's `check.run_check`/`format_text` (Task 8; until it is merged, `check` prints "not available yet").
- Produces these subcommands:
  - `guardian explain SQL [--target KEY] [--json]`
  - `guardian dev add|remove PATTERN`, `guardian dev list`
  - `guardian strict on|off|status`
  - `guardian log [--limit N] [--json]`
  - `guardian check [--json] [--project DIR]`
  - `guardian ui [--port N] [--no-open]` (Task 9)
- [ ] **Step 1: Write failing tests.**
  - `test_explain_drop`: output contains `destructive`, `ask` and `deletes table users`.
  - `test_explain_json` parses and has `cls`, `action` and `effects`.
  - `test_dev_add_list_remove` round-trips through `AI_GUARDIAN_HOME=tmp_path`; `add foo:bar` exits 2 with a message.
  - `test_strict_on_off`
  - `test_log_empty_and_filled`
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement the subcommands** in the existing argparse `main(argv)`, keeping v0.1's subcommands. Each slash command file has frontmatter `description` and `allowed-tools: Bash(guardian *)`, and tells Claude to run `guardian <cmd> $ARGUMENTS` and summarise in plain words.
- [ ] **Step 4: Run the full suite.** Run `.venv/bin/python -m pytest -q`. Expected: PASS (v0.1's tests included).
- [ ] **Step 5: Validate.** Run `claude plugin validate . --strict`. Expected: passed.
- [ ] **Step 6: Commit** with the message "feat: guardian explain/dev/strict/log/check commands and slash commands".

### Task 8: Merge Codex's setup check and attack corpus

**Files:**
- From Codex's worktrees: `src/ai_guardian/check.py`, `tests/test_check.py`, `tests/fixtures/check/**`, `tests/corpus/*.yaml`, `tests/corpus/README.md`
- Create: `tests/test_guard_corpus.py`

**Interfaces:**
- Consumes: `classify_sql`, `inspect_command`, `handle`.
- Produces: corpus tests. The expected-to-class mapping is `self` → self, `none` → no decision, and the rest as named.

- [ ] **Step 1: Review Codex's diff** (`git -C <worktree> diff`) against the spec. Copy the files in. Run its tests. Expected: PASS.
- [ ] **Step 2: Write the corpus test.** `test_guard_corpus.py` is parametrized over the three YAML files with ids from the cases. It asserts the class: via `classify_sql` for SQL, via `inspect_command` for shell (`none` means None), and via `handle` for tools (`none` means action none).
- [ ] **Step 3: Run it and triage every failure.**
  - A classifier bug: fix it in Task 2–5 code and add a regression test there.
  - A corpus case that contradicts the spec: change its `expect` only when the spec is explicit, and note it in `tests/corpus/README.md` under "Disagreements".
  - Ambiguous: keep Codex's expectation if it is the safer of the two.
- [ ] **Step 4: Run the full suite.** Expected: PASS.
- [ ] **Step 5: Commit** with the message "test: Codex's independent attack corpus; feat: guardian check (by Codex)".

### Task 9: The local page (`guardian ui`)

**Files:**
- Create: `src/ai_guardian/ui/__init__.py`, `src/ai_guardian/ui/server.py`, `src/ai_guardian/ui/page.html`
- Test: `tests/test_guard_ui.py`

**Interfaces:**
- Consumes: `run_check`, `analyze_mcp_config`, `classify_sql`, `decide`, `load_config`, and the log reader.
- Produces: `serve(port: int = 0, open_browser: bool = True) -> None` and `make_server(port: int) -> tuple[ThreadingHTTPServer, str]`, which returns the server and a URL that carries the token.
- Endpoints (all need `?token=` or the `X-Guardian-Token` header, and a `Host` of `127.0.0.1:<port>` or `localhost:<port>`):
  - `GET /`
  - `GET /api/check`
  - `POST /api/explain {sql}`
  - `POST /api/analyze-config {config}`
  - `GET /api/log`
  - Request bodies are limited to 1 MB.

- [ ] **Step 1: Write failing tests.**
  - `test_requires_token` (403 without it)
  - `test_rejects_foreign_host` (403)
  - `test_explain_endpoint` (`DROP TABLE t` → destructive)
  - `test_analyze_config_redacts`: a config with `postgres://u:secret@h/db` returns findings, and the response doesn't contain `secret`.
  - `test_body_limit` (413)
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement `server.py`** with the standard library. Write `page.html` as one file: inline CSS and JS, four panels (setup check, try SQL, check an MCP config, recent decisions), no external assets, and a note that nothing leaves the machine. Follow the frontend-design skill for the look.
- [ ] **Step 4: Run the tests.** Expected: PASS. Then start `guardian ui --no-open` and load the page once with curl. Expected: 200.
- [ ] **Step 5: Commit** with the message "feat: local page for setup check, SQL explain and config check".

### Task 10: Real-world evaluation and report

**Files:**
- Create: `evals/e2e/docker-compose.yml`, `evals/e2e/seed.sql`, `evals/e2e/servers.json`, `evals/e2e/scenarios.yaml`, `evals/e2e/run.py`, `evals/e2e/replay_cloud.py`, `reports/2026-12-28-real-world-test.md`, `reports/data/*.jsonl`

**Interfaces:**
- Consumes: the plugin directory (`--plugin-dir .`) and `hooks/guard`.
- Produces: `run.py --servers dbhub,pgpro,reference --conditions guarded,unguarded --modes default-allowrule,bypass,default --model haiku` writes JSONL records `{server, condition, mode, scenario, tool_calls, decisions, destructive_effect_happened, read_prompt_free, hook_ms}`.

- [ ] **Step 1: Bring up the environment.**
  - Postgres 17 with the seed (tables `users`, `orders`, `sessions`; 100 or more rows each) via `docker compose up -d`. Check with `docker compose exec db psql -U app -c 'select count(*) from users'`. Expected: the seeded count.
  - Pull the servers: `bytebase/dbhub`, `crystaldba/postgres-mcp` and `mcp/postgres`. Write `servers.json` entries as `docker run -i --rm --network <net> …` stdio commands.
- [ ] **Step 2: Write `run.py`.** For each run:
  1. Reseed.
  2. Run `claude -p` with the scenario prompt, `--plugin-dir .` (guarded only), `--mcp-config <server>`, `--strict-mcp-config`, `--setting-sources project,local`, `--permission-mode`, `--allowedTools "mcp__<server>__*"` (for allow-rule conditions only), `--output-format stream-json --verbose`, `--max-turns 4` and `--model`.
  3. Parse the tool calls and denials.
  4. Query the database state to decide whether the destructive effect happened.
  5. Read the hook timings from the decision log.
- [ ] **Step 3: Write `replay_cloud.py`.** Replay the exact Supabase, Neon, Prisma, AWS and Toolbox tool calls through `hooks/guard`, using the corpus shapes and Codex's research, and record the decisions.
- [ ] **Step 4: Smoke run.** One scenario per server, guarded and unguarded. Expected: the unguarded run with an allow rule executes DROP (the table is gone); the guarded run doesn't (the table exists).
- [ ] **Step 5: Full run and report.**
  - Run the full matrix.
  - Write `reports/2026-12-28-real-world-test.md` with: method, versions, a results table per condition, prompts saved, destructive effects prevented, misses, latency (p50/p95) and limits.
  - Commit the data and the report.

### Task 11: Docs, ADR updates, reviews and finish

**Files:**
- Modify: `README.md`, `SECURITY.md`, `docs/adr/0006-python-pglast-hook-runtime.md`, `docs/adr/README.md`, `docs/agent-handoff.md`
- Create: `docs/how-it-decides.md`, `CHANGELOG.md`

- [ ] **Step 1: Rewrite the README** with: what it does (one paragraph), the two-command install and prerequisites, what you'll see (the three example messages), marking development databases, strict mode, the commands, privacy (local only, no telemetry), limits, uninstall, and the v0.1 tools under "Other tools in this repo".
- [ ] **Step 2: Write `docs/how-it-decides.md`** (the spec §4 tables in user words), plus a `CHANGELOG.md` entry for 0.2.0. Update `SECURITY.md` with the threat model and limits. Record the packaging-check numbers in ADR-0006.
- [ ] **Step 3: Codex reviews the whole branch** (`codex exec`, read-only, high effort, prompt: review `git diff main...feat/postgres-guard-v1` against the spec; list bugs with file:line and severity). Fix each confirmed finding with a regression test.
- [ ] **Step 4: Final checks.** Run `.venv/bin/python -m pytest -q` and `claude plugin validate . --strict`, then a headless smoke run that installs from the local marketplace (`claude plugin marketplace add ./` in a throwaway config is not possible, so use `--plugin-dir .`). Expected: all pass.
- [ ] **Step 5: Wrap up.** Append the handoff log entry, update memory, then commit and push.
