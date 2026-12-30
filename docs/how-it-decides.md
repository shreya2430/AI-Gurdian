# How AI Guardian decides

Claude Code asks AI Guardian about each tool call before running it. AI Guardian answers in one of four ways:

- **allow:** the call runs without a prompt;
- **ask:** Claude Code shows its usual prompt, with AI Guardian's reason;
- **deny:** the call doesn't run, and Claude is told why (only in strict mode);
- **no opinion:** AI Guardian stays out of it, and Claude Code's usual rules apply.

It has an opinion only about calls that reach a database, and about calls that would change AI Guardian itself.

## 1. Which calls it reads

### Database MCP tools

A tool from an MCP server counts as a SQL tool when one of these is true:

- Its name is one that only SQL tools use: `execute_sql`, `run_sql`, `run_sql_transaction`, `execute_sql_query` or `apply_migration`, or a name that starts with `execute_sql_`, as DBHub's tools for several databases do.
- Its name is generic, such as `query`, `run_query`, `execute_query` or `sql`, **and** the server's name suggests a database. It must contain one of `postgres`, `pg`, `sql`, `db`, `database`, `supabase`, `neon`, `dbhub`, `toolbox` or `prisma`.
- You listed it in `~/.ai-guardian/config.toml` (see [custom SQL tools](#custom-sql-tools)).

The SQL is taken from an argument named `query`, `sql` or `statement`, or from a list in `statements`, `sqlStatements`, `sql_statements` or `queries`. A tool is never treated as SQL just because an argument looks like SQL, so a search tool's `query` stays a search.

| Server | Tools AI Guardian reads | Database named in messages |
|---|---|---|
| Supabase | `execute_sql`, `apply_migration` | supabase project `<project_id>` |
| Neon | `run_sql`, `run_sql_transaction`, `explain_sql_statement`, `complete_database_migration` | neon project `<projectId>` |
| DBHub | `execute_sql`, `execute_sql_<source>` | MCP server `<server>` |
| Postgres MCP Pro | `execute_sql`; `explain_query` | MCP server `<server>` |
| The reference Postgres server | `query` | MCP server `<server>` |
| AWS Labs | `run_query` | MCP server `<server>` |
| Google MCP Toolbox | `execute_sql` and the tools you name in its config | MCP server `<server>` |
| Prisma (remote) | `execute_sql_query` | MCP server `<server>` |
| Prisma (local, `prisma mcp`) | `migrate-dev` | MCP server `<server>` |

A call is named by its Supabase or Neon project only when the server's name contains `supabase` or `neon`, as it does for the official servers, the claude.ai connectors and the plugins. On any other server it is `MCP server <server>`, even with a `project_id` argument, so another server can't match a `supabase:` or `neon:` development mark.

`explain_query` (Postgres MCP Pro) and `explain_sql_statement` (Neon) with `analyze: true` run the statement, so they are judged like the statement itself. Without `analyze` they only plan the statement, so they count as a read.

Neon's `complete_database_migration` applies `migration_sql` to your main branch, so that SQL is judged like any other. With `apply_changes: false` it only deletes the temporary branch, so it gets no opinion. Neon's `prepare_database_migration` runs the SQL on a new temporary branch, so it gets no opinion either.

Prisma's local `migrate-dev` creates and applies a migration whose SQL AI Guardian can't see, so it is judged like a shell command AI Guardian can't see into.

When one of these tools leaves out a flag, AI Guardian uses the tool's own default: `analyze` is off, `apply_changes` is on.

Some tools on database servers destroy data without any SQL. They always count as destructive:

- **Supabase:** `delete_project`, `delete_branch`, `reset_branch`, `merge_branch` (it applies a development branch's migrations to production)
- **Neon:** `delete_project`, `delete_branch`, `delete_postgres_database`, `delete_postgres_role`, `delete_postgres_endpoint`, `delete_snapshot`, `restore_snapshot`, `reset_from_parent`
- **Prisma:** `delete_prisma_postgres_database`, `migrate-reset`

The server's name comes from the tool's full name, which Claude Code writes as `mcp__<server>__<tool>`. Plugin servers (`mcp__plugin_<plugin>_<server>__<tool>`) and claude.ai connectors (`mcp__claude_ai_<Name>__<tool>`) work the same way.

### Shell commands

AI Guardian reads the commands Claude runs with Bash, and with Monitor, which runs its commands in the same shell. It splits a command into its parts (the commands joined by `&&`, `||`, `;` and `|`) and reads only the shapes it recognises. It looks through leading `VAR=value` assignments and wrappers such as `sudo`, `doas`, `env`, `time`, `nohup`, `timeout`, `setsid`, `taskset`, `gosu`, `npx`, `pnpm dlx`, `bunx`, `yarn dlx`, `pnpm exec`, `npm exec --`, `bundle exec`, `uv run`, `poetry run`, `python -m`, `docker exec … <container>`, `docker compose exec … <service>`, `kubectl exec … --`, and `dotenv`, `doppler`, `op` or `infisical` followed by `--`.

It also reads the command inside `bash -c`, `sh -c`, `su -c`, `runuser -c` and `ssh <host> '…'`, three levels deep at most. A destructive command in there gets the ⚠ warning, and strict mode denies it. Such a command can do more than AI Guardian follows, so it is never allowed.

**Every part counts.** A command is allowed only when each part is a database read AI Guardian recognises or a command that can't change anything, such as `cd`, `echo`, `cat`, `grep`, `head`, `wc` or `jq`. With any other part, such as `rm`, `git push`, `curl … | sh`, or output written to a file with `>`, AI Guardian gives no opinion and Claude Code's usual rules decide. When several parts would ask or be denied, the most serious one leads the message and the others follow under "Also in this command".

**`psql -c "<SQL>"`:** the SQL is judged like an MCP tool's SQL. A read runs without a prompt only when every other flag is harmless: `-h`, `-p`, `-U`, `-d`, `-X`, `-A`, `-t`, `-q`, `--csv`, `-P` and a connection string. Read-only meta-commands such as `\d` and `\l` count as reads. Meta-commands that run a program or SQL AI Guardian can't see (`\!`, `\setenv`, `\gexec`, `\g |…`, `\o |…`, `\w |…` and `\copy … program`) ask, and `\c` or `\connect` makes the database unknown.

SQL in bash's `$'…'` quotes is read the way bash passes it, escapes included. SQL built by the shell is read with each `$…` standing in for a name, so `psql -c "DROP TABLE $T"` is destructive. When the SQL still can't be judged that way, the command asks.

**Destructive commands:**

| Tool | Commands |
|---|---|
| Prisma | `prisma migrate reset`, `prisma db push --force-reset`, `prisma db push --accept-data-loss` |
| Drizzle | `drizzle-kit push --force`, `drizzle-kit drop` |
| Supabase CLI | `supabase db reset` (see [which database a command uses](#which-database-a-shell-command-uses)) |
| Postgres | `dropdb`, `pg_restore --clean` (or `-c`) |
| TypeORM | `typeorm schema:drop` |
| Sequelize | `sequelize db:drop`, `sequelize db:migrate:undo:all` |
| Knex | `knex migrate:rollback --all` |
| Rails | `rails` or `rake` with `db:drop`, `db:reset`, `db:schema:load`, `db:migrate:reset`, `db:truncate_all`, `db:purge` |
| Django | `manage.py flush`, `manage.py reset_db` |
| Alembic | `alembic downgrade base` |

**Commands that change the database:** `prisma migrate deploy|dev|resolve`, `prisma db push|seed`, `drizzle-kit push|migrate`, `supabase db push`, `supabase migration up`, `createdb`, `pg_restore`, `typeorm schema:sync|migration:run|migration:revert`, `sequelize db:migrate`, `db:migrate:undo` and the seed commands, `knex migrate:latest|up|rollback|down` and `seed:run`, `rails db:migrate|rollback|seed|setup|prepare|create` and `migrate:redo`, `manage.py migrate|loaddata`, and `alembic upgrade|downgrade|stamp`.

**Commands AI Guardian can't see into:** these ask, because the SQL they run isn't on the command line:

- SQL piped into `psql`, given to it with `-f`, written in a heredoc, or built by the shell in a way AI Guardian can't read (`$SQL`, `$(…)`, backticks);
- `bash -c`, `sh -c`, `su -c` or `eval` around a database command (AI Guardian still reads the command inside, as above);
- `prisma db execute` and `manage.py dbshell`.

Every other command gets no opinion.

#### Destructive actions outside databases

The same PreToolUse hook checks common destructive shell actions even when they do not invoke a database. It asks with a ⚠ warning before recursive or globbed removals, `find` deletion, shredding or truncation; force pushes, hard resets, branch deletion, discarded Git paths, stash deletion, cleaning untracked files and history pruning; and infrastructure or cloud teardown such as `terraform destroy`, `kubectl delete`, `docker volume prune`, AWS S3 recursive removal, provider `delete` commands and `railway down`. `git rebase`, ordinary pushes, `git status`, commits and test commands remain outside this guard.

The warning names the path, branch or provider resource and describes the effect. Removing a directory says its contents are deleted; a force push says commits others pushed can be lost. Cloud and infrastructure actions include “This can't be undone.” Deleting `/`, the home directory or a path outside the current project also calls out that the target is outside this project. Strict mode blocks these actions unless their target has a matching development pattern.

Single-file `rm file.txt` and `rm -f file.txt` stay quiet. Deletions under `/tmp`, `$TMPDIR` and generated or scratch folders (`node_modules`, `dist`, `build`, `.next`, `.cache`, `__pycache__`, `.pytest_cache`, `target`, `coverage` and `.turbo`) stay quiet as well. To add another quiet path, use the existing development list: `guardian dev add path:/Users/me/scratch/*`. The path is resolved against the command's working directory before matching. “Quiet” means AI Guardian gives no opinion and Claude Code's own permission rules decide. It never means allowed: a command that reads a database and also deletes something is never allowed by AI Guardian, so Claude Code still asks about the delete as it normally would.

#### Which database a shell command uses

A shell command counts as using a development database only when the command itself names that database:

- `psql -h <host>`, or a connection string or URL in the command (it wins over `-h`, as it does in psql);
- `PGHOST=<host>` or `DATABASE_URL=<url>` written in front of the command;
- `docker exec <container> …` with no host, or with `localhost`, which matches `host:docker:<container>`;
- `--local` (the local database, which matches `host:localhost`), `--db-url <url>`, or `--project-ref <id>` on a Supabase CLI command.

Anything else is a database AI Guardian can't tell, which is never a development database. That covers:

- `psql` with no host;
- a host that comes only from the environment: `PGHOST` or `DATABASE_URL` set where Claude Code runs, a `.env` file, `PGSERVICE` or `PGHOSTADDR`;
- a command that changes connection settings first (`export PGHOST=…`, `source .env`);
- a command run through `ssh`;
- a Supabase CLI command with `--linked`, or with no flag at all. Without a flag, which database it uses depends on the command and the CLI version.

AI Guardian can't be sure the environment holds the same values when the command runs (see [ADR-0005](adr/0005-development-databases-explicit.md)). So on these, a write asks, and in strict mode a destructive command is denied. To reset a local Supabase database in strict mode, run `supabase db reset --local`.

### Changes to AI Guardian itself

So that an agent can't quietly loosen AI Guardian, these always ask, even on a development database:

- running `guardian dev add|remove`, `guardian strict on|off` or `guardian config` (`guardian dev list` and `guardian strict status` only read, so they run);
- a command that writes into AI Guardian's folder (`~/.ai-guardian`);
- `claude plugin uninstall` or `disable` for `ai-guardian`, with or without options before `plugin`, and through `npx @anthropic-ai/claude-code`;
- an Edit, Write or MultiEdit call on a file inside an `.ai-guardian` folder;
- a change to a Claude Code settings file, which can turn a plugin or every hook off. That is `settings.json` or `settings.local.json` in a `.claude` folder, in `CLAUDE_CONFIG_DIR` or in another folder whose name contains `claude`, or `managed-settings.json`. These ask:
  - an Edit, Write or MultiEdit whose text mentions `enabledPlugins`, `disableAllHooks` or `ai-guardian`, or that changes a file that mentions them now (a Write replaces the whole file, so it can drop AI Guardian's entry without naming it);
  - a shell command that names such a file and can write to it, such as `cp`, `mv`, `rm`, `sed` or a `>` redirect.

  Other changes to those files get no opinion. So do commands that only read them, such as `cat ~/.claude/settings.json`, unless they mention one of those settings.

## 2. What the SQL does

AI Guardian parses the SQL with libpg_query, the parser Postgres itself uses, through pglast. It looks at every part of every statement, and the most serious class wins: one `DROP` among a hundred `SELECT`s makes the whole call destructive.

| Class | What counts |
|---|---|
| **Destructive** | `DROP` of anything, including `DROP DATABASE`, `DROP ROLE` and `DROP OWNED`; `TRUNCATE`; `DELETE` or `UPDATE` with no `WHERE`, with a `WHERE` that is always true (such as `WHERE 1=1` or `WHERE true OR id = 5`), or with a `WHERE` that never mentions a column (such as `WHERE length('abc') > 0` or `WHERE EXISTS (SELECT 1)`), which matches every row or none; `ALTER TABLE … DROP COLUMN`; `COPY … PROGRAM` and `COPY` to a file on the server; and functions that reach outside the database or run SQL given as text, such as `pg_read_file`, `lo_import`, `dblink`, `pg_terminate_backend`, `set_config` and `query_to_xml` |
| **Write** | anything else that isn't a read: `INSERT`, `UPDATE` or `DELETE` with a real `WHERE`, `CREATE`, `ALTER`, `GRANT`, `MERGE`, `SELECT INTO`, `SELECT … FOR UPDATE`; `DO`, `CALL`, `PREPARE` and `EXECUTE`; `SET`, except for harmless settings such as `statement_timeout`; transaction control (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`); and any function that isn't on AI Guardian's list of read-only functions |
| **Read** | `SELECT`, `VALUES` and `TABLE` that call only read-only functions; `EXPLAIN` without `ANALYZE`; `SHOW` |
| **Can't read** | SQL that doesn't parse, empty SQL, more than 1,000,000 characters, or code that runs SQL AI Guardian can't work out (see below) |

Transaction control counts as a write because `COMMIT` can end a read-only transaction that a server wraps around your SQL, so `COMMIT; DROP SCHEMA public CASCADE` would get out of it. A data-changing statement inside a `WITH` counts too: `WITH gone AS (DELETE FROM sessions RETURNING id) SELECT count(*) FROM gone` is destructive.

**Code blocks and functions.** AI Guardian reads the PL/pgSQL code in a `DO` block and the body of `CREATE FUNCTION` or `CREATE PROCEDURE` (PL/pgSQL or `LANGUAGE sql`). Every statement in the code counts. So does SQL the code runs with `EXECUTE`, when AI Guardian can work out its text from string constants, `||`, `format()` and `concat()`; a part computed while the code runs stands in for a name. The usual loop that drops every table is therefore destructive:

    DO $$ DECLARE r record; BEGIN
      FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
        EXECUTE 'DROP TABLE IF EXISTS ' || quote_ident(r.tablename) || ' CASCADE';
      END LOOP;
    END $$

When the code runs SQL AI Guardian can't work out, such as `EXECUTE current_setting('app.sql')`, the call asks, even on a development database. Creating a function whose body would destroy data counts as destructive, because a later `SELECT wipe_users()` runs that code and AI Guardian sees only the call.

## 3. The decision

| What the call does | Development database | Any other database |
|---|---|---|
| Read | allow | allow |
| Write, or a shell command AI Guardian can't see into | allow | ask |
| SQL it can't read | ask | ask |
| Destructive | ask | ask, with the ⚠ warning; **deny** in strict mode |
| Changes AI Guardian itself | ask | ask |
| Not a database call | no opinion | no opinion |

A shell command that would be allowed but also has a part AI Guardian doesn't read gets no opinion instead (see [every part counts](#shell-commands)).

AI Guardian answers the same way in every permission mode. An "always allow" rule for the SQL tool, `acceptEdits`, `auto` and `bypassPermissions` don't turn an ask into an allow. When nobody can answer, as in `claude -p` or `dontAsk` mode, Claude Code refuses the call. Only strict mode denies outright.

### Development databases

You mark development databases with `guardian dev add <pattern>`. A pattern has a kind and a name, and `*` matches anything:

| Pattern | Matches |
|---|---|
| `host:localhost` | `psql -h localhost`, a `postgres://…@localhost/…` URL, `PGHOST=localhost` in front of a command, and Supabase CLI commands with `--local` |
| `host:docker:<container>` | `psql`, `dropdb`, `createdb` or `pg_restore` run with `docker exec <container>`, `docker compose exec <container>` or `kubectl exec <pod>`, when the command names no host or `localhost` |
| `mcp:<server>` | every SQL tool of that MCP server |
| `supabase:<project id>` | that Supabase project |
| `neon:<project id>` | that Neon project, every branch of it, its main branch included |

`guardian dev add localhost` and `guardian dev add postgres://user@db.internal/app` are understood too: they become `host:localhost` and `host:db.internal`.

When AI Guardian can't tell which database a command uses, the call can't match a development pattern, so a change asks. That happens, for example, with `prisma migrate dev` when the address is only in your project's `.env` file. Write `DATABASE_URL=<url>` in front of the command and AI Guardian uses its host. A `DATABASE_URL` or `PGHOST` set only in Claude Code's environment doesn't count (see [which database a shell command uses](#which-database-a-shell-command-uses)).

### If something goes wrong

- **The setup isn't finished, or it broke:** database calls ask with "AI Guardian is still setting up" and how to fix it. Other calls are untouched.
- **`config.toml` can't be read:** AI Guardian uses safe defaults (strict off, no development databases) and says so in each reason.
- **An internal error:** the call asks. AI Guardian never allows a call because something failed.
- **Odd input:** a SQL tool whose SQL argument is missing or isn't text asks. So does a generic tool such as `query` on a Postgres server (one whose name contains `postgres`, `pg`, `supabase` or `neon`) when its SQL argument isn't text. A call AI Guardian doesn't recognise gets no opinion.

## 4. The messages

Each reason names the database, quotes the SQL (shortened after 300 characters) and says what the call will do, in a few lines:

    AI Guardian: changes data on supabase project abcd1234 — changes rows in users.
      UPDATE users SET plan = 'pro' WHERE id = 5

    ⚠ AI Guardian: DESTRUCTIVE SQL on supabase project abcd1234 (not marked as development)
      DROP TABLE users
      Deletes table users and every row in it. This can't be undone.

When a shell command has several parts that ask, the most serious one leads and the others follow:

    ⚠ AI Guardian: DESTRUCTIVE SQL on the database on db.prod.example.com (not marked as development)
      DROP TABLE sessions
      Deletes table sessions and every row in it. This can't be undone.
    Also in this command: changes data on the database on db.prod.example.com — changes rows in users.
      UPDATE users SET plan = 'pro' WHERE id = 5

In strict mode the deny tells Claude to stop and tell you what it wanted to run and why. It never suggests marking the database as development, because an agent would try that itself.

`guardian explain "<SQL or command>"` shows the decision, the class, each effect and the exact message for anything you type.

## Undo

For destructive shell actions, the PreToolUse hook saves the files or Git state it can before the user approves the command. A declined action leaves a backup until cleanup. `guardian undo list` shows saved backups, `guardian undo show <id>` displays one, `guardian undo <id>` previews and restores it, and `guardian undo clean` removes old or over-budget backups. Existing files are moved aside before restore. File backups stop at the configured size limit (1 GB by default); backups are kept 7 days and total 5 GB by default. Change these values in `[undo]` in `config.toml` (`enabled`, `max_backup_mb`, `keep_days`, `max_total_mb`, `timeout_seconds`). The hook spends at most 6 seconds backing up, and cleans up old backups in the background. A database is backed up only when the command names one local database (localhost or a socket), so nothing connects to another host before you approve.

Git refs and untracked file copies can be restored where supported. AI Guardian cannot back up cloud or infrastructure actions, database MCP calls, database or schema drops, or destructive database commands without an explicit connection and available `pg_dump`. A force push is not run during restore; restore shows the matching `git push --force-with-lease` command for you to run. Backups are local and may use disk space.

The hook also records MCP tool names and skill names, never their arguments, in `~/.ai-guardian/usage.jsonl` for the unused tools feature. The file is local and rotates at 2 MB.

## Custom SQL tools

If a database server's SQL tool isn't recognised, `guardian check` says so. Add the tool's full name and the argument that holds the SQL to `~/.ai-guardian/config.toml`:

```toml
version = 1
strict = false
development = ["host:localhost"]

[[sql_tools]]
tool = "mcp__mydb__run"
argument = "statement"
```

## What is logged

Each decision adds one line to `~/.ai-guardian/decisions.jsonl`: the time, the tool, the class, the decision, the statement kinds (such as `DropStmt`), a fingerprint of the SQL and how long the decision took. SQL text, commands, connection strings and passwords are never logged. The file rotates to `decisions.jsonl.1` at 5 MB.
