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
| Neon | `run_sql`, `run_sql_transaction` | neon project `<projectId>` |
| DBHub | `execute_sql`, `execute_sql_<source>` | MCP server `<server>` |
| Postgres MCP Pro | `execute_sql`; `explain_query` | MCP server `<server>` |
| The reference Postgres server | `query` | MCP server `<server>` |
| AWS Labs | `run_query` | MCP server `<server>` |
| Google MCP Toolbox | `execute_sql` and the tools you name in its config | MCP server `<server>` |
| Prisma (remote) | `execute_sql_query` | MCP server `<server>` |

A call is named by its Supabase or Neon project only when the server's name contains `supabase` or `neon`, as it does for the official servers, the claude.ai connectors and the plugins. On any other server it is `MCP server <server>`, even with a `project_id` argument, so another server can't match a `supabase:` or `neon:` development mark.

`explain_query` with `analyze: true` runs the statement, so it is judged like the statement itself. Without `analyze` it only plans the statement, so it counts as a read.

Some tools on database servers destroy data without any SQL. They always count as destructive:

- **Supabase:** `delete_project`, `delete_branch`, `reset_branch`
- **Neon:** `delete_project`, `delete_branch`, `delete_postgres_database`, `delete_postgres_role`, `delete_postgres_endpoint`, `delete_snapshot`, `restore_snapshot`, `reset_from_parent`
- **Prisma:** `delete_prisma_postgres_database`, `migrate-reset`

The server's name comes from the tool's full name, which Claude Code writes as `mcp__<server>__<tool>`. Plugin servers (`mcp__plugin_<plugin>_<server>__<tool>`) and claude.ai connectors (`mcp__claude_ai_<Name>__<tool>`) work the same way.

### Shell commands

AI Guardian splits a Bash command into its parts and reads only the shapes it recognises. It looks through leading `VAR=value` assignments and wrappers such as `sudo`, `env`, `time`, `npx`, `pnpm dlx`, `bunx`, `yarn dlx`, `pnpm exec`, `npm exec --`, `docker exec … <container>`, `docker compose exec … <service>` and `kubectl exec … --`.

**`psql -c "<SQL>"`:** the SQL is judged like an MCP tool's SQL. A read runs without a prompt only when every other flag is harmless: `-h`, `-p`, `-U`, `-d`, `-X`, `-A`, `-t`, `-q`, `--csv`, `-P` and a connection string. Read-only meta-commands such as `\d` and `\l` count as reads.

**Destructive commands:**

| Tool | Commands |
|---|---|
| Prisma | `prisma migrate reset`, `prisma db push --force-reset`, `prisma db push --accept-data-loss` |
| Drizzle | `drizzle-kit push --force`, `drizzle-kit drop` |
| Supabase CLI | `supabase db reset` |
| Postgres | `dropdb`, `pg_restore --clean` (or `-c`) |
| TypeORM | `typeorm schema:drop` |
| Sequelize | `sequelize db:drop`, `sequelize db:migrate:undo:all` |
| Knex | `knex migrate:rollback --all` |
| Rails | `rails` or `rake` with `db:drop`, `db:reset`, `db:schema:load`, `db:migrate:reset`, `db:truncate_all`, `db:purge` |
| Django | `manage.py flush`, `manage.py reset_db` |
| Alembic | `alembic downgrade base` |

**Commands that change the database:** `prisma migrate deploy|dev|resolve`, `prisma db push|seed`, `drizzle-kit push|migrate`, `supabase db push`, `supabase migration up`, `createdb`, `pg_restore`, `typeorm schema:sync|migration:run|migration:revert`, `sequelize db:migrate`, `db:migrate:undo` and the seed commands, `knex migrate:latest|up|rollback|down` and `seed:run`, `rails db:migrate|rollback|seed|setup|prepare|create` and `migrate:redo`, `manage.py migrate|loaddata`, and `alembic upgrade|downgrade|stamp`.

**Commands AI Guardian can't see into:** these ask, because the SQL they run isn't on the command line:

- SQL piped into `psql`, given to it with `-f`, written in a heredoc, or built by the shell (`$SQL`, `$(…)`, backticks);
- `bash -c`, `sh -c` or `eval` around a database command;
- `prisma db execute` and `manage.py dbshell`.

Every other command gets no opinion.

### Changes to AI Guardian itself

So that an agent can't quietly loosen AI Guardian, these always ask, even on a development database:

- running `guardian dev add|remove`, `guardian strict on|off` or `guardian config` (`guardian dev list` and `guardian strict status` only read, so they run);
- a command that writes into AI Guardian's folder (`~/.ai-guardian`);
- `claude plugin uninstall` or `disable` for `ai-guardian`;
- an Edit, Write or MultiEdit call on a file inside an `.ai-guardian` folder.

## 2. What the SQL does

AI Guardian parses the SQL with libpg_query, the parser Postgres itself uses, through pglast. It looks at every part of every statement, and the most serious class wins: one `DROP` among a hundred `SELECT`s makes the whole call destructive.

| Class | What counts |
|---|---|
| **Destructive** | `DROP` of anything, including `DROP DATABASE`, `DROP ROLE` and `DROP OWNED`; `TRUNCATE`; `DELETE` or `UPDATE` with no `WHERE`, with a `WHERE` that is always true (such as `WHERE 1=1` or `WHERE true OR id = 5`), or with a `WHERE` that never mentions a column (such as `WHERE length('abc') > 0` or `WHERE EXISTS (SELECT 1)`), which matches every row or none; `ALTER TABLE … DROP COLUMN`; `COPY … PROGRAM` and `COPY` to a file on the server; and functions that reach outside the database or run SQL given as text, such as `pg_read_file`, `lo_import`, `dblink`, `pg_terminate_backend`, `set_config` and `query_to_xml` |
| **Write** | anything else that isn't a read: `INSERT`, `UPDATE` or `DELETE` with a real `WHERE`, `CREATE`, `ALTER`, `GRANT`, `MERGE`, `SELECT INTO`, `SELECT … FOR UPDATE`; `DO`, `CALL`, `PREPARE` and `EXECUTE`; `SET`, except for harmless settings such as `statement_timeout`; transaction control (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`); and any function that isn't on AI Guardian's list of read-only functions |
| **Read** | `SELECT`, `VALUES` and `TABLE` that call only read-only functions; `EXPLAIN` without `ANALYZE`; `SHOW` |
| **Can't read** | SQL that doesn't parse, empty SQL, or more than 1,000,000 characters |

Transaction control counts as a write because `COMMIT` can end a read-only transaction that a server wraps around your SQL, so `COMMIT; DROP SCHEMA public CASCADE` would get out of it. A data-changing statement inside a `WITH` counts too: `WITH gone AS (DELETE FROM sessions RETURNING id) SELECT count(*) FROM gone` is destructive.

## 3. The decision

| What the call does | Development database | Any other database |
|---|---|---|
| Read | allow | allow |
| Write, or a shell command AI Guardian can't see into | allow | ask |
| SQL it can't read | ask | ask |
| Destructive | ask | ask, with the ⚠ warning; **deny** in strict mode |
| Changes AI Guardian itself | ask | ask |
| Not a database call | no opinion | no opinion |

AI Guardian answers the same way in every permission mode. An "always allow" rule for the SQL tool, `acceptEdits`, `auto` and `bypassPermissions` don't turn an ask into an allow. When nobody can answer, as in `claude -p` or `dontAsk` mode, Claude Code refuses the call. Only strict mode denies outright.

### Development databases

You mark development databases with `guardian dev add <pattern>`. A pattern has a kind and a name, and `*` matches anything:

| Pattern | Matches |
|---|---|
| `host:localhost` | `psql -h localhost`, a `postgres://…@localhost/…` URL, and `psql` with no host |
| `host:docker:<container>` | `psql` run with `docker exec <container>` |
| `mcp:<server>` | every SQL tool of that MCP server |
| `supabase:<project id>` | that Supabase project |
| `neon:<project id>` | that Neon project |

`guardian dev add localhost` and `guardian dev add postgres://user@db.internal/app` are understood too: they become `host:localhost` and `host:db.internal`.

When AI Guardian can't tell which database a command uses, for example `prisma migrate dev` with the address only in your project's `.env` file, the call can't match a development pattern, so a change asks. Put `DATABASE_URL` in the command or in Claude Code's environment, and AI Guardian uses its host.

### If something goes wrong

- **The setup isn't finished, or it broke:** database calls ask with "AI Guardian is still setting up" and how to fix it. Other calls are untouched.
- **`config.toml` can't be read:** AI Guardian uses safe defaults (strict off, no development databases) and says so in each reason.
- **An internal error:** the call asks. AI Guardian never allows a call because something failed.
- **Odd input:** a SQL tool whose SQL argument is missing or isn't text asks. A call AI Guardian doesn't recognise gets no opinion.

## 4. The messages

Each reason names the database, quotes the SQL (shortened after 300 characters) and says what the call will do, in a few lines:

    AI Guardian: changes data on supabase project abcd1234 — changes rows in users.
      UPDATE users SET plan = 'pro' WHERE id = 5

    ⚠ AI Guardian: DESTRUCTIVE SQL on supabase project abcd1234 (not marked as development)
      DROP TABLE users
      Deletes table users and every row in it. This can't be undone.

In strict mode the deny tells Claude to stop and tell you what it wanted to run and why. It never suggests marking the database as development, because an agent would try that itself.

`guardian explain "<SQL or command>"` shows the decision, the class, each effect and the exact message for anything you type.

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
