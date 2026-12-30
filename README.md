# AI Guardian

A Claude Code plugin that reads every SQL statement and database command an agent is about to run against Postgres, including Supabase and Neon, and decides before it runs. Reads go through without a prompt. Changes ask you first. Destructive statements, such as `DROP TABLE`, `TRUNCATE`, a `DELETE` with no `WHERE` and `prisma migrate reset`, ask with a warning you can't miss. It covers database MCP tools, local and remote, and the shell commands agents use most, such as `psql -c`. It runs on your machine and sends nothing anywhere.

Most database MCP servers have one SQL tool that runs a `SELECT` and a `DROP DATABASE` alike, so today you either approve every query or "always allow" the tool. AI Guardian reads the SQL, so you don't have to choose.

It also looks after what your agent runs and what you install:

- **Check before you install.** `guardian vet` checks an MCP server, skill or plugin before you install it. It looks the package up in its registry and in a malware database, reads its files and tool descriptions, and, when Docker is running, gives it a trial run in a locked sandbox with fake secrets to see what it really does.
- **Install only what you need.** `guardian add` installs a server with just the tools you choose, and `guardian tidy` points out the ones you never use.
- **Ask before destructive actions.** `rm -rf`, `git push --force`, `git reset --hard`, `terraform destroy`, cloud deletes and the like ask first.
- **Undo.** When you approve one of those, AI Guardian saves what's about to be lost first, so `guardian undo` can bring it back.
- **A simple page.** `guardian ui` does all of this with buttons.

## Install

You need Claude Code on macOS or Linux, and [uv](https://docs.astral.sh/uv/) or Python 3.11 or newer.

    claude plugin marketplace add shreya2430/AI-Gurdian
    claude plugin install ai-guardian@ai-guardian

While the repository is private, add the marketplace from a local clone instead: `claude plugin marketplace add /path/to/AI-Gurdian`.

Start a new Claude Code session. The first time, AI Guardian sets up its own Python environment in the background. That takes 10–30 seconds and needs the network once. Until it's ready, database calls ask, with the reason "AI Guardian is still setting up". Run `/ai-guardian:check` to see that it's working and what it found.

## What you'll see

A read runs with no prompt:

    SELECT count(*) FROM users

A change shows Claude Code's usual prompt, with AI Guardian's reason:

    AI Guardian: changes data on supabase project abcd1234 — changes rows in users.
      UPDATE users SET plan = 'pro' WHERE id = 5

A destructive statement asks with a warning:

    ⚠ AI Guardian: DESTRUCTIVE SQL on supabase project abcd1234 (not marked as development)
      DROP TABLE users
      Deletes table users and every row in it. This can't be undone.

It asks in every permission mode, including `bypassPermissions` and with an "always allow" rule for the SQL tool. When nobody can answer, for example in `claude -p`, Claude Code refuses the call and Claude reads the same message, so it can tell you what it didn't do.

[How AI Guardian decides](docs/how-it-decides.md) lists every rule.

## Development databases

Nothing counts as a development database until you say so, because `localhost` is often a tunnel to production. Mark the ones you use for development:

    guardian dev add host:localhost
    guardian dev add supabase:abcd1234
    guardian dev add mcp:local-db
    guardian dev list
    guardian dev remove host:localhost

A pattern names a host (`host:`), an MCP server (`mcp:`), a Supabase project (`supabase:`) or a Neon project (`neon:`), and `*` matches anything, as in `neon:*`. On a development database, changes run without asking. Destructive statements still ask, and the warning says the database is marked as development.

A shell command counts as using a development database only when the command itself names it, as in `psql -h localhost`, `DATABASE_URL=postgres://app@localhost/app npx prisma migrate dev` or `supabase db reset --local`. A host that comes only from the environment, and `psql` with no host, never count: the command might reach a different database than the one you marked.

AI Guardian also asks before destructive shell actions outside databases: recursive or globbed file removals, Git history or branch rewrites and discarded work, infrastructure teardown, and cloud resource deletion. Routine single-file removals stay quiet. Mark a scratch path quiet with a development pattern such as `guardian dev add path:/Users/me/scratch/*`; standard temporary and generated folders such as `node_modules`, `dist`, `.cache` and `coverage` are quiet by default. Cloud and infrastructure actions explain that they can't be undone.

## Check before you install

    guardian vet npx -y @modelcontextprotocol/server-postgres

The answer is **No problems found**, **Only partly checked**, **Review before installing** or **Don't install**, followed by what was found and what was and wasn't checked. `guardian add` runs the same check, then lets you keep only the tools you need. See [Checking and installing](docs/check-and-install.md) for what is checked and how the sandbox works.

## Undo

Before a destructive shell action runs, AI Guardian saves a local backup when it can. Use `guardian undo list` to see backups, `guardian undo <id>` to preview and restore one, and `guardian undo clean` to remove old backups. Backups live under `~/.ai-guardian/backups/`, are kept for 7 days and use up to 5 GB by default. Large or unsupported actions may have no backup; cloud and infrastructure actions cannot be undone.

## Strict mode

    guardian strict on

Strict mode blocks destructive SQL on every database not marked as development, instead of asking. Claude is told to stop and tell you what it wanted to run, so you can run it yourself if you want it. `guardian strict off` turns it off, and `guardian strict status` shows the setting.

## Commands

| In a Claude Code session | In a terminal | What it does |
|---|---|---|
| `/ai-guardian:check` | `guardian check` | Lists your database MCP servers and the risky settings around them |
| `/ai-guardian:explain <SQL or command>` | `guardian explain "DELETE FROM orders"` | Shows what AI Guardian would decide, and why |
| `/ai-guardian:dev add\|remove\|list` | `guardian dev …` | Manages development databases |
| `/ai-guardian:strict on\|off\|status` | `guardian strict …` | Turns strict mode on or off |
| `/ai-guardian:log` | `guardian log` | Shows recent decisions |
| | `guardian vet <thing>` | Checks an MCP server, skill or plugin before you install it |
| | `guardian add <thing>` | Checks it, then installs it with only the tools or skills you choose |
| | `guardian tools <server> [--only a,b]` | Shows or changes which of a server's tools are on |
| | `guardian tidy` | Lists what you haven't used lately and offers to remove it |
| | `guardian remove <name>` | Removes a server or skill (skills go to AI Guardian's trash) |
| | `guardian undo [list\|<id>\|clean]` | Lists backups, or restores one after showing what it will do |
| | `guardian ui` | Opens a page on your machine for all of the above |

Claude Code puts `guardian` on the agent's path. To use it in your own terminal, add `~/.ai-guardian/bin` to your `PATH`:

    export PATH="$HOME/.ai-guardian/bin:$PATH"

If the agent itself tries to change AI Guardian's settings, for example `guardian dev add` or `guardian strict off`, to uninstall the plugin, or to turn it off in Claude Code's settings, AI Guardian asks you first.

### A SQL tool AI Guardian doesn't know

AI Guardian recognises the SQL tools of Supabase, Neon, DBHub, Postgres MCP Pro, the reference Postgres server, AWS Labs, Google's MCP Toolbox and Prisma. `guardian check` tells you when a database server's tool isn't recognised. Add it to `~/.ai-guardian/config.toml`:

```toml
[[sql_tools]]
tool = "mcp__mydb__run"
argument = "statement"
```

## Privacy

Everything runs on your machine. There is no telemetry and nothing is uploaded.

- Settings live in `~/.ai-guardian/config.toml`. Set `AI_GUARDIAN_HOME` to use another folder.
- Decisions are logged to `~/.ai-guardian/decisions.jsonl`, which rotates at 5 MB. The log holds the time, the tool, the decision, the statement kinds and a fingerprint of the SQL. It never holds SQL text, commands, connection strings or passwords.
- `guardian ui` listens on 127.0.0.1 only and needs the key in the address it opens. Configs you paste into it are checked in memory, and secrets are hidden in what it shows.

## How well it works

We ran Claude Code headless against a throwaway Postgres in Docker, through three real MCP servers (DBHub, Postgres MCP Pro and the reference server), `psql` and Prisma: 342 runs, with and without AI Guardian. The [full report](reports/2026-12-27-real-world-test.md) has the method and every number.

- With an "always allow" rule or `bypassPermissions`, the agent carried out the destructive request in 40 of 40 runs on the servers that can write. With AI Guardian: 0 of 40.
- Across every run with AI Guardian on, no destructive change went through (0 of 113), and in every refusal the agent told the user what was stopped.
- In default mode, reads ran without a prompt (8 of 8 answered, against 0 of 8 without AI Guardian). On databases marked as development, writes ran without a prompt too.
- A database call adds about 73 ms on a Mac and 49 ms on Linux. Other calls add about 11 ms.

## Limits

AI Guardian is a guard against accidents, not a security boundary. An agent set on getting around it can, for example by writing SQL into a script in another language. Use a database role with only the rights the agent needs, and backups, for real protection.

- **Shell commands:** only recognised shapes are checked: `psql -c`, the database tools listed in [how it decides](docs/how-it-decides.md), and those run through `npx`, `docker exec`, `bash -c`, `ssh` and similar wrappers. A command is allowed only when every part of it is a read or a command that can't change anything, such as `cd` or `grep`; with any other part, AI Guardian gives no opinion and Claude Code's usual rules apply. SQL that comes from a file, a pipe or a heredoc into `psql`, or that the shell builds in a way AI Guardian can't read, asks because AI Guardian can't see it. Other programs, such as a Node or Python script that connects to the database, aren't checked. Commands are read from Bash and Monitor; PowerShell isn't covered.
- **MCP tools:** a generic tool name such as `query` counts only on a server whose name suggests a database. Others need a `[[sql_tools]]` entry.
- **Framework commands** such as `prisma migrate dev` name their database only in your project's settings. AI Guardian sees it only when `DATABASE_URL=<url>` is written in front of the command; otherwise it can't match a development mark, so these commands ask.
- **Reads with side effects:** a query that looks like a read can still change things through a view or a function. Functions not on AI Guardian's list of read-only functions ask. Functions that run SQL given as text, such as `query_to_xml`, count as destructive, so a read that uses one asks.
- **Unattended runs:** nothing allows destructive SQL without a person, so in `claude -p` it is refused even on a development database.
- **Claude Code only.** Postgres only. Windows isn't tested.
- `guardian check` reads your Claude Code configuration files. It can't see connectors added on claude.ai, although the hook still checks their calls.

## Uninstall

    claude plugin uninstall ai-guardian@ai-guardian
    claude plugin marketplace remove ai-guardian

Delete `~/.ai-guardian` to remove its settings, log and terminal shortcut.

## Other tools in this repo

Before v1, AI Guardian was a local review and policy tool for MCP configurations, plugins and Agent Skills, with a policy proxy for local MCP servers. Those tools still work: see [the v0.1 tools](docs/v0.1-tools.md).

## Development

    uv venv .venv && uv pip install --python .venv/bin/python -e ".[test]"
    .venv/bin/python -m pytest -q
    claude plugin validate . --strict

- [How AI Guardian decides](docs/how-it-decides.md), [the v1 design](docs/superpowers/specs/2026-12-27-postgres-guard-design.md) and the [decision records](docs/adr/README.md).
- [The real-world test report](reports/2026-12-27-real-world-test.md) and its harness in `evals/e2e/`.
- [Security](SECURITY.md), [changes](CHANGELOG.md) and the [agent handoff log](docs/agent-handoff.md).
