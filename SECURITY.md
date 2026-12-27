# Security

AI Guardian v1 is a guard against accidents, not a security boundary. This page says what it protects against, what it doesn't, and what it trusts.

## What it protects against

- A coding agent in Claude Code running SQL or a database command that changes or destroys data in Postgres, including Supabase and Neon, without a person seeing it first. This covers database MCP tools, local and remote, and the shell commands listed in [how it decides](docs/how-it-decides.md).
- An agent quietly loosening AI Guardian: marking a database as development, turning strict mode off, editing its settings, uninstalling or disabling the plugin, or changing, replacing or removing a Claude Code settings file that holds AI Guardian's entry. These always ask.
- A harmful command riding along with a read. A shell command is allowed only when every part of it is a read or a command that can't change anything; `psql -c 'select 1' && rm -rf ~/project` gets no opinion, so Claude Code's usual rules decide it.

## What it doesn't protect against

- **An agent set on getting around it.** AI Guardian reads only recognised tools and command shapes. A script in another language, a program it doesn't know, or SQL hidden in a way it doesn't recognise gets through. So does a settings path spelled with a glob, such as `~/.ai-g*`, or split by a `cd`, as in `cd ~/.claude && cp other.json settings.json`. Prompt injection can steer an agent to do exactly that.
- **PowerShell.** AI Guardian reads shell commands from Bash and Monitor. Windows isn't tested, and the hook needs a POSIX shell.
- **Reading data.** Reads are allowed without a prompt, so an agent can read anything its database role can. AI Guardian doesn't control what leaves the database.
- **A malicious or broken MCP server.** AI Guardian judges the SQL the agent sends. A server can run something else, and a server's own read-only mode can fail, as the archived reference server's did in the [real-world test](reports/2026-12-27-real-world-test.md).
- **Side effects of reads.** A query that looks like a read can change data through a view, a trigger or a function. Functions not on AI Guardian's read-only list ask, which narrows this but can't close it.
- **Other clients, other agents and you.** Only Claude Code's tool calls pass through the hook.
- **A person approving a prompt** without reading it. The ⚠ warning is built to stand out, but the choice is yours.

For real protection, give agents a database role with only the rights they need, keep production credentials out of development sessions, and keep backups.

## What it trusts

- **Claude Code enforces the hook's answer.** An `ask` is shown to a person, or refused when nobody can answer, in every permission mode, including `bypassPermissions` and with "always allow" rules. This was checked with Claude Code 2.1.358 in headless runs, but the interactive `bypassPermissions` case is not documented by Anthropic.
- **The plugin's files and runtime aren't tampered with.** The runtime is a Python environment in the plugin's data folder. Anyone who can write there can change AI Guardian's decisions.
- **The first setup downloads pglast and PyYAML from PyPI**, within the version ranges in `pyproject.toml` (`pglast>=7,<8`, `PyYAML>=6,<7`). They aren't pinned to hashes.

## How it fails

- If the runtime is missing, stale or broken, database calls ask with the setup instructions, and other calls are untouched.
- If `config.toml` can't be read, AI Guardian uses safe defaults (strict off, no development databases) and says so in each reason.
- An internal error on a database call asks. AI Guardian never allows a call because something failed.
- The hook runs with a 15-second limit, and Claude Code blocks the call if it fails (`onFailure: "block"`).

## Local data

- `~/.ai-guardian/config.toml` holds your settings, and `decisions.jsonl` holds one line per decision. The log never holds SQL text, commands, connection strings or passwords, only the statement kinds and a fingerprint. The folder is created private to your user.
- `guardian check` reads your Claude Code configuration, which can contain credentials. Its output hides passwords, tokens and keys, and keeps only the names around them.
- `guardian ui` listens on 127.0.0.1 only. Every request needs a random key from the address it opens. It checks the `Host` and `Origin` headers against DNS rebinding and sends a strict Content-Security-Policy. Pasted configs are checked in memory and never stored.

## The v0.1 tools

The [v0.1 review and proxy tools](docs/v0.1-tools.md) have their own limits:

- Static patterns can miss malicious content or flag benign instructions. Provenance and publisher identity are unverified.
- The scanner does not run imported commands. The explicit `discover` and `run` commands do run the server you give them.
- The proxy only protects requests routed through it. A malicious server can ignore arguments, use its own environment or lie about tool definitions.
- Path checks reject symlinks and traversal when they check. A filesystem race can still happen before the server opens a file. Use OS-level restrictions.
- The proxy's SQL check accepts a deliberately small parsed subset. Views, operators, database permissions and server behaviour are outside the check.
- A tool hash detects a changed definition after discovery. It does not pin the server's code. Pin the server version separately.
- Client configurations and backups may contain credentials. The installer writes private files and backups. Keep policies, reports and audit logs local.
- Installing the Cisco adapter downloads dependencies. Verify network isolation at the operating-system level when you need it.

## Reporting a problem

Use the repository's private vulnerability reporting if it is enabled, or contact the maintainer privately. Please don't put secrets or working bypasses in public issues.
