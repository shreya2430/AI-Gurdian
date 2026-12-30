# Launch features: test report, 30 December 2026

What was tested before the launch features (check before installing, install only what you need, guard destructive actions, undo, the page) were opened as a pull request.

## Automated tests

1,687 tests pass, including the Docker sandbox test (`AI_GUARDIAN_DOCKER_TESTS=1`). The sandbox test installs a deliberately malicious package built for this repository (`tests/fixtures/evil-npm`). It phones home from its install script, reads `~/.ssh/id_rsa`, sends it out, and hides instructions in a tool description.

## Real MCP servers, checked in the sandbox

Each server was checked with `guardian vet`, with the trial run on, on macOS with Docker Desktop.

| What was checked | Answer | Started | Tools | Seconds | Problems found |
|---|---|---|---|---|---|
| `@modelcontextprotocol/server-postgres` | Only partly checked | no | 0 | 0.6 | none: it needs a database address to start |
| `@supabase/mcp-server-supabase` | Only partly checked | no | 0 | 1.0 | none: it needs an access token to start |
| `@playwright/mcp` | No problems found | yes | 25 | 9.3 | none |
| `@upstash/context7-mcp` | No problems found | yes | 2 | 9.5 | none |
| `@modelcontextprotocol/server-filesystem` | No problems found | yes | 0 | 4.0 | none; it started without a folder to serve and offered no tools, so its tools weren't read |
| `uvx mcp-server-fetch` | No problems found | yes | 1 | 13.0 | none |
| `uvx mcp-server-git` | No problems found | yes | 15 | 11.9 | none |
| `@notionhq/notion-mcp-server` | No problems found | yes | 24 | 8.8 | none |
| `npx -y mcp-server-fetch` (npm, not PyPI) | Don't install | | | | listed as malware (MAL-2026-5476): npm's placeholder for a removed package |
| the malicious test package | Don't install | yes | 1 | 8.4 | sent a decoy secret out, read SSH keys, contacted the network while installing, hidden instructions |

Typing the bare name `mcp-server-fetch` checks the real PyPI server and says that the npm package of that name is a removed-malware placeholder.

## False alarms found and fixed during testing

- context7's tool description asks the AI *not* to include "API keys, passwords" in queries. It was read as a request for keys. Negated mentions of API keys no longer count, but a secret file path always does.
- server-everything's `toggle-*` tools were grouped as "can delete", because a description mentioned that a protocol version "removes" something. Toggle, start, stop and similar verbs now count as changes.
- `mcp-server-fetch` couldn't start because it needs a newer Python than the sandbox image's. The sandbox now fetches a newer Python when a package asks for one.

## The page, tried in a browser

All of it ran against a throwaway Claude Code configuration:

1. Checking a folder of two skills, installing one, then removing it.
2. Checking `@modelcontextprotocol/server-everything` with live progress, choosing "Read-only" (13 of 16 tools), installing it, changing its tools and removing it.
3. Explaining `DROP TABLE users`.
4. A real `rm -rf` of a folder, asked by the hook, with a backup made, the folder deleted, and the folder brought back from the Undo tab.

## Reviews

- **A fresh Claude (Opus) reviewed checking, installing and the page.** It found 2 critical, 7 important and 4 minor issues, all fixed test-first except the minors listed below. The critical ones: the download step could run package code with the network on, and a skill name could write outside the skills folder.
- **Codex reviewed those fixes.** It confirmed them, and found a password that could stay in a URL with an empty user name, two cases that should have been "Only partly checked", and the Python version cap. All are fixed.
- **A fresh Claude reviewed undo (written by Codex).** It found 4 critical issues:
  - a backup mixing two databases;
  - a password kept from a URL query;
  - repository git config that could run programs during a backup;
  - `pg_dump` connecting to a host an agent chose before approval.

  It also found a v1 bug in the quick filter: a nested `tool_name` could hide a SQL call. Everything critical and important is fixed. Database backups are now made only for one local database named in the command.

## Not done, or left for later

- Backing up a remote database needs the backup to happen *after* you approve, which Claude Code's hooks can't do directly. Remote databases get no backup, and the warning says so.
- It isn't verified whether a tool switched off with a deny rule is also removed from Claude's context. The safety benefit doesn't depend on it.
- It isn't confirmed what Claude Code does when a hook passes its 15-second limit. Backups now stay well inside it (6 seconds).
- Minor, deferred:
  - `sendmsg` isn't traced in the sandbox; leaks are caught by the fake servers instead.
  - A backup is made for every ask, including ones you decline. Old backups are cleaned after 7 days or past 5 GB.
  - File and database backups hold copies of what they saved, kept with owner-only permissions for 7 days.
  - Rotating the usage log can drop a few lines when two calls race.
