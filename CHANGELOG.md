# Changes

## Unreleased

- **`/ai-guardian:ui`** opens the page from inside Claude Code, so plugin users don't need `guardian` on their PATH.

## 0.2.2 (1 January 2027)

Fixes from a second outside audit, of 0.2.1. Each fix has tests that failed before it.

- **Quoted arguments no longer hide a destructive command.** Examples: `git -C "/path/My Project" reset --hard` and `kubectl -n "production" delete deployment api`. The quick filter in `hooks/guard` reads the raw JSON, where a quote arrives as `\"`, and it stopped matching at that quote, so the command went through without asking, even in strict mode. It now steps over escaped characters.
- **No backup of the wrong repository.** When a Git command points at another repository (`--git-dir`, `--work-tree`, `GIT_DIR=` or `GIT_WORK_TREE=`), AI Guardian still asks, but skips the backup and says why. Before, it backed up the folder Claude was in and reported "Backup saved".
- **Runtime paths with an apostrophe.** uv writes such paths shell-escaped in the runtime's scripts, so the 0.2.1 fix missed them and `runtime/bin/guardian` failed. Both spellings are now fixed.

## 0.2.1 (31 December 2026)

Fixes from an outside release audit of 0.2.0. Each fix has tests that failed before it.

- **Destructive commands with options before the subcommand now ask.** Examples:
  - `git -C repo reset --hard`, `git -C . clean -fdx` and `git -c key=value push --force`;
  - `kubectl -n production delete …` and `kubectl --context prod delete …`;
  - `helm -n prod uninstall …`;
  - `docker -H host volume rm …`.

  Before, the quick filter in `hooks/guard` let these through without asking, even in strict mode. The Python checker also missed `git -c` and docker's global options.
- **`guardian tools <server>` only lists now.** Before, it switched every tool back on and removed the deny rules whenever nobody typed at the prompt (for example, when Claude ran it). Pressing Enter did the same. Now Enter keeps the current choice, and to change tools you use `--only` or type a choice.
- **`guardian add --preset read-only` (or `no-delete`, or `--only`) refuses to install when the tool list is unknown.** That happens, for example, with `--no-sandbox`. Before, the server was installed with every tool on.
- **Conflicting tool hints:** a tool marked both read-only and destructive now counts as destructive.
- **Runtime scripts:** the plugin's runtime is built in a temporary folder and then renamed. Its scripts (`bin/guardian`, `bin/activate`) kept pointing at the temporary folder. They now point at the final one.

## 0.2.0 (31 December 2026)

The first public release. It covers checking and installing MCP servers, skills and plugins, guarding shell, git, cloud and database actions, undo, and the local page. Published on PyPI as `ai-guardian-local`.

### Checking, installing and the page

- Add `guardian vet`: checks an MCP server, skill or plugin before install, using registry facts, known malware and vulnerabilities (OSV), look-alike names, a file scan, a tool-description lint and a trial run in a locked Docker sandbox with decoy secrets.
- Add `guardian add`, `tools`, `remove` and `tidy`: install with only the tools or skills you choose (the rest are switched off with deny rules), and remove what you don't use.
- Rebuild `guardian ui` as a tabbed page: Check & install, What you have, Undo, Try a command and Activity.
- Redesign `guardian ui` to be easier to follow: a side menu that says what each part is for, a four-step check, a clear verdict with what it means and what to do, plain-language tool groups, a glossary, the 'cold start 2' blue palette, dark mode and a phone layout. Unused tools can be switched off in one click.
- `guardian tidy` and the page now suggest removing things only after 30 days without use (was 14), and never something installed in the last 30 days. The usage log keeps up to 8 MB before rotating so a busy month fits.
- `guardian vet` now reads a skill's instructions (and a plugin's skills, agents and commands) the way it reads tool descriptions: hidden orders such as "ignore previous instructions" or a concealed step in an HTML comment, instructions to send private keys out, and invisible characters. Scripts that upload a key or credential file (`curl ... @~/.ssh/id_rsa`, `cat ~/.aws/credentials | nc ...`) are caught too; using a key to log in (`scp -i`) is not.
- Tool descriptions are now also checked for instructions hidden in base64, requests to hand over the conversation or system prompt, and `curl … | bash`. On the attack set used to evaluate Cisco's MCP Scanner, AI Guardian catches 9 of 10 from descriptions alone (the tenth, malicious code behind a clean description, is caught by reading the code), with no false alarms on 117 real tools.
- Rewrite the README around what AI Guardian does, with demo GIFs, the test results and a comparison with Cisco's MCP Scanner.
- Fix `guardian vet npx -y <package>` and `guardian add npx -y <package>` failing with "unrecognized arguments" when typed in a shell: the command's own flags (such as `-y`) were read as guardian options. Guardian's options can now go before or after the command.
- The page and `guardian tidy` say "1 day", not "1 days".
- README: a contents list, and a fourth GIF showing What you have with 8 servers and 3 skills.
- Add local undo backups for supported destructive file and Git operations, with `guardian undo` list, show, restore and cleanup commands and configurable retention limits.
- Record MCP tool and skill names locally in `usage.jsonl` to support identifying unused tools; arguments are not recorded.
- Ask before destructive non-database shell actions, including risky file removals, destructive Git operations, infrastructure teardown and cloud resource deletion. Scratch paths can be marked quiet with `path:` development patterns.
- README: how much was tested, one real run side by side, and links to the raw data for every number. The 31 Dec hook and live-server results are now saved in `reports/data/`, and `research/cisco-eval/scripts/aiguardian_check.py` reruns the attack set.

### The Postgres guard

AI Guardian becomes a Claude Code plugin that stops coding agents from wrecking a Postgres database, including Supabase and Neon. Built on the `feat/postgres-guard-v1` branch, 27 December 2026.

#### Added

- **The guard.** A PreToolUse hook reads every database MCP tool call and recognised shell command before it runs.
  - Reads run without a prompt.
  - Changes ask.
  - Destructive SQL and commands ask, with a ⚠ warning that names the database, quotes the SQL and says what will be lost.
  - It asks in every permission mode, so an "always allow" rule or `bypassPermissions` no longer lets a `DROP` through unseen.
  - SQL is parsed with libpg_query (pglast), and every statement in a call is checked.
- **Development databases** (`guardian dev add|remove|list`): changes run without asking there, and destructive SQL still asks.
- **Strict mode** (`guardian strict on`): destructive SQL on other databases is blocked instead of asked.
- **Self-protection:** an agent's attempt to change AI Guardian's settings or uninstall it always asks.
- **Commands** in a session (`/ai-guardian:check`, `explain`, `dev`, `strict`, `log`) and in a terminal (`guardian …`).
- **`guardian check`:** finds database MCP servers in your Claude Code configuration and the risky settings around them. First written by Codex.
- **`guardian explain`:** shows the decision and the exact message for any SQL or command.
- **`guardian ui`:** a page on your machine with the setup check, a box to try SQL and a box to check a pasted MCP config.
- **A decision log** without SQL text or secrets (`~/.ai-guardian/decisions.jsonl`).
- **Automatic setup:** the plugin builds its own Python environment in the background on the first session, with uv or Python 3.11+. It was checked on macOS and on Linux (arm64 with pip, x86-64 with uv).
- **Tests:** 1,000+ automated tests, including an independent attack corpus written by Codex (195 SQL, 331 shell and 51 MCP tool cases).
- **A real-world test** with Claude Code, three real Postgres MCP servers, `psql` and Prisma: see `reports/2026-12-27-real-world-test.md`.
- **Docs:** [how it decides](docs/how-it-decides.md), the v1 design, decision records 0001–0010, and the security page.

#### Fixed after the final review

A whole-branch review before release found ways around the guard. All of them are fixed, each with a test that failed first (`tests/test_guard_review.py`):

- A read no longer lets the rest of a shell command through. A command is allowed only when every part of it is a read or a command that can't change anything, such as `cd` or `grep`. With any other part, such as `rm` or a `>` into a file, AI Guardian gives no opinion.
- A shell command uses a development database only when the command itself names it. Bare `psql`, a host set only in the environment, `PGSERVICE`, `PGHOSTADDR`, and commands that change connection settings first count as an unknown database.
- Supabase CLI commands follow their flags: `--local` is the local database, `--linked` the linked project, and no flag is unknown, where it used to count as local.
- Commands inside `bash -c`, `sh -c`, `su -c` and `ssh` are read, so a `DROP` in there gets the warning and strict mode denies it. More wrappers are understood: combined `sudo` and `docker` flags, `runuser`, `gosu`, `taskset`, `setsid`, `django-admin`.
- psql meta-commands that run programs (`\!`, `\setenv`, `\gexec`, piped output) ask, and SQL built from shell variables is read, so `psql -c "DROP TABLE $T"` is destructive.
- Commands run with the Monitor tool are checked like Bash.
- `DO` blocks and function bodies are read: the drop-every-table loop is destructive, and so is creating a function that would destroy data.
- More MCP tools: Neon `explain_sql_statement` and `complete_database_migration`, Supabase `merge_branch` and Prisma `migrate-dev`. A missing flag takes the tool's own default. A Postgres tool given SQL that isn't text asks.
- Turning AI Guardian off through Claude Code's settings files (`enabledPlugins`, `disableAllHooks`) asks, as does `claude plugin disable` with options or through `npx`.
- The quick filter in `hooks/guard` now passes everything the Python side decides, and a test keeps their keyword lists equal.
- A second review, by Codex, found two more, also fixed:
  - SQL in bash's `$'…'` quotes looked like shell-built SQL, so `psql -h localhost -c $'DROP TABLE users'` ran without a prompt on a development database. It is now read the way bash passes it.
  - Replacing, emptying or removing a Claude Code settings file, or a Write that left out AI Guardian's entry, could turn AI Guardian off without an ask. Settings files in `CLAUDE_CONFIG_DIR` and folders such as `~/.claude-work` are covered too.

The 401 recorded calls from the real-world test, and the 38 cloud replay cases, get the same decisions with these fixes.

#### Changed

- The README now covers the plugin. The v0.1 review and proxy tools moved to [their own page](docs/v0.1-tools.md); they still work.

## 0.1.0: review and proxy tools (December 2026)

- `guardian scan` and `guardian inventory` review MCP configurations, Claude-style plugins and Agent Skills, with an HTML report.
- `guardian discover`, `policy`, `report`, `install`, `uninstall` and `run` route a local stdio MCP server through a policy proxy.
- An optional Cisco MCP scanner adapter.
