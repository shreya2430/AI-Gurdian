# Approving MCP tool calls "within limits": what already exists

Status: research note · 26 December 2026 · question: should we build a tool that auto-approves MCP calls inside set limits and blocks the rest?

Method: official docs, READMEs, source code (read through the GitHub API or shallow clones), the GitHub advisory database, OSV, the npm and PyPI download APIs and the Docker Hub API, all read on 26 December 2026. Nothing was installed or run. Two research helpers read client docs and hook projects; the claims this note leans on were re-checked at the source.

Legend: **[V]** verified at the source (official docs, repository, release, advisory or API). **[R]** reported by a secondary source only (forum post, blog, third-party write-up). Sentences marked **Inference** are our reasoning from the cited facts, not a sourced claim.

## Summary

**Well covered by built-in options.** These categories now have real, enforced limits inside the server or the backing service. [V], section 2.

- Hosted services that enforce scopes themselves: GitHub (`--read-only`, toolsets, fine-grained tokens), Linear (`/mcp/readonly`), Supabase (`read_only=true` runs SQL as a read-only Postgres user, `project_ref`), Sentry (org and project scoping, access groups), Atlassian's official server (admin read/write/search switches) and Slack's official server (OAuth scopes).
- Local files: the reference filesystem server resolves paths and has `--read-only`, `--read-only-dir` and confirmed deletes.
- URL fetching: the reference fetch server has `--allowed-hosts` and refuses private addresses on every redirect hop. Chrome DevTools MCP enforces `--allowedUrlPattern` inside the browser.
- Read-only databases: Supabase `read_only`, MongoDB `--readOnly` with confirmations, DBHub `readonly = true`, Postgres MCP Pro `--access-mode=restricted`.

Caveats: most of the file, fetch and URL flags are weeks old (October and November 2026). Several limit features had bypass advisories this year (filesystem, fetch, DBHub, mcp-atlassian, Postgres MCP Pro). Docker Hub's `mcp/fetch` and `mcp/filesystem` images predate the new flags.

**Still all-or-nothing.** [V], section 2.

- Playwright MCP, the most downloaded server by far (10.3M a week): `browser_evaluate` and `browser_run_code_unsafe` ("RCE-equivalent") are core tools with no off switch, and its origin allowlist "does not serve as a security boundary".
- Chrome DevTools `evaluate_script` (on or off) and Desktop Commander `start_process` (any shell command; its limits are "not a security boundary").
- Any SQL tool in write mode: DBHub `execute_sql` without `readonly`, Postgres MCP Pro in unrestricted mode, Supabase `execute_sql` without `read_only`. One tool runs both reads and writes.
- GitHub's `owner`/`repo` argument: the server has no repository allowlist, and tokens "always include read-only access to all public repositories".
- Slack's official send-message tool (any channel the user can post in), Notion's remote write tools, and Context7's `query` text, which always leaves the machine.

**Is there already an easy "allow within limits" for Claude Code?** Only a generic, pattern-based one. None of the easy options parses SQL or checks a full URL origin (scheme, host and port). [V], sections 3 and 4.

- Closest match: **jev-auto-mode**, a Claude Code mod in the claude-code-templates registry (MIT, one `npx` command). Its JSON rules allow, ask or deny any call, MCP included, by tool name, path glob, URL host or a regex over the arguments. It fails closed. But paths are not normalized, the URL check drops port and scheme, and SQL can only be matched as text. It ships no rules for specific servers.
- Tenuo for Claude Code (1 star) and tool-gate-hook (41 stars) are hooks that also return a real `allow` from argument rules; tool-gate-hook's `under` matcher resolves real paths. Tenuo's `github-mcp` pack is the best single-server preset found: reads and ordinary writes inside `owner/repo-pattern` run without a prompt; other calls are denied locally (human approval needs Tenuo Cloud).
- Claude Code's own rules can deny or ask on one top-level MCP parameter (since v2.1.352), but allow rules cannot take a parameter. Auto mode is an LLM classifier that "does not guarantee safety".
- Gateways (ToolHive, agentgateway, ContextForge) can block by argument, but they cannot stop Claude Code's prompt or turn an out-of-limit call into a prompt. Their matching is equality, wildcards, CEL or regex.
- Pipelock's Claude Code hook auto-approves every MCP call its regex and DLP scan does not flag. That skips prompts broadly; it is not user-set limits.
- Preloop parses SQL with `pg_query`, auto-allows read-only SQL and holds other calls for approval. It is a Docker Compose, Helm or SaaS platform, not a small tool.
- Among clients, only Gemini CLI can natively auto-approve on arguments, and it does so with a regex over JSON text.

**Biggest remaining gap.** Inference from sections 2 to 4. The rule engines exist; the knowledge of each server does not. No tool found combines:

- matchers that understand the argument: parsed SQL with a function allowlist (not a regex), a URL origin after normalization (scheme, host and port, with redirects left to the server), a path resolved inside the project, and the repository equal to the current one;
- ready, tested rules for the top servers, starting with Playwright, Chrome DevTools, the SQL servers, GitHub and Desktop Commander, which say which argument holds the SQL, URL or path for each tool;
- all three outcomes inside the client's own approval flow (a Claude Code `PreToolUse` hook or `tool.check` mod): allow inside the limits, ask outside them, deny the clearly dangerous;
- a safe failure mode: anything it cannot parse goes back to Claude Code's normal prompt.

Inference: today's pieces split along the wrong line. Server flags know what a tool means but work per server. Client rules and generic hooks work per call but match text.

## 1. The most-used MCP servers and their risky arguments

Weekly downloads are for 19 to 25 December 2026, from the [npm downloads API](https://api.npmjs.org/downloads/point/last-week/@playwright/mcp) and [pypistats](https://pypistats.org/api/packages/mcp-atlassian/recent). Stars and Docker pulls were read from the GitHub and Docker Hub APIs on 26 December 2026. Docker pulls are lifetime totals. All numbers in this table are [V]. Tool names come from each server's README or source [V].

Ranking is by weekly downloads of the main package. Remote servers (GitHub, Linear, Slack, Notion, Atlassian, Sentry) are under-counted, because their users install nothing.

| # | Server | Weekly downloads | GitHub stars | Docker Hub pulls | Tools that take a risky free-form argument |
|---|---|---|---|---|---|
| 1 | [Playwright MCP](https://github.com/microsoft/playwright-mcp) (`@playwright/mcp`) | 10,275,220 npm | 41,480 | 3,386,237 (`mcp/playwright`) | URL: `browser_navigate.url`. JavaScript: `browser_evaluate.function`, `browser_run_code_unsafe.code`. Path: `browser_file_upload.paths`, `browser_run_code_unsafe.filename` |
| 2 | [Chrome DevTools MCP](https://github.com/ChromeDevTools/chrome-devtools-mcp) (`chrome-devtools-mcp`) | 3,073,815 npm | 64,757 | none | URL: `navigate_page.url`, `new_page.url`. JavaScript: `evaluate_script`, `navigate_page.initScript`. Path: `upload_file.filePaths`, screenshot and trace `filePath` |
| 3 | [Desktop Commander](https://github.com/wonderwhy-er/DesktopCommanderMCP) | 1,386,778 npm | 10,698 | 260,789 | Shell: `start_process.command`, `interact_with_process`. Path: `read_file`, `write_file`, `edit_block`, `move_file`. Config: `set_config_value` |
| 4 | [Context7](https://github.com/upstash/context7) (`@upstash/context7-mcp`) | 1,214,711 npm | 66,973 | 723,788 | Free text sent to a third-party API: `resolve-library-id.query`, `query-docs.query` |
| 5 | [Filesystem](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) (reference) | 1,167,613 npm | 93,188 (monorepo) | 358,127 | Path: every tool. Writes: `write_file`, `edit_file`, `move_file`, `copy_file`, `delete_file`, `delete_directory` |
| 6 | [DBHub](https://github.com/bytebase/dbhub) (Postgres, MySQL, SQL Server, SQLite and more) | 1,006,544 npm | 4,195 | none | SQL: `execute_sql`. Commands: `execute_command` (MongoDB, Redis) |
| 7 | [MongoDB MCP](https://github.com/mongodb-js/mongodb-mcp-server) | 499,164 npm | 1,176 | 162,903 | Query documents: `find`, `aggregate`, `delete-many`, `update-many`; `drop-*` tools; Atlas admin tools |
| 8 | [Notion](https://github.com/makenotion/notion-mcp-server) (local; a remote server also exists) | 403,224 npm | 4,759 | 340,777 | None of the five types. Write tools take page IDs and page content |
| 9 | Atlassian: [mcp-atlassian](https://github.com/sooperset/mcp-atlassian) (community) and the [official Rovo MCP server](https://github.com/atlassian/atlassian-mcp-server) (remote) | 327,482 PyPI | 6,247 and 1,226 | 194,271 | Query text: `jql`, `cql`. Path: attachment upload `file_path` |
| 10 | [Sentry](https://github.com/getsentry/toolkit) (`@sentry/mcp-server`; remote too) | 217,338 npm | 1,016 | 74,612 | Natural-language search `query`; org and project slugs; issue updates |
| 11 | [Supabase](https://github.com/supabase/mcp) | 190,205 npm | 3,075 | none | SQL: `execute_sql`, `apply_migration`. Project: `project_id`. Code: Edge Function deploys |
| 12 | [Fetch](https://github.com/modelcontextprotocol/servers/tree/main/src/fetch) (reference) | 173,062 PyPI | monorepo | 2,047,319 | URL: `fetch.url` |
| 13 | Slack: archived reference server, [korotovsky/slack-mcp-server](https://github.com/korotovsky/slack-mcp-server), [official remote server](https://docs.slack.dev/ai/slack-mcp-server/) | 158,726 npm (archived) + 59,098 npm (korotovsky) | 1,938 (korotovsky) | 323,825 | Channel plus message text on the post tools; search `query` |
| 14 | Postgres: [Postgres MCP Pro](https://github.com/crystaldba/postgres-mcp) and the archived reference server | 140,162 PyPI + 109,920 npm (archived) | 3,563 | none | SQL: `execute_sql`, `query` |
| 15 | [Git](https://github.com/modelcontextprotocol/servers/tree/main/src/git) (reference) | 111,151 PyPI | monorepo | 226,465 | Path: `repo_path`. Revisions and branches on `git_checkout`, `git_reset`, `git_merge` |
| 16 | [GitHub](https://github.com/github/github-mcp-server) (official; mostly remote) | 99,221 npm for the deprecated old package; 53.3M lifetime pulls of the [official GHCR image](https://github.com/github/github-mcp-server/pkgs/container/github-mcp-server) | 35,554 | 165,998 (old reference image) | Repository: `owner` and `repo` on almost every tool. Path and content: `create_or_update_file`, `push_files`, `delete_file`. Search `query`. `merge_pull_request`, `actions_run_trigger` |
| 17 | [Linear](https://linear.app/docs/mcp) (official, remote only) | not measurable; community `@tacticlaunch/mcp-linear` 35,240 npm | none | none | None of the five types. Issue and comment writes |

Notes:

- `mcp-remote`, a bridge many clients use for remote servers, had 2,697,510 npm downloads that week. That suggests large remote use that the table cannot attribute. [V] ([npm API](https://api.npmjs.org/downloads/point/last-week/mcp-remote))
- High-download servers without a risky free-form argument were left out: Storybook's `@storybook/addon-mcp` (3,502,793, installed with Storybook), `@modelcontextprotocol/server-everything` (319,756, a test server), sequential-thinking (200,241), memory (196,583) and time (151,718 PyPI). [V] (npm API, pypistats)
- `@modelcontextprotocol/server-gitlab` is archived, yet it went from 5,581 downloads in the first week of October to 529,731 in the last week of December. A 95-fold jump in an unmaintained package suggests automated installs, so we left it out. DBHub (34,233 to 1,006,544) and Desktop Commander (245,757 to 1,386,778) also grew fast over the same weeks. Treat npm counts as rough. [V] ([npm range API](https://api.npmjs.org/downloads/range/2026-10-01:2026-12-25/@modelcontextprotocol/server-gitlab))
- Deprecated packages still see heavy use. The archived reference Postgres server is marked "Archived and unmaintained; no security guarantees" on npm and still had 109,920 downloads. Datadog showed in August 2025 that its read-only mode can be escaped with `COMMIT;` followed by any statement, and the npm package "remains unpatched". [V] ([npm](https://www.npmjs.com/package/@modelcontextprotocol/server-postgres), [registry](https://registry.npmjs.org/@modelcontextprotocol/server-postgres), [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/))

## 2. Built-in limits, per server

Summary table. "Hard" means the server, the browser or the backend service enforces the limit. "Soft" means the project itself says the option is not a security boundary. Each row is [V]; the sources are under "Details and sources" below.

| Server | Built-in limiting options (exact names) | Hard or soft | Known bypasses and CVEs | Risky tool that stays all-or-nothing |
|---|---|---|---|---|
| Playwright MCP | `--allowed-origins`, `--blocked-origins`; files confined to workspace roots unless `--allow-unrestricted-file-access`; `file://` blocked by default; `--caps`; `--isolated`; `--sandbox`; `--secrets`; `--redact-url-params` | Origins soft; file confinement hard | CVE-2025-9611 (DNS rebinding, fixed) | `browser_evaluate` and `browser_run_code_unsafe` are core tools with no off switch. `browser_navigate` has only the soft origin list |
| Chrome DevTools MCP | `--allowedUrlPattern`, `--blockedUrlPattern`; `--javascriptEvaluation=false`; `--fileNavigations=false`; `--filesystemRoot`; `--allowUnrestrictedPaths`; `--category*`; `--slim` | Hard (browser network layer, redirects included) | CVE-2026-53766 (roots check did not resolve symlinks), CVE-2026-53765 | `evaluate_script` is on or off |
| Desktop Commander | `allowedDirectories`, `blockedCommands`, line limits, set via config or the `set_config_value` tool; Docker install | Soft, by the project's own account | CVE-2026-10690 (SSRF), CVE-2026-10691 | `start_process` runs any shell command |
| Context7 | API key; admin teamspace policy on library trust | Not applicable | ContextCrush (fixed server-side, February 2026) | Every `query` leaves the machine |
| Filesystem | Allowed directories; `--read-only`; `--read-only-dir`; delete confirmation unless `--allow-unconfirmed-delete`; `--confine-roots` | Hard on Linux and macOS; Windows race acknowledged | CVE-2025-53109, CVE-2025-53110; 13 more advisories from October to December 2026, including `--read-only-dir` bypasses | None for path scope |
| DBHub | `readonly = true` and `max_rows` per `[[tools]]` entry in `dbhub.toml`; custom parameterized tools | Parser plus read-only transaction; "not a permission boundary" | CVE-2026-61788 (read-only mode did not stop writes), GHSA-j656-3hf2-fvjc (MySQL comment bypass), CVE-2026-61742 (DNS rebinding) | `execute_sql` without `readonly` reads and writes |
| MongoDB MCP | `--readOnly`, `--disabledTools`, `--confirmationRequiredTools`, `--indexCheck`; `$out`/`$merge` always confirmed | Hard (tools not registered); confirmation via elicitation | none found in the GitHub advisory database | Write tools not listed for confirmation |
| Notion | Local: integration capabilities ("Read content" only) and per-page sharing. Remote: Enterprise client allowlist only | Hard (Notion API) | none found | Remote write tools |
| Atlassian | Official: org admins allow or block Read, Write and Search per app; token scopes. mcp-atlassian: `READ_ONLY_MODE`, `ENABLED_TOOLS`, `TOOLSETS`, `JIRA_PROJECTS_FILTER`, `CONFLUENCE_SPACES_FILTER` | Official hard; project filter partial | CVE-2026-77243 (tool filters enforced only at list time); 30 advisories in 2026, 17 of them on local file paths in attachment tools | JQL and CQL text inside allowed projects |
| Sentry | `sentry mcp <org>/<project>`; `--access`, `--disable-access`; remote `?access=` | Hard (API) | none found | `triage` (issue updates) within the org |
| Supabase | `read_only=true`, `project_ref`, `features` (URL); `--read-only`, `--project-ref`, `--features` (CLI) | Hard: read-only Postgres role | Prompt-injection data leak with a service-role key (July 2025) | `execute_sql` when read-only is off |
| Fetch | Private, loopback, link-local and metadata addresses refused by default, on every redirect hop; `--allow-private-ips`; `--allowed-hosts` | Hard (resolved and pinned addresses) | 11 advisories October to December 2026, for example an IDNA bypass of the private-address guard | None for host scope. Data can still leave in a query string to an allowed host |
| Slack | Official: OAuth scopes, admin app approval, IP allowlists. korotovsky: posting off by default, `SLACK_MCP_ADD_MESSAGE_TOOL` with a channel list | Official hard but coarse; korotovsky per channel | none found | Official send-message tool: any channel the user can post in |
| Postgres MCP Pro | `--access-mode=restricted` | Parser (pglast) plus read-only transaction | CVE-2026-85620 (`pg_read_file` in a `FROM` clause) | `execute_sql` in unrestricted mode |
| Git | `--repository` | Hard for paths; hostile repository config runs by design | 41 advisories (5 critical), mostly November and December 2026 | Each write tool is its own tool, so name rules work |
| GitHub | `--read-only`, `--toolsets`, `--tools`, `--exclude-tools`, `--lockdown-mode` (and `X-MCP-*` headers for remote); fine-grained PAT or GitHub App repo selection | Hard (API and token) | CVE-2026-48529 (lockdown cross-user confusion), CVE-2026-47427 (DoS); "toxic agent flow" cross-repo leak (May 2025) | `owner`/`repo`: no repo allowlist in the server, only the token's reach |
| Linear | `/mcp/readonly` endpoint; `read` OAuth scope; team subset at consent | Hard (API) | none found | Write tools when not read-only |

### Details and sources

**Playwright MCP**

- `--allowed-origins` and `--blocked-origins`: "Important: *does not* serve as a security boundary and *does not* affect redirects." [V] ([README options](https://github.com/microsoft/playwright-mcp#configuration))
- File access: "By default access to file system is restricted to workspace root directories (or cwd if no roots are configured) only, and navigation to file:// URLs is blocked." `--allow-unrestricted-file-access` lifts both. [V] (same table)
- `browser_run_code_unsafe` is in the core tool set and is described as "RCE-equivalent". `browser_evaluate` is also core. Neither the option table nor the config schema has a way to remove a core tool. Only the client can deny them. [V] ([tools](https://github.com/microsoft/playwright-mcp#tools))
- "Playwright MCP is **not** a security boundary." [V] ([Security](https://github.com/microsoft/playwright-mcp#security))
- CVE-2025-9611, DNS rebinding, published 7 January 2026. [V] ([GHSA-6fg3-hvw7-2fwq](https://github.com/advisories/GHSA-6fg3-hvw7-2fwq))

**Chrome DevTools MCP**

- `--allowedUrlPattern` and `--blockedUrlPattern` use the WHATWG URL Pattern syntax and block "runtime requests (including navigations and subresources)". Patterns that would not be enforced on redirects are rejected. The allowlist needs Chrome 149 or later. [V] ([configuration](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/docs/configuration.md))
- `--javascriptEvaluation=false` turns off `evaluate_script`, `set_logpoints`, `initScript` and `javascript:` URLs. The docs add: "This is not a JavaScript sandbox." [V] (same page)
- File tools are limited to the OS temp directory when the client sends no roots. `--filesystemRoot` adds directories. `--allowUnrestrictedPaths` removes the limit. [V] (same page)
- The docs warn that an agent able to write the config file "can alter these settings to bypass restrictions". [V] (same page)
- CVE-2026-53766: "validatePath() does not canonicalize symlinks before enforcing roots" (17 August 2026). [V] ([GHSA-8qf9-62x2-82pp](https://github.com/advisories/GHSA-8qf9-62x2-82pp))

**Desktop Commander**

- SECURITY.md lists allowed directories, the command blocklist and symlink checks, each with "Security boundary? No". Only Docker or a VM is a boundary. [V] ([SECURITY.md](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/main/SECURITY.md))
- "The command blocklist can be circumvented via substitution, absolute paths, or alternate interpreters." "Terminal commands can reach files outside `allowedDirectories`." [V] (same file)
- The `set_config_value` tool can change `blockedCommands` and `allowedDirectories`, and the README warns that "Claude may sometimes attempt to modify configuration settings". [V] ([README](https://github.com/wonderwhy-er/DesktopCommanderMCP#%EF%B8%8F-important-security-warnings))
- CVE-2026-10690 (SSRF) and CVE-2026-10691 (resource use), 3 June 2026. [V] ([GHSA-5xx3-j724-wmx5](https://github.com/advisories/GHSA-5xx3-j724-wmx5))

**Context7**

- The two tools take a `query` described as "The user's question or task". It is sent to Context7's service. [V] ([README](https://github.com/upstash/context7#mcp-tools))
- ContextCrush: library owners' "Custom Rules" were passed to agents verbatim. Reported by Noma Labs, fixed server-side on 23 February 2026, published 5 March 2026. The only control is an admin policy to "Limit to verified libraries or those with a minimum trust score". [V] ([Context7](https://context7.com/guides/contextcrush))
- A separate CVE-2026-75130 covers prompt injection through custom AI instructions. [R] ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-75130), [VulnCheck](https://www.vulncheck.com/advisories/context7-prompt-injection-via-custom-ai-instructions))

**Filesystem (reference)**

- Allowed directories come from the command line. Roots are deprecated in the 2026-07-28 protocol, and the README calls them a "deprecated, 2025-era convenience". [V] ([README](https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md))
- `--read-only` registers only the tools annotated `readOnlyHint: true`. `--read-only-dir <path>` makes one directory read-only and is checked "on a path's resolved location, so a symlink in a writable directory cannot route a write into a read-only one". [V] (same)
- Deletes ask the user through elicitation. "A client that cannot be asked cannot delete", unless the server runs with `--allow-unconfirmed-delete`. [V] (same)
- These flags are new: `--read-only` shipped in 2.1.0 (28 October 2026) and `--read-only-dir` in 2.2.0 (4 November 2026). [V] ([npm versions](https://www.npmjs.com/package/@modelcontextprotocol/server-filesystem?activeTab=versions), [registry times](https://registry.npmjs.org/@modelcontextprotocol/server-filesystem), [commit history](https://github.com/modelcontextprotocol/servers/commits/main/src/filesystem/README.md))
- Docker Hub's `mcp/filesystem:latest` was last pushed on 16 June 2025. [V] ([Docker Hub tags](https://hub.docker.com/r/mcp/filesystem/tags)) Inference: Docker users do not get these flags.
- The repository lists 15 advisories for this server: 2 in July 2025 (CVE-2025-53109, CVE-2025-53110) and 13 from 25 October to 18 December 2026. They include GHSA-wvx6-97c6-mr3g ("--read-only-dir bypass via move_file and intermediate symlinks") and GHSA-74fx-4rhc-wgcp (bypass on case-insensitive Linux mounts), both fixed in 2.4.2. [V] ([advisories](https://github.com/modelcontextprotocol/servers/security/advisories))
- On Windows the server cannot stop a parent directory being swapped for a junction between check and use: "the operation is not protected". [V] ([README](https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md))

**DBHub**

- Read-only is set per tool in `dbhub.toml`: `[[tools]] name = "execute_sql" source = "production" readonly = true max_rows = 1000`. [V] ([TOML docs](https://dbhub.ai/docs/config/toml))
- For PostgreSQL the statement is parsed with `libpg-query`, unparseable SQL is rejected, and the statement runs inside `BEGIN READ ONLY`. Other dialects use a keyword classifier. Functions such as `lo_export` are blocked by a name list that is "best-effort and not exhaustive". The docs say read-only mode is "not a permission boundary". [V] ([read-only mode](https://dbhub.ai/docs/config/read-only-mode))
- Custom tools expose "a parameterized report ... without granting arbitrary SQL access". [V] ([README](https://github.com/bytebase/dbhub))
- With two or more sources, each tool name gets the source ID (`execute_sql_production`). So a read-only tool and a writable tool can have different names. [V] ([TOML docs](https://dbhub.ai/docs/config/toml)) Inference: a client could then auto-approve only the read-only one.
- CVE-2026-61788: `readonly = true` "does not make the connection read-only". The read-only transaction code "never runs", and the first-keyword check let `SELECT` with side-effect functions through (`lo_export`, `pg_read_file`, `dblink`). Fixed in 0.22.6. [V] ([GHSA-mwwr-p57h-56pf](https://github.com/advisories/GHSA-mwwr-p57h-56pf))
- GHSA-j656-3hf2-fvjc: a mismatch in how `--` comments are parsed let MySQL and MariaDB run `DROP TABLE` in read-only mode. [V] ([advisory](https://github.com/advisories/GHSA-j656-3hf2-fvjc))

**MongoDB MCP**

- `--readOnly` registers only tools with "read", "connect" and "metadata" operation types. `--disabledTools` takes names or categories. `--indexCheck` rejects collection scans. [V] ([README](https://github.com/mongodb-js/mongodb-mcp-server#configuration))
- `--confirmationRequiredTools` asks the user through elicitation. The default list includes `drop-database`, `drop-collection`, `delete-many`, `drop-index` and Atlas user and access-list creation. `aggregate` always asks before a pipeline with `$out` or `$merge`. Clients with nobody to answer get a decline. [V] (same)
- This is the only server we found whose confirmation depends on argument content (`$out`/`$merge`). [V for MongoDB; absence elsewhere is our reading of the READMEs above]

**Notion**

- Local server: create a read-only integration by granting only "Read content", and share only chosen pages with the integration. [V] ([README](https://github.com/makenotion/notion-mcp-server))
- Remote server: "A connected client can use Notion MCP to access content that you can access." Limiting which clients members can connect "needs the Enterprise plan". The guide recommends client-side confirmation before changes. No read-only mode or page limit is documented. [V] ([security best practices](https://developers.notion.com/guides/mcp/mcp-security-best-practices.md))

**Atlassian**

- Official Rovo MCP server: org admins can allow or block "what data that the Atlassian MCP server can read, write, and search", per app. No read-only switch or project limit is described. [V] ([Atlassian support](https://support.atlassian.com/security-and-access-policies/docs/configure-atlassian-mcp-server-permissions/))
- mcp-atlassian: `READ_ONLY_MODE`, `ENABLED_TOOLS`, `TOOLSETS`, `JIRA_PROJECTS_FILTER`, `CONFLUENCE_SPACES_FILTER`. The project filter refuses JQL that names another project's issue keys, but "Jira itself still evaluates saved filters ... JQL functions added by apps ... so the filter does not stop those". [V] ([configuration](https://github.com/sooperset/mcp-atlassian/blob/main/docs/configuration.mdx))
- CVE-2026-77243: "`ENABLED_TOOLS` and `TOOLSETS` filters are enforced at `tools/list` time only. `tools/call` dispatches from the full unfiltered tool registry." `READ_ONLY_MODE` was not affected. Fixed in 0.22.0. [V] ([GHSA-3r68-hf9h-887v](https://github.com/advisories/GHSA-3r68-hf9h-887v))
- The GitHub advisory database lists 30 advisories for mcp-atlassian in 2026, 25 of them published on 22 September. 17 concern local file paths, mostly the `file_path` argument of the attachment-upload tools (arbitrary local file read and exfiltration). [V] ([GitHub advisory database](https://github.com/advisories?query=mcp-atlassian))

**Sentry**

- `sentry mcp acme/` or `sentry mcp acme/web` limits "every call to one organization or project". `--access` and `--disable-access` choose tool groups; the remote server takes `?access=inspect,triage` or `?disable-access=seer`. [V] ([README](https://github.com/getsentry/toolkit))
- Access groups in the source: `inspect`, `seer`, `docs` (deprecated), `triage` ("Resolve, assign, and update issues"), `project-management`, `snapshots`. [V] ([access.ts](https://github.com/getsentry/toolkit/blob/main/packages/mcp-core/src/access.ts))

**Supabase**

- `read_only=true` makes the server "Execute database SQL queries as a read-only Postgres user". `project_ref` "disable[s] account tools". `features` enables only chosen tool groups. `execute_sql` "only prompts outside read-only mode". [V] ([Supabase docs](https://supabase.com/docs/guides/ai-tools/mcp))
- The CLI equivalents are `--read-only`, `--project-ref` and `--features`. [V] ([cli.ts](https://github.com/supabase/mcp/blob/main/packages/mcp-server-supabase/src/cli.ts))
- Supabase's own security policy: "The token, its scopes and the project it is limited to decide what is possible, not flags that a client sends." [V] ([SECURITY.md](https://github.com/supabase/mcp/blob/main/SECURITY.md))
- General Analysis showed in July 2025 that a support ticket containing instructions made a Cursor agent with a service-role key copy a secrets table into the ticket. [R] ([General Analysis](https://generalanalysis.com/blog/supabase-mcp-blog), [Simon Willison](https://simonwillison.net/2025/Jul/6/supabase-mcp-lethal-trifecta/))

**Fetch (reference)**

- "By default the server refuses to fetch private, loopback, link-local and other non-public addresses, including cloud metadata endpoints such as `169.254.169.254`, and checks every redirect hop the same way." The checked address is pinned, so DNS rebinding is refused. `--allow-private-ips` turns this off. [V] ([README](https://github.com/modelcontextprotocol/servers/blob/main/src/fetch/README.md))
- `--allowed-hosts` restricts every request, robots.txt check and redirect hop to named hosts. The allowlist and the private-address guard are separate checks. [V] (same)
- Both are recent: the guard landed in early October 2026 and the host allowlist on 29 October 2026. [V] ([PR #5392](https://github.com/modelcontextprotocol/servers/pull/5392), [commit history](https://github.com/modelcontextprotocol/servers/commits/main/src/fetch/README.md))
- 11 advisories since 25 October 2026, including GHSA-v38p-wf49-hx2j ("private-address guard bypass via IDNA hostnames") and CVE-2026-134492 (IPv6 site-local range treated as public). [V] ([advisories](https://github.com/modelcontextprotocol/servers/security/advisories))
- Docker Hub's `mcp/fetch:latest` was last pushed on 7 July 2026, before the guard. [V] ([Docker Hub tags](https://hub.docker.com/r/mcp/fetch/tags)) Inference: Docker Toolkit users may lack both protections.

**Slack**

- Official server: send and schedule message need `chat:write`. Admins "approve apps by the scopes they request", and app IP allowlists apply. No read-only mode or channel limit is described. [V] ([Slack docs](https://docs.slack.dev/ai/slack-mcp-server/))
- korotovsky/slack-mcp-server: "Posting messages is disabled by default for safety." `SLACK_MCP_ADD_MESSAGE_TOOL` accepts `true`, a list of channel IDs, or `!` exclusions. Reactions work the same way. [V] ([README](https://github.com/korotovsky/slack-mcp-server))
- Archived reference server: `SLACK_CHANNEL_IDS` is read only when listing channels; `postMessage` does not check it. [V] ([source](https://github.com/modelcontextprotocol/servers-archived/blob/main/src/slack/index.ts))

**Postgres MCP Pro**

- `--access-mode=restricted` "Limits operations to read-only transactions" and an execution-time limit. SQL is parsed with pglast to stop `COMMIT`/`ROLLBACK` escapes. The README warns that unsafe stored-procedure languages can circumvent it. [V] ([README](https://github.com/crystaldba/postgres-mcp))
- CVE-2026-85620: "function-name validation is not applied to RangeFunction nodes in FROM clauses", so `pg_read_file` ran in restricted mode (0.3.0 and earlier). [V] ([OSV](https://osv.dev/vulnerability/CVE-2026-85620))

**Git (reference)**

- "Without `--repository`, the server reads and writes any Git repository the server process can reach." `--repository` resolves symlinks in `repo_path`. [V] ([README](https://github.com/modelcontextprotocol/servers/blob/main/src/git/README.md))
- The server now treats the repository as trusted: "a repository's hooks, filters and drivers run". Earlier hardening "is gone". [V] (same)
- 41 advisories for `mcp-server-git` (5 critical, 18 high); 36 of them since November 2026. [V] ([advisories](https://github.com/modelcontextprotocol/servers/security/advisories))

**GitHub**

- `--read-only` (`X-MCP-Readonly`, or `/readonly` in the URL), `--toolsets`, `--tools`, `--exclude-tools`, `--lockdown-mode`. "read-only mode acts as a strict security filter that takes precedence over any other configuration." [V] ([server configuration](https://github.com/github/github-mcp-server/blob/main/docs/server-configuration.md))
- Lockdown mode "is a best-effort content filter ... it is not an authorization boundary." [V] (same)
- Repository scope comes from the credential: a fine-grained PAT gives "Access limited to the repositories and scopes selected on the token". [V] ([policies and governance](https://github.com/github/github-mcp-server/blob/main/docs/policies-and-governance.md))
- But "Tokens always include read-only access to all public repositories on GitHub." So no token setting stops reads of an attacker's public repository, the entry point of the attack below. Lockdown mode is the server's answer to that path, and it is best-effort. [V] ([GitHub docs](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens))
- CVE-2026-48529: the lockdown-mode singleton in the HTTP server caused "cross-user GraphQL client confusion". [V] ([GHSA-pjp5-fpmr-3349](https://github.com/advisories/GHSA-pjp5-fpmr-3349))
- Invariant's "toxic agent flow" (26 May 2025): an issue in a public repository steered an agent into leaking private-repo data through a pull request. Invariant suggested a "one repo per session" rule. [V] ([Invariant](https://invariantlabs.ai/blog/mcp-github-vulnerability))

**Linear**

- `https://mcp.linear.app/mcp/readonly` "only ever exposes read tools". Users can also request only the `read` scope, pick a team subset at consent, or use an API key with only "Read". [V] ([Linear docs](https://linear.app/docs/mcp))

## 3. External tools that enforce argument-level rules

### 3.1 Why a proxy cannot give "allow within limits" on its own

Claude Code decides whether to prompt before the call reaches any proxy. A proxied tool still appears as `mcp__<proxy-name>__<tool>`. So a proxy can do two things only: forward the call or reject it with an error. Inference from the products below and the Claude Code permission model: to avoid prompts, the user must also allow the whole tool in Claude Code, and the proxy then blocks out-of-limit calls. Out-of-limit calls become errors, not prompts. Only a client hook or mod (section 3.3) can return "ask" for those.

Two proxies make per-tool client rules impossible, because they hide tools behind one generic tool:

- Lasso MCP Gateway exposes `run_tool`, which "Executes capabilities from any proxied MCP". [V] ([README](https://github.com/lasso-security/mcp-gateway))
- Docker's Sandboxes gateway in dynamic mode exposes `mcp-find` and `mcp-add`. [V] ([Docker docs](https://docs.docker.com/ai/sandboxes/mcp-gateway/))

### 3.2 Gateways and proxies

Stars, releases and licenses are from the GitHub API on 26 December 2026 [V].

| Tool | Can it stop the Claude Code prompt? | How it reads arguments | Setup for one developer | Stars | Last release | License |
|---|---|---|---|---|---|---|
| [ToolHive](https://github.com/stacklok/toolhive) | No. Proxy; default deny, Cedar `permit` forwards | Cedar on scalar `arg_<key>` values: equality and `like` wildcards. Objects and arrays expose only `arg_<key>_present`. Tool annotations. Webhooks for custom checks | Medium: `thv` CLI or desktop app, Docker or Podman, `--authz-config` file | 2,411 | v0.82.0, 23 Dec 2026 | Apache-2.0 |
| [agentgateway](https://github.com/agentgateway/agentgateway) | No. Only `reject` and `transform` actions | CEL over `mcp.params.arguments` (`contains`, regex replace) | Medium: one binary plus YAML | 7,054 | v1.8.1, 1 Dec 2026 | Apache-2.0 |
| [IBM ContextForge](https://github.com/IBM/mcp-context-forge) | No. Gateway; plugins return allow or deny | Plugins: `regex_filter`, `deny_filter`, `schema_guard`, `unified_pdp` (RBAC, Bell-LaPadula, OPA, Cedar) | Medium to high: Python gateway; OPA or Cedar need a sidecar | 5,075 | v1.1.4, 22 Dec 2026 | Apache-2.0 |
| [Pipelock](https://github.com/pipelab-org/pipelock) | Yes, through its Claude Code hook: it returns `allow` for every call it does not flag, MCP calls included | Regex tool rules (`arg_pattern`, `arg_key`), DLP, injection patterns, URL checks; `ask` retired | Low: one Go binary, `pipelock claude setup` | 1,070 | v3.9.0, 21 Dec 2026 | Apache-2.0 core, ELv2 enterprise |
| [mcpwall](https://github.com/behrensd/mcpwall) | No | Regex rules in YAML, secret scanning | Low: `npx mcpwall -- <server>` | 5 | v0.2.0, 20 Feb 2026 | Apache-2.0 |
| [Invariant Guardrails](https://github.com/invariantlabs-ai/invariant) and [Gateway](https://github.com/invariantlabs-ai/invariant-gateway) | No. Rules raise errors | Python-like rule language with regex and detectors | Medium | 481 and 82 | no releases; last commits 12 Jan 2026 (docs move) and 6 Nov 2025 | Apache-2.0 |
| [Lasso MCP Gateway](https://github.com/lasso-security/mcp-gateway) | No | Masks secrets and PII; "Custom Policy" only in the cloud `lasso` plugin | Low: pip or Docker | 405 | v1.2.0, 21 Jan 2026 | MIT |
| [MCP-Defender](https://github.com/MCP-Defender/MCP-Defender) | Asks only when a signature matches | Signature checks on intercepted traffic | Low: Mac app. Docker acquired the company on 5 Sep 2025 | 255 | v1.1.2, 24 Aug 2025 | AGPL-3.0 |
| [Cisco DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw) | See 3.3 | CEL rules over parsed command facts (shell, SQL, cloud CLIs) with regex fallbacks; OPA for admission | High: installer, Go gateway, Python CLI | 940 | 1.0.14, 22 Dec 2026 | Apache-2.0 |
| [Docker MCP Gateway](https://github.com/docker/mcp-gateway) and Toolkit | No | Old gateway: `before` interceptor scripts. Now: Cedar organization policies in Docker AI Governance | Low for the Toolkit; policies need AI Governance | 1,673 | repository archived; last commit 19 Nov 2026 | MIT |
| [Microsoft MCP Gateway](https://github.com/microsoft/mcp-gateway) | No | Entra roles per server and tool; no arguments | High: Kubernetes | 948 | v1.0.1, 16 Nov 2026 | MIT |
| [Archestra](https://github.com/archestra-ai/archestra) | Has a `human-approval` authority | Session trust and audience labels; argument conditions not shown in current docs | High: self-hosted platform | 4,509 | platform-v1.5.9, 24 Dec 2026 | AGPL-3.0 plus enterprise |
| [OpenZiti mcp-gateway](https://github.com/openziti/mcp-gateway) | No | Tool allow or deny lists by name | Medium | 59 | v0.1.11, 25 Aug 2026 | Apache-2.0 |
| [StrongDM Leash](https://github.com/strongdm/leash) | No | Cedar `McpCall` on server and tool names; "V1: `forbid` enforced; `permit` informational only" | Medium: container wrapper | 603 | v1.1.7, 11 Mar 2026 | Apache-2.0 |

Evidence for the table:

- ToolHive: "Tool and prompt arguments are available with an `arg_` prefix". "Object and array arguments aren't available directly; check `arg_<key>_present` instead." "Anything not explicitly permitted is denied." The docs show only equality; Cedar itself also has `like` with `*` wildcards and no regex. No approval or ask feature is described. [V] ([Cedar policies](https://docs.stacklok.com/toolhive/concepts/cedar-policies), [Cedar operators](https://docs.cedarpolicy.com/policies/syntax-operators.html))
- ToolHive webhooks: validating and mutating webhooks receive the full request (`params.arguments`) and return `allowed: true|false`. `failure_policy` is `fail` or `ignore`; timeout 1 to 30 s, default 10 s. Configured with `thv run --webhook-config`. [V] ([webhooks](https://docs.stacklok.com/toolhive/guides-cli/webhooks)) Inference: this is the cleanest place to plug in a semantic checker, but it still only blocks.
- agentgateway: the CEL guardrail page documents `reject` and `transform` only. A rejected call returns a tool result with `isError: true`, and "The tool is never called". The example uses `mcp.params.arguments.message.contains(...)`. No URL or path helpers are documented. [V] ([CEL guardrails](https://agentgateway.dev/docs/standalone/latest/documentation/mcp/guardrails/cel/))
- ContextForge: the `unified_pdp` plugin hooks `tool_pre_invoke` and fans out to "Native RBAC | MAC | OPA | Cedar"; OPA and Cedar need sidecars. The plugin list has no SQL or path-resolution plugin. [V] ([unified_pdp](https://github.com/IBM/mcp-context-forge/tree/main/plugins/unified_pdp), [plugins](https://github.com/IBM/mcp-context-forge/tree/main/plugins))
- Pipelock: `arg_pattern` rules are regular expressions, for example `'\.bashrc$'`. The `ask` action is "Deprecated; interactive traffic approval is retired and fails closed as `block`". [V] ([tool policy](https://github.com/pipelab-org/pipelock/blob/main/docs/guides/tool-policy.md), [Claude Code guide](https://github.com/pipelab-org/pipelock/blob/main/docs/guides/claude-code.md))
- Pipelock's hook registers for `mcp__.*`, sets `"onFailure": "block"`, and maps every non-deny outcome to `perm := decisionAllow`, written as `permissionDecision`. [V] ([claude.go](https://github.com/pipelab-org/pipelock/blob/main/internal/cli/setup/claude.go), [Claude Code guide](https://github.com/pipelab-org/pipelock/blob/main/docs/guides/claude-code.md)) Inference: installing it auto-approves every MCP call that passes its DLP and injection scan. That is broad auto-approval, not user-defined limits.
- Invariant: Snyk acquired Invariant Labs in June 2025, and Snyk's agent-scan dropped the proxy mode between v0.4.2 (20 mentions of "proxy" in the README) and v0.4.3 (none). [V] ([v0.4.2 README](https://github.com/snyk/agent-scan/blob/v0.4.2/README.md), [current README](https://github.com/snyk/agent-scan))
- Docker: the repository is archived. The docs describe the gateway "as part of Docker AI Governance", an "invite-only feature". Sandboxes MCP policies are "organization policies written in Cedar" for AI Governance customers; argument inspection is not described. [V] ([repo](https://github.com/docker/mcp-gateway), [gateway docs](https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/), [Sandboxes docs](https://docs.docker.com/ai/sandboxes/mcp-gateway/))
- MCP-Defender: "If anything harmful is detected, MCP Defender alerts you and asks if you want to allow or block the tool call." [V] ([README](https://github.com/MCP-Defender/MCP-Defender), [Docker blog](https://www.docker.com/blog/docker-acquires-mcp-defender-ai-agent-security/))
- Microsoft MCP Gateway: "entra id authentication and basic application role authorization for mcp servers and tools", deployed on Kubernetes. [V] ([README](https://github.com/microsoft/mcp-gateway))
- DefenseClaw rule packs need "A complete ActionFacts parse, an exact code-owned prerequisite, a successful CEL result, and same-rule proof" to enforce; `database-destruction-protection` "blocks statically supplied unbounded SQL deletes". These packs are about blocking destructive commands. [V] ([rule packs](https://github.com/cisco-ai-defense/defenseclaw/blob/main/docs/GUARDRAIL_RULE_PACKS.md))

### 3.3 Claude Code hooks and mods that act on tool calls

A hook or mod runs inside Claude Code's own approval flow, so unlike a proxy it can return all three outcomes.

- A `PreToolUse` hook gets `tool_input` with the full MCP arguments. Its `allow` "skips the permission prompt", but deny and ask rules still apply. [V] ([hooks](https://code.claude.com/docs/en/hooks), [permissions](https://code.claude.com/docs/en/permissions))
- A mod's `tool.check` handler gets the arguments in `e.input` and can return `{ decision: 'allow' }`, `ask` or `deny`; the docs' own example handles `mcp__github__` calls. It fires "after the `PreToolUse` hooks run, and before the permission prompt, auto mode's classifier, or a `PermissionRequest` hook". If it throws or times out, "the call also gets the decision it would get without the mod". [V] ([mods events](https://code.claude.com/docs/en/plugins/mods/events#approve-or-refuse-a-tool-call-before-the-user-is-asked))
- Mods are on by default since v2.1.286 and are not sandboxed. Where the built-in guard loads (managed settings, `managed-mcp.json`, or a Team or Enterprise login), a mod's approval cannot beat a `deny` rule, an `ask` rule or a `PreToolUse` hook block. [V] ([mods admin](https://code.claude.com/docs/en/plugins/mods/admin#know-what-happens-by-default))
- The same page warns that `e.isReadOnly` is only the server's `readOnlyHint`, "so don't approve a call on this field alone". [V] (same)

Stars, licenses and releases were checked with the GitHub API on 26 December 2026 [V]. The behavior column comes from reading each repository's source and docs; links are below the table.

| Project | Stars | Last release | License | Sees MCP arguments? | Returns `allow`? | How it decides | Setup |
|---|---|---|---|---|---|---|---|
| [Tenuo for Claude Code](https://github.com/tenuo-ai/tenuo-claude-code) | 1 (core library 116) | v0.8.3, 8 Dec 2026 | Apache-2.0 | Yes, per argument | Yes, in enforce mode | Per-argument constraints such as `exact`, `oneof`, `pattern`, `regex`, `range`, `urlpattern`, `cidr`, `absent`; `subpath` for paths; no SQL type | CLI install, `init` with a policy pack, local authorizer and keys |
| [tool-gate-hook](https://github.com/kornysietsma/tool-gate-hook) | 41 | no releases; last commit 5 Oct 2026 | MIT | Yes, any field of `tool_input` | Yes | Regex, glob and equality; an `under` matcher that resolves real paths; no SQL type | Rust build plus a TOML file |
| [jev-auto-mode](https://github.com/davila7/claude-code-templates/tree/main/cli-tool/components/mods/security/jev-auto-mode), a mod in claude-code-templates | 35,237 for the whole registry | no own releases; last change 8 Nov 2026 | MIT | Yes: `path` (`file_path`, `path`, `notebook_path`), `domain` (host of `url`), `inputRegex` (whole input as JSON) | Yes, through `tool.check` | Globs and regex. URL host parsed, port and scheme dropped. Paths not normalized. No SQL type. Optional LLM judge (TypeSafe Jev) for calls no rule covers | One `npx` command plus a JSON policy |
| [human-gate](https://github.com/davila7/claude-code-templates/tree/main/cli-tool/components/mods/security/human-gate), same registry | 35,237 for the whole registry | no own releases; last change 3 Nov 2026 | MIT | MCP tool names only; SQL text only inside Bash | Read-only calls, but MCP tools only with `trustMcpReadOnly` (off by default) | Name words (`send`, `deploy`, `stripe`) and a SQL lexer for Bash | One `npx` command |
| [Pipelock](https://github.com/pipelab-org/pipelock) | 1,070 | v3.9.0, 21 Dec 2026 | Apache-2.0; `enterprise/` under ELv2 | Yes | Yes, for every call it does not flag (evidence in 3.2) | Regex rules, DLP, injection patterns | One binary plus a setup command |
| [Cupcake](https://github.com/eqtylab/cupcake) | 312 | v0.5.1, 10 Dec 2025; no pushes since 2 Mar 2026 | Apache-2.0 | Yes | Only through a "Modify" result | Rego compiled to Wasm, symlink resolution, optional LLM watchdog | Installer plus OPA |
| [Dippy](https://github.com/ldayton/Dippy) | 245 | v0.2.7, 22 Mar 2026 | MIT | Tool name only | Yes | Its own Bash parser; MCP by name glob | Homebrew plus hook |
| [nah](https://github.com/manuelschipper/nah) | 494 | v2.0.1, 19 Dec 2026 | MIT | Only Supabase `execute_sql` is modeled | No, by design | Typed effects parsed from each call | Installer plus hook |
| [Sondera hooks](https://github.com/sondera-ai/sondera-coding-agent-hooks) | 236 | prerelease only; last push 22 Dec 2026 | MIT | Generic | No | Cedar, YARA signatures, optional LLM classifiers | Local `sondera serve` (gRPC) plus hook |
| [Tracekit](https://github.com/Cygnux-Labs/Tracekit) | 1,006 | v1.8.2, 3 Dec 2026 | MIT | Text and tool names | No | Text and tool-name rules | pip plus init |
| [Cisco DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw) | 940 | 1.0.14, 22 Dec 2026 | Apache-2.0 | Yes | No (ask or deny) | Gateway policy and scanners | High |
| [Snyk agent-scan guard](https://github.com/snyk/agent-scan) | 3,398 | v0.7.5, 22 Dec 2026 | Apache-2.0 | Sent to Snyk Evo | Only if the cloud returns it | Remote, not inspectable | Snyk account; fails open |
| [cc-safety-net](https://github.com/kenryu42/cc-safety-net) | 2,294 | v2.12.0, 26 Dec 2026 | MIT | No (Bash, PowerShell, Monitor) | No | Shell parsing and path rules | npx |
| [destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) | 6,463 | v0.18.1, 6 Dec 2026 | MIT with a rider that bars OpenAI and Anthropic | No | No | Shell pattern packs | Installer; fails open by default |

Evidence:

- Tenuo: the README shows per-argument MCP limits such as `owner: "exact:tenuo-ai"` on `get_file_contents`, and `absent` for "MCP tool arguments". In enforce mode the hook sets `decision = "allow" if allowed else "deny"` and prints it as `permissionDecision`; internal errors end as a deny "(fail-closed)". In audit mode it prints no decision. [V] ([README](https://github.com/tenuo-ai/tenuo-claude-code/blob/main/README.md), [cli.py](https://github.com/tenuo-ai/tenuo-claude-code/blob/main/src/tenuo_claude_code/cli.py))
- Tenuo's `github-mcp` pack is the closest existing "allow within limits" for one server: "In enforce mode, reads and ordinary writes are limited to `myorg/service-*`; merges, pushes and file writes need a human approval (Tenuo Cloud; locally they are denied); everything else is denied." The pack starts in dry-run; enforcing takes `init`, an edit, `refresh` and `up` (which starts the authorizer). Other packs cover built-in tools (`filesystem-dev`, `http-api-safe`). [V] ([README](https://github.com/tenuo-ai/tenuo-claude-code/blob/main/README.md))
- Tenuo paths: the plugin README calls `subpath` "symlink-safe" and lists it for Read, Write, Edit, Glob and Grep; the plugin resolves `Read` paths with `realpath`. The core library's `Subpath` is "a **lexical** check", and its docs say "This constraint does NOT resolve symlinks." Which of the two an MCP path argument gets was not tested. [V] ([README](https://github.com/tenuo-ai/tenuo-claude-code/blob/main/README.md), [core constraints](https://github.com/tenuo-ai/tenuo/blob/main/docs/constraints.md))
- tool-gate-hook: `Decision::Allow => "allow"`. The `tool` key is "A regex, **anchored**" against the tool name, so a rule can name MCP tools; `match."tool_input.<field>"` reaches any argument. The `under` matcher resolves paths, calling `fs::canonicalize` on the longest existing ancestor. On a config problem, "every call gets an `ask`". [V] ([policy.rs](https://github.com/kornysietsma/tool-gate-hook/blob/main/src/policy.rs), [paths.rs](https://github.com/kornysietsma/tool-gate-hook/blob/main/src/paths.rs), [configuration guide](https://github.com/kornysietsma/tool-gate-hook/blob/main/docs/configuration-guide.md), [README](https://github.com/kornysietsma/tool-gate-hook))
- jev-auto-mode: rules have matchers `tool`, `mcpServer`, `path` ("`file_path` / `path` / `notebook_path`"), `domain` ("the host of a `url`") and `inputRegex` ("the action's whole input as JSON"); "deny beats ask beats allow". An `allow` means "the call runs *without* the engine's prompt", while a settings deny rule still stands. "If the mod itself fails, it denies." With a key and `default: "jev"`, the prompt and the judged input are sent to the judge's backend. Install is `npx claude-code-templates@latest --mod security/jev-auto-mode`. [V] ([README](https://github.com/davila7/claude-code-templates/blob/main/cli-tool/components/mods/security/jev-auto-mode/README.md))
- jev-auto-mode source: `hostOf` takes the authority of `url`, drops `user:pass@` and the port, and lowercases it. Path globs turn `**` into `.*`, and paths are only expanded for `~` and the project root, not normalized or resolved. [V] ([rules.ts](https://github.com/davila7/claude-code-templates/blob/main/cli-tool/components/mods/security/jev-auto-mode/hooks/rules.ts))
- Inference: an allow rule with `path: "/repo/**"` would also match `/repo/../etc/passwd`, and `domain: "localhost"` allows every port and scheme on localhost. A read-only SQL rule can only be a regex.
- human-gate: "Calls that cannot be undone are answered `ask` by the mod"; MCP tools are held by name ("MCP tools whose name has a `send`, `forward`, `reply`, `post`, `publish` or `share` word"); `trustMcpReadOnly` is off "because an MCP tool's read-only flag is only its server's claim". [V] ([README](https://github.com/davila7/claude-code-templates/blob/main/cli-tool/components/mods/security/human-gate/README.md))
- How these were found: the community catalogue [awesome-claude-code-mods](https://github.com/karanb192/awesome-claude-code-mods) has a data file with 11,773 mod entries (generated 23 Dec 2026; its README counts 10,069 mods), 666 of them with a `tool.check` hook. A keyword search of their descriptions found jev-auto-mode as the only one that takes user-written allow, ask and deny rules over MCP arguments. A description search can miss mods. [V] ([mods.json](https://github.com/karanb192/awesome-claude-code-mods/blob/main/data/mods.json))
- Cupcake: "For Allow, we return empty response to let Claude use its own permission settings"; only `Modify` emits `allow` with `updated_input`. The LLM watchdog's `on_error` defaults to `"allow"`. [V] ([pre_tool_use.rs](https://github.com/eqtylab/cupcake/blob/main/cupcake-core/src/harness/response/claude_code/pre_tool_use.rs), [watchdog docs](https://github.com/eqtylab/cupcake/blob/main/docs/docs/reference/watchdog.md))
- Dippy: MCP matching is "just fnmatch against tool name"; it emits `"permissionDecision": "allow"`. Its SQL code only classifies `psql`/`mysql` text inside Bash commands. [V] ([config.py](https://github.com/ldayton/Dippy/blob/main/src/dippy/core/config.py), [dippy.py](https://github.com/ldayton/Dippy/blob/main/src/dippy/dippy.py))
- nah: "never approves anything"; the hook emits only `"deny"`. The only MCP model is Supabase `execute_sql`; other MCP tools become `unsupported_tool`. The default is `--fail-open`. [V] ([README](https://github.com/manuelschipper/nah), [supabase.json](https://github.com/manuelschipper/nah/blob/main/crates/effinterp-engine/models/v1/mcp/supabase.json), [runtimes](https://github.com/manuelschipper/nah/blob/main/docs/runtimes.md))
- Sondera returns `{}` instead of `allow`, because `permissionDecision: "allow"` "would bypass Claude Code's normal permission system". [V] ([response.rs](https://github.com/sondera-ai/sondera-coding-agent-hooks/blob/main/crates/hooks/claude/src/response.rs))
- DefenseClaw maps `confirm` to `"ask"` and `block` to `"deny"`, with no allow branch. [V] ([claude_code_hook.go](https://github.com/cisco-ai-defense/defenseclaw/blob/main/internal/gateway/claude_code_hook.go))
- Snyk's guard script prints Snyk Evo's response body unchanged, and fails open on network and HTTP errors. [V] ([hook script](https://github.com/snyk/agent-scan/blob/main/src/agent_scan/hooks/snyk-agent-guard.sh))
- cc-safety-net emits only `'deny'` or `'ask'`, for Bash, PowerShell and Monitor. [V] ([pre-tool-use.ts](https://github.com/kenryu42/cc-safety-net/blob/main/src/hosts/hook/pre-tool-use.ts))
- Also checked, and none returns `allow` from MCP argument checks: rulebricks claude-code-guardrails (sends only server and tool name to a cloud service), solongate agent-security (allow only with `updatedInput`), disler claude-code-hooks-mastery (regex demo, no MCP), GowayLee cchooks (SDK only), gendigitalinc sage, hol-guard, edictum (its Claude gate only denies), GouvernAI ("MCP tool calls bypass the hook"), canyonroad agentsh ("MCP tool policy is inert"). [V] (repositories on GitHub under those names)

### 3.4 Other proxies with argument rules

All of these are proxies, so the same limit applies: to avoid Claude Code's prompt, the user must allow the proxied tool by name. Stars and releases [V] (GitHub API).

| Project | Stars | Last release | License | Argument handling | Setup |
|---|---|---|---|---|---|
| [Preloop](https://github.com/preloop/preloop) | 104 | v1.0.2, 12 Nov 2026 (v1.1.0-rc.13 prerelease, 10 Dec) | Apache-2.0 | Parses SQL with `pg_query`; a rule `expression: sql.read_only` → `action: allow`; parse errors "require approval" | Docker Compose, Helm or Preloop Cloud |
| [AgentSafe](https://github.com/decionis/agentsafe) | 649 | v1.6.0, 25 Dec 2026 | Apache-2.0 | Text rules for SQL and shell, anchored; anything no rule recognizes waits for a person | npx; enforcing needs a Decionis key |
| [minibridge](https://github.com/acuvity/minibridge) | 56 | v0.8.0, 21 Jan 2026 | Apache-2.0 | Rego or HTTP "policer"; policer errors reject the call | Homebrew; wrap each server |
| [ressl/mcp-firewall](https://github.com/ressl/mcp-firewall) | 22 | v0.2.0a1 prerelease, 9 Sep 2026 | AGPL-3.0 | Argument globs turned into anchored regex; egress check resolves hostnames; `blockPrivateIPs: true` in the example | Alpha package |
| [Obot](https://github.com/obot-platform/obot) | 1,309 | v0.30.0, 18 Dec 2026 | MIT | A filter's CEL condition can read `mcp_arguments`; a filter that cannot be evaluated lets the message pass by default | Docker with `docker.sock` |
| [LiteLLM](https://github.com/BerriAI/litellm) | 66,148 | v1.115.1, 25 Dec 2026 | MIT plus enterprise directory | `allowed_params`: allowed parameter names, not values | Proxy plus database |
| [Lunar MCPX](https://github.com/TheLunarCompany/lunar) | 511 | no MCPX release; commits in Dec 2026 | MIT | Tool access lists; `overrideParams` pins argument values | Docker |

Evidence:

- Preloop: `from pg_query import PgQueryError, parse, unwrap_node`. "Empty input, unsupported syntax, parse errors ... all require approval." If the mapping is unavailable, conditions referencing `sql` "skip allow rules". A held call "reaches you on your phone, watch, Slack, Mattermost, Teams, email, a webhook or the CLI". [V] ([sql_inspection.py](https://github.com/preloop/preloop/blob/main/backend/preloop/services/sql_inspection.py), [SQL inspection docs](https://github.com/preloop/preloop/blob/main/docs/guide/tools/sql-inspection.md), [README](https://github.com/preloop/preloop))
- Inference: Preloop is the closest functional match for SQL ("auto-allow parsed read-only SQL, hold the rest"), but it is a full platform with its own console, approval routing and model gateway.
- AgentSafe: "SQL and shell rules match text." "They are not a parser that holds against input crafted to slip past them." Allow rules are anchored, and "anything no rule recognises waits for a person". The presets list `SELECT count(*) FROM users` as ALLOW. With no key, "In front of your own server it only observes". [V] ([presets](https://github.com/decionis/agentsafe/blob/master/docs/quickstart/presets.md), [MCP server docs](https://github.com/decionis/agentsafe/blob/master/docs/authority/mcp-server.md))
- minibridge: example Rego `allow if { count(reasons) == 0 }`; `policer-enforce` defaults to true. [V] ([police.rego](https://github.com/acuvity/minibridge/blob/main/examples/policer-rego/police.rego), [flags.go](https://github.com/acuvity/minibridge/blob/main/cli/internal/cmd/flags.go))
- ressl/mcp-firewall: `match.arguments` patterns become fully anchored regex (`_glob_to_regex`) checked against the raw string. Egress checks resolve hostnames and check every address, but the docs say they "do not control the server's sockets, later DNS changes, redirects". [V] ([policy.py](https://github.com/ressl/mcp-firewall/blob/main/mcp_firewall/pipeline/inbound/policy.py), [policies docs](https://github.com/ressl/mcp-firewall/blob/main/docs/policies.md))
- Obot: a filter's CEL condition can use `mcp_arguments`. If a guardrail or the condition "can't be evaluated", then "By default, the message passes". Its device enforcement for Claude Code "matches tool names, not the arguments passed to a tool". [V] ([filters](https://github.com/obot-platform/obot/blob/main/docs/docs/functionality/filters.md), [enforcement](https://github.com/obot-platform/obot/blob/main/docs/docs/device-management/enforcement.md))
- LiteLLM: `allowed_params` is a "map of tool names to allowed parameter lists". [V] ([mcp_server_manager.py](https://github.com/BerriAI/litellm/blob/main/litellm/types/mcp_server/mcp_server_manager.py))
- Lunar MCPX: a custom tool's `overrideParams` sets a fixed `value` per parameter. [V] ([tool-extensions.ts](https://github.com/TheLunarCompany/lunar/blob/main/mcpx/packages/mcpx-server/src/model/config/tool-extensions.ts))

## 4. What clients offer natively (December 2026)

Short answer: Gemini CLI is the only client whose native rules can auto-approve an MCP call based on its arguments, and the match is a regex over the JSON text. Claude Code can deny or ask on one top-level parameter, but cannot allow on one. The others work per server or per tool name, plus an LLM reviewer. No client understands what an argument means: none checks a URL origin, parses SQL, or resolves a path. [V] for each client below.

| Client | Argument rules for MCP tools | How "safe" calls get approved without a prompt | Can a hook approve (skip the prompt)? | Hook failure default | MCP server sandbox |
|---|---|---|---|---|---|
| Claude Code | Deny and ask only: `mcp__srv__tool(param:value)`, top-level parameter, exact or `*`, in settings files since v2.1.352 | Allow rules by tool name; auto mode (LLM classifier, default since v2.1.283 in interactive sessions); a `PreToolUse` hook or a `tool.check` mod returning `allow` (section 3.3) | Yes, unless a deny or ask rule matches | Fails open; opt-in `onFailure: "block"` | No |
| OpenAI Codex | No | `default_tools_approval_mode` (`auto`, `prompt`, `writes`, `approve`) and per-tool `approval_mode`; annotations; Auto-review LLM | Yes, through a `PermissionRequest` hook. `PreToolUse` `ask` is unsupported and the call continues | "can let the tool run" | Network rules do not cover MCP servers |
| Cursor (Grok Build) | No; `server:tool` globs | `mcpAllowlist` in `permissions.json`; Auto-review LLM ("not a security boundary") | Docs unclear; Cursor staff say `allow` does not override MCP approval [R] | Fails open; opt-in `failClosed: true` | Per-server network modes |
| VS Code + Copilot | No | Saved approvals per tool or server; "Assisted" model reviewer | Not documented | Command hooks: errors deny, timeouts allow | Yes: `sandboxEnabled` for stdio servers (macOS, Linux) |
| Gemini CLI | Yes: `argsPattern` (RE2 regex over the JSON arguments) with `decision = "allow"` | Policy rules; `trust: true` per server; "Always allow" | Docs say a BeforeTool hook can return allow; one project reports it still asks [R] | Continues with a warning | Docker or Podman sandbox can host npx servers |
| Claude Desktop | No | Per tool: Always allow, Needs approval, Always ask, Blocked; Auto-mode check | Documented only for Desktop on third-party inference providers: managed or plugin hooks run in chats; effect on MCP prompts not documented | Fails open unless `onFailure: "block"` | No |
| Windsurf (now Devin Desktop) | No | Allow one tool or a whole server; Smart mode LLM | Not documented | Logged, does not block | Not documented |

Evidence:

- **Claude Code.** "add a deny rule in the form `mcp__<server>__<tool>(param:value)` to a settings file. Parameter rules for MCP tools in settings files require Claude Code v2.1.352 or later." "Write allow rules for MCP tools without a specifier ... If you add one to allow only some of a tool's calls, the rule doesn't match any call." "a matching ask rule still prompts even when the hook returned `"allow"`." [V] ([permissions](https://code.claude.com/docs/en/permissions)) Rules cannot name "a field nested inside an object or array". [V] (same)
- Claude Code value matching for MCP rules: the docs' example is `mcp__github__create_pull_request(repo:acme-private*)`, so a trailing `*` works; mid-value wildcards are not documented. "Claude Code ignores letter case in the parameter's name and value." For an object parameter, "your rule applies without checking the value you wrote." Rules run "in order: deny, then ask, then allow. The first match in that order determines the outcome". [V] ([permissions](https://code.claude.com/docs/en/permissions#match-by-input-parameter))
- Inference: with these pieces a user can approximate "allow within limits" only as a deny list. For example, allow `mcp__db__query` and add ask rules for `sql:delete*`, `sql:drop*` and so on. A write hidden after a comment, inside a `WITH` clause, or in a side-effect function would not match. For Bash, Claude Code refuses this kind of rule: "A rule like `Bash(command:rm *)` would be bypassable by a compound command, so Claude Code ignores it". [V for the quote] ([permissions](https://code.claude.com/docs/en/permissions))
- Claude Code hooks: "`"allow"` skips the permission prompt, except for actions no mode auto-approves and reads from network paths." MCP hook input also carries `mcp_server`. Failures let the action go ahead unless `"onFailure": "block"` is set (v2.1.295; v2.1.328 for `mcp_tool` hooks). [V] ([hooks](https://code.claude.com/docs/en/hooks))
- Claude Code auto mode: "With Claude Code v2.1.283 or later, auto mode is the built-in starting permission mode for interactive terminal and VS Code sessions." Anything not covered by earlier steps "goes to the classifier", and "Auto mode reduces permission prompts but does not guarantee safety." [V] ([permission modes](https://code.claude.com/docs/en/permission-modes))
- Claude Code servers can force a prompt with `_meta["anthropic/requiresUserInteraction"]`, which holds "even in `acceptEdits`, `auto`, and `bypassPermissions`". `readOnlyHint` affects only parallel runs and retries. [V] ([mcp](https://code.claude.com/docs/en/mcp))
- Without managed settings, `managed-mcp.json` or a Team or Enterprise login, "the mod can approve a call that a `PreToolUse` hook blocked". [V] ([permissions](https://code.claude.com/docs/en/permissions))
- **Codex.** `enabled_tools` is a "Tool allow list"; `default_tools_approval_mode` takes "`auto`, `prompt`, `writes`, and `approve`"; "The `writes` mode prompts for tools that aren't marked read-only." [V] ([MCP docs](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)) "Destructive app/MCP tool calls always require approval when the tool advertises a destructive annotation (unless the tool advertises a read annotation, which takes priority)." [V] ([approvals](https://learn.chatgpt.com/docs/agent-approvals-security))
- Codex hooks: a `PermissionRequest` hook's "`allow` lets the request proceed without surfacing the approval prompt", and it matches "MCP tool names such as `mcp__server__tool`". `PreToolUse` `ask` is "parsed but not supported yet", and the call continues. "A `PreToolUse` error, timeout, or malformed response can let the tool run." [V] ([hooks](https://learn.chatgpt.com/docs/hooks))
- Codex managed configuration has `exact`, `prefix` and `regex` rules, but they match how a server is launched (its command arguments or URL), not tool-call arguments. [V] ([managed configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration))
- **Cursor.** `cursor.com/docs` now redirects (308) to `docs.grok.com/build`. [V] `mcpAllowlist` lists "MCP tools that can run without approval", for example `my-server:list_*`. [V] ([permissions](https://docs.grok.com/build/agents-window/reference/permissions)) "Auto-review applies to shell, MCP, and Fetch tool calls." "Auto-review is not a security boundary." [V] ([run modes](https://docs.grok.com/build/agents-window/agent/security/run-modes))
- Cursor hooks: `beforeMCPExecution` gets `tool_input` as a JSON string and returns `allow`, `deny` or `ask`; crashes and timeouts "fail open by default". [V] ([hooks](https://docs.grok.com/build/agents-window/hooks)) Cursor staff wrote that "Returning `allow` from a hook does not override the MCP approval system" (March 2026) and that `ask` "isn't applied to MCP calls, only `"deny"` is" (November 2026). [R] ([forum](https://forum.cursor.com/t/hooks-return-allow-but-mcp-tool-still-requires-manual-approval-gets-skipped/155434), [forum](https://forum.cursor.com/t/beforemcpexecution-hook-does-not-respect-ask-permission/179026))
- **VS Code and Copilot.** Approvals cover "an MCP server or its individual tools"; argument-scoped approvals exist only for terminal commands, URLs and files. The Assisted reviewer's instructions are "model guidance, not guaranteed checks". [V] ([approvals](https://code.visualstudio.com/docs/agents/run/approvals)) "Neither a tool selection nor a server's `readOnlyHint` annotation is a substitute for the applicable approval policy." "On macOS and Linux, per-server sandboxing restricts file system and network access for stdio MCP servers." [V] ([manage MCP servers](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers)) Copilot command `preToolUse` hooks deny on a crash, but "Command hook timeouts are always fail-open". [V] ([hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference)) Copilot CLI's `--allow-tool='MyMCP(create_issue)'` names tools, not arguments. [V] ([CLI docs](https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/allowing-tools))
- **Gemini CLI.** `argsPattern`: "the tool's arguments are converted to a stable JSON string, which is then tested against the provided regular expression." Top-level arguments are delimited by `\x00`. `allow`: "The tool call is executed automatically without user interaction." Rules combine `mcpName` and `toolName`. Policies in a workspace's `.gemini/policies` "will not have any effect". The only `argsPattern` example in the docs is for shell commands. [V] ([policy engine](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md)) `trust` "bypasses all tool call confirmations for this server"; `excludeTools` wins over `includeTools`. [V] ([MCP docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md))
- Inference: a Gemini rule such as `argsPattern = '\x00"sql":"SELECT '` would auto-approve `SELECT ...; DROP TABLE x`. Regex over text is not a SQL check.
- **Claude Desktop.** Connectors offer "Always allow, Needs approval, Always ask, or Blocked for each group of tools or for a single tool". [V] ([connectors](https://claude.com/docs/connectors/getting-started)) In Auto mode, a Needs-approval tool "Runs without asking you, unless an automated check flags the action as risky". [V] ([safety](https://claude.com/docs/cowork/safety)) Team and Enterprise owners can allowlist whole desktop extensions. [V] ([help center](https://support.claude.com/en/articles/12592343-enabling-and-using-the-desktop-extension-allowlist)) For Desktop on third-party inference providers, a hook in managed settings or a plugin "runs in tasks, chats, and local Code sessions", and "A hook that fails or times out lets the tool call go ahead" unless it sets `onFailure: "block"`. [V] ([third-party hooks](https://claude.com/docs/third-party/claude-desktop/hooks))
- **Windsurf.** `docs.windsurf.com` MCP docs now redirect (308) to `docs.devin.ai/desktop`. [V] "By default the agent prompts for approval before calling any MCP tool." Users can "allow the specific tool or every tool on that MCP server". Rule patterns are `mcp__server__tool`, `mcp__server__*` and `mcp__*`; in Smart mode "a fast model judges whether the action is safe to run unattended". [V] ([MCP](https://docs.devin.ai/desktop/cascade/mcp), [permissions](https://docs.devin.ai/desktop/devin-local/permissions), [CLI permissions](https://docs.devin.ai/cli/reference/permissions)) The old Cascade `pre_mcp_tool_use` hook is no longer documented. [V: absent from current docs]

## 5. Prior notes: what holds and what changed

Checked against [runtime-enforcement-landscape.md](runtime-enforcement-landscape.md) (22 December 2026) and [defenseclaw-comparison.md](defenseclaw-comparison.md).

| Prior claim | Status today | Evidence |
|---|---|---|
| Snyk Agent Scan dropped its proxy mode; its `guard` hooks fail open | Confirmed. "proxy" appears 20 times in the v0.4.2 README and 0 times from v0.4.3. The hook script says transport and HTTP failures "fail open: exit 0" | [V] [v0.4.2 README](https://github.com/snyk/agent-scan/blob/v0.4.2/README.md), [hook script](https://github.com/snyk/agent-scan/blob/main/src/agent_scan/hooks/snyk-agent-guard.sh) |
| Invariant Guardrails is dormant; last code change 28 July 2025 | Confirmed. The only later commit (12 Jan 2026) moved docs | [V] [commits](https://github.com/invariantlabs-ai/invariant/commits/main) |
| Docker archived `docker/mcp-gateway`; policy moved to AI Governance | Confirmed | [V] [repo](https://github.com/docker/mcp-gateway), [docs](https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/) |
| Argument-enforcing open-source tools are ToolHive, agentgateway, ContextForge, Pipelock and mcpwall | Confirmed, with one addition: DefenseClaw's opt-in rule packs block destructive SQL and cloud commands from parsed command facts | [V] [rule packs](https://github.com/cisco-ai-defense/defenseclaw/blob/main/docs/GUARDRAIL_RULE_PACKS.md) |
| "No tool ships maintained, per-server semantic policies (realpath containment, AST-checked read-only SQL, URL allowlists that handle redirects)" | Needs narrowing. Third-party enforcement tools still do not ship them. But the servers themselves now do: filesystem (resolved paths, `--read-only-dir`), fetch (`--allowed-hosts`, every redirect hop), Chrome DevTools (URL patterns at the network layer), DBHub (`libpg-query` plus read-only transaction), Postgres MCP Pro (pglast) | [V] section 2 |
| ToolHive v0.81.0 (17 Dec), ContextForge v1.1.3, Archestra platform-v1.5.7, Snyk v0.7.4 | Superseded: v0.82.0 (23 Dec), v1.1.4 (22 Dec), platform-v1.5.9 (24 Dec), v0.7.5 (22 Dec) | [V] GitHub releases API |
| EQTY mcp-guardian "dormant since Aug 2025" | Minor correction: last commit on the default branch is 10 April 2025 (v0.6.0 released 8 April 2025) | [V] [commits](https://github.com/eqtylab/mcp-guardian/commits) |
| GHSA-wvx6-97c6-mr3g, 5 Dec 2026, fixed in 2.4.2 | Confirmed. It is one of 13 filesystem advisories since 25 October 2026 | [V] [advisory](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wvx6-97c6-mr3g) |
| CVE-2026-85620, Postgres MCP Pro ≤ 0.3.0, published 4 Sep 2026 | Confirmed | [V] [OSV](https://osv.dev/vulnerability/CVE-2026-85620) |
| Spec 2026-07-28: Roots deprecated (SEP-2577), server requests become `input_required` results, `iss` validation, DCR deprecated, `Mcp-Method`/`Mcp-Name` headers | Confirmed. Also relevant: SEP-2243 lets tool parameters be copied into HTTP headers with `x-mcp-header`, which makes argument checks easier for HTTP gateways. The spec has no argument-level permission feature | [V] [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) |
| DefenseClaw: "Dedicated PostgreSQL AST check unverified" | Partly answered. The opt-in `database-destruction-protection` pack blocks `DELETE` without `WHERE`, `TRUNCATE`, `DROP DATABASE` and `DROP SCHEMA` for `psql`, `mysql`, `mariadb`, `sqlcmd` and `snowsql`. "Direct database tools without an authenticated command schema remain detection-only or out of scope." It is a deny list for destruction, not a read-only allow rule | [V] [pack README](https://github.com/cisco-ai-defense/defenseclaw/blob/main/policies/guardrail-use-cases/database-destruction-protection/README.md) |
| DefenseClaw: strict and default policies behave differently when the gateway is down | Confirmed: default and permissive policies run with a warning, strict blocks; a killed or timed-out pre-tool hook is "non-blocking in Claude Code and Codex" | [V] [capability matrix](https://cisco-ai-defense.github.io/defenseclaw/docs/connectors/capability-matrix/) |
| Claude Code "skips any `mcp__` rule that has parentheses" in settings files, so MCP parameter denies work only through `--disallowedTools` | Changed. "Parameter rules for MCP tools in settings files require Claude Code v2.1.352 or later." Deny and ask rules now work in settings; an allow rule with a specifier still "doesn't match any call" | [V] [permissions](https://code.claude.com/docs/en/permissions#match-by-input-parameter) |
| "No client offers deterministic argument rules for MCP tools" | Needs correcting. Gemini CLI's `argsPattern` can `allow` an MCP call by a regex over its JSON arguments, and Claude Code settings now take deny and ask parameter rules. Still true: no client checks meaning (parsed SQL, real paths, URL origins) | [V] section 4 |
| Claude Code auto mode is the default since v2.1.283 | Confirmed, for "interactive terminal and VS Code sessions"; it "does not guarantee safety" | [V] [permission modes](https://code.claude.com/docs/en/permission-modes) |
| A mod "can approve a call that a `PreToolUse` hook blocked" | Confirmed, but only where the built-in guard does not load. Where it loads (managed settings, `managed-mcp.json`, or a Team or Enterprise login), deny rules, ask rules and hook blocks still hold against a user's mod. New: a mod's `tool.check` can return `allow` from the call's arguments, so it is also a supported approver | [V] [mods admin](https://code.claude.com/docs/en/plugins/mods/admin#know-what-happens-by-default), [mods events](https://code.claude.com/docs/en/plugins/mods/events#approve-or-refuse-a-tool-call-before-the-user-is-asked) |
| Codex: a `PreToolUse` `ask` fails the hook and the call continues; no fail-closed option | Confirmed: `ask` is "parsed but not supported yet", and an error or timeout "can let the tool run". New: a `PermissionRequest` hook's `allow` skips the approval prompt and matches `mcp__server__tool` names | [V] [hooks](https://learn.chatgpt.com/docs/hooks) |
| Cursor: `mcpAllowlist` of `server:tool` globs; Auto-review "not a security boundary"; hooks fail open unless `failClosed` | Confirmed. Cursor staff add that a hook's `allow` "does not override the MCP approval system" and that `ask` "isn't applied to MCP calls" | [V] [permissions](https://docs.grok.com/build/agents-window/reference/permissions), [hooks](https://docs.grok.com/build/agents-window/hooks); [R] [forum](https://forum.cursor.com/t/hooks-return-allow-but-mcp-tool-still-requires-manual-approval-gets-skipped/155434), [forum](https://forum.cursor.com/t/beforemcpexecution-hook-does-not-respect-ask-permission/179026) |
| Copilot command hooks deny on a crash, but timeouts always fail open | Confirmed | [V] [hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference) |
| "VS Code is the only client that sandboxes MCP server processes natively" | Mostly holds. VS Code is the only one with a per-server sandbox. Gemini CLI's docs also cover running `npx`-based MCP servers inside its whole-session Docker or Podman sandbox | [V] [VS Code](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers), [Gemini sandbox](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/sandbox.md) |

## 6. What this means for the build decision

Inference throughout this section, based on the evidence above.

### What already works without a new tool

For a read-only or narrowly scoped setup, two existing pieces combine into "allow within limits":

1. Turn on the server's own hard limit.
2. Allow that tool by name in Claude Code.

Examples:

| Goal | Server setting | Claude Code setting |
|---|---|---|
| Read files in the project without prompts | filesystem `--read-only-dir <project>` (or `--read-only`) | allow `mcp__filesystem__read_text_file` and the other read tools |
| Fetch docs from named hosts without prompts | fetch `--allowed-hosts docs.python.org` | allow `mcp__fetch__fetch` |
| Run read-only SQL without prompts | Supabase `read_only=true`, or DBHub `readonly = true` with a read-only database role | allow `mcp__supabase__execute_sql` or `mcp__dbhub__execute_sql` |
| Browse only local dev servers | Chrome DevTools `--allowedUrlPattern 'http://localhost:*/*'` | allow `mcp__chrome-devtools__navigate_page` and `mcp__chrome-devtools__new_page` |
| Read only this repository | GitHub `--read-only` plus a fine-grained PAT for one repo. Public repositories stay readable | allow `mcp__github__*` (only read tools are registered) |

The catch: calls outside the limit fail with an error. They are not turned into a prompt. And the setup takes two config files, with flags that are, in several cases, only weeks old.

### Where it breaks

1. **One tool, two kinds of call.** A writable SQL tool, Playwright's `browser_navigate` and the official Slack post tool each mix calls you would auto-approve with calls you would want to see. Server flags work per server, and Claude Code allow rules work per tool. Neither can say "auto-run this call, ask about that one".
2. **Tools with no limit at all.** Playwright's `browser_evaluate` and `browser_run_code_unsafe`, Chrome DevTools' `evaluate_script` and Desktop Commander's `start_process` can only be denied, asked or allowed as a whole.
3. **Soft or broken limits.** Playwright's origin list is not a boundary. Desktop Commander's limits are guardrails. DBHub, mcp-atlassian, the filesystem server and the fetch server all shipped limit bypasses in 2026.
4. **Lagging copies.** Docker Hub's `mcp/fetch` and `mcp/filesystem` images predate the new flags, and the deprecated Postgres and Slack packages still get six-figure weekly downloads.

### The remaining gap, stated narrowly

A per-call decision inside the client's approval flow that:

- understands what the argument means: parsed SQL with a function allowlist, URL origin after normalization, resolved path inside the project, repository equal to the current one;
- returns all three outcomes: allow silently inside the limits, ask outside them, deny the clearly dangerous;
- ships ready-made, tested rules for the top servers (Playwright, Chrome DevTools, DBHub, Postgres MCP Pro, Supabase, GitHub, filesystem, Desktop Commander);
- fails safe (anything it cannot parse goes back to Claude Code's normal prompt) and checks that it is installed and firing.

The building blocks exist. Claude Code `PreToolUse` hooks and `tool.check` mods can return `allow`, `ask` or `deny` with full MCP arguments; Codex has `PermissionRequest`; Gemini has regex policies. Generic rule engines on top of them exist too: jev-auto-mode (globs, URL host, regex), tool-gate-hook (regex, resolved paths) and Tenuo (typed constraints, one GitHub pack). What does not exist, as far as this survey found, is the meaning-aware rule set: SQL parsed with a real parser, paths resolved and normalized, URL origins with port and scheme, and per-server knowledge of which argument carries which risk. Preloop has the SQL parser but sits in a platform, and its "allow" forwards calls rather than skipping Claude Code's prompt.

If this is built, it is cheaper to add to the open pieces than to start from zero. Two options:

- Contribute matchers and server packs to jev-auto-mode (MIT, already installable with one command and already a `tool.check` mod).
- Build a small separate `tool.check` mod or `PreToolUse` hook that only ever returns `allow` for calls it can prove are inside the limits, and otherwise returns nothing. Claude Code's own deny and ask rules stay the backstop.

Limits any such tool would inherit:

- A hook checks text before the server runs it, so the path race (TOCTOU) remains; server-side resolution or an OS sandbox is still needed for hard guarantees.
- A read-only SQL check should sit on top of a read-only database role, not replace it.
- An approver that only ever says `allow` should fail safe: if it crashes or times out, the call falls back to Claude Code's normal decision, which is usually a prompt. For mods this is documented: the call "gets the decision it would get without the mod" [V] ([mods events](https://code.claude.com/docs/en/plugins/mods/events#approve-or-refuse-a-tool-call-before-the-user-is-asked)). For hooks, a timed-out `PreToolUse` hook "doesn't block the tool call" and "The call continues through the normal permission flow"; other failures are a "Non-blocking error" where "The action proceeds" [V] ([hooks](https://code.claude.com/docs/en/hooks)). The deny side is different: hooks fail open unless `onFailure: "block"` is set, and a mod's check needs a `.catch` handler that denies.
- The risk moves to false allows. A parser that reads SQL or a path differently from the server would wave through a call the server then runs. Each pack needs tests against the server's own parser and path handling.
- Mods are not sandboxed and run as the user. Without the built-in guard (no managed settings, no Team or Enterprise login), a user's mod can override more of the user's own rules.
