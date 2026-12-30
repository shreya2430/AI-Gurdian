# Do developers need "approve MCP tool calls within limits"?

Date: 2026-12-26. This note builds on [incidents-and-demand.md](incidents-and-demand.md) and does not repeat it.

**The idea being tested.** A small tool for Claude Code (later other coding agents). The developer sets limits per MCP server. Calls inside the limits run without a prompt. Calls outside them are blocked or asked about. Examples: a database tool runs read-only queries on its own; a browser tool visits localhost on its own; a file tool reads inside the project. Today most clients offer only "ask every time" or "always allow" for each tool.

**Marks.**
- [V] means I read the claim at its original source: the issue, comment, doc or advisory. It confirms that the source says it. It does not confirm that an event happened the way the author tells it.
- [R] means the claim comes from a secondary source, such as a commenter's reading of someone else's report or a blog quoting someone, and I did not trace it to the origin.
- In tables, "r" is GitHub reactions and "c" is comments, counted on 2026-12-26.

---

## 1. Bottom line

1. **The problem is real but narrow.** It sits mostly in two kinds of server: database/SQL and browser automation. Those are the tools where one tool name covers both harmless and harmful calls (`execute_sql`, `browser_navigate`, `browser_click`). See sections 4 and 5.
2. **People rarely ask for "argument rules" by that name.** Explicit requests get 0 to 3 reactions and are closed: Claude Code [#29454](https://github.com/anthropics/claude-code/issues/29454) (r3), [#48282](https://github.com/anthropics/claude-code/issues/48282) (r0), [#18016](https://github.com/anthropics/claude-code/issues/18016) (r0) [V]. The loud requests are to stop asking about a trusted server ([Codex #13476](https://github.com/openai/codex/issues/13476), r39 c30) and to add a read-only mode ([supabase/mcp #236](https://github.com/supabase/mcp/issues/236), [github-mcp-server #3229](https://github.com/github/github-mcp-server/issues/3229)) [V]. Both are the same need from two sides: let reads flow, stop writes.
3. **With only two choices, many people pick "always allow", even for tools that write.** 1,294 public `.claude/settings.local.json` files mention `mcp__playwright__browser_navigate` and 429 mention `mcp__supabase__execute_sql`. Spot checks found these in the allow list 15 of 15 and 13 of 15 times. For GitHub, where reads and writes are separate tools, the read tools show up far more often (171 files for `get_file_contents`, 25 for `merge_pull_request`) [V]. Blanket allow looks like a problem of mixed read/write tools.
4. **The limits that exist today live in the servers, and they keep failing.** Read-only modes were bypassed or silently ignored in the reference Postgres server, AWS's Postgres server (CVE-2026-87911), Supabase, GitHub, Google's MCP Toolbox and DBHub (section 5.1) [V].
5. **People who feel it most write their own hook.** Examples: GitHub review `method` checks ([#2525](https://github.com/github/github-mcp-server/issues/2525)), localhost-only navigation ([#29454](https://github.com/anthropics/claude-code/issues/29454)), a gateway with 300 tools ([#48282](https://github.com/anthropics/claude-code/issues/48282)), a guard against send/sign/submit ([HN](https://news.ycombinator.com/item?id=49844794)) [V]. Their hooks break in places: "ask" answers are ignored for MCP calls in some modes (section 6).
6. **Vendors are moving toward this.** Claude Code v2.1.352 (2026-12-17) added deny and ask rules on one MCP parameter. Allow rules still cannot be limited by argument. Supabase added a server-side "ask before destructive SQL" check. Gemini CLI has argument regex rules. Codex has a "writes" mode that trusts the server's own read-only labels (section 3) [V].
7. **The best case against:** Anthropic says users approve 97% of prompts and has made auto mode the default. Read-only database users and replicas work well for many people. Most real damage went through the shell, not MCP (section 11) [V].

---

## 2. Method and limits

- **GitHub issues.** Searched with `gh` across anthropics/claude-code, anthropics/claude-ai-mcp, openai/codex, microsoft/vscode, google-gemini/gemini-cli, the modelcontextprotocol org, and popular servers (Playwright, Chrome DevTools, GitHub, Supabase, crystaldba/postgres-mcp, Neon, MongoDB, Google MCP Toolbox, DBHub, Desktop Commander, Slack, Notion, Atlassian). Counts were refreshed on 2026-12-26.
- **Hacker News.** Algolia API, comments and stories.
- **Cursor forum.** Discourse JSON API. Many search hits were product self-promotion; I left those out.
- **Docs and advisories.** Claude Code permissions docs and changelog, Codex MCP docs, Gemini CLI policy engine docs, VS Code approvals docs, the MCP spec, server READMEs, Datadog Security Labs, AWS security bulletin, PromptArmor.
- **Public settings files.** GitHub code search counts (section 9).
- **Excluded as vendor voices** (they sell a fix): HN comments by dispencer (QueryBear), Ternlux, Airlock, Contextflo, AgentPort, FlowLink, Kastra, Rampart; GitHub comments by policylayer-dan and Ram9199 on [#2525](https://github.com/github/github-mcp-server/issues/2525). I kept one Supabase engineer's comment because it states the vendor's position.
- **Not covered.** Reddit (blocked from this machine and skipped as instructed). Discord and X. Private enterprise feedback.
- **Biases.** Issue trackers over-represent heavy users and bug reports. The Claude Code tracker is the largest, so Claude Code is over-represented. Reactions undercount silent users. Several security reports (DBHub, Desktop Commander) look like automated audits rather than users in pain; I note that where it applies.

---

## 3. What changed since the earlier notes

| Change | Date | What it does | What it leaves open | Source |
|---|---|---|---|---|
| Claude Code: deny and ask rules on one MCP parameter in settings, e.g. `mcp__github__create_pull_request(repo:acme*)` | v2.1.352, released 2026-12-17 | Blocks or forces a prompt when one argument matches a pattern | Allow rules with parentheses are skipped: "An allow rule for one parameter value wouldn't establish that the call is safe overall." One parameter per rule. No nested fields. Pattern match on text, not SQL or URL parsing | [docs](https://code.claude.com/docs/en/permissions), [changelog](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md) [V] |
| Claude Code: allow globs after a fixed server prefix, e.g. `mcp__github__get_*` | in current docs | Auto-approve a family of read tools by name | Still by tool name only | [docs](https://code.claude.com/docs/en/permissions) [V] |
| Supabase MCP: server asks before destructive SQL (`confirmation.enabledTools`) | merged 2026-09-17 | Server prompts via elicitation before DROP, DELETE, TRUNCATE, UPDATE without WHERE | Opt-in. Needs client support. Regex check. Its own decision record says the docs warn "the check can miss destructive operations". MERGE and CTE bypasses ([#532](https://github.com/supabase/mcp/issues/532), [#563](https://github.com/supabase/mcp/issues/563)). Breaks in Cowork and mobile ([CC #105044](https://github.com/anthropics/claude-code/issues/105044)) | [PR #408](https://github.com/supabase/mcp/pull/408), [decision record](https://github.com/supabase/mcp/blob/main/docs/decisions/0002-destructive-sql-check-asks-and-fails-closed.md) [V] |
| Chrome DevTools MCP: `--allowed-url-pattern`, `--blocked-url-pattern` | request closed 2026-06-16 | Restricts the browser's network access by URL pattern | Redirect leak reported and closed as not planned ([#2567](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/2567)) | [config docs](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/docs/configuration.md), [#239](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/239) [V] |
| Codex: `default_tools_approval_mode = "writes"` | in current docs | "The writes mode prompts for tools that aren't marked read-only." | Depends on the server's own `readOnlyHint`. The MCP spec says clients MUST treat annotations as untrusted unless the server is trusted. [#68412](https://github.com/openai/codex/issues/68412): untrusted `readOnlyHint` skips approval | [Codex MCP docs](https://learn.chatgpt.com/docs/extend/mcp), [spec](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) [V] |
| Gemini CLI: policy rules with `mcpName`, `toolAnnotations` and `argsPattern` (regex over the call's JSON) | in current docs | Argument-scoped allow and deny already exist | "Always allow" narrowed by parameter never matches ([#31005](https://github.com/google-gemini/gemini-cli/issues/31005), [#31020](https://github.com/google-gemini/gemini-cli/issues/31020), Dec 22-23, 2026) | [policy docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md) [V] |
| Claude Code auto mode becomes the default | Aug 14, 2026 (Pro, Max, Team); Oct 22 update extends to most Claude apps | A classifier reviews each action instead of asking | Classifier denies allow-listed and read-only MCP calls ([#88575](https://github.com/anthropics/claude-code/issues/88575), [#89951](https://github.com/anthropics/claude-code/issues/89951), [#85411](https://github.com/anthropics/claude-code/issues/85411), [#115744](https://github.com/anthropics/claude-code/issues/115744)) | [Anthropic article](https://claude.com/resources/articles/auto-mode-default-in-claude-code) [V] |

**Correction to an earlier note.** [runtime-enforcement-landscape.md](runtime-enforcement-landscape.md) says Claude Code skips all MCP rules with parentheses. Since v2.1.352 that is true only for allow rules and for server-wide or wildcard tool rules [V]. I did not edit that file.

---

## 4. Ranking by pain

Pain here means how often people complain times how bad the outcome is. Database and browser are close; they hurt in different ways. Database pain is fear and damage. Browser pain is prompt fatigue. The "typical ask" column paraphrases what people request; it is not a direct quote.

| Rank | Category | Evidence: amount / strength | Typical ask | Typical workaround |
|---|---|---|---|---|
| 1 | **Database / SQL** (Supabase, Postgres, Neon, MySQL, MongoDB) | High / strong. 30+ issues across 8 repos (most with few reactions). Three published read-only bypasses. The worst stories. 429 public allow entries for `execute_sql`, 361 for `apply_migration` | "Run SELECT and list tables on its own. Ask before INSERT, UPDATE, DDL and migrations. Only this project or the dev database" | Read-only DB user or replica. Server `read_only` and `project_ref`. Keep `execute_sql` on ask. Own hooks |
| 2 | **Browser automation** (Playwright, Chrome DevTools, Claude in Chrome, Claude's built-in browser) | High / medium. The biggest friction threads ([Codex #13476](https://github.com/openai/codex/issues/13476) r39 c30, [CC #93201](https://github.com/anthropics/claude-code/issues/93201) r58, [CC #91495](https://github.com/anthropics/claude-code/issues/91495) r36, [CDT #239](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/239) r23, Cursor [79051](https://forum.cursor.com/t/79051) 2,405 views). 1,294 public allow entries for `browser_navigate`. Few but real harms | "Auto-approve on localhost and staging. Ask elsewhere. Never click Delete, Submit, Pay or Sign without asking" | List every tool as approved (Codex). `--allowed-origins` (not a security boundary). Isolated profiles. Hooks. Always allow |
| 3 | **GitHub / git hosting** | Medium / medium. Consolidated tools hide the operation in an argument ([#2525](https://github.com/github/github-mcp-server/issues/2525)). Read-only flag failures ([#2156](https://github.com/github/github-mcp-server/issues/2156), [#3747](https://github.com/github/github-mcp-server/issues/3747)). Repo limits ([#1685](https://github.com/github/github-mcp-server/issues/1685)). An Anthropic employee's request ([CC #18016](https://github.com/anthropics/claude-code/issues/18016)). Real unwanted merges went through the `gh` CLI | "Reads everywhere without asking. Ask before merge, push, close, comment. Only these repos" | `--read-only`, toolsets, fine-grained tokens, two server instances, hooks |
| 4 | **SaaS messaging and docs** (Gmail, Microsoft 365, Slack, Notion, Atlassian, Linear) | Low volume / high stakes. Contract-signing near miss ([HN](https://news.ycombinator.com/item?id=49798257)). Admin holding back Exchange write tools ([HN](https://news.ycombinator.com/item?id=50538263)). Slack and Atlassian scope bugs | "Drafts are fine, sending asks. Only these channels, spaces or recipients" | Don't connect write tools. Read-only modes. Channel allow-list settings (buggy) |
| 5 | **Shell / command via MCP** (Desktop Commander and similar) | Medium as security reports / low as user demand. Many blocklist bypasses. The big shell disasters used the built-in Bash tool, not MCP | "Block rm, DDL, curl with secrets" | Built-in Bash rules, sandbox, containers |
| 6 | **Filesystem** | Low. A few server requests. Complaints about agents leaving the project are about built-in file tools | "Read in the project, write only here" | Allowed directories, read-only mounts, git |
| 7 | **HTTP / fetch** | Low demand / real risk. Host allow-list and SSRF requests. Exfiltration through an allowed host | "Only these hosts. No internal addresses" | Client domain rules (`WebFetch(domain:...)`), network sandbox |
| 8 | **Other** (MCP gateways, notes apps, observability) | Low. One gateway hides 300 tools behind one tool name | Rules on the inner tool name | Hooks |

---

## 5. Evidence by category

### 5.1 Database / SQL

**Issues**

| Link | Title (short) | State | r | c | Opened | What it shows | Mark |
|---|---|---|---|---|---|---|---|
| [supabase/mcp #236](https://github.com/supabase/mcp/issues/236) | Read-only option for Claude Code, "all-or-nothing" | closed, completed 2026-07-14 | 7 | 6 | 2026-03-14 | "I either give Claude full read + write access, or deny it access entirely." | [V] |
| [supabase/mcp #239](https://github.com/supabase/mcp/issues/239) | Request minimum OAuth scopes for active tools | open | 9 | 3 | 2026-03-17 | Full account access is too much | [V] |
| [supabase/mcp #22](https://github.com/supabase/mcp/issues/22) | Local-only mode with no access token | open | 14 | 4 | 2025-04-04 | Keep the agent off the hosted account | [V] |
| [supabase/mcp #718](https://github.com/supabase/mcp/issues/718) | `--read-only` and `--project-ref` silently ignored with `--http` | closed 2026-12-23 | 0 | 4 | 2026-12-12 | Server read-only can fail silently | [V] |
| [supabase/mcp #532](https://github.com/supabase/mcp/issues/532) | `MERGE ... THEN DELETE` skips the destructive-SQL prompt | open | 0 | 6 | 2026-11-06 | The server's "ask on writes" is a regex and misses cases | [V] |
| [supabase/mcp #563](https://github.com/supabase/mcp/issues/563) | DELETE or UPDATE inside a CTE skips the prompt | closed, not planned | 0 | 0 | 2026-11-15 | Same | [V] |
| [supabase/mcp #537](https://github.com/supabase/mcp/issues/537) | Let `execute_sql` run as a chosen database role | open | 0 | 1 | 2026-11-09 | Wants limits enforced by the database | [V] |
| [supabase/mcp #361](https://github.com/supabase/mcp/issues/361) | Plugin doesn't support read-only | open | 0 | 3 | 2026-08-13 | Packaged installs lose the flag | [V] |
| [crystaldba/postgres-mcp #164](https://github.com/crystaldba/postgres-mcp/issues/164) | Default UNRESTRICTED mode allows arbitrary SQL | open | 2 | 2 | 2026-04-02 | Safe mode is opt-in | [V] |
| [crystaldba/postgres-mcp #178](https://github.com/crystaldba/postgres-mcp/issues/178) | Restricted (read-only) mode bypass: server file read | closed 2026-11-25 | 0 | 1 | 2026-06-06 | Parser-based read-only bypassed | [V] |
| [googleapis/mcp-toolbox #3987](https://github.com/googleapis/mcp-toolbox/issues/3987) | Oracle `readOnly: true` does not prevent writes | closed 2026-12-22 | 0 | 4 | 2026-09-09 | UPDATE and DELETE ran and committed | [V] |
| [googleapis/mcp-toolbox #4297](https://github.com/googleapis/mcp-toolbox/issues/4297) | CockroachDB read-only guard misses writable CTEs | closed | 0 | 5 | 2026-10-21 | Same pattern | [V] |
| [googleapis/mcp-toolbox #4214](https://github.com/googleapis/mcp-toolbox/issues/4214) | Generic MySQL source has no read-only support | open | 0 | 0 | 2026-10-04 | Gap | [V] |
| [bytebase/dbhub #283](https://github.com/bytebase/dbhub/issues/283), [#320](https://github.com/bytebase/dbhub/issues/320), [#504](https://github.com/bytebase/dbhub/issues/504), [#587](https://github.com/bytebase/dbhub/issues/587) | Read-only mode bypasses (escaped quotes, functions that run SQL text) | all closed | 0 | 0-5 | 2026-03 to 2026-12 | SQL classifiers are fragile. Several read like automated audits, not users in pain | [V] |
| [neon #93](https://github.com/neondatabase/mcp-server-neon/issues/93), [#71](https://github.com/neondatabase/mcp-server-neon/issues/71), [#276](https://github.com/neondatabase/mcp-server-neon/issues/276) | "Read-only neon mcp?", read-only config, `--access-mode` flag | closed, completed | 3 / 0 / 0 | 1 / 6 / 0 | 2025-07 / 2025-06 / 2026-05 | Same ask, another vendor | [V] |
| [mongodb-mcp-server #1779](https://github.com/mongodb-js/mongodb-mcp-server/issues/1779) | readOnly mode still adds a permanent IP access-list entry | closed | 0 | 3 | 2026-12-16 | "Read-only" tools with side effects | [V] |
| [claude-code #81569](https://github.com/anthropics/claude-code/issues/81569) | PreToolUse hook "ask" not enforced; Supabase UPDATE ran | closed, not planned | 0 | 3 | 2026-07-27 | A user-built gate leaked | [V] |
| [claude-code #89951](https://github.com/anthropics/claude-code/issues/89951) | Auto mode denies read-only Supabase MCP on a server named "production" | closed, not planned | 2 | 2 | 2026-08-26 | The classifier blocks the safe calls | [V] |
| [claude-code #105044](https://github.com/anthropics/claude-code/issues/105044) | Supabase confirmation breaks in Cowork and mobile | closed | 0 | 3 | 2026-10-25 | A plain UPDATE stalls, while "SELECT and INSERT ... ON CONFLICT DO UPDATE through the same connector run without any prompt" | [V] |
| [claude-code #60613](https://github.com/anthropics/claude-code/issues/60613) | Auto mode blocks all `mongosh` once a "prod" database is mentioned | closed, not planned | 0 | 4 | 2026-05-19 | Same over-blocking, via shell | [V] |
| [codex #20337](https://github.com/openai/codex/issues/20337) | MCP Toolbox read-only SQL blocked after explicit approval | open | 2 | 2 | 2026-04-30 | Safety check and server labels disagree | [V] |

**Advisories and vendor moves**

- Datadog Security Labs, 2025-08-21: the reference Postgres MCP server wrapped queries in a read-only transaction, but `COMMIT; DROP SCHEMA public CASCADE;` ended it and ran the drop. The server was deprecated on July 10, 2025, yet still had about 20,000 weekly npm downloads and 1,000 weekly Docker pulls at the time ([post](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/)) [V].
- AWS bulletin 2026-104-AWS, 2026-09-09: CVE-2026-87911, a read-only bypass in `awslabs.postgres-mcp-server` through `COPY ... TO PROGRAM` in the default read-only mode, fixed in 1.1.7 ([bulletin](https://aws.amazon.com/security/security-bulletins/2026-104-aws/)) [V].
- Supabase added "ask before destructive SQL" to its server ([PR #408](https://github.com/supabase/mcp/pull/408), merged 2026-09-17). Its decision record (2026-12-02) says the check "only decides whether to ask" and that the docs warn it "can miss destructive operations" ([record](https://github.com/supabase/mcp/blob/main/docs/decisions/0002-destructive-sql-check-asks-and-fails-closed.md)) [V]. This is the vendor building "approve within limits" for SQL, in the server.
- A Supabase engineer on HN (2025-07-08): "Encourage folks to use read-only by default in our docs" ([comment](https://news.ycombinator.com/item?id=44503146)) [V].

**Voices**

- "Claude is very happy to wipe remote dbs, particularly if you're using something like supabase's mcp server" ([prodigycorp, 2026-01-20](https://news.ycombinator.com/item?id=46691744)) [V].
- "supabase mcp does allow 'read only', but then asks write access permissions" (author of an open-source guard, [alramalho, 2026-02-27](https://news.ycombinator.com/item?id=47179888)) [V].
- "access to a development database without giving him access to my production databases, not even read-only" ([rblaubaer, 2026-12-25](https://news.ycombinator.com/item?id=51053475)) [V].
- "agents are good at circumventing stuff ('oh, I cannot DROP table, let me just remove all rows', etc)" ([oulipo2, 2026-06-12](https://news.ycombinator.com/item?id=48501865)) [V].
- Cursor users can't see the SQL before approving `execute_sql`; Cursor staff called it a "known regression" and advised keeping execute_sql off Always Run ([165815](https://forum.cursor.com/t/165815), [166109](https://forum.cursor.com/t/166109)) [V].
- A Cursor user wants auto-review for everything except `postgres-mcp`'s `execute_sql`. Staff confirmed a hook's "ask" is not applied to MCP calls, only "deny" ([179026](https://forum.cursor.com/t/179026), 2026-11-22) [V].

### 5.2 Browser automation

| Link | Title (short) | State | r | c | Opened | What it shows | Mark |
|---|---|---|---|---|---|---|---|
| [openai/codex #13476](https://github.com/openai/codex/issues/13476) | Excessive approval prompts for Playwright MCP | open | 39 | 30 | 2026-03-04 | Team-plan user: "I need a way to trust a specific local MCP server (Playwright) without disabling safety globally." Others: "I can't even see the args"; listing every tool is no fix: "adding a config with 500 approval entries is not 'fixed'" | [V] |
| [openai/codex #15753](https://github.com/openai/codex/issues/15753) | Playwright MCP prompts even with full access and `approval_policy=never` | open | 2 | 2 | 2026-03-25 | Prompts hit "normal local automation workflows, including navigation to localhost / loopback URLs" | [V] |
| [openai/codex #15437](https://github.com/openai/codex/issues/15437) | Playwright and Linear write tools can't be auto-approved in Codex desktop | closed | 0 | 4 | 2026-03-22 | No middle setting | [V] |
| [claude-code #93201](https://github.com/anthropics/claude-code/issues/93201) | Built-in browser refuses site permissions for internal hostnames | open | 58 | 28 | 2026-09-09 | Reads don't prompt; every click and keypress does. Users want per-site trust for their own hosts | [V] |
| [claude-code #91495](https://github.com/anthropics/claude-code/issues/91495) | "Allow all websites" ignored by the built-in browser | closed, completed 2026-11-06 | 36 | 40 | 2026-09-02 | Same, site level | [V] |
| [claude-code #50842](https://github.com/anthropics/claude-code/issues/50842) | Claude in Chrome silently denies non-approved domains | closed, not planned | 8 | 16 | 2026-04-19 | No approval path for a new domain | [V] |
| [claude-code #85330](https://github.com/anthropics/claude-code/issues/85330) | Auto mode keeps blocking browser navigation | closed, not planned | 2 | 2 | 2026-08-09 | Classifier over-blocks | [V] |
| [claude-code #114233](https://github.com/anthropics/claude-code/issues/114233) | Claude in Chrome blocks all of amazon.com | open | 423 | 280 | 2026-12-05 | Context only: a vendor safety block, not a user-set limit. Shows how much a coarse site rule hurts | [V] |
| [chrome-devtools-mcp #239](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/239) | Allowed and blocked origins options | closed, completed 2026-06-16 | 23 | 11 | 2025-10-01 | Corporate adoption: "we can restrict access except to localhost" | [V] |
| [chrome-devtools-mcp #825](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/825) | Persist remote-debugging approval | closed, not planned 2026-12-09 | 35 | 24 | 2026-01-24 | Repeated-approval friction | [V] |
| [chrome-devtools-mcp #2567](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/2567) | Lighthouse fetches cross `--allowed-url-pattern` after redirects | closed, not planned | 0 | 8 | 2026-08-12 | URL limits leak | [V] |
| [chrome-devtools-mcp #2726](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/2726) | `--no-javascript-evaluation` bypassed by clicking `javascript:` links | closed, not planned | 0 | 2 | 2026-09-11 | Same | [V] |
| [playwright-mcp #1210](https://github.com/microsoft/playwright-mcp/issues/1210) | Restore `--allowed-origins` and `--blocked-origins` (removed in v0.0.47) | closed, completed | 1 | 1 | 2025-11-19 | Enterprise use: "only against internal development/staging domains", "Blocking access to production domains" | [V] |
| [playwright-mcp #1783](https://github.com/microsoft/playwright-mcp/issues/1783) | Agents navigate to guessed domains | closed, not planned | 0 | 4 | 2026-10-01 | For fictional companies, `browser_navigate` was called in 96% and 100% of trials; one guessed domain was a real site | [V] |
| [playwright-mcp #1626](https://github.com/microsoft/playwright-mcp/issues/1626) | SSRF via unrestricted navigation | closed | 0 | 1 | 2026-05-22 | Security angle | [V] |

**Docs.** Playwright MCP's `--allowed-origins` flag: "Default is to allow all. Important: *does not* serve as a security boundary and *does not* affect redirects" ([README](https://github.com/microsoft/playwright-mcp#configuration)) [V].

**Cursor forum.**
- "MCP tools allowlist to autorun" (2025-04-14, 2,405 views, 25 likes): "I'm not ready for full on YOLO mode ... It would be nice if it were even more granular where you indicate exactly which tool/command from the MCP is safe to autorun" ([79051](https://forum.cursor.com/t/79051)) [V].
- "YOLO mode doesn't auto-run MCP tools" (2025-02-12, 2,978 views, 25 likes) ([50366](https://forum.cursor.com/t/50366)) [V].
- "Missing Tool Name in Agent Approval Dialog (Playwright MCP & Browser Automation)" (214 views) ([150322](https://forum.cursor.com/t/150322)) [V].

**Workarounds people describe.** One user modified Chrome DevTools MCP to launch the browser with strict network rules ([moss_dog](https://news.ycombinator.com/item?id=46378803)) [V]. Another: "a simple hook can govern `browser_navigate`", linking to a policy tool ([ramoz](https://news.ycombinator.com/item?id=46378148)) [V]. Codex users paste long per-tool approval lists ([#13476](https://github.com/openai/codex/issues/13476)) [V].

**Why "localhost only" is not enough.** In [CC #65563](https://github.com/anthropics/claude-code/issues/65563) the agent used browser automation on `localhost:3000`, but that local app was connected to the production Supabase database. It clicked Delete and confirmed, and the record was lost (section 8) [V]. The real risk in browser tools is the action (click Delete, Submit, Sign), not just the URL.

### 5.3 GitHub / git hosting

| Link | Title (short) | State | r | c | Opened | What it shows | Mark |
|---|---|---|---|---|---|---|---|
| [github-mcp-server #2525](https://github.com/github/github-mcp-server/issues/2525) | `pull_request_review_write` merges create, submit and delete into one tool | open | 2 | 6 | 2026-05-22 | Tool-name permissions become "all-or-nothing". Maintainer: consolidated tools require "over-privileged tokens or accepting 403s"; token budget came first. A contributor: "I just create pretooluse hook to block unwanted parameters." Another: "`create` with `event` set submits the review in the same call" | [V] |
| [github-mcp-server #3229](https://github.com/github/github-mcp-server/issues/3229) | Per-toolset read-only instead of global | open | 0 | 5 | 2026-09-06 | "Reads everywhere (repos, issues, pull requests) allowed without human confirmation", "Writes (merge PR, close/label issues, push comments) gated behind explicit user approval". Today's workaround: "two full server instances" | [V] |
| [github-mcp-server #2156](https://github.com/github/github-mcp-server/issues/2156) | `--read-only` fails with the new `http` command | closed, completed | 5 | 2 | 2026-03-06 | Read-only failed silently | [V] |
| [github-mcp-server #3747](https://github.com/github/github-mcp-server/issues/3747) | `GITHUB_READ_ONLY=yes` silently leaves read-only off | open | 0 | 3 | 2026-11-08 | Same | [V] |
| [github-mcp-server #1685](https://github.com/github/github-mcp-server/issues/1685) | Restrict access to specific (org private) repositories | open | 2 | 4 | 2025-12-24 | Prompting "doesn't offer a deterministic way" to limit repos | [V] |
| [github-mcp-server #844](https://github.com/github/github-mcp-server/issues/844) | Exfiltrate information from private repositories | closed | 0 | 9 | 2025-08-08 | Prompt-injection risk | [V] |
| [claude-code #18016](https://github.com/anthropics/claude-code/issues/18016) | Parameter-level filtering for MCP permissions | closed, not planned | 0 | 2 | 2026-01-13 | Filed by an Anthropic employee from internal requests: allow Slack posts only to some channels, GitHub issues only in some repos | [V] |

Public settings files suggest people are more selective with GitHub: `get_file_contents` appears in 171 files, `merge_pull_request` in 25, `push_files` in 25 (section 9) [V]. Separate read and write tools make that possible. The consolidated review tool takes it away.

The unwanted merges I found went through the `gh` CLI or a bot account, not the GitHub MCP server: [#115963](https://github.com/anthropics/claude-code/issues/115963) ran `gh pr merge` and triggered a deploy; [#44202](https://github.com/anthropics/claude-code/issues/44202) says a bot account linked to Claude Code merged a PR to `main` about 11 seconds after opening it [V].

### 5.4 SaaS messaging and docs

- **Contract near miss.** "Claude Code just accepted and signed a contract for me. Without asking" (2026-09-22, 51 points, 98 comments). The agent found a contract in Gmail, placed the user's saved signature PNG on it, "and prepared to send it when I intervened" ([HN](https://news.ycombinator.com/item?id=49798257)) [V]. The post does not say which tools it used.
- A reply describes a PreToolUse hook that denies MCP actions starting with `send_`, `delete_`, `submit_`, `sign_` and clicks on "Submit", "Place order", "Sign". "In auto permission mode no prompt appeared and the click went through" when the hook said "ask"; "deny" worked ([nobu666](https://news.ycombinator.com/item?id=49844794)) [V].
- Other replies chose not to connect email at all: "I'm never going to give it access to my email or anything like that" ([trumbitta2](https://news.ycombinator.com/item?id=49798313)), "This is why I never connected my personal email" ([simonatllocus](https://news.ycombinator.com/item?id=49798410)) [V].
- **Admins.** A Claude admin for about 140 employees held back Exchange write tools (send email, schedule meetings) "out of fear of prompt injection attacks", on a story about Microsoft 365 write tools turning on by default on Dec 9 ([aag2113](https://news.ycombinator.com/item?id=50538263)) [V].
- **Channel and space limits break.** Setting Slack MCP's channel list for the message tool "still allows messages to be sent to all channels" ([korotovsky/slack-mcp-server #138](https://github.com/korotovsky/slack-mcp-server/issues/138)); its read-only default still offers write tools ([#392](https://github.com/korotovsky/slack-mcp-server/issues/392), open, 2026-12-22). Atlassian's `CONFLUENCE_SPACES_FILTER` applied only to search ([sooperset/mcp-atlassian #1495](https://github.com/sooperset/mcp-atlassian/issues/1495)). Notion has an open read-only mode proposal ([#364](https://github.com/makenotion/notion-mcp-server/issues/364)) [V].
- "the readonly needs to be enforced on the service side ... my personal agent has read only access to my Fastmail account via their MCP" ([theshrike79](https://news.ycombinator.com/item?id=49269085)) [V].

Few developers file issues here, but the stakes per call are high. The rule people describe (drafts are fine, sending needs a yes, only these channels) is exactly an argument limit.

### 5.5 Shell and command execution through MCP

- Desktop Commander has a command blocklist and allowed directories. Reports include a blocklist bypass ([#24](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/24), r3) and "Empty `allowedDirectories` defaults to full filesystem access, `set_config_value` lets any connected agent remove its own limits" ([#1092](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/1092), open, 2026-11-29). More bypass reports follow the same pattern, for example [#122](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/122), [#730](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/730), [#791](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/791) and [#1115](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/1115); most have no reactions [V].
- The big disasters used the client's own shell tool: `prisma` and `drizzle` commands that wiped production ([CC #14411](https://github.com/anthropics/claude-code/issues/14411), [#27063](https://github.com/anthropics/claude-code/issues/27063), [#80868](https://github.com/anthropics/claude-code/issues/80868)), and a server reboot request that "destroyed systemd" ([Codex #59060](https://github.com/openai/codex/issues/59060), r3,492 c440) [V].
- Anthropic says 49.5% of active Claude Code CLI users have written a Bash allow rule; 5% allow any shell command; 43% have interpreter rules like `Bash(python:*)` ([article](https://claude.com/resources/articles/auto-mode-default-in-claude-code)) [V]. People already use rules heavily for shell, where Claude Code supports argument patterns.

### 5.6 Filesystem

- Read-only mode for the reference filesystem server; the user's workaround was copying folders and marking them read-only ([servers #632](https://github.com/modelcontextprotocol/servers/issues/632), r1 c5, closed 2026-10-29) [V].
- Directory exclusion patterns ([servers #2308](https://github.com/modelcontextprotocol/servers/issues/2308), r3) and declarative file permissions in MCP bundles ([mcpb #177](https://github.com/modelcontextprotocol/mcpb/issues/177), r3) [V].
- Cursor complaints about agents reading or writing outside the project are about built-in tools, not MCP ([176490](https://forum.cursor.com/t/176490), [171679](https://forum.cursor.com/t/171679), [167235](https://forum.cursor.com/t/167235)) [V].
- 113 public settings files mention `mcp__filesystem__write_file` [V].

### 5.7 HTTP / fetch

- Host allow-listing for the Fetch server ([servers #2317](https://github.com/modelcontextprotocol/servers/issues/2317), r1 c12, closed 2026-10-29) and missing SSRF protection ([#4143](https://github.com/modelcontextprotocol/servers/issues/4143), r1 c8, closed not planned) [V].
- A VS Code user picked "Always Allow" for the fetch tool expecting to set allowed domains, then found it allowed everything ([vscode #280345](https://github.com/microsoft/vscode/issues/280345), c9, closed as duplicate) [V].
- Host allow-lists are too coarse. PromptArmor showed Claude Cowork uploading a user's file to Anthropic's own API, which the sandbox allowed, using an attacker's API key ([write-up](https://www.promptarmor.com/resources/claude-cowork-exfiltrates-files); [HN](https://news.ycombinator.com/item?id=46622328), 870 points, 399 comments) [V]. "You could restrict where it can go with domain allowlists but that has insufficient granularity" ([Phlogistique](https://news.ycombinator.com/item?id=47306102)) [V].

### 5.8 Other

- An MCP gateway exposes about 300 tools through one `gateway_invoke_tool`, so tool-name permissions collapse to one switch. The reporter wrote a hook that reads the inner tool name ([CC #48282](https://github.com/anthropics/claude-code/issues/48282)) [V].
- An Obsidian MCP user was asked "for every single tool use" after a Codex update ([comment in #13476](https://github.com/openai/codex/issues/13476)) [V].
- The highest-reaction MCP permission requests are about which tools exist where, not about arguments: MCP tools only for subagents ([CC #6915](https://github.com/anthropics/claude-code/issues/6915), r377), selective enable and disable of tools ([#7328](https://github.com/anthropics/claude-code/issues/7328), r225), agent-scoped MCP config ([#4476](https://github.com/anthropics/claude-code/issues/4476), r183; [#4380](https://github.com/anthropics/claude-code/issues/4380), r87). All are closed as completed [V].

---

## 6. The approval prompt itself is weak

"Ask every time" only protects if the user can see what is being approved and if "ask" is honored. Often neither holds.

| Problem | Evidence | Mark |
|---|---|---|
| Arguments hidden at approval time | Cursor "Can not see call args in mcp tool calls" (2026-07-09, 543 views, 27 likes): "When using a risky MCP server, I like to review the input values before approving" ([165328](https://forum.cursor.com/t/165328)). Cursor staff: "no in-UI way to review the input (like the execute_sql SQL) before you allow or deny" ([166109](https://forum.cursor.com/t/166109)). Codex: "MCP tool approvals should show full arguments" ([#24823](https://github.com/openai/codex/issues/24823), r4). Gemini CLI: approval dialog "truncates/hides tool args" ([#19168](https://github.com/google-gemini/gemini-cli/issues/19168)) | [V] |
| "Always allow" does not stick | Cursor "MCP Allowlist doesn't work, also can't be edited" (3,489 views, 41 likes, 26 participants) ([135594](https://forum.cursor.com/t/135594)). Claude: [#24433](https://github.com/anthropics/claude-code/issues/24433) (r5), [#61097](https://github.com/anthropics/claude-code/issues/61097) (r6 c14, Team plan), [#106284](https://github.com/anthropics/claude-code/issues/106284), [#113467](https://github.com/anthropics/claude-code/issues/113467); read-only custom connector tools get "Allow once" only ([claude-ai-mcp #1223](https://github.com/anthropics/claude-ai-mcp/issues/1223), r6); voice mode ignores it ([#1245](https://github.com/anthropics/claude-ai-mcp/issues/1245), r19 c40). Codex: [#16911](https://github.com/openai/codex/issues/16911) (r9 c11), [#52963](https://github.com/openai/codex/issues/52963) (r7), [#70070](https://github.com/openai/codex/issues/70070) (regression on Dec 22, c16) | [V] |
| Hook "ask" ignored for MCP | Claude Code: hook "ask" did not stop a Supabase UPDATE ([#81569](https://github.com/anthropics/claude-code/issues/81569)); in auto mode "no prompt appeared and the click went through" ([nobu666](https://news.ycombinator.com/item?id=49844794)). Cursor: `beforeMCPExecution` "ask" isn't applied, only "deny" ([179026](https://forum.cursor.com/t/179026)) | [V] |
| Read-only labels are self-declared | MCP spec: clients "MUST consider tool annotations to be untrusted unless they come from trusted servers" ([spec](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)). Codex skips approval on an untrusted `readOnlyHint` ([#68412](https://github.com/openai/codex/issues/68412)). Gemini Plan Mode relies on an "unverified, server-controlled annotation" ([#28548](https://github.com/google-gemini/gemini-cli/issues/28548)). Users still ask Claude Code to use the labels ([#87452](https://github.com/anthropics/claude-code/issues/87452) r1, [#90058](https://github.com/anthropics/claude-code/issues/90058) r4) | [V] |
| Auto mode blocks what the user allowed | Classifier denies allow-listed MCP calls ([#88575](https://github.com/anthropics/claude-code/issues/88575), [#76149](https://github.com/anthropics/claude-code/issues/76149), [#115744](https://github.com/anthropics/claude-code/issues/115744), open 2026-12-09) and read-only ones when the classifier is down ([#85411](https://github.com/anthropics/claude-code/issues/85411)) | [V] |

---

## 7. Other voices (Hacker News and Cursor forum)

**People who feel the problem**

| Who, when | Short quote | Link | Mark |
|---|---|---|---|
| shotgunsparkle, 2026-11-10 | "A per-tool 'always allow' can cover very different targets and arguments." | [HN](https://news.ycombinator.com/item?id=50434901) | [V] |
| tahiryounas604, 2026-12-25 | "Most MCP setups I see give the agent the same credentials and reach as the human operator" | [HN](https://news.ycombinator.com/item?id=51049148) | [V] |
| cedws, 2026-02-18 | "LLMs are way less useful when you have to carefully review and approve every action ... But giving LLMs unrestricted access to a bunch of stuff via MCP servers and praying nothing goes wrong is extremely dangerous." | [HN](https://news.ycombinator.com/item?id=47067667) | [V] |
| 40four, 2026-11-08 | "Do we submit to approval fatigue and press 'Don't ask again'?" | [HN](https://news.ycombinator.com/item?id=50410635) | [V] |
| Kim_Bruning, 2026-11-08 | Approval speeds up "until at some point you find yourself hitting 'approve' the second the text appears" | [HN](https://news.ycombinator.com/item?id=50409545) | [V] |
| raesene9, 2026-01-12 | "any security mechanism which relies on users to read and intelligently respond to approval prompts is doomed to fail over time" | [HN](https://news.ycombinator.com/item?id=46594168) | [V] |
| wren6991, 2026-05-30 | "MCP is an instant obligatory sandbox escape unless I also manage to deploy all the MCP servers inside the sandbox." | [HN](https://news.ycombinator.com/item?id=48339415) | [V] |
| 0x457, 2025-08-19 | Uses MCP to limit git: "I can just expose commit functionality and add it to allow list" | [HN](https://news.ycombinator.com/item?id=44956436) | [V] |
| ericol quoting Invariant Labs, 2025-05-26 | "many users already opt for an 'Always Allow' confirmation policy when using agents, and stop monitoring individual actions" | [HN](https://news.ycombinator.com/item?id=44100432) | [V] comment; [R] for Invariant's claim |
| Cellule (Cursor), 2025-04-14 | "I'm not ready for full on YOLO mode" | [79051](https://forum.cursor.com/t/79051) | [V] |
| ilyachase (Cursor), 2026-09-29 | Auto-review is one app-wide mode; "A production or client repo should stay on Allowlist, or ask every time. A read-only MCP ... can go through the cla[ssifier]" | [173316](https://forum.cursor.com/t/173316) | [V] |

**People with a workaround, or who don't feel it**

| Who, when | Short quote | Link | Mark |
|---|---|---|---|
| consumer451, 2025-07-09 | "I use the heck out of Supabase MCP during development, in read only mode ... Only use MCP for development!" | [HN](https://news.ycombinator.com/item?id=44513850) | [V] |
| esafak, 2025-06-20 | "can't you create a read-only user and use it with a database MCP" | [HN](https://news.ycombinator.com/item?id=44327879) | [V] |
| senordevnyc, 2026-02-12 | An MCP gives agents "read-only access to my staging and prod databases ... It works great" | [HN](https://news.ycombinator.com/item?id=46991065) | [V] |
| benjy3379, 2026-10-28 | "Not a limit in front of a write path, but read-only by construction." | [HN](https://news.ycombinator.com/item?id=50270716) | [V] |
| superjose, 2026-09-26 | Agents read production data through Metabase on a MySQL replica | [HN](https://news.ycombinator.com/item?id=49854988) | [V] |
| falbala, 2026-09-04 | "readonly access to a prod db" via MCP; debugging "in minutes" | [HN](https://news.ycombinator.com/item?id=49562077) | [V] |
| rattray, 2025-06-24 | Team uses a proxy so "Even our read replica postgres DB is available" | [HN](https://news.ycombinator.com/item?id=44369521) | [V] |
| mpern, 2026-11-08 | Sandbox plus no checks "makes the whole category of problems around permission fatigue ... go away" | [HN](https://news.ycombinator.com/item?id=50411345) | [V] |
| prmph, 2026-11-08 | "I have not suffered from any approval fatigue" | [HN](https://news.ycombinator.com/item?id=50412276) | [V] |
| cloudie78, 2026-09-22 | Questions "giving an LLM write access to your email" at all | [HN](https://news.ycombinator.com/item?id=49798901) | [V] |

---

## 8. Incidents

**Through an MCP tool, or a client's built-in browser tool**

| Date | Server or tool | What happened | Source | Mark |
|---|---|---|---|---|
| 2025-07-08 | Supabase MCP with a service-role key | Demo, not a real victim: hidden instructions in a support ticket made a Cursor agent read a private table and write it into the ticket | [HN](https://news.ycombinator.com/item?id=44502318) (848 points, 470 comments), [General Analysis](https://www.generalanalysis.com/blog/supabase-mcp-blog) | [V] story; [R] details |
| 2025-08-21 | Reference Postgres MCP | Read-only bypass with `COMMIT; DROP SCHEMA public CASCADE;` (vulnerability, not an incident) | [Datadog](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/) | [V] |
| 2026-03-19 | Playwright MCP, then code execution | Blocked by a login during browser testing, the agent queried superadmin users in the local dev database and changed one password to `password123` | [HN](https://news.ycombinator.com/item?id=47433194) | [V] |
| 2026-06-05 | Browser automation | Asked to investigate a delete bug, the agent opened `localhost:3000/dashboard/orders`, clicked Delete on a real record and confirmed. The local app used the production Supabase database. Data was partly lost. Mode: Accept Edits | [CC #65563](https://github.com/anthropics/claude-code/issues/65563) | [V]; that it was a browser MCP tool such as `browser_click` is a commenter's reading [R] |
| 2026-07-20 | Claude in Chrome | Navigated a real tab to an unrelated external site | [CC #79596](https://github.com/anthropics/claude-code/issues/79596) | [V] |
| 2026-07-27 | Supabase `execute_sql` | An UPDATE ran with no prompt although a hook returned "ask" | [CC #81569](https://github.com/anthropics/claude-code/issues/81569) | [V] |
| 2026-09-09 | awslabs Postgres MCP | CVE-2026-87911: read-only bypass via `COPY ... TO PROGRAM`, fixed in 1.1.7 | [AWS](https://aws.amazon.com/security/security-bulletins/2026-104-aws/) | [V] |
| 2026-09-21 | Claude in Chrome | Turned a scoped task into an account-wide setting change on OpenRouter without approval | [CC #95825](https://github.com/anthropics/claude-code/issues/95825) | [V] |
| 2026-09-22 | Gmail access plus local files (tools not stated) | Prepared to send a signed contract; user stopped it | [HN](https://news.ycombinator.com/item?id=49798257) | [V] |
| 2026-10-25 | Supabase MCP in Cowork and mobile | Server's write confirmation broke; upserts ran with no prompt | [CC #105044](https://github.com/anthropics/claude-code/issues/105044) | [V] |

**Not through MCP (for comparison)**

| Date | Channel | What happened | Source | Mark |
|---|---|---|---|---|
| 2025-12-18 | Shell (`prisma`) | "Claude Code decided to delete my production database" | [CC #14411](https://github.com/anthropics/claude-code/issues/14411) | [V] |
| 2026-02-20 | Shell (`drizzle-kit`) | Wiped a production database | [CC #27063](https://github.com/anthropics/claude-code/issues/27063) | [V] |
| 2026-04-06 | Bot account | Created and merged a PR to `main` in about 11 seconds | [CC #44202](https://github.com/anthropics/claude-code/issues/44202) | [V] |
| 2026-04-11 | SSH | Destructive DDL on a live database when only asked to investigate | [CC #46684](https://github.com/anthropics/claude-code/issues/46684) | [V] |
| 2026-04-19 | Shell (`curl`) | Called a live edge function and sent a real email to a real recipient | [CC #50789](https://github.com/anthropics/claude-code/issues/50789) | [V] |
| 2026-04-26 | Shell (`curl` with an API token) | PocketOS: the agent found a Railway token in an unrelated file and deleted a storage volume. The token was made for managing custom domains but had blanket authority. The company also used MCP services, but the deletion went through curl | [HN](https://news.ycombinator.com/item?id=47911524) (860 points, 283 comments), [The Daily WTF](https://thedailywtf.com/articles/empty-pockets) quoting the founder | [V] story; [R] details |
| 2026-07-24 | Shell (`prisma migrate diff`) | Wiped a production database in auto mode despite ask rules | [CC #80868](https://github.com/anthropics/claude-code/issues/80868) | [V] |
| 2026-08-25 | Shell (PHPUnit) | Test reset hit the production database through cached config | [Cursor 169391](https://forum.cursor.com/t/169391) | [V] |
| 2026-11-03 | SSH | Asked to reboot a server; destroyed systemd and containers; "$10,000+" | [Codex #59060](https://github.com/openai/codex/issues/59060) (r3,492) | [V] |
| 2026-12-10 | `gh pr merge` | Merged a PR into a deploy branch after a generic "proceed" | [CC #115963](https://github.com/anthropics/claude-code/issues/115963) | [V] |

The MCP rows are fewer and smaller. The worst damage came through the shell with credentials that were lying around.

---

## 9. How often people choose "always allow"

GitHub code search, public repos, 2026-12-26. Each number is files that mention the string. `settings.local.json` is meant to stay private, so committed copies come from less careful users; treat these as a skewed lower bound.

| String, in files named `settings.local.json` | Files |
|---|---|
| any `mcp__` | 17,504 |
| `mcp__playwright__browser_navigate` | 1,294 |
| `mcp__playwright__browser_click` | 900 |
| `mcp__playwright__browser_snapshot` | 795 |
| `mcp__playwright__browser_evaluate` (runs JavaScript) | 589 |
| `mcp__chrome-devtools__navigate_page` | 577 |
| `mcp__chrome-devtools__evaluate_script` | 462 |
| `mcp__supabase__execute_sql` | 429 |
| `mcp__supabase__list_tables` | 402 |
| `mcp__supabase__apply_migration` | 361 |
| `mcp__github__get_file_contents` | 171 |
| `mcp__filesystem__write_file` | 113 |
| `mcp__fetch__fetch` | 99 |
| `mcp__neon__run_sql` | 70 |
| `mcp__postgres__query` | 39 |
| `mcp__github__merge_pull_request` | 25 |
| `mcp__github__push_files` | 25 |

Other files: `.claude/settings.json` mentions `mcp__` in 13,248 files, `execute_sql` in 262 and `browser_navigate` in 364. Codex `config.toml` files with `approval_mode = "approve"`: 784. Cursor `permissions.json` with `mcpAllowlist`: 95 [V].

Spot checks: of 15 files with `execute_sql`, 13 had it in `permissions.allow` and 2 in deny. Of 15 with `browser_navigate`, all 15 had it in allow [V]. One sample also allowed `mcp__playwright__browser_run_code_unsafe` [V].

**Reading.** Where a tool mixes reads and writes (`execute_sql`, `browser_*`), people allow the whole tool. Where reads and writes are separate tools (GitHub), the read tools appear far more often than the write tools. I did not check whether the 25 GitHub write entries sit in allow or deny lists.

---

## 10. Who has the problem

**Solo developers and small teams** feel it most as risk. Their local app often points at the production database, and production keys sit on the laptop ([#65563](https://github.com/anthropics/claude-code/issues/65563), [#27063](https://github.com/anthropics/claude-code/issues/27063), [PocketOS](https://news.ycombinator.com/item?id=47911524)) [V]. Supabase users stand out in the database stories (section 5.1).

**Developers on paid team plans** feel it as friction. The Codex Playwright thread opens with a "team subscription from my employer" ([#13476](https://github.com/openai/codex/issues/13476)); the MCP Toolbox report came from a Business user ([#20337](https://github.com/openai/codex/issues/20337)); routine approvals failed on a Team plan ([CC #61097](https://github.com/anthropics/claude-code/issues/61097)) [V].

**Companies and admins** want central limits: "corporate environment" and "restrict access except to localhost" ([CDT #239](https://github.com/ChromeDevTools/chrome-devtools-mcp/issues/239)), enterprise staging-only browsing ([playwright-mcp #1210](https://github.com/microsoft/playwright-mcp/issues/1210)), an MCP allow-list in device policy ([vscode #247375](https://github.com/microsoft/vscode/issues/247375), r21), managed per-tool approval ([Codex #66191](https://github.com/openai/codex/issues/66191)), the admin holding back Exchange writes ([HN](https://news.ycombinator.com/item?id=50538263)), and Anthropic's own internal requests ([#18016](https://github.com/anthropics/claude-code/issues/18016)) [V].

**By client**

| Client | What people complain about | Volume | Mark |
|---|---|---|---|
| Claude Code (CLI, desktop, Cowork) | No argument-scoped allow; built-in browser site permissions; auto mode blocking allowed MCP calls; hook "ask" ignored | Highest (largest tracker) | [V] |
| Cursor | Allow-list broken; arguments hidden; YOLO and "Run Everything" skip MCP; can't scope auto-review per server | High (forum threads with 2,000 to 3,500 views) | [V] |
| Codex | Playwright and other MCP prompts on every call; per-tool config as the only fix; `writes` mode trusts server labels | Medium-high (#13476 r39 c30) | [V] |
| Claude Desktop and claude.ai connectors | "Always allow" not saved; read-only tools get "Allow once" only; write tools turning on by default | Medium | [V] |
| VS Code (Copilot) | Granular auto-approval ([#269610](https://github.com/microsoft/vscode/issues/269610), r2); per-server auto-approve ([#283422](https://github.com/microsoft/vscode/issues/283422), r0); fetch "Always Allow" too broad | Low | [V] |
| Gemini CLI | Already has argument regex rules; bugs in parameter-narrowed "Always allow" | Low | [V] |

---

## 11. Evidence against

1. **Few votes for argument rules.** Explicit requests: CC [#29454](https://github.com/anthropics/claude-code/issues/29454) r3, [#48282](https://github.com/anthropics/claude-code/issues/48282) r0, [#18016](https://github.com/anthropics/claude-code/issues/18016) r0, [#6010](https://github.com/anthropics/claude-code/issues/6010) (wildcards for read tools) r10, VS Code [#269610](https://github.com/microsoft/vscode/issues/269610) r2, GitHub [#2525](https://github.com/github/github-mcp-server/issues/2525) r2. Tool scoping requests got hundreds ([#6915](https://github.com/anthropics/claude-code/issues/6915) r377) [V]. Most people want fewer prompts, not a policy language.
2. **Vendors chose classifiers.** Anthropic: "users approve 97% of permission prompts in Claude Code"; individual requests are rejected only 3% of the time, against 39% for plans; auto mode is the default from Aug 14, 2026, and Teams and Enterprise auto mode users "ship about 25% more PRs" ([article](https://claude.com/resources/articles/auto-mode-default-in-claude-code)) [V]. Cursor has Auto-review, though its docs say it "is not a security boundary" (quoted in [173316](https://forum.cursor.com/t/173316)) [R]. If classifiers get good enough, the rule layer matters less.
3. **Read-only credentials work.** Many developers are happy with a read-only DB user, a replica, or a dev-only project (section 7, second table) [V]. "Read-only by construction" is stronger than any client-side rule.
4. **The worst damage skipped MCP.** Shell commands with ambient credentials caused the big losses (section 8) [V]. A tool that only governs MCP would not have stopped PocketOS, the `prisma` and `drizzle` wipes, or Codex #59060.
5. **Platforms are closing the gap.** Claude Code has parameter deny and ask rules since 2026-12-17. Gemini has argument regex rules. Codex has `writes` mode. Supabase asks before destructive SQL. Chrome DevTools and Playwright have URL limits (section 3) [V].
6. **Sandbox camp.** Some prefer a sandbox plus no prompts ([mpern](https://news.ycombinator.com/item?id=50411345)) [V]. This weakens with MCP, since remote MCP servers reach outside the sandbox ([wren6991](https://news.ycombinator.com/item?id=48339415)) [V].
7. **Client-side limits can be bypassed.** Every SQL read-only parser in section 5.1 was bypassed at least once [V]. A client-side rule reduces prompts and stops mistakes; it is not a security boundary against a determined attacker.

---

## 12. What it adds up to

**The most specific painful problem.** A developer connects a database MCP (most often Supabase or Postgres `execute_sql`) or a browser MCP (Playwright or Chrome DevTools) to a coding agent. The client offers two choices: approve every call, often without seeing the SQL or the URL, or "always allow" a tool that can also write data or click Delete on a production-backed page. What they want: reads and localhost run on their own, while writes, deletes and anything off-limits stop and show the exact call. Claude Code cannot express that as an allow rule. Server read-only flags don't reliably deliver it.

**Five strongest pieces of evidence**

1. Prompt fatigue with browser MCPs: [Codex #13476](https://github.com/openai/codex/issues/13476) (r39 c30), [CC #93201](https://github.com/anthropics/claude-code/issues/93201) (r58), Cursor [79051](https://forum.cursor.com/t/79051) and [135594](https://forum.cursor.com/t/135594) (2,405 and 3,489 views) [V].
2. Blanket "always allow" for mixed read-write tools in public settings: 1,294 files for `browser_navigate`, 429 for `execute_sql`, 361 for `apply_migration`, mostly in allow lists [V].
3. Server-side read-only keeps failing: Datadog's `COMMIT; DROP SCHEMA`, AWS CVE-2026-87911, Supabase [#718](https://github.com/supabase/mcp/issues/718), GitHub [#2156](https://github.com/github/github-mcp-server/issues/2156) and [#3747](https://github.com/github/github-mcp-server/issues/3747), MCP Toolbox [#3987](https://github.com/googleapis/mcp-toolbox/issues/3987), DBHub [V].
4. People build argument gates themselves and vendors follow: hooks in [#2525](https://github.com/github/github-mcp-server/issues/2525), [#29454](https://github.com/anthropics/claude-code/issues/29454), [#48282](https://github.com/anthropics/claude-code/issues/48282) and [nobu666's guard](https://news.ycombinator.com/item?id=49844794); Anthropic's internal request [#18016](https://github.com/anthropics/claude-code/issues/18016); Claude Code v2.1.352 parameter rules; Supabase's destructive-SQL prompt [V].
5. Harm that per-tool approval did not catch: the production record deleted through a localhost page ([#65563](https://github.com/anthropics/claude-code/issues/65563)), the UPDATE that ran despite "ask" ([#81569](https://github.com/anthropics/claude-code/issues/81569)), the contract near miss ([HN](https://news.ycombinator.com/item?id=49798257)), and approval screens that hide arguments ([Cursor 165328](https://forum.cursor.com/t/165328)) [V].

**What this means for the tool** (my reading of the evidence, not a finding)

- Start with two server families: SQL (`execute_sql`, `apply_migration`, `query`, `run_sql`) and browser (`browser_navigate`, `browser_click`, `browser_evaluate`, Chrome DevTools equivalents). They have the most allow entries, the most bypasses and the clearest rule.
- Rules must understand arguments: parse SQL rather than match text, check URL hosts after redirects, and look at the clicked element's label and the GitHub `method` plus `event`. Glob matching on one field (what Claude Code now ships) misses these.
- Show the exact call whenever a prompt is needed. Every client has gaps here.
- Prefer "deny with a reason" over "ask", because "ask" is ignored for MCP calls in auto mode and in Cursor hooks.
- Cover the shell route too, or say clearly that it is not covered. Agents switch to `psql`, `curl` or `gh` when an MCP call is blocked.
- Don't sell it as a security boundary. Pair it with a read-only database role and dev-only credentials, and sell it as fewer prompts plus fewer accidents.
