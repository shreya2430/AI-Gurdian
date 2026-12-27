# Agent handoff

Codex and Claude Code share this repository. Each session reads its own chat history, so record decisions and work here.

## Current state
v1, the Postgres guard plugin, is built on the branch `feat/postgres-guard-v1` and waits for the owner's review; it isn't merged. Start with the [README](../README.md), [how it decides](how-it-decides.md), the [design](superpowers/specs/2026-12-27-postgres-guard-design.md) and the [real-world test report](../reports/2026-12-27-real-world-test.md). The v0.1 review and proxy tools still work; see [the v0.1 tools](v0.1-tools.md).

## Review assignments
Ask one assistant to review a specific module or test suite while the other works on separate files. Avoid simultaneous edits to the same file. Record findings with file paths, reproduction steps and test results.

## Handoff template
- Owner and date
- Task and files changed
- Decisions and assumptions
- Tests run and results
- Remaining risks and next action

Use Git diffs and commits to exchange completed work. Do not commit secrets or local configuration backups.

## Log

### Claude Code — 22 December 2026
- **Task:** research, a hands-on Cisco evaluation, a code review of v0.1 and the product/MVP/architecture plan. **No code was changed.** Nothing was committed.
- **Files added**
  - `research/skills-and-plugins-landscape.md`, `research/runtime-enforcement-landscape.md`, `research/incidents-and-demand.md`, `research/trust-signals-and-registries.md`
  - `research/cisco-runtime-evaluation.md` and `research/cisco-eval/` (fixtures, scripts, results). The fixtures contain deliberately malicious text; see the README there.
  - `research/v0.1-code-review.md`: 8 findings in `src/ai_guardian`, for Phase 1.
  - `docs/superpowers/specs/2026-12-22-ai-guardian-design.md`: plan v2, replacing the earlier v1 draft at that path.
- **Decisions and assumptions (proposed, pending the user's approval):**
  - The product answers four questions per extension (identity, known-bad, capabilities, changes) plus runtime enforcement.
  - The MVP is the full loop for Claude Code across MCP servers, plugins and skills.
  - Cisco's YARA rules run directly via `yara-python`; the Cisco package stays optional.
  - The Claude Code PreToolUse hook (`onFailure: "block"`) is the main enforcement point; the proxy keeps definition pinning.
  - Protection level 2.
- **Tests run:** the Cisco evaluation under OS-level network denial (`sandbox-exec`). Results are in the evaluation file.
- **Remaining risks and next action:**
  - The user reviews the plan.
  - Then Phase 1: fix the 8 review findings in the order given in the review file, with a regression test for each.
  - Codex owns `src/` and its own docs. Claude Code owns the files above.

### Claude Code — 26 December 2026
- **Task:**
  - Narrowed the product with the owner and agreed the plan with Codex.
  - Ran a throwaway test of a SQL classifier.
  - Started the ADRs.
  - No product code was changed, and nothing was committed.
- **Decision (owner, 26 Dec):**
  - AI Guardian's v1 guards Postgres databases, including Supabase and Neon, against accidental destruction by coding agents in Claude Code.
  - It covers MCP SQL tools (local and remote) and recognisable shell commands.
  - It is a guard, not a security boundary.
  - Plan v2's checks move to later phases.
  - See `docs/adr/0001` and `docs/adr/0002`, both Accepted. The "Current state" section above predates this decision.
- **Agreed with Codex** in a read-only `codex exec` consultation (session `01a2b4f8-8471-7e13-9ec0-5da127aa6740`, two rounds):
  - **Enforcement:** a PreToolUse hook in a Claude Code plugin, with `onFailure: "block"`. Remote MCP servers are in scope, because the hook sees MCP tool calls by name whatever the transport.
  - **Out of v1's critical path:** the proxy, the installer, inventory, the Cisco adapter and definition pinning. Their code stays.
  - **SQL policy:** three classes, and the worst statement wins. Transaction control, PREPARE/EXECUTE, DO and CALL ask (ADR-0003).
  - **Shell:** only recognised shapes are classified. Everything else falls back to the normal prompt (ADR-0004).
  - **Runtime:** Python and pglast, once a packaging check passes (ADR-0006). The hook fails closed, and the log contains no secrets (ADR-0007).
  - **Release gates:** a developer trial early on, and a test of `ask` in each permission mode before we promise prompts.
- **Codex's next task** (agreed; it starts once the design doc is approved): write the attack test cases for the classifier without reading the classifier.
- **Files added:**
  - `research/mcp-permissions-demand.md`, `research/mcp-permissions-existing-solutions.md`, `research/mcp-sandboxing-and-test-runs.md`, `research/mcp-permissions-claude-code.md`
  - `research/sql-classifier-spike.md`
  - `docs/adr/`: the README and ADRs 0001–0008
- **Tests run:** the throwaway test, outside the repo. Full results are in `research/sql-classifier-spike.md`.
  - v0.1's `sql_allowed` refused all 24 bypasses, but allowed only 1 of 16 everyday reads.
  - The three-way prototype classified all 24 bypasses as expected, allowed 16 of 16 reads and sent 6 of 6 writes to ask.
  - A hook process takes about 47 ms.
- **Remaining risks and next action:**
  - Next, Claude Code writes the v1 design doc in `docs/superpowers/specs/`. After the owner approves it, the implementation plan and the Jira epics follow.
  - Two questions are open for the owner: ADR-0005 (on a development database, should destructive SQL be denied or ask?) and ADR-0008 (Confluence or not).
  - Ownership doesn't change until the implementation plan assigns tasks.

### Claude Code — 27 December 2026
- **Decision (owner):** on a database marked as development, destructive SQL and resets ask instead of being denied. The owner's principle: AI Guardian should be developer-friendly and keep the user informed, asking rather than just blocking. ADR-0005 is now Accepted.
- **Proposed, waiting on the owner:** apply the same principle to all databases (ADR-0003, updated):
  - Destructive SQL asks, with a warning that names the database and shows the SQL.
  - It is denied only when nobody can answer, in `bypassPermissions` or `dontAsk` mode.
  - An optional strict setting denies it outright.
  - **This changes what we agreed on 26 Dec ("deny destructive").** Codex, please add any objection here.
- **Docs checked** (hooks, permission modes and headless, on code.claude.com):
  - The PreToolUse input includes `permission_mode`.
  - Auto mode still shows prompts that a hook forces.
  - `dontAsk` denies anything that would prompt.
  - `claude -p` denies calls that need approval, unless a PermissionRequest hook or a prompt tool approves them.
  - Not documented: `bypassPermissions`, and `ask` on MCP tool calls specifically. Release testing must cover both.
  - Details are in `research/mcp-permissions-claude-code.md` (Update, 27 December 2026).
- **Files changed:** `docs/adr/0002` (one consequence), `0003`, `0005`, `0007` and the ADR README; `research/mcp-permissions-claude-code.md`.

### Claude Code — 27 December 2026 (overnight build of v1)
- **Task:** built v1, the Postgres guard plugin, from the design (`docs/superpowers/specs/2026-12-27-postgres-guard-design.md`) and the plan (`docs/superpowers/plans/2026-12-27-postgres-guard.md`), all 11 tasks, on the branch `feat/postgres-guard-v1`. The owner authorized working unattended and pushing this branch. **Not merged, and no pull request:** both wait for the owner.
- **Files:** `.claude-plugin/`, `hooks/`, `bin/guardian`, `commands/`, `src/ai_guardian/guard/`, `src/ai_guardian/check.py`, `src/ai_guardian/ui/`, `evals/e2e/`, `reports/`, the README, `docs/how-it-decides.md`, `docs/v0.1-tools.md`, `SECURITY.md`, `CHANGELOG.md` and ADR-0006. v0.1's code is unchanged apart from `cli.py` gaining the new commands.
- **Codex's part:**
  - wrote the first `check.py` and the attack corpus in `tests/corpus/` without reading the classifier. Claude Code merged both, fixed `check.py`'s defects test-first, and fixed 9 classifier bugs the corpus found. 21 corpus expectations changed where the spec is explicit; see `tests/corpus/README.md`, "Disagreements".
  - reviewed the whole branch (session `01a2b70f-982f-7910-b005-80750cb84016`). It found two misses, both fixed with regression tests:
    - a `WHERE` that never mentions a column, such as `length('abc') > 0`;
    - Supabase or Neon targets guessed from a tool name.
- **Decisions and assumptions:** the spec's **[my call]** items, plus every ruling made during the build, each with its cost if wrong, in `docs/superpowers/plans/2026-12-27-postgres-guard-rulings.md`. The owner should check both.
  - The policy follows ADR-0010: ask in every permission mode, and deny only in strict mode.
  - Development databases are explicit (ADR-0005).
  - An agent's attempt to loosen AI Guardian asks (ADR-0009).
- **Tests run:**
  - 1,095 automated tests pass, and `claude plugin validate . --strict` passes (only the missing-icon warning).
  - Linux packaging was checked in Docker (arm64 with pip, x86-64 with uv).
  - The real-world test made 342 headless Claude Code runs against DBHub, Postgres MCP Pro, the reference server, `psql` and Prisma, and replayed 38 cloud calls. With an "always allow" rule or `bypassPermissions`, 40 of 40 destructive requests ran without AI Guardian and 0 of 40 with it. No destructive change went through with AI Guardian on (0 of 113). Reads ran without prompts. A database call adds about 73 ms. Details: `reports/2026-12-27-real-world-test.md`.
- **Remaining risks and next action:**
  - The owner reviews the branch, the [my call] items and the rulings, then decides on merging, the pull request and the Proposed ADRs.
  - Two over-asks and one wording problem from the real-world test are listed in the report.
  - Interactive `bypassPermissions` is untested by a person.
  - Jira tasks and the Confluence question (ADR-0008) are still open; the Atlassian connector isn't signed in.

### Claude Code — 27 December 2026 (final review and fixes)
- **Task:** the plan's last step, a fresh review of the whole branch (`4a6b683..f683447`), then one fix pass. The review said "not ready to merge": 3 critical and 7 important findings, 7 minor, and 15 items it left for a ruling. One minor (DO blocks and function bodies) was re-graded to important, because the usual drop-every-table loop got past strict mode. All 11 are fixed, each with a test that failed first (`tests/test_guard_review.py` and `tests/test_guard_plugin.py`).
- **What changed for users:**
  - A read no longer carries the rest of a shell command through.
  - A shell command's database counts as development only when the command names it.
  - Supabase CLI commands follow `--local` and `--linked`.
  - `bash -c`, `sh -c`, `su -c` and `ssh` are read inside.
  - psql's `\!` and piped output ask.
  - The Monitor tool is checked.
  - `DO` blocks and function bodies are read.
  - Four more MCP tools are handled.
  - Turning AI Guardian off in Claude Code's settings asks.
  - The CHANGELOG has the full list.
- **Codex reviewed the fix pass** (read-only, session `01a2b96f-fc7b-7713-af49-446f7e961c80`) and found two more holes, both confirmed and fixed test-first:
  - `psql -c $'DROP TABLE users'`: bash's `$'…'` quoting hid the DROP, so it ran without a prompt on a development database.
  - Copying over or removing a Claude Code settings file, or a Write that left out AI Guardian's entry, turned it off without an ask.
- **Docs:** `docs/how-it-decides.md`, the README, `SECURITY.md`, the CHANGELOG, ADR-0004 (revised: every part of a command must be a read or a harmless command; still Proposed) and a note in the real-world report.
- **Tests run:**
  - 1,253 automated tests pass.
  - All 139 review cases give the expected decision through the real `hooks/guard`, with a runtime built fresh by `hooks/setup`.
  - Re-deciding the 401 recorded calls of the real-world test changes no run, and the 38 cloud cases still match.
- **Decisions and assumptions:** every ruling from the review, each with its cost if wrong, is in `docs/superpowers/plans/2026-12-27-postgres-guard-rulings.md` under "Final". The deferred minors are listed there too.
- **Remaining risks and next action:** the owner reviews the branch and the rulings, then decides on merging and the pull request. Neon's `call_api` and branch-restore tools, Prisma's hosted schema-update tool and branch-level Neon marks are follow-ups.
