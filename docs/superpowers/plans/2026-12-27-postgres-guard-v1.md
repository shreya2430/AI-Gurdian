# AI Guardian v1 implementation plan

Date: 27 December 2026  
Status: implementation plan for the accepted Postgres-guard scope; runtime and shell details still depend on proposed ADRs 0004, 0006 and 0007.

## Product outcome

Install AI Guardian as a Claude Code plugin. Before Claude Code runs an MCP SQL tool or a recognized database shell command, AI Guardian classifies the operation:

- Read-only SQL is allowed without an extra prompt.
- Ordinary writes ask, unless the user explicitly marked the target database as development.
- Destructive SQL asks with a warning and is denied when Claude Code cannot ask a person. Strict mode denies it outright.
- Unsupported or unrecognized command shapes defer to Claude Code's normal permission prompt.
- Hook crashes and timeouts block the call.

The product is a guard against accidental destruction, not a database security boundary. The user still needs least-privilege database roles and backups.

## Current implementation

The repository has a Python CLI, an MCP stdio proxy, filesystem and narrow Postgres policies, local reports, inventory, and a test suite. It does not yet have the Claude Code plugin, hook adapter, SQL three-way classifier, database settings, or install/doctor workflow described by the accepted v1 scope.

`src/ai_guardian/policy.py:58` currently returns a boolean for a narrow single-SELECT-with-LIMIT subset. `src/ai_guardian/cli.py:22` exposes the v0.1 scan/proxy commands. `pyproject.toml:9` already requires Python 3.11 and `pglast`, but does not package a Claude Code hook runtime.

## Build sequence

### 0. Resolve build gates

1. Confirm ADR-0004 (recognized shell shapes), ADR-0006 (Python + pglast after packaging check), and ADR-0007 (fail-closed hook and redacted log) as implementation decisions.
2. Prove the chosen install path on macOS and Linux before coupling the hook to Python, as ADR-0006 requires.
3. Define the small database identity record used by MCP server name, Supabase project ID, or explicitly configured host. Never infer production/development from a URL.

### 1. Implement the SQL decision engine

1. Add a typed decision result for `allow`, `ask`, `deny`, and `defer` with class, reason, database identity, statement types, and a safe fingerprint.
2. Walk every parsed statement and nested expression. Allow only the read forms and read-only functions listed in ADR-0003. Detect transaction control, dynamic SQL, writes, destructive operations, and unsupported syntax.
3. Apply the worst statement's classification. Apply the development database setting only to ordinary writes; destructive operations still ask.
4. Keep the existing `sql_allowed` API only as a compatibility wrapper if existing v0.1 behavior still needs it.

### 2. Add the Claude Code hook adapter

1. Add a `PreToolUse` entry point that reads one hook JSON object from stdin and emits a valid Claude Code hook response on stdout.
2. Extract SQL only from supported MCP tool argument shapes. Identify the MCP server from the Claude tool name and match explicit development settings.
3. Recognize only complete, documented shell shapes: `psql -c`/`--command` and the reset/push commands listed in ADR-0004. Defer any shape that is partial or ambiguous.
4. Keep unrelated tools and database-free Bash commands on Claude Code's normal path.
5. Set a short timeout and `onFailure: "block"` in the plugin hook manifest.

### 3. Add local configuration and auditable decisions

1. Define a versioned, permission-restricted settings file for database markers and optional strict mode.
2. Add a redacted append-only JSONL decision log. Store tool, database, class, reason, statement types, timestamp, and query fingerprint; never store SQL or connection strings.
3. Show exact SQL only in the interactive ask/deny reason, bounded to a documented display length.
4. Reject malformed or unsafe settings with actionable errors; never silently treat a failed settings read as development.

### 4. Package the end-to-end user workflow

1. Add the Claude Code plugin manifest and hook declarations, keeping Python implementation code in `src/ai_guardian`.
2. Add `guardian setup` to install or update the plugin configuration reversibly, with preview and explicit apply behavior.
3. Add `guardian doctor` to check the runtime, hook files, configuration permissions, and a canary invocation without contacting a database.
4. Document installation, database marking, permission-mode behavior, unrecognized shell limitations, recovery, and security boundaries.

### 5. Review and release gate

1. Build an independent attack-case suite without reading the classifier implementation; include multi-statement SQL, writable CTEs, side-effect functions, transaction control, shell quoting, command substitution, wrappers, and development markers.
2. Verify hook output and behavior in Claude Code Manual, Auto, `dontAsk`, `bypassPermissions`, and headless modes, including MCP tool calls.
3. Run install/upgrade/uninstall and doctor from a clean macOS and Linux environment.
4. Have Claude Code review the final diff for safety and compatibility. Record findings and resolutions in the handoff log.

## Review findings to carry forward

- The old policy API is binary and cannot represent ask or defer; keep it out of the hook's decision path.
- The stdio proxy and installer are intentionally not the v1 enforcement point; the hook must cover both local and remote MCP calls.
- A development marker must be explicit and visible in every decision because a wrong marker can allow ordinary writes without a prompt.
- Shell coverage is intentionally partial. Never claim scripts, pipes, heredocs, nested shells, package scripts, or SQL files are inspected.
- The current repository has a large uncommitted working tree. Preserve existing changes and avoid broad rewrites while implementing this plan.

## Collaboration state

- Claude Code CLI is installed but was unauthenticated during the initial review attempt on 27 December 2026; no Claude review has been received for this plan.
- `RTK.md`, referenced by the supplied AGENTS instructions, was not present at the repository root.
- No code or test files were changed while preparing this plan.
