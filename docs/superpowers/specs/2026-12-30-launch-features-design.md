# AI Guardian launch features: design

Date: 30 December 2026. Status: draft for the owner's approval.

## Why

v1 guards Postgres. On its own, that's too narrow for most people to install. Before announcing AI Guardian on LinkedIn, the owner wants it to answer a broader question: **"What can my coding agent do, and can I control it?"** The launch adds three features, all built on what v1 already has (the PreToolUse hook, the parsers, the scanners, `guardian ui`).

The principle is unchanged: **ask, don't just block**. Explain in plain words and leave the decision to the user.

## Goals

1. **Install helper and trimming (the tool picker).** Before you add an MCP server, plugin or skill, AI Guardian checks that it's safe, explains what it brings (every tool and skill, in plain words, grouped by risk), and lets you install all of it or only what you need. For what's already installed, it suggests removing tools and skills you never use, and removes them only when you say yes. It works in Claude Code and in `guardian ui`.
2. **Guard every destructive action.** Beyond SQL, AI Guardian asks before destructive shell commands: deleting files, rewriting git history, and deleting cloud and infrastructure resources.
3. **Undo.** Before a destructive action the user approves, AI Guardian saves what's about to be lost, where it can. `guardian undo` brings it back.

## Non-goals

- No cloud service and no accounts. Everything runs locally, as in v1.
- No agents other than Claude Code in this release.
- No pretending: when an action can't be undone, AI Guardian says so instead of offering undo.
- No editing third-party plugin files in place.

## Anti-goals (a failure even if it works)

- **Too many prompts.** People will uninstall it. Reads and harmless commands stay silent.
- **Undo that silently fills the disk** or makes ordinary commands slow.
- **The helper removing anything without an explicit yes.**
- **Claiming token savings we haven't measured.**

## What Claude Code allows (checked in its docs on 30 Dec)

- **A single MCP tool can be denied** with `permissions.deny: ["mcp__<server>__<tool>"]`. A bare-name deny removes a tool from Claude's context. The docs don't say whether a single MCP tool deny does the same, so **we test that before claiming any token saving**.
- **Plugins are all or nothing** (`enabledPlugins`). One skill inside a plugin can't be switched off: `skillOverrides` doesn't apply to marketplace plugin skills. The docs give two different syntaxes for a `Skill(...)` deny rule, so it needs testing.
- **No hook fires when you add an MCP server or install a plugin.** The install helper has to be our own entry point.
- **Transcript files are an internal format** that changes between releases. We don't parse them; AI Guardian records usage itself.

## Approaches considered

**Install helper: how a user's choice is enforced**
- A. **Settings deny rules for MCP tools; a "skills only" install for plugins** (copy the chosen skills into `~/.claude/skills/`). *Chosen.* It uses Claude Code's own mechanisms, it's reversible, and the copied skills keep a record of where they came from so they can be updated.
- B. Block unchosen tools in our hook. This works for any tool, but Claude still sees the tools, so there's no token saving. We keep it only as a backstop for tools a deny rule can't express.
- C. Wrap every MCP server in our proxy, which filters the tool list (the code exists from v0.1). This gives real context savings, but changes how servers start and adds a moving part to every call. Deferred; we may revisit it if A doesn't save tokens.

**Unused detection**
- Our hook logs each MCP tool and skill used. To do this, the hook matcher adds `Skill`, and logs from non-database tools record only the name and time, never the content. *Chosen.* The alternative, parsing transcripts, is unstable by Anthropic's own docs.

**Undo storage**
- Saved by kind, with limits (below). *Chosen.* The alternative, whole-database or whole-folder snapshots, is too slow and too big.

## The design

### 1. Install helper and trimming
- **Entry points:** `guardian add <mcp server | plugin | skill path or URL>`, `/ai-guardian:add`, and an "Add something" panel in `guardian ui`.
- **Safety check, without running anything:**
  - Reuse `review.py`, `inventory.py` and `check.py`.
  - Report the publisher or source, the secrets and environment it asks for, the commands it would run, and known risky patterns (shell access, network calls, prompt-injection text in descriptions).
  - The result is a short summary: ✓ / ⚠ / ✗ for each point.
- **What it brings:**
  - **MCP tools:** to list the tools, the server must be started. Starting a third-party server runs its code, so AI Guardian asks first ("Start it once to list its tools?"). It uses `discovery.py`'s time-limited listing, with no secrets passed. If you say no, it uses the server's documented tool list where we know it, or skips this step.
  - **Plugins and skills:** read from the files, without running anything.
  - Each tool or skill gets one plain sentence and a risk group (reads / changes / destructive / runs commands / sends data out), using v1's tool knowledge where it exists.
- **Choose:**
  - **All:** install as normal.
  - **Pick:** a checklist.
  - **Describe:** "I only query data" maps to a preset; it doesn't call an AI service.
- **Apply:** MCP: add the server plus deny rules for the unchosen tools. Plugin with some skills chosen: install those skills alone. Every change shows a preview first and can be reversed with `guardian add --undo`.
- **Trimming what's installed:**
  - `guardian tidy` (also in the UI) lists tools and skills unused in the last N days (default 14). Usage comes from our own log, so the list is only as old as AI Guardian's install, and it says so.
  - It removes them only after a per-item yes, and every removal can be reversed.
- **Self-protection:** an *agent* running `guardian add`, `guardian tidy` or `guardian undo` asks, as in v1.

### 2. Guard every destructive action
The same three outcomes as v1, now for shell commands, with the same parsing.

| Action | Examples | Outcome |
|---|---|---|
| Deleting files | `rm -r`/`rm -rf` on a directory or a glob, `find … -delete`, `git clean -fdx` | ask ⚠ (for paths outside the project or `~`, ⚠ plus a stronger message) |
| Rewriting git history | `git push --force`/`-f`, `git reset --hard`, `git branch -D`, `git checkout -- .`, `git stash drop/clear` | ask ⚠ |
| Infrastructure | `terraform destroy`, `terraform apply -destroy`, `kubectl delete`, `helm uninstall`, `docker system prune -a`, `docker volume rm` | ask ⚠ |
| Cloud | `aws s3 rm --recursive`, `aws s3 rb`, `gcloud … delete`, `az … delete`, `vercel remove`, `supabase projects delete`, `neonctl projects/branches delete`, `fly apps destroy` | ask ⚠, and "undo isn't possible" |

- **Silent:** ordinary `rm file.txt`, and anything inside `/tmp`, `node_modules`, build outputs, or the paths the user marks as scratch (`guardian scratch add`), which is the same idea as v1's development marks.
- **Strict mode** blocks these too, except in scratch paths.

### 3. Undo
Before an approved destructive action runs, AI Guardian saves what's about to be lost, where it can:

| Kind | What's saved | Cost |
|---|---|---|
| Postgres `DROP`/`TRUNCATE`/unfiltered `DELETE`/`UPDATE` | `pg_dump` of the affected tables only, run with the same connection details the command uses. If that isn't possible, it says "no backup". | Seconds for normal dev tables |
| Deleting files | A copy of the files in AI Guardian's backup folder (a clone where the filesystem supports it, which costs almost no space) | Disk space, usually small |
| Git history | A saved ref to the old commit (`refs/ai-guardian/…`) | A few bytes |
| Cloud and infrastructure | Nothing: the prompt says "can't be undone" | – |

- **When it saves:** our hook decides before the command runs. The backup runs when the user approves, using a PreToolUse hook step (for commands AI Guardian asked about) that the hook calls before returning. Details are left to the plan.
- **Limits:**
  - Backups over 1 GB ask first ("back it up, or go ahead without a backup?"). The limit can be changed.
  - Backups are kept for 7 days and up to 5 GB in total, oldest removed first. Both can be changed.
- **Disk, not memory:** backups are written to disk under AI Guardian's folder, never held in memory.
- **Commands:** `guardian undo list` (what's saved, when and its size), `guardian undo <id>` (restore, with a preview first), and `guardian undo clean`. These are also in the UI.

## What success looks like
- A user can add a server and keep only the tools they need in under a minute, and see exactly what was changed.
- A destructive shell command never runs without a prompt in the real-world harness (extended with shell scenarios).
- An approved `DROP TABLE` or `rm -rf` on a dev project can be restored with one command.
- Ordinary sessions see no more prompts than v1.

## Left to the plan or the builder
- The exact preset list for "describe what you need".
- Where the backup step runs in the hook flow.
- The UI layout of the new panels.

## Tests needed before claiming anything
- Whether a single-tool MCP deny removes the tool from Claude's context, measured.
- Which `Skill(...)` deny syntax works.
