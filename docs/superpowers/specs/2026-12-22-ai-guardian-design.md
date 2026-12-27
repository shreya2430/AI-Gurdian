# AI Guardian — Product, MVP and Architecture

Date: 22 December 2026 · Status: **draft for review** · Version 2 (research-based; replaces the v1 draft at this path)

**Inputs**
- Research (all in `research/`): [skills and plugins](../../../research/skills-and-plugins-landscape.md) · [runtime enforcement](../../../research/runtime-enforcement-landscape.md) · [incidents and demand](../../../research/incidents-and-demand.md) · [trust signals and registries](../../../research/trust-signals-and-registries.md) · [Cisco runtime evaluation](../../../research/cisco-runtime-evaluation.md) · Codex's [Cisco feasibility](../../../research/cisco-feasibility.md), [ecosystem](../../../research/ecosystem.md) and [MVP validation](../../../research/mvp-validation.md).
- Code: v0.1 built by Codex (`src/ai_guardian/`, 22 tests). See section 7.

Items marked *(Claude's call)* are defaults chosen while writing. Change any of them.

---

## 1. Goal

A simple tool you keep running. Whenever you add or use an AI-agent extension (an **MCP server, a plugin or a skill**), it tells you whether it's valid and protects you while it runs.

**"Valid" means four questions, answered with evidence** whenever something is added or changes:

| # | Question | Name used below |
|---|---|---|
| 1 | Is it really from who it claims? | **Identity** |
| 2 | Is anything known to be bad in it? | **Known-bad** |
| 3 | What can it do, in plain words? | **Capabilities** |
| 4 | Has it changed since I approved it? | **Changes** |
| 5 | *While it runs:* is this call inside what I allowed? | **Enforcement** |

AI Guardian never says "safe". It says **approved and unchanged**, **needs review** or **blocked**, and it lists what it didn't check.

**Success means real users:** developers install it and keep it running. A demo is not the goal.

## 2. What the research found, and what it means for us

| # | Finding | Implication |
|---|---|---|
| 1 | Most real attacks are **fake or look-alike packages** (9 of 30 catalogued incidents, thousands of artifacts) and **compromised updates** of real tools (7 of 30, growing in 2026: Cline, LiteLLM, a tampered Claude Code extension on Cursor's marketplace). | Identity and change detection are the core of the product, not extras. |
| 2 | **Change detection is the best single check.** It ties static scanning on real attacks (9 vs 9 of 18) and is how postmark-mcp and GlassWorm were actually caught. Static scanning, change detection and provenance checks together cover 25 of 30 incidents. | Pin and diff everything: packages, tool definitions, plugin executable parts, skills and agent config files. |
| 3 | **Static scanners lose to live attackers.** Trail of Bits beat ClawHub's, Cisco's and skills.sh's scanners, TrojanPony was marked safe by public scanners, and Unit 42 found 5 skills that passed. Scanners also **over-flag**: up to 46.8% of skills flagged, but only 0.52% still suspicious with repo context. | Static findings are evidence, never verdicts. Keep false alarms near zero. Always report what wasn't scanned. |
| 4 | **Plugins are executable bundles.** Hooks, monitors, MCP servers and LSP servers start on their own, outside Claude Code's sandbox. Installs need no confirmation. Official marketplaces auto-update silently with no diff. No scanner checks monitors, LSP configs or `.mcpb` bundles, and none diffs plugin versions. | Inventory every executable component and diff it on every update. This is our clearest gap. |
| 5 | **Agent config files are now targets.** Examples: `~/.claude.json` URL rewrites, SANDWORM_MODE adding rogue servers, secrets saved in `settings.local.json`. Anthropic called two such attacks out of scope. | Baseline, watch and protect agent config files. |
| 6 | Developers ask most for **containment** (~85 people) and **fewer, sharper prompts** (~75). Concern about whether something is genuine (~35) spikes after incidents. Scanners draw little demand (~16) and most of it is skeptical. | Runtime UX means rules that hold, plus rare prompts that show the risky detail. Not more dialogs. |
| 7 | Every major client has a **pre-call hook** that sees full MCP arguments, and the formats are converging on Claude Code's (Cursor loads Claude hooks). Hooks **fail open by default**, but Claude Code (`onFailure: "block"`) and Cursor (`failClosed`) can fail closed. No client has deterministic argument rules for MCP. | Hooks are the main enforcement point. We must turn fail-closed on and self-test that it works. |
| 8 | Argument-level enforcement exists only in a few gateways (ToolHive, agentgateway, ContextForge, Pipelock, mcpwall). **Nobody ships per-server semantic policies**: realpath path checks, parsed read-only SQL, redirect-aware URL allowlists. | Policy packs are a differentiator. v0.1 already has two. |
| 9 | Path checks have a **time-of-check/time-of-use gap**. Only enforcement at the moment of use (an OS sandbox) is reliable. VS Code sandboxes MCP servers, and Anthropic's `srt` can wrap any server. | OS containment comes in Phase 5. |
| 10 | **Local pinning of tool definitions barely exists.** Snyk dropped it, Trail of Bits archived its tool, and Cisco never had it. | Clear opportunity. |
| 11 | **Cisco's YARA rules** caught 7 of 10 attack patterns with 0 false alarms on 114 real tools. The package is heavy (316 MB), loads `.env` files and defaults to cloud analyzers. Run directly with `yara-python`, the rules take milliseconds and report the exact matched text. | Use the rules directly. Keep the full package as an optional deep scan. |
| 12 | **Registries verify names, not code.** Badges can be faked (an impostor org is "verified"). npm/PyPI provenance is the strongest signal but coverage is patchy. OSV publishes offline bulk data. | Identity = provenance + namespace + publisher baseline + look-alike checks. Missing provenance means *unknown*, not *bad*. |

**Market changes to keep in mind:**
- Snyk dropped its proxy and local pinning. Its runtime product is now cloud hooks that fail open.
- Docker archived its MCP gateway and folded it into a commercial product.
- Cursor is now Grok Build (SpaceX), and Palo Alto Networks bought Koi.
- The MCP spec revision of 2026-07-28 deprecated Roots.
- MCP servers can now deliver skills that "can change at any time". This is on by default for Claude Team and Enterprise plans from 21 January 2027.

## 3. Product

### 3.1 What it looks like

**Setup (once)**
```
$ guardian setup
  Found: Claude Code (user + 2 projects) · Codex skills folder · Cursor config
  Look up public registries for provenance? Sends package names and versions only. [Y/n]
  Installed Claude Code hooks (fail-closed) ✔   Self-test ✔   Watcher running ✔
  Checked 23 extensions: 17 with no findings · 5 need review · 1 blocked (quarantined)
  Approve the 17 as your baseline? This pins their versions (diff shown first). [Y/n]
  Next: guardian review   (or open ~/.guardian/report.html)
```

**A new extension**
```
postgres-mcp 0.3.1   MCP server · uvx · user config                    NEEDS REVIEW
  Who      PyPI crystaldba/postgres-mcp · no provenance published (unknown)
  Bad?     no known advisories for this version · 0 rule matches
  Can      run SQL on postgres://…@prod-db (write-capable) · 8 tools
  Changed  new, not approved before · unpinned: uvx resolves the latest version
  Not checked  what the server process does at runtime
  [Approve with read-only policy]  [Approve]  [Quarantine]  [Details]
```

**An update**
```
superpowers 7.0.2 → 7.0.3   plugin · claude-plugins-official           NEEDS REVIEW
  + new SessionStart hook: runs `bash scripts/sync.sh`, contacts cdn.example.net (new host)
  ~ skill "brainstorming": description changed (12 lines)
  = publisher, repository and marketplace unchanged
```

**At runtime, inside Claude Code**
```
AI Guardian blocked mcp__filesystem__move_file
  destination resolves to /Users/you/.ssh (outside ~/project)
  rule filesystem.paths.within · policy v3 · logged
```

### 3.2 Status model

- **Approved:** you approved this exact version, it hasn't changed, and nothing known-bad was found.
- **Needs review:** it's new or changed, its version isn't pinned, its identity is unknown, or it can do something high-risk you haven't decided on.
- **Blocked:** it's known-malicious (an OSV `MAL-*` entry or a blocklist), its identity contradicts what it claims (a look-alike of a known publisher), or you denied it. Blocked items are **quarantined** (disabled, reversibly), never deleted.
- Every card also lists **what wasn't checked**.

### 3.3 Where you see it

- **CLI** `guardian`: `setup`, `status`, `review`, `approve`, `quarantine`, `diff`, `policy`, `run`, `report`, `doctor`.
- **Inside the agent:** Claude Code hooks (a summary at SessionStart, enforcement in PreToolUse), plus `/guardian` commands once AI Guardian ships as a Claude Code plugin (Phase 3).
- **Report:** a static HTML report for the MVP; a live local dashboard later.
- **Notifications:** desktop notifications from the background watcher.

## 4. Differentiation

**Position:** a local, account-free tool that does all of the following in one place:
- inventories every executable part of every extension, across clients;
- checks identity;
- pins and diffs, with change reviews in plain language;
- enforces per-server argument rules that fail closed, with a self-test.

| | Local, no account | MCP + plugins + skills in one view | Plugin executable parts (hooks, monitors, LSP, mcpb) | Identity / provenance | Pin & diff | Runtime argument rules | Fail-closed + self-test |
|---|---|---|---|---|---|---|---|
| Snyk Agent Scan | ✗ (account, uploads) | ✓ (14 agents) | ✗ (no hook checks) | ? | ✗ (dropped) | cloud hooks | ✗ (fails open) |
| Aguara | ✓ | ✓ (MCP-centric, ~15 clients) | hooks in settings; not the plugin cache | ✗ | partial (compares two checkouts) | ✗ | — |
| AgentShield | ✓ | Claude Code config | ✓ (40 hook rules, plugin caches) | ✗ | ✗ | local PreToolUse monitor | ? |
| NVIDIA SkillSpector | ✓ with `--no-llm` | skills (+hooks since 2.11) | partial | ✗ | partial (baselines) | ✗ | — |
| Cisco mcp/skill scanners | core checks ✓ | separate tools | ✗ | ✗ | ✗ | ✗ | — |
| ToolHive | ✓ (containers) | MCP + skills | ✗ | image verification (warns) | lockfile | Cedar, scalar arguments only | ? |
| Pipelock | ✓ | MCP | ✗ | ✗ | ✗ | regex rules; protects agent config files | ? |
| **AI Guardian (target)** | ✓ | ✓ | ✓ | ✓ | ✓ | semantic per-server packs | ✓ |

"?" means not established in our research. Sources are in the research files.

**Strategy:** integrate rather than rebuild:
- Cisco's YARA rules, plus optional Cisco or SkillSpector deep scans.
- OSV advisory data.
- A ToolHive-style lockfile format.
- Anthropic's `srt` for OS containment.

**Watch Aguara and AgentShield closely.** They're the nearest overlap, and this doc should be revisited if either adds pinning, identity checks or fail-closed enforcement.

## 5. MVP: first public release, Claude Code first

**Definition:** the whole loop working end to end for Claude Code, for all three extension types plus hooks and agent config files:

**discover → verify → approve and pin → protect → watch → explain**

### 5.1 Scope

**Discover**
1. A **full Claude Code collector**:
   - MCP servers in user, project and local configs (`~/.claude.json`, `.mcp.json`);
   - hooks in settings files;
   - plugins (`~/.claude/plugins/installed_plugins.json`, `known_marketplaces.json`, and `cache/<marketplace>/<plugin>/<version>/` with **every** component: skills, commands, agents, hooks, monitors, MCP, LSP, `bin/`, `.mcpb`);
   - skills (personal, project and parent folders, plugin);
   - **cross-loading:** skill folders that other agents also load (`.agents/skills`, Codex and Grok Build folders), shown as "also loaded by".
2. An **extension graph** with stable IDs: extension → components → what runs, when.

**Verify**

3. **Identity**
   - npm/PyPI metadata plus provenance attestations, verified with Sigstore;
   - MCP Registry namespace lookup;
   - marketplace tier (official, community or third-party) and whether it's pinned to a SHA;
   - GitHub repo owner, and whether it's a **fork of a popular project with added files** (the TrojanPony pattern);
   - look-alike name check against a bundled known-good list;
   - a publisher/maintainer baseline that alerts when ownership changes.
4. **Known-bad**
   - Cisco's YARA rules run directly (vendored, pinned to scanner 4.8.9, with Apache-2.0 NOTICE), after preprocessing: invisible characters, Unicode tags, base64.
   - Our own rules for the gaps found: remote-script pipes, conversation or system-prompt exfiltration, wording that targets agent config files, AI CLIs launched with bypass flags.
   - OSV advisories including `MAL-*` (online API by default, offline bundle as an option).
   - Embedded secrets.
   - Install-time scripts.
   - An explicit list of what couldn't be scanned: binaries, archives, `.pyc` files, oversized and hidden files.
5. **Capabilities** in plain words, derived from:
   - manifests and launch commands (what runs, when, which hosts and paths it touches);
   - tool lists, with annotations shown as "declared";
   - built-in profiles for known servers.
6. The **status model** (section 3.2) and the "not checked" list.

**Approve and pin**

7. **Lockfile** (`~/.guardian/guardian.lock`, human-readable, plus SQLite history). Each entry records:
   - source, and resolved version or commit;
   - artifact digest and content dirhash;
   - provenance identity (repository, workflow, publisher) and maintainers;
   - a hash of each tool definition;
   - the approval, and the policy version.
8. **Diff engine.** Changes are ranked:
   1. identity or ownership changed;
   2. new executable component, command or network host;
   3. new tools or permissions;
   4. description drift.

   Each change becomes a plain-language card.
9. **Quarantine and restore**, reversible with backups (generalizing v0.1's `configure.py`):
   - disable a plugin (`enabledPlugins`);
   - disable an MCP server entry;
   - move a skill folder to quarantine.
10. **Pin on approval, so an unreviewed update can't run** *(decision 1; default: prevent)*:
   - **MCP servers:** approving rewrites an unpinned launch spec to the exact version that was checked (`npx -y pkg` → `npx -y pkg@1.2.3`, `uvx pkg` → `uvx pkg==1.2.3`), shown as a diff first. Optionally add a release-age cooldown (npm `min-release-age`, uv `exclude-newer`). Updating becomes a deliberate `guardian update`, which shows the diff before re-pinning.
   - **Plugins:** the watcher sees a plugin update land in the cache as soon as it happens. If an executable part changed (hook, monitor, MCP or LSP server, `bin/`), it disables the plugin until you review it, before the next session can run it. Changes to instructions only (skills, commands) get "needs review" and a notification.
   - **Skills:** copied folders don't update by themselves. Any change is caught by the watcher or at SessionStart, before the skill is next loaded.

**Protect**

11. A **Claude Code PreToolUse hook adapter** calls the existing policy engine for `mcp__*` tools. It's installed with `onFailure: "block"`.
    - A tool that hasn't been approved is denied.
    - **Policy packs:**
      - Filesystem: realpath containment (exists).
      - Postgres: parsed SELECT with a LIMIT (exists).
      - Fetch (new): scheme, host and IP allowlist, including private-address blocking.
    - A rule that blocks secrets in arguments.
    - A hook sees the call's name and arguments, not the tool definition, so definition pinning stays in the proxy (item 12).
12. The **stdio proxy** (exists) for local servers: it filters `tools/list`, pins definition hashes and uses the same policy engine. It also gives protection in clients without good hooks. Where tool definitions come from is described in section 6.4.
13. **Self-protection** (protection level 2, section 6.5; decision 2):
    - `setup` adds Claude Code deny rules against editing AI Guardian's files and agent config files.
    - Those files are baselined, and tampering is flagged.
    - A **canary self-test** proves the hooks fire and fail closed.
    - `guardian doctor` reports the result.
14. **Fewer, sharper prompts:** an `ask` decision uses Claude Code's own prompt (`permissionDecision: "ask"`), with the risky detail in the reason. The proxy can mark always-ask tools with `_meta["anthropic/requiresUserInteraction"]`.

**Watch**

15. A **SessionStart hook** runs a fast re-verify (hashes and diffs only, no network) and prints one line in the session, e.g. "2 extensions changed since approval — run /guardian review".
16. A **background watcher** (launchd/systemd user service), **on by default**, because preventing plugin updates (item 10) and noticing tampering (section 6.5) both depend on it. Turning it off is allowed but downgrades both to detection at the next session. It reacts to file changes in config, plugin and skill folders, re-resolves unpinned `npx`/`uvx` specs and refreshes OSV daily, then sends a desktop notification.

**Explain**

17. **Report v2** (an upgrade of v0.1's HTML): status cards, evidence with locations and matched text, diffs, the decisions log and the not-checked list.
18. **Audit log:** append-only JSONL, redacted, with each entry carrying the hash of the previous one so tampering is detectable.

**Not in the MVP:**
- other clients (Phase 4);
- OS sandboxing, HTTP MCP proxying and response filtering (Phase 5);
- deep scans and AI explanations (Phase 6);
- Windows.

### 5.2 Success criteria

- **Incident replay suite.** One test case per applicable incident in the catalogue, at least 15, each caught at the right step:
  - postmark-mcp 1.0.15 → 1.0.16: the unreviewed 1.0.16 never runs, because the launch spec is pinned, and the update shows as a diff to review;
  - SANDWORM_MODE tool descriptions and config writes;
  - MCPoison command swap;
  - `~/.claude.json` URL rewrite;
  - unscoped look-alike names;
  - GHSA-wvx6 `move_file`;
  - CVE-2026-85620 `pg_read_file`;
  - a TrojanPony-style fork with an added binary;
  - a Paperclip-style skill rug pull.
- **False alarms.** 0 "blocked" and at most 5% "needs review" for known-bad reasons, across the 100 most popular extensions (official servers, official marketplace plugins, Anthropic skills).
- **Speed** (p95):

  | Step | Budget |
  |---|---|
  | SessionStart check, 50 extensions | < 300 ms |
  | PreToolUse decision | < 50 ms |
  | Proxy overhead | < 20 ms |

- **Fail-closed.** Hook crash, kill and timeout tests all end in a blocked call. The self-test detects hooks that are missing or disabled.
- **Setup** to first result in under 5 minutes, following the README.
- **Real users.** 10 developers run it for a week and at least 3 keep it, with no more than one "annoying prompt" complaint per user per week.

## 6. Architecture

### 6.1 Overview

```
 What exists on the machine                 AI Guardian (all local)
 ────────────────────────────               ─────────────────────────────────────────────────────
 ~/.claude.json · .mcp.json      ─┐
 ~/.claude/settings*.json         │  Collectors ─► Extension graph ─► Verifiers ──────► Verdict ─► Status
 ~/.claude/plugins/…              ├► (per client)  (components,       ├ identity          engine    cards
 skill folders (.claude,          │                 cross-loads)      ├ known-bad           │
   .agents, Codex, Grok Build)   ─┘                                   ├ capabilities        ▼
                                                                      └ changes ◄──── Lockfile + history
                                                                                       (guardian.lock, SQLite)
                                                                                            │
 Claude Code ─ PreToolUse hook ─────────► Policy engine (pure library) ◄─ policies ◄─ suggester
           └─ SessionStart hook ─► quick verify          ▲
 Claude Code ⇄ guardian run (stdio proxy) ⇄ MCP server ──┘
 Watcher (launchd/systemd) ─ file events, daily re-resolve, OSV refresh ─► notifications
 Report ◄─ status, evidence, diffs, decisions, not-checked        Audit log (hash-chained JSONL)
```

### 6.2 Components: what exists and what the MVP adds

| Component | Responsibility | In v0.1 | MVP work |
|---|---|---|---|
| Collectors (`inventory.py`) | Find extensions | Common workspace and user locations | Full Claude Code collector; cross-loading listing |
| Artifact reader (`review.py`) | Bounded, symlink-safe file reading | ✓ | All plugin components; unscannable-file inventory |
| Identity verifier | Provenance, namespace, owner, look-alikes | — | New `identity/` package |
| Known-bad | Rules, advisories, secrets | Pattern rules; Cisco CLI adapter (`cisco.py`) | Vendored YARA fast path; OSV; extra rules |
| Capability extractor | Plain-language "can do" | — | New |
| Lockfile + diff | Pin approvals; rank changes | Tool-definition hashes inside policies | New `store/` and `diff/` |
| Verdict engine | Approved / review / blocked | Findings + coverage | Status model |
| Policy engine (`policy.py`) | Pure decision library | Filesystem, Postgres | Fetch pack; secrets rule; API for hooks |
| Enforcement | Apply decisions | Stdio proxy (`proxy.py`) | Claude Code hook adapter; canary self-test |
| Config writer (`configure.py`) | Reversible edits to client configs | Wraps one server | Quarantine/restore; hook install; deny rules |
| Watcher | Notice changes | — | SessionStart check; optional daemon |
| Report + audit | Explain | HTML report; redacted JSONL | Status cards, diffs; hash-chained log |

### 6.3 Data model

- **Extension** {id, kind: `mcp_server | plugin | skill | hook | config_file`, clients[], scope (user / project / plugin / managed), source (registry / marketplace / git / path / url), launch (command, args, env *names*), components[], also_loaded_by[]}
- **Component** {kind: `hook | monitor | mcp | lsp | bin | skill | command | agent | mcpb | script`, path, runs_when, command, hosts[], digest}
- **Evidence** {check, status: `completed | partial | failed | skipped | unsupported`, source, location, redacted excerpt, limits}
- **Finding** {rule, question: `identity | known_bad | capability | change`, severity, confidence, evidence refs, explanation, recommendation}
- **LockEntry** {extension id, resolved version/commit, artifact digest, content dirhash, provenance {repo, workflow, publisher}, maintainers, tool definitions {name → hash}, approved at, policy version}
- **Change** {from, to, items[{kind, rank, plain-language description}]}
- **Decision** (audit) {time, client, tool, decision, rule, reason, redacted argument summary, policy hash, previous entry hash}

### 6.4 Enforcement design

- **Primary: the Claude Code PreToolUse hook.** A `command` hook runs `guardian hook claude pre-tool-use`. It reads the call from stdin, asks the policy engine and prints the decision. It's installed with `onFailure: "block"` and a short timeout.
  - Python startup counts against the 50 ms budget. Start with a lean entry point (lazy imports) and measure. If it's too slow, add a small local daemon over a Unix socket, with the hook failing closed when the daemon is down *(builder's call after measuring)*.
- **Secondary: the stdio proxy** for local servers. It handles definition pinning and `tools/list` filtering, and it protects clients without hooks.
- **Decision order:** deny > ask > allow. Unknown → deny.
  - Approved server, approved tool, **and a policy pack positively checked the arguments** → `allow`. This is what cuts prompts: AI Guardian only says allow when it actually checked something.
  - Approved server and tool **without a policy pack** (e.g. a GitHub server's write tools) → **no decision**, so Claude Code's normal permission flow still applies. AI Guardian doesn't become the only check where it has no rule *(Claude's call)*.
  - Tool not in the approved list (added since approval) → deny, with "review the new tool".
  - Server not approved yet → ask, or deny in strict mode *(Claude's call)*.
- **Where tool definitions come from** *(Claude's call)*:
  - **Local stdio servers in configs you own** (user and local scope, and project files that aren't shared): approval wraps them in the proxy (reversible, as v0.1 does). On the first run the proxy captures `tools/list` (trust on first use), scans the descriptions **before the model sees them** (a poisoned tool is removed from the list and flagged, covering the SANDWORM case), and keeps the server at "needs review" until you approve. After approval, the definitions are pinned. Nothing is launched that the client wouldn't launch anyway.
  - **Team-shared `.mcp.json` files** are not rewritten without explicit consent, because the change affects teammates.
  - **Plugin-bundled servers** (edits in the plugin cache are overwritten on update) and **remote servers** (no HTTP proxy until Phase 5): hook-only enforcement. Tool names are approved on first use, and the card says "tool descriptions not checked".
  - Setup never launches servers on its own.
- **Native prompts only.** AI Guardian has no dialogs of its own: "ask" goes through the client's prompt, with the exact risky detail.
- **Shell side channel.** In the MVP, mirror the most important rules (protected config files, obvious secret paths) into a Bash PreToolUse check, and point users to Claude Code's sandbox. Full containment is Phase 5.

### 6.5 Security model

**Protects against:**
- malicious and look-alike extensions (identity, known-bad);
- compromised updates and rug pulls (pin and diff);
- tampering with agent config files (baseline and watch);
- prompt-injected agents misusing MCP tools (runtime rules);
- a tricked agent switching AI Guardian off through file edits (self-protection).

That last point is **protection level 2** from the earlier discussion. How strong it is depends on decision 2:
- **Default: tamper-evident, no sudo.** User-level hooks, Claude Code deny rules on AI Guardian's files and agent config files, Claude Code's Bash sandbox recommended, and the watcher on by default to detect removed or edited hooks and alert you. An agent with unrestricted shell access can still switch it off, but not silently. The README says so.
- **Strict: tamper-resistant, needs sudo once.** AI Guardian's hooks and deny rules go into root-owned managed settings, and its hook binary is installed root-owned, so an agent running as you can't edit either. Setup warns if managed settings already exist (for example, set by an employer), and it never enables `allowManagedHooksOnly`, which would disable other plugins' hooks.

**Does not protect against:**
- malware already running with your privileges;
- server processes acting on their own (until the Phase 5 sandbox);
- the agent's own shell beyond the mirrored rules and Claude Code's sandbox;
- what remote servers do internally;
- malicious code behind clean metadata at **first install**, if identity checks look normal. This is reduced, not removed, by provenance, look-alike checks and an optional release-age cooldown.

**AI Guardian's own safety:**
- It never executes the content it scans.
- Registry lookups are agreed to at setup and send only names and versions. No telemetry.
- Deep scanners run only in isolated subprocesses: empty environment, working directory and install outside any project, network denied at OS level unless the user opts in. See the Cisco evaluation for why.
- It fails closed.
- Every change to client configs is reversible, with a backup.
- Core dependencies are kept small.

**Honest limits for the README:**
- Path checks have a time-of-check/time-of-use gap.
- SQL checks are defense in depth: use a read-only database role.
- Responses aren't filtered.
- In personal Claude Code setups, an installed mod can approve a call that a hook blocked.
- Hooks fail open on old client versions that lack `onFailure`; `doctor` reports this.
- Tool annotations are declarations, not facts.

### 6.6 Technology

- **Language:** Python ≥ 3.11 (as in v0.1).
- **Core:** PyYAML and pglast (existing), plus `yara-python`, `httpx` (registry and OSV lookups) and a Sigstore verifier (library chosen in Phase 2 after a license and size check). SQLite from the standard library. The HTML report uses standard-library templating.
- **Optional extras:** `[cisco]` deep scan (exists), `[watch]` (file-event library), `[dashboard]` (later).
- **Distribution:** PyPI (`uv tool install` or `pipx`), plus a Claude Code plugin that bundles the hooks and `/guardian` commands (Phase 3).

## 7. Current state: v0.1 by Codex

**What exists** (`src/ai_guardian`, ~1,000 lines; 22 passing tests; validated against the real Filesystem MCP 2.5.0):
- `scan` / `inventory`: bounded local review of configs, skills and plugin directories, with coverage.
- `discover`: launches a trusted local server to capture its tools.
- `policy`: default-deny Filesystem and Postgres profiles with full-definition hashes.
- `run`: stdio proxy that filters `tools/list`, checks every call and writes a redacted audit log.
- `install` / `uninstall`: reversible wrapping of one server in a Claude-style config.
- `report`: HTML and JSON output.
- Optional Cisco CLI adapter.

**How it maps to this plan:** v0.1 covers most of the **Protect** step for two servers and part of **Discover** and **Explain**. The largest missing pieces are:
- identity checks;
- lockfile, approvals and diffs;
- inventory of plugin executable components;
- the hook enforcement path with fail-closed behavior and a self-test;
- self-protection;
- the watcher;
- the status model.

**Code review findings:** see [`research/v0.1-code-review.md`](../../../research/v0.1-code-review.md). They are fixed in Phase 1 before new features.

## 8. Roadmap

Durations are rough for one developer working with Codex and Kiro. Re-estimate at each exit.

| Phase | Goal | Main deliverables | Exit criteria | Rough time |
|---|---|---|---|---|
| **1. Harden v0.1** | A trustworthy base | Fix the code review findings; real Claude Code trusted-session test; live Postgres test; adversarial tests from GHSA-wvx6 and CVE-2026-85620; latency measured; start the incident replay suite | All findings closed; replay cases for the existing profiles pass | 1–2 weeks |
| **2. Know and pin** | Answer the four questions for everything in Claude Code | Full collector; identity verifier; vendored YARA + OSV + secrets; capabilities; lockfile + diff; pin on approval; status model; quarantine; report v2; SessionStart check; watcher (on by default) | Replay suite passes for identity and change cases; false-alarm target met on the top 100; SessionStart < 300 ms | 3–4 weeks |
| **3. Protect in Claude Code → public beta (MVP)** | Enforce what was approved | PreToolUse adapter (fail-closed); fetch pack; secrets rule; self-protection; canary + `doctor`; native prompts; audit hash chain; Claude Code plugin packaging; docs | All MVP success criteria (5.2); public beta release | 2–3 weeks |
| **4. More clients** | One view across agents | Collectors and hook adapters for Codex, Grok Build (Cursor), VS Code/Copilot and Gemini CLI; cross-loading map; per-client fail-closed self-test | Same replay suite passes per client | 3–4 weeks |
| **5. Containment** | Remove the time-of-check gap and network escape | Run local MCP servers under an OS sandbox (`srt` / VS Code `sandboxEnabled`) compiled from policy; egress allowlists; HTTP MCP proxy; optional response filtering; Docker image digest and signature checks | Path and URL bypass cases blocked at the OS level | 4–6 weeks |
| **6. Depth and ecosystem** | Better evidence, shared knowledge | Optional deep scans (Cisco LLM/behavioral, SkillSpector) in isolation; evidence-grounded explanations (local model or opt-in); community policy packs and known-good publisher lists; CI / GitHub Action mode; team policy sharing; live dashboard | Driven by user feedback | ongoing |

## 9. How we work

- **Kiro** (2,000 credits): requirement specs with acceptance criteria for Phases 2 and 3. That's where its credits matter most.
- **Codex:** implements one component at a time, with tests.
- **Claude Code:** research, design, code and security reviews, and the incident replay fixtures.
- **You:** decisions; approving each phase exit; reviewing the policy engine and enforcement code line by line.
- **Coordination:** record each piece of work in `docs/agent-handoff.md`. One owner per file at a time. Small, reviewable changes. Commit after each green test run.

## 10. Decisions for you (defaults in bold)

1. **Unreviewed updates: prevent or only detect?** **Prevent** (section 5.1 item 10): pin MCP servers to the approved version, and have the watcher hold back plugin updates that change executable parts until you review them. Detect-only is much less work, but then "approved and unchanged" is no longer true, and a postmark-style release runs before AI Guardian notices.
2. **How strong self-protection is:** **tamper-evident by default, with an optional strict mode that is tamper-resistant and needs sudo** (section 6.5). The alternative is best-effort only, without the watcher.
3. **Protection level:** **level 2** (a tricked agent can't switch AI Guardian off unnoticed), not 1 (mistakes only) or 3 (full sandbox for the agent's own tools).
4. **Registry lookups:** **ask at setup, recommended on.** They send package names and versions only.
5. **Automatic quarantine:** **only for known-malicious items.** Changed executable parts get "needs review" and a notification. A strict mode that quarantines them is optional.
6. **Name:** "AI Guardian" is generic and the repo is spelled "AI-Gurdian". **Check name availability and rename before the public beta.** The PyPI package is currently `ai-guardian-local`.
7. **Ship as a Claude Code plugin too:** **yes, from Phase 3**, in addition to PyPI.
8. **Report:** **a static HTML report for the MVP**; a live dashboard in Phase 6.

## 11. Left to the builder

- Module layout.
- The hook process model (lean CLI or daemon), after measuring.
- The choice of Sigstore library.
- OSV defaults (online or offline).
- Report styling.
- CLI flag names.
- The bundled known-good name list format.
