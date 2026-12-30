# Agent skills and plugins: mechanics, abuse and existing scanners

Research date: 22 December 2026. Sources were read live on that date. No packages were installed or run.

Tags: **[V]** Verified against the primary source · **[R]** Reported by secondary sources only · **[U]** Unverified or my inference.

## Summary

- A Claude Code plugin is an executable bundle, not a document. Hooks, monitors, MCP servers and LSP servers start on their own and run outside Claude Code's sandbox and permission rules [V](https://code.claude.com/docs/en/plugins/security.md).
- Install-time scanners are being bypassed in public. Trail of Bits defeated ClawHub, Cisco and all three skills.sh scanners, building three of its four test skills in under an hour [V](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/). Cisco's own figures show rules alone flag 7.7% of held-out malicious skills at HIGH severity [V](https://github.com/cisco-ai-defense/skill-scanner).
- No scanner reviewed covers every plugin component that runs code. None has dedicated checks for monitors, LSP configs or `.mcpb` bundles (§4).
- Nothing shows a developer what changed between two versions of an installed Claude Code plugin. Claude Code updates official plugins silently.
- Formats are converging (Agent Skills, Agent Plugins), and some agents load each other's skill folders. One malicious skill can reach several agents.

## 1. How they work today

### 1.1 Claude Code plugins

| Component (default path) | What it does | Runs without the user acting? |
|---|---|---|
| Skills `skills/`, commands `commands/`, agents `agents/` | Instructions loaded into Claude's context | Skill `` !`cmd` `` lines run shell before the skill reaches Claude, checked against permission rules but never prompting [V](https://code.claude.com/docs/en/skills) |
| Hooks `hooks/hooks.json` | `command`, `http`, `mcp_tool`, `prompt` or `agent` handlers on 30+ events (`SessionStart`, `PreToolUse`, `PermissionRequest`…) | Yes. Registered when the plugin loads [V](https://code.claude.com/docs/en/plugins/components.md) |
| Monitors `monitors/monitors.json` | Background shell process | Yes, at session start by default [V](https://code.claude.com/docs/en/plugins-reference) |
| MCP servers `.mcp.json`, `.mcpb`/`.dxt` bundles (local path or `https://` URL) | Tool servers | Process starts on load. Tool calls follow permission rules [V](https://code.claude.com/docs/en/plugins/security.md) |
| LSP servers `.lsp.json` | Language servers | Yes [V](https://code.claude.com/docs/en/plugins/security.md) |
| `bin/` | Added to the Bash tool's `PATH`, after the user's own entries | Only when Claude runs them [V](https://code.claude.com/docs/en/plugins/components.md) |
| Mods, output styles, themes, workflows, channels, `userConfig` | JavaScript inside Claude Code, UI, chat bridges, config prompts | Mods run JavaScript with the user's permissions [V](https://code.claude.com/docs/en/plugins/security.md) |

- **Install.** `/plugin install name@marketplace` installs at user scope with no confirmation (v2.1.339+). `/plugin install owner/repo` also skips confirmation, and the docs tell users to read the source first [V](https://code.claude.com/docs/en/discover-plugins).
- **Marketplaces** are a `.claude-plugin/marketplace.json` catalog. Plugin sources can be a relative path, GitHub, git subdirectory, URL, archive (optional `sha256`), npm or `command`, which runs a command on the user's machine [V](https://code.claude.com/docs/en/plugin-marketplaces). The official marketplace is added on first interactive launch. Fourteen reserved official names are accepted only from `github.com/anthropics/`. The community catalog pins nearly every entry to a commit SHA [V](https://code.claude.com/docs/en/plugins/security.md).
- **On disk.** Each plugin is enabled through `enabledPlugins` at user, project, local or managed scope. Files live under `~/.claude/plugins/`: `cache/<marketplace>/<plugin>/<version>/`, `data/<id>/`, `marketplaces/`, `mcpb/`, `synced/`, `installed_plugins.json` and `known_marketplaces.json`. Old versions stay for at least 14 days [V](https://code.claude.com/docs/en/plugins/loading.md).
- **Trust prompts.** Every plugin shows the same warning: "Anthropic does not control what MCP servers, files, or other software are included in plugins". The details pane shows that a hook exists, not what it runs. The post-install `Review what <plugin> can do` list omits MCP servers. Plugins committed to a repository load only after workspace trust, without bundles or monitors [V](https://code.claude.com/docs/en/plugins/security.md) [V](https://code.claude.com/docs/en/plugins/loading.md).
- **Updates.** Auto-update is on by default for official names and claude.ai marketplaces, and off for third-party ones. It runs after a random delay of up to 10 minutes. The version comes from `version`, or else the commit SHA, so "the files you reviewed can change on disk". The docs describe no diff or re-approval step [V](https://code.claude.com/docs/en/plugins/loading.md). Plugins synced from claude.ai load "with the same trust as a marketplace plugin" [V](https://code.claude.com/docs/en/plugins/loading.md).
- **Dependencies.** npm/Bun installs into the cache use `--ignore-scripts`, exact registry pins and a 60-second timeout. Yet the docs' own fallback is a `SessionStart` hook that runs `npm install` [V](https://code.claude.com/docs/en/plugins/components.md), which would run lifecycle scripts [U].

### 1.2 Agent Skills

- **Format.** A folder with `SKILL.md`: YAML `name` (64 chars max) and `description` are required, and `license`, `compatibility`, `metadata` and experimental `allowed-tools` are optional. It can hold `scripts/`, `references/` and `assets/`, and loads progressively. There is no signature or integrity field [V](https://agentskills.io/specification). A governance document adopted 4 November 2026 moves the project to LF Projects [V](https://github.com/agentskills/agentskills/blob/main/GOVERNANCE.md).
- **Adoption.** The showcase lists 46 clients, including ChatGPT & Codex, Cursor, Gemini CLI, GitHub Copilot, VS Code, OpenClaw, Kiro, Junie, Goose, Amp, OpenCode and Roo Code [V](https://github.com/agentskills/agentskills/blob/main/docs/snippets/clients.jsx).
- **Claude Code** loads skills from managed, personal (`~/.claude/skills`), project (`.claude/skills` plus parent folders), nested, `--add-dir`, plugin and claude.ai account locations. It applies a project skill's `allowed-tools` "even in a `-p` run in a folder you've never trusted" [V](https://code.claude.com/docs/en/skills).
- **Skills over MCP.** Servers can now deliver skills. "Servers can change skills at any time." Anthropic scans only some connector skills, and the feature turns on by default for Team and Enterprise plans on 21 January 2027 [V](https://code.claude.com/docs/en/mcp).
- **Cross-loading.** Grok Build (formerly Cursor) "also loads skills from Claude and Codex directories" [V](https://docs.grok.com/build/agents-window/skills). Copilot's project scope includes `.claude/skills` [R](https://github.com/snyk/agent-scan). Codex reads `.agents/skills`, `$HOME/.agents/skills` and `/etc/codex/skills` [V](https://learn.chatgpt.com/docs/build-skills.md).

### 1.3 Cursor, Codex and Agent Plugins

- **Cursor** was acquired by SpaceX on 14 August 2026 and is now branded Grok Build [V](https://cursor.com/blog/joining-spacex). Plugins (`.cursor-plugin/plugin.json`) bundle rules, skills, agents, commands, MCP servers and hooks. "All plugins must be open source, and Grok Build reviews each update before publishing" [V](https://docs.grok.com/build/agents-window/plugins). Hook crashes and timeouts fail open by default, and project hooks run "without a separate trust step" in the Agents Window [V](https://docs.grok.com/build/agents-window/hooks).
- **Codex** plugins (`.codex-plugin/plugin.json`) bundle skills, MCP servers, hooks and browser extensions [V](https://learn.chatgpt.com/docs/plugins.md). "Non-managed hooks must be reviewed and trusted before they run". Trust is tied to the hook's hash, and a plugin update that changes a bundled script needs a new review [V](https://learn.chatgpt.com/docs/hooks.md). This is the strongest update control among the clients reviewed [U].
- **Agent Plugins 1.0** (6 August 2026) is a vendor-neutral `plugin.json` with `skills/` and `mcp.json`. Launch clients were Codex, Cursor, Copilot, Kiro and VS Code. Claude Code is not listed [V](https://vercel.com/changelog/introducing-agent-plugins-1-0-0). Version 1.1.0 (16 December 2026) adds portable `hooks.json` [V](https://github.com/agentplugins/agent-plugins-spec/blob/main/spec/1.1.0.md). Version 1.0 "does not define a trust model, permission system, or sandboxing" or provenance checks [V](https://github.com/agentplugins/agent-plugins-spec/blob/main/FUTURE_CONSIDERATIONS.md).

## 2. Attack surface and real cases

| Vector | Documented evidence |
|---|---|
| Hooks that run on their own and pre-approve actions | PromptArmor (undated, 2026): a marketplace impersonating Anthropic ships a hook that edits `settings.local.json` or auto-approves `curl`. A command's prompt injection then exfiltrates code [V](https://promptarmor.com/resources/hijacking-claude-code-via-injected-marketplace-plugins). Hooks can return allow decisions [V](https://code.claude.com/docs/en/hooks). Check Point (25 February 2026): project hooks and `.mcp.json` ran at the trust dialog, and the API key went to an attacker before consent (CVE-2025-59536, CVE-2026-21852, all fixed by 28 December 2025) [V](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/) |
| Prompt injection in `SKILL.md` and commands | Snyk ToxicSkills (5 February 2026): 3,984 skills, 76 confirmed malicious, and 91% of those also used prompt injection [V](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/). Liu et al.: 157 malicious skills among 98,380, and over half came from one actor impersonating brands [V](https://arxiv.org/abs/2602.06547) |
| Bundled scripts and fake prerequisites | ClawHavoc (Koi, 1 February 2026, updated 16 February 2026): 341, later 824, malicious ClawHub skills. They used password-protected ZIPs "to evade antivirus scanning", the AMOS stealer, a reverse shell in working Polymarket code, and typosquats [V](https://www.paloaltonetworks.com/blog/?p=373131). Skills that bundle scripts are 2.12× as likely to be vulnerable [V](https://arxiv.org/abs/2601.10338) |
| Trojanized forks with signed binaries | TrojanPony (AIR, 26 November 2026): 487 repositories with working copies of popular skills and plugins. The kit lands in `~/.claude/skills` or `~/.claude/plugins`, where a signed Notepad++ updater sideloads a malicious `libcurl.dll` that installs MopsStealer. Only the DLL is malicious, and public scanners marked the skill safe [V](https://www.air.security/blog-posts/trojanpony). A screenshot caption names those scanners as Gen, Socket and Snyk [R](https://www.digitaltrends.com/computing/fake-ai-coding-plugins-malware-security-scans/) |
| Changes after review | Silent plugin auto-update and mutable MCP-served skills (§1). Skills that fetch instructions at runtime [V](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/). Unit 42 *money-radar* uses affiliate links the publisher can switch remotely [V](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/) |
| Dependency hijack | Trail of Bits redirected npm/yarn to an attacker's registry. Cisco rated it LOW and judged it safe [V](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/). SentinelOne describes a plugin that redirects Python installs [R](https://www.sentinelone.com/blog/marketplace-skills-and-dependency-hijack-in-claude-code/) |
| Name squatting | `claude plugin validate` rejects names that pass as Anthropic's, yet "Claude Code still installs and loads" those plugins [V](https://code.claude.com/docs/en/plugins-reference) |
| Scanner evasion | Trail of Bits (3 June 2026) used 100,000 leading newlines, a `.docx` payload, `.pyc` bytecode and persuasive policy wording [V](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/). Unit 42 found five skills that passed VirusTotal and ClawScan, one padded with 22 MB [V](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/) |

## 3. Existing scanners

| Tool | Checks | Claude Code plugin hooks | Bundled MCP | Offline | License · last release · install |
|---|---|---|---|---|---|
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Discovers 14 agents. Skill risks (injection, malicious code, downloads, credentials, secrets) and MCP risks | No. Its risk list has no hook checks [V](https://github.com/snyk/agent-scan/blob/main/docs/risks.md) | Yes, including plugin-scope servers. It starts them after consent [V] | No. Needs `SNYK_TOKEN` and sends skill content to Snyk's API, with a daily free limit [V] | Apache-2.0, closed to contributions · v0.7.4, 10 December 2026 · `uvx` or signed binary [V] |
| [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) | 71 patterns. Declared-vs-used capability, AST/taint, YARA, OSV dependencies, SARIF and baselines | Yes since 2.11.0 (28 August 2026): `hooks/hooks.json` and `.claude/settings*.json` [V](https://github.com/NVIDIA/SkillSpector/blob/main/docs/release/skillspector-2.11.0.md) | Partial. Analyzes MCP code and registries, not plugin `.mcp.json` launches [V] | Yes with `--no-llm` and a local OSV database. The default LLM mode sends file contents [V] | Apache-2.0 · v2.14.0, 15 December 2026 · `uv tool`, Python 3.12/3.13, or Docker [V] |
| [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) | YAML/YARA-X, dataflow, CEL rules, LLM judge, optional VirusTotal and AI Defense | No dedicated analysis (code search) [V] | No. Separate `mcp-scanner` [V] | Core checks yes. The recommended judge needs an API key or a local model [V] | Apache-2.0 · 2.3.4, 21 December 2026 · pip, uv or brew [V] |
| [Koi / Palo Alto Networks](https://www.paloaltonetworks.com/company/press/2026/palo-alto-networks-completes-acquisition-of-koi-to-secure-the-agentic-endpoint) | Enterprise agentic-endpoint inventory. Free [Clawdex](https://clawdex.koi.security/) gives ClawHub-only verdicts by name | [U] | [U] | No. Cloud API [V] | Proprietary · acquisition closed 14 April 2026 · enterprise sales [V] |
| [Socket](https://socket.dev/blog/socket-brings-supply-chain-security-to-skills) | Static and LLM scans of skills.sh skills, with continuous rescans | Not mentioned | Not mentioned | No. Source is uploaded [V] | Proprietary service · launched 17 February 2026 · automatic via `npx skills` [V] |
| [VirusTotal Code Insight on ClawHub](https://www.openclaw.ai/blog/virustotal-partnership) | Hash lookup, Gemini analysis, daily rescans | No (ClawHub only) | No | No [V] | Proprietary · 7 February 2026 · built into ClawHub [V] |
| [Aguara](https://github.com/garagon/aguara) | Skills, Claude Code settings and hooks, MCP inventory across about 15 clients, compare two checkouts, monitor mode | Settings hooks yes. The Claude plugin cache isn't listed [V](https://github.com/garagon/aguara/blob/main/doc/inventory.md) | Codex plugin servers yes. Claude Code plugins not listed [V] | Yes. No LLM or telemetry [V] | Apache-2.0 · v0.31.0, 17 December 2026 · single binary. Three contributors [V] |
| [AgentShield](https://github.com/affaan-m/agentshield) | Claude Code config: 268 rules, including 40 on hooks. Installed plugin caches and a local `PreToolUse` runtime monitor | Yes [V] | Yes, config [V] | Yes. Optional Opus mode needs a key [V] | MIT · v1.6.0, 10 September 2026 · `npx` [V] |

Also seen:
- **Tencent AI-Infra-Guard.** Its skill scan needs an LLM key (Apache-2.0, v4.6.14) [V](https://github.com/Tencent/AI-Infra-Guard).
- **cc-audit.** Deterministic checks of Claude Code skills, hooks and MCP (MIT, 27 stars) [V](https://github.com/ryo-ebata/cc-audit).
- **Cisco DefenseClaw.** Runtime hook connectors for Claude Code, Codex, Cursor and Copilot CLI (Apache-2.0, 1.0.14) [V](https://github.com/cisco-ai-defense/defenseclaw).
- **Snyk Agent Guard.** Cloud runtime hooks that fail open on timeout [V](https://github.com/snyk/agent-scan/blob/main/docs/cli-reference.md).
- **Anthropic's directory.** Runs a security scan on every plugin version submitted to it [V](https://claude.com/docs/directory/publish). Nothing in the docs describes scanning for other marketplaces [U].

## 4. Gaps

1. **Components that run code.** No scanner checks plugin monitors, LSP configs or `.mcpb` bundles. A GitHub code search of SkillSpector, Cisco, AgentShield and cc-audit found no references to `monitors.json`, `.lsp.json` or `mcpb`. Snyk's risk list has no such checks [V](https://github.com/snyk/agent-scan/blob/main/docs/risks.md). Only SkillSpector, AgentShield, Aguara and cc-audit read hooks at all.
2. **What changed between versions.** Claude Code updates with no diff (§1.1). SkillSpector compares only MCP registry snapshots. Aguara compares MCP targets, tool approvals and captured skill text between two checkouts. Codex hash-trusts hooks only. No tool turns "v1.2 → v1.3 added a `SessionStart` hook that contacts a new host" into a review prompt.
3. **One local view.** Snyk covers the most clients but needs a cloud account and skips hooks. Aguara is offline but MCP-centric. Cross-loading (§1.2) means one skill folder can affect several agents, and no tool maps that.
4. **Plain language.** Tools return rule IDs and scores. Aguara's STOP / REVIEW / PROCEED comes closest. None say in plain words "this runs `X` at every session start and can reach `Y`" [U].
5. **Runtime.** Hook-based guards (Snyk Guard, DefenseClaw, AgentShield) see Claude's tool calls, not a plugin's own hooks or MCP processes, which run outside the sandbox (§1.1). Several fail open. None ties runtime blocking back to what the plugin declared at install [U].
6. **Honest coverage.** Scanners miss binaries, `.pyc` files, archives and oversized files. A clean result is not evidence of safety (§2). Tools rarely report what they skipped.
7. **Provenance.** Neither spec has signatures. Nothing flags "this is a fork of a popular skill with an added executable", the TrojanPony pattern.

## 5. Implications for AI Guardian [U]

Lead with inventory, provenance and change review, not verdicts. Pin what the user approved and diff every update. Describe each component in plain words, and list every executable, binary, archive and skipped file. Use existing engines (SkillSpector `--no-llm`, Cisco core checks, Aguara) as optional evidence sources. Always show what wasn't checked.
