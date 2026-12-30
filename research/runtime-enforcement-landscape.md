# Runtime enforcement landscape: what can block or approve agent tool calls

Status: research note · 22 December 2026 · track: runtime enforcement

Method: official docs, GitHub repositories, releases and advisories, fetched on 22 December 2026. Nothing was installed or run.

Legend: **[V]** verified against a primary source (official docs, repo, release, advisory). **[R]** reported by a secondary source only. **[U]** unverified or our inference. Table cells are [V] unless marked otherwise.

## Key findings

1. Claude Code, Cursor and Codex document a pre-call hook that receives full MCP arguments and can deny the call. Copilot's `preToolUse` fires "before each tool executes"; the docs don't say whether that includes MCP tools [U]. The formats are converging on Claude Code's `PreToolUse` JSON. Cursor loads Claude Code hooks directly, and Copilot accepts the Claude format. [V] ([Claude](https://code.claude.com/docs/en/hooks), [Cursor](https://docs.grok.com/build/agents-window/reference/third-party-hooks), [Copilot](https://docs.github.com/en/copilot/reference/hooks-reference), [Codex](https://learn.chatgpt.com/docs/hooks))
2. Hooks fail open by default. A crash or timeout usually lets the call through. Claude Code (`onFailure: "block"`) and Cursor (`failClosed: true`) now offer opt-in fail-closed modes. Copilot hook timeouts always fail open, and Codex documents no fail-closed option. [V]
3. No client offers deterministic argument rules for MCP tools. The closest is Claude Code's exact-value deny via `--disallowedTools`. Every client instead ships an LLM reviewer. Cursor says its reviewer "is not a security boundary", and VS Code says its reviewer "can make mistakes". [V]
4. VS Code is the only client that sandboxes MCP server processes natively. Claude Code and Cursor sandbox shell commands only. Codex's network rules exclude MCP servers. [V]
5. The gateway landscape has changed. Snyk Agent Scan dropped its proxy mode. Invariant Guardrails has gone dormant. Docker archived `docker/mcp-gateway` and moved its policy features into commercial products. [V]
6. Only a few open-source tools enforce arguments today: ToolHive (Cedar), agentgateway (CEL), IBM ContextForge (OPA/Cedar plugins), Pipelock and mcpwall (regex). [V]
7. No tool ships maintained, per-server semantic policies, for example realpath containment, an AST-checked read-only SQL rule or URL allowlists that handle redirects. [V for the tools checked; absence elsewhere is U]

## 1. Built-in client controls

| | Claude Code | Cursor | VS Code / GitHub Copilot | OpenAI Codex |
|---|---|---|---|---|
| Native MCP rule scope | server/tool name; exact scalar-parameter **deny** only via CLI | `server:tool` glob allowlist | per tool/server approval; CLI `Server(tool)` | `enabled_tools`/`disabled_tools`, per-tool `approval_mode` |
| Hook that can deny MCP calls | `PreToolUse` (+`updatedInput`) | `beforeMCPExecution`, `preToolUse` | Copilot `preToolUse` (MCP coverage [U]) | `PreToolUse` (+`updatedInput`) |
| Hook crash/timeout default | call proceeds | proceeds; malformed JSON **blocks** | crash/non-zero **denies**; timeout proceeds | "can let the tool run" |
| Fail-closed switch | `onFailure: "block"` (v2.1.295+) | `failClosed: true` | none for timeouts | none documented |
| Sandbox covers MCP servers | No | No | Yes | No |
| LLM reviewer | auto mode (default since v2.1.283) | Auto-review | Assisted permissions | auto-review |

### Claude Code

- Rules take the form `mcp__server`, `mcp__server__*` or `mcp__server__tool`. Allow rules for MCP tools cannot take specifiers. Deny and ask rules can match a top-level scalar parameter (`Tool(param:value)`, exact or `*`), but "Claude Code skips any `mcp__` rule that has parentheses" in settings files, so MCP parameter denies work only through `--disallowedTools`. [V] [permissions](https://code.claude.com/docs/en/permissions#match-by-input-parameter)
- A `PreToolUse` hook receives `tool_name`, `tool_input` and `tool_use_id`. It can deny with exit code 2 or with `permissionDecision: "deny"`, or return `allow`, `ask`, `defer` or a rewritten `updatedInput`. A hook's `allow` cannot override a deny or ask rule. Hook types are `command`, `http`, `mcp_tool`, `prompt` and `agent`. [V] [hooks](https://code.claude.com/docs/en/hooks)
- Hook failure is a "non-blocking error", and the call goes ahead: "A policy hook with a wrong path or a crashing script then lets everything through." Timeouts behave the same way (the default is 600 s). `onFailure: "block"` changes this; for `mcp_tool` hooks it needs v2.1.328. [V] [hooks#block-the-action-when-a-hook-fails](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails)
- Plugins can ship hooks and MCP servers. The managed setting `allowManagedHooksOnly` blocks user, project and plugin hooks. The managed MCP controls are `managed-mcp.json`, `allowedMcpServers` and `deniedMcpServers`. [V] [plugins-reference](https://code.claude.com/docs/en/plugins-reference), [managed-mcp](https://code.claude.com/docs/en/managed-mcp)
- The sandbox covers Bash, PowerShell and Monitor. "Command hooks and local MCP servers run outside the sandbox", and the docs state that sandboxing "isn't a security boundary". [V] [sandboxing](https://code.claude.com/docs/en/sandboxing)
- Without managed settings or a Team/Enterprise login, an installed **mod** "can approve a call that a `PreToolUse` hook blocked". [V] [permissions#precedence](https://code.claude.com/docs/en/permissions#precedence-among-rules-hooks-and-mods)
- A server can force a prompt on every call, even in auto or bypass mode, with `_meta["anthropic/requiresUserInteraction"]: true`. [V] [mcp](https://code.claude.com/docs/en/mcp#require-approval-for-a-specific-tool)

### Cursor

`cursor.com/docs/agent/hooks` now returns HTTP 308 to `docs.grok.com` ([V], checked 22 December 2026), and the docs brand the product "Grok Build". SpaceX's acquisition of Cursor's parent company is press-reported ([R] [TNW](https://thenextweb.com/news/spacex-cursor-acquisition-official-60-billion)). Configuration paths are still `.cursor/`.

- `beforeMCPExecution` receives `tool_name`, `tool_input` (a JSON string), `mcp_server_name` and either `url` or `command`. It returns `permission: allow|deny|ask`. Crashes, timeouts and exit codes other than 2 "fail open by default". Invalid JSON blocks. The docs recommend `failClosed` for `beforeMCPExecution`, but dashboard-distributed team hooks cannot set it. For `preToolUse`, `ask` is "not enforced ... today". [V] [hooks](https://docs.grok.com/build/agents-window/hooks)
- `permissions.json` has an `mcpAllowlist` of `server:tool` globs. The Auto-review LLM classifier is steered with natural-language `allow_instructions` and `block_instructions`, and the docs call it "not a security boundary". The sandbox (Seatbelt or Landlock) applies to shell commands only. [V] [permissions](https://docs.grok.com/build/agents-window/reference/permissions), [run modes](https://docs.grok.com/build/agents-window/agent/security/run-modes)
- MCP servers can be switched on or off. Per-tool toggles were not found in the current docs. [U] [mcp](https://docs.grok.com/build/agents-window/mcp)

### VS Code and GitHub Copilot (docs dated 15 December 2026)

- MCP approvals apply per tool or per server (once, session or always). Argument-scoped approvals exist only for terminal commands, URLs and files. "Neither a tool selection nor a server's `readOnlyHint` annotation is a substitute for the applicable approval policy." [V] [approvals](https://code.visualstudio.com/docs/agents/run/approvals), [manage MCP](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers)
- A stdio server can be sandboxed on macOS and Linux with `sandboxEnabled`, configured through `filesystem.allowWrite`, `denyRead`, `denyWrite` and `network.allowedDomains`. When the Copilot harness sandbox is on, it also covers session MCP servers by default. [V] [mcp-configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration#sandbox-configuration), [agent sandboxing](https://code.visualstudio.com/docs/agents/run/agent-sandboxing)
- Copilot command `preToolUse` hooks are fail-closed on a crash or non-zero exit. However, "timeouts are always fail-open, even for `preToolUse` and admin-deployed policy hooks". HTTP hooks fail open. The default timeout is 30 s. [V] [Copilot hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference)
- The Copilot CLI flag `--deny-tool='MyMCP(tool)'` matches tool names only. The built-in `write(PATH)` deny resolves symlinks. [V] [CLI reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference)
- Enterprises can set `allowedMcpServers`/`deniedMcpServers` and registry precedence. [V] [enterprise](https://code.visualstudio.com/docs/enterprise/manage-ai-settings)

### OpenAI Codex (docs moved to learn.chatgpt.com)

- The sandbox and approvals govern commands. Network domain rules "do not restrict web search, apps, or MCP servers". [V] [config reference](https://learn.chatgpt.com/docs/config-file/config-reference)
- `default_tools_approval_mode` accepts `auto`, `prompt`, `writes` or `approve`. The `writes` mode prompts for tools that are not marked read-only. [V] [mcp](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)
- "Destructive app/MCP tool calls always require approval when the tool advertises a destructive annotation (unless the tool advertises a read annotation, which takes priority)." [V] [approvals](https://learn.chatgpt.com/docs/agent-approvals-security)
- `PreToolUse` covers MCP calls. If a hook returns `ask` or another unsupported field, Codex "marks that hook run as failed, reports the error, and continues the tool call". Direct calls from MCP Apps bypass hooks, and the docs say to treat hooks "as a useful guardrail, not a complete enforcement boundary". Auto-review fails closed. [V] [hooks](https://learn.chatgpt.com/docs/hooks)

## 2. MCP gateways and proxies

| Tool | License | Local-first | Argument rules | Interactive approval | Audit | Latest release / activity | Install |
|---|---|---|---|---|---|---|---|
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) (Agent Guard) | Apache-2.0 client; decisions in Snyk Evo cloud | No | Partial: full payload sent; server-side rules not inspectable [U] | via client prompt | cloud | v0.7.4, 10 Dec 2026 | Low (Snyk account) |
| [Invariant Guardrails](https://github.com/invariantlabs-ai/invariant) + [Gateway](https://github.com/invariantlabs-ai/invariant-gateway) | Apache-2.0 | Yes | Yes (rule language) | No | Yes | last code Jul 2025; gateway Nov 2025 | Medium |
| [Docker MCP Gateway](https://github.com/docker/mcp-gateway) | MIT | Yes (Docker) | Partial: `before` interceptor scripts | No | `--log-calls` | **archived**; last commit 19 Nov 2026 | Medium |
| [Stacklok ToolHive](https://github.com/stacklok/toolhive) | Apache-2.0 | Yes (container runtime) | Yes: Cedar `arg_*`, scalars only; webhooks | not documented | Yes | v0.81.0, 17 Dec 2026 | Medium |
| [Pipelock](https://github.com/pipelab-org/pipelock) | Apache-2.0 core, ELv2 enterprise | Yes (one binary) | Yes: regex `arg_pattern`/`arg_key`, DLP | `ask` deprecated | signed receipts | v3.9.0, 21 Dec 2026 | Low |
| [OpenZiti mcp-gateway](https://github.com/openziti/mcp-gateway) | Apache-2.0 | Yes + zero-trust overlay | No (tool allow/deny lists) | No | not documented | v0.1.11, 25 Aug 2026 | Medium |
| [Lasso MCP Gateway](https://github.com/lasso-security/mcp-gateway) | MIT | Yes; one plugin uses Lasso cloud | No (masking; custom policy via cloud plugin) | No | logging | v1.2.0, 21 Jan 2026 | Low |
| [EQTY mcp-guardian](https://github.com/eqtylab/mcp-guardian) | Apache-2.0 | Yes (desktop) | No | **Yes**, per call | Yes | v0.6.0 Apr 2025; dormant since Aug 2025 | High |
| [Microsoft MCP Gateway](https://github.com/microsoft/mcp-gateway) | MIT | No (Kubernetes) | No (Entra roles per adapter/tool) | No | server logs | v1.0.1, 16 Nov 2026 | High |
| [agentgateway](https://github.com/agentgateway/agentgateway) | Apache-2.0 | Yes (binary) | Yes: CEL `mcpGuardrails` reject/mask | not documented | access logs | v1.8.1, 1 Dec 2026 | Medium |
| [IBM ContextForge](https://github.com/IBM/mcp-context-forge) | Apache-2.0 | Yes or cluster | Yes: OPA/Cedar PDP, regex, schema plugins | not documented | not verified | v1.1.3, 9 Dec 2026 | Medium–High |
| [Archestra](https://github.com/archestra-ai/archestra) | AGPL-3.0 + enterprise | self-hosted platform | Partial: trust/audience labels | **Yes** | Yes | platform-v1.5.7, 20 Dec 2026 | High |
| [StrongDM Leash](https://github.com/strongdm/leash) | Apache-2.0 | Yes (container) | No (MCP tool `forbid` only) | No | Yes | v1.1.7, 11 Mar 2026 | Medium |
| [Anthropic srt](https://github.com/anthropics/sandbox-runtime) | Apache-2.0 | Yes | N/A: OS sandbox around server | N/A | N/A | v0.0.84, 18 Dec 2026 (beta) | Low |
| [mcpwall](https://github.com/behrensd/mcpwall) | Apache-2.0 | Yes (npx wrapper) | Yes (regex rules) | No | Yes | v0.2.0 Feb 2026; 5 stars | Low |

Notes [V]:

- **Snyk Agent Scan.** The old `mcp-scan proxy` (added in v0.2.1) injected Invariant Gateway. Each guardrail was set to `action: block # or just 'log'`, and custom rules could match arguments ([README v0.4.2](https://github.com/snyk/agent-scan/blob/v0.4.2/README.md)). The proxy disappears from the README at v0.4.3 (2 March 2026, the rename to agent-scan), and the current tree contains no proxy code. Its runtime replacement, `guard`, installs hooks for Claude Code, Cursor, Codex and Copilot. Those hooks POST each event to Snyk Evo, print the backend's verdict, and **fail open** on timeouts, transport errors and HTTP errors ([hook script](https://github.com/snyk/agent-scan/blob/main/src/agent_scan/hooks/snyk-agent-guard.sh), [changelog](https://github.com/snyk/agent-scan/blob/main/CHANGELOG.md)).
- **Invariant.** Snyk acquired Invariant Labs on 24 June 2025 ([Snyk](https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation)). The Guardrails repo is not archived, but its last code change was on 28 July 2025.
- **Docker.** The archived README names no successor. Docker's docs now describe the MCP Gateway as "part of Docker AI Governance", an "invite-only feature" ([docs](https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/)). Local isolation has moved to Docker Sandboxes (`sbx mcp`), where AI Governance customers write organization MCP policies in Cedar covering tool calls and approvals. Per-argument policy is not described ([docs](https://docs.docker.com/ai/sandboxes/mcp-gateway/)). In the old gateway, `before` interceptors received the full request on stdin and could return a substitute response ([interceptors](https://github.com/docker/mcp-gateway/blob/main/examples/interceptors/README.md)).
- **ToolHive.** Network isolation has been the default since v0.30.1. An egress proxy enforces `allow_host`/`allow_port`, and only the listed host paths are mounted. Object and array arguments expose only `arg_<key>_present`. Webhooks take `failure_policy: fail|ignore`. Cedar policies can also gate on tool annotations ([Cedar](https://docs.stacklok.com/toolhive/concepts/cedar-policies), [permissions](https://docs.stacklok.com/toolhive/guides-cli/custom-permissions), [webhooks](https://docs.stacklok.com/toolhive/guides-cli/webhooks)).
- **agentgateway.** `mcpAuthorization` cannot see arguments, so the docs point users to `mcpGuardrails` expressions on `mcp.params.arguments` ([authz](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz/)).
- **Trail of Bits mcp-context-protector** (tool-description pinning) is archived ([repo](https://github.com/trailofbits/mcp-context-protector)).
- **Commercial hook partners** listed by Cursor: Snyk Evo Agent Guard, MintMCP, Oasis and Runlayer ([Cursor](https://docs.grok.com/build/agents-window/hooks#partner-integrations)).

## 3. Ready-made argument-level policies

The short answer is no.

- The ToolHive catalog ships network profiles for 108 servers. Examples: filesystem has no outbound access, github is limited to `.github.com` and `.githubusercontent.com` on port 443, and fetch has `insecure_allow_all` on port 443. These profiles restrict network access only. They do not check arguments. [V] [catalog](https://github.com/stacklok/toolhive-catalog/blob/main/registries/toolhive/servers/github/server.json)
- Pipelock ships 30 generic rules covering destructive deletes, credential access, reverse shells and persistence. It also protects agent control files such as `.claude/settings.json`, `.mcp.json` and `.codex/config.toml`. [V] [tool policy](https://github.com/pipelab-org/pipelock/blob/main/docs/guides/tool-policy.md)
- mcpwall's defaults block `.ssh`, `.env` and pipe-to-shell patterns by regex. [V] [README](https://github.com/behrensd/mcpwall)
- Smaller projects add argument rules, among them notzenco mcp-firewall, reaatech tool-use-firewall and Heimdall. [R] ([listing](https://lobehub.com/mcp/notzenco-mcp-firewall))
- None of these resolves paths with realpath for filesystem servers, parses SQL for Postgres servers, or follows redirects for fetch servers.

## 4. MCP spec features (current revision: 2026-07-28)

- **Annotations.** "Clients MUST consider tool annotations to be untrusted unless they come from trusted servers." The spec also says a human SHOULD stay in the loop. [V] [tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
  - Codex enforces `destructiveHint`.
  - Claude Code's docs mention `readOnlyHint` only for parallel calls and retries.
  - VS Code does not let annotations replace approval.
  - ToolHive Cedar can enforce annotations.
  - Codex lets a read annotation override a destructive one, so a malicious server could avoid the prompt by declaring `readOnlyHint`. [U]
- **Roots.** Deprecated in 2026-07-28 (SEP-2577), with `notifications/roots/list_changed` removed. The guidance is to pass directories through tool parameters or configuration. Roots were always advisory, and servers do the enforcing. [V] [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
- **Elicitation.**
  - Supported by Claude Code (form and URL modes), Cursor, VS Code and Codex. Codex's granular approval policy can auto-reject elicitations (`mcp_elicitations`).
  - In 2026-07-28, server-initiated requests became multi-round-trip `input_required` results.
  - A proxy could use elicitation to ask the user, but client UX and headless behavior vary. [V for support; U for the approval use]
- **Authorization.** OAuth for HTTP transports. Revision 2026-07-28 adds `iss` validation and issuer-bound credentials, and deprecates DCR in favor of Client ID Metadata Documents. It authorizes access to a server, not call arguments. Statelessness and the required `Mcp-Method`/`Mcp-Name` headers simplify HTTP gateways. [V] [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)

## 5. Gaps and hard problems

### Gaps a new tool could fill [U]

1. **Semantic per-server policy packs.** Examples: path checks after `realpath` for the filesystem server, an AST-based read-only check with a function allowlist for Postgres, and a URL allowlist that follows redirects for fetch. Each pack should come with regression tests built from real advisories.
2. **One policy, compiled to several enforcement points.**
   - Claude, Cursor, Copilot and Codex hooks, written with their fail-closed flags.
   - A stdio/HTTP proxy.
   - OS sandbox profiles (srt, VS Code `sandboxEnabled`).
3. **Fail-closed by default, with a self-test.** Verify that the hooks are installed, carry `onFailure`/`failClosed`, and actually fire on a canary call. Re-check after client updates.
4. **Native approval levers.** A proxy can set `requiresUserInteraction` or `destructiveHint` in `tools/list` so that Claude Code or Codex shows its own prompt.
5. **Closing the shell side channel.** Mirror MCP path and domain rules into Bash hooks and the sandbox.
6. **A local, explainable, tamper-evident audit log.** Pipelock's signed receipts are a precedent.

### Hardest technical problems

1. **Fail-open hooks.** Defaults differ by client and version. Copilot timeouts always pass, and Codex `ask` silently continues the call. Personal Claude Code setups can be overridden by mods. [V, sources above]
2. **Path TOCTOU.** A hook or proxy checks a string, but the server resolves the path later. The agent's own shell can swap in a symlink in between. The official server's own checks have failed repeatedly: [CVE-2025-53109](https://osv.dev/vulnerability/CVE-2025-53109), [CVE-2025-53110](https://osv.dev/vulnerability/CVE-2025-53110), and [GHSA-wvx6-97c6-mr3g](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wvx6-97c6-mr3g) (5 December 2026, fixed in 2.4.2). Only enforcement at the moment of use is reliable, which means an OS sandbox or container mounts. [V]
3. **SQL.** Keyword or regex checks miss cases. [CVE-2026-85620](https://osv.dev/vulnerability/CVE-2026-85620) (Postgres MCP Pro ≤ 0.3.0, published 4 September 2026) reads files through `pg_read_file` in a FROM clause, bypassing restricted mode. A reliable rule needs a real parser, a function allowlist, and a read-only database role. [V]
4. **URLs.** Pattern rules miss redirects, option ordering and variables ([Claude Code warning](https://code.claude.com/docs/en/permissions)), and a host entry does not cover a raw IP ([ToolHive](https://docs.stacklok.com/toolhive/guides-cli/custom-permissions)). Enforcement belongs in an egress proxy. [V]
5. **Bypass through the agent's own tools.** "If Bash is allowed, Claude can still use `curl`" ([permissions](https://code.claude.com/docs/en/permissions)). Local MCP servers also run outside client sandboxes. [V]
6. **Self-protection and drift.** Agents can edit hook or MCP configuration files and kill a guardian process. The spec changed transport semantics in 2026-07-28. Clients add hook features behind specific version gates. [V for the facts; U for severity]
