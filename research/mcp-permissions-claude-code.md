# What Claude Code supports for limiting MCP tool calls

Date: 26 December 2026 · Source: Claude Code's official docs and changelog, read by a research agent for Claude Code. Some pages were truncated when fetched, and only changelog entries 2.1.347–2.1.358 (14–24 December 2026) were read. "Not documented" means not found in the parts that were read.

## Findings

1. **Permission rules for MCP tools.** Rules can name a server (`mcp__puppeteer`), a tool (`mcp__puppeteer__puppeteer_navigate`) or `mcp__<server>__*`. Since v2.1.352 (17 December 2026), **deny and ask rules can match one parameter** with a text pattern, for example `mcp__github__create_pull_request(repo:acme-private*)`. **Allow rules for MCP tools cannot take a parameter**; a parameter-scoped allow matches nothing. ([permissions](https://code.claude.com/docs/en/permissions.md), [changelog](https://code.claude.com/docs/en/changelog.md))
2. **Tool annotations** (`readOnlyHint`, `destructiveHint`) are not documented as affecting permissions. `_meta["anthropic/requiresUserInteraction"]` forces a prompt even when a hook returns allow. ([permission modes](https://code.claude.com/docs/en/permission-modes.md))
3. **Auto mode.** A classifier reviews actions that no rule covers. Read-only actions and edits inside the working directory are approved automatically. Users can add rules through `autoMode.allow`, `autoMode.soft_deny`, `autoMode.hard_deny` and `autoMode.environment`, and the classifier applies them. Auto mode pauses after 3 consecutive or 20 total blocks. The docs don't say whether the classifier sees full MCP arguments. ([permission modes](https://code.claude.com/docs/en/permission-modes.md))
4. **PreToolUse hooks** see MCP calls as `mcp__<server>__<tool>`, or `mcp__plugin_<plugin>_<server>__<tool>` for plugin-bundled servers. The input includes `tool_input` and `mcp_server` (`name`, `source`). A hook can return `allow`, `deny`, `ask` or `defer`. `allow` skips the prompt, but deny and ask rules in settings still apply. Across several hooks, deny wins over defer, defer over ask, and ask over allow. The default timeout is 600 s. A failed or timed-out hook does **not** block the call unless `onFailure: "block"` is set (v2.1.295+). ([hooks](https://code.claude.com/docs/en/hooks.md))
5. **PermissionRequest hook.** It runs when a permission prompt is about to appear. It can approve or deny automatically, but can't approve what a deny rule refuses. ([hooks](https://code.claude.com/docs/en/hooks.md))
6. **Plugins can ship hooks** in `hooks/hooks.json`. Managed `allowManagedHooksOnly` disables plugin hooks unless the plugin is force-enabled by managed settings. Matchers for plugin-bundled servers must use the `mcp__plugin_...` name. ([plugins reference](https://code.claude.com/docs/en/plugins-reference.md))
7. **The sandbox covers only Bash, PowerShell and Monitor.** "Local MCP servers run outside the sandbox, with the same access you have." ([sandboxing](https://code.claude.com/docs/en/sandboxing.md))

## What this means

- An "allow within limits" rule for MCP arguments has to be a hook that checks `tool_input` and returns `allow`. Claude Code's own rules can only block or ask, and only by text pattern.
- A guard hook must set `onFailure: "block"` and a short timeout, or it fails open.
- Whether a hook's `ask` is honored in auto mode is not documented. The demand research found that Cursor applies a hook's `deny` to MCP calls but not its `ask` ([mcp-permissions-demand.md](mcp-permissions-demand.md)). Treat `deny` as the only reliable hard stop until tested.

## Update, 27 December 2026

A second check read [hooks](https://code.claude.com/docs/en/hooks.md), [permission modes](https://code.claude.com/docs/en/permission-modes.md) and [headless](https://code.claude.com/docs/en/headless.md). Parts of the decision-control text came from a fetch summary rather than verbatim text.

- **`permission_mode` is in the PreToolUse input.** Its values are `default`, `plan`, `acceptEdits`, `auto`, `dontAsk` and `bypassPermissions`. "The mode labeled **Manual** arrives as `"default"`." There is no field that says whether the session is interactive.
- **Where the reason goes.** For `ask`, the reason "can be shown to the user in the permission prompt". In a `-p` run, Claude reads it in the tool result instead. For `deny`, the reason is "shown to Claude".
- **Auto mode still shows prompts forced "by one of your `ask` rules or by a hook".** This answers the open point in the third bullet of "What this means" above.
- **`dontAsk`** "auto-denies every tool call that would otherwise prompt you".
- **Headless:** "In a Manual mode `claude -p` run, a call that needs approval is denied unless something approves it, such as a `PermissionRequest` hook or a `--permission-prompt-tool`."
- **Not documented:** how `bypassPermissions` treats a hook's `ask`, and how `ask` behaves for MCP tool calls specifically.

Related research: [demand](mcp-permissions-demand.md) · [existing solutions](mcp-permissions-existing-solutions.md) · [sandboxing and test runs](mcp-sandboxing-and-test-runs.md)
