# AI Guardian

A local-first review and policy tool for AI integrations. Inspect MCP configurations, Claude-style plugins and Agent Skills, investigate findings in an HTML report, and optionally route supported local MCP servers through a policy proxy.

## Install

Python 3.11 or newer on macOS or Linux is required. Use a virtual environment.

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -e ".[test]"
    guardian --help
    python -m pytest -q

The optional Cisco adapter requires `python -m pip install -e ".[cisco]"` in the same environment. Cisco adds a large dependency tree. Its static YARA mode is used only when requested.

## Review an integration

To inventory common project configurations and skills without launching anything

    guardian inventory --workspace . --report guardian-report.html

Add `--include-user` to include common Claude and Agent Skills locations in your home directory. The inventory lists the locations it checks. Other clients require an explicit path.

    guardian scan examples/plugin --report guardian-report.html --json guardian-report.json
    guardian scan examples/tools.json --report tools-report.html
    guardian scan /path/to/plugin-or-skill --strict --report review.html

Open the HTML file in your browser. Expand a finding to see its evidence location and recommendation. Search and filter findings locally. Exit codes are 0 for a completed review, 1 for an input or command error, 2 for incomplete analysis, and 3 for high findings with `--strict`.

For an exported MCP tools/list snapshot, optionally run Cisco

    guardian scan examples/tools.json --cisco --report tools-report.html

A no-findings result means the implemented checks found nothing. It does not verify publisher identity, runtime behavior or safety. Unsupported and failed checks are reported as incomplete. Scanning reads local files and never executes their commands. Review outputs can contain local paths and tool names, so handle them as local data.

## Try the full proxy workflow

The demo server is an in-memory fixture. For a real server, `discover` explicitly launches the command you provide with your current environment and privileges. Run only commands you trust.

    guardian discover --output /tmp/tools.json -- python examples/demo_server.py
    guardian policy /tmp/tools.json --profile filesystem --root "$PWD" --output /tmp/policy.json
    guardian report --policy /tmp/policy.json --output /tmp/policy-report.html

Review the generated policy. The filesystem profile initially allows known read tools within the chosen root unless local rules flag suspicious metadata. The PostgreSQL profile initially allows supported query tools for a conservative SELECT subset with a bounded LIMIT. Other tools are denied. The policy pins the complete tool definition hash.

To wrap one local stdio server in a Claude-style `mcpServers` configuration, first preview, then apply

    guardian install --config /path/to/.mcp.json --server files --policy /tmp/policy.json
    guardian install --config /path/to/.mcp.json --server files --policy /tmp/policy.json --apply
    guardian report --policy /tmp/policy.json --audit /tmp/policy.audit.jsonl --config /path/to/.mcp.json --output policy-report.html

The installer stores a private backup next to the configuration. It wraps one server per configuration and refuses to overwrite an existing backup. Restore with

    guardian uninstall --config /path/to/.mcp.json
    guardian uninstall --config /path/to/.mcp.json --apply

Restoration refuses to overwrite a configuration changed since installation. Review the backup manually if that happens. Keep policies and backups private. Keep the Python environment used for installation available to the client.

The proxy can also be started directly

    guardian run --policy /tmp/policy.json --audit /tmp/audit.jsonl -- python examples/demo_server.py

## Important security limits

The proxy checks requests that pass through it. It cannot constrain a server process, other client tools or a direct connection. Tool definitions can be dishonest. Path validation has a time-of-check/time-of-use race and is not a filesystem sandbox. Use OS isolation and least-privilege accounts for stronger boundaries. SQL checks are defense in depth and cannot establish the behavior of views, operators or database permissions. Use a restricted database role and read-only transactions.

The first release supports local stdio MCP with a limited set of protocol methods. It does not enforce skill instructions, plugin hooks, HTTP MCP or arbitrary tools. It denies unsupported calls. The installer does not pin package versions for you. Pin the server executable or package separately. The report does not prove a proxy is currently running.

See [architecture](docs/architecture.md), [MVP requirements](docs/mvp-requirements.md), [roadmap](docs/roadmap.md), [research](research/ecosystem.md), [validation](research/mvp-validation.md), and [security limits](SECURITY.md).

## Development

Use `python -m pytest -q` for the automated suite. Changes to policy rules need positive and negative tests. See [agent handoff](docs/agent-handoff.md) for collaboration between Codex and Claude Code.
