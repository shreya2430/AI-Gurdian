# DefenseClaw comparison for AI Guardian

## Scope and evidence

Reviewed Cisco's public DefenseClaw documentation and the local Guardian policy tests. This is a source and documentation comparison. DefenseClaw was not installed or run on this machine, so its outcomes for the cases below remain unverified. The Guardian tests use local fixtures and do not prove end-to-end isolation.

## What overlaps

DefenseClaw documents a CLI, gateway, connector hooks, policy, scanners and audit export. Its sandbox packs also cover workspace and network controls and hook tamper handling. Strict and default policies can behave differently when the gateway is unavailable. See the [README](https://github.com/cisco-ai-defense/defenseclaw), [runtime paths](https://github.com/cisco-ai-defense/defenseclaw/blob/main/docs/GUARDRAIL.md) and [sandbox documentation](https://github.com/cisco-ai-defense/defenseclaw/blob/main/docs/SANDBOX.md).

## Test cases to compare

| Case | Guardian local policy tests | DefenseClaw evidence |
|---|---|---|
| Path outside approved root | Denied | Workspace controls documented, exact MCP argument behavior unverified |
| Symlink to an outside file | Denied when checked | Exact path resolution and race behavior unverified |
| Move with either path outside root | Denied by policy when enabled | Exact two-path check unverified |
| SELECT calling pg_read_file | Denied by SQL subset | Dedicated PostgreSQL AST check unverified |
| Writable CTE or multiple statements | Denied | Dedicated PostgreSQL AST check unverified |
| Missing or excessive LIMIT | Denied | Dedicated PostgreSQL limit check unverified |
| Changed tool definition | Hash mismatch denied | Equivalent pinning and reapproval behavior unverified |
| Gateway unavailable | Proxy fails when it cannot serve calls | Behavior depends on configured failure mode |

The Guardian path check has a time-of-check/time-of-use gap. It cannot constrain a server's independent actions or calls that bypass the proxy. Use an OS boundary and a read-only database role where appropriate.

## Next comparison

1. Choose a pinned DefenseClaw release and record its configuration and connector.
2. In a disposable environment, run the same benign and adversarial cases against both tools, with temporary files and a read-only test database.
3. Record allow/deny outcomes, reasons, audit entries, setup effort and failure behavior. Test both default and strict modes.
4. If DefenseClaw already meets the requirements, evaluate reusing or extending it. Otherwise prioritize the specific gaps demonstrated by the tests.

## CLI

Guardian already exposes the `guardian` command through the Python package. From the repository, create a virtual environment, install the package with `python -m pip install -e .`, and run `guardian --help`. Commands include inventory, scan, discover, policy, run, report, install and uninstall. Discovery launches the command provided by the operator, so use trusted commands only.
