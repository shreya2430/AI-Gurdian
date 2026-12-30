# Cisco MCP Scanner Feasibility

Status: source review and initial runtime experiments complete; isolation validation pending

Cisco MCP Scanner offers a Python SDK and CLI. Its static analyzer accepts exported MCP tools/list JSON and can run YARA analysis without connecting to a live server. The source records completed, partial, failed and skipped outcomes. A completed scan with no findings only describes the checks performed.

The SDK also supports remote scanning and other analyzers. Live connections can trigger network traffic, and launching local servers can execute untrusted code. Cloud analyzers and optional services may require credentials and transmit data. Their use must be explicit.

The SDK imports environment configuration, including .env loading. We must test isolation and disable unintended network access before promising offline operation.

Sources

- [Cisco repository and Apache-2.0 license](https://github.com/cisco-ai-defense/mcp-scanner)
- [Static scanning guide](https://github.com/cisco-ai-defense/mcp-scanner/blob/main/docs/static-scanning.md)
- [Programmatic usage](https://github.com/cisco-ai-defense/mcp-scanner/blob/main/docs/programmatic-usage.md)
- [Static analyzer implementation](https://github.com/cisco-ai-defense/mcp-scanner/blob/main/mcpscanner/core/analyzers/static_analyzer.py)
- [SDK initialization](https://github.com/cisco-ai-defense/mcp-scanner/blob/main/mcpscanner/__init__.py)
- [Exception handling](https://github.com/cisco-ai-defense/mcp-scanner/blob/main/docs/programmatic_exception_handling.md)

Cisco remains the preferred candidate for a limited static-analysis adapter. Initial experiments passed the basic fixture checks. Accuracy and production isolation remain unverified. Keep an adapter boundary so the product can work with other engines.


## Experiment results

Date: 22 December 2026

Environment: macOS ARM64, Python 3.12.7, disposable virtual environment, cisco-ai-mcp-scanner 4.8.9, yara-python 4.5.4. Installed 112 packages using uv with binary wheels only. The scanner has a substantial dependency footprint.

| Fixture | SDK result |
|---|---|
| [Benign](fixtures/benign.json) | Completed, 0 findings |
| [Suspicious](fixtures/suspicious.json) | Completed, 2 findings, high severity |
| [Malformed](fixtures/malformed.json) | ValueError |
| [Empty](fixtures/empty.json) | Empty result list |

The suspicious fixture produced prompt-injection and security-violation findings. The CLI static command returned equivalent threat names in raw output. The SDK returned individual finding objects, making it the preferred initial integration surface. Empty input must be reported as no tools supplied.

These are synthetic smoke tests. They establish basic integration behavior, not detection accuracy or real-world permission coverage.

## Privacy observation

The first SDK import attempted to fetch a LiteLLM model-cost map. Setting `LITELLM_LOCAL_MODEL_COST_MAP=True` eliminated the observed warning on a repeat run. A Python audit hook reported no socket connection, DNS lookup or subprocess events during the repeat test. Native libraries can bypass Python audit hooks.

An OS-level network denial test could not run because sandbox-exec was denied in this environment. Docker daemon access was also denied. Verify with an OS-enforced network-isolated environment before claiming offline operation. Installation itself requires downloading packages.

The SDK loads dotenv on import. A future adapter should use an isolated environment and a controlled working directory, avoid inherited credentials, explicitly select analyzers and sanitize outputs.

## Reproduce

Create a disposable Python 3.12 environment and install `cisco-ai-mcp-scanner==4.8.9`. Set `LITELLM_LOCAL_MODEL_COST_MAP=True` before importing the SDK. From the repository root, the CLI equivalent is

    LITELLM_LOCAL_MODEL_COST_MAP=True mcp-scanner --analyzers yara --format raw static --tools research/fixtures/suspicious.json

The Python SDK uses `StaticAnalyzer(analyzers=[YaraAnalyzer()])` and awaits `scan_tools_file(path)`. Inspect status, analyzers and analyzer errors alongside findings.

## Decision

Provisional adoption for exported tool metadata using static YARA only. The adapter should preserve source, severity and errors and represent absent or failed analysis explicitly. Cisco's metadata checks cannot establish actual filesystem or network permissions.

## Remaining checks

- [ ] Verify no network access with OS-enforced isolation.
- [ ] Expand fixtures with realistic benign and suspicious examples to assess false positives and misses.
- [ ] Test analyzer failures and partial results in the adapter.
- [ ] Review dependency security, licensing and installation footprint before release.
- [ ] Confirm the MVP scope and acceptance criteria.
