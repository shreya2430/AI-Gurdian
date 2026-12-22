# Cisco MCP Scanner Feasibility

Status: source review complete, runtime validation pending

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

This is a source and documentation review. Installation, accuracy, performance and offline behavior have not yet been tested. Cisco is the preferred candidate pending the feasibility gate. Keep an adapter boundary so the product can work with other engines.

## Validation checklist

- [ ] Select a pinned release and review dependencies.
- [ ] Install in a disposable environment.
- [ ] Run benign, suspicious and malformed tool snapshots.
- [ ] Verify network use and failure behavior.
- [ ] Compare SDK and CLI integration.
- [ ] Record results and adoption decision here.

## Results

No runtime experiments have been completed yet.
