# Ecosystem research

Review date 22 December 2026. Findings guide the MVP and remain subject to verification against newer releases.

## Formats and trust

The [Agent Skills specification](https://agentskills.io/specification) defines SKILL.md frontmatter and optional scripts, references and assets. The name must match the parent directory. A skill's allowed-tools field is an experimental declaration.

[Claude Code plugin manifests](https://code.claude.com/docs/en/plugins/manifest-reference) can reference skills, hooks and MCP servers. References have multiple forms. This MVP checks common local path references and flags unsupported references. It does not download bundles or execute hooks.

[MCP security guidance](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices) and [local server guidance](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/docs/2026-07-28/tutorials/security/local-server-security.mdx) treat tool definitions and server code as untrusted. [VS Code](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers) distinguishes trust, authentication, tool visibility and approvals. [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) recommends least privilege and validation.

## Existing options

- [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) offers static YARA and other analyzers. Version 4.8.9 was tested on synthetic snapshots. See [feasibility](cisco-feasibility.md).
- [Snyk Agent Scan](https://github.com/snyk/agent-scan) covers MCP servers and skills. Its [CLI](https://github.com/snyk/agent-scan/blob/main/docs/cli-reference.md) includes guard hooks. Evaluate current enforcement capabilities before claiming a unique feature.
- [MCP-XRay](https://github.com/subhamku2020/MCP-XRay) extracts and visualizes inferred permissions. Its keyword-based inference needs corroboration.
- [Pipelock](https://github.com/pipelab-org/pipelock) documents MCP proxy and tool-call policies, including [argument sources](https://github.com/pipelab-org/pipelock/blob/main/docs/guides/tool-policy.md). Its feature overlap is substantial. This review has not benchmarked its enforcement.
- [Docker MCP Gateway](https://github.com/docker/mcp-gateway) provides container orchestration and interceptors. Its repository was marked archived during the earlier review.

## Product decision

Reuse Cisco optionally and provide a consistent local workflow across integration types. The proposed value is understandable evidence plus ready-to-review profiles and reversible local configuration. Competitive advantage and user demand remain unproven.

## Remaining research

Test current competing products on identical fixtures, compare false positives and setup effort, and interview developers. Validate plugin manifest variants and client configuration semantics. Keep claims scoped to tested versions.

## Earlier research dataset

The [issue sample](issue-sample.csv) and [pull-request sample](pull-request-sample.csv) contain selected public reports. They are not prevalence estimates or independently reproduced vulnerabilities. The [initial blueprint](initial-mcp-research.md) records the earlier comparison and its limitations.
