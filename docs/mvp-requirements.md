# MVP Requirements

Status: proposed pending Phase 0

### Include

1. Import a local MCP configuration and an optional exported tools/list JSON snapshot.
2. Inspect command and argument patterns, environment variable names and remote endpoint metadata. Redact values.
3. Run the selected Cisco static analyzer on the tool snapshot, subject to the feasibility gate.
4. Normalize findings with evidence, source, severity, confidence and check status.
5. Display a local interactive report with tool inventory, filters and evidence details.
6. Recommend Allow, Ask or Deny for review, clearly marked as suggestions. Export JSON for later policy work.
7. Provide CLI installation instructions, sample fixtures and security tests.

### Defer

Live server execution and automatic tool discovery, GitHub URL ingestion, full source analysis, dependency scanning, AI chat, runtime policy enforcement, filesystem/network monitoring and team management. Add these in later increments after validating the first workflow.

The MVP cannot establish actual runtime permissions. Tool descriptions and annotations are declarations. A recommendation does not enforce access restrictions.

## Acceptance criteria

- Import supported local configuration and an optional tool snapshot.
- Never execute commands from imported configuration.
- Show evidence and status for each completed or failed check.
- Redact credentials in reports and logs.
- Export JSON and render an accessible local HTML report.
- Mark permission recommendations as advisory.
