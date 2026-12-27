> Historical planning document. Current scope and implementation are described in [README](README.md), [MVP requirements](docs/mvp-requirements.md) and [architecture](docs/architecture.md).

# AI Guardian Project Plan

Status: proposed · 22 December 2026

## Goal

Build a local-first MCP security review platform for individual developers. Reuse existing analysis engines where they provide useful, verifiable results. Own the workflow, evidence model, permission recommendations and eventual enforcement.

The first release should help a developer review one MCP integration and understand what was checked, what was found and what remains unknown.

## 1. Research findings and decision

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

## 2. MVP scope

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

## 3. Proposed architecture

CLI and local report → scan service → input validation and redaction → analyzers → findings and coverage → report and JSON export.

The scan service calls a Cisco adapter through a small internal interface. A configuration analyzer handles our own local rules. Future analyzers can implement the same interface.

### Components

- **Input layer** reads supported JSON, enforces size limits and records artifact hashes.
- **Cisco adapter** selects approved analyzers, maps results and reports failures. Run in a constrained subprocess if needed for environment isolation.
- **Configuration analyzer** flags broad filesystem arguments, secret-bearing values and risky launch settings without running commands.
- **Findings model** records rule ID, analyzer/version, severity, confidence, evidence reference, explanation and recommendation.
- **Coverage model** records each check as completed, partial, failed, skipped or unsupported. Preserve per-analyzer errors after redaction.
- **Report** renders escaped evidence and searchable findings. Start with self-contained HTML and a Typer CLI. Add FastAPI or React only when interactions justify them.

Python, Pydantic and pytest are the initial stack. Keep core logic independent of the UI. SQLite is deferred until scan history is needed.

### Trust boundaries

Treat imported configurations and tool descriptions as untrusted. Never execute commands from imported configurations during MVP scans. Avoid resolving secret variables. Bound input sizes and processing time. Escape HTML and exclude secrets from reports and logs. Disable network access during offline scans and verify this with tests. Do not treat a failed check as clean.

## 4. Phases and tasks

### Phase 0 — Cisco feasibility

Goal: decide whether Cisco is suitable for the first release.

- [ ] Pin a release and inspect its license, dependencies and installation requirements.
- [ ] Install in a disposable environment without credentials.
- [ ] Run static scans on benign, suspicious and malformed tool snapshots.
- [ ] Check actual network access, environment loading and behavior with network blocked.
- [ ] Capture findings, status, errors, runtime and output shape.
- [ ] Compare SDK and CLI integration effort.
- [ ] Record adopt, limit or replace decision with evidence.

Exit gate: reproducible results and explicit failure handling, with acceptable offline behavior. If the gate fails, keep the adapter interface and evaluate a smaller YARA integration or another engine.

### Phase 1 — Requirements and architecture

Goal: agree on the first release.

- [ ] Finalize supported input schemas and examples.
- [ ] Write acceptance criteria and threat model.
- [ ] Define findings and coverage schemas.
- [ ] Document the Cisco integration decision and privacy boundary.
- [ ] Sketch the report and approve the MVP backlog.

Exit gate: agreed scope and testable requirements.

### Phase 2 — Core scanning

Goal: produce reproducible reports from local inputs.

- [ ] Implement configuration and snapshot validation.
- [ ] Implement redaction and resource limits.
- [ ] Implement Cisco adapter and local configuration checks.
- [ ] Normalize evidence and analyzer statuses.
- [ ] Add fixtures and tests for errors, secrets and unsupported inputs.

Exit gate: deterministic JSON output and passing security tests.

### Phase 3 — Developer experience

Goal: make findings understandable.

- [ ] Build HTML report with tool inventory and severity filters.
- [ ] Add evidence expansion and explanations.
- [ ] Add permission suggestions with clear uncertainty labels.
- [ ] Package CLI and write installation instructions.
- [ ] Test the review workflow with developers.

Exit gate: a reviewer can locate evidence and identify an actionable concern.

### Phase 4 — Permission management

Goal: design and validate actual controls.

- [ ] Define Allow, Ask and Deny semantics and approval lifecycle.
- [ ] Evaluate existing gateway integration options.
- [ ] Enforce policy at every tool invocation, including direct calls.
- [ ] Test denial, policy changes, approval replay and gateway bypass boundaries.
- [ ] Add redacted audit records.

Exit gate: separate enforcement threat model and passing adversarial tests.

### Phase 5 — Expansion and release

- [ ] Evaluate evidence-grounded AI answers with explicit data consent.
- [ ] Add safe version comparison and optional additional analyzers.
- [ ] Publish security limitations, contribution guide and release process.
- [ ] Validate installation and demo on supported platforms.

## 5. First milestone task order

Start with Phase 0 only. No application implementation is planned until its results and the MVP scope are reviewed. Use Codex for the feasibility investigation and documentation. Use Kiro credits selectively for the Phase 1 requirements and design review.

A rough estimate is 2–4 days for feasibility, 2–3 days for design and several weeks for the scoped MVP. Re-estimate after the feasibility results.

## 6. Open decisions

- Which Cisco release and analyzer set pass the offline test?
- Which input formats are essential for the first users?
- Does a self-contained report satisfy the interaction needs?
- Does the evidence workflow outperform existing scanner reports in a small comparison?

Record decisions and evidence before committing to the next phase.
