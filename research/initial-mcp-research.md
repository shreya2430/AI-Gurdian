# AI Guardian — Research & Engineering Blueprint

Research milestone · 22 December 2026 · Decision status: proposed

## 1. Product direction

AI Guardian is a local-first developer security review tool for MCP integrations. It should help a developer decide what to investigate and restrict before connecting a server. The intended journey remains **Scan → Understand → Investigate → Control**. The first release concentrates on the first three steps and prepares evidence for later enforcement.

**Recommendation** Build a reproducible, evidence-backed capability review for a pinned MCP integration. Start with local configuration and a local source checkout, then add GitHub URL ingestion. Show the origin and limits of every claim, flag broad access and propose review actions. Treat the differentiation as a hypothesis until developers prefer it to existing tools in a comparative trial.

The product should never certify a server as safe. A clean result only describes the checks that completed against the inspected artifacts.

## 2. Problem and audience

Primary user: an individual developer evaluating a third-party MCP server for a coding assistant. Secondary user: a reviewer assessing a pinned integration before approving it for a team.

The developer needs to answer which tools are exposed, what local or remote resources they may reach, what credentials are requested, what evidence supports each conclusion, and what remains unknown. A tool name or annotation alone cannot establish actual behavior. A server can have broader process privileges than its advertised tools suggest.

Success means a reviewer can identify a concrete permission concern, locate its evidence, understand the limits of the scan, and decide what to change before installation.

## 3. Competitive assessment

### Method and limits

Public GitHub default-branch source archives, repository metadata, recent commit metadata, documentation, issue and pull-request samples were collected on 22 December 2026. Source review covered selected implementation files and manifests. No competitor was installed or executed. The matrix records evidence from source or documentation, with unknown where the scope was not verified. Branch archives and commit metadata were fetched separately and are not guaranteed to be identical snapshots.

Legend: **F** fully supported for the stated narrow capability, **P** partially supported, **N** no support verified within an explicitly inspected scope, **U** unknown. F does not imply comprehensive security coverage. These ratings are not performance or effectiveness benchmarks.

| Capability | Cisco MCP Scanner | Snyk Agent Scan | MCP-XRay | Docker MCP Gateway |
|---|---|---|---|---|
| Inspect MCP tool metadata | F | F | P | P |
| Static source capability inference | F | U | P | U |
| Dependency vulnerability checks | F | U | U | U |
| Configuration discovery | P | F | P | P |
| Permission visualization | U | U | F | P |
| Runtime tool-call interception | U | U | U | F |
| Local/offline analysis option | F | P | F | P |
| Evidence-linked explanations | P | P | P | U |
| Enforce user-defined Allow/Ask/Deny at invocation | U | U | U | P |
| Compare pinned versions with evidence and policy impact | U | U | U | U |

The last two rows require targeted tests before any gap claim. In particular Docker exposes interception hooks, which could implement custom decisions. A configurable hook is distinct from a verified built-in approval workflow. No N ratings were assigned without sufficient negative evidence.

### Implementation notes

- [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) — Apache-2.0, active at collection. The Python package includes static, YARA, behavioral and dependency analyzers. `mcpscanner/core/analyzers/static_analyzer.py` handles pre-generated data without a live server. The package manifest includes a broad set of dependencies. Evaluate a subprocess adapter with explicit opt-in for cloud analyzers and versioned output fixtures. Inspect [static analyzer](https://github.com/cisco-ai-defense/mcp-scanner/blob/main/mcpscanner/core/analyzers/static_analyzer.py) and [package manifest](https://github.com/cisco-ai-defense/mcp-scanner/blob/main/pyproject.toml).
- [Snyk Agent Scan](https://github.com/snyk/agent-scan) — Apache-2.0, active. The original Invariant MCP-Scan repository redirects here. `inspect.py` discovers client configurations, `direct_scanner.py` constructs launch configurations, and `mcp_client.py` handles connections. The README warns that live inspection can execute commands or contact endpoints. Review consent, redaction and API behavior before adoption. [Inspection source](https://github.com/snyk/agent-scan/blob/main/src/agent_scan/inspect.py) · [direct scan source](https://github.com/snyk/agent-scan/blob/main/src/agent_scan/direct_scanner.py).
- [MCP-XRay](https://github.com/subhamku2020/MCP-XRay) — Apache-2.0. `core/scanner.py` walks candidate files and builds a graph from extracted tools. `core/extractors.py` parses Python decorators and other source patterns. `core/infer.py` uses action and resource keywords, so inferred permissions need corroboration. This directly overlaps the proposed visualization. [Scanner](https://github.com/subhamku2020/MCP-XRay/blob/main/core/scanner.py) · [inference](https://github.com/subhamku2020/MCP-XRay/blob/main/core/infer.py).
- [Docker MCP Gateway](https://github.com/docker/mcp-gateway) — MIT, repository marked archived at collection. Container lifecycle and gateway routing are established capabilities. `pkg/interceptors/interceptors.go` wraps `tools/call` with before/after middleware. Review the documented security boundary and current Docker alternatives before relying on it. [Interceptor source](https://github.com/docker/mcp-gateway/blob/main/pkg/interceptors/interceptors.go) · [security model](https://github.com/docker/mcp-gateway/blob/main/docs/security.md) · [Docker documentation](https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/).

Integration decision: start with an internal findings contract and evaluate Cisco as an optional external analyzer. Benchmark Snyk and XRay as baselines. Avoid importing a large dependency tree until license, output stability, installation and offline behavior have been tested. Do not fork a gateway for the MVP.

## 4. Server research

The issue sample contains 60 reports, ten per target, and the pull-request sample contains 11 records. See [issue sample](issue-sample.csv) and [pull-request sample](pull-request-sample.csv). Each row links to its original record. The issue sample is deliberately selected for relevance, includes open and closed reports, and is not a prevalence estimate. Reports were not independently reproduced. Several are closely related or may already be fixed. PRs are examples of implementation changes, not proof that every sampled issue was resolved.

| Target | Implementation reviewed | Review implications |
|---|---|---|
| [GitHub](https://github.com/github/github-mcp-server) | Go toolset metadata in `pkg/github/tools.go`; configuration documents read-only and tool selection | Credential scope and exposed tools both matter. Reports #4193 and #4108 concern misleading success or authorization failures. |
| [Filesystem](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) | TypeScript `lib.ts` path validation and `index.ts` tools | Reports #5976 and #5806 highlight symlink and read-only boundary concerns. Paths and process permissions need separate treatment. |
| [PostgreSQL](https://github.com/crystaldba/postgres-mcp) | Python `sql/safe_sql.py` restricted statement and function checks | Reports #178 and #243 illustrate why read-only labels do not settle data exposure or resource limits. The archived reference server is a separate project. |
| [Fetch](https://github.com/modelcontextprotocol/servers/tree/main/src/fetch) | Python `server.py` and `pinning.py` private-address checks, redirect handling and bounded reads | Reports #5557 and #5924 concern network boundaries and resource limits. Verify the installed version before applying historical findings. |
| [Slack](https://github.com/slackapi/slack-skills-plugin) | `.mcp.json` points to hosted Slack MCP with OAuth | Public plugin code does not establish hosted server internals. Reports #251 and #291 concern outcome ambiguity and incomplete visibility. |
| [Playwright](https://github.com/microsoft/playwright-mcp) | JavaScript entry point delegates to Playwright core; profile configuration documented | Reports #1907 and #1908 concern session isolation and retained network history. The implementation also resides in the upstream Playwright repository. |

License metadata reports MIT for GitHub, PostgreSQL and Slack, Apache-2.0 for Playwright, and no single SPDX assertion for the reference servers monorepo. Check individual package licenses before reuse.

### Patterns and interpretation

The selected sample contains 20 reliability, 9 compatibility, 9 security, 6 performance, 5 developer experience, 5 permissions, 4 data privacy, 1 authentication and 1 configuration labels. Categories are single-label analyst judgments. The sample is biased toward recent and relevant reports, including maintainer-generated tracking work.

Recurring themes include ambiguous outcomes, incomplete visibility, configuration-dependent boundaries and resource limits. These support investigating evidence quality and effective permissions. They do not establish demand for another scanner. Several reports concern implementation defects beyond the reach of a lightweight static review.

## 5. Proposed MVP

### P0

1. Accept a local MCP configuration and source directory. Support one documented JSON format first and a GitHub repository URL resolved to a commit as the next ingestion adapter.
2. Parse commands, arguments, environment variable names and remote URLs without launching the server. Redact values and credentials.
3. Inspect supported manifests and lockfiles for dependency advisories through OSV. Record the queried package versions and database response time. Unknown or unpinned versions remain unknown.
4. Extract tool definitions from a deliberately limited set of Python and TypeScript patterns. Accept exported tool metadata as an alternative. Mark unsupported or dynamic registration as uninspected.
5. Report evidence-backed findings with file locations, source revision, severity rationale, confidence, remediation and check coverage.
6. Provide a CLI and a locally served interactive report with filtering, evidence expansion and a tool inventory. Bind to loopback by default.
7. Export a review record in JSON. Include suggested actions as recommendations only.

### Deferred

Live tool discovery, a gateway, actual permission enforcement, AI question answering, continuous monitoring, network/filesystem telemetry and organization management. These require separate threat models and validation. No automatic execution of untrusted repositories or package installation in P0.

### Acceptance criteria

- A supported local fixture produces a report from one command with no server execution.
- Every finding links to evidence and identifies whether it is declared or inferred. Observed behavior requires a separate runtime source.
- Each check has a status of completed, skipped, unsupported or failed. Findings have independent confidence and severity.
- Credentials are absent from reports and logs in seeded secret tests.
- Repeated scans of identical inputs and advisory data produce stable finding IDs.
- A developer can identify one actionable concern and locate its supporting evidence in a usability test.

## 6. Architecture

### Components

```
CLI / loopback report
        |
Scan application service
        |
Input snapshot and provenance
        |
Independent check adapters
  config | source | dependencies | tool metadata
        |
Normalized findings + check coverage
        |
Redaction and report generation
        |
JSON export / SQLite scan history
```

Use Python for the core, Typer for CLI, Pydantic for validated models and FastAPI for the local report API. Start with server-rendered or static HTML if it meets the interaction requirements. Introduce React and TypeScript when the report needs richer state. SQLite is optional for history and can wait until the first report works. Use pytest, Ruff and type checking. Package on PyPI after verifying installation on supported platforms. Docker is an optional distribution path.

### Data contract

- **Scan** contains input digest, revision, time, tool versions and check statuses.
- **Evidence** contains an artifact identifier, relative location, redacted excerpt, provenance and limitations.
- **Capability** contains tool identity, action, resource, evidence references and origin of claim.
- **Finding** contains rule ID, stable fingerprint, severity, confidence, evidence references, impact and recommendation.
- **Check result** records completion status, errors, scope and external data sources.

Severity describes potential impact. Confidence describes strength of evidence. A missing tool annotation is unknown, and an annotation is a server declaration. Static inference should not be promoted to observed behavior.

### Security boundaries

Treat repository contents, tool descriptions and configuration as untrusted data. Bound archive size, file count, depth, time and memory. Reject path traversal, symlinks escaping the workspace and unsafe archive entries. Do not run repository hooks, package managers or arbitrary commands. Avoid embedding raw source or secrets in logs.

GitHub ingestion should allow only intended public GitHub endpoints, pin the resolved commit, validate redirects and limit downloads. OSV queries disclose package names and versions, so document network use and provide an offline mode. Restrict local API origins and host headers, use CSRF protection for state-changing routes, and avoid exposing the service on all interfaces.

Future live discovery must be explicit and isolated with no inherited secrets, restricted network, resource limits and a disposable environment. Container isolation alone is insufficient. Remote endpoints may see requests and credentials. Future gateway policy must check every invocation, including direct calls, with default deny for unknown tools. Approval must bind to the exact tool, arguments, identity and policy version. Bypassing the gateway remains outside its protection.

## 7. Development plan

| Stage | Deliverable | Exit condition |
|---|---|---|
| 1 · Discovery | Research, hypotheses, source review | Select one workflow and approve scope |
| 2 · Core | Snapshot, config parser, findings and coverage | Deterministic fixture reports |
| 3 · Analysis | Tool extraction and OSV adapter | Failures and unsupported inputs visible |
| 4 · Experience | Local report and evidence viewer | User can investigate a finding |
| 5 · Validation | Comparative trials, security tests, packaging | Reproducible installation and documented limits |
| 6 · Later | Analyst and permission gateway | Separate consent and enforcement design approved |

A 3–4 week solo sprint is plausible for a narrow prototype and initial validation. Production packaging, robust multi-language extraction and secure runtime enforcement can extend the schedule substantially. Time-box the first release to a small fixture set and supported formats.

### Kiro and Codex workflow

Use Kiro for a small requirements specification and acceptance scenarios per milestone. Reserve credits for architecture review and difficult tasks. Use Codex for bounded implementation, tests and review of one component at a time. The developer owns design decisions and reviews generated changes. Keep a decision log and run tests after each change. Avoid generating the entire repository in one request.

## 8. Validation and open decisions

1. Compare AI Guardian's report with Cisco, Snyk and XRay on the same pinned fixtures. Record setup time, coverage, false positives, missing evidence and whether the user can locate supporting code.
2. Ask five developers to review an unfamiliar integration using each available workflow. Record task completion and time to a defensible decision. Reconsider the positioning if existing tools already meet the need.
3. Verify SDK version compatibility and protocol behavior using fixtures. Live discovery is a separate feasibility experiment.
4. Test source extraction precision against dynamic registrations and misleading names. Publish unsupported patterns.
5. Review current licenses, release cadence, CLI output stability and cloud dependencies before integrating a scanner.
6. Decide whether the first public release needs a web server or a static report. Favor the simpler option if usability is equivalent.

## 9. Engineering standards

Require unit tests for parsers and rules, integration tests for adapters, and adversarial fixtures for traversal, secret leakage, oversized input, malicious metadata and failed checks. Pin dependencies and run CI on supported platforms. Document limitations and false positives. Publish example reports, installation steps, security policy and a contribution guide.

## 10. Decision gate

Approve the narrow local review workflow before implementation. The strongest proposed advantage is traceable capability evidence across configuration, source and tool metadata. Market differentiation remains unproven. If the comparison shows limited benefit, narrow further to a reusable evidence adapter or contribute improvements upstream.

## 11. Handoff

For the next Codex session, use this blueprint and the two CSV samples as context. Start by reviewing the proposed MVP and deciding the first supported configuration format. Create a small requirements specification and fixture plan after the scope is agreed. Implement incrementally with tests and review each security boundary.

### Research provenance

Default-branch commit metadata at collection included Cisco `cf95ca264953`, Snyk `0adf0e0169c5`, XRay `629c524fafa1`, Docker `4b5180c5ba8e`, GitHub `d4f968c1d28d`, reference servers `27190e142ff4`, PostgreSQL `03c9b31684c1`, Slack `30615285a07d` and Playwright `e6d269a903f8`. These are reference points for follow-up review. Issue and PR records are public reports and may change.

### Competitor issue and pull-request observations

- Cisco reports [#404](https://github.com/cisco-ai-defense/mcp-scanner/issues/404), [#401](https://github.com/cisco-ai-defense/mcp-scanner/issues/401) and [#402](https://github.com/cisco-ai-defense/mcp-scanner/issues/402) question how safe results are derived from annotations or incomplete analyzer responses. [PR #413](https://github.com/cisco-ai-defense/mcp-scanner/pull/413) proposes distinguishing unchecked files from safe results. These are reported concerns and proposed changes.
- Snyk [PR #603](https://github.com/snyk/agent-scan/pull/603) concerns remote discovery for token-based scans. Its [CLI reference](https://github.com/snyk/agent-scan/blob/main/docs/cli-reference.md) distinguishes version-dependent output formats. The collected issue endpoint returned no standalone issues in the recent sample, so issue coverage is incomplete.
- XRay returned no issues or PRs in the collected sample. Its source establishes overlap, while maintenance and community demand require more evidence.
- Docker [issue #645](https://github.com/docker/mcp-gateway/issues/645) and [PR #646](https://github.com/docker/mcp-gateway/pull/646) concern resource metadata propagation. [Issue #647](https://github.com/docker/mcp-gateway/issues/647) and [PR #649](https://github.com/docker/mcp-gateway/pull/649) concern OAuth discovery. Gateway integration requires protocol compatibility testing.

### First increment specification

Proposed input is a local JSON object containing an `mcpServers` map and an optional source directory. Preserve unknown fields as untrusted metadata, report unsupported formats and never resolve environment variables into a report. A configuration entry may have no associated source. In that case produce configuration findings and mark source checks skipped.

The initial command should accept a config path and optional source path, and write a self-contained HTML report plus JSON. CLI exit codes should distinguish operational failure from a completed scan with findings. The report should show check coverage prominently, with a source excerpt and rationale for each finding. GitHub URL ingestion follows once the local flow is validated. If a GitHub URL is mandatory for the first release, include the bounded fetch adapter in the first milestone and reduce source-language coverage.

### Threat-model test cases

- A config command attempts to run on scan. Verify no process is started.
- A source archive contains traversal entries or an escaping symlink. Verify rejection.
- A manifest contains credentials in a URL. Verify output and logs redact them.
- A dependency has an unpinned version or the advisory service fails. Verify unknown or failed status.
- A tool claims read-only while its source contains a write operation. Show both claims with evidence and qualify the inference.
- Tool descriptions contain instructions addressed to an assistant. Treat them as data in the report and any future analyst.
- A future gateway receives an unlisted direct call or altered approval arguments. Verify denial before forwarding.

### Research completion limits

The 60 issue rows are categorized from public titles and selected descriptions. The 11 PR rows provide a small change sample, and a comprehensive issue-to-PR linkage remains open. The source review was selective. No full feature parity tests, exploit reproduction, runtime benchmarks, or developer interviews have been completed. The competitive matrix and proposed differentiation require validation before implementation commitments.
