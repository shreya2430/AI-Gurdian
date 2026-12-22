# Roadmap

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

## Open decisions

- Which Cisco release and analyzer set pass the offline test?
- Which input formats are essential for the first users?
- Does a self-contained report satisfy the interaction needs?
- Does the evidence workflow outperform existing scanner reports in a small comparison?

Record decisions and evidence before committing to the next phase.
