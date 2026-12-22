# Architecture

Status: proposed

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
