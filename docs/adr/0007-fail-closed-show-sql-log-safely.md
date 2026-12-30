# ADR-0007: Fail closed, show the SQL, log without secrets

- **Status:** Proposed, 26 December 2026. Claude Code and Codex agree.
- **Decided by:** waiting on the project owner

## Context

- Claude Code lets a call through when a hook fails or times out, unless the hook sets `onFailure: "block"`.
- Users need to see why something was stopped.
- A record of decisions helps during trials and with bug reports. But SQL text and connection strings can contain secrets or personal data.

## Decision

- The hook sets `onFailure: "block"` and a timeout of a few seconds (the design doc sets the value). A crash or a timeout blocks the call.
- "Cannot parse" is a decision, not a failure: it falls back to the normal prompt.
- An ask or a deny shows the exact SQL (shortened if very long), the database it applies to and the reason. A deny also says what to do instead, such as running the statement yourself or switching permission mode.
- Each decision is appended to a local log with:
  - the time and the tool
  - the database it applied to
  - the class and the reason
  - the statement types
  - pglast's query fingerprint, which is the same for queries that differ only in their values
- The log never contains connection strings, passwords or query text.

## Consequences

- A broken install blocks database tools until it is fixed. That is safer than letting calls through, but more disruptive, so the hook must be easy to check and repair.
- Trial users can share their logs without leaking data. The fingerprint is enough to group repeated false alarms.
