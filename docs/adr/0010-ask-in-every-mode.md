# ADR-0010: Ask in every permission mode; only strict mode denies

- **Status:** Proposed, 27 December 2026 [Claude Code's call, made overnight; for the owner to review]. It supersedes two rows of ADR-0003: the explicit deny in `bypassPermissions` and `dontAsk`, and "unknown defers to the normal prompt".
- **Decided by:** waiting on the project owner

## Context

- ADR-0003 asked about destructive statements, but denied them in `bypassPermissions` and `dontAsk`, because nobody might be there to answer.
- Tonight's experiments (`research/sql-classifier-spike.md`, "Experiments") show that Claude Code refuses an unanswered hook `ask` in every mode tested, including `bypassPermissions` and `dontAsk`, and even when the user has an allow rule for the tool.
- The owner's principle is to ask rather than just block.
- ADR-0003 also sent unparseable SQL to Claude Code's normal flow. For the many users with an "always allow" rule on their SQL tool, that flow runs the SQL with no prompt. Claude Code's `defer` answer would also end the turn in `-p` runs.

## Decision

- Destructive statements get `ask` in every permission mode, with the ⚠ warning when the database is not marked as development. Claude Code itself refuses the call when nobody can answer.
- `deny` is used only when the user turns strict mode on, for destructive statements on databases not marked as development.
- SQL that can't be parsed in a recognised SQL tool gets `ask`, on every database.
- "No opinion" is expressed by printing nothing, never by `defer`.

## Consequences

- Users in an attended `bypassPermissions` session can still approve a destructive statement, as long as Claude Code shows them hook prompts there. The documentation doesn't say whether it does, so this needs a manual check.
- If a future Claude Code version starts running unanswered asks in some mode, this decision must be revisited. The real-world test re-runs this check.
