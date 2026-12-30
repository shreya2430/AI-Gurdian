# Architecture decision records

Each record captures one decision: its context, what we decided and the consequences. A record stays **Proposed** until the project owner accepts it. A record is never edited to reverse a decision. Instead, a new record supersedes it.

| # | Decision | Status |
|---|---|---|
| [0001](0001-v1-scope-postgres-guard.md) | v1 guards Postgres databases against accidental destruction by coding agents | Accepted |
| [0002](0002-enforce-with-claude-code-hook.md) | Enforce with a Claude Code PreToolUse hook, not the stdio proxy | Accepted |
| [0003](0003-three-way-sql-policy.md) | Three-way SQL decision policy | Accepted |
| [0004](0004-shell-commands-recognised-shapes-only.md) | Shell commands: classify only recognised shapes | Proposed |
| [0005](0005-development-databases-explicit.md) | Development databases are marked explicitly | Accepted |
| [0006](0006-python-pglast-hook-runtime.md) | Python and pglast for the v1 hook, after a packaging check | Proposed |
| [0007](0007-fail-closed-show-sql-log-safely.md) | Fail closed, show the SQL, log without secrets | Proposed |
| [0008](0008-docs-in-repo-work-in-jira.md) | The repo holds the docs; Jira tracks the work | Proposed, waiting on the owner |
| [0009](0009-agent-cannot-loosen-guardian.md) | The agent cannot loosen AI Guardian without asking | Proposed |
| [0010](0010-ask-in-every-mode.md) | Ask in every permission mode; only strict mode denies | Proposed (supersedes part of 0003) |

v1 was built on all ten, including the Proposed ones, so that the owner could review working software. Waiting on the owner: 0004, 0006 (its packaging check passed on macOS and Linux), 0007, 0008, 0009 and 0010. [How AI Guardian decides](../how-it-decides.md) describes the result in user terms.

## Template

```markdown
# ADR-NNNN: Title

- **Status:** Proposed | Accepted | Superseded by ADR-NNNN, with the date
- **Decided by:** who decided; who proposed and reviewed it

## Context
## Decision
## Consequences
```
