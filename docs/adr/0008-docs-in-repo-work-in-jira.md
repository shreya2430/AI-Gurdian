# ADR-0008: The repo holds the docs; Jira tracks the work

- **Status:** Proposed, 26 December 2026. Waiting on the project owner.
- **Decided by:** waiting on the project owner

## Context

The owner wants Jira tasks, documentation and ADRs, and may set up Confluence. Codex works only from the repository, and open-source users will read the docs on GitHub.

## Decision

- Specs and ADRs live in the repo, in `docs/superpowers/specs/` and `docs/adr/`. The repo is the source of truth.
- Jira holds epics and tasks. Each task links to the spec or ADR it implements, and to its pull request.
- If Confluence is set up, it holds a project overview that links to the repo docs instead of copying them.

## Consequences

- There is one source of truth, and both agents can read it.
- Claude Code can create Jira issues or Confluence pages only after an Atlassian site exists and the Atlassian connector is signed in.
- Users will report bugs as GitHub issues. Whether to link those to Jira is a later decision.
