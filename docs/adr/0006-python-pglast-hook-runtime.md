# ADR-0006: Python and pglast for the v1 hook, after a packaging check

- **Status:** Proposed, 26 December 2026. Claude Code and Codex agree.
- **Decided by:** waiting on the project owner

## Context

- v0.1 is written in Python and already uses pglast, which wraps libpg_query, PostgreSQL's own parser.
- The throwaway test measured speed on one Mac:
  - A new Python process that imports pglast takes about 47 ms. Bare Python takes about 23 ms.
  - Classifying a statement takes about 0.04 ms. Process start-up dominates.
- pglast ships prebuilt native packages (wheels). Claude Code plugins have no built-in way to install Python dependencies, and not every user has Python 3.11 or later.
- The hook runs on every Bash call, so it has to exit quickly for commands that don't touch a database.

## Decision

- Build the v1 hook in Python 3.11 or later with pglast. Reuse v0.1's code and tests where they fit.
- Before feature work depends on it, a packaging check must show a clean install and a working hook on macOS and Linux. Windows support is to be decided.
  - The packaging check also chooses the install route. Candidates: a uv-managed environment, a virtual environment created on first run, or a standalone binary.
- On the Bash path, a cheap check for database keywords runs before pglast is imported.

## Alternatives

- **TypeScript, with libpg_query compiled to WebAssembly.** There is no native build. But Node is not on every Claude Code install, and it means a new codebase.
- **Go or Rust, with pg_query_go or pg_query.rs.** A single binary is the easiest install. But it means a new codebase and a separate build for each platform.

Revisit this decision if the packaging check fails.

## Consequences

- This is the fastest route, and it carries over v0.1's tests and experience with the parser.
- Users without a suitable Python will find it harder to install until packaging is solved.
