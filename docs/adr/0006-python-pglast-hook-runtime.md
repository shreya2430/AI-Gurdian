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

## Packaging check (27 December 2026, macOS)

- **Install route chosen:** a virtual environment created on first use. `hooks/setup` runs in the background at session start. It uses uv when present (uv downloads a suitable Python if needed), else `python3 -m venv` with Python 3.11 or later. It installs the plugin folder into `${CLAUDE_PLUGIN_DATA}/runtime` and writes a stamp, so later sessions skip the work.
  - A build takes about 2 s with uv's cache warm. A cold build downloads pglast and setuptools, so it needs network access once.
  - The build goes into a temporary folder and is moved into place only after `import pglast, ai_guardian.guard.hook` works, so a half-built runtime is never used.
  - `[tool.uv] cache-keys` covers `src/**/*.py`, so a changed source file is rebuilt, not served from uv's cache (checked).
- **Until the runtime is ready,** database calls ask with "AI Guardian is still setting up". Other calls are untouched.
- **Timing** (`hooks/guard`, 20 runs each, Python 3.14 runtime, checker stubbed):
  - database call (psql, MCP SQL tool): median 39–40 ms, which is mostly Python start-up;
  - call with no database keyword: median 14–19 ms (no Python started);
  - a bare `import pglast` in the runtime: about 40 ms.
  - with the full checker (Task 6): database call median 78–82 ms (p95 83–90 ms). About 20 ms is Python start-up and about 18 ms is importing pglast; the check itself takes about 1 ms.
- **Linux** (checked 27 December 2026, in Docker, with a clean copy of the plugin): the runtime built in about 6 s and every decision matched macOS.
  - `python:3.12-slim` on arm64, with pip: database call median 49 ms (p95 54 ms); call with no database keyword median 3 ms.
  - `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` on x86-64 under emulation, with uv: decisions correct; its timings measure the emulator, not AI Guardian.
  - Both pip and uv build inside the plugin folder and leave `build/` and `*.egg-info` there. They don't change the stamp. With a read-only plugin folder, setup fails with both (checked), and database calls then ask with the setup message. Claude Code's plugin cache is writable, so this only matters for unusual installs.
- **In real use** (`reports/2026-12-27-real-world-test.md`, 301 decisions in live Claude Code runs): deciding takes 0.7 ms at the median and 11 ms at p95 inside Python. A whole database call through `hooks/guard` took 73 ms median and 81 ms p95 on the same Mac, so the spec's "well under 100 ms" holds.
- **Windows** is not supported.
