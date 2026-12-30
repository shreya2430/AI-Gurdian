# ADR-0011: Check servers with a sandbox trial run, not only by reading them

- **Status:** Proposed, 30 December 2026 [Claude Code's call; for the owner to review]
- **Decided by:** waiting on the project owner

## Context

- Every widely used MCP scanner we found reads code or tool descriptions and stops there (research notes, 30 December). Attacks that only show up when code runs (an install script that phones home, a server that reads `~/.ssh` at start, tools that change after the first listing) get past them.
- The owner asked for a way to tell people whether a server is safe to install, including "harmful or weird logs".
- Running an unknown package on the user's machine to find out is exactly the risk we warn about.

## Decision

- `guardian vet` runs registry checks, a file scan and a tool-description lint everywhere, and adds a trial run in Docker when Docker is available.
- The trial runs in three steps that share one throwaway volume. Download has the network on and install scripts off. Install scripts then run with the network off, traced. The server then starts with the network off, traced, and is asked for its tools twice.
- Decoy secrets carry a random marker. Fake DNS and web servers inside the container record where the package tried to go.
- Without Docker the trial is skipped and the report says so. A missing check is never shown as a pass.

## Consequences

- A check takes 10–60 seconds the first time, plus a one-time image build.
- A package that only misbehaves with real credentials, after a delay longer than the trial, or on a date can still pass. The report lists what wasn't checked.
- Docker images are only asked for their tools, with no tracing. Remote servers are checked from their address only.
