# MVP requirements

## Review
- Inventory common workspace locations and optionally user-level locations.
- Import local JSON configuration, tools/list snapshots, skill directories and plugin directories.
- Check skill frontmatter constraints, local plugin component references, embedded credentials and common suspicious instruction patterns.
- Record file-level coverage and locations without copying source text into reports.
- Generate searchable HTML and JSON output. Return incomplete status for invalid input.
- Optionally integrate Cisco static YARA analysis on a tools/list snapshot.

## Control
- Discover tools only from an explicitly supplied local command.
- Generate an editable default-deny policy for filesystem or PostgreSQL profiles.
- Check the pinned tool definition and supported arguments at each proxied call.
- Restrict filesystem paths to configured roots. Restrict SQL to a narrow parsed SELECT subset with a limit.
- Preview and reversibly wrap one local stdio server in a Claude-style configuration.
- Write redacted decision events and generate a local policy report.

## Acceptance
- Review does not launch input commands or access external services by design.
- Invalid policy, unknown tools, changed definitions and unsupported arguments are denied.
- Test allowed and denied paths, SQL writes, functions and missing limits, malformed input and credential redaction.
- Verify discovery, initialization, listing, allowed calls and denied calls through a local test server.
- Explain limitations in the README and security documentation.

## Exclusions
Automatic publisher verification, runtime skill enforcement, HTTP MCP, Windows support, response filtering, live approval prompts and AI chat remain future work. Static findings do not guarantee safety.
