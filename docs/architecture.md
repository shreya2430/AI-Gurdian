# Architecture

## Review path

CLI → bounded local artifact reader → format checks and pattern rules → findings and coverage → HTML / JSON.

The reader skips symlinks and common dependency directories. It limits file size and directory entries. Skill frontmatter uses safe YAML loading. Plugin references are checked for local containment. Source text is not included in reports.

An optional Cisco adapter invokes the installed CLI in a temporary working directory with a minimal environment and static YARA selected. OS-level network isolation remains an operator responsibility.

## Control path

Client → Guardian stdio proxy → selected MCP server.

The proxy filters tools/list against policy and full-definition hashes. Each tools/call is checked against the allowlist, observed hash and profile constraints. Decisions are recorded without argument values. The proxy accepts a limited set of JSON-RPC methods and rejects unsupported requests.

## Modules
- inventory.py discovers common local integration locations.
- review.py handles parsing, findings, coverage and HTML.
- cisco.py translates optional Cisco output.
- policy.py validates policies, filesystem arguments and parsed PostgreSQL expressions.
- proxy.py mediates stdio requests and logs decisions.
- discovery.py explicitly starts a selected server to fetch tool definitions.
- configure.py previews and applies reversible client configuration changes.
- cli.py connects the workflows.

## Boundaries

The user chooses trusted server commands, policy files and output locations. Server responses and tool descriptions are untrusted. The proxy does not sandbox the server process. A server can misrepresent its behavior. Path checks cannot eliminate filesystem races. SQL parsing cannot prove the safety of database objects. See SECURITY.md.
