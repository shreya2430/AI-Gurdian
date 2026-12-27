# Security considerations

AI Guardian is an early local MVP. Review its policies and limitations before relying on it.

- Static patterns can miss malicious content or flag benign instructions. Provenance and publisher identity are unverified.
- The scanner does not execute imported commands. The explicit discover and run commands do execute the supplied server.
- The proxy only protects requests routed through it. A malicious server can ignore arguments, access its own environment or lie about tool definitions.
- Path resolution rejects symlinks and traversal at check time. A filesystem race can still occur before the server opens a file. Use OS-level restrictions.
- SQL validation accepts a deliberately small parsed subset. Views, operators, database permissions and server behavior remain outside the check. Use a restricted database role.
- A tool hash detects a changed definition after discovery. It does not pin executable code. Pin the server version separately.
- Client configuration and backups may contain credentials. The installer creates private replacement files and backups. Keep policy, reports and audit logs local.
- Cisco installation downloads dependencies. The optional scanner is configured for static YARA with a minimal environment; verify network isolation at the operating system level when required.
- Skills and plugins are reviewed statically. Their execution is not intercepted.
- The proxy supports a limited stdio protocol surface. Unsupported methods are rejected. It is not a general MCP gateway.

Report security concerns through the repository's private vulnerability reporting channel if enabled, or contact the maintainer privately. Avoid including secrets in public issues.
