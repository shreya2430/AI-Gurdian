# MVP validation

## Executed

On macOS ARM64 with Python 3.12.7:

- Automated pytest suite: 22 tests passed, including malformed inputs, secret redaction, HTML escaping, path constraints, SQL restrictions, policy matching, configuration restoration, discovery, proxy calls and pipelined requests.
- Full CLI workflow: discovery, policy creation, preview, install, allowed and denied calls, report and uninstall passed against the demo server.
- Cisco 4.8.9 static YARA adapter: suspicious fixture produced two high-severity Cisco findings alongside local rules.
- Filesystem MCP 2.5.0 installed into a temporary directory with npm lifecycle scripts disabled. Discovery returned its tool definitions. The proxy initialized successfully, exposed eight read tools, forwarded a permitted read, denied an outside-root read and denied a write.
- PostgreSQL SQL policy tests cover parsed SELECT, limits, writes, functions, multiple statements and locking clauses. A live PostgreSQL server has not been tested.

## Limits

The real-server check used a temporary directory and synthetic content. Claude Code 2.1.355 accepted the wrapped server in an isolated temporary user configuration. Its health check reported Not checked because the temporary folder was untrusted; a trusted interactive Claude session remains unverified. OS-enforced network isolation was unavailable. The Cisco SDK initially attempted an import-time model-cost fetch; the local model-cost setting removed the observed warning. Native code can bypass Python audit hooks.

The test results establish the exercised paths only. They do not establish resistance to every bypass, complete plugin compatibility, production readiness or detection accuracy.

## Reproduce

Run the pytest suite from the repository root. For the real server, install a pinned Filesystem MCP version in a disposable directory, use a temporary allowed root, and follow the discovery and policy workflow in the README. Review all commands before executing a third-party server.
