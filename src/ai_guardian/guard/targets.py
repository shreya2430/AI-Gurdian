"""Named targets for databases and destructive shell actions.

A target's key ("supabase:abcd1234", "host:localhost", "path:/tmp/cache") is
what the development list in config.toml matches against. The label is how
messages name it ("supabase project abcd1234", "files in /tmp/cache").
"""

from __future__ import annotations

from dataclasses import dataclass

KINDS = ("host", "mcp", "supabase", "neon", "path", "git", "cloud", "infra")


@dataclass(frozen=True)
class Target:
    kind: str  # host | mcp | supabase | neon | unknown
    ident: str
    label: str

    def key(self) -> str:
        return f"{self.kind}:{self.ident}"


UNKNOWN_TARGET = Target("unknown", "", "an unknown database")


def host_target(host: str) -> Target:
    host = host.strip().lower()
    return Target("host", host, f"the database on {host}")


def mcp_target(server: str) -> Target:
    return Target("mcp", server, f"MCP server {server}")


def supabase_target(project: str) -> Target:
    return Target("supabase", project, f"supabase project {project}")


def neon_target(project: str) -> Target:
    return Target("neon", project, f"neon project {project}")
