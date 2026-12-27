"""Find common local integration files without starting any integration."""
from pathlib import Path

from .review import digest, scan

WORKSPACE_LOCATIONS = (
    ".mcp.json", ".vscode/mcp.json", ".cursor/mcp.json", ".claude/settings.json",
    ".claude/skills", ".agents/skills", ".claude-plugin/plugin.json",
)
USER_LOCATIONS = (
    ".claude.json", ".claude/settings.json", ".claude/skills",
    ".agents/skills", ".claude/plugins/cache",
)


def inventory(workspace: Path, include_user: bool = False) -> dict:
    workspace = workspace.resolve()
    if not workspace.is_dir():
        raise ValueError("workspace must be a directory")
    roots = [(workspace, "workspace", WORKSPACE_LOCATIONS)]
    if include_user:
        roots.append((Path.home().resolve(), "user", USER_LOCATIONS))
    combined = {"format_version": 1, "assessment": "no_findings", "checks": [],
                "findings": [], "tools": [], "limitations": [
                    "Only documented local locations are checked. Other clients and remote integrations are unknown.",
                    "No code was executed. Static checks cannot verify runtime behavior or publisher identity.",
                ]}
    incomplete = False
    for root, label, locations in roots:
        for location in locations:
            path = root / location
            if not path.exists() and not path.is_symlink():
                continue
            prefix = label + "/" + location
            try:
                relative_parts = Path(location).parts
                current = root
                for part in relative_parts:
                    current = current / part
                    if current.is_symlink():
                        raise ValueError("symbolic link")
                report = scan(path)
                def location_of(relative):
                    return prefix if path.is_file() else prefix + "/" + relative
                incomplete |= report["assessment"] == "incomplete"
                for check in report["checks"]:
                    combined["checks"].append({**check, "artifact": location_of(check["artifact"])})
                for finding in report["findings"]:
                    combined["findings"].append({**finding, "id": digest([prefix, finding["id"]])[:16],
                                                 "evidence": location_of(finding["evidence"])})
                for tool in report["tools"]:
                    combined["tools"].append({**tool, "source": location_of(tool["source"])})
            except (OSError, ValueError, UnicodeError, RecursionError):
                incomplete = True
                combined["checks"].append({"artifact": prefix, "status": "failed"})
    if incomplete or not combined["checks"]:
        combined["assessment"] = "incomplete"
    elif combined["findings"]:
        combined["assessment"] = "needs_review"
    return combined
