"""Optional Cisco CLI adapter. No remote analyzers are selected."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from .review import MAX_FILE


def scan_snapshot(snapshot: Path) -> dict:
    executable = shutil.which("mcp-scanner")
    if not executable:
        return {"status": "unsupported", "findings": [], "reason": "Cisco CLI not installed"}
    # A clean cwd and environment prevent implicit .env and credential inheritance.
    with tempfile.TemporaryDirectory(prefix="guardian-cisco-") as directory:
        env = {"PATH": os.defpath, "HOME": directory, "LITELLM_LOCAL_MODEL_COST_MAP": "True"}
        try:
            result = subprocess.run(
                [executable, "--analyzers", "yara", "--format", "raw", "static",
                 "--tools", str(snapshot.absolute())],
                cwd=directory, env=env, capture_output=True, timeout=45, check=False)
            if result.returncode or len(result.stdout) > MAX_FILE * 8:
                raise ValueError("scanner failed")
            data = json.loads(result.stdout)
            findings = []
            statuses = []
            for item in data["scan_results"]:
                statuses.append(item.get("status", "unknown"))
                for analyzer, value in (item.get("findings") or {}).items():
                    if not isinstance(value, dict):
                        continue
                    for threat in value.get("threat_names", []):
                        findings.append({"rule": "cisco." + analyzer,
                            "severity": str(value.get("severity", "UNKNOWN")).lower(),
                            "title": str(threat)[:120], "origin": "cisco-yara",
                            "evidence": "tools/list: " + str(item.get("tool_name", "unknown"))[:120],
                            "recommendation": "Inspect the original tool definition."})
            status = "completed" if statuses and all(s == "completed" for s in statuses) else "partial"
            return {"status": status, "findings": findings}
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            return {"status": "failed", "findings": [], "reason": "Cisco scan failed"}
