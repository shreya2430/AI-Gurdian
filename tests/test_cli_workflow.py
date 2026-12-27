"""Exercise the installed command workflow with a disposable configuration."""
import json
import os
from pathlib import Path
import subprocess
import sys


def test_complete_workflow(tmp_path):
    server = [sys.executable, str(Path(__file__).resolve().parents[1] / "examples/demo_server.py")]

    def cli(*args):
        result = subprocess.run([sys.executable, "-m", "ai_guardian", *map(str, args)],
                                capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, result.stderr

    snapshot, policy = tmp_path / "tools.json", tmp_path / "policy.json"
    cli("discover", "--output", snapshot, "--", *server)
    cli("policy", snapshot, "--profile", "filesystem", "--root", tmp_path.resolve(), "--output", policy)
    config = tmp_path / "config.json"
    original = json.dumps({"mcpServers": {"demo": {"command": server[0], "args": server[1:]}}})
    config.write_text(original)
    cli("install", "--config", config, "--server", "demo", "--policy", policy)
    assert config.read_text() == original
    cli("install", "--config", config, "--server", "demo", "--policy", policy, "--apply")
    entry = json.loads(config.read_text())["mcpServers"]["demo"]
    proc = subprocess.Popen([entry["command"], *entry["args"]], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)

    def call(rid, method, params):
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())

    try:
        assert "result" in call(1, "initialize", {"protocolVersion": "2025-06-18",
            "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
        assert call(2, "tools/list", {})["result"]["tools"]
        assert "result" in call(3, "tools/call", {"name": "read_text_file",
            "arguments": {"path": str(tmp_path.resolve() / "demo.txt")}})
        assert "error" in call(4, "tools/call", {"name": "read_text_file",
            "arguments": {"path": "/etc/passwd"}})
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)
    report = tmp_path / "report.html"
    cli("report", "--policy", policy, "--audit", policy.with_suffix(".audit.jsonl"),
        "--config", config, "--output", report)
    assert "deny" in report.read_text()
    cli("uninstall", "--config", config, "--apply")
    assert config.read_text() == original
