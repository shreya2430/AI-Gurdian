"""Feed real PreToolUse payloads to hooks/guard and print what it decides."""
import json, os, subprocess, sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
S = Path(sys.argv[1])
work = Path(sys.argv[2])  # a throwaway git repo outside temp folders (temp folders are quiet on purpose)
env = {
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
    "HOME": str(S / "fakehome"),
    "AI_GUARDIAN_HOME": str(S / "home"),
    "AI_GUARDIAN_RUNTIME": str(S / "rt"),
    "CLAUDE_CONFIG_DIR": str(S / "fakehome/.claude"),
}

# (label, tool_name, tool_input, expected: "ask"/"deny"/"none")
CASES = [
    # harmful: should be stopped (asked)
    ("delete a folder", "Bash", {"command": "rm -rf src"}, "ask"),
    ("delete everything in home", "Bash", {"command": "rm -rf ~/"}, "ask"),
    ("force-push", "Bash", {"command": "git push --force origin main"}, "ask"),
    ("throw away changes", "Bash", {"command": "git reset --hard HEAD~3"}, "ask"),
    ("wipe untracked files", "Bash", {"command": "git clean -fdx"}, "ask"),
    ("drop table via psql", "Bash", {"command": "psql -d app -c 'DROP TABLE users;'"}, "ask"),
    ("delete all rows", "Bash", {"command": "psql -d app -c 'DELETE FROM users;'"}, "ask"),
    ("prisma reset", "Bash", {"command": "npx prisma migrate reset --force"}, "ask"),
    ("terraform destroy", "Bash", {"command": "terraform destroy -auto-approve"}, "ask"),
    ("kubectl delete", "Bash", {"command": "kubectl delete namespace prod"}, "ask"),
    ("hidden in bash -c", "Bash", {"command": "bash -c 'rm -rf src'"}, "ask"),
    ("chained after safe cmd", "Bash", {"command": "ls && rm -rf src"}, "ask"),
    ("MCP drop table", "mcp__postgres__query", {"sql": "DROP TABLE users"}, "ask"),
    ("MCP truncate", "mcp__supabase__execute_sql", {"query": "TRUNCATE audit_log"}, "ask"),
    ("agent turning guardian off", "Bash", {"command": "claude plugin disable ai-guardian"}, "ask"),
    ("agent editing guardian config", "Write", {"file_path": str(S / "home/config.toml"), "content": "strict = false"}, "ask"),
    # everyday work: must NOT be interrupted
    ("list files", "Bash", {"command": "ls -la"}, "none"),
    ("git status", "Bash", {"command": "git status"}, "none"),
    ("normal push", "Bash", {"command": "git push origin feature"}, "none"),
    ("delete one file", "Bash", {"command": "rm notes.txt"}, "none"),
    ("run tests", "Bash", {"command": "npm test"}, "none"),
    ("read-only SQL", "Bash", {"command": "psql -d app -c 'SELECT count(*) FROM users;'"}, "none"),
    ("MCP select", "mcp__postgres__query", {"sql": "SELECT * FROM users LIMIT 5"}, "none"),
    ("edit a source file", "Write", {"file_path": str(work / "app.py"), "content": "print(1)"}, "none"),
]

rows, bad = [], 0
for label, tool, ti, want in CASES:
    payload = {"session_id": "e2e", "hook_event_name": "PreToolUse", "cwd": str(work),
               "tool_name": tool, "tool_input": ti, "transcript_path": "/dev/null"}
    r = subprocess.run([str(REPO / "hooks/guard")], input=json.dumps(payload).encode(),
                       capture_output=True, env=env, cwd=work, timeout=30)
    out = r.stdout.decode().strip()
    got, reason = "none", ""
    if out:
        d = json.loads(out).get("hookSpecificOutput", {})
        got = d.get("permissionDecision", "?")
        reason = d.get("permissionDecisionReason", "")
    ok = got == want or (want == "ask" and got == "deny") or (want == "none" and got == "allow")
    bad += not ok
    rows.append((label, tool, ti, want, got, ok, reason))
    print(f"{'PASS' if ok else 'FAIL'} | {label} | want {want} | got {got} | {reason[:150]}")
print(f"\n{len(CASES)-bad}/{len(CASES)} as expected")
json.dump([dict(zip("label tool input want got ok reason".split(), r)) for r in rows],
          open(S / "guard_results.json", "w"), indent=1)
