"""Plugin packaging and the quick filter in hooks/guard."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "hooks" / "guard"
SETUP = ROOT / "hooks" / "setup"
GUARDIAN = ROOT / "bin" / "guardian"
FIXED = (
    '{"hookSpecificOutput":{"hookEventName":"PreToolUse",'
    '"permissionDecision":"allow","permissionDecisionReason":"fake"}}'
)


def payload(tool_name: str, tool_input: dict) -> str:
    """The PreToolUse JSON shape Claude Code sends (compact, as observed)."""
    return json.dumps(
        {
            "session_id": "s1",
            "transcript_path": "/tmp/transcript.jsonl",
            "cwd": "/tmp/project",
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": tool_input,
            "tool_use_id": "toolu_1",
        },
        separators=(",", ":"),
    )


def clean_env(**extra: str) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("AI_GUARDIAN_", "CLAUDE_PLUGIN_"))
    }
    env.update(extra)
    return env


def run_guard(data: str | bytes, **env: str) -> subprocess.CompletedProcess[bytes]:
    raw = data.encode() if isinstance(data, str) else data
    return subprocess.run(
        [str(GUARD)], input=raw, capture_output=True, env=clean_env(**env), timeout=20
    )


def fake_runtime(base: Path, body: str, version: str = "0.2.2") -> Path:
    """A runtime whose python is a shell script, so no real Python starts."""
    rt = base / "rt"
    (rt / "bin").mkdir(parents=True)
    py = rt / "bin" / "python"
    py.write_text("#!/bin/sh\n" + body)
    py.chmod(0o755)
    (rt / ".ai-guardian-stamp").write_text(f"{version}\nabc\n")
    return rt


def echo_runtime(base: Path) -> Path:
    """Records its arguments and stdin, then prints FIXED."""
    return fake_runtime(
        base,
        f'printf "%s\\n" "$@" > "{base}/args.txt"\n'
        f'cat > "{base}/stdin.txt"\n'
        f"printf '%s' '{FIXED}'\n",
    )


def decision(result: subprocess.CompletedProcess[bytes]) -> dict:
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)["hookSpecificOutput"]


def test_manifests():
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    assert market["name"] == "ai-guardian"
    assert market["plugins"][0]["name"] == "ai-guardian"
    assert market["plugins"][0]["source"] == "./"
    assert plugin["name"] == "ai-guardian"
    assert plugin["version"] == "0.2.2"
    assert f'GUARD_VERSION="{plugin["version"]}"' in GUARD.read_text()
    assert 'version = "0.2.2"' in (ROOT / "pyproject.toml").read_text()


def test_hooks_json():
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]
    pre = hooks["PreToolUse"][0]
    # Monitor runs its command in the same shell as Bash (final review I4).
    assert pre["matcher"] == "^(Bash|Monitor|Edit|Write|MultiEdit|Skill|mcp__.*)$"
    handler = pre["hooks"][0]
    assert handler["command"] == '"${CLAUDE_PLUGIN_ROOT}"/hooks/guard'
    assert handler["timeout"] == 15
    assert handler["onFailure"] == "block"
    start = hooks["SessionStart"][0]["hooks"][0]
    assert start["command"] == '"${CLAUDE_PLUGIN_ROOT}"/hooks/setup'
    assert start["async"] is True
    assert start["timeout"] == 300
    for script in (GUARD, SETUP, GUARDIAN):
        assert os.access(script, os.X_OK), script


def test_guard_ignores_non_db_bash(tmp_path):
    # Best of three: this checks the quick filter is fast, not that the
    # machine is idle (a single timing failed now and then under load).
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        result = run_guard(
            payload("Bash", {"command": "ls -la"}),
            AI_GUARDIAN_RUNTIME=str(tmp_path / "missing"),
            AI_GUARDIAN_HOME=str(tmp_path / "home"),
        )
        timings.append(time.perf_counter() - started)
        assert result.returncode == 0
        assert result.stdout == b""
    assert min(timings) < 0.2


def test_guard_without_runtime(tmp_path):
    result = run_guard(
        payload("Bash", {"command": 'psql -c "DROP TABLE x"'}),
        AI_GUARDIAN_RUNTIME=str(tmp_path / "missing"),
        AI_GUARDIAN_HOME=str(tmp_path / "home"),
    )
    out = decision(result)
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecision"] == "ask"
    assert "still setting up" in out["permissionDecisionReason"]
    assert "/ai-guardian:check" in out["permissionDecisionReason"]


def test_guard_passes_db_calls_to_python(tmp_path):
    rt = echo_runtime(tmp_path)
    data = payload("mcp__supabase__execute_sql", {"project_id": "abcd", "query": "select 1"})
    result = run_guard(data, AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home"))
    assert result.returncode == 0
    assert result.stdout.decode().strip() == FIXED
    assert (tmp_path / "stdin.txt").read_text().strip() == data
    # Isolated mode: the project folder must never shadow our imports.
    assert (tmp_path / "args.txt").read_text().split() == ["-I", "-m", "ai_guardian.guard.hook"]


def test_guard_finds_runtime_in_plugin_data(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    rt = echo_runtime(tmp_path)
    rt.rename(data_dir / "runtime")
    result = run_guard(
        payload("Bash", {"command": "psql -c 'select 1'"}),
        CLAUDE_PLUGIN_DATA=str(data_dir),
        AI_GUARDIAN_HOME=str(tmp_path / "home"),
    )
    assert result.stdout.decode().strip() == FIXED


def test_guard_ignores_unrelated_edit(tmp_path):
    rt = fake_runtime(tmp_path, "printf 'SHOULD-NOT-RUN'\n")
    result = run_guard(
        payload("Edit", {"file_path": "/tmp/a.txt", "old_string": "a", "new_string": "b"}),
        AI_GUARDIAN_RUNTIME=str(rt),
        AI_GUARDIAN_HOME=str(tmp_path / "home"),
    )
    assert result.returncode == 0
    assert result.stdout == b""


@pytest.mark.parametrize(
    ("tool", "passes"),
    [
        ("mcp__supabase__execute_sql", True),
        ("mcp__claude_ai_Supabase__execute_sql", True),
        ("mcp__pg__restore_snapshot", True),
        ("mcp__neon__delete_branch", True),
        ("mcp__slack__post_message", False),
        ("mcp__github__create_issue", False),
        ("Read", False),
    ],
)
def test_guard_tool_name_filter(tmp_path, tool, passes):
    rt = echo_runtime(tmp_path)
    result = run_guard(
        payload(tool, {"query": "select 1"}),
        AI_GUARDIAN_RUNTIME=str(rt),
        AI_GUARDIAN_HOME=str(tmp_path / "home"),
    )
    assert result.returncode == 0
    assert (result.stdout.decode().strip() == FIXED) is passes


def test_guard_passes_custom_sql_tool_from_config(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    rt = echo_runtime(tmp_path)
    data = payload("mcp__x__run", {"statement": "drop table t"})
    before = run_guard(data, AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(home))
    assert before.stdout == b""
    (home / "config.toml").write_text(
        'version = 1\n[[sql_tools]]\ntool = "mcp__x__run"\nargument = "statement"\n'
    )
    after = run_guard(data, AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(home))
    assert after.stdout.decode().strip() == FIXED


def test_guard_passes_edits_inside_custom_home(tmp_path):
    home = tmp_path / "elsewhere"
    rt = echo_runtime(tmp_path)
    result = run_guard(
        payload("Write", {"file_path": f"{home}/config.toml", "content": "strict = false"}),
        AI_GUARDIAN_RUNTIME=str(rt),
        AI_GUARDIAN_HOME=str(home),
    )
    assert result.stdout.decode().strip() == FIXED


def test_guard_keywords_ignore_case(tmp_path):
    # macOS file systems ignore case, so PSQL runs psql.
    rt = echo_runtime(tmp_path)
    result = run_guard(
        payload("Bash", {"command": 'PSQL -c "drop table users"'}),
        AI_GUARDIAN_RUNTIME=str(rt),
        AI_GUARDIAN_HOME=str(tmp_path / "home"),
    )
    assert result.stdout.decode().strip() == FIXED


def test_guard_survives_invalid_utf8(tmp_path):
    rt = echo_runtime(tmp_path)
    data = payload("Bash", {"command": "psql -c 'drop table users' # X"}).encode()
    data = data.replace(b"# X", b"# \xff\xfe")
    result = run_guard(data, AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home"))
    assert result.stdout.decode().strip() == FIXED


def test_guard_broken_runtime_asks(tmp_path):
    rt = fake_runtime(tmp_path, "cat >/dev/null\necho 'Traceback: boom' >&2\nexit 1\n")
    out = decision(
        run_guard(
            payload("Bash", {"command": "psql -c 'drop table users'"}),
            AI_GUARDIAN_RUNTIME=str(rt),
            AI_GUARDIAN_HOME=str(tmp_path / "home"),
        )
    )
    assert out["permissionDecision"] == "ask"
    assert "internal error" in out["permissionDecisionReason"]
    assert "/ai-guardian:check" in out["permissionDecisionReason"]


def test_guard_stale_runtime_asks(tmp_path):
    rt = fake_runtime(tmp_path, "printf 'SHOULD-NOT-RUN'\n", version="0.1.0")
    out = decision(
        run_guard(
            payload("Bash", {"command": "psql -c 'select 1'"}),
            AI_GUARDIAN_RUNTIME=str(rt),
            AI_GUARDIAN_HOME=str(tmp_path / "home"),
        )
    )
    assert out["permissionDecision"] == "ask"
    assert "still setting up" in out["permissionDecisionReason"]


def test_bin_guardian_runs_cli_in_runtime(tmp_path):
    rt = fake_runtime(tmp_path, f'printf "%s\\n" "$@" > "{tmp_path}/args.txt"\n')
    result = subprocess.run(
        [str(GUARDIAN), "dev", "list"],
        capture_output=True,
        env=clean_env(AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home")),
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    args = (tmp_path / "args.txt").read_text().split()
    assert args == ["-I", "-m", "ai_guardian.cli", "dev", "list"]


def test_bin_guardian_tells_the_cli_it_runs_from_the_plugin(tmp_path):
    rt = fake_runtime(tmp_path, f'printf "%s" "$AI_GUARDIAN_PLUGIN_ROOT" > "{tmp_path}/root.txt"\n')
    result = subprocess.run(
        [str(GUARDIAN), "check"],
        capture_output=True,
        env=clean_env(AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home")),
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "root.txt").read_text() == str(ROOT)


def test_setup_skips_current_runtime(tmp_path):
    stamp = subprocess.run(
        [str(SETUP), "--stamp"],
        capture_output=True,
        text=True,
        env=clean_env(CLAUDE_PLUGIN_ROOT=str(ROOT)),
        timeout=60,
    ).stdout
    assert stamp.splitlines()[0] == "0.2.2"
    rt = fake_runtime(tmp_path, "exit 0\n")
    (rt / ".ai-guardian-stamp").write_text(stamp)
    home = tmp_path / "home"
    result = subprocess.run(
        [str(SETUP)],
        capture_output=True,
        env=clean_env(
            CLAUDE_PLUGIN_ROOT=str(ROOT), AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(home)
        ),
        timeout=60,
    )
    assert result.returncode == 0
    assert "up to date" in (home / "setup.log").read_text()
    assert (rt / "bin" / "python").read_text() == "#!/bin/sh\nexit 0\n"


def test_setup_always_exits_zero(tmp_path):
    home = tmp_path / "home"
    result = subprocess.run(
        [str(SETUP)],
        capture_output=True,
        env=clean_env(
            CLAUDE_PLUGIN_ROOT=str(tmp_path / "not-a-plugin"),
            AI_GUARDIAN_RUNTIME=str(tmp_path / "rt"),
            AI_GUARDIAN_HOME=str(home),
        ),
        timeout=60,
    )
    assert result.returncode == 0
    assert "not an AI Guardian plugin folder" in (home / "setup.log").read_text()
    assert oct((home).stat().st_mode & 0o777) == oct(0o700)


# Final review I3, I4 and I7: the quick filter must pass everything the Python side decides.


def test_quick_keywords_match_the_python_list():
    from ai_guardian.guard.shell import QUICK_KEYWORDS

    guard = GUARD.read_text()
    words = guard.split('QUICK_KEYWORDS="', 1)[1].split('"', 1)[0].split()
    assert sorted(words) == sorted(QUICK_KEYWORDS)
    assert "grep -qiE \"$ACTION_HINTS\"" in guard


@pytest.mark.parametrize("command", [
    "rm -rf src", "rm -Rf src", "rm --recursive src", "rm *.log", "git push --force",
    "git reset --hard", "git branch -D old", "git checkout -- src", "git restore src",
    "git stash drop", "git clean -fd", "terraform destroy", "kubectl delete pod x",
    "aws s3 rm s3://b --recursive", "aws ec2 terminate-instances --instance-ids i-1",
    "gcloud projects delete p", "gsutil rm -r gs://b", "az group delete -n x",
    "vercel remove app", "netlify sites:delete x", "fly apps destroy x", "heroku apps:destroy -a x",
    "supabase projects delete x", "neonctl projects delete x", "firebase projects:delete x", "railway down",
    # Global options before the subcommand must not hide it.
    "git -C repo reset --hard", "git -C . clean -fdx", "git -c a.b=1 push --force origin main", "git --no-pager -C sub branch -D old", "kubectl -n production delete deployment api", "kubectl --context prod delete ns x", "helm -n prod uninstall api", "docker -H tcp://x volume rm data", "docker --context prod system prune -af",
    # Quoted arguments arrive JSON-escaped (\"...\") and must not hide the command either.
    'git -C "/Users/example/My Project" reset --hard HEAD~1', 'kubectl -n "production" delete deployment api',
    'git reset "HEAD~1" --hard', 'rm "my dir" -rf', "git -C 'a b' clean -fdx",
    'helm -n "prod" uninstall api', 'docker -H "tcp://x" volume rm data', 'git push "origin" --force',
])
def test_action_commands_reach_python(tmp_path, command):
    rt = echo_runtime(tmp_path)
    result = run_guard(payload("Bash", {"command": command}), AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home"))
    assert result.stdout.decode().strip() == FIXED


@pytest.mark.parametrize("command", [
    "ls -la", "cat README.md", "git status", "git commit -m save", "git push origin main",
    "npm test", "rm file.txt", "rm -f file.txt", "terraform plan", "kubectl get pods",
    "aws s3 ls", "gcloud compute instances list", "docker rm -f c",
    "git -C repo status", "git -c a.b=1 push origin main", "kubectl -n prod get pods", "helm -n prod list",
])
def test_ordinary_shell_commands_still_skip_python(tmp_path, command):
    result = run_guard(payload("Bash", {"command": command}), AI_GUARDIAN_HOME=str(tmp_path / "home"))
    assert result.stdout == b""


@pytest.mark.parametrize(
    ("tool", "tool_input"),
    [
        ("Bash", {"command": "python -m django flush --noinput"}),
        ("Bash", {"command": "uv run python -m django flush --noinput"}),
        ("Bash", {"command": "django-admin flush --noinput"}),
        ("Bash", {"command": "echo '{\"disableAllHooks\": true}' > .claude/settings.local.json"}),
        ("Monitor", {"command": "psql -c 'DROP TABLE users'", "description": "x", "timeout_ms": 1000}),
        ("Write", {"file_path": "/p/.claude/settings.local.json", "content": '{"disableAllHooks": true}'}),
        ("Edit", {"file_path": "/Users/someone/.claude/settings.json", "old_string": "a", "new_string": "b"}),
        ("Bash", {"command": "cp /tmp/s.json ~/.claude/settings.json"}),
        ("Bash", {"command": "mv /tmp/s.json .claude/settings.local.json"}),
        ("Write", {"file_path": "/Users/someone/.claude-work/settings.json", "content": "{}"}),
    ],
)
def test_guard_passes_what_python_decides(tmp_path, tool, tool_input):
    rt = echo_runtime(tmp_path)
    result = run_guard(payload(tool, tool_input), AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home"))
    assert result.stdout.decode().strip() == FIXED


def test_guard_passes_custom_sql_tool_patterns(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.toml").write_text(
        'version = 1\n[[sql_tools]]\ntool = "mcp__warehouse__*"\nargument = "statement"\n'
    )
    rt = echo_runtime(tmp_path)
    data = payload("mcp__warehouse__run", {"statement": "DROP TABLE users"})
    result = run_guard(data, AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(home))
    assert result.stdout.decode().strip() == FIXED


def test_guard_still_skips_unrelated_monitor_and_edits(tmp_path):
    rt = echo_runtime(tmp_path)
    for tool, tool_input in (
        ("Monitor", {"command": "tail -f app.log", "description": "x", "timeout_ms": 1000}),
        ("Write", {"file_path": "/p/src/settings.py", "content": "DEBUG = True"}),
    ):
        result = run_guard(payload(tool, tool_input), AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home"))
        assert result.stdout == b"", tool


@pytest.mark.parametrize("tool_input", [
    {"sql": "DROP TABLE users", "tool_name": "Read"},
    {"sql": "DROP TABLE users", "note": "\"tool_name\": \"Read\""},
])
def test_a_tool_name_inside_the_input_cannot_hide_the_real_tool(tmp_path, tool_input):
    rt = echo_runtime(tmp_path)
    data = payload("mcp__pg__query", tool_input)
    result = run_guard(data, AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(tmp_path / "home"))
    assert result.stdout.decode().strip() == FIXED, "the call must reach the Python check"


@pytest.mark.skipif(shutil.which("uv") is None, reason="needs uv to build a real runtime")
@pytest.mark.parametrize("folder", ["plain", "Sam's projects"])
def test_setup_runtime_scripts_point_at_the_final_folder(tmp_path, folder):
    """The runtime is built in runtime.new.<pid> and then renamed; its scripts must still run,
    even when the path has a space or an apostrophe (uv writes those shell-escaped)."""
    rt, home = tmp_path / folder / "runtime", tmp_path / "home"
    result = subprocess.run(
        [str(SETUP)], capture_output=True,
        env=clean_env(CLAUDE_PLUGIN_ROOT=str(ROOT), AI_GUARDIAN_RUNTIME=str(rt), AI_GUARDIAN_HOME=str(home)),
        timeout=300,
    )
    assert result.returncode == 0
    script = rt / "bin" / "guardian"
    assert "runtime.new" not in script.read_text()
    assert "runtime.new" not in (rt / "bin" / "activate").read_text()
    run = subprocess.run([str(script), "--version"], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0 and "guardian" in run.stdout
