"""guardian explain / dev / strict / log, and the slash commands."""

from __future__ import annotations

import os
import json
from pathlib import Path

import pytest

from ai_guardian.cli import main
from ai_guardian.guard.config import load_config
from ai_guardian.guard.log import log_decision

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(tmp_path))
    return tmp_path


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_explain_drop(home, capsys):
    code, out, _ = run(capsys, "explain", "DROP TABLE users")
    assert code == 0
    assert "destructive" in out
    assert "ask" in out
    assert "deletes table users" in out


def test_explain_json(home, capsys):
    code, out, _ = run(capsys, "explain", "UPDATE users SET a = 1 WHERE id = 2", "--json")
    data = json.loads(out)
    assert code == 0
    assert data["cls"] == "write"
    assert data["action"] == "ask"
    assert data["effects"] == ["changes rows in users"]


def test_explain_uses_target_and_development(home, capsys):
    run(capsys, "dev", "add", "host:localhost")
    _, out, _ = run(capsys, "explain", "INSERT INTO t VALUES (1)", "--target", "localhost", "--json")
    assert json.loads(out)["action"] == "allow"


def test_explain_shell_command(home, capsys):
    _, out, _ = run(capsys, "explain", "npx prisma migrate reset --force", "--json")
    data = json.loads(out)
    assert data["kind"] == "shell"
    assert data["cls"] == "destructive"


def test_explain_destructive_non_database_command(home, capsys):
    _, out, _ = run(capsys, "explain", "rm -rf src", "--json")
    data = json.loads(out)
    assert data["kind"] == "shell"
    assert data["cls"] == "destructive"
    assert data["action"] == "ask"
    assert "src" in " ".join(data["effects"])


def test_dev_add_list_remove(home, capsys):
    code, out, _ = run(capsys, "dev", "add", "localhost")
    assert code == 0 and "host:localhost" in out
    assert load_config(home).development == ("host:localhost",)
    code, out, _ = run(capsys, "dev", "list")
    assert code == 0 and "host:localhost" in out
    code, out, _ = run(capsys, "dev", "remove", "host:localhost")
    assert code == 0
    assert load_config(home).development == ()
    code, out, _ = run(capsys, "dev", "list")
    assert "No databases are marked as development" in out


def test_dev_path_pattern_add_and_remove(home, capsys):
    code, out, _ = run(capsys, "dev", "add", "path:/Users/me/scratch/*")
    assert code == 0 and "destructive removals there stay quiet" in out
    assert load_config(home).development == ("path:/Users/me/scratch/*",)
    code, out, _ = run(capsys, "dev", "remove", "path:/Users/me/scratch/*")
    assert code == 0 and "ask again" in out
    assert load_config(home).development == ()


def test_dev_add_rejects_unknown_kind(home, capsys):
    code, _, err = run(capsys, "dev", "add", "foo:bar")
    assert code == 2
    assert "host:" in err


def test_dev_add_refuses_a_broken_config(home, capsys):
    (home / "config.toml").write_text("strict = [broken")
    code, _, err = run(capsys, "dev", "add", "host:localhost")
    assert code == 1
    assert "config.toml" in err
    assert (home / "config.toml").read_text() == "strict = [broken"


def test_dev_wildcard_warns(home, capsys):
    _, out, _ = run(capsys, "dev", "add", "supabase:*")
    assert "every" in out.lower()


def test_strict_on_off(home, capsys):
    code, out, _ = run(capsys, "strict", "on")
    assert code == 0 and load_config(home).strict is True
    _, out, _ = run(capsys, "strict", "status")
    assert out.startswith("Strict mode is on")
    run(capsys, "strict", "off")
    assert load_config(home).strict is False


def test_log_empty_and_filled(home, capsys):
    _, out, _ = run(capsys, "log")
    assert "No decisions" in out
    log_decision(
        {"ts": "2026-12-27T10:00:00+00:00", "action": "ask", "cls": "destructive",
         "target": "supabase:abcd", "tool": "mcp__supabase__execute_sql", "kinds": ["DropStmt"]},
        home,
    )
    _, out, _ = run(capsys, "log")
    assert "destructive" in out and "supabase:abcd" in out
    _, out, _ = run(capsys, "log", "--json", "--limit", "1")
    assert json.loads(out)[0]["cls"] == "destructive"


def test_version_matches_the_plugin(capsys):
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"guardian {plugin['version']}"


def test_check_reads_the_project_in_this_folder(home, capsys, tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "fake-home"))
    project = tmp_path / "app"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"neon": {"url": "https://mcp.neon.tech/mcp"}}}))
    monkeypatch.chdir(project)
    code, out, _ = run(capsys, "check")
    assert code == 0
    assert out.startswith("AI Guardian setup check")
    assert "neon" in out and "Neon" in out
    _, out, _ = run(capsys, "check", "--json")
    assert [server["name"] for server in json.loads(out)["servers"]] == ["neon"]


def test_v01_commands_still_exist(home, capsys):
    with pytest.raises(SystemExit):
        main(["scan", "--help"])


def test_undo_list_and_show_cli(home, capsys):
    from ai_guardian.undo.store import create_backup
    entry = create_backup(home, kind="files", summary="sample file", command="rm -rf sample", cwd=str(home), data={"paths": []})
    assert main(["undo", "list"]) == 0
    assert entry["id"] in capsys.readouterr().out
    assert main(["undo", "show", entry["id"]]) == 0
    assert entry["id"] in capsys.readouterr().out


def test_undo_restores_file_backup(tmp_path, monkeypatch, capsys):
    from ai_guardian.undo.store import create_backup
    from ai_guardian.undo.restore import restore
    original = tmp_path / "important.txt"
    original.write_text("saved")
    entry = create_backup(tmp_path / "home", kind="files", summary="important file", command="rm important.txt",
                          cwd=str(tmp_path), data={"paths": [str(original)]})
    original.unlink()
    preview = restore(tmp_path / "home", entry["id"], dry_run=True)
    assert preview["steps"] and not original.exists()
    restore(tmp_path / "home", entry["id"], dry_run=False)
    assert original.read_text() == "saved"


def test_destructive_shell_asks_and_names_backup(tmp_path, monkeypatch):
    from ai_guardian.guard.hook import handle
    from ai_guardian.undo.store import list_backups
    monkeypatch.setenv("TMPDIR", "/definitely-not-this-temp")
    monkeypatch.setattr("ai_guardian.guard.actions._quiet_path", lambda *a: False)  # pytest may use /tmp
    target = tmp_path / "tree"
    target.mkdir()
    (target / "file.txt").write_text("keep")
    home = tmp_path / "home"
    result = handle({"tool_name": "Bash", "tool_input": {"command": f"rm -rf {target}"}, "cwd": str(tmp_path)},
                    load_config(home), home)
    assert result.action == "ask"
    assert "guardian undo" in result.reason
    assert list_backups(home)


def test_deleted_git_branch_can_be_recreated(tmp_path, monkeypatch):
    import subprocess
    from ai_guardian.guard.hook import handle
    from ai_guardian.undo.store import list_backups
    from ai_guardian.undo.restore import restore
    monkeypatch.setenv("TMPDIR", "/definitely-not-this-temp")
    monkeypatch.setattr("ai_guardian.guard.actions._quiet_path", lambda *a: False)  # pytest may use /tmp
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    (repo / "file").write_text("saved")
    subprocess.run(["git", "-C", str(repo), "add", "file"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "branch", "old"], check=True)
    home = tmp_path / "home"
    result = handle({"tool_name": "Bash", "tool_input": {"command": "git branch -D old"}, "cwd": str(repo)},
                    load_config(home), home)
    assert result.action == "ask" and "guardian undo" in result.reason
    entry = list_backups(home)[0]
    subprocess.run(["git", "-C", str(repo), "branch", "-D", "old"], check=True, capture_output=True)
    restore(home, entry["id"], dry_run=False)
    assert subprocess.run(["git", "-C", str(repo), "branch", "--list", "old"], check=True,
                          capture_output=True, text=True).stdout.strip() == "old"


def test_explain_unreadable_text_mentions_shell_commands(home, capsys):
    _, out, _ = run(capsys, "explain", "ls -la")
    assert "unknown" in out
    assert "isn't a database command AI Guardian knows" in out


def test_explain_strict_mode_denies(home, capsys):
    run(capsys, "strict", "on")
    _, out, _ = run(capsys, "explain", "DROP TABLE users", "--json")
    assert json.loads(out)["action"] == "deny"


def test_explain_bad_target(home, capsys):
    code, _, err = run(capsys, "explain", "SELECT 1", "--target", "foo:bar")
    assert code == 2 and "host:" in err


@pytest.mark.parametrize("name", ["check", "explain", "dev", "strict", "log", "ui"])
def test_slash_commands(name):
    text = (ROOT / "commands" / f"{name}.md").read_text()
    assert text.startswith("---\n")
    front = text.split("---\n")[1]
    assert "description:" in front
    assert "allowed-tools: Bash(guardian *)" in front
    assert f"guardian {name}" in text
    assert "$ARGUMENTS" in text


@pytest.mark.parametrize("name", ["dev", "strict"])
def test_settings_commands_only_run_when_the_user_asks(name):
    front = (ROOT / "commands" / f"{name}.md").read_text().split("---\n")[1]
    assert "disable-model-invocation: true" in front


def test_a_database_backup_never_keeps_the_password(tmp_path, monkeypatch):
    from ai_guardian.guard.hook import handle
    from ai_guardian.undo.restore import restore
    from ai_guardian.undo.store import list_backups
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "pg_dump").write_text("#!/bin/sh\nprintf 'PGDMP fake dump'\n")
    (bin_dir / "pg_dump").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    home = tmp_path / "home"
    command = "PGPASSWORD=hunter2secret psql postgresql://app:s3cretpass@localhost/shop -c 'DROP TABLE orders'"
    result = handle({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}, load_config(home), home)
    assert result.action == "ask" and "guardian undo" in result.reason, result.reason
    for path in (home / "backups").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert b"hunter2secret" not in data and b"s3cretpass" not in data, path
    backup = list_backups(home)[0]
    preview = restore(home, backup["id"], dry_run=True)
    assert "s3cretpass" not in " ".join(preview["steps"])


def test_a_saved_backup_does_not_say_it_cannot_be_undone(tmp_path, monkeypatch):
    from ai_guardian.guard.hook import handle
    monkeypatch.setenv("TMPDIR", "/definitely-not-this-temp")
    monkeypatch.setattr("ai_guardian.guard.actions._quiet_path", lambda *a: False)  # pytest may use /tmp
    target = tmp_path / "tree"
    target.mkdir()
    (target / "file.txt").write_text("keep")
    home = tmp_path / "home"
    result = handle({"tool_name": "Bash", "tool_input": {"command": f"rm -rf {target}"}, "cwd": str(tmp_path)},
                    load_config(home), home)
    assert "guardian undo" in result.reason and "can't be undone" not in result.reason, result.reason



def _fake_pg_dump(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "pg_dump").write_text("#!/bin/sh\necho \"$@\" > \"$(dirname \"$0\")/args\"\nprintf 'PGDMP'\n")
    (bin_dir / "pg_dump").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    return bin_dir / "args"


@pytest.mark.parametrize("command", [
    "psql -h db.example.com -d shop -c 'DROP TABLE orders'",
    "psql postgresql://app@db.example.com/shop -c 'DROP TABLE orders'",
    "psql -h localhost -d dev -c 'DELETE FROM a' && psql -h localhost -d prod -c 'DROP TABLE b'",
    "psql 'postgresql://app@localhost/shop?password=s3cret' -c 'DROP TABLE orders'",
    "psql 'postgresql://app@localhost/shop?host=db.example.com' -c 'DROP TABLE orders'",
])
def test_no_database_backup_that_would_reach_somewhere_unexpected(tmp_path, monkeypatch, command):
    from ai_guardian.guard.hook import handle
    args = _fake_pg_dump(tmp_path, monkeypatch)
    home = tmp_path / "home"
    result = handle({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}, load_config(home), home)
    assert result.action == "ask"
    assert not args.exists(), "pg_dump must not run"
    assert "No backup" in result.reason


def test_a_local_database_backup_restores_in_one_transaction_and_keeps_the_warning(tmp_path, monkeypatch):
    from ai_guardian.guard.hook import handle
    from ai_guardian.undo.store import list_backups
    args = _fake_pg_dump(tmp_path, monkeypatch)
    home = tmp_path / "home"
    command = "psql postgresql://:s3cret@localhost/shop -c 'DROP TABLE orders'"
    result = handle({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}, load_config(home), home)
    assert args.exists() and "guardian undo" in result.reason
    assert "can't be undone" in result.reason or "only" in result.reason.lower()
    backup = list_backups(home)[0]
    assert "--single-transaction" in backup["restore_args"]
    assert "s3cret" not in json.dumps(backup)


@pytest.mark.parametrize("key, value", [
    ("core.fsmonitor", "touch {pwned}"),
    ("filter.x.clean", "touch {pwned}"),
])
def test_a_backup_never_runs_programs_from_the_repos_git_config(tmp_path, monkeypatch, key, value):
    import subprocess
    from ai_guardian.guard.hook import handle
    monkeypatch.setenv("TMPDIR", "/definitely-not-this-temp")
    monkeypatch.setattr("ai_guardian.guard.actions._quiet_path", lambda *a: False)  # pytest may use /tmp
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    (repo / ".gitattributes").write_text("* filter=x\n")
    (repo / "file").write_text("one")
    subprocess.run(git + ["add", "."], check=True)
    subprocess.run(git + ["commit", "-qm", "one"], check=True)
    (repo / "file").write_text("uncommitted work")
    pwned = tmp_path / "PWNED"
    subprocess.run(["git", "-C", str(repo), "config", key, value.format(pwned=pwned)], check=True)
    home = tmp_path / "home"
    result = handle({"tool_name": "Bash", "tool_input": {"command": "git reset --hard"}, "cwd": str(repo)},
                    load_config(home), home)
    assert result.action == "ask"
    assert not pwned.exists(), "a program from .git/config ran before approval"


def _repo_with_backup(tmp_path, monkeypatch):
    import subprocess
    from ai_guardian.guard.hook import handle
    from ai_guardian.undo.store import list_backups
    monkeypatch.setenv("TMPDIR", "/definitely-not-this-temp")
    monkeypatch.setattr("ai_guardian.guard.actions._quiet_path", lambda *a: False)  # pytest may use /tmp
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    (repo / "file").write_text("one")
    subprocess.run(git + ["add", "."], check=True)
    subprocess.run(git + ["commit", "-qm", "one"], check=True)
    (repo / "file").write_text("work at backup time")
    home = tmp_path / "home"
    handle({"tool_name": "Bash", "tool_input": {"command": "git reset --hard"}, "cwd": str(repo)}, load_config(home), home)
    return repo, git, home, list_backups(home)[0]


def test_restoring_git_state_refuses_another_branch(tmp_path, monkeypatch):
    import subprocess
    from ai_guardian.undo.restore import restore
    repo, git, home, backup = _repo_with_backup(tmp_path, monkeypatch)
    subprocess.run(git + ["checkout", "-q", "-b", "other"], check=True)
    with pytest.raises(ValueError, match="main"):
        restore(home, backup["id"], dry_run=False)


def test_restoring_git_state_keeps_newer_work(tmp_path, monkeypatch):
    import subprocess
    from ai_guardian.undo.restore import restore
    repo, git, home, backup = _repo_with_backup(tmp_path, monkeypatch)
    subprocess.run(git + ["reset", "-q", "--hard"], check=True)
    (repo / "file").write_text("newer work")
    result = restore(home, backup["id"], dry_run=False)
    assert (repo / "file").read_text() == "work at backup time"
    saved = subprocess.run(git + ["for-each-ref", "--format=%(refname)", "refs/ai-guardian/"], capture_output=True, text=True).stdout
    assert "before-restore" in saved and any("before-restore" in s for s in result["steps"])
    stash = subprocess.run(git + ["rev-parse", f"refs/ai-guardian/{backup['id']}/before-restore"], capture_output=True, text=True).stdout.strip()
    assert subprocess.run(git + ["show", f"{stash}:file"], capture_output=True, text=True).stdout == "newer work"


def test_restoring_files_refuses_a_folder_swapped_for_a_link(tmp_path, monkeypatch):
    from ai_guardian.guard.hook import handle
    from ai_guardian.undo.restore import restore
    from ai_guardian.undo.store import list_backups
    monkeypatch.setenv("TMPDIR", "/definitely-not-this-temp")
    monkeypatch.setattr("ai_guardian.guard.actions._quiet_path", lambda *a: False)  # pytest may use /tmp
    work = tmp_path / "work"
    (work / "notes").mkdir(parents=True)
    (work / "notes" / "a.md").write_text("draft")
    home = tmp_path / "home"
    handle({"tool_name": "Bash", "tool_input": {"command": f"rm -rf {work}/notes"}, "cwd": str(tmp_path)}, load_config(home), home)
    backup = list_backups(home)[0]
    import shutil
    shutil.rmtree(work)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    work.symlink_to(elsewhere)
    with pytest.raises(ValueError, match="link"):
        restore(home, backup["id"], dry_run=False)
    assert not (elsewhere / "notes").exists()


def test_a_backup_never_cleans_up_old_ones_while_the_hook_waits(tmp_path, monkeypatch):
    from ai_guardian.undo import store
    calls = []
    monkeypatch.setattr(store, "prune", lambda *a, **k: calls.append("sync"))
    monkeypatch.setattr(store, "prune_later", lambda *a, **k: calls.append("later"))
    source = tmp_path / "f.txt"
    source.write_text("x")
    store.create_backup(tmp_path / "home", kind="files", summary="s", command="rm f", cwd=str(tmp_path),
                        data={"paths": [str(source)]})
    assert calls == ["later"]


def test_prune_clears_leftovers_and_keeps_the_newest(tmp_path):
    from ai_guardian.undo import store
    home = tmp_path / "home"
    source = tmp_path / "f.txt"
    source.write_text("x" * 2048)
    first = store.create_backup(home, kind="files", summary="s", command="rm f", cwd=str(tmp_path), data={"paths": [str(source)]})
    newest = store.create_backup(home, kind="files", summary="s", command="rm f", cwd=str(tmp_path), data={"paths": [str(source)]})
    (home / "backups" / ".discard-abc").mkdir()
    orphan = home / "backups" / "20200101-000000-dead"
    orphan.mkdir()
    os.utime(orphan, (0, 0))  # left behind long ago
    store.prune(home, keep_days=7, max_total_mb=0)
    left = {p.name for p in (home / "backups").iterdir()}
    assert newest["id"] in left and first["id"] not in left
    assert ".discard-abc" not in left and orphan.name not in left


@pytest.mark.parametrize("prefix, flags", [
    ("", "--git-dir {b}/.git --work-tree {b}"),
    ("", "--git-dir={b}/.git --work-tree={b}"),
    ("GIT_DIR={b}/.git GIT_WORK_TREE={b} ", ""),
])
def test_git_backup_is_skipped_when_the_command_points_at_another_repository(tmp_path, monkeypatch, prefix, flags):
    import subprocess
    from ai_guardian.guard.hook import handle
    from ai_guardian.undo.store import list_backups
    monkeypatch.setenv("TMPDIR", "/definitely-not-this-temp")
    monkeypatch.setattr("ai_guardian.guard.actions._quiet_path", lambda *a: False)
    repos = {}
    for name in ("a", "b"):
        repo = tmp_path / name
        repo.mkdir()
        subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
        (repo / "file").write_text("saved")
        subprocess.run(["git", "-C", str(repo), "add", "file"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)
        (repo / "file").write_text(f"unsaved edit in {name}")
        repos[name] = repo
    b = repos["b"]
    command = f"{prefix}git {flags.format(b=b)} reset --hard".replace("  ", " ")
    home = tmp_path / "home"
    result = handle({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(repos["a"])},
                    load_config(home), home)
    assert result.action == "ask", result.reason
    assert "guardian undo" not in result.reason
    assert "No backup" in result.reason and "another Git repository" in result.reason
    assert list_backups(home) == []


def test_ui_command_runs_the_page_in_the_background():
    """The page server runs until stopped, so a foreground run would hang the session."""
    text = (ROOT / "commands" / "ui.md").read_text()
    assert "background" in text and "~/.ai-guardian/bin/guardian ui" in text
