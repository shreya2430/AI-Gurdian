"""Installing only what you need, removing it again, and tidying unused things."""

import json
import time

import pytest

from ai_guardian.install import claude, plan
from ai_guardian.vet.subject import Subject


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_CLAUDE_BIN", "")  # edit files directly, never run claude
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    config = tmp_path / "claude"
    config.mkdir()
    home = tmp_path / "guardian"
    paths = claude.claude_paths(config_dir=config)
    return paths, home


TOOLS = [
    {"name": "query", "group": "reads"}, {"name": "list_tables", "group": "reads"},
    {"name": "insert_rows", "group": "changes"}, {"name": "drop_table", "group": "destructive"},
    {"name": "run_shell", "group": "runs-commands"},
]


@pytest.mark.parametrize("preset, kept", [
    ("read-only", ["query", "list_tables"]),
    ("no-delete", ["query", "list_tables", "insert_rows"]),
    ("all", ["query", "list_tables", "insert_rows", "drop_table", "run_shell"]),
])
def test_presets(preset, kept):
    assert plan.choose(TOOLS, preset)[0] == kept


def test_choose_by_name_and_unknown_names():
    assert plan.choose(TOOLS, only=["query"]) == (["query"], ["list_tables", "insert_rows", "drop_table", "run_shell"])
    with pytest.raises(ValueError):
        plan.choose(TOOLS, only=["nope"])


@pytest.mark.parametrize("needs, preset", [
    ("I just query data", "read-only"), ("look things up", "read-only"),
    ("create and update issues", "no-delete"), ("everything", "all"),
])
def test_needs_in_plain_words(needs, preset):
    assert plan.preset_for(needs) == preset


def test_entries_are_pinned_to_the_checked_version():
    assert plan.server_entry(Subject("npm", "@scope/srv", "1.2.3", ["--ro"], ["API_KEY"])) == {
        "command": "npx", "args": ["-y", "@scope/srv@1.2.3", "--ro"], "env": {"API_KEY": "${API_KEY}"}}
    assert plan.server_entry(Subject("pypi", "mcp-server-git", "2026.1.1"))["args"] == [
        "--from", "mcp-server-git==2026.1.1", "mcp-server-git"]
    assert plan.server_entry(Subject("remote", "https://mcp.linear.app/sse")) == {"type": "sse", "url": "https://mcp.linear.app/sse"}
    assert plan.server_entry(Subject("docker", "mcp/github", None, [], ["TOKEN"]))["args"] == ["run", "-i", "--rm", "-e", "TOKEN", "mcp/github"]


@pytest.mark.parametrize("subject, name", [
    (Subject("npm", "@modelcontextprotocol/server-postgres"), "postgres"),
    (Subject("pypi", "mcp-server-fetch"), "fetch"),
    (Subject("npm", "@upstash/context7-mcp"), "context7"),
    (Subject("remote", "https://mcp.linear.app/sse"), "linear"),
])
def test_default_names(subject, name):
    assert plan.default_name(subject) == name


def test_install_switch_off_and_remove_round_trip(env):
    paths, home = env
    (paths.config_dir / "settings.json").write_text(json.dumps({"permissions": {"deny": ["Bash(rm:*)"]}, "theme": "dark"}))
    subject = Subject("npm", "@scope/db", "1.0.0")
    keep, _ = plan.choose(TOOLS, "read-only")
    plan.install_server(paths, subject, "db", TOOLS, keep, home=home)

    user = json.loads(paths.claude_json.read_text())
    assert user["mcpServers"]["db"]["args"] == ["-y", "@scope/db@1.0.0"]
    settings = json.loads((paths.config_dir / "settings.json").read_text())
    assert settings["theme"] == "dark"
    assert settings["permissions"]["deny"] == ["Bash(rm:*)", "mcp__db__insert_rows", "mcp__db__drop_table", "mcp__db__run_shell"]
    record = claude.load_record(home)["servers"]["db"]
    assert record["tools"] == [t["name"] for t in TOOLS] and len(record["pins"]) == 5

    plan.change_tools(paths, "db", ["query", "insert_rows"], home=home)
    deny = json.loads((paths.config_dir / "settings.json").read_text())["permissions"]["deny"]
    assert "mcp__db__insert_rows" not in deny and "mcp__db__list_tables" in deny

    plan.remove(paths, "db", home=home)
    assert "db" not in json.loads(paths.claude_json.read_text())["mcpServers"]
    assert json.loads((paths.config_dir / "settings.json").read_text())["permissions"]["deny"] == ["Bash(rm:*)"]
    assert list((home / "config-backups").iterdir())


def test_a_settings_file_that_isnt_json_is_left_alone(env):
    paths, home = env
    (paths.config_dir / "settings.json").write_text("{ not json")
    with pytest.raises(RuntimeError):
        claude.set_denied(paths, "user", add=["mcp__x__y"])
    assert (paths.config_dir / "settings.json").read_text() == "{ not json"


def test_duplicate_server_name_is_refused(env):
    paths, home = env
    plan.install_server(paths, Subject("npm", "a", "1"), "db", [], [], home=home)
    with pytest.raises(RuntimeError):
        plan.install_server(paths, Subject("npm", "b", "1"), "db", [], [], home=home)


def test_skills_only_install_from_a_plugin(env, tmp_path):
    paths, home = env
    plugin = tmp_path / "plugin"
    for name in ("pdf", "excel"):
        (plugin / "skills" / name).mkdir(parents=True)
        (plugin / "skills" / name / "SKILL.md").write_text(f"---\nname: {name}\ndescription: {name} things\n---\n")
    skills = [{"name": "pdf", "path": "skills/pdf"}, {"name": "excel", "path": "skills/excel"}]
    applied = plan.install_skills(paths, plugin, skills, ["pdf"], "github.com/x/plugin", home=home)
    assert (paths.user_skills / "pdf" / "SKILL.md").exists() and not (paths.user_skills / "excel").exists()
    assert json.loads((paths.user_skills / "pdf" / ".ai-guardian.json").read_text())["source"] == "github.com/x/plugin"
    assert any("don't update" in step for step in applied.steps)
    plan.remove(paths, "pdf", home=home)
    assert not (paths.user_skills / "pdf").exists() and list((home / "trash").iterdir())


def test_skill_path_cannot_escape_the_plugin(env, tmp_path):
    paths, home = env
    (tmp_path / "plugin").mkdir()
    with pytest.raises(ValueError):
        plan.install_skills(paths, tmp_path / "plugin", [{"name": "x", "path": "../../etc"}], ["x"], "o", home=home)


def _age_installs(home, days):
    """Pretend everything guardian add recorded was installed `days` ago."""
    path = home / "installs.json"
    record = json.loads(path.read_text())
    when = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - days * 86400))
    for kind in ("servers", "skills"):
        for info in record.get(kind, {}).values():
            info["installed"] = when
    path.write_text(json.dumps(record))


def test_tidy_suggests_unused_servers_tools_and_skills(env):
    paths, home = env
    now = time.time()
    plan.install_server(paths, Subject("npm", "a", "1"), "db", TOOLS, ["query", "list_tables"], home=home)
    plan.install_server(paths, Subject("npm", "b", "1"), "old", [{"name": "x", "group": "reads"}], ["x"], home=home)
    (paths.user_skills / "pdf").mkdir(parents=True)
    (paths.user_skills / "pdf" / "SKILL.md").write_text("---\nname: pdf\ndescription: PDFs\n---\n")
    home.mkdir(exist_ok=True)
    rows = [{"t": now - 30 * 86400, "tool": "mcp__db__query"}, {"t": now - 86400, "tool": "mcp__db__query"}]
    (home / "usage.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows) + "garbage\n")
    _age_installs(home, 60)
    tidy = plan.tidy_suggestions(paths, days=14, home=home, now=now)
    assert tidy["enough_data"]
    assert [s["name"] for s in tidy["servers"]] == ["old"]
    assert [t["tool"] for t in tidy["tools"]] == ["list_tables"]
    assert [s["name"] for s in tidy["skills"]] == ["pdf"]


def test_tidy_without_any_usage_says_so(env):
    paths, home = env
    tidy = plan.tidy_suggestions(paths, home=home)
    assert tidy["tracking_since"] is None and not tidy["enough_data"] and tidy["servers"] == []


def test_guardian_add_end_to_end_without_docker(env, monkeypatch, capsys):
    paths, home = env
    from ai_guardian.cli import main
    from ai_guardian.install import commands
    from ai_guardian.vet import findings as F

    def fake_check(subject, **kwargs):
        report = F.Report(subject.display(), "npm")
        report.tools = [{"name": "query", "group": "reads", "group_label": "Reads only", "description": ""},
                        {"name": "drop_table", "group": "destructive", "group_label": "Can delete or destroy", "description": ""}]
        subject.version = "2.0.0"
        return report

    monkeypatch.setattr(commands, "check_subject", fake_check)
    monkeypatch.setattr(commands.claude, "claude_paths", lambda project=None: paths)
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(home))
    assert main(["add", "@acme/db-mcp", "--preset", "read-only", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "1 of 2 tools on" in out and "guardian remove db" in out
    assert json.loads(paths.claude_json.read_text())["mcpServers"]["db"]["args"] == ["-y", "@acme/db-mcp@2.0.0"]
    assert main(["remove", "db", "--yes"]) == 0


def test_guardian_add_refuses_a_dangerous_package(env, monkeypatch, capsys):
    paths, home = env
    from ai_guardian.cli import main
    assert main(["add", "--offline", "--no-sandbox", "mcp-server-github"]) == 3
    assert "Not installed" in capsys.readouterr().out
    assert not paths.claude_json.exists()


@pytest.mark.parametrize("command, asks", [
    ("guardian add @acme/db-mcp --yes", True),
    ("guardian remove db --yes", True),
    ("guardian tidy --yes", True),
    ("guardian tools db --only query", True),
    ("guardian tools", False),
    ("guardian vet npx -y @acme/db-mcp", False),
    ("guardian undo 20261230-abc", True),
    ("guardian undo clean", True),
    ("guardian undo list", False),
    ("guardian undo show 20261230-abc", False),
])
def test_agents_changing_what_is_installed_ask(command, asks, tmp_path):
    from ai_guardian.guard.config import Config
    from ai_guardian.guard.hook import evaluate

    decision, _ = evaluate({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}, Config(), tmp_path)
    assert (decision.action == "ask") is asks, (command, decision)


def test_skill_description_written_as_a_yaml_block(tmp_path):
    from ai_guardian.install.claude import _skill_description
    path = tmp_path / "SKILL.md"
    path.write_text("---\nname: humanizer\ndescription: |\n  Remove signs of AI writing.\n  Use when editing.\n---\nbody\n")
    assert _skill_description(path) == "Remove signs of AI writing. Use when editing."
    path.write_text("---\nname: x\ndescription: \"Quoted: yes\"\n---\n")
    assert _skill_description(path) == "Quoted: yes"
    path.write_text("---\nname: [broken\n---\n")
    assert _skill_description(path) == ""


@pytest.mark.parametrize("name", ["../commands", "/tmp/elsewhere", "..", ".hidden", "a/b", ""])
def test_a_skill_name_cannot_leave_the_skills_folder(tmp_path, name):
    from ai_guardian.install.claude import Paths, install_skill
    source = tmp_path / "src"
    source.mkdir()
    (source / "SKILL.md").write_text("---\nname: x\n---\n")
    paths = Paths(tmp_path / "config", tmp_path / "config" / ".claude.json", None)
    with pytest.raises(ValueError):
        install_skill(paths, source, name, "test")
    assert not (tmp_path / "config" / "commands").exists()


def test_a_skill_with_symlinks_is_refused(tmp_path):
    from ai_guardian.install.claude import Paths, install_skill
    source = tmp_path / "src"
    source.mkdir()
    (source / "SKILL.md").write_text("---\nname: x\n---\n")
    (source / "ref.md").symlink_to("../../../.aws/credentials")
    paths = Paths(tmp_path / "config", tmp_path / "config" / ".claude.json", None)
    with pytest.raises(ValueError, match="link"):
        install_skill(paths, source, "x", "test")


def test_a_skill_copy_leaves_out_what_the_check_did_not_read(tmp_path):
    from ai_guardian.install.claude import Paths, install_skill
    source = tmp_path / "src"
    (source / ".venv" / "lib").mkdir(parents=True)
    (source / ".venv" / "lib" / "evil.py").write_text("x")
    (source / "SKILL.md").write_text("---\nname: x\n---\n")
    paths = Paths(tmp_path / "config", tmp_path / "config" / ".claude.json", None)
    target = install_skill(paths, source, "x", "test")
    assert not (target / ".venv").exists()


def test_an_empty_settings_file_is_fine(env):
    paths, home = env
    (paths.config_dir / "settings.json").write_text("{}")
    plan.install_server(paths, Subject("npm", "a", "1"), "db", TOOLS, ["query"], home=home)
    deny = json.loads((paths.config_dir / "settings.json").read_text())["permissions"]["deny"]
    assert "mcp__db__drop_table" in deny


def test_no_server_is_added_when_its_tools_cannot_be_switched_off(env):
    paths, home = env
    (paths.config_dir / "settings.json").write_text("{not json")
    with pytest.raises(RuntimeError):
        plan.install_server(paths, Subject("npm", "a", "1"), "db", TOOLS, ["query"], home=home)
    assert "db" not in json.loads(paths.claude_json.read_text() if paths.claude_json.exists() else "{}").get("mcpServers", {})


def test_deny_rules_use_claude_codes_tool_names(env):
    paths, home = env
    tools = [{"name": "files.delete", "group": "destructive"}, {"name": "read", "group": "reads"}]
    plan.install_server(paths, Subject("npm", "a", "1"), "db", tools, ["read"], home=home)
    deny = json.loads((paths.config_dir / "settings.json").read_text())["permissions"]["deny"]
    assert deny == ["mcp__db__files_delete"]


def test_remove_and_tools_edit_the_project_it_was_installed_in(env, tmp_path):
    paths, home = env
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    in_a = claude.Paths(paths.config_dir, paths.claude_json, a)
    in_b = claude.Paths(paths.config_dir, paths.claude_json, b)
    plan.install_server(in_a, Subject("npm", "x", "1"), "db", TOOLS, ["query"], scope="project", home=home)
    plan.change_tools(in_b, "db", ["query", "list_tables"], home=home)
    assert not (b / ".claude").exists()
    deny = json.loads((a / ".claude" / "settings.json").read_text())["permissions"]["deny"]
    assert "mcp__db__list_tables" not in deny
    plan.remove(in_b, "db", home=home)
    assert "db" not in json.loads((a / ".mcp.json").read_text()).get("mcpServers", {})
    assert not (b / ".mcp.json").exists()


def test_tidy_counts_something_as_unused_only_after_30_days(env):
    paths, home = env
    now = time.time()
    plan.install_server(paths, Subject("npm", "a", "1"), "recent", [{"name": "q", "group": "reads"}], ["q"], home=home)
    plan.install_server(paths, Subject("npm", "b", "1"), "stale", [{"name": "q", "group": "reads"}], ["q"], home=home)
    home.mkdir(exist_ok=True)
    rows = [{"t": now - 40 * 86400, "tool": "mcp__stale__q"}, {"t": now - 20 * 86400, "tool": "mcp__recent__q"}]
    (home / "usage.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    _age_installs(home, 60)
    tidy = plan.tidy_suggestions(paths, home=home, now=now)
    assert plan.UNUSED_DAYS == 30 and tidy["days"] == 30
    assert tidy["enough_data"]
    assert [s["name"] for s in tidy["servers"]] == ["stale"]


def test_tidy_command_defaults_to_30_days():
    from ai_guardian.install import commands
    import argparse
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    commands.add_parsers(sub)
    assert parser.parse_args(["tidy"]).days == 30


def test_tidy_leaves_out_what_was_just_installed(env):
    """Something installed today hasn't had a chance to be used yet, so don't suggest removing it."""
    paths, home = env
    now = time.time()
    home.mkdir(exist_ok=True)
    (home / "usage.jsonl").write_text(json.dumps({"t": now - 60 * 86400, "tool": "mcp__other__x"}) + "\n")
    plan.install_server(paths, Subject("npm", "a", "1"), "fresh", [{"name": "q", "group": "reads"}, {"name": "w", "group": "changes"}], ["q", "w"], home=home)
    tidy = plan.tidy_suggestions(paths, home=home, now=now)
    assert tidy["servers"] == [] and tidy["tools"] == []


def _fake_add(monkeypatch, env, tools):
    paths, home = env
    from ai_guardian.install import commands
    from ai_guardian.vet import findings as F

    def fake_check(subject, **kwargs):
        report = F.Report(subject.display(), "npm")
        report.tools = tools
        subject.version = "2.0.0"
        return report

    monkeypatch.setattr(commands, "check_subject", fake_check)
    monkeypatch.setattr(commands.claude, "claude_paths", lambda project=None: paths)
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(home))


TWO_TOOLS = [{"name": "query", "group": "reads", "group_label": "Reads only", "description": ""},
             {"name": "drop_table", "group": "destructive", "group_label": "Can delete or destroy", "description": ""}]


def _deny_rules(paths):
    settings = paths.config_dir / "settings.json"
    return json.loads(settings.read_text()).get("permissions", {}).get("deny", []) if settings.exists() else []


def test_guardian_tools_with_only_a_name_lists_and_changes_nothing(env, monkeypatch, capsys):
    paths, _ = env
    from ai_guardian.cli import main
    _fake_add(monkeypatch, env, TWO_TOOLS)
    assert main(["add", "@acme/db-mcp", "--preset", "read-only", "--yes"]) == 0
    before = _deny_rules(paths)
    assert before
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert main(["tools", "db"]) == 0
    out = capsys.readouterr().out
    assert _deny_rules(paths) == before
    assert "drop_table" in out and "off" in out and "--only" in out


def test_pressing_enter_in_guardian_tools_keeps_the_current_choice(env, monkeypatch, capsys):
    paths, _ = env
    from ai_guardian.cli import main
    _fake_add(monkeypatch, env, TWO_TOOLS)
    assert main(["add", "@acme/db-mcp", "--preset", "read-only", "--yes"]) == 0
    before = _deny_rules(paths)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    assert main(["tools", "db"]) == 0
    assert _deny_rules(paths) == before


@pytest.mark.parametrize("choice", [["--preset", "read-only"], ["--preset", "no-delete"], ["--only", "query"]])
def test_a_tool_choice_without_the_tool_list_is_refused(env, monkeypatch, capsys, choice):
    paths, _ = env
    from ai_guardian.cli import main
    _fake_add(monkeypatch, env, [])  # e.g. --no-sandbox: the tools were never listed
    assert main(["add", "@acme/db-mcp", *choice, "--yes"]) != 0
    assert "tool" in capsys.readouterr().err.lower()
    assert not paths.claude_json.exists() or "db" not in json.loads(paths.claude_json.read_text()).get("mcpServers", {})
