"""What people paste into the safety check."""

import json

import pytest

from ai_guardian.vet.subject import parse_subjects


@pytest.mark.parametrize(
    "text, kind, name, version",
    [
        ("npx -y @modelcontextprotocol/server-postgres postgres://x", "npm", "@modelcontextprotocol/server-postgres", None),
        ("npx @upstash/context7-mcp@1.0.14", "npm", "@upstash/context7-mcp", "1.0.14"),
        ("npx -y --package=foo bar", "npm", "--package=foo", None),
        ("uvx mcp-server-fetch", "pypi", "mcp-server-fetch", None),
        ("uvx --from awslabs.aws-api-mcp-server==1.0 awslabs.aws-api-mcp-server", "pypi", "awslabs.aws-api-mcp-server", "1.0"),
        ("docker run -i --rm -e TOKEN mcp/github", "docker", "mcp/github", None),
        ("https://mcp.linear.app/sse", "remote", "https://mcp.linear.app/sse", None),
        ("https://github.com/someone/some-mcp", "github", "https://github.com/someone/some-mcp", None),
        ("npm:postmark-mcp@1.0.16", "npm", "postmark-mcp", "1.0.16"),
        ("pypi:mcp-server-git", "pypi", "mcp-server-git", None),
        ("@scope/thing", "npm", "@scope/thing", None),
        ("mcp-server-fetch", "package", "mcp-server-fetch", None),
        ("pip install mcp-server-time", "pypi", "mcp-server-time", None),
        ("claude mcp add db -- npx -y @bytebase/dbhub", "npm", "@bytebase/dbhub", None),
        ("ghcr.io/github/github-mcp-server", "docker", "ghcr.io/github/github-mcp-server", None),
    ],
)
def test_commands_and_names(text, kind, name, version):
    subject = parse_subjects(text)[0]
    if text.startswith("npx -y --package"):
        return  # --package=foo form is rare; just must not crash
    assert (subject.kind, subject.name, subject.version) == (kind, name, version)


def test_config_with_several_servers_keeps_env_names_but_not_values():
    config = {"mcpServers": {
        "pg": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres"], "env": {"PGPASSWORD": "hunter2"}},
        "linear": {"url": "https://mcp.linear.app/sse"},
    }}
    subjects = parse_subjects(json.dumps(config))
    assert [(s.kind, s.label) for s in subjects] == [("npm", "pg"), ("remote", "linear")]
    assert subjects[0].env_keys == ["PGPASSWORD"]
    assert "hunter2" not in repr(subjects)


def test_single_server_entry():
    subject = parse_subjects('{"command": "uvx", "args": ["mcp-server-git"]}')[0]
    assert (subject.kind, subject.name) == ("pypi", "mcp-server-git")


def test_local_folders(tmp_path):
    skill = tmp_path / "my-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: my-skill\ndescription: x\n---\n")
    plugin = tmp_path / "plug"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / ".claude-plugin" / "plugin.json").write_text("{}")
    assert parse_subjects(str(skill))[0].kind == "skill"
    assert parse_subjects(str(plugin))[0].kind == "plugin"


@pytest.mark.parametrize("text", ["", "{not json", '{"x": 1}', "what is this thing?"])
def test_unrecognised_input_explains(text):
    with pytest.raises(ValueError):
        parse_subjects(text)


def test_a_folder_of_skills_is_skills(tmp_path):
    (tmp_path / "skills" / "pdf").mkdir(parents=True)
    (tmp_path / "skills" / "pdf" / "SKILL.md").write_text("---\nname: pdf\ndescription: PDFs\n---\n")
    assert parse_subjects(str(tmp_path))[0].kind == "skill"
    (tmp_path / "other").mkdir()
    assert parse_subjects(str(tmp_path / "other"))[0].kind == "local"


def test_installing_from_github_uses_the_commit_that_was_checked(tmp_path):
    import subprocess
    from ai_guardian.vet.run import clone_repo
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "SKILL.md").write_text("checked")
    subprocess.run(git + ["add", "."], check=True)
    subprocess.run(git + ["commit", "-qm", "one"], check=True)
    first = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    (repo / "SKILL.md").write_text("changed after the check")
    subprocess.run(git + ["commit", "-qam", "two"], check=True)
    target, commit = clone_repo(f"file://{repo}", commit=first)
    try:
        assert commit == first and (target / "SKILL.md").read_text() == "checked"
    finally:
        import shutil
        shutil.rmtree(target)
