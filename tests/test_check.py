import json
from pathlib import Path

import pytest

from ai_guardian.check import analyze_mcp_config, format_text, run_check


@pytest.fixture(autouse=True)
def hermetic(monkeypatch, tmp_path):
    """Never read the real ~/.claude.json, Claude config or AI Guardian home."""
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("AI_GUARDIAN_PLUGIN_ROOT", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "fake-home"))
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(tmp_path / "guardian-home"))


def server_config(name="db", **settings):
    return {"mcpServers": {name: settings}}


def titles(findings):
    return {finding.title for finding in findings}


def test_archived_reference_server_is_high_finding():
    servers, findings = analyze_mcp_config(server_config("pg", command="npx", args=["@modelcontextprotocol/server-postgres"]))
    assert servers[0].kind == "reference-postgres"
    assert any(f.severity == "high" and "Archived" in f.title for f in findings)


def test_inline_secret_is_reported_and_redacted():
    fixture = __import__("pathlib").Path(__file__).parent / "fixtures/check/mcp-config.json"
    config = json.loads(fixture.read_text())
    servers, findings = analyze_mcp_config(config, "/tmp/password=swordfish.json")
    rendered = json.dumps([servers, findings], default=lambda item: item.__dict__)
    assert sum(f.title == "Secret is stored in the MCP config" for f in findings) == 2
    assert "fixture_token_value_123456" not in rendered
    assert "fixture-password" not in rendered
    assert "swordfish" not in rendered


def test_guardian_missing_with_database_server(tmp_path):
    (tmp_path / ".mcp.json").write_text(json.dumps(server_config("neon", url="https://mcp.neon.tech")))
    report = run_check(config_dir=tmp_path / "config", project_dir=tmp_path, guardian_home=tmp_path / "home")
    assert any(f.title == "AI Guardian is not installed" and f.severity == "high" for f in report.findings)


def test_sql_allow_rule_is_medium_finding(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / ".claude.json").write_text(json.dumps(server_config("warehouse", command="postgres-mcp")))
    (config / "settings.json").write_text(json.dumps({"permissions": {"allow": ["mcp__warehouse__execute_sql"]}}))
    report = run_check(config_dir=config, guardian_home=tmp_path / "home")
    assert any(f.title == "SQL tool is always allowed" and f.severity == "medium" for f in report.findings)


def test_postgres_mcp_pro_unrestricted_is_medium():
    _, findings = analyze_mcp_config(server_config("pg", command="postgres-mcp", args=["--access-mode=unrestricted"]))
    assert any(f.title == "Postgres MCP Pro allows unrestricted access" for f in findings)


def test_supabase_confirmation_off_is_medium():
    _, findings = analyze_mcp_config(server_config("supabase", command="npx", args=["@supabase/mcp-server-supabase", "--skip_elicitations"]))
    assert any(f.title == "Supabase confirmations are disabled" for f in findings)


def test_missing_guardian_runtime_is_medium(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "settings.json").write_text(json.dumps({"enabledPlugins": {"ai-guardian@ai-guardian": True}}))
    report = run_check(config_dir=config, guardian_home=tmp_path / "home")
    assert any(f.title == "AI Guardian runtime is not ready" for f in report.findings)


def test_supabase_without_read_only_is_info():
    _, findings = analyze_mcp_config(server_config("supabase", url="https://mcp.supabase.com/mcp?project_ref=demo"))
    assert any(f.title == "Supabase writes are possible" and f.severity == "info" for f in findings)


def test_dbhub_without_readonly_is_info():
    _, findings = analyze_mcp_config(server_config("dbhub", command="npx", args=["@bytebase/dbhub"]))
    assert any(f.title == "DBHub writes may be possible" and f.severity == "info" for f in findings)


def test_no_development_databases_is_info(tmp_path):
    report = run_check(config_dir=tmp_path / "config", guardian_home=tmp_path / "home")
    assert any(f.title == "No development databases are marked" and f.severity == "info" for f in report.findings)


def test_claude_json_projects_shape(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / ".claude.json").write_text(json.dumps({"projects": {"/work/app": server_config("neon-prod", url="https://mcp.neon.tech")}}))
    report = run_check(config_dir=cfg, guardian_home=tmp_path / "home")
    assert any(s.name == "neon-prod" and s.scope == "local" for s in report.servers)


def test_claude_config_dir_places_claude_json_inside_override(tmp_path, monkeypatch):
    cfg = tmp_path / "alternate"
    cfg.mkdir()
    (cfg / ".claude.json").write_text(json.dumps(server_config("neon", url="https://mcp.neon.tech")))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cfg))
    report = run_check(guardian_home=tmp_path / "home")
    assert report.servers and str(cfg / ".claude.json") in report.servers[0].location


def test_analyze_accepts_all_supported_shapes():
    wrapped, _ = analyze_mcp_config(server_config("neon", url="https://mcp.neon.tech"))
    claude, _ = analyze_mcp_config({"mcpServers": {"supabase": {"url": "https://mcp.supabase.com"}}, "projects": {"/app": {"mcpServers": {"dbhub": {"command": "bytebase/dbhub"}}}}})
    single, _ = analyze_mcp_config({"name": "neon", "url": "https://mcp.neon.tech"})
    assert [s.kind for s in wrapped] == ["neon"]
    assert {s.kind for s in claude} == {"supabase", "dbhub"}
    assert [s.kind for s in single] == ["neon"]


def test_empty_config_has_no_servers_or_findings():
    servers, findings = analyze_mcp_config({})
    assert servers == []
    assert findings == []


def test_format_text_is_readable():
    report = run_check(config_dir=Path("/definitely/missing"), guardian_home=Path("/also/missing"))
    output = format_text(report)
    assert output.startswith("AI Guardian setup check")
    assert "No database MCP servers found." in output
    assert "INFO" in output and "No development databases are marked" in output
    assert "installed=" not in output


# --- Claude's review of the merge (Task 8) -----------------------------------


def test_read_only_servers_have_no_write_findings():
    _, findings = analyze_mcp_config(
        {"mcpServers": {
            "supabase": {"url": "https://mcp.supabase.com/mcp?project_ref=demo&read_only=true"},
            "supabase-local": {"command": "npx", "args": ["@supabase/mcp-server-supabase", "--read-only"]},
            "dbhub": {"command": "npx", "args": ["@bytebase/dbhub", "--readonly"]},
        }}
    )
    assert "Supabase writes are possible" not in titles(findings)
    assert "DBHub writes may be possible" not in titles(findings)


def test_explicit_config_dir_holds_its_claude_json(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / ".claude.json").write_text(json.dumps(server_config("neon", url="https://mcp.neon.tech")))
    report = run_check(config_dir=config, guardian_home=tmp_path / "home")
    assert [server.name for server in report.servers] == ["neon"]


def test_allow_rule_is_fine_when_guardian_is_installed(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / ".claude.json").write_text(json.dumps(server_config("warehouse", command="postgres-mcp")))
    (config / "settings.json").write_text(json.dumps({
        "permissions": {"allow": ["mcp__warehouse__execute_sql"]},
        "enabledPlugins": {"ai-guardian@ai-guardian": True},
    }))
    report = run_check(config_dir=config, guardian_home=tmp_path / "home")
    assert "SQL tool is always allowed" not in titles(report.findings)


def test_plugin_servers_use_a_bare_map_and_deep_files_are_skipped(tmp_path):
    config = tmp_path / "config"
    plugin = config / "plugins" / "cache" / "market" / "dbtools" / "1.0.0"
    plugin.mkdir(parents=True)
    (plugin / ".mcp.json").write_text(json.dumps({"pg": {"command": "npx", "args": ["@bytebase/dbhub"]}}))
    deep = plugin / "node_modules" / "pkg"
    deep.mkdir(parents=True)
    (deep / ".mcp.json").write_text(json.dumps({"other-pg": {"command": "npx", "args": ["@bytebase/dbhub"]}}))
    report = run_check(config_dir=config, guardian_home=tmp_path / "home")
    assert [(server.name, server.scope) for server in report.servers] == [("pg", "plugin")]


def test_running_from_the_plugin_counts_as_installed(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_PLUGIN_ROOT", str(tmp_path / "plugin"))
    (tmp_path / ".mcp.json").write_text(json.dumps(server_config("neon", url="https://mcp.neon.tech")))
    report = run_check(config_dir=tmp_path / "config", project_dir=tmp_path, guardian_home=tmp_path / "home")
    assert report.guardian["installed"] is True
    assert "AI Guardian is not installed" not in titles(report.findings)


def test_runtime_found_through_the_pointer_file(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "settings.json").write_text(json.dumps({"enabledPlugins": {"ai-guardian@ai-guardian": True}}))
    runtime = tmp_path / "somewhere" / "runtime"
    (runtime / "bin").mkdir(parents=True)
    (runtime / "bin" / "python").write_text("")
    home = tmp_path / "home"
    home.mkdir()
    (home / "runtime-path").write_text(f"{runtime}\n")
    report = run_check(config_dir=config, guardian_home=home)
    assert report.guardian["runtime_ok"] is True
    assert "AI Guardian runtime is not ready" not in titles(report.findings)


def test_unreadable_settings_are_a_finding(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.toml").write_text("strict = [broken")
    report = run_check(config_dir=tmp_path / "config", guardian_home=home)
    assert any(f.title == "AI Guardian's settings can't be read" and f.severity == "medium" for f in report.findings)


def test_settings_come_from_the_guard_config(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.toml").write_text('version = 1\nstrict = true\ndevelopment = ["host:localhost"]\n')
    report = run_check(config_dir=tmp_path / "config", guardian_home=home)
    assert report.guardian["strict"] is True
    assert report.guardian["development"] == ["host:localhost"]
    assert "No development databases are marked" not in titles(report.findings)


def test_redaction_keeps_names_and_hosts():
    _, findings = analyze_mcp_config(
        server_config("pg", command="npx", args=["@modelcontextprotocol/server-postgres", "postgres://app:hunter2@db.internal/app"]),
        "/configs/password=swordfish/.mcp.json",
    )
    rendered = json.dumps([f.__dict__ for f in findings])
    assert "hunter2" not in rendered and "swordfish" not in rendered
    assert "password=[REDACTED]" in rendered


def test_unrecognised_database_server_points_to_sql_tools():
    servers, findings = analyze_mcp_config(server_config("analytics-db", command="./run-db-mcp"))
    assert servers[0].kind == "unknown-sql"
    assert "AI Guardian may not recognise this server's SQL tool" in titles(findings)


def test_other_config_shapes():
    vscode, _ = analyze_mcp_config({"servers": {"neon": {"url": "https://mcp.neon.tech"}}})
    bare, _ = analyze_mcp_config({"neon": {"url": "https://mcp.neon.tech"}, "pg": {"command": "postgres-mcp"}})
    assert [s.kind for s in vscode] == ["neon"]
    assert {s.kind for s in bare} == {"neon", "postgres-mcp-pro"}


def test_only_this_projects_servers_when_a_project_is_given(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    project = tmp_path / "app"
    project.mkdir()
    (config / ".claude.json").write_text(json.dumps({"projects": {
        str(project): server_config("neon-app", url="https://mcp.neon.tech"),
        "/elsewhere": server_config("neon-other", url="https://mcp.neon.tech"),
    }}))
    report = run_check(config_dir=config, project_dir=project, guardian_home=tmp_path / "home")
    assert [s.name for s in report.servers] == ["neon-app"]


def test_environment_references_are_not_inline_secrets():
    _, findings = analyze_mcp_config(server_config(
        "supabase", command="npx", args=["@supabase/mcp-server-supabase", "--read-only"],
        env={"SUPABASE_ACCESS_TOKEN": "${SUPABASE_ACCESS_TOKEN}"},
        headers={"Authorization": "Bearer ${SUPABASE_TOKEN}"},
    ))
    assert "Secret is stored in the MCP config" not in titles(findings)


def test_aws_postgres_server_is_not_postgres_mcp_pro():
    servers, _ = analyze_mcp_config(server_config("aws-pg", command="uvx", args=["awslabs.postgres-mcp-server@latest"]))
    assert servers[0].kind == "aws-postgres"
