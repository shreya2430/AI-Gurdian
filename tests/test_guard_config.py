"""Database identities and ~/.ai-guardian/config.toml."""

from __future__ import annotations

import stat

import pytest

from ai_guardian.guard.config import (
    Config,
    SqlToolRule,
    guardian_home,
    is_development,
    load_config,
    normalise_pattern,
    save_config,
)
from ai_guardian.guard.targets import (
    UNKNOWN_TARGET,
    Target,
    host_target,
    mcp_target,
    neon_target,
    supabase_target,
)


def test_roundtrip(tmp_path):
    cfg = Config(
        strict=True,
        development=("host:localhost", "supabase:abcd*"),
        sql_tools=(SqlToolRule("mcp__mydb__run", "statement"),),
    )
    path = save_config(cfg, tmp_path)
    assert path == tmp_path / "config.toml"
    assert path.read_text().startswith(
        '# AI Guardian settings. Change with "guardian dev" and "guardian strict", or edit by hand.'
    )
    assert load_config(tmp_path) == cfg


def test_missing_file_defaults(tmp_path):
    assert load_config(tmp_path) == Config()


@pytest.mark.parametrize(
    "text",
    [
        "strict = [unclosed",
        'version = 1\nstrict = "yes"\ndevelopment = ["host:localhost"]\n',
        'development = "host:localhost"\n',
        "version = 7\n",
        'developement = ["host:prod"]\n',
    ],
)
def test_bad_config_uses_safe_defaults(tmp_path, text):
    (tmp_path / "config.toml").write_text(text)
    cfg = load_config(tmp_path)
    assert cfg.strict is False
    assert cfg.development == ()
    assert cfg.error


def test_bad_config_keeps_valid_sql_tools(tmp_path):
    (tmp_path / "config.toml").write_text(
        'strict = "yes"\n[[sql_tools]]\ntool = "mcp__x__run"\nargument = "statement"\n'
        "[[sql_tools]]\ntool = 5\n"
    )
    cfg = load_config(tmp_path)
    assert cfg.error
    assert cfg.sql_tools == (SqlToolRule("mcp__x__run", "statement"),)


def test_development_matching():
    cfg = Config(development=("host:localhost", "supabase:abc*", "mcp:supabase-dev"))
    assert is_development(Target("host", "localhost", "x"), cfg)
    assert is_development(Target("host", "LOCALHOST", "x"), cfg)
    assert is_development(Target("supabase", "abcd1234", "x"), cfg)
    assert not is_development(Target("mcp", "supabase", "x"), cfg)
    assert not is_development(Target("host", "db.prod", "x"), cfg)


def test_unknown_target_is_never_development():
    cfg = Config(development=("*", "host:*", "unknown:*"))
    assert not is_development(UNKNOWN_TARGET, cfg)
    assert is_development(Target("host", "anything", "x"), cfg)


def test_normalise_pattern():
    assert normalise_pattern("127.0.0.1") == "host:127.0.0.1"
    assert normalise_pattern("localhost") == "host:localhost"
    assert normalise_pattern(" Supabase:abcd1234 ") == "supabase:abcd1234"
    assert normalise_pattern("mcp:pg-dev") == "mcp:pg-dev"
    assert normalise_pattern("path:/Users/me/scratch/*") == "path:/Users/me/scratch/*"
    assert normalise_pattern("postgres://app:secret@db.local:5432/app") == "host:db.local"
    for bad in ("foo:bar", "", "host:", "unknown:x"):
        with pytest.raises(ValueError):
            normalise_pattern(bad)


def test_save_keeps_settings_private(tmp_path):
    home = tmp_path / "home"
    path = save_config(Config(), home)
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_guardian_home(monkeypatch, tmp_path):
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(tmp_path))
    assert guardian_home() == tmp_path
    monkeypatch.delenv("AI_GUARDIAN_HOME")
    assert guardian_home().name == ".ai-guardian"


def test_target_labels_and_keys():
    assert supabase_target("abcd1234").label == "supabase project abcd1234"
    assert supabase_target("abcd1234").key() == "supabase:abcd1234"
    assert neon_target("p1").key() == "neon:p1"
    assert mcp_target("dbhub").label == "MCP server dbhub"
    assert host_target("DB.Prod").key() == "host:db.prod"
    assert UNKNOWN_TARGET == Target("unknown", "", "an unknown database")
