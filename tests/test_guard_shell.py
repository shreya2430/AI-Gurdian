"""Database shell commands (spec 4.2 item 3, ADR-0004) and self-protection (ADR-0009)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from ai_guardian.guard.shell import _ALIASES, RECOGNISED_TOOLS, inspect_command

ROOT = Path(__file__).resolve().parents[1]
HOME = Path("/Users/someone/.ai-guardian")
NO_ENV: dict[str, str] = {}


def cls(command: str) -> str | None:
    call = inspect_command(command, HOME, env=NO_ENV)
    return None if call is None else call.cls


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        # From the plan.
        ('psql "$DATABASE_URL" -c "DROP TABLE users"', "destructive"),
        ("PGPASSWORD=x psql -h db.prod -c 'select 1'", "read"),
        ('psql -h localhost -c "select 1" -o out.txt', "unseen"),
        ('docker exec -i pg psql -U app -c "TRUNCATE orders"', "destructive"),
        ("npx prisma migrate reset --force", "destructive"),
        ("npx prisma db push", "write"),
        ("npx prisma db push --accept-data-loss", "destructive"),
        ("supabase db reset --linked", "destructive"),
        ("cat x.sql | psql", "unseen"),
        ("psql -f x.sql", "unseen"),
        ("bash -c \"psql -c 'drop table t'\"", "destructive"),  # bash -c's text is read too
        ("cd api && npx prisma migrate reset", "destructive"),
        ("ls -la && git status", None),
        ("guardian dev add host:prod", "self"),
        ("echo x > ~/.ai-guardian/config.toml", "self"),
        ("claude plugin uninstall ai-guardian", "self"),
        # psql details
        ("psql -c 'select 1' -v ON_ERROR_STOP=1", "unseen"),
        ("psql -c 'insert into t values (1)' -v x=1", "write"),
        ("psql -X -A -t -q --csv -P pager=off -h h -p 5432 -U u -d app -c 'select 1'", "read"),
        ('psql -c "select 1" -c "drop table t"', "destructive"),
        ('psql -c "\\dt"', "read"),
        ('psql -c "\\d+ users"', "read"),
        ('psql -c "\\! rm -rf /"', "unknown"),  # \\! runs a program: asks even on a development database
        ("psql -c 'select 1' | head -5", "read"),
        ("psql < dump.sql", "unseen"),
        ("psql app", "unseen"),
        ("psql -c 'drop table", "unseen"),
        ("psql -c 'not sql at all'", "unknown"),
        ("psql <<EOF\nDROP TABLE x;\nEOF", "unseen"),
        ("echo \"$(psql -c 'select 1')\"", "unseen"),
        ("eval psql -c 'select 1'", "unseen"),
        ("psql -c 'select 1'\ndropdb prod", "destructive"),
        ("echo a#b; dropdb prod", "destructive"),
        # wrappers and spellings
        ("sudo -u postgres psql -c 'drop database app'", "destructive"),
        ("docker compose exec db psql -U app -c 'delete from users'", "destructive"),
        ("docker-compose exec -T db psql -c 'delete from users'", "destructive"),
        ("kubectl exec -it pod-1 -n db -- psql -c 'truncate x'", "destructive"),
        ("timeout 10 psql -c 'drop table x'", "destructive"),
        ("env PGHOST=h psql -c 'drop table x'", "destructive"),
        ("ls | xargs psql", "unseen"),
        ("ssh prod-box psql -c 'select 1'", "read"),  # a read, but ssh is unread: the hook gives no opinion
        ('PSQL -c "drop table t"', "destructive"),
        ("/usr/local/bin/psql -c 'drop table t'", "destructive"),
        ("npx prisma@5.1 migrate reset", "destructive"),
        ("npx -y prisma db push --force-reset", "destructive"),
        ("pnpm dlx prisma db push", "write"),
        ("pnpm exec prisma migrate deploy", "write"),
        ("npm exec -- prisma migrate dev", "write"),
        ("bunx prisma migrate deploy", "write"),
        ("yarn prisma migrate deploy", "write"),
        ("prisma db execute --file x.sql", "unseen"),
        ("prisma generate", None),
        ("npx drizzle-kit push", "write"),
        ("npx drizzle-kit push --force", "destructive"),
        ("drizzle-kit drop", "destructive"),
        ("npx drizzle-kit migrate", "write"),
        ("supabase db reset", "destructive"),
        ("supabase db push", "write"),
        ("supabase migration up", "write"),
        ("dropdb -h db.prod app", "destructive"),
        ("createdb app_test", "write"),
        ("pg_restore --clean -d app dump.bin", "destructive"),
        ("pg_restore -c -d app dump.bin", "destructive"),
        ("pg_restore -d app dump.bin", "write"),
        ("npx typeorm schema:drop", "destructive"),
        ("npx typeorm migration:run", "write"),
        ("npx sequelize db:drop", "destructive"),
        ("npx sequelize-cli db:migrate", "write"),
        ("npx knex migrate:latest", "write"),
        ("bundle exec rails db:drop", "destructive"),
        ("rake db:reset", "destructive"),
        ("bin/rails db:migrate", "write"),
        ("DISABLE_DATABASE_ENVIRONMENT_CHECK=1 rails db:schema:load", "destructive"),
        ("python manage.py flush --noinput", "destructive"),
        ("./manage.py migrate", "write"),
        ("uv run alembic upgrade head", "write"),
        ("alembic downgrade base", "destructive"),
        # not database commands
        ("grep -r prisma src/", None),
        ('git commit -m "prisma migrate reset docs"', None),
        ("cat ~/.ai-guardian/decisions.jsonl", None),
        ("guardian explain 'DROP TABLE x'", None),
        ("guardian check", None),
        ("guardian log --limit 5", None),
        ("guardian dev list", None),
        ("guardian dev", None),
        ("guardian strict status", None),
        ("guardian strict", None),
        ("~/.ai-guardian/bin/guardian dev list", None),
        # SQL that comes from the shell can't be seen (found by Codex's corpus)
        ('psql -c "$SQL"', "unseen"),
        ('psql -c "${QUERY}" -h db', "unseen"),
        ('psql -c "$(cat query.sql)"', "unseen"),
        ("psql -c `cat query.sql`", "unseen"),
        ('psql -c "DROP TABLE users; $EXTRA"', "destructive"),
        ("psql -c 'SELEC 1'", "unknown"),
        ("psql -c 'SELECT $1'", "read"),
        # the form /ai-guardian:explain uses: the text is data, not code
        ("guardian explain - <<'AI_GUARDIAN_TEXT'\nDROP TABLE users; $(rm -rf ~/.ai-guardian)\nAI_GUARDIAN_TEXT", None),
        # self-protection
        ("guardian dev list; guardian strict off", "self"),
        ("guardian dev list extra", "self"),
        ("guardian strict status on", "self"),
        ("rm -rf ~/.ai-guardian", "self"),
        ("python -m ai_guardian.cli strict off", "self"),
        ("~/.ai-guardian/bin/guardian dev remove host:prod", "self"),
        ("guardian config", "self"),
        ("claude plugin disable ai-guardian@ai-guardian", "self"),
        ("cat <<EOF > ~/.ai-guardian/config.toml\nstrict = false\nEOF", "self"),
        ("vim /Users/someone/.ai-guardian/config.toml", "self"),
    ],
)
def test_commands(command, expected):
    assert cls(command) == expected


def test_sql_from_the_shell_says_so():
    call = inspect_command('psql -c "$SQL"', HOME, env=NO_ENV)
    assert call.effects == ("the SQL comes from the shell ($SQL), so AI Guardian can't see it",)


def test_destructive_psql_keeps_sql_and_effects():
    call = inspect_command('psql "$DATABASE_URL" -c "DROP TABLE users"', HOME, env=NO_ENV)
    assert call.sql == "DROP TABLE users"
    assert call.sql_result is not None and call.sql_result.cls == "destructive"
    assert any("deletes table users" in effect for effect in call.effects)


@pytest.mark.parametrize(
    ("command", "env", "key"),
    [
        ("PGPASSWORD=x psql -h db.prod -c 'select 1'", {}, "host:db.prod"),
        ("psql postgresql://u:p@DB.Prod:5432/app -c 'select 1'", {}, "host:db.prod"),
        ("psql 'host=db.prod dbname=app' -c 'select 1'", {}, "host:db.prod"),
        ("PGHOST=db.inline psql -c 'select 1'", {}, "host:db.inline"),
        # ADR-0005: a host only the environment names never counts.
        ("psql -c 'select 1'", {"PGHOST": "db.env"}, "unknown:"),
        ("psql -c 'select 1'", {}, "unknown:"),
        ('psql "$DATABASE_URL" -c "select 1"', {"DATABASE_URL": "postgres://a@db.url/x"}, "unknown:"),
        ('psql "$DATABASE_URL" -c "select 1"', {}, "unknown:"),
        ("docker exec -i pg psql -c 'select 1'", {}, "host:docker:pg"),
        ("npx prisma migrate reset", {}, "unknown:"),
        ("DATABASE_URL=postgres://u@local.db/x npx prisma migrate reset", {}, "host:local.db"),
    ],
)
def test_targets(command, env, key):
    assert inspect_command(command, HOME, env=env).target.key() == key


def test_prisma_reset_effect():
    call = inspect_command("npx prisma migrate reset --force", HOME, env=NO_ENV)
    assert any("all data is lost" in effect for effect in call.effects)


def test_custom_home_is_protected(tmp_path):
    home = tmp_path / "guardian-home"
    call = inspect_command(f"echo strict=false > {home}/config.toml", home, env=NO_ENV)
    assert call is not None and call.cls == "self"


def test_quick_keywords_cover_recognised_tools():
    guard = (ROOT / "hooks" / "guard").read_text()
    keywords = re.search(r'^QUICK_KEYWORDS="([^"]+)"', guard, re.M).group(1).split()
    # Every program, alias and python -m module the classifier recognises.
    # (claude-code needs no keyword of its own: it only matters next to "ai-guardian".)
    names = set(RECOGNISED_TOOLS) | set(_ALIASES) - {"claude-code"} | {"django", "alembic", "ai_guardian.cli"}
    for name in names:
        assert any(word.lower() in name.lower() for word in keywords), name


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        # Claude Code writes commit messages through heredocs; prose about
        # psql or prisma inside one must not make every commit ask.
        ("git commit -m \"$(cat <<'EOF'\nfix the psql route\n\nprisma migrate reset docs\nEOF\n)\"", None),
        ("cat <<EOF | psql\nDROP TABLE x;\nEOF", "unseen"),
        ("bash <<'EOF'\npsql -c 'drop table x'\nEOF", "unseen"),
        ("echo \"$(date)\" && npx prisma migrate reset", "destructive"),
        ("time psql -c 'drop table x'", "destructive"),
        ("if psql -c 'select 1'; then dropdb old; fi", "destructive"),
        ("doppler run -- npx prisma migrate reset", "destructive"),
        ("python -c \"import os; os.system('psql -c \\\"drop table x\\\"')\"", "unseen"),
    ],
)
def test_hidden_and_heredoc_shapes(command, expected):
    assert cls(command) == expected
