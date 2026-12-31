"""Destructive non-database shell actions are classified explicitly."""

import pytest

from ai_guardian.guard.actions import classify_action
from ai_guardian.guard.config import Config
from ai_guardian.guard.decide import decide
from ai_guardian.guard.shell import inspect_command


@pytest.mark.parametrize(
    "command",
    [
        "rm -r src", "rm -R src", "rm --recursive src", "rm -rf src", "rm -fr src",
        "rm -Rf src", "rm --recursive --force src", "rm -rf *.log", "rm -f *.tmp",
        "find . -delete", "find src -type f -delete", "find . -exec rm {} ;",
        "git clean -f", "git clean -fd", "git clean -fx", "git clean -fdx", "shred secret.txt",
        "truncate -s 0 file", "git push --force", "git push -f origin main", "git push --force-with-lease",
        "git push origin +main", "git push --delete origin old", "git push origin :old",
        "git reset --hard", "git branch -D old", "git checkout -- src", "git checkout .",
        "git restore src", "git stash drop", "git stash clear", "git filter-branch --tree-filter x",
        "git reflog expire --expire=now --all", "git gc --prune=now", "terraform destroy",
        "terraform apply -destroy", "tofu destroy", "tofu apply -destroy", "pulumi destroy",
        "kubectl delete pod x", "helm uninstall app", "helm delete app", "docker system prune",
        "docker volume rm data", "docker volume prune", "aws s3 rm s3://bucket --recursive",
        "aws s3 rb s3://bucket", "aws ec2 terminate-instances --instance-ids i-1", "aws ec2 delete-volume --volume-id v-1",
        "gcloud storage buckets delete b", "gsutil rm -r gs://bucket", "az group delete -n x",
        "vercel remove app", "netlify sites:delete x", "fly apps destroy x", "flyctl apps destroy x",
        "heroku apps:destroy -a x", "supabase projects delete x", "neonctl projects delete x",
        "neonctl branches delete x", "firebase projects:delete x", "railway down",
        # More flag orderings, providers, and common resource verbs.
        "rm -r --force src", "rm --force -R src", "find /tmp -maxdepth 2 -delete",
        "git push --force-with-lease=main:old", "git clean -fX",
        "git branch -D feature", "git checkout -- file.txt", "git restore --worktree .",
        "git stash drop stash@{0}", "git gc --prune=now --aggressive", "terraform destroy -auto-approve",
        "kubectl delete namespace test", "helm uninstall -n default app", "docker volume rm -f db",
        "aws s3 rm s3://bucket/prefix --recursive", "aws s3 rb s3://bucket --force",
        "aws rds delete-db-instance --db-instance-identifier x", "aws ec2 terminate-instances --instance-ids i-1",
        "gcloud projects delete p", "gcloud compute instances delete vm", "gsutil rm -r gs://b/prefix",
        "az webapp delete -g g -n n", "vercel rm app", "fly destroy app", "heroku apps:destroy --app x",
        "supabase projects delete ref", "neonctl branches delete branch", "firebase database:remove /",
        "railway down --service api", "shred -u private.key", "truncate --size=0 output.log",
        # Global options before the subcommand.
        "git -C repo reset --hard", "git -C . clean -fdx", "git -c a.b=1 push --force origin main", "git --no-pager -C sub branch -D old", "kubectl -n production delete deployment api", "kubectl --context prod delete ns x", "helm -n prod uninstall api", "docker -H tcp://x volume rm data", "docker --context prod system prune -af",
    ],
)
def test_destructive_actions_are_classified(command):
    part = classify_action(command.split(), "/work/project", Config())
    assert part is not None
    assert part.cls == "destructive"
    assert part.action is not None


@pytest.mark.parametrize(
    "command",
    [
        "rm file.txt", "rm -f file.txt", "ls -la", "cat src/main.py", "git status",
        "git commit -m save", "git push origin main", "git reset --soft HEAD~1",
        "git branch -d merged", "git checkout main", "git restore --staged src",
        "git stash push", "git rebase main", "terraform plan", "terraform apply",
        "kubectl get pods", "helm list", "docker rm -f c", "docker volume ls",
        "aws s3 ls", "aws ec2 describe-instances", "gcloud compute instances list",
        "gsutil ls", "az group list", "vercel deploy", "netlify deploy", "fly deploy",
        "heroku logs", "supabase status", "neonctl projects list", "firebase projects:list",
        "railway status", "npm test", "python -m pytest", "echo rm -rf src",
        "git push --force-if-included origin main", "git gc", "truncate -s 1 file",
        "find . -print", "find . -exec echo {} ;", "docker system df",
    ],
)
def test_harmless_or_unrecognised_actions_stay_quiet(command):
    assert classify_action(command.split(), "/work/project", Config()) is None


@pytest.mark.parametrize("path", ["/tmp/cache", "/var/tmp/x", "/work/project/node_modules/pkg", "/work/project/dist", "/work/project/build", "/work/project/.next/cache", "/work/project/.cache", "/work/project/__pycache__", "/work/project/.pytest_cache", "/work/project/target", "/work/project/coverage", "/work/project/.turbo"])
def test_scratch_deletions_stay_quiet(path):
    assert classify_action(["rm", "-rf", path], "/work/project", Config()) is None


@pytest.mark.parametrize("command", ["git reset --hard", "git push --force", "terraform destroy", "aws s3 rb s3://bucket"])
def test_action_info_carries_undoability(command):
    part = classify_action(command.split(), "/work/project", Config())
    assert part is not None
    assert part.action is not None
    assert part.action.kind in {"files", "git", "infra", "cloud"}
    assert isinstance(part.action.undoable, bool)


@pytest.mark.parametrize("command", ["rm -rf /", "rm -rf ~/project", "rm -r ../other-project"])
def test_outside_or_root_deletion_names_the_scope(command):
    part = classify_action(command.split(), "/work/project", Config())
    assert part is not None
    assert any("outside this project" in effect for effect in part.effects)


def test_destructive_action_flows_through_decide_with_warning_and_effects():
    part = classify_action(["terraform", "destroy"], "/work/project", Config())
    assert part is not None
    result = decide(part.cls, part.target, Config(), effects=part.effects, sql=None, source="shell", command="terraform destroy")
    assert result.action == "ask"
    assert "⚠" in result.reason
    assert result.reason.count("can't be undone") == 1


def test_strict_mode_blocks_unmarked_destructive_action():
    part = classify_action(["rm", "-rf", "src"], "/work/project", Config())
    assert part is not None
    result = decide(part.cls, part.target, Config(strict=True), effects=part.effects, sql=None, source="shell", command="rm -rf src")
    assert result.action == "deny"


def test_path_development_pattern_keeps_its_deletion_quiet():
    cfg = Config(development=("path:/work/project/scratch/*",))
    assert classify_action(["rm", "-rf", "/work/project/scratch/cache"], "/work/project", cfg) is None


def test_configured_tmpdir_stays_quiet(tmp_path, monkeypatch):
    temp = tmp_path / "my-temp"
    monkeypatch.setenv("TMPDIR", str(temp))
    assert classify_action(["rm", "-rf", str(temp / "cache")], str(tmp_path), Config()) is None


def test_scratch_delete_stays_quiet_but_leaves_the_decision_to_claude_code():
    # Quiet: no ⚠ prompt from AI Guardian. But not harmless: the read beside it
    # mustn't turn the whole command into an allow (review of the merge).
    call = inspect_command("psql -h localhost -c 'select 1' && rm -rf node_modules", cwd="/work/project")
    assert call is not None
    assert call.cls == "read"
    assert call.unread


def test_project_delete_is_visible_to_shell_inspector():
    call = inspect_command("psql -h localhost -c 'select 1' && rm -rf ../other-project", cwd="/work/project")
    assert call is not None
    assert call.cls == "destructive"
    assert not call.unread


# Review of the merge: an allow skips Claude Code's own prompt, so a command that
# deletes anything must never be allowed just because the rest of it is a read.
@pytest.mark.parametrize("command", [
    "psql -h localhost -c 'select 1' && rm -f src/app.py",
    "psql -h localhost -c 'select 1'; rm notes.txt",
    "cd app && rm -rf node_modules && psql -h localhost -c 'select 1'",
    "psql -h localhost -c 'select 1' && rm -rf /tmp/cache",
])
def test_a_read_never_carries_a_delete_through(command, tmp_path):
    from ai_guardian.guard.config import Config
    from ai_guardian.guard.hook import evaluate

    cfg = Config(development=("host:localhost",))
    decision, _ = evaluate({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}, cfg, tmp_path)
    assert decision.action != "allow", command
