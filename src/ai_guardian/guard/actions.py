"""Classification of destructive non-database shell actions."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .targets import Target


@dataclass(frozen=True)
class ActionInfo:
    kind: str
    paths: tuple[str, ...] = ()
    repo: str | None = None
    git_op: str | None = None
    git_args: tuple[str, ...] = ()
    undoable: bool = True
    no_backup: str | None = None  # why a backup can't be trusted here, if it can't


OTHER_REPO = "the command points Git at another Git repository (--git-dir, --work-tree or GIT_DIR), so AI Guardian can't tell which one to back up"
_GIT_REDIRECTS = ("--git-dir", "--work-tree")

_SCRATCH = {"node_modules", "dist", "build", ".next", ".cache", "__pycache__", ".pytest_cache", "target", "coverage", ".turbo"}
_GIT_SAFE = {"status", "log", "diff", "show", "fetch", "pull", "commit", "add", "switch", "rebase", "merge"}


# Global options that take a value, so the word after them isn't the subcommand.
_GIT_VALUED = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path"}
_DOCKER_VALUED = {"-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"}


def _after_global_options(words: list[str], valued: set[str]) -> list[str]:
    i = 0
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in valued else 1
    return words[i:]


def classify_action(words: list[str], cwd: str | None, cfg: Config):
    """Return a destructive ShellPart, or None for a harmless/unrecognised command."""
    from .shell import ShellPart

    if not words:
        return None
    argv = [w for w in words if w]
    program = Path(argv[0]).name.lower()
    args = argv[1:]
    base = Path(cwd or os.getcwd()).expanduser()
    try:
        base = base.resolve()
    except OSError:
        pass

    kind = None
    paths: tuple[str, ...] = ()
    repo = str(base)
    git_op = None
    git_args: tuple[str, ...] = tuple(argv)
    effects: list[str] = []
    undoable = True
    no_backup = None
    label = ""

    if program == "rm":
        recursive = any(a == "--recursive" or (a.startswith("-") and not a.startswith("--") and "r" in a.lower()) for a in args)
        operands = _operands(args, {"-f", "-i", "-r", "-R", "-v", "--force", "--interactive", "--recursive", "--verbose"})
        selected = [p for p in operands if recursive or _has_glob(p) or _is_directory(p, base)]
        if selected:
            resolved = tuple(_resolve(p, base) for p in selected)
            if all(_quiet_path(p, base, cfg) for p in resolved):
                return None
            kind, paths, git_op = "files", resolved, "remove"
            effects = [f"deletes {', '.join(_display_path(p, base) for p in resolved)}" + (" and everything in it" if recursive else "")]
            outside = any(not _inside(p, base) for p in resolved)
            if outside:
                effects.append("the target is outside this project")
            label = f"files in {resolved[0]}" if len(resolved) == 1 else "selected files"
            git_args = tuple(argv)

    elif program == "find" and ("-delete" in args or _has_find_exec_rm(args)):
        kind, git_op = "files", "find-delete"
        paths = (_resolve(args[0] if args and not args[0].startswith("-") else ".", base),)
        effects = [f"deletes files found under {_display_path(paths[0], base)}"]
        label = f"files in {paths[0]}"

    elif program == "shred":
        operands = _operands(args, {"-f", "-u", "-v", "-z", "--force", "--remove", "--verbose", "--zero"})
        if operands:
            paths = tuple(_resolve(p, base) for p in operands)
            if all(_quiet_path(p, base, cfg) for p in paths):
                return None
            kind, git_op = "files", "shred"
            effects = [f"overwrites and deletes {', '.join(_display_path(p, base) for p in paths)}"]
            label = f"files in {paths[0]}"

    elif program == "truncate" and any(a in {"0", "0B", "0b"} or a.startswith("--size=0") for a in _option_values(args, "-s", "--size")):
        operands = _operands(args, {"-s", "--size"})
        if operands:
            paths = tuple(_resolve(p, base) for p in operands)
            kind, git_op = "files", "truncate"
            effects = [f"empties {', '.join(_display_path(p, base) for p in paths)}"]
            label = f"files in {paths[0]}"

    elif program == "git":
        # Skip git's global options (-C dir, -c key=value, --git-dir dir, ...) to find the subcommand.
        i, sub, tail = 0, "", []
        while i < len(args):
            word = args[i]
            if word.split("=", 1)[0] in _GIT_REDIRECTS:
                no_backup = OTHER_REPO
            if word in _GIT_VALUED:
                if word == "-C" and i + 1 < len(args):
                    repo = str(_resolve(args[i + 1], Path(repo)))
                i += 2
            elif word.startswith("-"):
                i += 1
            else:
                sub, tail = word, args[i + 1:]
                break
        origin = _remote(tail)
        branch = next((x for x in tail if not x.startswith("-") and x != origin), "current branch")
        if sub == "push" and (any(x in {"-f", "--force", "--force-with-lease"} or x.startswith("--force-with-lease=") or x.startswith("+") for x in tail) or "--delete" in tail or any(x.startswith(":") for x in tail)):
            kind, git_op = "git", "push-force" if not ("--delete" in tail or any(x.startswith(":") for x in tail)) else "branch-delete"
            effects = [f"rewrites {branch} on {origin or 'its remote'}; commits others pushed can be lost"] if git_op == "push-force" else [f"deletes branch {branch} on {origin or 'its remote'}"]
            label = f"branch {branch} on {origin or 'remote'}"
        elif sub == "reset" and "--hard" in tail:
            kind, git_op, label = "git", "reset-hard", "working tree in this repository"
            effects, paths = ["discards uncommitted changes in the working tree"], (repo,)
        elif sub == "branch" and "-D" in tail:
            branch = next((x for x in tail if not x.startswith("-") and x != "-D"), "selected branch")
            kind, git_op, label = "git", "branch-delete", f"branch {branch}"
            effects = [f"deletes branch {branch}"]
        elif sub == "checkout" and ("--" in tail or "." in tail):
            paths = tuple(_resolve(x, Path(repo)) for x in tail[tail.index("--") + 1:]) if "--" in tail else (repo,)
            kind, git_op, label = "git", "checkout-paths", "working tree in this repository"
            effects = ["discards uncommitted changes to " + ", ".join(_display_path(p, Path(repo)) for p in paths)]
        elif sub == "restore" and "--staged" not in tail:
            paths = tuple(_resolve(x, Path(repo)) for x in tail if not x.startswith("-") and x not in {"--worktree"}) or (repo,)
            kind, git_op, label = "git", "restore", "working tree in this repository"
            effects = ["discards uncommitted changes to " + ", ".join(_display_path(p, Path(repo)) for p in paths)]
        elif sub == "stash" and any(x in tail for x in {"drop", "clear"}):
            op = "clear" if "clear" in tail else "drop"
            kind, git_op, label = "git", "stash-drop", "saved changes in this repository"
            effects = ["deletes saved changes from the Git stash"]
        elif sub == "clean" and any(x.startswith("-") and "f" in x for x in tail):
            kind, git_op, label = "git", "clean", "untracked files in this repository"
            effects = ["deletes untracked files from the working tree"]
        elif sub == "filter-branch":
            kind, git_op, label, effects = "git", "filter-branch", "history in this repository", ["rewrites Git history"]
        elif sub == "reflog" and "expire" in tail:
            kind, git_op, label, effects = "git", "reflog-expire", "Git reflogs in this repository", ["expires Git reflog entries"]
        elif sub == "gc" and any(x.startswith("--prune=now") for x in tail):
            kind, git_op, label, effects = "git", "gc-prune", "unreachable Git objects", ["permanently removes unreachable Git objects"]

    else:
        kind, effects, label, undoable = _classify_provider(program, args)
        if kind:
            git_op = program
            if kind == "cloud" and program != "aws":
                resource = _resource_hint(args)
                label = f"{program} resource {resource}"
                effects = [f"deletes or destroys {label}"]

    if kind is None:
        return None
    if kind in {"cloud", "infra"}:
        undoable = False
        effects.append("This can't be undone.")
    if not label:
        label = f"resources on {program}"
    target_kind = "path" if kind == "files" else kind
    target = Target(target_kind, str(paths[0]) if paths else repo, label)
    return ShellPart("destructive", target, tuple(effects), action=ActionInfo(kind, paths, repo, git_op, git_args, undoable, no_backup))


def _classify_provider(program: str, args: list[str]):
    words = [x.lower() for x in args]
    joined = " ".join(words)
    kind = "infra" if program in {"terraform", "tofu", "pulumi", "kubectl", "helm", "docker"} else "cloud"
    destructive = False
    label = ""
    if program in {"terraform", "tofu"}:
        destructive = "destroy" in words or ("apply" in words and "-destroy" in words)
        label = f"resources managed by {program}"
    elif program == "pulumi":
        destructive, label = "destroy" in words, "resources managed by Pulumi"
    elif program == "kubectl":
        destructive, label = "delete" in words, "Kubernetes resources"
    elif program == "helm":
        destructive, label = any(x in words for x in {"uninstall", "delete"}), "Helm release"
    elif program == "docker":
        words = [x.lower() for x in _after_global_options(args, _DOCKER_VALUED)]
        destructive = (len(words) > 1 and words[0] == "system" and "prune" in words) or (len(words) > 1 and words[0] == "volume" and any(x in words for x in {"rm", "prune"}))
        label = "Docker data"
    elif program == "aws":
        destructive = (len(words) >= 2 and words[0:2] == ["s3", "rb"]) or (len(words) >= 2 and words[:2] == ["s3", "rm"] and any(x in {"-r", "--recursive"} for x in words)) or any(re.fullmatch(r"(?:delete|terminate|deregister|remove)-[a-z0-9-]+", x) for x in words)
        label = f"AWS {next((x for x in words if x.startswith(('s3://', 'i-', 'vol-'))), 'resources')}"
    elif program in {"gcloud", "gsutil", "az", "vercel", "netlify", "fly", "flyctl", "heroku", "supabase", "neonctl", "firebase", "railway"}:
        if program == "gsutil":
            destructive = "rm" in words and any(x in {"-r", "-R", "-m"} for x in words)
        elif program == "vercel":
            destructive = any(x in words for x in {"remove", "rm"})
        elif program == "netlify":
            destructive = "sites:delete" in words
        elif program in {"fly", "flyctl"}:
            destructive = "destroy" in words
        elif program == "heroku":
            destructive = "apps:destroy" in words
        elif program in {"supabase", "neonctl"}:
            destructive = "delete" in words
        elif program == "firebase":
            destructive = any("delete" in x or "remove" in x for x in words)
        elif program == "railway":
            destructive = "down" in words
        else:
            destructive = "delete" in words
        label = f"{program} resource"
    if not destructive:
        return None, [], "", True
    return kind, [f"deletes or destroys {label}"], label, False


def _operands(args: list[str], valued: set[str]) -> list[str]:
    out, skip = [], False
    for item in args:
        if skip:
            skip = False
            continue
        if item in valued:
            skip = item in {"-s", "--size"}
        elif item.startswith("-"):
            continue
        else:
            out.append(item)
    return out


def _option_values(args: list[str], *flags: str) -> list[str]:
    values = []
    for i, item in enumerate(args):
        if item in flags and i + 1 < len(args):
            values.append(args[i + 1])
        elif any(item.startswith(f + "=") for f in flags):
            values.append(item.split("=", 1)[1])
    return values


def _resolve(path: str, cwd: Path) -> str:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = cwd / p
    try:
        return str(p.resolve(strict=False))
    except OSError:
        return str(p.absolute())


def _quiet_path(path: str, cwd: Path, cfg: Config) -> bool:
    p = Path(path)
    if p == Path("/") or p == Path.home():
        return False
    if any(part in _SCRATCH for part in p.parts):
        return True
    if str(p).startswith(("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/")):
        return True
    configured_tmp = os.environ.get("TMPDIR")
    if configured_tmp:
        tmp = Path(configured_tmp).expanduser()
        try:
            tmp = tmp.resolve(strict=False)
            p.relative_to(tmp)
            return True
        except (OSError, ValueError):
            pass
    key = "path:" + str(p).lower()
    return any(pattern.lower().startswith("path:") and fnmatch.fnmatchcase(key, pattern.lower()) for pattern in cfg.development)


def _inside(path: str, cwd: Path) -> bool:
    try:
        Path(path).relative_to(cwd)
        return True
    except ValueError:
        return False


def _display_path(path: str, cwd: Path) -> str:
    try:
        return str(Path(path).relative_to(cwd)) or "."
    except ValueError:
        return path


def _is_directory(path: str, cwd: Path) -> bool:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = cwd / candidate
    return candidate.is_dir()


def _has_glob(path: str) -> bool:
    return any(c in path for c in "*?[]")


def _has_find_exec_rm(args: list[str]) -> bool:
    return "-exec" in args and "rm" in args[args.index("-exec") + 1:]


def _remote(args: list[str]) -> str | None:
    for word in args:
        if word in {"origin", "upstream"}:
            return word
    return None


def _resource_hint(args: list[str]) -> str:
    candidates = [arg for arg in args if not arg.startswith("-")]
    return candidates[-1] if candidates else "selected resource"
