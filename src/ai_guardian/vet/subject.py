"""What the user wants checked: a package name, a command, a config, a URL or a folder.

parse_subjects() accepts what people paste: `npx -y @scope/server`, `uvx mcp-x`,
`docker run -i image`, a package name, an MCP config (one server or a whole
mcpServers block), an https URL of a remote server, a GitHub repository, or a
local folder holding a skill, a plugin or a server.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

PLACEHOLDER = "ai-guardian-placeholder"


@dataclass
class Subject:
    kind: str  # npm | pypi | package (either) | docker | remote | github | local | skill | plugin | unknown
    name: str  # package, image, URL or path
    version: str | None = None
    args: list[str] = field(default_factory=list)  # arguments the server is started with
    env_keys: list[str] = field(default_factory=list)  # names only: values are never kept
    label: str = ""  # the server's name in a config, if it had one
    command: list[str] = field(default_factory=list)  # for local commands
    tarball: str | None = None  # a local npm package file (.tgz) instead of the registry
    note: str = ""  # something the person should know about how it was resolved

    def display(self) -> str:
        base = f"{self.name}@{self.version}" if self.version else self.name
        return f"{self.label} ({base})" if self.label and self.label != self.name else base


_NPM_NAME = re.compile(r"^(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*(?:@[\w.^~<>=*-]+)?$", re.I)
_PYPI_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[\w,.-]+\])?(?:==[\w.+-]+)?$")


def _split_npm(spec: str) -> tuple[str, str | None]:
    if spec.startswith("@"):
        scope, _, rest = spec.partition("/")
        name, at, version = rest.partition("@")
        return f"{scope}/{name}", version or None
    name, at, version = spec.partition("@")
    return name, version or None


def _split_pypi(spec: str) -> tuple[str, str | None]:
    name, _, version = spec.partition("==")
    name = re.sub(r"\[.*\]$", "", name)
    return name, version or None


def from_command(words: list[str], label: str = "", env_keys: list[str] | None = None) -> Subject:
    env_keys = list(env_keys or [])
    if not words:
        return Subject("unknown", "", label=label)
    program = Path(words[0]).name
    rest = words[1:]
    if program in ("npx", "bunx", "pnpx") or (program in ("pnpm", "yarn") and rest[:1] == ["dlx"]):
        rest = rest[1:] if program in ("pnpm", "yarn") else rest
        options_with_value = {"-p", "--package", "--registry", "--cache"}
        index = 0
        package = None
        while index < len(rest):
            word = rest[index]
            if word in ("-p", "--package") and index + 1 < len(rest):
                package = rest[index + 1]
                index += 2
                continue
            if word in options_with_value:
                index += 2
                continue
            if word.startswith("-"):
                index += 1
                continue
            break
        if index < len(rest):
            spec = package or rest[index]
            name, version = _split_npm(spec)
            return Subject("npm", name, version, rest[index + 1 :], env_keys, label)
    if program in ("uvx", "pipx") or (program == "uv" and rest[:2] == ["tool", "run"]):
        rest = rest[2:] if program == "uv" else (rest[1:] if program == "pipx" and rest[:1] == ["run"] else rest)
        index, package = 0, None
        while index < len(rest):
            word = rest[index]
            if word == "--from" and index + 1 < len(rest):
                package = rest[index + 1]
                index += 2
                continue
            if word in ("--python", "--with", "--index-url", "--index", "-p"):
                index += 2
                continue
            if word.startswith("-"):
                index += 1
                continue
            break
        if index < len(rest):
            spec = package or rest[index]
            name, version = _split_pypi(spec)
            args = rest[index + 1 :]
            subject = Subject("pypi", name, version, args, env_keys, label)
            if package:
                subject.command = [rest[index]]
            return subject
    if program == "docker" and rest[:1] == ["run"]:
        rest = rest[1:]
        with_value = {"-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p", "--publish",
                      "--env-file", "-w", "--workdir", "--user", "-u", "--entrypoint", "--mount", "--platform", "-l", "--label"}
        index = 0
        while index < len(rest):
            word = rest[index]
            if word in ("-e", "--env") and index + 1 < len(rest):
                env_keys.append(rest[index + 1].split("=", 1)[0])
            if word in with_value:
                index += 2
                continue
            if word.startswith("-"):
                index += 1
                continue
            break
        if index < len(rest):
            return Subject("docker", rest[index], None, rest[index + 1 :], env_keys, label)
    if program in ("node", "python", "python3", "deno", "bun") and rest:
        return Subject("local", rest[0], None, rest[1:], env_keys, label, command=words)
    return Subject("unknown", " ".join(words)[:200], None, [], env_keys, label, command=words)


def _from_server(label: str, entry: dict) -> Subject:
    env_keys = sorted(str(k) for k in (entry.get("env") or {}) if isinstance(entry.get("env"), dict))
    url = entry.get("url") or entry.get("serverUrl")
    if isinstance(url, str) and url:
        return Subject("remote", url, label=label, env_keys=env_keys)
    command = entry.get("command")
    args = entry.get("args") if isinstance(entry.get("args"), list) else []
    if isinstance(command, str):
        words = shlex.split(command) if " " in command and not args else [command]
        return from_command(words + [str(a) for a in args], label, env_keys)
    return Subject("unknown", label, label=label)


def parse_subjects(text: str) -> list[Subject]:
    """Everything named in what the user pasted. Raises ValueError when nothing is recognised."""
    text = text.strip()
    if not text:
        raise ValueError("Paste a package name, a command, an MCP config or a link.")
    if text[0] in "{[":
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"That looks like JSON but it doesn't parse: {exc}") from None
        subjects = []
        if isinstance(data, dict):
            servers = None
            for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
                if isinstance(data.get(key), dict):
                    servers = data[key]
                    break
            if servers is None and ("command" in data or "url" in data):
                servers = {"server": data}
            if servers is None and all(isinstance(v, dict) for v in data.values()) and data:
                servers = data
            for label, entry in (servers or {}).items():
                if isinstance(entry, dict):
                    subjects.append(_from_server(str(label), entry))
        if not subjects:
            raise ValueError("No MCP servers found in that JSON.")
        return subjects
    path = Path(text).expanduser()
    if len(text) < 1024 and "\n" not in text and path.exists():
        resolved = path.resolve()
        if resolved.is_dir():
            if (resolved / ".claude-plugin" / "plugin.json").is_file():
                return [Subject("plugin", str(resolved))]
            if (resolved / "SKILL.md").is_file() or _holds_skills(resolved):
                return [Subject("skill", str(resolved))]
        if resolved.is_file() and resolved.name.endswith((".tgz", ".tar.gz")):
            name, version = _tarball_name(resolved)
            return [Subject("npm", name, version, tarball=str(resolved))]
        return [Subject("local", str(resolved))]
    if re.match(r"^https?://(?:www\.)?github\.com/[\w.-]+/[\w.-]+/?(?:\.git)?$", text):
        return [Subject("github", text.rstrip("/").removesuffix(".git"))]
    if re.match(r"^https?://", text):
        return [Subject("remote", text)]
    if text.startswith(("npm:", "pypi:", "pip:", "docker:")):
        kind, _, rest = text.partition(":")
        if kind == "npm":
            name, version = _split_npm(rest)
            return [Subject("npm", name, version)]
        if kind in ("pypi", "pip"):
            name, version = _split_pypi(rest)
            return [Subject("pypi", name, version)]
        return [Subject("docker", rest)]
    try:
        words = shlex.split(text)
    except ValueError:
        words = text.split()
    if words and words[0] in ("pip", "pip3") and len(words) > 2 and words[1] == "install":
        name, version = _split_pypi(words[-1])
        return [Subject("pypi", name, version)]
    if words and words[0] == "npm" and len(words) > 2 and words[1] in ("install", "i", "add"):
        name, version = _split_npm(words[-1])
        return [Subject("npm", name, version)]
    if words and words[0] == "claude" and words[1:3] == ["mcp", "add"]:
        if "--" in words:
            return [from_command(words[words.index("--") + 1 :], label=words[3] if len(words) > 3 else "")]
        rest = [w for w in words[3:] if not w.startswith("-")]
        if len(rest) >= 2 and re.match(r"^https?://", rest[1]):
            return [Subject("remote", rest[1], label=rest[0])]
    if len(words) > 1:
        subject = from_command(words)
        if subject.kind != "unknown":
            return [subject]
    if len(words) == 1:
        word = words[0]
        if word.startswith("@"):
            name, version = _split_npm(word)
            return [Subject("npm", name, version)]
        if _PYPI_NAME.match(word) or _NPM_NAME.match(word):
            # Could be npm or PyPI: the registry check looks in both.
            name, version = (_split_pypi(word) if "==" in word else _split_npm(word))
            return [Subject("package", name, version)]
        if re.match(r"^[\w.-]+(?:/[\w.-]+)+(?::[\w.-]+)?$", word):
            return [Subject("docker", word)]
    raise ValueError("I couldn't tell what that is. Try a package name (npm:name or pypi:name), "
                     "a command like `npx -y name`, an MCP config, or a link.")


def _tarball_name(path: Path) -> tuple[str, str | None]:
    """The package name inside a local npm package file (read, never unpacked to disk)."""
    import tarfile

    try:
        with tarfile.open(path) as archive:
            member = next((m for m in archive.getmembers() if m.name.endswith("/package.json") and m.name.count("/") == 1 and m.isfile()), None)
            data = json.loads(archive.extractfile(member).read(1_000_000)) if member else {}
    except (OSError, tarfile.TarError, ValueError, AttributeError):
        raise ValueError("That file isn't an npm package (.tgz with a package.json).") from None
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        raise ValueError("That package file has no name in its package.json.")
    return data["name"], data.get("version")


def _holds_skills(root: Path) -> bool:
    """A folder of skills, like skills/pdf/SKILL.md: one or two levels down, no symlinks."""
    for pattern in ("*/SKILL.md", "*/*/SKILL.md"):
        if any(p.is_file() and not p.is_symlink() for p in root.glob(pattern)):
            return True
    return False
