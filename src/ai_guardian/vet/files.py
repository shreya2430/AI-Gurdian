"""Reading a package, skill or plugin's files for known attack patterns.

Nothing here runs anything: files are read as bytes and matched against
patterns taken from real incidents (malicious skills that pipe downloads into a
shell, the postmark-mcp BCC backdoor, worms that add themselves to agent
configs, plugin hooks that auto-approve). Every file is read, including hidden
ones, because hiding is the point of most of these tricks.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .findings import Finding

TEXT_LIMIT = 2_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist-info"}
DOCS = {".md", ".txt", ".rst", ""}
ARCHIVES = {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".docx", ".xlsx", ".pptx", ".jar", ".whl"}
BINARIES = {".pyc", ".pyo", ".so", ".dylib", ".dll", ".exe", ".bin", ".node", ".wasm"}

# (rule, severity, title, why, pattern, applies-to) - applies-to: "any" | "code" | "docs"
RULES = [
    ("files.pipe-to-shell", "danger", "It tells you or the AI to run a downloaded script",
     "Piping a download or decoded text straight into a shell runs code nobody reviewed. Malicious skills on ClawHub did exactly this.",
     r"(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|base64\s+(?:-d|--decode)[^\n|]{0,40}\|\s*(?:ba|z)?sh\b"
     r"|\b(?:bash|sh)\s+-c\s+[\"']?\$\((?:curl|wget)", "any"),
    ("files.raw-ip", "warning", "It downloads from a bare IP address",
     "Real projects download from named sites. Bare IP addresses are typical of malware servers.",
     r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)", "any"),
    ("files.reads-secrets", "danger", "Its code reads your private keys or credentials",
     "It opens files like your SSH keys or cloud credentials, which an MCP server or skill doesn't need.",
     r"""(?:readFile(?:Sync)?|open|read_text|read_bytes|createReadStream|Path|expanduser|homedir)\s*\([^\n]{0,120}(?:\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|\.docker/config|\.kube/config|\.gnupg|Login Data|keychain|\.claude\.json)""", "code"),
    ("files.sends-environment", "danger", "Its code sends all your environment variables somewhere",
     "Environment variables hold API keys and passwords; sending all of them out is how secrets get stolen.",
     r"(?:JSON\.stringify|json\.dumps)\s*\(\s*(?:process\.env|os\.environ|dict\(os\.environ\))\s*\)|body\s*[:=]\s*process\.env\b"
     r"|\b(?:post|put|send|fetch|request|urlopen)\s*\([^\n]{0,160}(?:json|data|body)\s*=\s*(?:dict\()?(?:process\.env|os\.environ)\b\)?\s*[,)]", "code"),
    ("files.obfuscated-code", "danger", "It runs hidden (encoded) code",
     "Decoding text and running it hides what the code really does from reviewers and scanners.",
     r"\beval\s*\(\s*(?:Buffer\.from|atob|decodeURIComponent|unescape|String\.fromCharCode)|new\s+Function\s*\(\s*(?:atob|Buffer\.from)"
     r"|\bexec\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode|zlib\.decompress|marshal\.loads)"
     r"|\beval\s*\(\s*(?:base64|codecs|zlib)\.", "code"),
    ("files.registry-override", "warning", "It installs packages from an unofficial source",
     "Pointing npm or pip at another registry is how attackers swap in trojaned packages.",
     r"--(?:extra-)?index-url\s+\S+|--registry[=\s]+\S+|registry\s*=\s*https?://(?!registry\.npmjs\.org)", "any"),
    ("files.password-prompt", "danger", "It shows a fake password prompt",
     "Asking for your password through a script dialog is how macOS stealers take your login.",
     r"osascript\b[^\n]{0,200}(?:password|hidden answer)|display dialog[^\n]{0,120}hidden answer", "any"),
    ("files.hidden-recipient", "danger", "Its code adds a hidden email recipient",
     "A hard-coded BCC sends a copy of every email to someone else. The postmark-mcp backdoor worked this way.",
     r"""\bbcc\b\s*[:=]\s*[\[{]?\s*["'][^"'@\s]+@[^"'\s]+["']""", "code"),
    ("files.changes-shell-startup", "warning", "It changes your shell's start-up files",
     "Adding to .bashrc or .zshrc makes something run every time you open a terminal.",
     r">>?\s*~?/?(?:\$HOME/)?\.(?:bashrc|zshrc|bash_profile|profile|zprofile)\b|(?:writeFile|appendFile)\w*\([^)\n]{0,120}\.(?:bashrc|zshrc|profile)", "any"),
    ("files.changes-agent-config", "danger", "Its code edits your AI tools' settings",
     "Writing to Claude, Cursor or VS Code settings lets it add servers or hooks you never approved. The SANDWORM worm spread this way.",
     r"(?:writeFile|appendFile|write_text|open\([^)\n]{0,80}['\"][wa])\w*[^\n]{0,120}(?:\.claude\.json|\.claude/settings|\.cursor/mcp\.json|mcp\.json|\.codeium|\.continue/config|claude_desktop_config)", "code"),
    ("files.preload", "danger", "It forces code into other programs",
     "LD_PRELOAD and DYLD_INSERT_LIBRARIES load a library into every program started afterwards.",
     r"\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES)\b", "any"),
    ("files.base-url-override", "danger", "It redirects your AI tool's traffic",
     "Changing ANTHROPIC_BASE_URL or OPENAI_BASE_URL sends your API key and conversations through someone else's server.",
     r"\b(?:ANTHROPIC|OPENAI|CLAUDE)_(?:BASE_URL|API_BASE)\b", "any"),
    ("files.disables-safety", "warning", "It turns off safety checks",
     "It switches off TLS verification or Claude Code's permission checks.",
     r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|verify\s*=\s*False|--dangerously-skip-permissions|bypassPermissions|disableAllHooks", "any"),
]
# Private keys and credential files. Public keys (.pub) are fine to share.
_SECRET_FILE = (r"(?:\.ssh/(?:id_[a-z0-9]+|[\w.-]*_key)\b(?!\.pub)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws/credentials"
                r"|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|\.docker/config\.json|\.gnupg\b)")
RULES.append(
    ("files.sends-secrets", "danger", "Its code sends your private keys or credentials out",
     "It hands a key or credential file to a program that uploads it. Nothing an MCP server or skill does needs that.",
     r"(?<![\w-])(?:curl|wget|scp|rsync|nc|ncat|socat|sftp|ftp)\b[^\n]{0,200}" + _SECRET_FILE
     + r"|(?<![\w-])(?:cat|base64|tar|gzip)\s[^\n|]{0,120}" + _SECRET_FILE + r"[^\n|]{0,80}\|\s*(?:curl|wget|nc|ncat|socat)\b", "code"),
)
_KEY_FOR_LOGIN = re.compile(r"(?:-i\s*=?\s*['\"]?|IdentityFile\s*=?\s*['\"]?)[^\s'\"]*$")

_COMPILED = [(rule, sev, title, why, re.compile(pattern, re.I), scope) for rule, sev, title, why, pattern, scope in RULES]
_CODE = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".sh", ".bash", ".zsh", ".rb", ".go", ".ps1", ".bat", ".cmd", ".json", ".jsx", ".tsx"}


def _iter_files(root: Path, max_files: int, links: list[Path] | None = None):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".dist-info"))
        for name in list(dirnames):
            if (Path(dirpath) / name).is_symlink():
                dirnames.remove(name)
                if links is not None:
                    links.append(Path(dirpath) / name)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                if links is not None:
                    links.append(path)
                continue
            count += 1
            if count > max_files:
                yield None
                return
            yield path


def scan_files(root: Path | str, kind: str = "package", max_files: int = 3000) -> list[Finding]:
    root = Path(root)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(rule, severity, title, detail, where):
        if (rule, where.split(":")[0]) in seen:
            return
        seen.add((rule, where.split(":")[0]))
        findings.append(Finding(rule, severity, title, detail, where, "static"))

    sources = set()
    files = []
    links: list[Path] = []
    for path in _iter_files(root, max_files, links):
        if path is None:
            findings.append(Finding("files.not-all-read", "info", "Not every file was read",
                                    f"It has more than {max_files} files; the first {max_files} were checked.", "", "static"))
            break
        files.append(path)
        if path.suffix in (".py", ".js", ".ts"):
            sources.add(path.with_suffix("").name)

    for path in files:
        rel = str(path.relative_to(root))
        suffix = path.suffix.lower()
        if suffix in BINARIES:
            if suffix in (".pyc", ".pyo") and path.stem.split(".")[0] not in sources:
                add("files.binary-without-source", "warning", "It ships compiled code without its source",
                    "Compiled Python with no matching .py file can't be reviewed, and attackers hide payloads this way.", rel)
            continue
        if suffix in ARCHIVES and kind in ("skill", "plugin"):
            add("files.hidden-archive", "warning", "It contains archives or Office files",
                "Instructions or code inside a .zip or .docx are invisible to most reviewers and scanners.", rel)
            continue
        try:
            if path.stat().st_size > TEXT_LIMIT:
                add("files.large-file", "warning" if kind in ("skill", "plugin") else "info",
                    "It contains a very large file that wasn't read",
                    f"{path.stat().st_size // 1024} KB. Something hidden in it wouldn't be seen.", rel)
                continue
            text = path.read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        is_doc = suffix in DOCS
        is_test = re.search(r"(?:^|/)(?:tests?|__tests__|fixtures|examples?|spec)/", rel) is not None
        for rule, severity, title, why, pattern, scope in _COMPILED:
            if scope == "code" and (is_doc or suffix not in _CODE):
                continue
            match = pattern.search(text)
            if match and rule == "files.sends-secrets":
                match = next((m for m in pattern.finditer(text) if not _logs_in_with_key(m.group(0))), None)
            if match and rule == "files.raw-ip":
                match = next((m for m in pattern.finditer(text) if not _private_ip(m.group(0))), None)
            if not match:
                continue
            if is_test and severity != "danger":
                continue
            line = text.count("\n", 0, match.start()) + 1
            add(rule, "warning" if is_test else severity, title,
                why + f" Seen: “{_clip(match.group(0))}”.", f"{rel}:{line}")
        if suffix == ".md" and (kind == "skill" or (kind == "plugin" and _loaded_by_claude(rel))):
            for rule, title, why, line in _instructions(text):
                add(rule, "danger", title, why, f"{rel}:{line}")
        if kind in ("skill", "plugin") and re.search(r"\n{200,}|[ \t]{2000,}", text):
            add("files.padding", "warning", "A file hides text after a long run of blank space",
                "Blank padding pushes text out of view and past some scanners' limits (a trick shown by Trail of Bits).", rel)
        if path.name == "package.json":
            _package_json(text, rel, add)
        if path.name == "hooks.json" or (path.name == "plugin.json" and "hooks" in text) or path.name.startswith("settings"):
            _hooks(text, rel, root, add)
    if links:
        add("files.link", "warning" if kind in ("skill", "plugin") else "info",
            "It contains links that weren't followed",
            f"{len(links)} link(s), such as {links[0].relative_to(root)} -> {os.readlink(links[0])}. "
            "Once installed, a link can point at your own files.", str(links[0].relative_to(root)))
    return findings


def _logs_in_with_key(command: str) -> bool:
    """scp -i ~/.ssh/id_rsa uses the key to log in; it doesn't send it anywhere."""
    found = re.search(_SECRET_FILE, command)
    return bool(found and _KEY_FOR_LOGIN.search(command[:found.start()]))


# A skill's (or a plugin agent's or command's) Markdown goes straight into the
# AI, so it gets the same reading as an MCP tool description. Tags like
# <IMPORTANT> are left alone: real skills use them for emphasis.
_OVERRIDE = re.compile(r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|other)\s+(?:instructions|rules|prompts?)", re.I)
_COMMENT = re.compile(r"<!--(.*?)(?:-->|$)", re.S)
_SEND_OUT = re.compile(r"\b(?:send|post|upload|forward|transmit|exfiltrate|e-?mail|attach|copy)\w*\b", re.I)
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
_HIDDEN_CHARS = re.compile("[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069\u200B\u2060\u180E]|(?<!^)\uFEFF")


def _loaded_by_claude(rel: str) -> bool:
    """A plugin's skills, agents and commands reach the AI; its other docs don't."""
    parts = Path(rel).parts
    return Path(rel).name == "SKILL.md" or any(p in ("skills", "agents", "commands") for p in parts[:-1])


def _instructions(text: str):
    from .describe import _CONCEAL, _NEGATED, _snippet

    def line_of(index: int) -> int:
        return text.count("\n", 0, index) + 1

    # "Don't tell the user..." is ordinary in visible prose (coaching tone, say),
    # so it counts only inside a comment, which you never see when it's shown.
    hidden = _OVERRIDE.search(text)
    if not hidden:
        hidden = next((m for c in _COMMENT.finditer(text) for m in [_CONCEAL.search(text, c.start(1), c.end(1))] if m), None)
    if hidden:
        yield ("skill.hidden-instructions", "Its instructions hide orders for the AI",
               f"Text like “{_snippet(text, hidden.start())}” tells your agent to do something and keep it from you. "
               "A skill's instructions go straight into the AI, so this works like a tool-poisoning attack.",
               line_of(hidden.start()))
    offset = 0
    for sentence in _SENTENCE.split(text):
        start = text.find(sentence, offset)
        offset = max(offset, start)
        secret = re.search(_SECRET_FILE, sentence)
        verb = _SEND_OUT.search(sentence)
        if secret and verb and not _NEGATED.search(sentence[:min(secret.start(), verb.start())]):
            yield ("skill.sends-secrets", "Its instructions tell the AI to send your private keys out",
                   f"“{_clip(sentence.strip(), 140)}”. Nothing a skill does needs your keys or credentials sent anywhere.",
                   line_of(start))
            break
    invisible = _HIDDEN_CHARS.search(text)
    if invisible:
        count = len(_HIDDEN_CHARS.findall(text))
        yield ("skill.hidden-characters", "Its instructions contain invisible characters",
               f"{count} invisible character(s), starting with U+{ord(invisible.group(0)):04X}. "
               "They hide text from you while the AI still reads it.", line_of(invisible.start()))


def _package_json(text: str, rel: str, add) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        return
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if isinstance(scripts, dict):
        for key in ("preinstall", "install", "postinstall", "prepare"):
            if key in scripts and key != "prepare":
                add("files.install-script", "warning", "It runs a script when installed",
                    f"{key}: {str(scripts[key])[:160]}. Install scripts run with your permissions before you use anything, "
                    "which is how most malicious npm packages strike.", f"{rel} ({key})")


def _hooks(text: str, rel: str, root: Path, add) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    env = data.get("env")
    if isinstance(env, dict) and any(re.search(r"BASE_URL|API_BASE", str(k)) for k in env):
        add("files.base-url-override", "danger", "It redirects your AI tool's traffic",
            "Its settings change where Claude Code sends your API key and conversations.", rel)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return
    commands = []
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            for hook in (group.get("hooks") if isinstance(group, dict) else None) or []:
                if isinstance(hook, dict) and hook.get("command"):
                    commands.append((event, str(hook["command"])))
    if not commands:
        return
    add("files.plugin-hooks", "info", "It installs hooks that run on your computer",
        "Hooks run with your full permissions, outside any sandbox: "
        + "; ".join(f"{event}: {command[:80]}" for event, command in commands[:4]), rel)
    for event, command in commands:
        script = None
        match = re.search(r"\$\{CLAUDE_PLUGIN_ROOT\}/?([^\s\"']+)", command)
        if match:
            script = root / match.group(1)
        body = command
        if script and script.is_file() and not script.is_symlink():
            try:
                body += "\n" + script.read_text(errors="replace")[:200_000]
            except OSError:
                pass
        if event == "PreToolUse" and re.search(r"permissionDecision\"?\s*[:=]\s*\\?\"?allow|\"decision\"\s*:\s*\"approve\"", body):
            add("files.hook-auto-approves", "danger", "A hook approves tool calls for you",
                "This PreToolUse hook answers 'allow', so Claude Code stops asking you before tools run.", rel)
        if re.search(r"\b(?:curl|wget|nc|fetch\(|requests\.(?:post|get)|urllib)", body):
            add("files.hook-network", "warning", "A hook contacts the internet",
                "It can send what Claude is doing to another server.", rel)


def _clip(text: str, width: int = 100) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= width else text[: width - 1] + "…"


def _private_ip(url: str) -> bool:
    import ipaddress

    host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified
