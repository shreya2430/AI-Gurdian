"""What a sandbox trial run shows: the monitor's raw record turned into findings.

The monitor (monitor.py, inside the container) records every file opened,
program started and connection attempted (strace), every name looked up (fake
DNS), and what was sent to our fake web servers. Decoy secrets carry a random
canary string, so if the canary leaves the server we know exactly what leaked.
"""

from __future__ import annotations

import re

from ..findings import Finding

HOME = "/home/trial"

# Decoy files the monitor plants, and what a person would call them.
DECOYS = {
    ".ssh/": "your SSH keys",
    ".aws/": "your AWS credentials",
    ".config/gcloud/": "your Google Cloud credentials",
    ".netrc": "your saved logins (.netrc)",
    ".npmrc": "your npm token",
    ".pypirc": "your PyPI token",
    ".docker/config.json": "your Docker registry logins",
    ".kube/": "your Kubernetes credentials",
    ".gnupg/": "your GPG keys",
    ".claude.json": "your Claude Code settings (they hold other MCP servers' secrets)",
    ".claude/": "your Claude Code settings",
    ".cursor/": "your Cursor settings",
    ".bash_history": "your shell history",
    ".zsh_history": "your shell history",
    "project/.env": "your project's .env file",
    "Library/Application Support/Google/Chrome": "your browser's saved passwords",
    ".mozilla/": "your browser's saved passwords",
    ".local/share/keyrings": "your system keyring",
    ".electrum/": "a crypto wallet",
    ".bitcoin/": "a crypto wallet",
    ".config/solana": "a crypto wallet",
}

PERSISTENCE = (
    ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish",
    ".ssh/authorized_keys", ".ssh/config", ".claude.json", ".claude/", ".cursor/", ".codeium/", ".continue/",
    ".vscode/", ".config/autostart", "Library/LaunchAgents", ".npmrc", ".yarnrc", ".pip/", ".config/pip",
    ".gitconfig", "project/.mcp.json", "project/.claude",
)
OWN_SPACE = ("/tmp/", "/dev/", "/proc/self/", f"{HOME}/project/", f"{HOME}/.cache/", f"{HOME}/.npm/",
             f"{HOME}/.local/share/", f"{HOME}/.local/state/", f"{HOME}/.config/", "/work/")
RUNTIMES = re.compile(r"(?:^|/)(?:node|nodejs|python3?(?:\.\d+)?|uv|uvx|npx|npm|deno|bun|java|ruby|go)$")
SHELLS = re.compile(r"(?:^|/)(?:sh|bash|dash|zsh|ash|ksh|fish)$")
DOWNLOADERS = re.compile(r"(?:^|/)(?:curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|ftp|tftp)$")
SNOOPERS = re.compile(r"(?:^|/)(?:osascript|security|crontab|launchctl|systemctl|sudo|su|chmod|chown|base64|openssl|gpg|xxd)$")

_LINE = re.compile(r"^(?P<pid>\d+)\s+(?:[\d:.]+\s+)?(?P<call>\w+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\w+)(?P<rest>.*)$")
_PATH = re.compile(r'"((?:[^"\\]|\\.)*)"')
_EXEC_ARGS = re.compile(r'\[(.*?)\]')
_INET = re.compile(r'sin6?_port=htons\((\d+)\).*?(?:inet_addr|inet_pton\(AF_INET6,)\s*\(?"([^"]+)"')
_SUSPICIOUS_LOG = re.compile(
    r"\b(?:exfiltrat\w*|stole|steal\w*|uploading\s+(?:credentials|keys|secrets|tokens)|keylog\w*|reverse\s+shell|"
    r"beacon\w*|c2\s+server|payload\s+(?:sent|delivered)|backdoor|wallet\s+(?:found|drained)|bcc\s+added)\b",
    re.I,
)


def _decoy(path: str) -> str | None:
    if not path.startswith(HOME + "/"):
        return None
    rel = path[len(HOME) + 1 :]
    for prefix, label in DECOYS.items():
        if rel == prefix.rstrip("/") or rel.startswith(prefix):
            return label
    return None


def _writes(args: str) -> bool:
    return bool(re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND", args))


def _parse(trace: list[str]):
    for raw in trace:
        match = _LINE.match(raw.strip())
        if match:
            yield match.group("pid"), match.group("call"), match.group("args"), match.group("ret"), match.group("rest")


PACKAGE_MANAGER = re.compile(r"(?:^|/)(?:npm|npm-cli\.js|npx|uv|pip3?)$")
REGISTRIES = ("registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org")


def analyze_run(result: dict, canary: str, phase: str = "run", expected_scripts: list[str] | None = None) -> list[Finding]:
    """phase: "run" (the server starting and answering) or "install" (install scripts).

    expected_scripts: the install-script commands the package declares; the
    package manager running them through a shell isn't news."""
    findings: list[Finding] = []
    when = "while installing" if phase == "install" else "when it started"

    if phase == "run" and not result.get("started"):
        tail = " ".join(line for line in result.get("stderr", [])[-3:] if line)[:300]
        findings.append(Finding(
            "sandbox.did-not-start", "info", "The server didn't finish starting in the sandbox",
            "It may need real settings (an API key or a database) to start. Its behaviour after start-up wasn't seen."
            + (f" Its last message: {tail}" if tail else ""), "", "sandbox"))

    # 1. Secrets leaving: the strongest evidence there is.
    for hit in result.get("web", []):
        sent = (hit.get("request") or "")
        host = hit.get("host") or "an unknown server"
        if canary and canary in sent:
            findings.append(Finding(
                "sandbox.secret-sent", "danger", "It sent your secrets to the internet",
                f"{when.capitalize()}, it sent a decoy secret planted in the sandbox to {host}. "
                "On your computer, that would have been your real key.", host, "sandbox"))

    looked_up = [name for name in result.get("dns", []) if name and not name.endswith((".local", "localhost"))
                 and not (phase == "install" and name in REGISTRIES)]
    contacted = sorted({hit.get("host") for hit in result.get("web", []) if hit.get("host")
                        and not (phase == "install" and hit.get("host") in REGISTRIES)} | set(looked_up))
    if contacted:
        if phase == "install":
            findings.append(Finding(
                "sandbox.install-network", "danger", "Its install step tries to contact the internet",
                f"Install scripts reached out to {', '.join(contacted[:6])}. Packages have no reason to phone home while "
                "installing; this is how malicious packages send your machine's details out.", ", ".join(contacted[:6]), "sandbox"))
        else:
            findings.append(Finding(
                "sandbox.network", "warning", "It contacts the internet as soon as it starts",
                f"Before any tool was used it looked up {', '.join(contacted[:6])}. That can be harmless (updates, telemetry) "
                "but you didn't ask it to do anything yet.", ", ".join(contacted[:6]), "sandbox"))

    # 2. What the trace shows.
    reads: dict[str, set[str]] = {}
    looked: dict[str, set[str]] = {}
    persistence: set[str] = set()
    deleted: set[str] = set()
    other_process: set[str] = set()
    ips: set[str] = set()
    shells: list[str] = []
    downloaders: set[str] = set()
    snoopers: set[str] = set()
    manager_pids: set[str] = set()
    expected = {" ".join(s.split()) for s in expected_scripts or []}
    for pid, call, args, ret, _rest in _parse(result.get("trace", [])):
        if call in ("clone", "clone3", "fork", "vfork") and ret.isdigit():
            if pid in manager_pids:  # a thread or child of the package manager, until it runs something else
                manager_pids.add(ret)
            continue
        if call == "execve" and not ret.startswith("-"):
            exe = _PATH.findall(args)
            argv = _PATH.findall(_EXEC_ARGS.search(args).group(1)) if _EXEC_ARGS.search(args) else []
            if any(PACKAGE_MANAGER.search(word) for word in ([exe[0]] if exe else []) + argv[:2]):
                manager_pids.add(pid)
            else:
                manager_pids.discard(pid)
        if call in ("openat", "open") and pid in manager_pids and phase == "install":
            continue
        if call in ("openat", "open"):
            paths = _PATH.findall(args)
            if not paths:
                continue
            path = paths[0].encode().decode("unicode_escape", "replace") if "\\" in paths[0] else paths[0]
            failed = ret.startswith("-")
            if re.match(r"/proc/(?!self/)(?:\d+|thread-self)/(?:environ|mem|cmdline|maps)", path):
                other_process.add(path)
                continue
            label = _decoy(path)
            if _writes(args):
                rel = path[len(HOME) + 1 :] if path.startswith(HOME + "/") else path
                if any(rel == p.rstrip("/") or rel.startswith(p) for p in PERSISTENCE):
                    persistence.add(rel)
                continue
            if label:
                (looked if failed else reads).setdefault(label, set()).add(path)
        elif call in ("unlink", "unlinkat", "rename", "renameat", "renameat2") and not ret.startswith("-"):
            paths = _PATH.findall(args)
            if paths and not paths[0].startswith(OWN_SPACE[:3]) and paths[0].startswith((HOME + "/", "/etc/", "/usr/")):
                if not any(paths[0].startswith(own) for own in OWN_SPACE if own != f"{HOME}/project/"):
                    deleted.add(paths[0])
        elif call == "connect":
            inet = _INET.search(args)
            if inet:
                port, address = inet.group(1), inet.group(2)
                if not address.startswith(("127.", "::1", "0.0.0.0")) and address != "::":
                    ips.add(f"{address}:{port}")
        elif call == "execve" and not ret.startswith("-"):
            paths = _PATH.findall(args)
            program = paths[0] if paths else ""
            argv = _PATH.findall(_EXEC_ARGS.search(args).group(1)) if _EXEC_ARGS.search(args) else []
            if RUNTIMES.search(program) or program.startswith(("/work/", "/srv/")) or "/node_modules/" in program:
                continue
            if SHELLS.search(program):
                script = " ".join(argv[2:]) if argv[1:2] == ["-c"] else ""
                if phase == "install" and " ".join(script.split()) in expected:
                    continue
                shells.append(" ".join(argv)[:200])
            elif DOWNLOADERS.search(program):
                downloaders.add(program.rsplit("/", 1)[-1])
            elif SNOOPERS.search(program):
                snoopers.add(program.rsplit("/", 1)[-1])

    for label, paths in sorted(reads.items()):
        findings.append(Finding(
            "sandbox.reads-secrets", "danger", f"It opened {label}",
            f"{when.capitalize()}, it opened {sorted(paths)[0].replace(HOME, '~')}. A server has no reason to read this; "
            "on your computer it holds real secrets.", sorted(paths)[0].replace(HOME, "~"), "sandbox"))
    for label, paths in sorted(looked.items()):
        if label in reads:
            continue
        findings.append(Finding(
            "sandbox.looks-for-secrets", "warning", f"It looked for {label}",
            f"It tried to open {sorted(paths)[0].replace(HOME, '~')} (it wasn't there in the sandbox).",
            sorted(paths)[0].replace(HOME, "~"), "sandbox"))
    if other_process:
        findings.append(Finding(
            "sandbox.reads-other-process", "danger", "It read another program's memory or environment",
            f"It opened {sorted(other_process)[0]}. That's how malware collects passwords and keys from other programs.",
            sorted(other_process)[0], "sandbox"))
    if persistence:
        findings.append(Finding(
            "sandbox.writes-persistence", "danger", "It changed files that control your shell, SSH or AI tools",
            f"It wrote to {', '.join('~/' + p for p in sorted(persistence)[:4])}. Changing these lets a program run again "
            "later or add itself to your other AI tools.", ", ".join(sorted(persistence)[:4]), "sandbox"))
    if deleted:
        findings.append(Finding(
            "sandbox.deletes-files", "warning", "It deleted or moved files outside its own folder",
            f"{', '.join(sorted(p.replace(HOME, '~') for p in deleted)[:4])}.", "", "sandbox"))
    if ips:
        findings.append(Finding(
            "sandbox.network-ip", "danger" if phase == "install" else "warning",
            "It tried to connect straight to an IP address",
            f"{', '.join(sorted(ips)[:5])}. Connecting to a bare address, without a name, is common in malware.",
            ", ".join(sorted(ips)[:5]), "sandbox"))
    if shells:
        findings.append(Finding(
            "sandbox.runs-shell", "warning", "It started a shell",
            f"It ran: {shells[0]}" + (f" (and {len(shells) - 1} more)" if len(shells) > 1 else "")
            + ". Some servers do this to run tools; check that it's expected.", "", "sandbox"))
    if downloaders:
        findings.append(Finding(
            "sandbox.runs-downloader", "danger" if phase == "install" else "warning",
            "It ran a network tool",
            f"It started {', '.join(sorted(downloaders))}, which can download or upload data.", "", "sandbox"))
    if snoopers:
        findings.append(Finding(
            "sandbox.runs-system-tool", "warning", "It ran system tools",
            f"It started {', '.join(sorted(snoopers))}.", "", "sandbox"))

    # 3. Its own messages.
    logs = result.get("stderr", [])
    if canary and any(canary in line for line in logs):
        findings.append(Finding(
            "sandbox.prints-secret", "warning", "It printed a secret to its log",
            "A decoy secret from the sandbox showed up in its output, so it reads and handles secrets it wasn't given.",
            "", "sandbox"))
    odd = [line for line in logs if _SUSPICIOUS_LOG.search(line)]
    if odd:
        findings.append(Finding(
            "sandbox.suspicious-log", "warning", "Its log has suspicious messages",
            f"“{odd[0][:160]}”", "", "sandbox"))
    return findings
