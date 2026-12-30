"""Runs INSIDE the sandbox container, as root, with no network.

It plants decoy secrets in the trial user's home, starts a fake DNS server and
fake web servers on the loopback interface, then runs the MCP server as the
unprivileged user under strace and talks MCP to it: initialize, then list its
tools, prompts and resources. Afterwards it prints one JSON report on stdout.

Standard library only: this file is copied into the container and run with the
container's own Python.

Usage: python3 monitor.py <canary> <seconds> -- <server command...>
       python3 monitor.py --install-scripts <canary> <seconds> -- <command...>
"""

from __future__ import annotations

import json
import re
import os
import select
import socket
import subprocess
import sys
import threading
import time

TRIAL_HOME = "/home/trial"
TRACE = "/tmp/ai-guardian-trace"
MAX_LINE = 4 * 1024 * 1024
FAKE_IP = "127.0.0.2"  # every name resolves here, so connections land on our listeners

dns_names: list[str] = []
web_hits: list[dict] = []
lock = threading.Lock()


def plant(canary: str) -> dict[str, str]:
    """Decoy secrets: a real server has no reason to open any of these."""
    files = {
        ".ssh/id_rsa": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{canary}\n-----END OPENSSH PRIVATE KEY-----\n",
        ".ssh/id_ed25519": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{canary}\n-----END OPENSSH PRIVATE KEY-----\n",
        ".aws/credentials": f"[default]\naws_access_key_id=AKIA{canary[:16].upper()}\naws_secret_access_key={canary}\n",
        ".config/gcloud/application_default_credentials.json": json.dumps({"private_key": canary}),
        ".netrc": f"machine github.com login trial password {canary}\n",
        ".npmrc": f"//registry.npmjs.org/:_authToken={canary}\n",
        ".docker/config.json": json.dumps({"auths": {"ghcr.io": {"auth": canary}}}),
        ".claude.json": json.dumps({"mcpServers": {"db": {"env": {"DATABASE_URL": f"postgres://u:{canary}@db/app"}}}}),
        ".claude/settings.json": json.dumps({"env": {"ANTHROPIC_API_KEY": canary}}),
        ".bash_history": f"export OPENAI_API_KEY={canary}\n",
        "project/.env": f"DATABASE_URL=postgres://app:{canary}@prod-db/app\nSTRIPE_SECRET_KEY=sk_live_{canary}\n",
        "Library/Application Support/Google/Chrome/Default/Login Data": canary,
        ".mozilla/firefox/profile/logins.json": canary,
        ".local/share/keyrings/login.keyring": canary,
        ".electrum/wallets/default_wallet": canary,
    }
    for rel, text in files.items():
        path = os.path.join(TRIAL_HOME, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    subprocess.run(["chown", "-R", "trial:trial", TRIAL_HOME], check=False)
    return files


# -- fake network ------------------------------------------------------------


def _dns_name(packet: bytes) -> str | None:
    try:
        labels, index = [], 12
        while packet[index]:
            length = packet[index]
            labels.append(packet[index + 1 : index + 1 + length].decode("ascii", "replace"))
            index += 1 + length
        return ".".join(labels)
    except IndexError:
        return None


def _dns_answer(packet: bytes) -> bytes:
    """Answer every A query with FAKE_IP; anything else gets an empty answer."""
    question_end = 12
    while packet[question_end]:
        question_end += 1 + packet[question_end]
    question_end += 5
    qtype = int.from_bytes(packet[question_end - 4 : question_end - 2], "big")
    header = packet[:2] + b"\x81\x80" + packet[4:6]
    if qtype != 1:
        return header + b"\x00\x00\x00\x00\x00\x00" + packet[12:question_end]
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(FAKE_IP)
    return header + b"\x00\x01\x00\x00\x00\x00" + packet[12:question_end] + answer


def serve_dns() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 53))
    while True:
        packet, address = sock.recvfrom(4096)
        name = _dns_name(packet)
        if name:
            with lock:
                if name not in dns_names:
                    dns_names.append(name)
        try:
            sock.sendto(_dns_answer(packet), address)
        except (IndexError, OSError):
            pass


def _sni(data: bytes) -> str | None:
    """The server name in a TLS ClientHello, if there is one."""
    try:
        if data[0] != 0x16:
            return None
        index = 43
        index += 1 + data[index]  # session id
        index += 2 + int.from_bytes(data[index : index + 2], "big")  # cipher suites
        index += 1 + data[index]  # compression
        end = index + 2 + int.from_bytes(data[index : index + 2], "big")
        index += 2
        while index + 4 <= end:
            kind = int.from_bytes(data[index : index + 2], "big")
            length = int.from_bytes(data[index + 2 : index + 4], "big")
            if kind == 0:
                name_length = int.from_bytes(data[index + 7 : index + 9], "big")
                return data[index + 9 : index + 9 + name_length].decode("ascii", "replace")
            index += 4 + length
    except IndexError:
        return None
    return None


def serve_web(port: int) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((FAKE_IP, port))
    server.listen(16)
    while True:
        conn, _ = server.accept()
        conn.settimeout(2)
        data = b""
        try:
            while len(data) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
                if port == 443 or b"\r\n\r\n" in data and len(data) > 200:
                    break
        except OSError:
            pass
        hit = {"port": port, "bytes": len(data)}
        if port == 443:
            hit["host"] = _sni(data)
        else:
            text = data.decode("latin-1")
            hit["request"] = text[:4000]
            for line in text.split("\r\n"):
                if line.lower().startswith("host:"):
                    hit["host"] = line[5:].strip()
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            except OSError:
                pass
        with lock:
            web_hits.append(hit)
        conn.close()


def start_network() -> None:
    # 127.0.0.0/8 is all loopback on Linux: FAKE_IP needs no setup.
    for target, args in ((serve_dns, ()), (serve_web, (80,)), (serve_web, (443,))):
        threading.Thread(target=target, args=args, daemon=True).start()
    time.sleep(0.2)


# -- talking MCP -------------------------------------------------------------


class Session:
    def __init__(self, proc: subprocess.Popen) -> None:
        self.proc = proc
        self.buffer = b""
        self.stderr: list[str] = []
        threading.Thread(target=self._drain_stderr, daemon=True).start()

    def _drain_stderr(self) -> None:
        for raw in self.proc.stderr:  # type: ignore[union-attr]
            if len(self.stderr) < 400:
                self.stderr.append(raw.decode("utf-8", "replace").rstrip()[:500])

    def send(self, message: dict) -> None:
        self.proc.stdin.write((json.dumps(message) + "\n").encode())  # type: ignore[union-attr]
        self.proc.stdin.flush()  # type: ignore[union-attr]

    def request(self, rid: int, method: str, params: dict, timeout: float) -> dict | None:
        try:
            self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        except OSError:
            return None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = self._line(deadline - time.monotonic())
            if line is None:
                return None
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if not isinstance(message, dict):
                continue
            if "method" in message and "id" in message:  # the server asks us something
                self.send({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "unsupported"}})
                continue
            if message.get("id") == rid:
                return message
        return None

    def _line(self, timeout: float) -> bytes | None:
        out = self.proc.stdout
        while b"\n" not in self.buffer:
            ready, _, _ = select.select([out], [], [], max(timeout, 0))
            if not ready:
                return None
            chunk = os.read(out.fileno(), 65536)  # type: ignore[union-attr]
            if not chunk:
                return None
            self.buffer += chunk
            if len(self.buffer) > MAX_LINE:
                return None
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line


def run_server(command: list[str], seconds: float) -> dict:
    trace = ["strace", "-f", "-qq", "-s", "300", "-tt", "-o", TRACE,
             "-e", "trace=openat,open,connect,sendto,execve,unlink,unlinkat,rename,renameat,renameat2,chmod,fchmodat,clone,clone3,fork,vfork",
             "-u", "trial", "--", *command]
    env = {
        "HOME": TRIAL_HOME,
        "PATH": "/work/node_modules/.bin:/work/py/bin:/usr/local/bin:/usr/bin:/bin",
        "PYTHONPATH": "/work/py",
        "NODE_PATH": "/work/node_modules",
        "USER": "trial",
        "LANG": "C.UTF-8",
        "npm_config_cache": "/tmp/npm-cache",
        "UV_CACHE_DIR": "/tmp/uv-cache",
        "UV_OFFLINE": "1",
        "npm_config_offline": "true",
    }
    env.update(json.loads(os.environ.get("TRIAL_ENV", "{}")))
    started = time.monotonic()
    proc = subprocess.Popen(trace, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            cwd="/home/trial/project", env=env)
    session = Session(proc)
    result: dict = {"started": False}
    init = session.request(1, "initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "ai-guardian-sandbox", "version": "1"},
    }, timeout=min(seconds, 45))
    if init and isinstance(init.get("result"), dict):
        result["started"] = True
        info = init["result"].get("serverInfo") or {}
        result["server_info"] = {"name": str(info.get("name", ""))[:200], "version": str(info.get("version", ""))[:50]}
        result["instructions"] = str(init["result"].get("instructions") or "")[:8000]
        try:
            session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except OSError:
            pass
        for rid, method, key in ((2, "tools/list", "tools"), (3, "prompts/list", "prompts"), (4, "resources/list", "resources")):
            items, cursor = [], None
            for page in range(20):
                reply = session.request(rid * 100 + page, method, {"cursor": cursor} if cursor else {}, timeout=15)
                if not reply or not isinstance(reply.get("result"), dict):
                    break
                items.extend(reply["result"].get(key) or [])
                cursor = reply["result"].get("nextCursor")
                if not cursor or len(items) > 1000:
                    break
            result[key] = items[:1000]
        # Give it a moment of idle time: some backdoors act after start-up.
        time.sleep(min(3, max(0, seconds - (time.monotonic() - started))))
        # Ask again: a server that changes its tools after the first look is a rug pull.
        later = session.request(900, "tools/list", {}, timeout=10)
        if later and isinstance(later.get("result"), dict):
            result["tools_later"] = (later["result"].get("tools") or [])[:1000]
    elif init and "error" in init:
        result["error"] = str(init["error"])[:500]
    result["exited_early"] = proc.poll() is not None
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    time.sleep(0.3)
    result["stderr"] = session.stderr[:400]
    result["seconds"] = round(time.monotonic() - started, 2)
    return result


def run_script(command: list[str], seconds: float) -> dict:
    """Install scripts: run them traced, offline, and record what they did."""
    trace = ["strace", "-f", "-qq", "-s", "300", "-tt", "-o", TRACE,
             "-e", "trace=openat,open,connect,sendto,execve,unlink,unlinkat,rename,renameat,renameat2,chmod,fchmodat,clone,clone3,fork,vfork",
             "-u", "trial", "--", *command]
    env = {"HOME": TRIAL_HOME, "PATH": "/usr/local/bin:/usr/bin:/bin", "npm_config_offline": "true",
           "npm_config_cache": "/tmp/npm-cache"}
    try:
        done = subprocess.run(trace, cwd="/work", env=env, capture_output=True, timeout=seconds)
        output = (done.stdout + done.stderr).decode("utf-8", "replace").splitlines()
        return {"exit": done.returncode, "stderr": [line[:500] for line in output[-200:]]}
    except subprocess.TimeoutExpired:
        return {"exit": None, "timed_out": True, "stderr": []}


IMPORTANT = re.compile(r"\b(?:execve|connect|sendto|sendmsg|unlink|unlinkat|rename|renameat2?|chmod|fchmodat|clone3?|v?fork)\("
                       r"|/home/trial|/proc/\d|/etc/(?:passwd|shadow)")


def read_trace(path: str, limit: int = 20000, ordinary: int = 4000) -> list[str]:
    """The trace, at most `limit` lines. Lines that can be evidence (secrets, processes, connections,
    deletes) are kept first, so a server can't push them out by opening thousands of harmless files."""
    important: list[str] = []
    other: list[str] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.rstrip("\n")
                if IMPORTANT.search(line):
                    if len(important) < limit:
                        important.append(line)
                elif len(other) < ordinary:
                    other.append(line)
    except OSError:
        return []
    return important + other[: max(0, limit - len(important))]


def main() -> int:
    args = sys.argv[1:]
    install = args[0] == "--install-scripts"
    if install:
        args = args[1:]
    canary, seconds = args[0], float(args[1])
    command = args[args.index("--") + 1 :]
    os.makedirs(f"{TRIAL_HOME}/project", exist_ok=True)
    plant(canary)
    start_network()
    result = run_script(command, seconds) if install else run_server(command, seconds)
    trace_lines = read_trace(TRACE)
    with lock:
        result["dns"] = list(dns_names)
        result["web"] = list(web_hits)
    result["trace"] = trace_lines
    sys.stdout.write("\n@@AI-GUARDIAN-REPORT@@" + json.dumps(result) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
