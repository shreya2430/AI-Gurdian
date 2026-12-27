"""Local stdio MCP relay with fail-closed tool-call policy."""
from __future__ import annotations

import json
import io
import os
import select
import subprocess
import sys
import threading
from pathlib import Path

from .policy import decide
from .review import digest, load_json

MAX_MESSAGE = 1_000_000


def read_message(stream):
    line = stream.readline(MAX_MESSAGE + 1)
    if not line:
        return None
    if len(line) > MAX_MESSAGE or not line.endswith(b"\n"):
        raise ValueError("oversized or incomplete message")
    message = load_json(line.decode("utf-8"))
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise ValueError("invalid JSON-RPC message")
    return message


def client_messages(stop):
    # Read the descriptor directly so pipelined messages are not stranded in
    # Python's buffered stdin after select reports the descriptor as idle.
    buffer = bytearray()
    while not stop.is_set():
        ready, _, _ = select.select([sys.stdin.fileno()], [], [], 0.2)
        if not ready:
            continue
        chunk = os.read(sys.stdin.fileno(), 65536)
        if not chunk:
            if buffer:
                raise ValueError("incomplete message")
            return
        buffer.extend(chunk)
        while b"\n" in buffer:
            index = buffer.index(10) + 1
            line = bytes(buffer[:index])
            del buffer[:index]
            yield read_message(io.BytesIO(line))
        if len(buffer) > MAX_MESSAGE:
            raise ValueError("oversized message")


def valid_id(value):
    return type(value) in (str, int)


def error_response(request_id, reason):
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": -32001, "message": "AI Guardian: " + reason}}


def run_proxy(policy: dict, command: list[str], audit: Path) -> int:
    if not command:
        raise ValueError("server command required")
    # Open only the explicitly chosen audit file. Never include arguments or credentials.
    fd = os.open(audit, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    lock = threading.Lock()
    writes = threading.Lock()
    state = threading.Lock()
    observed = {}
    pending = {}
    stop = threading.Event()
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, bufsize=0)

    def send(stream, message, mutex):
        raw = (json.dumps(message, separators=(",", ":")) + "\n").encode()
        with mutex:
            remaining = memoryview(raw)
            while remaining:
                count = stream.write(remaining)
                if not count:
                    raise OSError("stream closed")
                remaining = remaining[count:]
            stream.flush()

    def record(tool, allowed, reason):
        row = {"time": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
               "tool": tool if isinstance(tool, str) and tool in policy["tools"] else "unknown",
               "decision": "allow" if allowed else "deny", "reason": reason,
               "policy_hash": digest(policy)}
        with lock:
            os.write(fd, (json.dumps(row) + "\n").encode())

    def upstream():
        try:
            while not stop.is_set():
                msg = read_message(process.stdout)
                if msg is None:
                    break
                if "method" in msg:
                    if "id" in msg:
                        send(process.stdin, error_response(msg["id"], "server requests unsupported"), writes)
                    elif msg["method"] == "notifications/tools/list_changed":
                        with state:
                            observed.clear()
                        send(sys.stdout.buffer, msg, lock)
                    elif msg["method"] in {"notifications/progress", "notifications/message"}:
                        send(sys.stdout.buffer, msg, lock)
                    continue
                rid = msg.get("id")
                if not valid_id(rid):
                    raise ValueError("invalid response ID")
                with state:
                    method = pending.pop(rid, None)
                if method is None:
                    raise ValueError("unexpected response")
                if method == "tools/list" and "result" in msg:
                    result = msg["result"]
                    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                        raise ValueError("invalid tools list")
                    allowed = []
                    with state:
                        for tool in result["tools"]:
                            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                                continue
                            name = tool["name"]
                            rule = policy["tools"].get(name)
                            h = digest(tool)
                            if rule and rule["allow"] and rule["definition_hash"] == h:
                                observed[name] = h
                                allowed.append(tool)
                            else:
                                observed.pop(name, None)
                        result["tools"] = allowed
                send(sys.stdout.buffer, msg, lock)
        except (ValueError, OSError, UnicodeError, RecursionError):
            pass
        finally:
            stop.set()
            if process.poll() is None:
                process.terminate()

    thread = threading.Thread(target=upstream, daemon=True)
    thread.start()
    try:
        for msg in client_messages(stop):
            method, rid = msg.get("method"), msg.get("id")
            if not isinstance(method, str) or ("id" in msg and not valid_id(rid)):
                raise ValueError("invalid request")
            if method not in {"initialize", "ping", "tools/list", "tools/call",
                              "notifications/initialized", "notifications/cancelled"}:
                if "id" in msg:
                    send(sys.stdout.buffer, error_response(rid, "method unsupported"), lock)
                continue
            if method in {"initialize", "ping", "tools/list", "tools/call"} and "id" not in msg:
                continue
            if method == "tools/list" and not (isinstance(msg.get("params"), dict) and msg["params"].get("cursor")):
                with state:
                    observed.clear()
            if method == "tools/call":
                params = msg.get("params", {})
                name = params.get("name") if isinstance(params, dict) else None
                args = params.get("arguments", {}) if isinstance(params, dict) else None
                if not isinstance(params, dict) or set(params) - {"name", "arguments"}:
                    send(sys.stdout.buffer, error_response(rid, "unsupported call parameters"), lock)
                    continue
                with state:
                    known = observed.get(name) if isinstance(name, str) else None
                allowed, reason = decide(policy, name if isinstance(name, str) else "", args, known)
                record(name, allowed, reason)
                if not allowed:
                    send(sys.stdout.buffer, error_response(rid, reason), lock)
                    continue
            if "id" in msg:
                with state:
                    if rid in pending or len(pending) >= 1000:
                        raise ValueError("duplicate request ID or too many pending requests")
                    pending[rid] = method
            send(process.stdin, msg, writes)
        return 1 if stop.is_set() else 0
    except (ValueError, OSError, UnicodeError, RecursionError):
        return 1
    finally:
        stop.set()
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        thread.join(timeout=3)
        os.close(fd)
    return 0
