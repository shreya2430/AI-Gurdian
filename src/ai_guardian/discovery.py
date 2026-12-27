"""Explicit, time-bounded discovery from a user-selected local MCP process."""
import asyncio
import json

from .proxy import MAX_MESSAGE
from .review import load_json


async def discover(command: list[str]) -> dict:
    if not command:
        raise ValueError("server command required")
    proc = await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, limit=MAX_MESSAGE)
    async def send(message):
        proc.stdin.write((json.dumps(message) + "\n").encode())
        await proc.stdin.drain()
    async def request(rid, method, params):
        await send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        for _ in range(100):
            line = await asyncio.wait_for(proc.stdout.readline(), 10)
            if not line or len(line) > MAX_MESSAGE:
                raise ValueError("server closed or response too large")
            msg = load_json(line.decode())
            if msg.get("id") == rid and "method" not in msg:
                if "error" in msg or not isinstance(msg.get("result"), dict):
                    raise ValueError("server returned an error")
                return msg["result"]
            if "method" in msg and "id" in msg:
                await send({"jsonrpc": "2.0", "id": msg["id"],
                            "error": {"code": -32601, "message": "Unsupported"}})
        raise ValueError("too many messages")
    try:
        await request(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "ai-guardian", "version": "0.1.0"}})
        await send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor = [], None
        for page in range(50):
            result = await request(page + 2, "tools/list", {"cursor": cursor} if cursor else {})
            if not isinstance(result.get("tools"), list):
                raise ValueError("invalid tools/list response")
            tools.extend(result["tools"])
            if len(tools) > 500:
                raise ValueError("tool limit exceeded")
            cursor = result.get("nextCursor")
            if not cursor:
                return {"tools": tools}
        raise ValueError("pagination limit exceeded")
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 3)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
