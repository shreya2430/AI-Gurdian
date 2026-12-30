"""guardian ui: a page on this machine to check things before installing them,
install only the parts you need, see and tidy what's installed, undo, try a
command, and see recent decisions.

It listens on 127.0.0.1 only. Every request needs the random key from the
printed link (?token= or the X-Guardian-Token header) and a Host of
127.0.0.1 or localhost on its own port, which stops other web pages and DNS
rebinding from reaching it. Nothing is sent anywhere else.
"""

from __future__ import annotations

import json
import secrets
import sys
import webbrowser
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ..check import KIND_NAMES, SCOPE_WORDS, analyze_mcp_config, run_check
from ..guard.commands import explain
from ..guard.config import guardian_home, load_config
from ..guard.log import read_log
from . import actions

MAX_BODY = 1_000_000
MAX_LOG = 500
LABELS = {"kinds": KIND_NAMES, "scopes": SCOPE_WORDS}


def make_server(port: int = 0, project_dir: Path | None = None) -> tuple[ThreadingHTTPServer, str]:
    """A server on 127.0.0.1 and the link that opens it (the link carries the key)."""
    token = secrets.token_urlsafe(24)
    project = Path(project_dir) if project_dir else Path.cwd()
    server = ThreadingHTTPServer(("127.0.0.1", port), _handler_class(token, project, actions.Jobs()))
    server.daemon_threads = True
    return server, f"http://127.0.0.1:{server.server_address[1]}/?token={token}"


def serve(port: int = 0, open_browser: bool = True) -> None:
    server, url = make_server(port)
    print("AI Guardian's page is open at:")
    print(f"  {url}")
    print("It only listens on this computer. Press Ctrl+C to stop it.")
    sys.stdout.flush()
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001 - no browser: the link is printed
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


def _page() -> str:
    return resources.files("ai_guardian.ui").joinpath("page.html").read_text(encoding="utf-8")


def _handler_class(token: str, project: Path, jobs: "actions.Jobs | None" = None) -> type[BaseHTTPRequestHandler]:
    jobs = jobs or actions.Jobs()

    class Handler(BaseHTTPRequestHandler):
        server_version = "AI-Guardian"
        sys_version = ""

        # -- plumbing ------------------------------------------------------

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - quiet; the URL holds the key
            return

        def _send(self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, data: object) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8")

        def _error(self, status: int, message: str) -> None:
            self._json(status, {"error": message})

        def _allowed(self) -> bool:
            port = self.server.server_address[1]
            hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if self.headers.get("Host", "") not in hosts:
                return False
            origin = self.headers.get("Origin")
            if origin is not None and origin not in {f"http://{host}" for host in hosts}:
                return False
            query = parse_qs(urlsplit(self.path).query)
            given = self.headers.get("X-Guardian-Token") or (query.get("token") or [""])[0]
            return secrets.compare_digest(given.encode(), token.encode())

        def _body(self) -> object:
            """The JSON body, or raises _Reject."""
            if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
                raise _Reject(415, "Send JSON with Content-Type: application/json.")
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                raise _Reject(400, "The request has a bad Content-Length.") from None
            if length > MAX_BODY:
                self.close_connection = True
                raise _Reject(413, "That's too much text; the limit is 1 MB.")
            try:
                return json.loads(self.rfile.read(length).decode("utf-8")) if length else None
            except (UnicodeDecodeError, ValueError):
                raise _Reject(400, "The request isn't valid JSON.") from None

        # -- routes --------------------------------------------------------

        def do_GET(self) -> None:  # noqa: N802
            self._route("GET")

        def do_HEAD(self) -> None:  # noqa: N802
            self._route("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._route("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._route("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._route("DELETE")

        def _route(self, method: str) -> None:
            path = urlsplit(self.path).path
            routes = {
                ("GET", "/"): self._index,
                ("GET", "/api/check"): self._check,
                ("GET", "/api/log"): self._log,
                ("POST", "/api/explain"): self._explain,
                ("POST", "/api/analyze-config"): self._analyze,
                ("POST", "/api/vet"): self._vet,
                ("GET", "/api/job"): self._job,
                ("POST", "/api/install"): self._install,
                ("GET", "/api/installed"): self._installed,
                ("POST", "/api/remove"): self._remove,
                ("POST", "/api/tools"): self._tools,
                ("GET", "/api/undo"): self._undo_list,
                ("POST", "/api/undo"): self._undo,
            }
            if not self._allowed():
                self.close_connection = True  # never read an unauthorised body
                self._send(
                    403,
                    b"Open the link that 'guardian ui' printed: it carries the key for this page.\n",
                    "text/plain; charset=utf-8",
                )
                return
            handler = routes.get((method, path))
            if handler is None:
                known = {route_path for _, route_path in routes}
                if path in known:
                    self._error(405, f"{method} isn't supported here.")
                else:
                    self._error(404, "There's nothing at this address.")
                return
            try:
                handler()
            except _Reject as reject:
                self._error(reject.status, reject.message)
            except actions.Problem as problem:
                self._error(400, str(problem))
            except Exception as exc:  # noqa: BLE001 - never show a traceback
                self._error(500, f"AI Guardian hit an internal error ({type(exc).__name__}).")

        def _index(self) -> None:
            nonce = secrets.token_urlsafe(16)
            page = _page().replace("{{NONCE}}", nonce).encode("utf-8")
            policy = (
                "default-src 'none'; "
                f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                "connect-src 'self'; img-src data:; "
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            )
            self._send(200, page, "text/html; charset=utf-8", {"Content-Security-Policy": policy})

        def _check(self) -> None:
            report = run_check(project_dir=project, guardian_home=guardian_home()).to_dict()
            self._json(200, {**report, "labels": LABELS})

        def _log(self) -> None:
            query = parse_qs(urlsplit(self.path).query)
            try:
                limit = max(1, min(MAX_LOG, int((query.get("limit") or ["50"])[0])))
            except ValueError:
                limit = 50
            self._json(200, read_log(limit, guardian_home()))

        def _explain(self) -> None:
            body = self._body()
            if not isinstance(body, dict):
                raise _Reject(400, 'Send {"sql": "..."}.')
            text, target = body.get("sql"), body.get("target") or None
            if not isinstance(text, str) or not text.strip():
                raise _Reject(400, "Type some SQL or a command to explain.")
            if target is not None and not isinstance(target, str):
                raise _Reject(400, "The database must be text, like host:localhost.")
            home = guardian_home()
            try:
                self._json(200, explain(text, load_config(home), home, target))
            except ValueError as exc:
                raise _Reject(400, str(exc)) from None

        def _analyze(self) -> None:
            body = self._body()
            config = body.get("config") if isinstance(body, dict) else None
            if isinstance(config, str):
                try:
                    config = json.loads(config)
                except ValueError as exc:
                    line = getattr(exc, "lineno", None)
                    where = f" (line {line}, column {getattr(exc, 'colno', '?')})" if line else ""
                    raise _Reject(400, f"That isn't valid JSON{where}. Paste the whole file.") from None
            if not isinstance(config, dict):
                raise _Reject(400, "Paste a JSON object, such as the contents of .mcp.json.")
            servers, findings = analyze_mcp_config(config)
            self._json(200, {
                "servers": [asdict(s) for s in servers],
                "findings": [asdict(f) for f in findings],
                "labels": LABELS,
            })

        def _object(self) -> dict:
            body = self._body()
            if not isinstance(body, dict):
                raise _Reject(400, "Send a JSON object.")
            return body

        def _vet(self) -> None:
            body = self._object()
            text = body.get("text")
            if not isinstance(text, str) or not text.strip():
                raise _Reject(400, "Paste a package name, a command, an MCP config or a link.")
            self._json(200, {"job": jobs.start(text, sandbox=body.get("sandbox", True) is not False)})

        def _job(self) -> None:
            job_id = (parse_qs(urlsplit(self.path).query).get("id") or [""])[0]
            self._json(200, jobs.view(job_id))

        def _install(self) -> None:
            self._json(200, actions.install(jobs, self._object(), project))

        def _installed(self) -> None:
            self._json(200, actions.installed_view(project))

        def _remove(self) -> None:
            self._json(200, actions.remove(self._object(), project))

        def _tools(self) -> None:
            self._json(200, actions.set_tools(self._object(), project))

        def _undo_list(self) -> None:
            self._json(200, actions.undo_list())

        def _undo(self) -> None:
            self._json(200, actions.undo_restore(self._object()))

    return Handler


class _Reject(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
