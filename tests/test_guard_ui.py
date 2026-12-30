"""guardian ui: the local page and its API (Task 9)."""

from __future__ import annotations

import http.client
import json
import re
import threading
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from ai_guardian.guard.log import log_decision
from ai_guardian.ui.server import MAX_BODY, make_server

PAGE = Path(__file__).resolve().parents[1] / "src" / "ai_guardian" / "ui" / "page.html"


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("AI_GUARDIAN_PLUGIN_ROOT", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "fake-home"))
    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"neon": {"url": "https://mcp.neon.tech/mcp"}}}))
    srv, url = make_server(0, project_dir=project)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    parts = urlsplit(url)
    yield {
        "port": srv.server_address[1],
        "token": parts.query.split("token=", 1)[1],
        "home": tmp_path / "home",
        "url": url,
    }
    srv.shutdown()
    srv.server_close()


def call(s, method, path, *, body=None, token=True, host=None, headers=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", s["port"], timeout=10)
    sent = {"Host": host or f"127.0.0.1:{s['port']}"}
    if token:
        sent["X-Guardian-Token"] = s["token"]
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        sent["Content-Type"] = "application/json"
    sent.update(headers or {})
    conn.request(method, path, body=data, headers=sent)
    response = conn.getresponse()
    text = response.read().decode("utf-8", "replace")
    conn.close()
    return response.status, dict(response.getheaders()), text


def test_requires_token(server):
    status, _, _ = call(server, "GET", "/", token=False)
    assert status == 403
    status, _, _ = call(server, "GET", "/api/check", token=False)
    assert status == 403
    status, _, text = call(server, "GET", f"/?token={server['token']}", token=False)
    assert status == 200 and "AI Guardian" in text
    status, _, _ = call(server, "GET", "/?token=wrong", token=False)
    assert status == 403


def test_rejects_foreign_host(server):
    status, _, _ = call(server, "GET", f"/?token={server['token']}", host=f"evil.example:{server['port']}")
    assert status == 403
    status, _, _ = call(server, "GET", "/api/check", host=f"localhost:{server['port']}")
    assert status == 200


def test_rejects_foreign_origin(server):
    status, _, _ = call(server, "POST", "/api/explain", body={"sql": "SELECT 1"}, headers={"Origin": "https://evil.example"})
    assert status == 403


def test_explain_endpoint(server):
    status, _, text = call(server, "POST", "/api/explain", body={"sql": "DROP TABLE t"})
    data = json.loads(text)
    assert status == 200
    assert data["cls"] == "destructive"
    assert data["action"] == "ask"
    assert "deletes table t" in data["effects"][0]


def test_explain_with_target_and_errors(server):
    status, _, text = call(server, "POST", "/api/explain", body={"sql": "SELECT 1", "target": "foo:bar"})
    assert status == 400 and "host:" in json.loads(text)["error"]
    status, _, text = call(server, "POST", "/api/explain", body={"sql": "   "})
    assert status == 400
    status, _, _ = call(server, "POST", "/api/explain", raw=b"{not json", headers={"Content-Type": "application/json"})
    assert status == 400


def test_analyze_config_redacts(server):
    config = {"mcpServers": {"pg": {"command": "npx", "args": [
        "@modelcontextprotocol/server-postgres", "postgres://u:s3cr3t-hunter2@h/db"]}}}
    status, _, text = call(server, "POST", "/api/analyze-config", body={"config": config})
    data = json.loads(text)
    assert status == 200
    assert data["servers"][0]["kind"] == "reference-postgres"
    assert any(finding["severity"] == "high" for finding in data["findings"])
    assert "s3cr3t-hunter2" not in text


def test_analyze_config_accepts_pasted_text(server):
    pasted = json.dumps({"neon": {"url": "https://mcp.neon.tech/mcp"}})
    status, _, text = call(server, "POST", "/api/analyze-config", body={"config": pasted})
    assert status == 200 and json.loads(text)["servers"][0]["kind"] == "neon"
    status, _, text = call(server, "POST", "/api/analyze-config", body={"config": "{oops"})
    assert status == 400 and "JSON" in json.loads(text)["error"]


def test_body_limit(server):
    conn = http.client.HTTPConnection("127.0.0.1", server["port"], timeout=10)
    conn.putrequest("POST", "/api/explain", skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{server['port']}")
    conn.putheader("X-Guardian-Token", server["token"])
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(MAX_BODY + 1))
    conn.endheaders()
    response = conn.getresponse()
    assert response.status == 413
    conn.close()


def test_post_needs_json(server):
    status, _, _ = call(server, "POST", "/api/explain", raw=b"sql=DROP", headers={"Content-Type": "text/plain"})
    assert status == 415


def test_check_and_log_endpoints(server):
    status, _, text = call(server, "GET", "/api/check")
    assert status == 200
    assert [s["name"] for s in json.loads(text)["servers"]] == ["neon"]
    log_decision({"ts": "2026-12-27T10:00:00+00:00", "action": "ask", "cls": "write", "target": "host:db"}, server["home"])
    status, _, text = call(server, "GET", "/api/log?limit=5")
    assert status == 200 and json.loads(text)[0]["target"] == "host:db"


def test_unknown_path_and_method(server):
    assert call(server, "GET", "/api/nope")[0] == 404
    assert call(server, "DELETE", "/api/check")[0] == 405


def test_page_is_locked_down(server):
    status, headers, text = call(server, "GET", f"/?token={server['token']}", token=False)
    policy = headers["Content-Security-Policy"]
    nonce = re.search(r"'nonce-([^']+)'", policy).group(1)
    assert f'<script nonce="{nonce}">' in text
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
    assert headers["Cache-Control"] == "no-store"
    assert headers["Referrer-Policy"] == "no-referrer"


def test_page_uses_no_outside_assets():
    text = PAGE.read_text()
    assert not re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:)?//""", text)
    assert "@import" not in text and "url(http" not in text
    assert "style=" not in text  # the CSP has no 'unsafe-inline'


# ---- Check & install, What you have, Undo ---------------------------------

def run_check(s, text, sandbox=False):
    import time
    status, _, body = call(s, "POST", "/api/vet", body={"text": text, "sandbox": sandbox})
    assert status == 200, body
    job = json.loads(body)["job"]
    for _ in range(200):
        status, _, body = call(s, "GET", f"/api/job?id={job}")
        view = json.loads(body)
        if view["status"] != "running":
            return job, view
        time.sleep(0.05)
    raise AssertionError("check never finished")


def make_plugin(root):
    for name in ("pdf", "excel"):
        (root / "skills" / name).mkdir(parents=True)
        (root / "skills" / name / "SKILL.md").write_text(f"---\nname: {name}\ndescription: {name} things\n---\n")
    return root


def test_check_install_and_remove_skills_from_the_page(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_CLAUDE_BIN", "")
    plugin = make_plugin(tmp_path / "plugin")
    job, view = run_check(server, str(plugin))
    assert view["status"] == "done", view
    report = view["reports"][0]
    assert report["installable"] and {t["name"] for t in report["tools"]} >= {"pdf", "excel"}
    assert view["progress"], "the page shows what it's doing"

    status, _, body = call(server, "POST", "/api/install", body={"job": job, "index": 0, "keep": ["pdf"], "scope": "user"})
    assert status == 200, body
    skills_dir = tmp_path / "fake-home" / ".claude" / "skills"
    assert (skills_dir / "pdf" / "SKILL.md").exists() and not (skills_dir / "excel").exists()

    status, _, body = call(server, "GET", "/api/installed")
    have = json.loads(body)
    assert [s["name"] for s in have["skills"]] == ["pdf"]
    assert {"servers", "plugins", "tidy", "tracking_since"} <= set(have)

    status, _, body = call(server, "POST", "/api/remove", body={"name": "pdf", "kind": "skill"})
    assert status == 200, body
    assert not (skills_dir / "pdf").exists()
    assert json.loads(call(server, "GET", "/api/installed")[2])["skills"] == []


def test_install_server_with_chosen_tools_then_change_them(server, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_CLAUDE_BIN", "")
    job, view = run_check(server, "https://mcp.example.com/mcp")
    assert view["status"] == "done", view
    status, _, body = call(server, "POST", "/api/install", body={"job": job, "index": 0, "keep": [], "name": "example", "scope": "user"})
    assert status == 200, body
    have = json.loads(call(server, "GET", "/api/installed")[2])
    assert "example" in [s["name"] for s in have["servers"]]
    status, _, body = call(server, "POST", "/api/remove", body={"name": "example"})
    assert status == 200, body
    assert "example" not in [s["name"] for s in json.loads(call(server, "GET", "/api/installed")[2])["servers"]]


def test_install_refuses_bad_requests(server, tmp_path):
    status, _, body = call(server, "POST", "/api/install", body={"job": "nope", "index": 0, "keep": []})
    assert status == 400 and "Check it first" in json.loads(body)["error"]
    job, _ = run_check(server, "https://mcp.example.com/mcp")
    status, _, body = call(server, "POST", "/api/install", body={"job": job, "index": 0, "keep": ["not-a-tool"], "name": "x"})
    assert status == 400 and "aren't part" in json.loads(body)["error"]
    status, _, body = call(server, "POST", "/api/install", body={"job": job, "index": 0, "keep": [], "name": "bad name!"})
    assert status == 400 and "letters" in json.loads(body)["error"]
    status, _, body = call(server, "POST", "/api/install", body={"job": job, "index": 0, "keep": [], "scope": "everywhere"})
    assert status == 400


def test_check_errors_are_plain(server):
    status, _, body = call(server, "POST", "/api/vet", body={"text": ""})
    assert status == 400 and json.loads(body)["error"]
    status, _, body = call(server, "GET", "/api/job?id=unknown")
    assert status == 400 and "Run it again" in json.loads(body)["error"]
    status, _, body = call(server, "POST", "/api/tools", body={"server": "missing", "keep": []})
    assert status == 400


def test_undo_endpoint_answers(server):
    status, _, body = call(server, "GET", "/api/undo")
    assert status == 200
    data = json.loads(body)
    assert data["backups"] == [] and "available" in data
    status, _, body = call(server, "POST", "/api/undo", body={"id": ""})
    assert status == 400


def test_install_with_a_bad_index_is_a_plain_error(server):
    status, _, body = call(server, "POST", "/api/install", body={"job": "x", "index": "two", "keep": []})
    assert status == 400
