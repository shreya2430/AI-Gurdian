"""Registry checks that don't need the network: name squatting and brands."""

import pytest

from ai_guardian.vet import registry
from ai_guardian.vet.registry import brand_findings, check_package, squat_findings


@pytest.mark.parametrize("name, eco, rule", [
    ("mcp-server-github", "npm", "registry.scope-squat"),
    ("server-postgres", "npm", "registry.scope-squat"),
    ("@modelcontextprotocol/server-githb", "npm", "registry.look-alike-name"),
    ("@playwrigt/mcp", "npm", "registry.look-alike-name"),
    ("mcp-server-fecth", "pypi", "registry.look-alike-name"),
])
def test_squats(name, eco, rule):
    assert [f.rule for f in squat_findings(name, eco)] == [rule]


@pytest.mark.parametrize("name, eco", [
    ("@modelcontextprotocol/server-github", "npm"), ("@playwright/mcp", "npm"), ("mcp-server-fetch", "pypi"),
    ("my-own-weather-mcp", "npm"), ("@acme/internal-tools", "npm"),
])
def test_real_and_unrelated_names_are_fine(name, eco):
    assert squat_findings(name, eco) == []


def test_brand_without_the_brand_publisher():
    assert brand_findings("postmark-mcp", ["phanpak"], "https://github.com/phanpak/postmark-mcp")[0].rule == "registry.not-official"
    assert brand_findings("@stripe/mcp", ["stripe-bot"], "https://github.com/stripe/agent-toolkit") == []
    assert brand_findings("weather-mcp", ["someone"], "") == []


def test_offline_makes_no_requests(monkeypatch):
    monkeypatch.setattr(registry, "_get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network used")))
    findings, meta = check_package("mcp-server-github", "npm", None, offline=True)
    assert findings[0].rule == "registry.scope-squat"


def test_known_malicious_from_osv(monkeypatch):
    def fake(url, body=None):
        if "osv" in url:
            return {"vulns": [{"id": "MAL-2026-5479", "summary": "Malicious code in mcp-server-github"}]}
        if "downloads" in url:
            return {"downloads": 12}
        return {"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {}}, "time": {"created": "2020-01-01T00:00:00Z"},
                "maintainers": [{"name": "x"}]}
    monkeypatch.setattr(registry, "_get", fake)
    findings, meta = check_package("mcp-server-github", "npm", None)
    rules = {f.rule: f.severity for f in findings}
    assert rules["registry.known-malicious"] == "danger" and "registry.few-users" in rules and meta["version"] == "1.0.0"


def test_missing_package(monkeypatch):
    monkeypatch.setattr(registry, "_get", lambda url, body=None: {"__missing__": True})
    findings, _ = check_package("no-such-thing-xyz", "pypi", None)
    assert findings[-1].rule == "registry.missing"


def test_network_failure_is_quiet(monkeypatch):
    monkeypatch.setattr(registry, "_get", lambda url, body=None: None)
    findings, meta = check_package("some-pkg", "npm", "1.0.0")
    assert {f.rule for f in findings} <= {"registry.no-source"}


def test_a_bare_name_skips_npms_removed_malware_placeholder_for_the_real_pypi_package(monkeypatch):
    from ai_guardian.vet import run
    from ai_guardian.vet.subject import Subject

    def fake_get(url):
        if "registry.npmjs.org" in url:
            return {"name": "mcp-server-fetch", "dist-tags": {"latest": "0.0.1-security"}}
        return {"info": {"name": "mcp-server-fetch", "version": "2026.12.25"}}
    monkeypatch.setattr(run.registry, "_get", fake_get)
    subject = run._which_registry(Subject("package", "mcp-server-fetch"), offline=False)
    assert subject.kind == "pypi"
    assert "npm" in subject.note
