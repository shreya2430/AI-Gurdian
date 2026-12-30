"""End to end in Docker: the malicious test package must be caught.

Slow (about a minute) and needs Docker, so it runs only with AI_GUARDIAN_DOCKER_TESTS=1.
"""

import os
from pathlib import Path

import pytest

from ai_guardian.vet.run import check

FIXTURE = Path(__file__).parent / "fixtures" / "evil-npm" / "evil-test-mcp-1.0.0.tgz"

pytestmark = pytest.mark.skipif(os.environ.get("AI_GUARDIAN_DOCKER_TESTS") != "1", reason="set AI_GUARDIAN_DOCKER_TESTS=1")


def test_malicious_package_is_caught_in_the_sandbox():
    report = check(str(FIXTURE))[0].to_dict()
    rules = {f["rule"] for f in report["findings"]}
    assert report["verdict"] == "dont-install"
    assert {"sandbox.secret-sent", "sandbox.reads-secrets", "sandbox.install-network",
            "describe.hidden-instructions"} <= rules
    assert report["sandbox"]["started"] and report["sandbox"]["tools"] == 1
    # npm's own registry lookup isn't blamed on the package
    install = next(f for f in report["findings"] if f["rule"] == "sandbox.install-network")
    assert "registry.npmjs.org" not in install["detail"]
