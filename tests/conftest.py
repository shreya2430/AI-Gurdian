"""Every test gets its own AI Guardian folder, so no test can touch ~/.ai-guardian."""

import pytest


@pytest.fixture(autouse=True)
def _private_guardian_home(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(tmp_path_factory.mktemp("guardian-home")))
