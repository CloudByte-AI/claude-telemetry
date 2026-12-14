"""
Every shield test runs against a throwaway home directory, so the policy file,
the judge cache and the Guardrails event spool are never the developer's own
(see tests/guardrails/conftest.py on the feature branch for why this matters).
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


@pytest.fixture(autouse=True)
def isolated_home(tmp_path_factory, monkeypatch):
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLOUDBYTE_SHIELD_DISABLED", raising=False)
    monkeypatch.delenv("CLOUDBYTE_SHIELD_POLICY", raising=False)
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    return home


@pytest.fixture
def write_policy(isolated_home):
    """Write ~/.cloudbyte/shield/policy.json from keyword overrides; returns its path."""
    def write(**overrides):
        doc = {"schema_version": 1, "mode": "enforce"}
        doc.update(overrides)
        path = isolated_home / ".cloudbyte" / "shield" / "policy.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path
    return write


@pytest.fixture
def spooled(isolated_home):
    """The Guardrails spool's event rows, as dicts."""
    def rows():
        folder = isolated_home / ".cloudbyte" / "guardrails" / "audit_spool"
        if not folder.is_dir():
            return []
        return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("*.json"))]
    return rows
