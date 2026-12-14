"""Keep hooks and tests away from the developer's profile and database."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("CLOUDBYTE_PROVGUARD_DISABLED", raising=False)
    monkeypatch.delenv("CLOUDBYTE_GUARDRAILS_DISABLED", raising=False)
    monkeypatch.setenv("CLOUDBYTE_GUARDRAILS_NOTIFY", "0")
    monkeypatch.setenv("CLOUDBYTE_GUARDRAILS_NO_DASHBOARD", "1")
