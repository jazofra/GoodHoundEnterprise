import pytest

from goodhound_enterprise.backends import hunter


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    """Retries of OAuth discovery and dropped Hunter sessions wait seconds in production, not in tests."""
    monkeypatch.setattr(hunter, "DISCOVERY_BACKOFF", 0.0)
    monkeypatch.setattr(hunter, "RECONNECT_BACKOFF", 0.0)
