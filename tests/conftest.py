"""
Shared pytest fixtures for guard-runtime test suite.

Sets GUARD_DB_PATH to a temp file and GUARD_API_KEY to "" before
any module is imported, so singletons are configured correctly.
"""

import os
import sys
import tempfile

# ── Configure env before any guard imports ────────────────────────────────────
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["GUARD_DB_PATH"]    = _tmp_db.name
os.environ["GUARD_API_KEY"]    = ""   # open mode in tests
os.environ["GUARD_RATE_LIMIT"] = "120"

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from unittest.mock import MagicMock
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def client():
    """FastAPI TestClient — shared across the session for speed."""
    from guard.api.server import app
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


@pytest.fixture(autouse=True)
def reset_db():
    """Wipe audit DB rows between every test to ensure isolation."""
    from guard.db.audit import audit_db
    audit_db._reset()
    yield
    audit_db._reset()


@pytest.fixture()
def mock_snapshot(monkeypatch):
    """
    Replace snapshot_manager.create_snapshot with a fast mock.
    Returns the mock object so tests can inspect calls.
    """
    from guard.modules import snapshot_manager as sm_module
    fake = MagicMock()
    fake.snapshot_id = "test_snap"
    monkeypatch.setattr(sm_module.snapshot_manager, "create_snapshot", lambda *a, **k: fake)
    return fake


@pytest.fixture()
def mock_shadow(monkeypatch):
    """
    Replace shadow_executor.execute with a mock that returns a canned session.
    """
    from guard.modules import shadow_executor as se_module
    from guard.modules.shadow_executor import ShadowSession, FileDiff

    fake_session = ShadowSession(
        session_id  = "shadow_test",
        command     = "echo test",
        working_dir = "/tmp",
        shadow_dir  = "/tmp/shadow_test",
        created_at  = "2026-01-01T00:00:00",
        diffs       = [FileDiff(path="file.txt", status="modified",
                                before_hash="aaa", after_hash="bbb")],
        exit_code   = 0,
        stdout      = "ok",
        status      = "pending",
    )
    monkeypatch.setattr(se_module.shadow_executor, "execute", lambda *a, **k: fake_session)
    # Also put it in active_sessions so /shadow/{id} can find it
    se_module.shadow_executor.active_sessions["shadow_test"] = fake_session
    return fake_session
