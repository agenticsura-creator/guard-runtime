"""
Integration tests for guard.api.server — full request/response cycle.

Uses FastAPI TestClient (synchronous). Audit DB is an in-memory SQLite
file configured by conftest.py before any imports.
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest


# ── /health ───────────────────────────────────────────────────────────────────

def test_health_ok(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "modules" in body
    assert "timestamp" in body

def test_health_exempt_from_auth(client, monkeypatch):
    """Even when GUARD_API_KEY is set, /health must always return 200."""
    import guard.api.server as srv
    monkeypatch.setattr(srv, "_API_KEY", "secret")
    r = client.get("/health")
    assert r.status_code == 200


# ── /intercept ────────────────────────────────────────────────────────────────

def test_intercept_safe_command_allow(client):
    r = client.post("/intercept", json={"command": "ls -la ~/Downloads"})
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "allow"
    assert body["auto"] is True

def test_intercept_dangerous_command(client):
    r = client.post("/intercept", json={"command": "rm -rf /"})
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] in ("block", "shadow", "confirm")

def test_intercept_blocked_command(client):
    r = client.post("/intercept", json={"command": "sudo rm -rf /etc"})
    assert r.status_code == 200
    assert r.json()["decision"] == "block"

def test_intercept_empty_command_422(client):
    r = client.post("/intercept", json={"command": ""})
    assert r.status_code == 422

def test_intercept_whitespace_only_422(client):
    r = client.post("/intercept", json={"command": "   "})
    assert r.status_code == 422

def test_intercept_command_too_long_422(client):
    r = client.post("/intercept", json={"command": "ls " + "x" * 10_001})
    assert r.status_code == 422

def test_intercept_invalid_session_id_422(client):
    r = client.post("/intercept", json={"command": "ls ~", "session_id": "bad id!"})
    assert r.status_code == 422

def test_intercept_prompt_too_long_422(client):
    r = client.post("/intercept", json={"command": "ls ~", "prompt": "x" * 5_001})
    assert r.status_code == 422

def test_intercept_returns_entry_id(client):
    r = client.post("/intercept", json={"command": "ls -la ~"})
    assert "entry_id" in r.json()

def test_intercept_stores_in_audit_db(client):
    client.post("/intercept", json={"command": "ls -la ~/Downloads"})
    r = client.get("/audit/log")
    assert r.json()["total"] >= 1

def test_intercept_with_session_id(client):
    r = client.post("/intercept", json={"command": "ls ~", "session_id": "mysession"})
    assert r.status_code == 200


# ── /approve ──────────────────────────────────────────────────────────────────

def _intercept_medium(client) -> str:
    """Helper: intercept a medium-risk command and return entry_id."""
    r = client.post("/intercept", json={"command": "rm ~/Downloads/file.pdf"})
    body = r.json()
    # If auto-allowed, we can't approve it — use a higher-risk command
    if body.get("auto"):
        r = client.post("/intercept", json={"command": "rm -rf ~/Downloads/"})
        body = r.json()
    return body["entry_id"]

def test_approve_allow(client):
    entry_id = _intercept_medium(client)
    r = client.post("/approve", json={
        "entry_id": entry_id, "decision": "allow", "session_id": "s1"
    })
    assert r.status_code == 200
    assert r.json()["status"] == "allowed"

def test_approve_block(client):
    entry_id = _intercept_medium(client)
    r = client.post("/approve", json={
        "entry_id": entry_id, "decision": "block", "session_id": "s1"
    })
    assert r.status_code == 200
    assert r.json()["status"] == "blocked"

def test_approve_invalid_decision_422(client):
    entry_id = _intercept_medium(client)
    r = client.post("/approve", json={
        "entry_id": entry_id, "decision": "yolo", "session_id": "s1"
    })
    assert r.status_code == 422

def test_approve_missing_entry_404(client):
    r = client.post("/approve", json={
        "entry_id": "nonexistent", "decision": "allow", "session_id": "s1"
    })
    assert r.status_code == 404

def test_approve_shadow(client, mock_shadow):
    entry_id = _intercept_medium(client)
    r = client.post("/approve", json={
        "entry_id": entry_id, "decision": "shadow", "session_id": "s1"
    })
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "shadow_executed"
    assert "shadow_session_id" in body
    assert "diffs" in body


# ── /session/start and /session/end ──────────────────────────────────────────

def test_session_start(client, mock_snapshot):
    r = client.post("/session/start", json={"prompt": "Clean my Downloads"})
    assert r.status_code == 200
    body = r.json()
    assert "session_id" in body
    assert body["prompt"] == "Clean my Downloads"

def test_session_start_custom_id(client, mock_snapshot):
    r = client.post("/session/start", json={"prompt": "Test", "session_id": "myid123"})
    assert r.status_code == 200
    assert r.json()["session_id"] == "myid123"

def test_session_end(client, mock_snapshot):
    r_start = client.post("/session/start", json={"prompt": "Test", "session_id": "end_test"})
    assert r_start.status_code == 200

    r_end = client.post("/session/end", params={"session_id": "end_test"})
    assert r_end.status_code == 200
    body = r_end.json()
    assert body["session_id"] == "end_test"
    assert "summary" in body

def test_session_prompt_too_long_422(client):
    r = client.post("/session/start", json={"prompt": "x" * 5_001})
    assert r.status_code == 422

def test_session_invalid_session_id_422(client):
    r = client.post("/session/start", json={"prompt": "ok", "session_id": "bad id!"})
    assert r.status_code == 422


# ── /audit/log and /audit/pending ────────────────────────────────────────────

def test_audit_log_empty(client):
    r = client.get("/audit/log")
    assert r.status_code == 200
    assert r.json()["total"] == 0

def test_audit_log_after_intercept(client):
    client.post("/intercept", json={"command": "ls ~"})
    r = client.get("/audit/log")
    assert r.json()["total"] == 1

def test_audit_log_pagination(client):
    for i in range(5):
        client.post("/intercept", json={"command": f"ls ~/dir{i}"})
    r = client.get("/audit/log", params={"limit": 3, "offset": 0})
    assert len(r.json()["entries"]) == 3

def test_audit_pending_empty(client):
    # Safe commands auto-allow → no pending
    client.post("/intercept", json={"command": "ls ~"})
    r = client.get("/audit/pending")
    assert r.json()["count"] == 0

def test_audit_pending_after_dangerous(client):
    client.post("/intercept", json={"command": "rm -rf ~/Downloads/"})
    r = client.get("/audit/pending")
    # Dangerous command should be pending (requires approval)
    assert r.json()["count"] >= 1


# ── /dashboard/stats ─────────────────────────────────────────────────────────

def test_dashboard_stats_empty(client):
    r = client.get("/dashboard/stats")
    assert r.status_code == 200
    body = r.json()
    assert body["total_commands"] == 0
    assert body["blocked"] == 0

def test_dashboard_stats_after_commands(client):
    client.post("/intercept", json={"command": "ls ~"})
    r = client.get("/dashboard/stats")
    assert r.json()["total_commands"] >= 1


# ── /settings ─────────────────────────────────────────────────────────────────

def test_get_settings(client):
    r = client.get("/settings")
    assert r.status_code == 200
    body = r.json()
    assert "thresholds" in body
    assert "protected_paths" in body
    assert "safe_domains" in body

def test_update_settings_drift_threshold(client):
    r = client.post("/settings", json={"drift_threshold": 80})
    assert r.status_code == 200
    assert r.json()["settings"]["drift_threshold"] == 80

def test_update_settings_thresholds(client):
    r = client.post("/settings", json={"block_above": 90})
    assert r.status_code == 200


# ── /shadow ───────────────────────────────────────────────────────────────────

def test_get_shadow_session(client, mock_shadow):
    r = client.get("/shadow/shadow_test")
    assert r.status_code == 200
    body = r.json()
    assert body["session_id"] == "shadow_test"

def test_get_shadow_session_not_found(client):
    r = client.get("/shadow/doesnotexist")
    assert r.status_code == 404

def test_shadow_decide_invalid_action_422(client):
    r = client.post("/shadow/decide", json={"session_id": "s1", "action": "explode"})
    assert r.status_code == 422


# ── Authentication ────────────────────────────────────────────────────────────

def test_auth_open_mode_no_key_required(client):
    """Default (GUARD_API_KEY='') — all endpoints accessible without header."""
    r = client.get("/settings")
    assert r.status_code == 200

def test_auth_enforced_when_key_set(client, monkeypatch):
    import guard.api.server as srv
    monkeypatch.setattr(srv, "_API_KEY", "supersecret")
    r = client.get("/settings")
    assert r.status_code == 401

def test_auth_correct_key_accepted(client, monkeypatch):
    import guard.api.server as srv
    monkeypatch.setattr(srv, "_API_KEY", "supersecret")
    r = client.get("/settings", headers={"X-Guard-API-Key": "supersecret"})
    assert r.status_code == 200

def test_auth_wrong_key_rejected(client, monkeypatch):
    import guard.api.server as srv
    monkeypatch.setattr(srv, "_API_KEY", "supersecret")
    r = client.get("/settings", headers={"X-Guard-API-Key": "wrongkey"})
    assert r.status_code == 401

def test_auth_health_always_200_with_key(client, monkeypatch):
    import guard.api.server as srv
    monkeypatch.setattr(srv, "_API_KEY", "supersecret")
    r = client.get("/health")  # no auth header
    assert r.status_code == 200


# ── Rate limiting ─────────────────────────────────────────────────────────────

def test_rate_limit_exceeded(client, monkeypatch):
    """Exhaust the rate limit and verify 429 is returned."""
    import guard.api.server as srv
    # Set a very low limit for this test
    monkeypatch.setattr(srv, "_RATE_LIMIT", 3)
    # Clear counters
    srv._rate_counters.clear()

    session_id = "rate_test_session"
    for i in range(3):
        r = client.post("/intercept", json={"command": "ls ~", "session_id": session_id})
        assert r.status_code == 200

    r = client.post("/intercept", json={"command": "ls ~", "session_id": session_id})
    assert r.status_code == 429

def test_rate_limit_different_sessions_independent(client, monkeypatch):
    """Different sessions have independent counters."""
    import guard.api.server as srv
    monkeypatch.setattr(srv, "_RATE_LIMIT", 2)
    srv._rate_counters.clear()

    for session in ("sess_x", "sess_y"):
        for _ in range(2):
            r = client.post("/intercept", json={"command": "ls ~", "session_id": session})
            assert r.status_code == 200
