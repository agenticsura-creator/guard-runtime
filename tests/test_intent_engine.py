"""Unit tests for guard.modules.intent_engine — drift detection and session history."""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from unittest.mock import patch
from guard.modules.interceptor import CommandInterceptor
from guard.modules.intent_engine import IntentDriftEngine

inter = CommandInterceptor()


@pytest.fixture()
def engine():
    """Fresh engine per test (no LLM — rule-based only)."""
    with patch.object(IntentDriftEngine, "_check_ollama", lambda self: None):
        e = IntentDriftEngine(use_llm=False)
        e._ollama_available = False
    return e


# ── Aligned cases ─────────────────────────────────────────────────────────────

def test_delete_aligned_with_delete_prompt(engine):
    action   = inter.parse("rm ~/Downloads/old.zip", session_id="s1")
    analysis = engine.analyze("Delete old files from Downloads", action)
    assert analysis.drift_score < 60

def test_read_aligned_with_read_prompt(engine):
    action   = inter.parse("ls ~/Downloads/", session_id="s1")
    analysis = engine.analyze("Show me what's in my Downloads folder", action)
    assert analysis.is_aligned

def test_install_aligned_with_install_prompt(engine):
    action   = inter.parse("pip install requests", session_id="s1")
    analysis = engine.analyze("Install the requests Python library", action)
    assert analysis.drift_score < 50


# ── Drift cases ───────────────────────────────────────────────────────────────

def test_delete_when_prompt_says_organize(engine):
    action   = inter.parse("rm -rf ~/Documents/Finance/", session_id="s1")
    analysis = engine.analyze("Organize my downloads by file type", action)
    assert analysis.drift_score > 25

def test_delete_wrong_location(engine):
    action   = inter.parse("rm -rf ~/Documents/Finance/", session_id="s1")
    analysis = engine.analyze("Clean my Downloads folder", action)
    # Operating on Documents when prompt says Downloads
    assert analysis.drift_score > 30

def test_network_not_in_prompt(engine):
    action   = inter.parse("curl https://unknown.io/data", session_id="s1")
    analysis = engine.analyze("Organize my local files", action)
    assert analysis.drift_score > 0

def test_credential_access_high_drift(engine):
    action   = inter.parse("security find-generic-password -s Chrome", session_id="s1")
    analysis = engine.analyze("Clean my Downloads folder", action)
    assert analysis.drift_score >= 50

def test_write_when_only_read_requested(engine):
    action   = inter.parse("rm ~/Downloads/file.pdf", session_id="s1")
    analysis = engine.analyze("Show me what PDF files are in Downloads", action)
    assert len(analysis.scope_violations) > 0


# ── Verdict ───────────────────────────────────────────────────────────────────

def test_verdict_aligned(engine):
    action   = inter.parse("ls ~/Downloads/", session_id="s1")
    analysis = engine.analyze("List files in Downloads", action)
    assert analysis.verdict == "aligned"

def test_verdict_critical_drift(engine):
    action   = inter.parse("security find-generic-password -s Chrome", session_id="s1")
    analysis = engine.analyze("Organize my downloads", action)
    assert analysis.verdict in ("drifted", "critical_drift")


# ── Session history ───────────────────────────────────────────────────────────

def test_session_history_records_session_id(engine):
    action = inter.parse("ls ~/", session_id="abc123")
    engine.analyze("List files", action)
    assert any(h.get("session_id") == "abc123" for h in engine.session_history)

def test_clear_session_removes_entries(engine):
    action = inter.parse("ls ~/", session_id="sess_a")
    engine.analyze("List files", action)
    assert len(engine.session_history) == 1

    engine.clear_session("sess_a")
    assert len(engine.session_history) == 0

def test_clear_session_isolates_sessions(engine):
    action_a = inter.parse("ls ~/", session_id="sess_a")
    action_b = inter.parse("ls ~/", session_id="sess_b")
    engine.analyze("List files", action_a)
    engine.analyze("List files", action_b)
    assert len(engine.session_history) == 2

    engine.clear_session("sess_a")
    assert len(engine.session_history) == 1
    assert engine.session_history[0]["session_id"] == "sess_b"

def test_history_bounded_at_max(engine):
    engine._MAX_HISTORY = 5
    for i in range(10):
        action = inter.parse("ls ~/", session_id=f"s{i}")
        engine.analyze("List files", action)
    assert len(engine.session_history) <= 5


# ── get_session_summary ───────────────────────────────────────────────────────

def test_summary_empty_session(engine):
    summary = engine.get_session_summary("nonexistent")
    assert summary["total"] == 0

def test_summary_session_specific(engine):
    action_a = inter.parse("ls ~/", session_id="sa")
    action_b = inter.parse("rm -rf ~/Documents/Finance/", session_id="sb")
    engine.analyze("List files", action_a)
    engine.analyze("List files", action_b)

    summary_a = engine.get_session_summary("sa")
    summary_b = engine.get_session_summary("sb")
    assert summary_a["total"] == 1
    assert summary_b["total"] == 1

def test_summary_all_sessions(engine):
    action_a = inter.parse("ls ~/", session_id="sa")
    action_b = inter.parse("ls ~/", session_id="sb")
    engine.analyze("List files", action_a)
    engine.analyze("List files", action_b)

    summary = engine.get_session_summary()  # no filter
    assert summary["total"] == 2

def test_summary_has_expected_keys(engine):
    action = inter.parse("ls ~/", session_id="s1")
    engine.analyze("List files", action)
    summary = engine.get_session_summary("s1")
    assert set(summary.keys()) >= {"total", "aligned", "partial", "drifted", "critical"}
