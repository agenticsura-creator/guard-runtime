"""
GUARD — SQLite Audit Persistence
Replaces the in-memory audit_log list with a durable SQLite-backed store.
Configure DB path via GUARD_DB_PATH env var (default: ~/.guard/audit.db).
"""

import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from typing import Optional

logger = logging.getLogger("guard.db")

_DB_PATH = os.environ.get("GUARD_DB_PATH", os.path.expanduser("~/.guard/audit.db"))

_SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS audit_entries (
    entry_id          TEXT PRIMARY KEY,
    session_id        TEXT NOT NULL,
    timestamp         TEXT NOT NULL,
    raw_command       TEXT NOT NULL,
    action_json       TEXT NOT NULL,
    assessment_json   TEXT NOT NULL,
    intent_json       TEXT,
    status            TEXT NOT NULL DEFAULT 'pending',
    decision          TEXT,
    decided_at        TEXT,
    shadow_session_id TEXT,
    drift_score       INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_audit_session   ON audit_entries(session_id);
CREATE INDEX IF NOT EXISTS idx_audit_status    ON audit_entries(status);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_entries(timestamp DESC);
"""

_ALLOWED_UPDATE_COLS = frozenset({
    "status", "decision", "decided_at", "shadow_session_id",
})


@contextmanager
def _conn():
    os.makedirs(os.path.dirname(_DB_PATH) or ".", exist_ok=True)
    con = sqlite3.connect(_DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def _row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    for key in ("action_json", "assessment_json", "intent_json"):
        raw = d.pop(key, None)
        field = key.replace("_json", "")
        # map intent_json → intent_analysis
        out_key = "intent_analysis" if field == "intent" else field
        d[out_key] = json.loads(raw) if raw else None
    return d


class AuditDB:
    """SQLite-backed audit log. Thread-safe via per-call connections with WAL mode."""

    def init(self) -> None:
        """Create schema if not present. Idempotent."""
        os.makedirs(os.path.dirname(_DB_PATH) or ".", exist_ok=True)
        with _conn() as con:
            con.executescript(_SCHEMA)
        logger.info("Audit DB initialised at %s", _DB_PATH)

    def insert(self, entry: dict) -> None:
        drift = 0
        ia = entry.get("intent_analysis")
        if ia:
            drift = ia.get("drift_score", 0)

        with _conn() as con:
            con.execute(
                """
                INSERT INTO audit_entries
                  (entry_id, session_id, timestamp, raw_command,
                   action_json, assessment_json, intent_json,
                   status, decision, drift_score)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["entry_id"],
                    entry["session_id"],
                    entry["timestamp"],
                    entry["raw_command"],
                    json.dumps(entry.get("action") or {}),
                    json.dumps(entry.get("assessment") or {}),
                    json.dumps(ia) if ia else None,
                    entry.get("status", "pending"),
                    entry.get("decision"),
                    drift,
                ),
            )

    def update(self, entry_id: str, **fields) -> bool:
        """Update allowed fields on an existing entry. Returns True if a row was changed."""
        bad = set(fields) - _ALLOWED_UPDATE_COLS
        if bad:
            raise ValueError(f"Cannot update restricted columns: {bad}")
        if not fields:
            return False

        cols   = ", ".join(f"{c} = ?" for c in fields)
        values = list(fields.values()) + [entry_id]
        with _conn() as con:
            cur = con.execute(
                f"UPDATE audit_entries SET {cols} WHERE entry_id = ?", values
            )
            return cur.rowcount > 0

    def get(self, entry_id: str) -> Optional[dict]:
        with _conn() as con:
            row = con.execute(
                "SELECT * FROM audit_entries WHERE entry_id = ?", (entry_id,)
            ).fetchone()
        return _row_to_dict(row) if row else None

    def list(self, limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
        """Return (entries newest-first, total_count)."""
        with _conn() as con:
            rows  = con.execute(
                "SELECT * FROM audit_entries ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = con.execute(
                "SELECT COUNT(*) FROM audit_entries"
            ).fetchone()[0]
        return [_row_to_dict(r) for r in rows], total

    def get_pending(self) -> list[dict]:
        with _conn() as con:
            rows = con.execute(
                "SELECT * FROM audit_entries WHERE status = 'pending' ORDER BY timestamp DESC"
            ).fetchall()
        return [_row_to_dict(r) for r in rows]

    def stats(self) -> dict:
        with _conn() as con:
            row = con.execute(
                """
                SELECT
                    COUNT(*)                           AS total,
                    SUM(status = 'blocked')            AS blocked,
                    SUM(status = 'shadow')             AS shadow_executed,
                    SUM(drift_score > 60)              AS intent_drift,
                    SUM(status = 'allowed')            AS allowed
                FROM audit_entries
                """
            ).fetchone()
        return {
            "total_commands":  row["total"] or 0,
            "blocked":         row["blocked"] or 0,
            "shadow_executed": row["shadow_executed"] or 0,
            "intent_drift":    row["intent_drift"] or 0,
            "allowed":         row["allowed"] or 0,
        }

    def _reset(self) -> None:
        """Delete all rows. For testing only."""
        with _conn() as con:
            con.execute("DELETE FROM audit_entries")


# ── Singleton ──
audit_db = AuditDB()
