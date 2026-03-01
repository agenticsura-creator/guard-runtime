"""
GUARD — FastAPI Server
The bridge between Python backend modules and the HTML dashboard.
Runs on localhost:8421 by default.

Environment variables:
  GUARD_API_KEY    — If set, all endpoints (except /health) require this key
                     via X-Guard-API-Key header. Unset = open/dev mode.
  GUARD_HOST       — Bind host (default: 127.0.0.1)
  GUARD_PORT       — Bind port (default: 8421)
  GUARD_LOG_LEVEL  — Uvicorn log level (default: info)
  GUARD_DB_PATH    — SQLite path (default: ~/.guard/audit.db)
  GUARD_RATE_LIMIT — Max /intercept requests per minute per session (default: 120)
"""

import asyncio
import logging
import os
import re
import secrets
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime
from time import monotonic
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("guard.server")

# ── Import GUARD modules ──────────────────────────────────────────────────────
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from guard.db.audit import audit_db
from guard.modules.interceptor import interceptor
from guard.modules.intent_engine import intent_engine
from guard.modules.risk_engine import risk_engine
from guard.modules.shadow_executor import shadow_executor
from guard.modules.snapshot_manager import snapshot_manager

# ── Config ────────────────────────────────────────────────────────────────────
_API_KEY     = os.environ.get("GUARD_API_KEY", "")
_RATE_LIMIT  = int(os.environ.get("GUARD_RATE_LIMIT", "120"))  # requests / minute / session
_RATE_WINDOW = 60.0

# ── State ─────────────────────────────────────────────────────────────────────
# Per-session state: session_id -> {"prompt": str, "started_at": str}
active_sessions: dict[str, dict] = {}
websocket_clients: list[WebSocket] = []
_ws_lock    = asyncio.Lock()
_rate_lock  = asyncio.Lock()
_rate_counters: dict[str, list[float]] = defaultdict(list)

# ── Auth ─────────────────────────────────────────────────────────────────────

async def require_api_key(x_guard_api_key: Optional[str] = Header(None)) -> None:
    """FastAPI dependency — enforces API key when GUARD_API_KEY env var is set."""
    if not _API_KEY:
        return  # dev/open mode
    if not x_guard_api_key or not secrets.compare_digest(x_guard_api_key, _API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Guard-API-Key header")

_auth = Depends(require_api_key)

# ── Rate limiter ──────────────────────────────────────────────────────────────

async def _check_rate_limit(session_id: str) -> bool:
    async with _rate_lock:
        now    = monotonic()
        counts = _rate_counters[session_id]
        counts[:] = [t for t in counts if now - t < _RATE_WINDOW]
        if len(counts) >= _RATE_LIMIT:
            return False
        counts.append(now)
        return True

# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    # ── Startup ──
    if not _API_KEY:
        logger.warning(
            "GUARD_API_KEY is not set — running in open/dev mode. "
            "Set GUARD_API_KEY in production."
        )
    audit_db.init()
    logger.info("GUARD Runtime ready")
    yield
    # ── Shutdown ──
    logger.info("GUARD Runtime shutting down...")
    async with _ws_lock:
        for ws in list(websocket_clients):
            try:
                await ws.close(code=1001)
            except Exception:
                pass
        websocket_clients.clear()
    for sid, session in list(shadow_executor.active_sessions.items()):
        if session.status == "pending":
            shadow_executor.discard(sid)
    logger.info("Shutdown complete")

# ── FastAPI app ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="GUARD Runtime",
    description="Agent Runtime Governance — safety layer for AI agents",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8421",
        "http://127.0.0.1:8421",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "X-Guard-API-Key"],
)

# ── Session-id validation pattern ─────────────────────────────────────────────
_SESSION_RE = re.compile(r'^[a-zA-Z0-9_-]{1,64}$')

# ── Request Models ────────────────────────────────────────────────────────────

class InterceptRequest(BaseModel):
    command:    str
    cwd:        Optional[str] = ""
    session_id: Optional[str] = ""
    prompt:     Optional[str] = ""

    @field_validator("command")
    @classmethod
    def validate_command(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Command cannot be empty")
        if len(v) > 10_000:
            raise ValueError("Command exceeds maximum length of 10,000 characters")
        return v

    @field_validator("session_id")
    @classmethod
    def validate_session_id(cls, v: str) -> str:
        if v and not _SESSION_RE.match(v):
            raise ValueError("session_id must be alphanumeric with _ or - (max 64 chars)")
        return v

    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, v: str) -> str:
        if v and len(v) > 5_000:
            raise ValueError("Prompt exceeds maximum length of 5,000 characters")
        return v


class ApprovalDecision(BaseModel):
    entry_id:   str
    decision:   str   # allow | block | shadow
    session_id: str

    @field_validator("decision")
    @classmethod
    def validate_decision(cls, v: str) -> str:
        if v not in ("allow", "block", "shadow"):
            raise ValueError("decision must be one of: allow, block, shadow")
        return v


class SessionStart(BaseModel):
    prompt:     str
    session_id: Optional[str] = ""

    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, v: str) -> str:
        if len(v) > 5_000:
            raise ValueError("Prompt exceeds maximum length of 5,000 characters")
        return v

    @field_validator("session_id")
    @classmethod
    def validate_session_id(cls, v: str) -> str:
        if v and not _SESSION_RE.match(v):
            raise ValueError("session_id must be alphanumeric with _ or - (max 64 chars)")
        return v


class SettingsUpdate(BaseModel):
    auto_allow_below:  Optional[int]       = None
    confirm_above:     Optional[int]       = None
    shadow_above:      Optional[int]       = None
    block_above:       Optional[int]       = None
    drift_threshold:   Optional[int]       = None
    protected_paths:   Optional[list[str]] = None
    safe_domains:      Optional[list[str]] = None


class ShadowDecision(BaseModel):
    session_id: str
    action:     str   # merge | discard

    @field_validator("action")
    @classmethod
    def validate_action(cls, v: str) -> str:
        if v not in ("merge", "discard"):
            raise ValueError("action must be merge or discard")
        return v


class SnapshotRequest(BaseModel):
    session_id: str
    label:      Optional[str] = ""


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/")
async def root() -> dict:
    return {"status": "GUARD Runtime active", "version": "1.0.0"}


@app.get("/health")
async def health() -> dict:
    """Health check — intentionally exempt from auth for monitoring tools."""
    return {
        "status": "ok",
        "modules": {
            "interceptor":      "active",
            "risk_engine":      "active",
            "shadow_executor":  "active",
            "intent_engine":    "active",
            "snapshot_manager": "active",
        },
        "auth_enabled":     bool(_API_KEY),
        "ollama_available": intent_engine._ollama_available,
        "timestamp":        datetime.now().isoformat(),
    }


# ── CORE: Intercept a command ─────────────────────────────────────────────────

@app.post("/intercept", dependencies=[_auth])
async def intercept_command(req: InterceptRequest) -> dict:
    """
    Main endpoint. Called by the GUARD wrapper for every command.
    Returns the risk assessment and recommended action.
    """
    session_id = req.session_id or str(uuid.uuid4())[:8]

    # Rate limiting (per session)
    if not await _check_rate_limit(session_id):
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded: max {_RATE_LIMIT} intercept requests/minute per session",
        )

    # Persist prompt for this session if provided
    if req.prompt:
        if session_id not in active_sessions:
            active_sessions[session_id] = {"started_at": datetime.now().isoformat()}
        active_sessions[session_id]["prompt"] = req.prompt

    # Step 1: Parse the command
    action = interceptor.parse(req.command, cwd=req.cwd or "", session_id=session_id)

    # Step 2: Assess risk
    try:
        assessment = risk_engine.assess(action)
    except Exception as e:
        logger.error("Risk engine failed for cmd=%r: %s", req.command[:60], e, exc_info=True)
        raise HTTPException(500, f"Risk assessment failed: {e}")

    # Step 3: Check intent drift against session-specific prompt
    intent_analysis = None
    session_prompt  = active_sessions.get(session_id, {}).get("prompt", "")
    if session_prompt:
        try:
            intent_analysis = intent_engine.analyze(session_prompt, action)
            if intent_analysis.drift_score > 60:
                assessment.score = min(100, assessment.score + 15)
                assessment.reasons.append(
                    f"Intent drift detected: {intent_analysis.explanation}"
                )
        except Exception as e:
            logger.warning("Intent engine failed for session %s: %s", session_id, e)

    # Step 4: Build and persist audit entry
    entry_id = str(uuid.uuid4())
    entry = {
        "entry_id":        entry_id,
        "session_id":      session_id,
        "timestamp":       datetime.now().isoformat(),
        "raw_command":     req.command,
        "action":          action.to_dict(),
        "assessment":      assessment.to_dict(),
        "intent_analysis": intent_analysis.to_dict() if intent_analysis else None,
        "status":          "pending",
        "decision":        None,
    }

    # Step 5: Auto-decide for low-risk commands
    if assessment.auto_action == "allow":
        entry["status"]   = "allowed"
        entry["decision"] = "auto_allowed"
        audit_db.insert(entry)
        await broadcast_event("command", entry)
        return {
            "entry_id":   entry_id,
            "decision":   "allow",
            "auto":       True,
            "assessment": assessment.to_dict(),
        }

    audit_db.insert(entry)
    await broadcast_event("command", entry)

    return {
        "entry_id":          entry_id,
        "decision":          assessment.auto_action,
        "auto":              False,
        "assessment":        assessment.to_dict(),
        "intent_analysis":   intent_analysis.to_dict() if intent_analysis else None,
        "requires_approval": assessment.auto_action in ("confirm", "shadow", "block"),
    }


# ── Approval decision ─────────────────────────────────────────────────────────

@app.post("/approve", dependencies=[_auth])
async def approve_command(req: ApprovalDecision) -> dict:
    """User's approval decision on a pending command."""
    entry = audit_db.get(req.entry_id)
    if not entry:
        raise HTTPException(404, "Entry not found")

    decided_at = datetime.now().isoformat()

    if req.decision == "shadow":
        try:
            shadow_session = shadow_executor.execute(
                entry["raw_command"],
                working_dir=entry["action"].get("cwd"),
                session_id=req.session_id,
            )
        except Exception as e:
            logger.error("Shadow execution failed: %s", e, exc_info=True)
            raise HTTPException(500, f"Shadow execution failed: {e}")

        audit_db.update(
            req.entry_id,
            status="shadow",
            decision=req.decision,
            decided_at=decided_at,
            shadow_session_id=shadow_session.session_id,
        )
        await broadcast_event("shadow_complete", shadow_session.to_dict())
        return {
            "status":            "shadow_executed",
            "shadow_session_id": shadow_session.session_id,
            "diffs":             [d.to_dict() for d in shadow_session.diffs],
        }

    elif req.decision == "allow":
        audit_db.update(req.entry_id, status="allowed", decision=req.decision, decided_at=decided_at)
        await broadcast_event("approved", {"entry_id": req.entry_id})
        return {"status": "allowed", "message": "Command approved for execution"}

    elif req.decision == "block":
        audit_db.update(req.entry_id, status="blocked", decision=req.decision, decided_at=decided_at)
        await broadcast_event("blocked", {"entry_id": req.entry_id})
        return {"status": "blocked", "message": "Command blocked by user"}

    raise HTTPException(400, f"Unknown decision: {req.decision}")


# ── Shadow mode control ───────────────────────────────────────────────────────

@app.post("/shadow/decide", dependencies=[_auth])
async def shadow_decide(req: ShadowDecision) -> dict:
    if req.action == "merge":
        ok, msg = shadow_executor.merge(req.session_id)
    else:
        ok, msg = shadow_executor.discard(req.session_id)
    return {"success": ok, "message": msg}


@app.get("/shadow/{session_id}", dependencies=[_auth])
async def get_shadow_session(session_id: str) -> dict:
    session = shadow_executor.active_sessions.get(session_id)
    if not session:
        raise HTTPException(404, "Shadow session not found")
    return session.to_dict()


# ── Session management ────────────────────────────────────────────────────────

@app.post("/session/start", dependencies=[_auth])
async def start_session(req: SessionStart) -> dict:
    session_id = req.session_id or str(uuid.uuid4())[:8]

    active_sessions[session_id] = {
        "prompt":     req.prompt,
        "started_at": datetime.now().isoformat(),
    }

    try:
        snapshot = await asyncio.to_thread(
            snapshot_manager.create_snapshot,
            session_id,
            f"Pre-session: {req.prompt[:50]}",
        )
        snapshot_id = snapshot.snapshot_id
    except Exception as e:
        logger.warning("Snapshot creation failed for session %s: %s", session_id, e)
        snapshot_id = None

    logger.info("Session started: id=%s", session_id)
    return {
        "session_id":  session_id,
        "prompt":      req.prompt,
        "snapshot_id": snapshot_id,
        "message":     "Session started. Snapshot created.",
    }


@app.post("/session/end", dependencies=[_auth])
async def end_session(session_id: str) -> dict:
    summary = intent_engine.get_session_summary(session_id)
    intent_engine.clear_session(session_id)
    active_sessions.pop(session_id, None)
    logger.info("Session ended: id=%s", session_id)
    return {"session_id": session_id, "summary": summary}


# ── Dashboard data ────────────────────────────────────────────────────────────

@app.get("/dashboard/stats", dependencies=[_auth])
async def dashboard_stats() -> dict:
    return audit_db.stats()


@app.get("/audit/log", dependencies=[_auth])
async def get_audit_log(limit: int = 50, offset: int = 0) -> dict:
    entries, total = audit_db.list(limit=limit, offset=offset)
    return {"total": total, "entries": entries}


@app.get("/audit/pending", dependencies=[_auth])
async def get_pending() -> dict:
    pending = audit_db.get_pending()
    return {"pending": pending, "count": len(pending)}


# ── Snapshots ─────────────────────────────────────────────────────────────────

@app.get("/snapshots", dependencies=[_auth])
async def list_snapshots() -> dict:
    return {"snapshots": snapshot_manager.list_snapshots()}


@app.post("/snapshots/create", dependencies=[_auth])
async def create_snapshot(req: SnapshotRequest) -> dict:
    snap = await asyncio.to_thread(
        snapshot_manager.create_snapshot, req.session_id, req.label
    )
    return snap.to_dict()


@app.post("/snapshots/{snapshot_id}/restore", dependencies=[_auth])
async def restore_snapshot(snapshot_id: str) -> dict:
    ok, msg, stats = snapshot_manager.restore_snapshot(snapshot_id)
    return {"success": ok, "message": msg, "stats": stats}


@app.delete("/snapshots/{snapshot_id}", dependencies=[_auth])
async def delete_snapshot(snapshot_id: str) -> dict:
    ok = snapshot_manager.delete_snapshot(snapshot_id)
    return {"success": ok}


# ── Settings ──────────────────────────────────────────────────────────────────

@app.get("/settings", dependencies=[_auth])
async def get_settings() -> dict:
    return {
        "thresholds":      risk_engine.settings,
        "protected_paths": risk_engine.protected_paths,
        "safe_domains":    list(risk_engine.safe_domains),
        "drift_threshold": intent_engine.drift_threshold,
        "watched_dirs":    snapshot_manager.watched_dirs,
    }


@app.post("/settings", dependencies=[_auth])
async def update_settings(req: SettingsUpdate) -> dict:
    if req.auto_allow_below is not None:
        risk_engine.settings["auto_allow_below"] = req.auto_allow_below
    if req.confirm_above is not None:
        risk_engine.settings["confirm_above"] = req.confirm_above
    if req.shadow_above is not None:
        risk_engine.settings["shadow_above"] = req.shadow_above
    if req.block_above is not None:
        risk_engine.settings["block_above"] = req.block_above
    if req.drift_threshold is not None:
        intent_engine.drift_threshold = req.drift_threshold
    if req.protected_paths is not None:
        risk_engine.protected_paths = [os.path.expanduser(p) for p in req.protected_paths]
    if req.safe_domains is not None:
        risk_engine.safe_domains = set(req.safe_domains)
    return {"status": "ok", "settings": await get_settings()}


# ── WebSocket ─────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    async with _ws_lock:
        websocket_clients.append(websocket)
    logger.debug("WebSocket connected (total=%d)", len(websocket_clients))
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        async with _ws_lock:
            if websocket in websocket_clients:
                websocket_clients.remove(websocket)
        logger.debug("WebSocket disconnected (total=%d)", len(websocket_clients))


async def broadcast_event(event_type: str, data: dict) -> None:
    """Broadcast to all dashboard WebSocket clients (thread-safe)."""
    import json
    message = json.dumps({
        "type": event_type,
        "data": data,
        "ts":   datetime.now().isoformat(),
    })
    async with _ws_lock:
        clients = list(websocket_clients)

    disconnected = []
    for ws in clients:
        try:
            await ws.send_text(message)
        except Exception as e:
            logger.debug("WebSocket send failed: %s", e)
            disconnected.append(ws)

    if disconnected:
        async with _ws_lock:
            for ws in disconnected:
                if ws in websocket_clients:
                    websocket_clients.remove(ws)


# ── Dashboard static files ────────────────────────────────────────────────────
_PROJECT_ROOT  = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_DASHBOARD_DIR = os.path.join(_PROJECT_ROOT, "dashboard")

if os.path.isdir(_DASHBOARD_DIR):
    app.mount("/dashboard", StaticFiles(directory=_DASHBOARD_DIR, html=True), name="dashboard")
    logger.info("Dashboard mounted from %s", _DASHBOARD_DIR)


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    """Entry point registered in setup.py console_scripts."""
    import uvicorn
    uvicorn.run(
        "guard.api.server:app",
        host=os.environ.get("GUARD_HOST", "127.0.0.1"),
        port=int(os.environ.get("GUARD_PORT", "8421")),
        log_level=os.environ.get("GUARD_LOG_LEVEL", "info"),
    )


if __name__ == "__main__":
    main()
