"""
GUARD — FastAPI Server
The bridge between Python backend modules and the HTML dashboard.
Runs on localhost:8421
"""

import asyncio
import uuid
import json
import os
from datetime import datetime
from typing import Optional
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# ── Import GUARD modules ──
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from guard.modules.interceptor import interceptor, secure_run
from guard.modules.risk_engine import risk_engine, RiskEngine
from guard.modules.shadow_executor import shadow_executor
from guard.modules.intent_engine import intent_engine
from guard.modules.snapshot_manager import snapshot_manager

# ── In-memory audit log (replace with SQLite for production) ──
audit_log: list[dict] = []
active_session_prompt: str = ""
websocket_clients: list[WebSocket] = []


# ── FastAPI app ──
app = FastAPI(
    title="GUARD Runtime",
    description="Agent Runtime Governance for OpenClaw",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Request Models ──

class InterceptRequest(BaseModel):
    command:    str
    cwd:        Optional[str] = ""
    session_id: Optional[str] = ""
    prompt:     Optional[str] = ""   # The original user prompt for intent check

class ApprovalDecision(BaseModel):
    entry_id:   str
    decision:   str   # allow | block | shadow
    session_id: str

class SessionStart(BaseModel):
    prompt:     str
    session_id: Optional[str] = ""

class SettingsUpdate(BaseModel):
    auto_allow_below:  Optional[int] = None
    confirm_above:     Optional[int] = None
    shadow_above:      Optional[int] = None
    block_above:       Optional[int] = None
    drift_threshold:   Optional[int] = None
    protected_paths:   Optional[list[str]] = None
    safe_domains:      Optional[list[str]] = None

class ShadowDecision(BaseModel):
    session_id: str
    action:     str   # merge | discard

class SnapshotRequest(BaseModel):
    session_id: str
    label:      Optional[str] = ""


# ── Routes ──

@app.get("/")
async def root():
    return {"status": "GUARD Runtime active", "version": "1.0.0"}


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "modules": {
            "interceptor":    "active",
            "risk_engine":    "active",
            "shadow_executor": "active",
            "intent_engine":  "active",
            "snapshot_manager": "active",
        },
        "ollama_available": intent_engine._ollama_available,
        "timestamp": datetime.now().isoformat(),
    }


# ── CORE: Intercept a command ──

@app.post("/intercept")
async def intercept_command(req: InterceptRequest):
    """
    Main endpoint. Called by the OpenClaw wrapper for every command.
    Returns the risk assessment and recommended action.
    """
    global active_session_prompt

    if not req.command.strip():
        raise HTTPException(400, "Command cannot be empty")

    session_id = req.session_id or str(uuid.uuid4())[:8]

    # Set session prompt if provided
    if req.prompt:
        active_session_prompt = req.prompt

    # Step 1: Parse the command
    action = interceptor.parse(req.command, cwd=req.cwd or "", session_id=session_id)

    # Step 2: Assess risk
    assessment = risk_engine.assess(action)

    # Step 3: Check intent drift (if we have a prompt)
    intent_analysis = None
    if active_session_prompt:
        intent_analysis = intent_engine.analyze(active_session_prompt, action)
        # Boost risk if significant drift detected
        if intent_analysis.drift_score > 60:
            assessment.score = min(100, assessment.score + 15)
            assessment.reasons.append(
                f"Intent drift detected: {intent_analysis.explanation}"
            )

    # Step 4: Build audit entry
    entry_id = str(uuid.uuid4())
    entry = {
        "entry_id":       entry_id,
        "session_id":     session_id,
        "timestamp":      datetime.now().isoformat(),
        "raw_command":    req.command,
        "action":         action.to_dict(),
        "assessment":     assessment.to_dict(),
        "intent_analysis": intent_analysis.to_dict() if intent_analysis else None,
        "status":         "pending",
        "decision":       None,
    }

    # Step 5: Auto-decide for low risk
    if assessment.auto_action == "allow":
        entry["status"]   = "allowed"
        entry["decision"] = "auto_allowed"
        audit_log.append(entry)
        await broadcast_event("command", entry)
        return {
            "entry_id":   entry_id,
            "decision":   "allow",
            "auto":       True,
            "assessment": assessment.to_dict(),
        }

    # Medium/High risk — add to pending log, await user decision
    audit_log.append(entry)
    await broadcast_event("command", entry)

    return {
        "entry_id":       entry_id,
        "decision":       assessment.auto_action,
        "auto":           False,
        "assessment":     assessment.to_dict(),
        "intent_analysis": intent_analysis.to_dict() if intent_analysis else None,
        "requires_approval": assessment.auto_action in ("confirm", "shadow", "block"),
    }


# ── Approval decision ──

@app.post("/approve")
async def approve_command(req: ApprovalDecision):
    """User's approval decision on a pending command."""
    entry = next((e for e in audit_log if e["entry_id"] == req.entry_id), None)
    if not entry:
        raise HTTPException(404, "Entry not found")

    entry["decision"] = req.decision
    entry["decided_at"] = datetime.now().isoformat()

    if req.decision == "shadow":
        entry["status"] = "shadow"
        # Execute in shadow mode
        shadow_session = shadow_executor.execute(
            entry["raw_command"],
            working_dir=entry["action"].get("cwd"),
            session_id=req.session_id,
        )
        entry["shadow_session_id"] = shadow_session.session_id
        await broadcast_event("shadow_complete", shadow_session.to_dict())
        return {
            "status":           "shadow_executed",
            "shadow_session_id": shadow_session.session_id,
            "diffs":            [d.to_dict() for d in shadow_session.diffs],
        }

    elif req.decision == "allow":
        entry["status"] = "allowed"
        await broadcast_event("approved", {"entry_id": req.entry_id})
        return {"status": "allowed", "message": "Command approved for execution"}

    elif req.decision == "block":
        entry["status"] = "blocked"
        await broadcast_event("blocked", {"entry_id": req.entry_id})
        return {"status": "blocked", "message": "Command blocked by user"}

    raise HTTPException(400, f"Unknown decision: {req.decision}")


# ── Shadow mode control ──

@app.post("/shadow/decide")
async def shadow_decide(req: ShadowDecision):
    """Merge or discard a shadow session."""
    if req.action == "merge":
        ok, msg = shadow_executor.merge(req.session_id)
    elif req.action == "discard":
        ok, msg = shadow_executor.discard(req.session_id)
    else:
        raise HTTPException(400, f"Unknown action: {req.action}")

    return {"success": ok, "message": msg}


@app.get("/shadow/{session_id}")
async def get_shadow_session(session_id: str):
    """Get diff details for a shadow session."""
    session = shadow_executor.active_sessions.get(session_id)
    if not session:
        raise HTTPException(404, "Shadow session not found")
    return session.to_dict()


# ── Session management ──

@app.post("/session/start")
async def start_session(req: SessionStart):
    """Start a new agent session with a user prompt."""
    global active_session_prompt
    active_session_prompt = req.prompt
    session_id = req.session_id or str(uuid.uuid4())[:8]

    # Create pre-session snapshot
    snapshot = snapshot_manager.create_snapshot(
        session_id=session_id,
        label=f"Pre-session: {req.prompt[:50]}"
    )

    return {
        "session_id":  session_id,
        "prompt":      req.prompt,
        "snapshot_id": snapshot.snapshot_id,
        "message":     "Session started. Snapshot created.",
    }


@app.post("/session/end")
async def end_session(session_id: str):
    """End an agent session."""
    global active_session_prompt
    summary = intent_engine.get_session_summary()
    active_session_prompt = ""
    return {"session_id": session_id, "summary": summary}


# ── Dashboard data ──

@app.get("/dashboard/stats")
async def dashboard_stats():
    """Stats for the dashboard overview cards."""
    total     = len(audit_log)
    blocked   = sum(1 for e in audit_log if e["status"] == "blocked")
    shadowed  = sum(1 for e in audit_log if e["status"] == "shadow")
    drift     = sum(1 for e in audit_log if e.get("intent_analysis") and
                    e["intent_analysis"]["drift_score"] > 60)

    return {
        "total_commands": total,
        "blocked":        blocked,
        "shadow_executed": shadowed,
        "intent_drift":   drift,
        "allowed":        total - blocked - shadowed,
    }


@app.get("/audit/log")
async def get_audit_log(limit: int = 50, offset: int = 0):
    """Get paginated audit log."""
    entries = list(reversed(audit_log))[offset:offset+limit]
    return {
        "total":   len(audit_log),
        "entries": entries,
    }


@app.get("/audit/pending")
async def get_pending():
    """Get commands waiting for user approval."""
    pending = [e for e in audit_log if e["status"] == "pending"]
    return {"pending": pending, "count": len(pending)}


# ── Snapshots ──

@app.get("/snapshots")
async def list_snapshots():
    return {"snapshots": snapshot_manager.list_snapshots()}


@app.post("/snapshots/create")
async def create_snapshot(req: SnapshotRequest):
    snap = snapshot_manager.create_snapshot(req.session_id, req.label)
    return snap.to_dict()


@app.post("/snapshots/{snapshot_id}/restore")
async def restore_snapshot(snapshot_id: str):
    ok, msg, stats = snapshot_manager.restore_snapshot(snapshot_id)
    return {"success": ok, "message": msg, "stats": stats}


@app.delete("/snapshots/{snapshot_id}")
async def delete_snapshot(snapshot_id: str):
    ok = snapshot_manager.delete_snapshot(snapshot_id)
    return {"success": ok}


# ── Settings ──

@app.get("/settings")
async def get_settings():
    return {
        "thresholds":       risk_engine.settings,
        "protected_paths":  risk_engine.protected_paths,
        "safe_domains":     list(risk_engine.safe_domains),
        "drift_threshold":  intent_engine.drift_threshold,
        "watched_dirs":     snapshot_manager.watched_dirs,
    }


@app.post("/settings")
async def update_settings(req: SettingsUpdate):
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


# ── WebSocket for real-time updates ──

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    websocket_clients.append(websocket)
    try:
        while True:
            # Keep connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        websocket_clients.remove(websocket)


async def broadcast_event(event_type: str, data: dict):
    """Broadcast events to all connected dashboard clients."""
    message = json.dumps({"type": event_type, "data": data, "ts": datetime.now().isoformat()})
    disconnected = []
    for ws in websocket_clients:
        try:
            await ws.send_text(message)
        except Exception:
            disconnected.append(ws)
    for ws in disconnected:
        websocket_clients.remove(ws)


# ── Entry point ──
if __name__ == "__main__":
    import uvicorn
    print("\n🛡  GUARD Runtime starting on http://localhost:8421\n")
    uvicorn.run(app, host="127.0.0.1", port=8421, log_level="info")
