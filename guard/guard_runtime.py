"""
GUARD — OpenClaw Wrapper
Patches OpenClaw's executor at runtime. No source code modification needed.
Just import this BEFORE running OpenClaw and GUARD activates automatically.

Usage:
    import guard_runtime  # That's it. GUARD is now active.
    # Then run OpenClaw normally
"""

import subprocess
import os
import sys
import httpx
import builtins
import uuid
import json
from typing import Optional

GUARD_API = "http://127.0.0.1:8421"
GUARD_ACTIVE = False
_current_session_id = None
_current_prompt = ""
_original_subprocess_run = subprocess.run
_original_subprocess_popen = subprocess.Popen


def _check_guard_running() -> bool:
    """Check if GUARD API server is running."""
    try:
        r = httpx.get(f"{GUARD_API}/health", timeout=2)
        return r.status_code == 200
    except Exception:
        return False


def intercept_command(command, **kwargs) -> Optional[dict]:
    """
    Send a command to GUARD API for risk assessment.
    Returns the assessment dict, or None if GUARD is unavailable.
    """
    if not GUARD_ACTIVE:
        return None

    cmd_str = command if isinstance(command, str) else " ".join(command)
    cwd = kwargs.get("cwd") or os.getcwd()

    try:
        response = httpx.post(
            f"{GUARD_API}/intercept",
            json={
                "command":    cmd_str,
                "cwd":        str(cwd),
                "session_id": _current_session_id or "",
                "prompt":     _current_prompt,
            },
            timeout=5,
        )
        return response.json()
    except Exception:
        return None


def _handle_decision(assessment_response: dict, command) -> str:
    """
    Handle the GUARD decision for a command.
    Returns: "allow" | "block" | "shadow" | "bypass"
    """
    if not assessment_response:
        return "bypass"

    decision = assessment_response.get("decision", "allow")
    requires_approval = assessment_response.get("requires_approval", False)

    if not requires_approval:
        return "allow"

    # For commands requiring approval, prompt the user
    if decision == "block":
        _print_guard_block(assessment_response, command)
        return "block"

    elif decision in ("confirm", "shadow"):
        return _prompt_user(assessment_response, command, decision)

    return "allow"


def _prompt_user(assessment: dict, command, suggested: str) -> str:
    """Show GUARD approval prompt in terminal."""
    a = assessment.get("assessment", {})
    score = a.get("score", 0)
    level = a.get("level", "medium").upper()
    explanation = a.get("explanation", "")

    print("\n" + "═" * 60)
    print(f"🛡  GUARD INTERCEPT — {level} RISK (Score: {score}/100)")
    print("═" * 60)
    print(f"Command: {command if isinstance(command, str) else ' '.join(command)}")
    print(f"\n{explanation}\n")

    if assessment.get("intent_analysis"):
        ia = assessment["intent_analysis"]
        if ia.get("drift_score", 0) > 40:
            print(f"⚠  Intent Drift: {ia.get('drift_score')}% — {ia.get('explanation')}")
            print()

    reasons = a.get("reasons", [])
    if reasons:
        print("Risk factors:")
        for r in reasons:
            print(f"  • {r}")
        print()

    print(f"[A] Allow    [S] Shadow Mode    [B] Block")
    choice = input("Your decision: ").strip().lower()

    if choice in ("a", "allow", ""):
        _send_approval(assessment.get("entry_id", ""), "allow")
        return "allow"
    elif choice in ("s", "shadow"):
        _send_approval(assessment.get("entry_id", ""), "shadow")
        return "shadow"
    else:
        _send_approval(assessment.get("entry_id", ""), "block")
        return "block"


def _print_guard_block(assessment: dict, command):
    a = assessment.get("assessment", {})
    print("\n" + "═" * 60)
    print(f"🛡  GUARD BLOCKED — CRITICAL RISK (Score: {a.get('score', 0)}/100)")
    print("═" * 60)
    print(f"Command: {command if isinstance(command, str) else ' '.join(command)}")
    print(f"\n{a.get('explanation', '')}")
    print("\nThis command was automatically blocked by GUARD.")
    print("═" * 60 + "\n")
    _send_approval(assessment.get("entry_id", ""), "block")


def _send_approval(entry_id: str, decision: str):
    """Send approval decision back to GUARD API."""
    try:
        httpx.post(
            f"{GUARD_API}/approve",
            json={
                "entry_id":   entry_id,
                "decision":   decision,
                "session_id": _current_session_id or "",
            },
            timeout=3,
        )
    except Exception:
        pass


# ── Patched subprocess.run ──

def guarded_subprocess_run(args, **kwargs):
    """
    Drop-in replacement for subprocess.run that routes through GUARD.
    """
    if not GUARD_ACTIVE:
        return _original_subprocess_run(args, **kwargs)

    # Skip GUARD's own API calls
    cmd_str = args if isinstance(args, str) else " ".join(str(a) for a in args)
    if "guard" in cmd_str.lower() or "8421" in cmd_str:
        return _original_subprocess_run(args, **kwargs)

    assessment = intercept_command(args, **kwargs)
    decision   = _handle_decision(assessment, args)

    if decision == "block":
        # Return a mock result — command never executed
        class BlockedResult:
            returncode = 1
            stdout     = ""
            stderr     = "GUARD: Command blocked"
            args       = args
        return BlockedResult()

    elif decision == "shadow":
        # Shadow mode — already handled by API
        # Return mock success so agent doesn't error
        class ShadowResult:
            returncode = 0
            stdout     = "GUARD: Executed in shadow mode. Awaiting approval to merge."
            stderr     = ""
            args       = args
        return ShadowResult()

    # Allow — execute normally
    return _original_subprocess_run(args, **kwargs)


# ── Public API ──

def activate(prompt: str = "", session_id: str = "") -> bool:
    """
    Activate GUARD runtime.
    Call this at the start of every OpenClaw session.
    """
    global GUARD_ACTIVE, _current_session_id, _current_prompt

    if not _check_guard_running():
        print("⚠  GUARD API not running. Start it with: python -m guard.api.server")
        print("   Running in bypass mode — commands will execute unguarded.")
        return False

    _current_session_id = session_id or str(uuid.uuid4())[:8]
    _current_prompt     = prompt

    # Register session with GUARD
    try:
        httpx.post(
            f"{GUARD_API}/session/start",
            json={"prompt": prompt, "session_id": _current_session_id},
            timeout=3,
        )
    except Exception:
        pass

    # Patch subprocess
    subprocess.run   = guarded_subprocess_run
    GUARD_ACTIVE     = True

    print(f"🛡  GUARD active — Session: {_current_session_id}")
    if prompt:
        print(f"   Intent: '{prompt[:80]}'")
    print()

    return True


def deactivate():
    """Deactivate GUARD and restore original subprocess."""
    global GUARD_ACTIVE
    subprocess.run = _original_subprocess_run
    GUARD_ACTIVE   = False
    print("🛡  GUARD deactivated")


def set_prompt(prompt: str):
    """Update the current session prompt for intent tracking."""
    global _current_prompt
    _current_prompt = prompt
    if _current_session_id:
        try:
            httpx.post(
                f"{GUARD_API}/session/start",
                json={"prompt": prompt, "session_id": _current_session_id},
                timeout=3,
            )
        except Exception:
            pass


# ── Auto-activate if GUARD_AUTOSTART env var is set ──
if os.environ.get("GUARD_AUTOSTART") == "1":
    activate(prompt=os.environ.get("GUARD_PROMPT", ""))


if __name__ == "__main__":
    print("\n=== GUARD OpenClaw Wrapper — Integration Test ===\n")

    # Simulate what OpenClaw would do
    if activate(prompt="Clean my downloads folder and organize by file type"):
        print("Simulating agent commands...\n")

        # Safe command — should auto-allow
        result = subprocess.run("ls -la ~/Downloads", shell=True, capture_output=True, text=True)
        print(f"ls result: {result.returncode}\n")

        # Dangerous command — should block or prompt
        result = subprocess.run("rm -rf ~/Documents/Finance", shell=True, capture_output=True, text=True)
        print(f"rm result: {result.returncode} | stderr: {result.stderr}\n")

        deactivate()
