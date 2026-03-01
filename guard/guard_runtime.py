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
import logging
import httpx
import builtins
import uuid
import json
from typing import Optional

# ── Configuration ──────────────────────────────────────────────────────────────
GUARD_API     = os.environ.get("GUARD_API", "http://127.0.0.1:8421")
GUARD_API_KEY = os.environ.get("GUARD_API_KEY", "")

GUARD_ACTIVE = False
_current_session_id = None
_current_prompt = ""
_original_subprocess_run   = subprocess.run
_original_subprocess_popen = subprocess.Popen
_original_os_system        = os.system

logger = logging.getLogger("guard.runtime")


def _auth_headers() -> dict:
    """Return auth header dict if an API key is configured."""
    return {"X-Guard-API-Key": GUARD_API_KEY} if GUARD_API_KEY else {}


def _check_guard_running() -> bool:
    """Check if GUARD API server is running."""
    try:
        r = httpx.get(f"{GUARD_API}/health", headers=_auth_headers(), timeout=2)
        return r.status_code == 200
    except httpx.ConnectError:
        return False
    except httpx.TimeoutException:
        logger.warning("GUARD health check timed out")
        return False
    except Exception as e:
        logger.warning("GUARD health check failed: %s", e)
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
            headers=_auth_headers(),
            timeout=5,
        )
        response.raise_for_status()
        return response.json()
    except httpx.TimeoutException:
        logger.warning("GUARD intercept request timed out for command: %s", cmd_str[:60])
        return None
    except httpx.HTTPStatusError as e:
        logger.warning("GUARD intercept returned HTTP %d for command: %s", e.response.status_code, cmd_str[:60])
        return None
    except Exception as e:
        logger.error("GUARD intercept failed: %s", e)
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
    print(f"GUARD INTERCEPT — {level} RISK (Score: {score}/100)")
    print("═" * 60)
    print(f"Command: {command if isinstance(command, str) else ' '.join(command)}")
    print(f"\n{explanation}\n")

    if assessment.get("intent_analysis"):
        ia = assessment["intent_analysis"]
        if ia.get("drift_score", 0) > 40:
            print(f"  Intent Drift: {ia.get('drift_score')}% — {ia.get('explanation')}")
            print()

    reasons = a.get("reasons", [])
    if reasons:
        print("Risk factors:")
        for r in reasons:
            print(f"  • {r}")
        print()

    print("[A] Allow    [S] Shadow Mode    [B] Block")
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
    print(f"GUARD BLOCKED — CRITICAL RISK (Score: {a.get('score', 0)}/100)")
    print("═" * 60)
    print(f"Command: {command if isinstance(command, str) else ' '.join(command)}")
    print(f"\n{a.get('explanation', '')}")
    print("\nThis command was automatically blocked by GUARD.")
    print("═" * 60 + "\n")
    _send_approval(assessment.get("entry_id", ""), "block")


def _send_approval(entry_id: str, decision: str):
    """Send approval decision back to GUARD API."""
    if not entry_id:
        return
    try:
        httpx.post(
            f"{GUARD_API}/approve",
            json={
                "entry_id":   entry_id,
                "decision":   decision,
                "session_id": _current_session_id or "",
            },
            headers=_auth_headers(),
            timeout=3,
        )
    except httpx.TimeoutException:
        logger.warning("GUARD approval request timed out (entry_id=%s)", entry_id)
    except Exception as e:
        logger.warning("GUARD approval failed (entry_id=%s): %s", entry_id, e)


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
        class BlockedResult:
            returncode = 1
            stdout     = ""
            stderr     = "GUARD: Command blocked"
            args       = args
        return BlockedResult()

    elif decision == "shadow":
        class ShadowResult:
            returncode = 0
            stdout     = "GUARD: Executed in shadow mode. Awaiting approval to merge."
            stderr     = ""
            args       = args
        return ShadowResult()

    return _original_subprocess_run(args, **kwargs)


# ── Patched subprocess.Popen ──

class GuardedPopen:
    """
    Drop-in replacement for subprocess.Popen that routes through GUARD.
    If blocked or shadowed, raises PermissionError so callers fail fast.
    """
    def __new__(cls, args, **kwargs):
        if not GUARD_ACTIVE:
            return _original_subprocess_popen(args, **kwargs)

        cmd_str = args if isinstance(args, str) else " ".join(str(a) for a in args)
        if "guard" in cmd_str.lower() or "8421" in cmd_str:
            return _original_subprocess_popen(args, **kwargs)

        assessment = intercept_command(args, **kwargs)
        decision   = _handle_decision(assessment, args)

        if decision == "block":
            raise PermissionError(f"GUARD: Command blocked — {cmd_str[:80]}")
        if decision == "shadow":
            raise PermissionError(f"GUARD: Command redirected to shadow mode — {cmd_str[:80]}")

        return _original_subprocess_popen(args, **kwargs)


# ── Patched os.system ──

def guarded_os_system(cmd: str) -> int:
    """
    Drop-in replacement for os.system() that routes through GUARD.
    Returns 1 (non-zero / failure) if blocked.
    """
    if not GUARD_ACTIVE:
        return _original_os_system(cmd)

    if "guard" in cmd.lower() or "8421" in cmd:
        return _original_os_system(cmd)

    assessment = intercept_command(cmd)
    decision   = _handle_decision(assessment, cmd)

    if decision == "block":
        return 1   # non-zero = failure, consistent with shell convention
    if decision == "shadow":
        return 0   # shadow mode: pretend it ran

    return _original_os_system(cmd)


# ── Public API ──

def activate(prompt: str = "", session_id: str = "") -> bool:
    """
    Activate GUARD runtime.
    Call this at the start of every OpenClaw session.
    """
    global GUARD_ACTIVE, _current_session_id, _current_prompt

    if not _check_guard_running():
        print(f"  GUARD API not running at {GUARD_API}")
        print("   Start it with: python -m guard.api.server")
        print("   Running in bypass mode — commands will execute unguarded.")
        return False

    _current_session_id = session_id or str(uuid.uuid4())[:8]
    _current_prompt     = prompt

    try:
        httpx.post(
            f"{GUARD_API}/session/start",
            json={"prompt": prompt, "session_id": _current_session_id},
            headers=_auth_headers(),
            timeout=3,
        )
    except httpx.TimeoutException:
        logger.warning("GUARD session/start request timed out")
    except Exception as e:
        logger.warning("GUARD session registration failed: %s", e)

    subprocess.run   = guarded_subprocess_run
    subprocess.Popen = GuardedPopen
    os.system        = guarded_os_system
    GUARD_ACTIVE     = True

    print(f"GUARD active — Session: {_current_session_id}")
    if prompt:
        print(f"   Intent: '{prompt[:80]}'")
    print()

    return True


def deactivate():
    """Deactivate GUARD and restore original subprocess and os.system."""
    global GUARD_ACTIVE
    subprocess.run   = _original_subprocess_run
    subprocess.Popen = _original_subprocess_popen
    os.system        = _original_os_system
    GUARD_ACTIVE     = False
    print("GUARD deactivated")


def set_prompt(prompt: str):
    """Update the current session prompt for intent tracking."""
    global _current_prompt
    _current_prompt = prompt
    if _current_session_id:
        try:
            httpx.post(
                f"{GUARD_API}/session/start",
                json={"prompt": prompt, "session_id": _current_session_id},
                headers=_auth_headers(),
                timeout=3,
            )
        except httpx.TimeoutException:
            logger.warning("GUARD set_prompt request timed out")
        except Exception as e:
            logger.warning("GUARD set_prompt failed: %s", e)


# ── Auto-activate if GUARD_AUTOSTART env var is set ──
if os.environ.get("GUARD_AUTOSTART") == "1":
    activate(prompt=os.environ.get("GUARD_PROMPT", ""))


if __name__ == "__main__":
    print("\n=== GUARD OpenClaw Wrapper — Integration Test ===\n")

    if activate(prompt="Clean my downloads folder and organize by file type"):
        print("Simulating agent commands...\n")

        result = subprocess.run("ls -la ~/Downloads", shell=True, capture_output=True, text=True)
        print(f"ls result: {result.returncode}\n")

        result = subprocess.run("rm -rf ~/Documents/Finance", shell=True, capture_output=True, text=True)
        print(f"rm result: {result.returncode} | stderr: {result.stderr}\n")

        deactivate()
