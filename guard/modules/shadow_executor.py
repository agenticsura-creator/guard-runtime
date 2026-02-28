"""
GUARD — Module 3: Shadow Executor
Executes commands in a sandboxed temporary directory.
Captures the diff between before/after state.
User can then choose to merge (apply to real filesystem) or discard.
"""

import os
import shutil
import subprocess
import hashlib
import uuid
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

logger = logging.getLogger("guard.shadow_executor")


@dataclass
class FileDiff:
    path:        str
    status:      str            # created | modified | deleted
    before_hash: Optional[str] = None
    after_hash:  Optional[str] = None
    size_delta:  int           = 0

    def to_dict(self):
        return {
            "path":        self.path,
            "status":      self.status,
            "before_hash": self.before_hash,
            "after_hash":  self.after_hash,
            "size_delta":  self.size_delta,
        }


@dataclass
class ShadowSession:
    session_id:  str
    command:     str
    working_dir: str
    shadow_dir:  str
    created_at:  str
    diffs:       list[FileDiff] = field(default_factory=list)
    exit_code:   int            = 0
    stdout:      str            = ""
    stderr:      str            = ""
    status:      str            = "pending"   # pending | merged | discarded

    def to_dict(self):
        return {
            "session_id":  self.session_id,
            "command":     self.command,
            "working_dir": self.working_dir,
            "created_at":  self.created_at,
            "diffs":       [d.to_dict() for d in self.diffs],
            "exit_code":   self.exit_code,
            "stdout":      self.stdout[:2000],
            "stderr":      self.stderr[:2000],
            "status":      self.status,
            "diff_count":  len(self.diffs),
        }


class ShadowExecutor:
    """
    Runs commands in a temporary sandbox (copy of the working directory).
    Computes file diffs between before/after state.
    Provides merge (apply to real fs) and discard operations.
    """

    _IGNORE = (".git", "node_modules", "__pycache__", ".DS_Store")

    def __init__(self):
        self.shadow_base = os.path.expanduser("~/.guard/shadow")
        self.active_sessions: dict[str, ShadowSession] = {}
        os.makedirs(self.shadow_base, exist_ok=True)

    # ── Public API ────────────────────────────────────────────────────────────

    def execute(
        self,
        command: str,
        working_dir: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> ShadowSession:
        """
        Execute a command in shadow mode.
        1. Snapshot the working directory.
        2. Copy it into a temporary sandbox.
        3. Run the command in the sandbox.
        4. Compute diffs vs the original.
        5. Return the session; user decides to merge or discard.
        """
        shadow_id  = session_id or str(uuid.uuid4())[:8]
        shadow_dir = os.path.join(self.shadow_base, shadow_id)
        cwd        = os.path.expanduser(working_dir or os.getcwd())

        session = ShadowSession(
            session_id  = shadow_id,
            command     = command,
            working_dir = cwd,
            shadow_dir  = shadow_dir,
            created_at  = datetime.now().isoformat(),
        )

        try:
            before_state = self._snapshot_dir(cwd)

            # Build sandbox
            if os.path.exists(shadow_dir):
                shutil.rmtree(shadow_dir)
            shutil.copytree(
                cwd, shadow_dir,
                ignore=shutil.ignore_patterns(*self._IGNORE),
            )

            result = subprocess.run(
                command,
                shell=True,
                cwd=shadow_dir,
                capture_output=True,
                text=True,
                timeout=30,
            )

            session.exit_code = result.returncode
            session.stdout    = result.stdout
            session.stderr    = result.stderr

            after_state   = self._snapshot_dir(shadow_dir)
            session.diffs = self._compute_diffs(before_state, after_state, cwd, shadow_dir)
            session.status = "pending"

            logger.info(
                "Shadow executed: id=%s cmd=%r diffs=%d exit=%d",
                shadow_id, command[:60], len(session.diffs), result.returncode,
            )

        except subprocess.TimeoutExpired:
            session.stderr    = "GUARD: Shadow execution timed out after 30 seconds"
            session.exit_code = -1
            session.status    = "discarded"
            logger.warning("Shadow execution timed out: id=%s cmd=%r", shadow_id, command[:60])

        except Exception as e:
            session.stderr    = f"GUARD: Shadow execution error: {e}"
            session.exit_code = -1
            session.status    = "discarded"
            logger.error("Shadow execution failed: id=%s err=%s", shadow_id, e, exc_info=True)

        self.active_sessions[shadow_id] = session
        return session

    def merge(self, session_id: str) -> tuple[bool, str]:
        """Apply shadow session changes to the real filesystem."""
        session = self.active_sessions.get(session_id)
        if not session:
            return False, f"Shadow session '{session_id}' not found"
        if session.status != "pending":
            return False, f"Session already {session.status}"

        applied = 0
        failed  = 0

        for diff in session.diffs:
            shadow_path = os.path.join(session.shadow_dir, diff.path)
            real_path   = os.path.join(session.working_dir, diff.path)
            try:
                if diff.status == "deleted":
                    if os.path.exists(real_path):
                        os.remove(real_path)
                    applied += 1
                elif diff.status in ("created", "modified"):
                    if os.path.exists(shadow_path):
                        os.makedirs(os.path.dirname(real_path), exist_ok=True)
                        shutil.copy2(shadow_path, real_path)
                        applied += 1
            except Exception as e:
                logger.error("Merge failed for %s: %s", diff.path, e)
                failed += 1

        session.status = "merged"
        self._cleanup_shadow(session)

        if failed:
            return True, f"Merged {applied} changes, {failed} failed"
        return True, f"Successfully merged {applied} changes into working directory"

    def discard(self, session_id: str) -> tuple[bool, str]:
        """Discard a shadow session without applying any changes."""
        session = self.active_sessions.get(session_id)
        if not session:
            return False, f"Shadow session '{session_id}' not found"

        session.status = "discarded"
        self._cleanup_shadow(session)
        logger.info("Shadow session discarded: id=%s", session_id)
        return True, "Shadow session discarded. No changes applied."

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _snapshot_dir(self, directory: str) -> dict[str, str]:
        """Return {rel_path: md5_hash} for every file in directory."""
        state = {}
        if not os.path.exists(directory):
            return state
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in self._IGNORE]
            for fname in files:
                fpath = os.path.join(root, fname)
                rel   = os.path.relpath(fpath, directory)
                try:
                    state[rel] = self._file_hash(fpath)
                except (OSError, PermissionError):
                    pass
        return state

    def _file_hash(self, path: str) -> str:
        h = hashlib.md5()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()

    def _compute_diffs(
        self,
        before:     dict[str, str],
        after:      dict[str, str],
        real_dir:   str,
        shadow_dir: str,
    ) -> list[FileDiff]:
        diffs = []

        for rel_path in set(before) | set(after):
            b_hash = before.get(rel_path)
            a_hash = after.get(rel_path)

            if b_hash is None and a_hash is not None:
                shadow_path = os.path.join(shadow_dir, rel_path)
                try:
                    size_delta = os.path.getsize(shadow_path)
                except OSError:
                    size_delta = 0
                diffs.append(FileDiff(
                    path=rel_path, status="created",
                    before_hash=None, after_hash=a_hash, size_delta=size_delta,
                ))

            elif b_hash is not None and a_hash is None:
                real_path = os.path.join(real_dir, rel_path)
                try:
                    size_delta = -os.path.getsize(real_path)
                except OSError:
                    size_delta = 0
                diffs.append(FileDiff(
                    path=rel_path, status="deleted",
                    before_hash=b_hash, after_hash=None, size_delta=size_delta,
                ))

            elif b_hash != a_hash:
                shadow_path = os.path.join(shadow_dir, rel_path)
                real_path   = os.path.join(real_dir, rel_path)
                try:
                    size_delta = os.path.getsize(shadow_path) - os.path.getsize(real_path)
                except OSError:
                    size_delta = 0
                diffs.append(FileDiff(
                    path=rel_path, status="modified",
                    before_hash=b_hash, after_hash=a_hash, size_delta=size_delta,
                ))

        return diffs

    def _cleanup_shadow(self, session: ShadowSession):
        if os.path.exists(session.shadow_dir):
            try:
                shutil.rmtree(session.shadow_dir)
            except Exception as e:
                logger.warning(
                    "Failed to remove shadow dir %s: %s", session.shadow_dir, e
                )


# ── Singleton ──
shadow_executor = ShadowExecutor()
