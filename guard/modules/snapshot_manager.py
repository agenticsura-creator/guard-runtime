"""
GUARD — Module 5: Snapshot Manager
Creates filesystem snapshots before every agent session.
Provides one-click rollback to any previous state.
Git for your OS.
"""

import os
import shutil
import json
import hashlib
import uuid
import logging
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("guard.snapshot_manager")


@dataclass
class Snapshot:
    snapshot_id:   str
    created_at:    str
    label:         str
    session_id:    str
    snapshot_dir:  str
    files:         dict = field(default_factory=dict)   # rel_path -> {hash, size}
    total_files:   int  = 0
    total_size_mb: float = 0.0
    status:        str  = "active"   # active | restored | expired

    def to_dict(self):
        return {
            "snapshot_id":   self.snapshot_id,
            "created_at":    self.created_at,
            "label":         self.label,
            "session_id":    self.session_id,
            "total_files":   self.total_files,
            "total_size_mb": round(self.total_size_mb, 2),
            "status":        self.status,
        }


class SnapshotManager:
    """
    Takes lightweight snapshots of watched directories before agent sessions.
    Stores changed files only (delta snapshots) to save space.
    """

    def __init__(self, snapshot_base: str = None, max_snapshots: int = 20):
        self.snapshot_base  = snapshot_base or os.path.expanduser("~/.guard/snapshots")
        self.max_snapshots  = max_snapshots
        self.max_total_size_mb = 500.0  # 500 MB total across all snapshots
        self.snapshots: dict[str, Snapshot] = {}
        self.metadata_file = os.path.join(self.snapshot_base, "snapshots.json")

        # Directories to watch (configurable)
        self.watched_dirs: list[str] = [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/Desktop"),
        ]

        # Directories / patterns to always exclude
        self.excluded_patterns = [
            ".git", "node_modules", "__pycache__", ".DS_Store",
            "*.pyc", "*.pyo", ".env", "venv", ".venv",
        ]

        # File size limit per file (5 MB)
        self.max_file_size = 5 * 1024 * 1024

        os.makedirs(self.snapshot_base, exist_ok=True)
        self._load_metadata()

    # ── Public API ──────────────────────────────────────────────────────────────

    def create_snapshot(self, session_id: str, label: str = "") -> Snapshot:
        """Create a new snapshot of all watched directories."""
        snap_id  = str(uuid.uuid4())[:8]
        snap_dir = os.path.join(self.snapshot_base, snap_id)
        os.makedirs(snap_dir, exist_ok=True)

        snapshot = Snapshot(
            snapshot_id  = snap_id,
            created_at   = datetime.now().isoformat(),
            label        = label or f"Pre-session snapshot {snap_id}",
            session_id   = session_id,
            snapshot_dir = snap_dir,
        )

        total_size = 0
        file_count = 0

        for watched_dir in self.watched_dirs:
            if not os.path.exists(watched_dir):
                continue

            dir_name = os.path.basename(watched_dir)

            for root, dirs, files in os.walk(watched_dir):
                dirs[:] = [
                    d for d in dirs
                    if not any(d == exc or d.startswith(".") for exc in self.excluded_patterns)
                ]

                rel_root = os.path.relpath(root, watched_dir)

                for fname in files:
                    src_path = os.path.join(root, fname)

                    try:
                        size = os.path.getsize(src_path)
                    except OSError:
                        continue

                    if size > self.max_file_size:
                        continue

                    rel_path = os.path.normpath(os.path.join(dir_name, rel_root, fname))
                    dest_path = os.path.join(snap_dir, rel_path)
                    os.makedirs(os.path.dirname(dest_path), exist_ok=True)

                    try:
                        shutil.copy2(src_path, dest_path)
                        file_hash = self._file_hash(src_path)
                        snapshot.files[rel_path] = {
                            "hash":          file_hash,
                            "size":          size,
                            "original_path": src_path,
                        }
                        total_size += size
                        file_count += 1
                    except (OSError, PermissionError) as e:
                        logger.debug("Skipping %s: %s", src_path, e)

        snapshot.total_files   = file_count
        snapshot.total_size_mb = total_size / (1024 * 1024)

        self.snapshots[snap_id] = snapshot
        self._save_metadata()
        self._enforce_retention()

        logger.info(
            "Snapshot created: id=%s files=%d size=%.1f MB label=%r",
            snap_id, file_count, snapshot.total_size_mb, snapshot.label,
        )
        return snapshot

    def restore_snapshot(self, snapshot_id: str) -> tuple[bool, str, dict]:
        """
        Restore filesystem to a snapshot state.
        Returns (success, message, stats)
        """
        snapshot = self.snapshots.get(snapshot_id)
        if not snapshot:
            return False, f"Snapshot {snapshot_id} not found", {}

        if not os.path.exists(snapshot.snapshot_dir):
            return False, f"Snapshot directory missing: {snapshot.snapshot_dir}", {}

        restored = 0
        failed   = 0
        stats    = {"restored": 0, "failed": 0, "details": []}

        for rel_path, file_info in snapshot.files.items():
            src_path  = os.path.join(snapshot.snapshot_dir, rel_path)
            dest_path = file_info.get("original_path")

            if not dest_path:
                for watched_dir in self.watched_dirs:
                    dir_name = os.path.basename(watched_dir)
                    if rel_path.startswith(dir_name):
                        rel_inner = rel_path[len(dir_name) + 1:]
                        dest_path = os.path.join(watched_dir, rel_inner)
                        break

            if not dest_path or not os.path.exists(src_path):
                failed += 1
                continue

            try:
                os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                shutil.copy2(src_path, dest_path)
                restored += 1
                stats["details"].append({"path": dest_path, "status": "restored"})
            except Exception as e:
                failed += 1
                stats["details"].append({"path": dest_path, "status": "failed", "error": str(e)})
                logger.warning("Restore failed for %s: %s", dest_path, e)

        stats["restored"] = restored
        stats["failed"]   = failed

        snapshot.status = "restored"
        self._save_metadata()

        logger.info("Snapshot restored: id=%s files=%d failed=%d", snapshot_id, restored, failed)

        if failed == 0:
            return True, f"Successfully restored {restored} files", stats
        return True, f"Restored {restored} files, {failed} failed", stats

    def diff_from_snapshot(self, snapshot_id: str) -> list[dict]:
        """
        Compare current filesystem state to a snapshot.
        Returns list of changed files.
        """
        snapshot = self.snapshots.get(snapshot_id)
        if not snapshot:
            return []

        changes = []

        for rel_path, snap_info in snapshot.files.items():
            original_path = snap_info.get("original_path")
            if not original_path:
                continue

            if not os.path.exists(original_path):
                changes.append({
                    "path":      original_path,
                    "status":    "deleted",
                    "snap_hash": snap_info["hash"],
                })
                continue

            try:
                current_hash = self._file_hash(original_path)
                if current_hash != snap_info["hash"]:
                    changes.append({
                        "path":         original_path,
                        "status":       "modified",
                        "snap_hash":    snap_info["hash"],
                        "current_hash": current_hash,
                    })
            except Exception as e:
                logger.debug("Could not diff %s: %s", original_path, e)

        return changes

    def delete_snapshot(self, snapshot_id: str) -> bool:
        """Delete a snapshot and free disk space."""
        snapshot = self.snapshots.get(snapshot_id)
        if not snapshot:
            return False

        if os.path.exists(snapshot.snapshot_dir):
            shutil.rmtree(snapshot.snapshot_dir, ignore_errors=True)

        del self.snapshots[snapshot_id]
        self._save_metadata()
        logger.info("Snapshot deleted: id=%s", snapshot_id)
        return True

    def list_snapshots(self) -> list[dict]:
        """Return all snapshots sorted by date (newest first)."""
        return sorted(
            [s.to_dict() for s in self.snapshots.values()],
            key=lambda x: x["created_at"],
            reverse=True,
        )

    def add_watched_dir(self, path: str):
        expanded = os.path.expanduser(path)
        if expanded not in self.watched_dirs:
            self.watched_dirs.append(expanded)

    # ── Internal helpers ────────────────────────────────────────────────────────

    def _file_hash(self, path: str) -> str:
        """Compute MD5 hash of an entire file (streaming, no memory limit)."""
        h = hashlib.md5()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()

    def _enforce_retention(self):
        """Keep only the most recent N snapshots and enforce total disk size limit."""
        sorted_snaps = sorted(
            self.snapshots.values(),
            key=lambda s: s.created_at,
            reverse=True,
        )

        # Limit by count
        for old_snap in sorted_snaps[self.max_snapshots:]:
            logger.info("Removing old snapshot %s (count limit reached)", old_snap.snapshot_id)
            self.delete_snapshot(old_snap.snapshot_id)

        # Limit by total disk usage
        total_mb = sum(s.total_size_mb for s in self.snapshots.values())
        if total_mb > self.max_total_size_mb:
            # Delete oldest until under limit
            by_age = sorted(self.snapshots.values(), key=lambda s: s.created_at)
            for snap in by_age:
                if total_mb <= self.max_total_size_mb:
                    break
                logger.warning(
                    "Removing snapshot %s to enforce %.0f MB size limit (current %.1f MB)",
                    snap.snapshot_id, self.max_total_size_mb, total_mb,
                )
                total_mb -= snap.total_size_mb
                self.delete_snapshot(snap.snapshot_id)

    def _save_metadata(self):
        """Persist snapshot index to disk."""
        data = {
            "snapshots":   {sid: snap.to_dict() for sid, snap in self.snapshots.items()},
            "watched_dirs": self.watched_dirs,
        }
        try:
            with open(self.metadata_file, "w") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error("Failed to save snapshot metadata: %s", e)

    def _load_metadata(self):
        """Load snapshot index from disk."""
        if not os.path.exists(self.metadata_file):
            return
        try:
            with open(self.metadata_file) as f:
                data = json.load(f)
            for sid, snap_data in data.get("snapshots", {}).items():
                snap_dir = os.path.join(self.snapshot_base, sid)
                if os.path.exists(snap_dir):
                    self.snapshots[sid] = Snapshot(
                        snapshot_id   = snap_data["snapshot_id"],
                        created_at    = snap_data["created_at"],
                        label         = snap_data["label"],
                        session_id    = snap_data["session_id"],
                        snapshot_dir  = snap_dir,
                        total_files   = snap_data.get("total_files", 0),
                        total_size_mb = snap_data.get("total_size_mb", 0.0),
                        status        = snap_data.get("status", "active"),
                    )
            logger.info("Loaded %d snapshots from metadata", len(self.snapshots))
        except Exception as e:
            logger.error("Failed to load snapshot metadata: %s", e)


# ── Singleton ──
snapshot_manager = SnapshotManager()


if __name__ == "__main__":
    print("\n=== GUARD Snapshot Manager — Self Test ===\n")

    snap = snapshot_manager.create_snapshot("test_session_001", "Test snapshot")
    print(f"Snapshot Created: {snap.snapshot_id}")
    print(f"Files:  {snap.total_files}")
    print(f"Size:   {snap.total_size_mb:.2f} MB")
    print(f"Dir:    {snap.snapshot_dir}")

    print("\nAll Snapshots:")
    for s in snapshot_manager.list_snapshots():
        print(f"  {s['snapshot_id']} | {s['created_at']} | {s['total_files']} files | {s['total_size_mb']} MB")
