"""FolderRecorder — content-addressed blob storage for file originals.

Subclasses SessionRecorder with `.sandbox/originals/by-hash/<ab>/<sha256>` for
deduplication, collision-free naming, and fast restore. Keeps a `.sandbox/originals/index.jsonl`
timeline of all snapshots per session.

PreToolUse snapshots edit targets to preserve their state *before* the agent's
change; PostToolUse re-hashes to detect and finalize modifications.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from sandbox.connector.file_scan import FileStat, SessionRecorder


PROJECT_LIMIT = 100 * 1024**2
TOTAL_LIMIT = 1024**3
FREE_RESERVE = 500 * 1024**2


def _usage(originals: Path) -> int:
    """Only count stored blobs, including any interrupted writes. Never walk the checkout."""
    total = 0
    for bucket in originals.iterdir():
        if bucket.name == "tmp" or re.fullmatch("[0-9a-f]{2}", bucket.name):
            if bucket.is_symlink() or bucket.is_junction():
                raise OSError("redirected backup folder")
            # On Windows directory entries already carry the size.
            with os.scandir(bucket) as entries:
                total += sum(p.stat(follow_symlinks=False).st_size for p in entries)
    return total


_USAGE_FILE = "backup-usage.json"
_PROJECT_ID = re.compile("[0-9a-f]{64}")


# None reserves the cap for an unreadable project and forces a retry on the next write.
_Usage = dict[str, int | None]


def _total(projects: _Usage) -> int:
    return sum(PROJECT_LIMIT if size is None else size for size in projects.values())


def _cached_usage(path: Path) -> _Usage:
    """Discard the entire cache if a count or the aggregate is inconsistent."""
    from sandbox.connector.workspace import _read

    try:
        data = json.loads(_read(path))
        projects = data["projects"]
        if (isinstance(projects, dict) and type(data["total"]) is int
                and all(_PROJECT_ID.fullmatch(k) and (v is None or type(v) is int and v >= 0)
                        for k, v in projects.items())
                and data["total"] == _total(projects)):
            return projects
    except (FileNotFoundError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return {}


def _save_usage(store: Path, projects: _Usage) -> None:
    tmp = store / "backup-usage.tmp"
    tmp.unlink(missing_ok=True)
    with tmp.open("x", encoding="utf-8") as out:
        json.dump({"projects": projects, "total": _total(projects)}, out)
    os.replace(tmp, store / _USAGE_FILE)


def _budget(store: Path, originals: Path, size: int) -> tuple[str, _Usage]:
    """Called under backups.lock. Only walk blobs for uncached projects."""
    from sandbox.connector.workspace import WorkspaceError, _plain

    cached = _cached_usage(store / _USAGE_FILE)
    projects: _Usage = {}
    for project in store.iterdir():
        if not _PROJECT_ID.fullmatch(project.name):
            continue
        other = project / ".sandbox" / "originals"
        try:
            for folder in (project, other.parent, other):
                _plain(folder, directory=True)
        except FileNotFoundError:
            continue  # Missing originals consume no space. Recount if they reappear.
        except (OSError, WorkspaceError):
            used = None
        else:
            used = cached.get(project.name)
            if used is None:
                try:
                    used = _usage(other)
                except OSError:
                    # No trustworthy count. Charge the full per-project allowance.
                    used = None
        projects[project.name] = used

    current = originals.parent.parent.name
    used = projects.get(current)
    if used is None:
        raise OSError("unreadable backup directory")
    if used + size > PROJECT_LIMIT:
        skipped = "project backup limit reached"
    elif _total(projects) + size > TOTAL_LIMIT:
        skipped = "total backup limit reached"
    elif shutil.disk_usage(originals).free - size < FREE_RESERVE:
        skipped = "insufficient free space (500 MiB reserve)"
    else:
        projects[current] = used + size
        return "", projects  # Publish these counts only after the blob is stored.
    if projects != cached:
        _save_usage(store, projects)
    return skipped, projects


def last_snapshot(layout, name: str) -> dict:
    """Return the last intact pre-edit record, preserving skips and flagging any damaged tail."""
    path = layout.originals_dir / "index.jsonl"
    match = {}
    target = layout.root / name
    if path.is_file():
        with path.open("rb") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    item = json.loads(line.decode("utf-8"))
                    if not isinstance(item, dict) or not isinstance(item.get("rel_path"), str):
                        raise ValueError("invalid snapshot")
                    if item.get("original_hash") and not item.get("backup_skipped"):
                        sha = item.get("sha256")
                        if not isinstance(sha, str) or not re.fullmatch("[0-9a-f]{64}", sha):
                            raise ValueError("invalid snapshot digest")
                except (ValueError, RecursionError):
                    # A subsequent intact pre-edit record for THIS file supersedes
                    # the uncertainty. A finalization record never clears it.
                    match["index_warning"] = "Damaged backup index. A newer snapshot record may be missing."
                    continue
                if "verdict" not in item and layout.root / item["rel_path"] == target:
                    match = item
    return match


def backup_warning(layout) -> str:
    try:
        return (layout.state_dir / "backup_skipped.txt").read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""
    except OSError:
        return "Could not read backup status"


class FolderRecorder(SessionRecorder):
    """Record file changes with content-addressed originals storage."""

    def __init__(
        self,
        jail_dir: str | Path,
        session_id: str = "",
        originals_dir: str | Path | None = None,
    ):
        super().__init__(jail_dir, targeted=True)
        self.session_id = session_id
        self.originals_dir = Path(originals_dir) if originals_dir else None

    def snapshot_file(self, rel_path: str, reason: str = "") -> dict[str, Any] | None:
        """Snapshot a file before an edit, preserving its original.

        Returns a record with the file's stat and hash, or None if the file
        doesn't exist or is outside the jail.

        This is called by PreToolUse for edit tools (Write, Edit, etc.) to
        preserve state before deciding whether to allow the edit.
        """
        abs_path = self._resolve_path(rel_path)
        if not abs_path or not abs_path.is_file():
            return None

        stat = self._stat_file(abs_path)
        if not stat:
            return None

        # Store in content-addressed originals if configured
        original_hash = None
        skipped = ""
        if stat.sha256 is None:
            skipped = "size limit exceeded" if stat.size > self._max_file_bytes else "hash unavailable"
        elif self.originals_dir:
            from sandbox.connector.keyhome import key_home_root
            from sandbox.connector.workspace import exclusive

            home = key_home_root()
            store = home / "automatic" if home else None
            try:
                if store and self.originals_dir.is_relative_to(store):
                    # One lock covers aggregate and per-project checks through publication.
                    with exclusive(store / "backups.lock"):
                        blob = self.originals_dir / stat.sha256[:2] / stat.sha256[2:]
                        if blob.exists():
                            original_hash = str(blob.relative_to(self.originals_dir))
                        else:
                            skipped, projects = _budget(store, self.originals_dir, stat.size)
                            if not skipped:
                                # A crash during copy or publication must force a recount,
                                # including any partial file left in originals/tmp.
                                (store / _USAGE_FILE).unlink(missing_ok=True)
                                original_hash = self._store_original(abs_path, stat.sha256)
                                if original_hash:
                                    _save_usage(store, projects)
                else:
                    original_hash = self._store_original(abs_path, stat.sha256)
            except OSError:
                original_hash = None
                skipped = "backup storage unavailable"
            if not original_hash and not skipped:
                skipped = "backup failed or file changed during snapshot"

        return {
            "timestamp": self._timestamp(),
            "rel_path": rel_path,
            "abs_path": str(abs_path),
            "size": stat.size,
            "mtime_ns": stat.mtime_ns,
            "sha256": stat.sha256,
            "original_hash": original_hash,
            **({"backup_skipped": skipped} if skipped else {}),
            "reason": reason,
        }

    def _store_original(self, abs_path: Path, sha256: str) -> str:
        """Store file content in `originals/by-hash/<ab>/<sha256>`.

        Returns the stored path relative to originals_dir. Deduplicates by hash
        (same content, same location).
        """
        if not self.originals_dir:
            return ""

        # Two-level hierarchy: ab/sha256 where ab is first two hex chars
        subdir = self.originals_dir / sha256[:2]
        subdir.mkdir(parents=True, exist_ok=True)
        target = subdir / sha256[2:]

        # Already stored? Skip.
        if target.exists():
            return str(target.relative_to(self.originals_dir))

        # Check again in case the file changed between stat and copy.
        with abs_path.open("rb") as source:
            data = source.read(self._max_file_bytes + 1)
        if len(data) > self._max_file_bytes or hashlib.sha256(data).hexdigest() != sha256:
            return ""
        temp = self.originals_dir / "tmp"
        temp.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=temp, delete=False) as f:
            tmp = Path(f.name)
            try:
                f.write(data)
                f.close()
                os.replace(tmp, target)
            finally:
                tmp.unlink(missing_ok=True)

        return str(target.relative_to(self.originals_dir))

    def finalize_file(self, rel_path: str, reason: str = "") -> dict[str, Any]:
        """Re-stat a file after an edit to detect modifications.

        Returns a record with the new stat/hash and a 'modified' or 'unchanged' verdict.
        Called by PostToolUse to finalize the snapshot record.
        """
        abs_path = self._resolve_path(rel_path)
        record = {
            "timestamp": self._timestamp(),
            "rel_path": rel_path,
            "abs_path": str(abs_path) if abs_path else "",
            "reason": reason,
        }

        if not abs_path or not abs_path.is_file():
            record["verdict"] = "deleted"
            return record

        stat = self._stat_file(abs_path)
        if not stat:
            record["verdict"] = "inaccessible"
            return record

        record["size"] = stat.size
        record["mtime_ns"] = stat.mtime_ns
        record["sha256"] = stat.sha256
        record["verdict"] = "modified"
        return record

    def list_snapshots(self, limit: int = 100) -> list[dict[str, Any]]:
        """List recent snapshots from the index.jsonl."""
        if not self.originals_dir or not (self.originals_dir / "index.jsonl").exists():
            return []

        snapshots = []
        try:
            with open(self.originals_dir / "index.jsonl", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        try:
                            snapshots.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
        except OSError:
            pass

        return snapshots[-limit:]

    def _timestamp(self) -> str:
        """ISO timestamp for audit records."""
        import time

        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def _resolve_path(self, rel_path: str) -> Path | None:
        """Resolve rel_path within jail_dir, with containment check."""
        try:
            abs_path = (self._jail_dir / rel_path).resolve()
            jail = self._jail_dir.resolve()
            if abs_path.is_relative_to(jail):
                return abs_path
        except (ValueError, OSError):
            pass
        return None
