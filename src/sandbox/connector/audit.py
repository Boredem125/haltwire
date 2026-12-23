"""FolderAudit — cross-process safe chained append without in-memory state.

Takes an advisory lock on `.sandbox/audit/.lock`, reads the last line of
`<session_id>/records.jsonl` for chain state, appends a new record, fsync,
then releases. Multiple processes coordinate via the file system alone.
"""
from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

from sandbox.audit.chain import HashChain
from sandbox.models.audit import AuditRecord


class _LockTimeout(TimeoutError):
    pass


def _record_failure(audit_dir: Path, exc: Exception) -> None:
    # Keep this outside the audit directory so a damaged log directory can be reported.
    try:
        state = audit_dir.parent / "state"
        state.mkdir(exist_ok=True)
        name = "audit_busy.txt" if isinstance(exc, _LockTimeout) else "audit_error.txt"
        (state / name).write_text(
            f"{time.strftime('%Y-%m-%d %H:%M:%S')} {type(exc).__name__}", encoding="utf-8"
        )
    except OSError:
        pass  # Storage itself may be unavailable. Preserve the original exception.


def audit_error(audit_dir: Path) -> str:
    try:
        return (audit_dir.parent / "state" / "audit_error.txt").read_text(encoding="utf-8") or "write failed"
    except FileNotFoundError:
        try:
            busy = audit_dir.parent / "state" / "audit_busy.txt"
            if time.time() - busy.stat().st_mtime < 60:
                return "audit lock timed out"
        except FileNotFoundError:
            pass
        except OSError:
            return "cannot read audit health"
        return ""
    except (OSError, ValueError):
        return "cannot read audit health"


class FolderAudit:
    """Append-only audit log with cross-process coordination via the file system."""

    def __init__(self, audit_dir: Path, session_id: str = ""):
        self.audit_dir = Path(audit_dir)
        self.session_id = session_id or "default"
        self.lock_file = self.audit_dir / ".lock"
        self.records_file = self.audit_dir / self.session_id / "records.jsonl"

        # Ensure directories exist
        try:
            (self.audit_dir / self.session_id).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            _record_failure(self.audit_dir, exc)
            raise

    def append(self, record: dict[str, Any]) -> None:
        """Atomically append a record to the audit log with chain integrity.

        Acquires a lock, loads the current chain state from disk, computes
        the next hash, appends, fsync, then releases.
        """
        try:
            self._with_lock(self._append_locked, record)
        except Exception as exc:
            _record_failure(self.audit_dir, exc)
            raise

    def _with_lock(self, fn, *args, **kwargs):
        # Keep the inode stable. Closing the descriptor or process releases the lock.
        with self.lock_file.open("a+b") as lock:
            lock.seek(0)
            deadline = time.monotonic() + 1
            while True:
                try:
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EDEADLK):
                        raise
                    if time.monotonic() >= deadline:
                        raise _LockTimeout("Could not acquire audit lock after 1s") from exc
                    time.sleep(0.01)
            return fn(*args, **kwargs)

    def _append_locked(self, record: dict[str, Any]) -> None:
        """Append under lock. Caller holds the lock."""
        try:
            chain, needs_newline = self._load_chain()
        except json.JSONDecodeError as exc:
            chain = self._recover_torn_tail(exc)
            needs_newline = False
        chained = self._chained(record, chain)

        # Append to records.jsonl
        with open(self.records_file, "a", encoding="utf-8") as f:
            if needs_newline:
                f.write("\n")
            f.write(json.dumps(chained) + "\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            (self.audit_dir.parent / "state" / "audit_busy.txt").unlink(missing_ok=True)
        except OSError:
            pass

    @staticmethod
    def _chained(record: dict[str, Any], chain: HashChain) -> dict[str, Any]:
        encoded = json.dumps(record, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return {**record, "previous_hash": chain.current_hash, "chain_length": chain.chain_length + 1,
                "record_hash": hashlib.sha256(encoded).hexdigest()}

    def _recover_torn_tail(self, exc: json.JSONDecodeError) -> HashChain:
        """Under lock, replace only a truncated final JSON object, preserving its bytes."""
        raw = self.records_file.read_bytes()
        prefix, newline, tail = raw.rpartition(b"\n")
        rest = exc.doc[exc.pos:]
        incomplete = (not rest or exc.msg.startswith("Unterminated string")
                      or any(word.startswith(rest) for word in ("true", "false", "null"))
                      or re.fullmatch(r"u[0-9a-fA-F]{0,3}|-|\d*[eE][+-]?|\.", rest))
        if not tail.startswith(b"{") or not incomplete:
            raise exc
        prior = verify_records_bytes(prefix)
        if not prior["ok"] and not prior.get("torn_records"):
            raise ValueError("invalid chain before torn record") from exc
        chain = HashChain(previous_hash=prior["head_hash"], chain_length=prior["records"])
        recovery = self._chained({"event": "audit_tail_recovered",
                                  "torn_bytes_b64": base64.b64encode(tail).decode("ascii")}, chain)
        # Never truncate in place. A second crash must leave the old bytes or
        # the complete recovery record available to the next writer.
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.records_file.parent, delete=False) as out:
                tmp = Path(out.name)
                out.write(prefix)
                out.write(newline)
                out.write(json.dumps(recovery).encode() + b"\n")
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, self.records_file)
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
        _record_failure(self.audit_dir, exc)
        return HashChain(previous_hash=recovery["record_hash"], chain_length=recovery["chain_length"])

    def _load_chain(self) -> tuple[HashChain, bool]:
        """Read one complete tail record. Only a new or empty log starts at genesis."""
        try:
            stream = self.records_file.open("rb")
        except FileNotFoundError:
            if self.records_file.is_symlink():
                raise
            return HashChain(previous_hash="", chain_length=0), False

        with stream:
            pos = stream.seek(0, os.SEEK_END)
            if not pos:
                return HashChain(previous_hash="", chain_length=0), False
            chunks = []
            while pos:
                size = min(pos, 8192)
                pos -= size
                stream.seek(pos)
                chunk = stream.read(size)
                if len(chunk) != size:
                    raise OSError("short audit read")
                if not chunks:
                    needs_newline = not chunk.endswith(b"\n")
                    chunk = chunk.rstrip()
                    if not chunk:
                        continue
                start = chunk.rfind(b"\n")
                chunks.append(chunk[start + 1:])
                if start >= 0:
                    break
        if not chunks:
            raise ValueError("missing audit record")
        record = json.loads(b"".join(reversed(chunks)).decode("utf-8"))
        if not isinstance(record, dict):
            raise ValueError("invalid audit record")
        length = record.get("chain_length")
        digest = record.get("record_hash")
        body = {k: v for k, v in record.items() if k not in CHAIN_FIELDS}
        encoded = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if (type(length) is not int or length < 1 or digest != hashlib.sha256(encoded).hexdigest()
                or not isinstance(record.get("previous_hash"), str)):
            raise ValueError("invalid audit tail")
        return HashChain(previous_hash=digest, chain_length=length), needs_newline

    def verify_chain(self) -> tuple[bool, str]:
        """Verify this session's chain: links AND each record's own hash.

        Returns (is_valid, message). See verify_records_bytes.
        """
        if not self.records_file.exists():
            return True, "No records"
        try:
            result = verify_records_bytes(self.records_file.read_bytes())
        except OSError as e:
            return False, f"Verification failed: {e}"
        return result["ok"], result["message"]

    def list_records(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return the last N records from the audit log."""
        if not self.records_file.exists():
            return []

        records = []
        try:
            with open(self.records_file, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        try:
                            records.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
        except OSError:
            pass

        return records[-limit:]


# Fields FolderAudit.append adds; record_hash covers everything else.
CHAIN_FIELDS = ("previous_hash", "chain_length", "record_hash")


def verify_records_bytes(data: bytes) -> dict[str, Any]:
    """Re-verify one ``records.jsonl``: the links between records and each
    record's own hash, so editing a record's content is caught even when the
    links are left intact.

    Returns {"ok", "message", "records", "head_hash"}. Deleting the *last*
    records (or rewriting the last one with its hash) is not detectable from
    the file alone: compare ``head_hash`` with one recorded elsewhere (e.g.
    ``sandbox verify --expect-head``, or an evidence pack's manifest).
    """
    prev, length = "", 0
    torn = []
    for i, raw in enumerate(data.split(b"\n"), start=1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"ok": False, "message": f"line {i}: not valid JSON", "records": length, "head_hash": prev}
        if not isinstance(rec, dict):
            return {"ok": False, "message": f"line {i}: not a JSON object", "records": length, "head_hash": prev}
        if rec.get("previous_hash") != prev:
            return {"ok": False, "message": f"line {i}: chain broken (previous_hash does not match line before)",
                    "records": length, "head_hash": prev}
        if rec.get("chain_length") != length + 1:
            return {"ok": False, "records": length, "head_hash": prev,
                    "message": f"line {i}: chain_length is {rec.get('chain_length')}, expected {length + 1}"}
        body = {k: v for k, v in rec.items() if k not in CHAIN_FIELDS}
        computed = hashlib.sha256(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()
        if rec.get("record_hash") != computed:
            return {"ok": False, "message": f"line {i}: record content does not match its record_hash",
                    "records": length, "head_hash": prev}
        prev, length = computed, length + 1
        if rec.get("event") == "audit_tail_recovered":
            torn.append(i)
    if torn:
        return {"ok": False, "message": f"torn audit write recovered at lines {torn}",
                "records": length, "head_hash": prev, "torn_records": torn}
    return {"ok": True, "message": f"chain valid ({length} records)", "records": length, "head_hash": prev}


def session_ids(audit_dir: Path) -> list[str]:
    """Every session that has an audit chain under ``audit_dir``."""
    audit_dir = Path(audit_dir)
    if not audit_dir.is_dir():
        return []
    return sorted(p.name for p in audit_dir.iterdir() if (p / "records.jsonl").is_file())
