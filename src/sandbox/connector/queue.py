"""EscalationQueue — the cross-process bus, backed by the folder itself.

The connector is N processes (hook subprocess, MCP server, approver terminal,
maybe a dashboard). No in-memory dict can coordinate them, so the folder is
the source of truth. Atomicity comes from NTFS-atomic ``os.replace`` (write to
``tmp/`` then move into place) and ``workspace.take`` for claiming.

Request lifecycle:  pending/  --claim-->  claimed/  --finish-->  done/ (+ out/)
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any

from sandbox.connector.layout import FolderLayout


# SEC-26: a request id becomes a file name, so it is validated against a strict
# pattern inside every queue method (not only at the API routes). Ids minted by
# `submit` are 16 hex digits; hand-written ids in tests and tools are short words.
_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


def valid_request_id(request_id: object) -> bool:
    return isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id) is not None


def _require_id(request_id: object) -> str:
    if not valid_request_id(request_id):
        raise ValueError("malformed request id")
    return request_id  # type: ignore[return-value]


class StillClaimed(OSError):
    """A request could not be returned to pending. Nothing ran, but nobody can answer it now."""


def open_claims(layout: FolderLayout):
    """A completed decision can outlive a failed unlink of its claim."""
    from sandbox.connector.signing import verify_record
    from sandbox.connector.workspace import _read

    for path in layout.claimed_dir.glob("*.json"):
        try:
            done = json.loads(_read(layout.done_dir / path.name))
            if (isinstance(done, dict) and done.get("request_id") == path.stem
                    and done.get("decision") in ("approved", "denied", "deny", "refused")
                    and verify_record(done)):
                continue
        except (OSError, ValueError, TypeError, RuntimeError):
            pass
        yield path


class EscalationQueue:
    def __init__(self, layout: FolderLayout) -> None:
        self._layout = layout
        layout.ensure_dirs()

    # --- writing ---------------------------------------------------------
    def _atomic_write(self, dest: Path, obj: dict[str, Any]) -> None:
        tmp = self._layout.tmp_dir / f"{uuid.uuid4().hex}.tmp"
        try:
            tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, dest)  # atomic on the same volume
        except OSError:
            tmp.unlink(missing_ok=True)
            raise

    def submit(self, record: dict[str, Any]) -> str:
        call = getattr(self._layout, "hook_call", None)
        if not call or not call.request_id:
            return self._submit(record)

        from sandbox.connector import sessions, workspace

        # A persistent binding is also the publication receipt. Looking just
        # in pending/ races claim, dual release, completion and cleanup.
        layout = self._layout
        record["request_id"] = call.request_id
        path = sessions._binding_path(workspace.storage(layout.root), layout, call.request_id)
        workspace._directory(path.parent)
        with workspace.exclusive(path.with_suffix(".lock")):
            if workspace._present(path):
                from sandbox.connector.policy_versions import current_version
                record["policy_version"] = current_version(layout)
                sessions.bind_request(layout, record, save=False)
                expected = json.loads(workspace._read(path))["digest"]
                if expected != sessions._request_digest(record):
                    raise workspace.WorkspaceError("Approval binding changed. Start a fresh call.")
                return call.request_id
            if self.status(call.request_id) != "unknown":
                raise workspace.WorkspaceError("Existing request has no binding.")
            return self._submit(record)

    def _submit(self, record: dict[str, Any]) -> str:
        """Enqueue a request. Returns its request_id (minted if absent)."""
        request_id = _require_id(record.get("request_id") or uuid.uuid4().hex[:16])
        record["request_id"] = request_id
        record.setdefault("created_at", time.time())
        # Which policy version escalated it; copied into the signed done-record.
        try:
            from sandbox.connector.policy_versions import current_version

            record["policy_version"] = current_version(self._layout)
        except Exception:  # noqa: BLE001 — bookkeeping must never block an escalation
            pass
        if self._layout.pin or self._layout.tree_id:
            from sandbox.connector.sessions import bind_request
            bind_request(self._layout, record)
        self._atomic_write(self._layout.pending_dir / f"{request_id}.json", record)
        ident = record.get("identity", {}) or {}
        who = ident.get("agent_type", record.get("origin", "agent"))
        risk = (record.get("risk", {}) or {}).get("score", "?")
        self._activity(
            f"ESCALATED  {request_id}  [{who}]  risk={risk}  "
            f"{record.get('command') or record.get('path') or record.get('url') or ''}"
        )
        # Best-effort desktop notification after the pending file is in place.
        try:
            from sandbox.connector.notify import notify_wait

            notify_wait(self._layout, record, where="watch")
        except Exception:  # noqa: BLE001 -- notification must never block
            pass
        return request_id

    def _activity(self, line: str) -> None:
        """Append a human-readable line to .sandbox/logs/activity.log.

        This is the friendly, grep-able companion to the machine-readable audit
        chain — it lives in the obvious place (logs/) so nothing looks empty.
        Best-effort: never breaks the queue.
        """
        try:
            from sandbox.connector import scrub

            if scrub.enabled(self._layout):
                line = scrub.scrub_text(line)
        except Exception:  # noqa: BLE001 — logging must never break the queue
            pass
        try:
            self._layout.logs_dir.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            with open(self._layout.logs_dir / "activity.log", "a", encoding="utf-8") as f:
                f.write(f"[{stamp}] {line}\n")
        except OSError:
            pass

    # --- reading ---------------------------------------------------------
    @staticmethod
    def _read(path: Path) -> dict[str, Any] | None:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def list_pending(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for f in sorted(self._layout.pending_dir.glob("*.json")):
            rec = self._read(f)
            if rec is not None:
                out.append(rec)
        out.sort(key=lambda r: r.get("created_at", 0.0))
        return out

    def get(self, request_id: str) -> dict[str, Any] | None:
        """Return the merged view of a request across all stages."""
        if not valid_request_id(request_id):
            return None
        for d in (self._layout.done_dir, self._layout.claimed_dir, self._layout.pending_dir):
            rec = self._read(d / f"{request_id}.json")
            if rec is not None:
                return rec
        return None

    def status(self, request_id: str) -> str:
        if not valid_request_id(request_id):
            return "unknown"
        if (self._layout.done_dir / f"{request_id}.json").exists():
            return "done"
        if (self._layout.claimed_dir / f"{request_id}.json").exists():
            return "claimed"
        if (self._layout.pending_dir / f"{request_id}.json").exists():
            return "pending"
        return "unknown"

    # --- claiming / finishing -------------------------------------------
    def claim(self, request_id: str, reviewer_id: str, *, old: bool = False) -> dict[str, Any] | None:
        """Atomically move pending -> claimed. None if we lost the race, or if the request can't be
        read or marked: then it is pending again, unchanged. *old* takes it from the folder that
        earlier versions used."""
        from sandbox.connector.workspace import put_back, take

        if not valid_request_id(request_id):
            return None
        name = f"{request_id}.json"
        src = (self._layout.base / "pending" if old else self._layout.pending_dir) / name
        dst = self._layout.claimed_dir / name
        if not take(src, dst, self._layout.escalations_dir / "claim.lock"):
            return None
        try:
            if (self._layout.done_dir / name).exists():
                raise ValueError("a copy of this request was answered already")
            rec = json.loads(dst.read_text(encoding="utf-8"))
            rec.update(reviewer_id=reviewer_id, claimed_at=time.time())
            self._atomic_write(dst, rec)
            return rec
        except (OSError, ValueError, AttributeError, RecursionError):
            put_back(dst, src)
            return None

    def release(self, request_id: str, record: dict[str, Any]) -> None:
        """Put a claimed request back in pending/ (dual control: after the first
        of two approvals), with its updated record."""
        _require_id(request_id)
        record = {k: v for k, v in record.items() if k not in ("reviewer_id", "claimed_at")}
        claimed = self._layout.claimed_dir / f"{request_id}.json"
        pending = self._layout.pending_dir / claimed.name
        written = False
        for attempt in range(20):
            try:
                if not written:
                    self._atomic_write(claimed, record)
                    written = True
                os.replace(claimed, pending)
                return
            except OSError as exc:
                if attempt == 19:
                    raise StillClaimed(f"Request {request_id} is still claimed. "
                                       f"Could not return it to pending: {exc}") from exc
                time.sleep(0.05)

    def finish(self, request_id: str, result: dict[str, Any]) -> None:
        """Write the terminal done-record (+ human-readable out/ text).

        Every terminal record is cryptographically signed here — the single
        chokepoint all approver paths (CLI, watch, API) flow through — binding
        the approver's identity to the decision (non-repudiation). Best-effort:
        a signing failure must never break the approval loop.
        """
        _require_id(request_id)
        result.setdefault("request_id", request_id)
        result.setdefault("decided_at", time.time())
        # Canary scan on RAW broker output BEFORE scrubbing: a canary in the
        # output sets taint so later network calls are escalated.
        try:
            _cf = self._layout.state_dir / "canaries.json"
            if _cf.is_file():
                import json as _json
                _canaries = _json.loads(_cf.read_text(encoding="utf-8"))
                _raw = str(result.get("stdout", "")) + str(result.get("stderr", ""))
                if _raw:
                    from sandbox.connector.exfil_scan import scan_text as _scan
                    _hit = _scan(_raw[:256*1024], _canaries)
                    if _hit is not None:
                        from sandbox.connector.worktrees import write_taint
                        write_taint(self._layout, {
                            "ts": time.time(),
                            "canary_name": _hit.get("canary_name", "unknown"),
                            "encoding": _hit.get("encoding", "unknown"),
                            "tool": result.get("tool_name", ""),
                            "source": "broker_output",
                        })
        except Exception:  # noqa: BLE001 — never break the approval loop
            pass
        # Secrets in the output are replaced before anything is written, so the
        # done-record, the out/ text and what the agent is handed back match.
        try:
            from sandbox.connector import scrub

            if scrub.enabled(self._layout) and scrub.scrub_fields(result, scrub.OUTPUT_FIELDS):
                result["secrets_redacted"] = True
        except Exception:  # noqa: BLE001 — never break the approval loop
            pass
        try:
            from sandbox.connector.signing import sign_record

            sign_record(self._layout, result.get("reviewer_id", "cli"), result)
        except Exception:  # noqa: BLE001 — signing is additive, never load-bearing
            pass
        self._atomic_write(self._layout.done_dir / f"{request_id}.json", result)

        decision = str(result.get("decision") or result.get("state") or "decided").upper()
        exit_code = result.get("exit_code")
        exit_str = f"  exit={exit_code}" if exit_code is not None else ""
        self._activity(
            f"{decision:<9}  {request_id}  by {result.get('reviewer_id', '?')}"
            f"{exit_str}  {result.get('command', '')}"
        )

        # broker_out-compatible text for humans / grep.
        out_path = self._layout.out_dir / f"{request_id}.txt"
        state = result.get("state", result.get("decision", "unknown"))
        if result.get("state") == "executed" or result.get("decision") == "approved":
            text = (
                f"EXIT_CODE: {result.get('exit_code')}\n"
                f"--- STDOUT ---\n{result.get('stdout', '')}\n"
                f"--- STDERR ---\n{result.get('stderr', '')}\n"
            )
        else:
            text = f"STATUS: {str(state).upper()}\nREASON: {result.get('reason', '')}\n"
        try:
            out_path.write_text(text, encoding="utf-8")
        except OSError:
            pass

        # T16 F-2: emit an alert on refusal (SCRIPT_CHANGED, SHELL_UNAVAILABLE)
        # after signing, best-effort like every other alert emit.
        if result.get("state") == "refused":
            try:
                from sandbox.connector import alerts

                session_id = ""
                try:
                    session_file = self._layout.base / "session.json"
                    session_id = json.loads(
                        session_file.read_text(encoding="utf-8")
                    ).get("session_id", "")
                except (OSError, ValueError):
                    pass
                alerts.emit(self._layout, session_id, result)
            except Exception:  # noqa: BLE001 — alert is best-effort
                pass

        # Clean up the claimed marker if present.
        claimed = self._layout.claimed_dir / f"{request_id}.json"
        if claimed.exists():
            try:
                claimed.unlink()
            except OSError:
                pass

    # --- waiting ---------------------------------------------------------
    async def wait(
        self, request_id: str, timeout: float, poll_interval: float = 0.1
    ) -> dict[str, Any] | None:
        """Block until a done-record appears, or *timeout* elapses.

        Polling one known filename beats a filesystem watcher here: it is
        immune to missed-event/buffer-overflow edge cases under heavy churn.
        """
        if not valid_request_id(request_id):
            return None
        deadline = time.monotonic() + timeout
        done_path = self._layout.done_dir / f"{request_id}.json"
        while True:
            rec = self._read(done_path)
            if rec is not None or time.monotonic() >= deadline:
                return rec
            await asyncio.sleep(poll_interval)
