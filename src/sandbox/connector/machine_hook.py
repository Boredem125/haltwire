"""In-process machine hook. The launcher owns all I/O and exception reporting.

CLAUDE_PROJECT_DIR is required even on restart. Never substitute a tool's cwd
for the launch folder. A missing variable raises on start and denies tool use.
Key homes without a data-format file are the original format (1).
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from sandbox.connector import (
    hook_eval,
    keyhome,
    machine_install,
    presets,
    sessions,
    workspace,
    worktrees,
)
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import hook_wait_seconds
from sandbox.connector.workspace import (
    WorkspaceError,
    _directory,
    _plain,
    _present,
    _read,
    exclusive,
)

DATA_FORMAT: int = 1


def check_format() -> None:
    home = keyhome.key_home_root()
    if home is None:
        raise WorkspaceError("Cannot resolve the key home.")
    if _present(home):
        _plain(home, directory=True)
    marker = home / "data-format"
    if _present(marker):
        value = _read(marker)
        if not value.isascii() or not value.isdecimal():
            raise WorkspaceError("Invalid haltwire data format.")
        if int(value) > DATA_FORMAT:
            raise WorkspaceError("A newer haltwire data format is in use. Upgrade haltwire.")


def _project_hook(root: Path, agent: str) -> bool:
    """Look for the installed entry, not just the always-written Claude stub."""
    from sandbox.connector.codex_install import _is_haltwire_group
    from sandbox.connector.install import _MARKER, _SETTINGS_CANDIDATES

    files = _SETTINGS_CANDIDATES if agent == "claude" else (".codex/hooks.json",)
    for name in files:
        path = root / name
        if not _present(path):
            continue
        groups = json.loads(_read(path)).get("hooks", {}).get("PreToolUse", [])
        for group in groups:
            if agent == "codex":
                if _is_haltwire_group(group):
                    return True
            elif group.get(_MARKER) or ".sandbox/hooks/pretooluse.py" in (
                json.dumps(group).lower().replace("\\\\", "/")
            ):
                return True
    return False


class HookCall:
    """Coordinate effects of two independent judgments of one host invocation."""

    def __init__(self, layout, payload, project: bool):
        pin = layout.pin
        self.agent = pin["agent"]
        self.project = project
        uid = payload.get("tool_use_id")
        self.request_id = ""
        if isinstance(uid, str) and uid.strip():
            action = sessions.digest([payload.get("tool_name"), payload.get("tool_input")])
            self.request_id = sessions.digest([self.agent, pin["session"], pin["generation"],
                                               payload.get("agent_id"), uid, action])[:32]
        self.review_only = self.agent == "codex" and payload.get("review_only")
        self.cwd = payload.get("cwd")
        self.part = 0
        self.ran = False  # the broker ran it: a "deny" that carries the output
        self._active = None

    def check_broker(self, layout):
        # A stub written by 0.1.x delegates to its recorded package. It can
        # share after that package has been upgraded. Never import from it.
        if self.review_only:
            raise WorkspaceError("A recorded Codex review cannot request execution.")
        roots = {layout.root, layout.policy_owner.root}
        other = FolderLayout.discover(self.cwd)
        if other:
            roots.add(other.root)
        for root in roots:
            if not _project_hook(root, self.agent):
                continue
            try:
                session = json.loads(_read(root / ".sandbox/session.json"))
                src = Path(session.get("package_src") or "")
                compatible = (src.is_absolute() and not keyhome._inside(src, root)
                              and (src / "sandbox/connector/machine_hook.py").is_file())
            except (OSError, TypeError, ValueError, AttributeError):
                compatible = False
            if not compatible:
                raise WorkspaceError("Cannot share approval with an older project hook. "
                                     "Upgrade to haltwire 0.2.0 and rerun haltwire init.")
            if not self.request_id:
                raise WorkspaceError("Cannot share approval without tool_use_id. "
                                     "Update the agent and rerun haltwire init.")
        if self.project and not self.request_id:
            raise WorkspaceError("Missing tool_use_id. Update the agent and rerun haltwire init.")

    @contextmanager
    def effects(self, layout):
        """Only hold the lock for local bookkeeping, never while waiting for a human."""
        if self._active is not None:
            # A skipped backup, for example, writes its own audit record.
            yield self._active
            return
        if not self.request_id:
            yield {}
            return
        folder = _directory(workspace.storage(layout.root) / "hook-calls")
        path = folder / (self.request_id + ".json")
        with exclusive(folder / (self.request_id[:2] + ".lock")):
            data = json.loads(_read(path)) if _present(path) else {}
            before = data.copy()
            self._active = data
            try:
                yield data
            finally:
                self._active = None
            if data != before:
                worktrees.write_json(path, data)

    def grant(self, layout, fp, dual):
        """Consume one signed grant for one retry, across both handlers."""
        from sandbox.connector import tool_grants

        self.check_broker(layout)
        lock = workspace.storage(layout.root) / "tool-grants.lock"
        with exclusive(lock), self.effects(layout) as data:
            # A late hook for the original question is not a retry, even
            # if the approver has answered in the meantime.
            if "asked" in data:
                # Re-enter atomic publication for our own request, including
                # a crash between recording the intent and publishing it.
                return None, None if data["asked"] == self.request_id else data["asked"]
            if "grant" in data:
                receipt = data["grant"]
                if (receipt["fingerprint"] != fp or receipt["project"] == self.project
                        or data.get("joined") or dual and not receipt["dual"]
                        or receipt["cwd"] != self.cwd or time.time() > receipt["expires"]):
                    raise WorkspaceError("This tool approval cannot be reused.")
                data["joined"] = True
                return receipt, None
            grant = tool_grants.find_grant(layout, fp)
            if grant is not None and (not dual or grant.get("requires_dual")):
                tool_grants.consume(layout, grant["request_id"])
                data["grant"] = {
                    "fingerprint": fp, "request_id": grant["request_id"], "cwd": self.cwd,
                    "reviewer_id": grant.get("reviewer_id"), "project": self.project,
                    "dual": bool(grant.get("requires_dual")),
                    "expires": grant["decided_at"] + tool_grants.GRANT_TTL_SECONDS,
                }
                return grant, None
            pending = tool_grants.pending_for(layout, fp)
            if self.request_id:
                data["asked"] = pending or self.request_id
            return None, pending

    def once(self, layout, effect, run):
        key = sessions.digest([self.part, self.cwd, layout.consent, effect])
        with self.effects(layout) as data:
            # A host reusing an id must not suppress its own backups, rate
            # checks or audit trail. Only the other role can join once.
            if key in data and data[key]["project"] != self.project:
                return data.pop(key)["value"]
            value = run()
            data[key] = {"project": self.project, "value": value}
            return value


def update_status(layout, *, denied=False, restarted=False) -> None:
    """Tell the status line about this session. Never prints, never changes a verdict."""
    try:
        if (layout.pin["agent"] != "claude"
                or not re.fullmatch("[A-Za-z0-9-]{8,80}", layout.pin["session"])):
            return
        call = getattr(layout, "hook_call", None)
        if not denied or call.ran:
            _write_status(layout, 0, restarted)
        elif call.request_id:
            with call.effects(layout) as data:
                _write_status(layout, 0 if "blocked" in data else 1)
                data["blocked"] = True
        else:
            # Without an id the two hooks can't be matched. The machine hook counts.
            _write_status(layout, 0 if call.project else 1)
    except Exception:  # noqa: BLE001 - only a display
        pass


def _write_status(layout, denials, restarted=False):
    pin = layout.pin
    home = workspace.storage(layout.root)
    path = home / "status" / (pin["session"] + ".json")
    group = worktrees.family(layout)
    flags = worktrees._flag_paths(layout.base)
    if group:
        flags += worktrees._group_flag_paths(group)
    policy = json.loads(_read(layout.policy_file))
    preset = policy.get("preset")
    fields = {
        "format": 1, "agent": "claude", "session": pin["session"], "root": str(layout.root),
        "wait_seconds": hook_wait_seconds(policy),
        "preset": preset if preset in presets.SUMMARY else "", "blocked": 0,
        "pending_dir": str(layout.pending_dir), "freeze_files": [str(f) for f in flags],
        "hook_file": str(machine_install.dropin()), "hook_marker": "launcher.py", "updated": 0,
    }

    def changed():
        """The new content, or None if the file already says so."""
        try:
            old = json.loads(_read(path))
            blocked, updated = int(old["blocked"]), int(old["updated"])
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            old, blocked, updated = {}, 0, 0
        now = int(time.time())
        new = {**fields, "blocked": (0 if restarted else blocked) + denials, "updated": now}
        return None if {**new, "updated": updated} == old and 0 <= now - updated < 60 else new

    if changed() is None:
        return
    _directory(path.parent)
    with exclusive(home / "sessions" / (pin["key"] + ".lock")):
        new = changed()
        if new is None:
            return
        tmp = path.with_name(uuid.uuid4().hex + ".tmp")
        try:
            tmp.write_text(json.dumps(new, indent=2), encoding="utf-8")
            for wait in (0.01, 0.02, 0.05, 0.1, None):
                try:
                    os.replace(tmp, path)
                    break
                except PermissionError:  # Windows: the status line is reading it
                    if wait is None:
                        raise
                    time.sleep(wait)
        finally:
            tmp.unlink(missing_ok=True)


async def pre(agent: str, payload: dict, *, project=False) -> dict:
    """Common entry for a machine call and the cooperating project stub."""
    check_format()
    result = await sessions.pre_tool_use(agent, payload, project=project)
    if agent == "codex":
        from sandbox.connector.codex_adapter import from_claude
        return from_claude(result)
    hso = result["hookSpecificOutput"]
    reason = hso.get("permissionDecisionReason") or ""
    if hso.get("permissionDecision") == "deny" and not reason.strip():
        hso["permissionDecisionReason"] = "Haltwire could not verify this call."
    return result


async def post(payload: dict, *, project=False) -> dict:
    check_format()
    if not project and sessions.never_seen(payload):
        return {"hookSpecificOutput": {"hookEventName": payload["hook_event_name"], "additionalContext": (
            "haltwire was turned on while this call was running, so this one call was not checked. "
            "The next calls are checked.")}}
    try:
        layout = sessions.resolve_event("claude", payload)
    except (WorkspaceError, OSError, ValueError):
        # In particular cwd or the checkout itself may have disappeared.
        sessions.scan_lost_session(payload)
        raise
    layout.hook_call = HookCall(layout, payload, project)
    try:
        return await hook_eval.post_tool_use(payload, layout)
    finally:
        update_status(layout)


def decide(agent: str, raw: bytes) -> dict:
    """Return a host-native answer, or raise for the launcher's refusal path."""
    if agent not in ("claude", "codex"):
        raise WorkspaceError("Unknown agent.")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise WorkspaceError("Expected a hook event object.")
    kind = payload.get("hook_event_name")
    if kind == "PreToolUse":
        try:
            return asyncio.run(pre(agent, payload))
        except WorkspaceError as exc:
            return {"hookSpecificOutput": {"hookEventName": kind, "permissionDecision": "deny",
                                           "permissionDecisionReason": f"haltwire refuses this call: {exc}"}}
    if agent == "claude" and kind == "Notification":
        return asyncio.run(hook_eval.post_tool_use(payload, sessions.resolve_event(agent, payload)))
    if agent == "claude" and kind in ("PostToolUse", "PostToolUseFailure"):
        return asyncio.run(post(payload))
    if kind == "SessionStart" or agent == "claude" and kind == "UserPromptSubmit":
        try:
            return _begin(agent, kind, payload)
        except WorkspaceError as exc:
            # A repair of the installation can't help here. Say what does.
            said = f"haltwire blocks this session: {exc}"
            if kind == "UserPromptSubmit":
                return {"decision": "block", "reason": said}
            return {"hookSpecificOutput": {"hookEventName": kind, "additionalContext": said}}
    raise WorkspaceError(f"Unsupported {agent} event.")


def _begin(agent: str, kind: str, payload: dict) -> dict:
    check_format()
    if kind == "SessionStart":
        layout = sessions.resolve_event(agent, payload)
        context = hook_eval.session_start_context(layout, layout.pin["generation"])
        update_status(layout, restarted=payload.get("source") != "compact")
        return {"hookSpecificOutput": {"hookEventName": kind, "additionalContext": context}}
    update_status(sessions.resolve_event(agent, payload))
    return {}
