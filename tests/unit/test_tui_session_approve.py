"""Tests for the session-approve key (s), notify-mode cycle (m), and
native_prompt feed badges in the haltwire TUI dashboard.
"""
from __future__ import annotations

import os as _os
_os.environ["TEXTUAL_COLOR_SYSTEM"] = "truecolor"
_os.environ["HALTWIRE_NOTIFY"] = "off"

import json
import os
import time
from pathlib import Path
from unittest import mock

import pytest


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _force_truecolor(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEXTUAL_COLOR_SYSTEM", "truecolor")
    import textual.constants
    monkeypatch.setattr(textual.constants, "COLOR_SYSTEM", "truecolor")
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("HALTWIRE_NOTIFY", "off")


@pytest.fixture()
def sandbox_dir(tmp_path: Path):
    root = tmp_path / "project"
    root.mkdir()
    sb = root / ".sandbox"
    sb.mkdir()
    for d in ("escalations/pending", "escalations/claimed", "escalations/done",
              "escalations/out", "audit/default", "state", "state/explanations",
              "state/remembered", "hooks", "logs", "originals", "changes", "tmp"):
        (sb / d).mkdir(parents=True, exist_ok=True)
    (sb / "policy.json").write_text(json.dumps({
        "version": 1, "rules": [], "intent": {"enabled": False},
    }), encoding="utf-8")
    (sb / "session.json").write_text(json.dumps({
        "session_id": "test-session-abc12345",
    }), encoding="utf-8")
    return root


@pytest.fixture()
def rememberable_escalation(sandbox_dir: Path):
    """A plain escalation that CAN be approved for the session."""
    rec = {
        "request_id": "sess11112222333344",
        "created_at": time.time() - 10,
        "tool_name": "Bash",
        "command": "docker ps -a",
        "kind": "shell",
        "reason_code": "SHELL_ESCALATION",
        "trigger": ["shell"],
        "risk": {"score": 30, "band": "low", "factors": []},
        "requires_dual": False,
        "identity": {"session_id": "agent-session-aabb1122", "agent_type": "claude_code"},
    }
    path = sandbox_dir / ".sandbox" / "escalations" / "pending" / "sess11112222333344.json"
    path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


@pytest.fixture()
def never_remember_escalation(sandbox_dir: Path):
    """A TYPOSQUAT escalation that CANNOT be approved for the session."""
    rec = {
        "request_id": "typo11112222333344",
        "created_at": time.time() - 20,
        "tool_name": "Bash",
        "command": "pip install pandaz-csv",
        "kind": "shell",
        "reason_code": "TYPOSQUAT",
        "trigger": ["typosquat_domain"],
        "risk": {"score": 78, "band": "high", "factors": []},
        "requires_dual": False,
        "identity": {"session_id": "agent-session-aabb1122", "agent_type": "claude_code"},
    }
    path = sandbox_dir / ".sandbox" / "escalations" / "pending" / "typo11112222333344.json"
    path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


@pytest.fixture()
def dual_control_escalation(sandbox_dir: Path):
    """A dual-control escalation that CANNOT be session-approved."""
    rec = {
        "request_id": "dual11112222333344",
        "created_at": time.time() - 15,
        "tool_name": "Bash",
        "command": "git push origin main",
        "kind": "shell",
        "reason_code": "SHELL_ESCALATION",
        "trigger": ["shell"],
        "risk": {"score": 90, "band": "critical", "factors": []},
        "requires_dual": True,
        "identity": {"session_id": "agent-session-aabb1122", "agent_type": "claude_code"},
    }
    path = sandbox_dir / ".sandbox" / "escalations" / "pending" / "dual11112222333344.json"
    path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


@pytest.fixture()
def native_prompt_events(sandbox_dir: Path):
    """Write native prompt audit events."""
    records_file = sandbox_dir / ".sandbox" / "audit" / "default" / "records.jsonl"
    events = [
        {"event": "native_prompt_shown", "ts": time.time() - 100,
         "tool": "Bash", "command": "rm -rf /tmp/old", "reason_code": "SHELL_ESCALATION",
         "tool_use_id": "tu_001", "risk": {"score": 60, "band": "medium"}},
        {"event": "native_prompt_ran", "ts": time.time() - 80,
         "tool": "Bash", "command": "rm -rf /tmp/old", "reason_code": "SHELL_ESCALATION",
         "tool_use_id": "tu_001", "risk": {"score": 60, "band": "medium"}},
        {"event": "native_prompt_not_run", "ts": time.time() - 60,
         "tool": "Bash", "command": "curl http://evil.com/x", "reason_code": "SHELL_ESCALATION",
         "tool_use_id": "tu_002", "risk": {"score": 70, "band": "high"},
         "target": "evil.com", "host": "evil.com"},
    ]
    with open(records_file, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    return events


# ---------------------------------------------------------------------------
# 1. session_refusal detail card
# ---------------------------------------------------------------------------

class TestSessionRefusalInfo:
    """The detail pane shows whether a request can be session-approved."""

    def test_rememberable_shows_session_ok(self, rememberable_escalation):
        from sandbox.connector.memory import session_refusal
        assert session_refusal(rememberable_escalation) is None

    def test_typosquat_shows_refusal(self, never_remember_escalation):
        from sandbox.connector.memory import session_refusal
        reason = session_refusal(never_remember_escalation)
        assert reason is not None
        assert "TYPOSQUAT" in reason

    def test_dual_control_shows_refusal(self, dual_control_escalation):
        from sandbox.connector.memory import session_refusal
        reason = session_refusal(dual_control_escalation)
        assert reason is not None
        assert "two reviewers" in reason

    def test_agent_session_of_reads_identity(self, rememberable_escalation):
        from sandbox.connector.memory import agent_session_of
        assert agent_session_of(rememberable_escalation) == "agent-session-aabb1122"


# ---------------------------------------------------------------------------
# 2. remember_approved path
# ---------------------------------------------------------------------------

class TestRememberApproved:
    """memory.remember_approved stores the approval keyed to the agent session."""

    def test_stores_command_scope(self, sandbox_dir, rememberable_escalation):
        from sandbox.connector.layout import FolderLayout
        from sandbox.connector.memory import DecisionMemory, remember_approved

        layout = FolderLayout(sandbox_dir)
        stored, msg = remember_approved(layout, rememberable_escalation, "command")
        assert stored is True
        assert "approved for this agent session" in msg
        # Verify it was stored
        mem = DecisionMemory(layout.remembered, "agent-session-aabb1122")
        entry = mem.recall(command="docker ps -a")
        assert entry is not None
        assert entry["scope"] == "command"

    def test_refuses_never_remember(self, sandbox_dir, never_remember_escalation):
        from sandbox.connector.layout import FolderLayout
        from sandbox.connector.memory import remember_approved

        layout = FolderLayout(sandbox_dir)
        stored, msg = remember_approved(layout, never_remember_escalation, "command")
        assert stored is False
        assert "TYPOSQUAT" in msg

    def test_refuses_dual_control(self, sandbox_dir, dual_control_escalation):
        from sandbox.connector.layout import FolderLayout
        from sandbox.connector.memory import remember_approved

        layout = FolderLayout(sandbox_dir)
        stored, msg = remember_approved(layout, dual_control_escalation, "command")
        assert stored is False
        assert "two reviewers" in msg

    def test_once_scope_no_store(self, sandbox_dir, rememberable_escalation):
        from sandbox.connector.layout import FolderLayout
        from sandbox.connector.memory import remember_approved

        layout = FolderLayout(sandbox_dir)
        stored, msg = remember_approved(layout, rememberable_escalation, "once")
        assert stored is False


# ---------------------------------------------------------------------------
# 3. Notify mode cycling
# ---------------------------------------------------------------------------

class TestNotifyMode:
    """notify.mode() / set_mode() cycle correctly."""

    def test_modes_cycle(self, tmp_path, monkeypatch):
        from sandbox.connector import notify

        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")
        # Default is "on"
        assert notify.mode() == "on"
        notify.set_mode("silent")
        assert notify.mode() == "silent"
        notify.set_mode("off")
        assert notify.mode() == "off"
        notify.set_mode("on")
        assert notify.mode() == "on"

    def test_env_overrides_saved(self, tmp_path, monkeypatch):
        from sandbox.connector import notify

        monkeypatch.setenv("HALTWIRE_NOTIFY", "off")
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")
        notify.set_mode("on")
        # Env should still win
        assert notify.mode() == "off"

    def test_invalid_mode_raises(self, tmp_path, monkeypatch):
        from sandbox.connector import notify

        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")
        with pytest.raises(ValueError):
            notify.set_mode("bogus")


# ---------------------------------------------------------------------------
# 4. Native prompt event badges
# ---------------------------------------------------------------------------

class TestNativePromptBadges:
    """native_prompt_* events get the right badge and colour in the feed."""

    def test_native_prompt_shown_is_ask(self):
        from sandbox.tui.app import _event_badge, _effective_type
        ev = {"event": "native_prompt_shown"}
        etype = _effective_type(ev)
        assert etype == "native_prompt_shown"
        badge = _event_badge(etype)
        assert badge == "ASK"

    def test_native_prompt_ran_is_approve(self):
        from sandbox.tui.app import _event_badge, _effective_type
        ev = {"event": "native_prompt_ran"}
        etype = _effective_type(ev)
        badge = _event_badge(etype)
        assert badge == "APPROVE"

    def test_native_prompt_not_run_badge(self):
        from sandbox.tui.app import _event_badge, _effective_type
        ev = {"event": "native_prompt_not_run"}
        etype = _effective_type(ev)
        badge = _event_badge(etype)
        assert badge == "NOT RUN"


# ---------------------------------------------------------------------------
# 5. policy forget clears every session
# ---------------------------------------------------------------------------

class TestPolicyForgetEverySession:
    """policy forget must clear every agent session, not just the current one."""

    def test_forget_every_session(self, sandbox_dir):
        from sandbox.connector.layout import FolderLayout
        from sandbox.connector.memory import DecisionMemory

        layout = FolderLayout(sandbox_dir)
        # Store entries in two different sessions
        mem1 = DecisionMemory(layout.remembered, "session-aaa")
        mem1.remember("command", "npm test")
        mem2 = DecisionMemory(layout.remembered, "session-bbb")
        mem2.remember("command", "git status")

        assert mem1.recall(command="npm test") is not None
        assert mem2.recall(command="git status") is not None

        # forget_every_session clears both
        mem1.forget_every_session()

        fresh1 = DecisionMemory(layout.remembered, "session-aaa")
        fresh2 = DecisionMemory(layout.remembered, "session-bbb")
        assert fresh1.recall(command="npm test") is None
        assert fresh2.recall(command="git status") is None


# ---------------------------------------------------------------------------
# 6. TUI detail pane shows agent session info
# ---------------------------------------------------------------------------

class TestDetailPaneAgentInfo:
    """The detail card shows agent type and first 8 chars of session id."""

    def test_agent_session_display(self, rememberable_escalation):
        from sandbox.connector.memory import agent_session_of
        sid = agent_session_of(rememberable_escalation)
        agent_type = (rememberable_escalation.get("identity") or {}).get("agent_type", "")
        display = f"{agent_type} {sid[:8]}"
        assert display == "claude_code agent-se"

    def test_no_session_display(self):
        """A record with no agent session gets an empty string."""
        from sandbox.connector.memory import agent_session_of
        rec = {"request_id": "x", "command": "ls"}
        assert agent_session_of(rec) == ""


# ---------------------------------------------------------------------------
# the s key, pressed for real
# ---------------------------------------------------------------------------

def _outcome(status, **extra):
    async def fake(layout, rid, reviewer, reason="", *, check=None):
        return {"status": status, "result": {"exit_code": 0, "reason": "why"}, **extra}
    return fake


async def _press_s(root, monkeypatch, approve_fn):
    import sandbox.connector.approval as approval
    from sandbox.connector.layout import FolderLayout
    from sandbox.connector.memory import DecisionMemory
    from sandbox.tui.app import HaltwireApp

    calls = []

    async def recorded(*a, **k):
        calls.append(a)
        return await approve_fn(*a, **k)

    monkeypatch.setattr(approval, "approve", recorded)
    app = HaltwireApp(watch_path=str(root), reviewer="alice")
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.pause()
        rec = dict(app._pending[0])
        await pilot.press("down")
        await pilot.pause(0.6)  # a key right after the question appears does not count
        await pilot.press("s")
        await app.workers.wait_for_complete()
        await pilot.pause()
    from sandbox.connector.memory import agent_session_of
    mem = DecisionMemory(FolderLayout(root).remembered, agent_session_of(rec))
    return calls, mem.entries(), rec


async def test_s_approves_and_remembers(sandbox_dir, rememberable_escalation, monkeypatch):
    calls, entries, rec = await _press_s(sandbox_dir, monkeypatch, _outcome("executed"))
    assert len(calls) == 1
    assert [(e["scope"], e["value"]) for e in entries] == [("command", rec["command"])]


@pytest.mark.parametrize("status", [
    "refused", "managed_refused", "not_enrolled", "key_unavailable", "not_pending",
    "awaiting_second", "same_reviewer", "reason_required", "something_new",
])
async def test_s_remembers_nothing_unless_it_ran(sandbox_dir, rememberable_escalation, monkeypatch, status):
    calls, entries, _ = await _press_s(sandbox_dir, monkeypatch, _outcome(status))
    # Here the request stays free, so "not_pending" means that a claim failed: it is tried again.
    assert (calls if status == "not_pending" else len(calls) == 1) and entries == []


async def test_s_remembers_nothing_for_a_flagged_reviewer(sandbox_dir, rememberable_escalation, monkeypatch):
    _, entries, _ = await _press_s(
        sandbox_dir, monkeypatch, _outcome("executed", oversight={"fatigue": {}}))
    assert entries == []


async def test_s_does_not_approve_a_kind_that_is_never_remembered(
        sandbox_dir, never_remember_escalation, monkeypatch):
    calls, entries, _ = await _press_s(sandbox_dir, monkeypatch, _outcome("executed"))
    assert calls == [] and entries == []
