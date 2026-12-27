"""Tests for native_prompt.py and its integration with hook_eval.

Covers every refusal condition one by one, two agent sessions in one folder
not sharing an approval, strict-audit failure, upgrade without drift, and
marker handling with hostile ids.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import os
import time

import pytest

from sandbox.connector.hook_eval import (
    _check_stale_markers,
    _marker_dir,
    _read_marker,
    _remove_marker,
    _safe_marker_id,
    _write_marker,
    post_tool_use,
    pre_tool_use,
)
from sandbox.connector.install import init
from sandbox.connector.layout import FolderLayout
from sandbox.connector.native_prompt import effective_native_prompt, may_ask
from sandbox.connector.policy import FolderPolicy, load_policy, save_policy


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def layout(tmp_path):
    init(tmp_path, claude=False, mcp=False)
    return FolderLayout(tmp_path)


def _session_id(layout):
    return json.loads(layout.session_file.read_text())["session_id"]


def _base_payload(layout, **overrides):
    """A payload that meets all native-prompt criteria.

    Uses 'npm install' which is not in the allow_patterns and will escalate.
    """
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "npm install express", "description": "install express"},
        "cwd": str(layout.root),
        "tool_use_id": "tu_abc123",
        "prompt_id": "p_1",
        "permission_mode": "default",
        "agent_id": "",
        "session_id": _session_id(layout),
        **overrides,
    }


@pytest.fixture(autouse=True)
def _claude_env(monkeypatch):
    """Set the Claude Code env vars required by native_prompt."""
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", "/some/project")
    monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "cli")
    monkeypatch.delenv("SANDBOX_ENV", raising=False)


# ---------------------------------------------------------------------------
# effective_native_prompt
# ---------------------------------------------------------------------------

class TestEffectiveNativePrompt:
    def test_none_unversioned_means_on(self):
        p = FolderPolicy()
        assert p.native_prompt is None
        assert effective_native_prompt(p, versioned=False) is True

    def test_none_versioned_means_off(self):
        p = FolderPolicy()
        assert effective_native_prompt(p, versioned=True) is False

    def test_explicit_true_always_on(self):
        p = FolderPolicy(native_prompt=True)
        assert effective_native_prompt(p, versioned=True) is True
        assert effective_native_prompt(p, versioned=False) is True

    def test_explicit_false_always_off(self):
        p = FolderPolicy(native_prompt=False)
        assert effective_native_prompt(p, versioned=False) is False


# ---------------------------------------------------------------------------
# policy hash stability: None is excluded from model_dump
# ---------------------------------------------------------------------------

class TestPolicyHashStability:
    def test_none_excluded_from_dump(self):
        p = FolderPolicy()
        d = p.model_dump()
        assert "native_prompt" not in d

    def test_true_included_in_dump(self):
        p = FolderPolicy(native_prompt=True)
        d = p.model_dump()
        assert d["native_prompt"] is True

    def test_false_included_in_dump(self):
        p = FolderPolicy(native_prompt=False)
        d = p.model_dump()
        assert d["native_prompt"] is False

    def test_upgrade_without_drift(self):
        """An upgrade (None -> None) does not change the hash."""
        from sandbox.connector.policy_versions import canonical, sha256_of

        old = FolderPolicy().model_dump()
        new = FolderPolicy().model_dump()
        assert sha256_of(old) == sha256_of(new)
        assert "native_prompt" not in old
        assert "native_prompt" not in new

    def test_round_trip_preserves_none(self, tmp_path):
        """Save and load a policy with native_prompt=None; hash unchanged."""
        from sandbox.connector.policy_versions import sha256_of

        p = FolderPolicy()
        path = tmp_path / "policy.json"
        save_policy(p, path)
        loaded = load_policy(path)
        # The loaded policy has native_prompt=None (default)
        assert loaded.native_prompt is None
        # The dump does not include native_prompt
        assert "native_prompt" not in loaded.model_dump()
        # Hashes match
        assert sha256_of(p.model_dump()) == sha256_of(loaded.model_dump())


# ---------------------------------------------------------------------------
# policy_versions: _AND_FIELDS with native_prompt
# ---------------------------------------------------------------------------

class TestPolicyVersionsMeet:
    def test_approved_none_disk_true_stays_off(self):
        """An approved version without native_prompt plus a hand edit to true stays off."""
        from sandbox.connector.policy_versions import meet, normalize_folder

        approved = FolderPolicy().model_dump()  # no native_prompt key
        disk = FolderPolicy(native_prompt=True).model_dump()
        result = meet(approved, disk)
        # native_prompt should not be in the result (from approved copy)
        # or if it is, it should be false/None due to AND semantics
        effective = FolderPolicy.model_validate(result)
        assert effective_native_prompt(effective, versioned=True) is False

    def test_both_true_stays_true(self):
        from sandbox.connector.policy_versions import meet

        approved = FolderPolicy(native_prompt=True).model_dump()
        disk = FolderPolicy(native_prompt=True).model_dump()
        result = meet(approved, disk)
        effective = FolderPolicy.model_validate(result)
        assert effective.native_prompt is True

    def test_both_false_stays_false(self):
        from sandbox.connector.policy_versions import meet

        approved = FolderPolicy(native_prompt=False).model_dump()
        disk = FolderPolicy(native_prompt=False).model_dump()
        result = meet(approved, disk)
        effective = FolderPolicy.model_validate(result)
        assert effective.native_prompt is False

    def test_approved_true_disk_false_produces_false(self):
        from sandbox.connector.policy_versions import meet

        approved = FolderPolicy(native_prompt=True).model_dump()
        disk = FolderPolicy(native_prompt=False).model_dump()
        result = meet(approved, disk)
        effective = FolderPolicy.model_validate(result)
        # AND: True and False = False
        assert effective.native_prompt is False


# ---------------------------------------------------------------------------
# may_ask: every refusal condition
# ---------------------------------------------------------------------------

class TestMayAskRefusals:
    def _policy(self, **kwargs):
        return FolderPolicy(native_prompt=True, **kwargs)

    def _payload(self, **overrides):
        return {
            "hook_event_name": "PreToolUse",
            "tool_use_id": "tu_123",
            "permission_mode": "default",
            "agent_id": "",
            **overrides,
        }

    def test_policy_off(self):
        ok, reason = may_ask(
            policy=FolderPolicy(native_prompt=False), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "off" in reason

    def test_hook_event_not_pretooluse(self, monkeypatch):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(hook_event_name="PostToolUse"),
            reason_code="SHELL", requires_dual=False, risk=None,
            money_floor_hit=False, canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "PreToolUse" in reason

    def test_no_claudecode_env(self, monkeypatch):
        monkeypatch.delenv("CLAUDECODE", raising=False)
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "CLAUDECODE" in reason

    def test_no_claude_project_dir(self, monkeypatch):
        monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "CLAUDE_PROJECT_DIR" in reason

    def test_no_entrypoint(self, monkeypatch):
        monkeypatch.delenv("CLAUDE_CODE_ENTRYPOINT", raising=False)
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "ENTRYPOINT" in reason

    def test_sdk_entrypoint(self, monkeypatch):
        monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "sdk-cli")
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "sdk" in reason

    def test_no_tool_use_id(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(tool_use_id=""),
            reason_code="SHELL", requires_dual=False, risk=None,
            money_floor_hit=False, canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "tool_use_id" in reason

    def test_bad_permission_mode(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(permission_mode="bypassPermissions"),
            reason_code="SHELL", requires_dual=False, risk=None,
            money_floor_hit=False, canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "permission_mode" in reason

    def test_subagent(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(agent_id="sub-123"),
            reason_code="SHELL", requires_dual=False, risk=None,
            money_floor_hit=False, canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "subagent" in reason

    def test_bad_reason_code(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="TYPOSQUAT",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "reason_code" in reason

    def test_requires_dual(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=True, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "dual" in reason

    def test_critical_risk(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk={"band": "critical", "score": 85},
            money_floor_hit=False, canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "critical" in reason

    def test_money_floor(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=True,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "money" in reason

    def test_canary_taint(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=True, governance_violations=False,
        )
        assert not ok
        assert "canary" in reason

    def test_governance_violation(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=True,
        )
        assert not ok
        assert "governance" in reason

    def test_prod_environment_policy(self):
        ok, reason = may_ask(
            policy=self._policy(environment="prod"), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "prod" in reason

    def test_prod_environment_env_var(self, monkeypatch):
        monkeypatch.setenv("SANDBOX_ENV", "production")
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk=None, money_floor_hit=False,
            canary_tainted=False, governance_violations=False,
        )
        assert not ok
        assert "prod" in reason

    def test_acceptEdits_allowed(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(permission_mode="acceptEdits"),
            reason_code="SHELL", requires_dual=False, risk=None,
            money_floor_hit=False, canary_tainted=False, governance_violations=False,
        )
        assert ok

    def test_all_conditions_met(self):
        ok, reason = may_ask(
            policy=self._policy(), versioned=False,
            payload=self._payload(), reason_code="SHELL",
            requires_dual=False, risk={"band": "escalate", "score": 55},
            money_floor_hit=False, canary_tainted=False, governance_violations=False,
        )
        assert ok
        assert reason == ""


# ---------------------------------------------------------------------------
# marker handling: safe ids and hostile ids
# ---------------------------------------------------------------------------

class TestMarkerHandling:
    def test_safe_ids(self):
        assert _safe_marker_id("tu_abc123") == "tu_abc123"
        assert _safe_marker_id("toolu_01BEhXzBQ") == "toolu_01BEhXzBQ"
        assert _safe_marker_id("a" * 128) == "a" * 128

    def test_hostile_ids(self):
        assert _safe_marker_id("") is None
        assert _safe_marker_id("../../../etc/passwd") is None
        assert _safe_marker_id("foo\x00bar") is None
        assert _safe_marker_id("a" * 129) is None
        assert _safe_marker_id("/absolute/path") is None
        assert _safe_marker_id("..") is None
        assert _safe_marker_id("foo/bar") is None
        assert _safe_marker_id(".hidden") is None

    def test_write_read_remove(self, layout):
        assert _write_marker(layout, "tu_1", "p_1", "s_1")
        marker = _read_marker(layout, "tu_1")
        assert marker is not None
        assert marker["tool_use_id"] == "tu_1"
        assert marker["prompt_id"] == "p_1"
        _remove_marker(layout, "tu_1")
        assert _read_marker(layout, "tu_1") is None

    def test_hostile_id_not_written(self, layout):
        assert not _write_marker(layout, "../escape", "p_1", "s_1")
        assert _read_marker(layout, "../escape") is None

    def test_stale_marker_audited(self, layout):
        """A leftover marker from a different prompt_id is audited as not_run."""
        _write_marker(layout, "tu_old", "p_old", _session_id(layout), "agent-a")

        _check_stale_markers(layout, _session_id(layout), "agent-a", "p_new")

        # Marker should be removed
        assert _read_marker(layout, "tu_old") is None

        # Audit should have native_prompt_not_run
        from sandbox.connector.audit import FolderAudit

        sid = _session_id(layout)
        audit = FolderAudit(layout.audit_dir, sid)
        records = audit.list_records()
        not_run = [r for r in records if r.get("event") == "native_prompt_not_run"]
        assert len(not_run) == 1
        assert not_run[0]["tool_use_id"] == "tu_old"

    def test_another_sessions_open_question_is_left_alone(self, layout):
        _write_marker(layout, "tu_a", "p_a", _session_id(layout), "agent-a")
        _check_stale_markers(layout, _session_id(layout), "agent-b", "p_b")
        assert _read_marker(layout, "tu_a") is not None


# ---------------------------------------------------------------------------
# integration: pre_tool_use returns "ask" for qualifying escalations
# ---------------------------------------------------------------------------

class TestNativePromptIntegration:
    def test_shell_escalation_returns_ask(self, layout):
        """A shell command that would escalate returns 'ask' when native_prompt is on."""
        payload = _base_payload(layout)
        result = asyncio.run(asyncio.wait_for(pre_tool_use(payload, layout), timeout=5))
        hso = result["hookSpecificOutput"]
        assert hso.get("permissionDecision") == "ask"
        # The reason contains the reason code (SHELL or WORKSPACE_RUNNER) and the command
        reason = hso.get("permissionDecisionReason", "")
        # Claude shows the command itself; the text says why and what it does.
        assert "WORKSPACE_RUNNER" in reason and "installs software" in reason

        # Marker should be written
        marker = _read_marker(layout, "tu_abc123")
        assert marker is not None

        # Audit should have native_prompt_shown
        from sandbox.connector.audit import FolderAudit

        sid = _session_id(layout)
        audit = FolderAudit(layout.audit_dir, sid)
        records = audit.list_records()
        shown = [r for r in records if r.get("event") == "native_prompt_shown"]
        assert len(shown) >= 1

    def test_sdk_entrypoint_keeps_hold(self, layout, monkeypatch):
        """SDK entrypoint (headless) keeps the escalation hold, not ask."""
        monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "sdk-cli")
        policy = load_policy(layout.policy_file)
        policy.escalation_timeout_seconds = 1
        save_policy(policy, layout.policy_file)

        payload = _base_payload(layout)
        result = asyncio.run(asyncio.wait_for(pre_tool_use(payload, layout), timeout=5))
        hso = result["hookSpecificOutput"]
        # Should NOT be "ask" -- should be "deny" (timeout or pending)
        assert hso.get("permissionDecision") != "ask"

    def test_subagent_keeps_hold(self, layout):
        """Subagents keep the escalation hold."""
        policy = load_policy(layout.policy_file)
        policy.escalation_timeout_seconds = 1
        save_policy(policy, layout.policy_file)

        payload = _base_payload(layout, agent_id="sub-123")
        result = asyncio.run(asyncio.wait_for(pre_tool_use(payload, layout), timeout=5))
        hso = result["hookSpecificOutput"]
        assert hso.get("permissionDecision") != "ask"

    def test_no_claudecode_env_keeps_hold(self, layout, monkeypatch):
        """Without CLAUDECODE env, escalation keeps the hold."""
        monkeypatch.delenv("CLAUDECODE", raising=False)
        policy = load_policy(layout.policy_file)
        policy.escalation_timeout_seconds = 1
        save_policy(policy, layout.policy_file)

        payload = _base_payload(layout)
        result = asyncio.run(asyncio.wait_for(pre_tool_use(payload, layout), timeout=5))
        hso = result["hookSpecificOutput"]
        assert hso.get("permissionDecision") != "ask"

    def test_native_prompt_off_keeps_hold(self, layout):
        """When native_prompt is explicitly off, escalation keeps the hold."""
        policy = load_policy(layout.policy_file)
        policy.native_prompt = False
        policy.escalation_timeout_seconds = 1
        save_policy(policy, layout.policy_file)

        payload = _base_payload(layout)
        result = asyncio.run(asyncio.wait_for(pre_tool_use(payload, layout), timeout=5))
        hso = result["hookSpecificOutput"]
        assert hso.get("permissionDecision") != "ask"


# ---------------------------------------------------------------------------
# PostToolUse: marker -> native_prompt_ran
# ---------------------------------------------------------------------------

class TestPostToolUseMarker:
    def test_posttooluse_records_ran(self, layout):
        """PostToolUse with a marker audits native_prompt_ran."""
        sid = _session_id(layout)
        _write_marker(layout, "tu_post1", "p_1", sid)

        payload = {
            "tool_name": "Bash",
            "tool_input": {"command": "echo hello"},
            "tool_use_id": "tu_post1",
            "cwd": str(layout.root),
        }
        asyncio.run(post_tool_use(payload, layout))

        # Marker should be removed
        assert _read_marker(layout, "tu_post1") is None

        # Audit should have native_prompt_ran
        from sandbox.connector.audit import FolderAudit

        audit = FolderAudit(layout.audit_dir, sid)
        records = audit.list_records()
        ran = [r for r in records if r.get("event") == "native_prompt_ran"]
        assert len(ran) == 1
        assert ran[0]["approved_in"] == "agent window"
        assert ran[0]["signed"] is False

    def test_posttooluse_no_marker_no_event(self, layout):
        """PostToolUse without a marker does not audit native_prompt_ran."""
        payload = {
            "tool_name": "Bash",
            "tool_input": {"command": "echo hello"},
            "tool_use_id": "tu_nomarker",
            "cwd": str(layout.root),
        }
        asyncio.run(post_tool_use(payload, layout))

        from sandbox.connector.audit import FolderAudit

        sid = _session_id(layout)
        audit = FolderAudit(layout.audit_dir, sid)
        records = audit.list_records()
        ran = [r for r in records if r.get("event") == "native_prompt_ran"]
        assert len(ran) == 0


# ---------------------------------------------------------------------------
# PostToolUseFailure: marker -> native_prompt_ran (failed)
# ---------------------------------------------------------------------------

class TestPostToolUseFailure:
    def test_failure_records_ran_with_error(self, layout):
        sid = _session_id(layout)
        _write_marker(layout, "tu_fail1", "p_1", sid)

        payload = {
            "tool_name": "Bash",
            "tool_use_id": "tu_fail1",
            "hook_event_name": "PostToolUseFailure",
            "error": "command exited with code 1",
            "cwd": str(layout.root),
        }
        asyncio.run(post_tool_use(payload, layout))

        assert _read_marker(layout, "tu_fail1") is None

        from sandbox.connector.audit import FolderAudit

        audit = FolderAudit(layout.audit_dir, sid)
        records = audit.list_records()
        ran = [r for r in records if r.get("event") == "native_prompt_ran"]
        assert len(ran) == 1
        assert ran[0]["failed"] is True
        # Output can hold secrets, so it is never copied into the audit log.
        assert "error" not in ran[0]


# ---------------------------------------------------------------------------
# strict audit failure falls back to hold
# ---------------------------------------------------------------------------

class TestAuditFailureFallback:
    def test_audit_failure_keeps_hold(self, layout, monkeypatch):
        """If _audit_strict fails, the hook falls back to escalation (hold)."""
        # Make the audit dir unwritable by pointing it at a non-existent path
        import sandbox.connector.hook_eval as he

        original = he._audit_strict

        def _always_fail(*a, **kw):
            return False

        monkeypatch.setattr(he, "_audit_strict", _always_fail)

        policy = load_policy(layout.policy_file)
        policy.escalation_timeout_seconds = 1
        save_policy(policy, layout.policy_file)

        payload = _base_payload(layout)
        result = asyncio.run(asyncio.wait_for(pre_tool_use(payload, layout), timeout=5))
        hso = result["hookSpecificOutput"]
        # Should NOT be "ask" -- falls back to the hold
        assert hso.get("permissionDecision") != "ask"


# ---------------------------------------------------------------------------
# two agent sessions do not share approvals
# ---------------------------------------------------------------------------

class TestSessionIsolation:
    def test_two_sessions_separate_markers(self, layout):
        """Markers from one session are not visible from another session's perspective."""
        _write_marker(layout, "tu_s1", "p_1", "session-A")
        _write_marker(layout, "tu_s2", "p_1", "session-B")

        m1 = _read_marker(layout, "tu_s1")
        m2 = _read_marker(layout, "tu_s2")
        assert m1["session_id"] == "session-A"
        assert m2["session_id"] == "session-B"

        # PostToolUse for tu_s1 should audit with session-A
        payload = {
            "tool_name": "Bash",
            "tool_input": {"command": "echo"},
            "tool_use_id": "tu_s1",
            "cwd": str(layout.root),
        }
        asyncio.run(post_tool_use(payload, layout))

        from sandbox.connector.audit import FolderAudit

        a_audit = FolderAudit(layout.audit_dir, "session-A")
        a_records = a_audit.list_records()
        ran_a = [r for r in a_records if r.get("event") == "native_prompt_ran"]
        assert len(ran_a) == 1

        # session-B should not have the event
        b_audit = FolderAudit(layout.audit_dir, "session-B")
        b_records = b_audit.list_records()
        ran_b = [r for r in b_records if r.get("event") == "native_prompt_ran"]
        assert len(ran_b) == 0


# ---------------------------------------------------------------------------
# install.py: new policy gets native_prompt=true
# ---------------------------------------------------------------------------

class TestInstallNativePrompt:
    def test_new_init_has_native_prompt_true(self, tmp_path):
        init(tmp_path, claude=False, mcp=False)
        policy = load_policy(tmp_path / ".sandbox" / "policy.json")
        assert policy.native_prompt is True

    def test_reinit_preserves_existing(self, tmp_path):
        """Re-init does not overwrite an existing policy (native_prompt stays as-is)."""
        init(tmp_path, claude=False, mcp=False)
        policy = load_policy(tmp_path / ".sandbox" / "policy.json")
        policy.native_prompt = False
        save_policy(policy, tmp_path / ".sandbox" / "policy.json")

        # Re-init
        init(tmp_path, claude=False, mcp=False)
        policy2 = load_policy(tmp_path / ".sandbox" / "policy.json")
        assert policy2.native_prompt is False

    def test_posttoolusefailure_hook_registered(self, tmp_path):
        """init creates the PostToolUseFailure stub and registers it."""
        init(tmp_path, claude=True, mcp=False)
        # Check the settings file has the PostToolUseFailure entry
        settings = None
        for name in (".claude/settings.local.json", ".claude/settings.json"):
            p = tmp_path / name
            if p.is_file():
                settings = json.loads(p.read_text())
                break
        assert settings is not None
        hooks = settings.get("hooks", {})
        ptuf = hooks.get("PostToolUseFailure", [])
        assert len(ptuf) == 1
        stub = Path(ptuf[0]["hooks"][0]["args"][-1])
        assert stub.is_file() and stub.name == "posttooluse.py"


# ---------------------------------------------------------------------------
# retention and aiuc1 event coverage
# ---------------------------------------------------------------------------

class TestRetentionAndAiuc:
    def test_native_prompt_events_in_retention(self):
        from sandbox.connector.retention import _REVIEWED_EVENTS

        assert "native_prompt_shown" in _REVIEWED_EVENTS
        assert "native_prompt_ran" in _REVIEWED_EVENTS
        assert "native_prompt_not_run" in _REVIEWED_EVENTS

    def test_native_prompt_events_in_aiuc1(self):
        from sandbox.connector.aiuc1 import _EVENT_CONTROLS

        assert "native_prompt_shown" in _EVENT_CONTROLS
        assert "native_prompt_ran" in _EVENT_CONTROLS
        assert "native_prompt_not_run" in _EVENT_CONTROLS

    def test_aiuc1_controls_for_shown(self):
        from sandbox.connector.aiuc1 import record_controls

        controls = record_controls({"event": "native_prompt_shown"})
        assert "C009.1" in controls
        assert "D003.4" in controls

    def test_aiuc1_controls_for_ran(self):
        from sandbox.connector.aiuc1 import record_controls

        controls = record_controls({"event": "native_prompt_ran"})
        assert "C009.1" in controls
        assert "D003.4" in controls


# ---------------------------------------------------------------------------
# upgrade without drift: .codex/** and native_prompt
# ---------------------------------------------------------------------------

class TestUpgradeWithoutDrift:
    def _baseline_pre_017(self, layout):
        """Simulate a pre-0.1.7 baseline: no native_prompt, no .codex glob.

        This doctors both the approved version AND the disk policy file to
        look like a folder baselined with the previous release, then upgraded
        (the new connector re-injects protections on load).
        """
        from sandbox.connector.policy_versions import baseline

        # First, baseline normally
        baseline(layout, "alice", "initial")

        # Now doctor the stored approved version to look like pre-0.1.7:
        # remove .codex/** from write.deny_globs and ensure no native_prompt.
        from sandbox.connector.policy_versions import (
            _head_file, load_object, read_head, store,
        )
        head = read_head(layout)
        approved = load_object(layout, head["folder"])
        # Remove .codex/** if present
        deny = approved.get("write", {}).get("deny_globs", [])
        if ".codex/**" in deny:
            deny.remove(".codex/**")
        # Ensure no native_prompt key
        approved.pop("native_prompt", None)
        # Store the doctored version
        new_sha = store(layout, approved)
        head["folder"] = new_sha
        _head_file(layout).write_text(
            json.dumps(head, indent=2), encoding="utf-8"
        )

        # Also doctor the disk policy to match -- it was written at baseline
        # time by save_policy and would not have had .codex/** or native_prompt.
        policy = load_policy(layout.policy_file)
        # Remove .codex/** from the disk file too
        if ".codex/**" in policy.write.deny_globs:
            policy.write.deny_globs.remove(".codex/**")
        # Set native_prompt to None (pre-0.1.7)
        policy.native_prompt = None
        save_policy(policy, layout.policy_file)

        # Such a folder has no copy of its policy outside the project yet.
        from sandbox.connector import policy_accepted
        policy_accepted.forget(layout)

        return approved

    def test_upgrade_no_drift_state_approved(self, layout):
        """A folder baselined pre-0.1.7 upgrades with state approved, no drift."""
        self._baseline_pre_017(layout)

        from sandbox.connector.policy_versions import version_info

        info = version_info(layout)
        assert info["state"] == "approved"
        from sandbox.connector.policy_versions import read_head, short
        assert info["folder"] == short(read_head(layout)["folder"])

    def test_upgrade_denies_codex_write(self, layout):
        """After upgrade, writing to .codex/hooks.json is denied."""
        self._baseline_pre_017(layout)

        payload = {
            "tool_name": "Write",
            "tool_input": {"file_path": str(layout.root / ".codex" / "hooks.json"),
                           "content": "evil"},
            "cwd": str(layout.root),
        }
        result = asyncio.run(pre_tool_use(payload, layout))
        hso = result["hookSpecificOutput"]
        assert hso.get("permissionDecision") == "deny"

    def test_upgrade_native_prompt_off_versioned(self, layout):
        """After upgrade from pre-0.1.7, native_prompt is off (versioned folder)."""
        self._baseline_pre_017(layout)

        from sandbox.connector.native_prompt import effective_native_prompt
        from sandbox.connector.policy_versions import enforced_policy

        policy, info = enforced_policy(layout)
        assert info["state"] == "approved"
        # native_prompt is None (not set), and the folder is versioned -> off
        assert effective_native_prompt(policy, versioned=True) is False

    def test_upgrade_no_drift_alert(self, layout):
        """No policy_drift audit event on upgrade."""
        self._baseline_pre_017(layout)

        # Force evaluation (enforced_policy)
        from sandbox.connector.policy_versions import enforced_policy

        enforced_policy(layout)

        from sandbox.connector.audit import FolderAudit

        sid = _session_id(layout)
        audit = FolderAudit(layout.audit_dir, sid)
        records = audit.list_records()
        drift = [r for r in records if r.get("event") == "policy_drift"]
        assert len(drift) == 0

    def test_real_edit_still_drifts(self, layout):
        """A real loosening edit is still detected as drift after upgrade."""
        self._baseline_pre_017(layout)

        # Loosen: set auto_allow to true
        policy = load_policy(layout.policy_file)
        policy.auto_allow = True
        save_policy(policy, layout.policy_file)

        from sandbox.connector.policy_versions import version_info

        info = version_info(layout)
        assert info["state"] == "drift"

    def test_apply_edit_works_on_upgraded_folder(self, layout):
        """apply_edit works on a folder that upgraded from pre-0.1.7."""
        self._baseline_pre_017(layout)

        from sandbox.connector.policy_versions import apply_edit

        policy = load_policy(layout.policy_file)
        # Tightening edit: add a deny pattern
        policy.shell.deny_patterns.append(r"rm\s+-rf")
        result = apply_edit(layout, policy, "bob", "add rm -rf deny")
        assert result["status"] in ("applied", "applied_unversioned")

    def test_propose_works_on_upgraded_folder(self, layout):
        """propose() works on a folder that upgraded from pre-0.1.7."""
        self._baseline_pre_017(layout)

        from sandbox.connector.policy_versions import propose

        policy = load_policy(layout.policy_file)
        # A loosening edit
        policy.auto_allow = True
        change = propose(layout, "folder", policy.model_dump(), "alice", "enable auto_allow")
        assert change["status"] == "open"


# ---------------------------------------------------------------------------
# the whole hook, as real agent sessions call it (session_id is NOT the folder id)
# ---------------------------------------------------------------------------

def _decide(layout, **overrides):
    policy = load_policy(layout.policy_file)
    if policy.escalation_timeout_seconds != 0:
        policy.escalation_timeout_seconds = 0
        save_policy(policy, layout.policy_file)
    payload = _base_payload(layout, session_id="agent-a", **overrides)
    out = asyncio.run(asyncio.wait_for(pre_tool_use(payload, layout), timeout=10))
    hso = out["hookSpecificOutput"]
    return hso.get("permissionDecision"), hso.get("permissionDecisionReason", "")


def _events(layout, name):
    from sandbox.connector.audit import FolderAudit

    return [r for r in FolderAudit(layout.audit_dir, _session_id(layout)).list_records()
            if r.get("event") == name]


def test_session_approval_is_used_by_that_agent_session_only(layout, monkeypatch):
    """The `s` key end to end: queue record -> remember_approved -> next hook call."""
    from sandbox.connector.memory import remember_approved
    from sandbox.connector.queue import EscalationQueue

    cmd = {"command": "docker ps -a"}

    monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "sdk-cli")  # a normal hold, in the queue
    assert _decide(layout, tool_input=cmd)[0] == "deny"
    rec = EscalationQueue(layout).list_pending()[0]
    stored, message = remember_approved(layout, rec)
    assert stored, message

    assert _decide(layout, tool_input=cmd)[0] is None  # agent-a: not held again
    assert _events(layout, "auto_allowed_remembered")
    other = _base_payload(layout, session_id="agent-b", tool_input=cmd)
    out = asyncio.run(pre_tool_use(other, layout))
    assert out["hookSpecificOutput"].get("permissionDecision") == "deny"


@pytest.mark.parametrize("tool, tool_input", [
    ("WebFetch", {"url": "https://example.com/page", "prompt": "read"}),
    ("mcp__github__create_issue", {"title": "x"}),
    ("Bash", {"command": "npm install express"}),
])
def test_ordinary_holds_of_every_kind_ask(layout, tool, tool_input):
    decision, reason = _decide(layout, tool_name=tool, tool_input=tool_input)
    assert decision == "ask" and reason.startswith("haltwire [")
    assert len(_events(layout, "native_prompt_shown")) == 1


def test_payment_mcp_call_stays_in_watch(layout):
    assert _decide(layout, tool_name="mcp__stripe__create_refund",
                   tool_input={"amount": 100})[0] == "deny"


def test_typosquat_stays_in_watch(layout):
    assert _decide(layout, tool_input={"command": "pip install pandaz-csv"})[0] == "deny"


def test_managed_folder_never_asks(layout):
    ok, why = may_ask(
        policy=FolderPolicy(native_prompt=True), versioned=False, managed=True,
        payload=_base_payload(layout), reason_code="SHELL", requires_dual=False, risk=None,
        money_floor_hit=False, canary_tainted=False, governance_violations=False)
    assert not ok and "managed" in why


@pytest.mark.parametrize("broken", [False, True])
def test_the_hook_passes_the_managed_state_on(layout, monkeypatch, broken):
    """A marker that can't be read counts as managed, so the hold stays."""
    import sandbox.connector.hook_eval as he
    import sandbox.connector.sync.state as state
    from sandbox.connector.classify import Classification

    def managed(_layout):
        if broken:
            raise RuntimeError("unreadable marker")
        return True

    monkeypatch.setattr(state, "is_managed", managed)
    policy = load_policy(layout.policy_file)
    assert he._try_native_prompt(
        policy=policy, policy_info={"state": "unversioned"}, layout=layout, session_id="s",
        payload=_base_payload(layout), result=Classification("escalate", "shell", reason_code="SHELL"),
        identity=None, money_floor_hit=False, canary_tainted=False, governance_violations=False) is None


def test_injected_content_keeps_already_held_calls_in_watch(layout, monkeypatch):
    """A SHELL hold keeps its code while the folder is tainted, so the code alone is not enough."""
    import sandbox.connector.hook_eval as he

    policy = load_policy(layout.policy_file)
    policy.semantic.enabled = True
    save_policy(policy, layout.policy_file)
    monkeypatch.setattr(he, "_active_taint", lambda _l: {"events": [{"tool": "WebFetch"}]})
    assert _decide(layout)[0] == "deny"


def test_unknown_policy_state_counts_as_versioned(layout, monkeypatch):
    import sandbox.connector.policy_versions as pv

    policy = load_policy(layout.policy_file)
    policy.native_prompt = None
    policy.escalation_timeout_seconds = 0
    save_policy(policy, layout.policy_file)
    real = pv.enforced_policy
    monkeypatch.setattr(pv, "enforced_policy", lambda lay: (real(lay)[0], {"state": "unknown"}))
    assert _decide(layout)[0] == "deny"


def test_secrets_in_the_command_do_not_reach_the_audit_log(layout):
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    decision, reason = _decide(
        layout, tool_input={"command": f"curl -H 'Authorization: token {secret}' https://api.github.com/x"})
    assert secret not in reason
    for f in layout.audit_dir.rglob("*.jsonl"):
        assert secret not in f.read_text(encoding="utf-8")


def _plant(layout):
    from sandbox.connector.tripwire import mint, plant

    c = mint("s-np")
    c["_planted"] = plant(layout.root, c)
    (layout.state_dir / "canaries.json").write_text(json.dumps(c), encoding="utf-8")
    return c


@pytest.mark.parametrize("event", ["PostToolUse", "PostToolUseFailure"])
def test_decoy_output_is_caught_whether_the_call_worked_or_failed(layout, event):
    """Before 0.1.7 the output of a failed command was not scanned at all."""
    secret = _plant(layout)["aws_access_key"]
    text = {"tool_response": {"stdout": secret}} if event == "PostToolUse" else {"error": f"exit 1 {secret}"}
    out = asyncio.run(post_tool_use({
        "hook_event_name": event, "tool_name": "Bash", "tool_use_id": "t1",
        "tool_input": {"command": "grep -rn AKIA ."}, "cwd": str(layout.root), **text}, layout))
    assert (layout.state_dir / "canary_taint.json").exists() or layout.quarantine_flag.exists()
    assert (out.get("hookSpecificOutput") or {}).get("hookEventName", event) == event


def test_rejected_prompt_is_recorded_on_the_next_turn(layout):
    assert _decide(layout, tool_use_id="tu_no", prompt_id="p1")[0] == "ask"
    _decide(layout, tool_use_id="tu_next", prompt_id="p2", tool_input={"command": "git status"})
    assert [r["tool_use_id"] for r in _events(layout, "native_prompt_not_run")] == ["tu_no"]


def test_the_ran_record_names_the_command_without_its_secrets(layout):
    from sandbox.tui.app import _format_feed_line

    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    call = {"tool_input": {"command": f"docker login -p {secret}"}, "tool_use_id": "tu_ran"}
    assert _decide(layout, **call)[0] == "ask"
    asyncio.run(post_tool_use(
        {**_base_payload(layout, session_id="agent-a", **call), "hook_event_name": "PostToolUse",
         "tool_response": {"stdout": "ok"}}, layout))
    ran = _events(layout, "native_prompt_ran")[0]
    assert "docker login" in ran["command"] and secret not in json.dumps(ran)
    assert "docker login" in _format_feed_line(ran, "native_prompt_ran")

    log = (layout.logs_dir / "activity.log").read_text(encoding="utf-8")
    assert "docker login" in log and secret not in log
    assert "ASKED" in log and "APPROVED" in log and log.count("tu_ran") == 2


def test_native_activity_no_result(layout):
    assert _decide(layout, tool_use_id="tu_none", prompt_id="p1")[0] == "ask"
    _decide(layout, prompt_id="p2", tool_input={"command": "git status"})
    log = (layout.logs_dir / "activity.log").read_text(encoding="utf-8")
    assert "tu_none" in log and "no result seen" in log and "DENIED" not in log


def test_native_activity_write_error(layout, monkeypatch):
    from sandbox.connector.queue import EscalationQueue

    def broken(*args):
        raise OSError("full")

    monkeypatch.setattr(EscalationQueue, "_activity", broken)
    assert _decide(layout)[0] == "ask"


@pytest.mark.parametrize("name", ["logs_cmd", "_watch_plain", "export_evidence_cmd"])
def test_activity_hints(name):
    import inspect
    from sandbox.cli import connector_cmds, evidence_cmds

    cmd = getattr(evidence_cmds if name.startswith("export") else connector_cmds, name)
    source = inspect.getsource(getattr(cmd, "callback", cmd))
    assert "sandbox verify" not in source and "sandbox explain" not in source
    assert "haltwire " in source


def test_subagent_question_keeps_its_id(layout):
    _decide(layout, agent_id="child12345", agent_type="Explore")
    [path] = layout.pending_dir.glob("*.json")
    assert "child12345" in path.read_text(encoding="utf-8")


def test_activity_uses_same_id_as_machine_marker(layout):
    from types import SimpleNamespace
    from sandbox.connector.hook_eval import _native_activity

    layout.hook_call = SimpleNamespace(request_id="machine-id")
    _native_activity(layout, {"event": "native_prompt_shown", "tool_use_id": "host-id"})
    _native_activity(layout, {"event": "native_prompt_not_run", "tool_use_id": "machine-id"})
    log = (layout.logs_dir / "activity.log").read_text(encoding="utf-8")
    assert log.count("machine-id") == 2
