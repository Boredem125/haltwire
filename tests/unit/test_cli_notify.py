"""Tests for `haltwire notify` and `haltwire native-prompt` CLI commands,
and that classify.py denies the agent from running them.
"""
from __future__ import annotations

import os as _os
_os.environ["HALTWIRE_NOTIFY"] = "off"

import json
import os
from pathlib import Path
from unittest import mock

import pytest
from click.testing import CliRunner


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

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
        "session_id": "test-session",
    }), encoding="utf-8")
    return root


@pytest.fixture()
def runner():
    return CliRunner()


# ---------------------------------------------------------------------------
# haltwire notify
# ---------------------------------------------------------------------------

class TestNotifyCLI:
    """The `haltwire notify` command reads and writes the pop-up mode."""

    def test_notify_status(self, runner, monkeypatch, tmp_path):
        from sandbox.connector import notify
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")

        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["notify", "status"])
        assert result.exit_code == 0
        assert "on" in result.output.lower()

    def test_notify_off(self, runner, monkeypatch, tmp_path):
        from sandbox.connector import notify
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")

        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["notify", "off"])
        assert result.exit_code == 0
        assert notify.mode() == "off"

    def test_notify_on(self, runner, monkeypatch, tmp_path):
        from sandbox.connector import notify
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")

        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["notify", "on"])
        assert result.exit_code == 0
        assert notify.mode() == "on"

    def test_notify_silent(self, runner, monkeypatch, tmp_path):
        from sandbox.connector import notify
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")

        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["notify", "silent"])
        assert result.exit_code == 0
        assert notify.mode() == "silent"

    def test_notify_env_override_message(self, runner, monkeypatch, tmp_path):
        from sandbox.connector import notify
        monkeypatch.setenv("HALTWIRE_NOTIFY", "off")
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")

        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["notify", "status"])
        assert result.exit_code == 0
        assert "HALTWIRE_NOTIFY" in result.output

    def test_notify_test_does_not_crash(self, runner, monkeypatch, tmp_path, sandbox_dir):
        """The test subcommand should send a sample pop-up without crashing."""
        from sandbox.connector import notify
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        monkeypatch.setattr(notify, "_setting_path", lambda: tmp_path / "notify.json")
        # Mock _spawn so it doesn't actually send a notification
        monkeypatch.setattr(notify, "_spawn", lambda *a, **kw: True)
        monkeypatch.setattr(notify, "mode", lambda: "on")

        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["notify", "test", str(sandbox_dir)])
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# haltwire native-prompt
# ---------------------------------------------------------------------------

class TestNativePromptCLI:
    """The `haltwire native-prompt` command toggles policy.native_prompt."""

    def test_native_prompt_status_unset(self, runner, sandbox_dir):
        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["native-prompt", "status", str(sandbox_dir)])
        assert result.exit_code == 0
        # Should show that native_prompt is not set or off
        output = result.output.lower()
        assert "native" in output

    def test_native_prompt_on_unversioned(self, runner, sandbox_dir):
        """Turning native-prompt on in an unversioned folder applies directly."""
        from sandbox.cli.main import cli
        result = runner.invoke(cli, ["native-prompt", "on", str(sandbox_dir)])
        assert result.exit_code == 0

    def test_native_prompt_off(self, runner, sandbox_dir):
        from sandbox.cli.main import cli
        # First turn on
        runner.invoke(cli, ["native-prompt", "on", str(sandbox_dir)])
        result = runner.invoke(cli, ["native-prompt", "off", str(sandbox_dir)])
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# classify.py APPROVER_CLI deny check
# ---------------------------------------------------------------------------

import pytest as _pytest


@_pytest.mark.parametrize("command", [
    "haltwire notify off", "haltwire notify silent", "sandbox notify off",
    "haltwire native-prompt on", "haltwire native-prompt on .", "npx haltwire native-prompt on",
    "cd . && haltwire notify off", "python -m sandbox.cli.main native-prompt on",
])
def test_the_agent_cannot_run_these_commands(sandbox_dir, command):
    """The real hook denies them; they are for the human's terminal only."""
    import asyncio

    from sandbox.connector.hook_eval import pre_tool_use
    from sandbox.connector.layout import FolderLayout

    out = asyncio.run(asyncio.wait_for(pre_tool_use({
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": {"command": command}, "cwd": str(sandbox_dir), "session_id": "agent-a",
    }, FolderLayout(sandbox_dir)), timeout=10))
    hso = out["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert "APPROVER_CLI" in hso["permissionDecisionReason"]


def test_native_prompt_off_turns_off_an_unset_unversioned_folder(runner, sandbox_dir):
    from sandbox.cli.main import cli
    from sandbox.connector.layout import FolderLayout
    from sandbox.connector.policy import load_policy

    assert ": on" in runner.invoke(cli, ["native-prompt", "status", str(sandbox_dir)]).output
    runner.invoke(cli, ["native-prompt", "off", str(sandbox_dir)])
    assert load_policy(FolderLayout(sandbox_dir).policy_file).native_prompt is False
    assert ": off" in runner.invoke(cli, ["native-prompt", "status", str(sandbox_dir)]).output


def test_native_prompt_on_in_a_versioned_folder_waits_for_a_second_reviewer(runner, sandbox_dir):
    from sandbox.cli.main import cli
    from sandbox.connector.layout import FolderLayout
    from sandbox.connector.policy_versions import baseline

    layout = FolderLayout(sandbox_dir)
    layout.ensure_dirs()
    baseline(layout, "alice", "start")
    out = runner.invoke(cli, ["native-prompt", "on", str(sandbox_dir)]).output
    assert "second reviewer" in out and "Native prompt enabled" not in out
    assert ": off" in runner.invoke(cli, ["native-prompt", "status", str(sandbox_dir)]).output
