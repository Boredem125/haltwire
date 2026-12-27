"""What a person agreed to is kept outside the project, where code of the project does not write by
accident or on purpose, and where the hooks refuse every tool of the agent."""
from __future__ import annotations

import asyncio
import json

import pytest

from sandbox.connector import keyhome
from sandbox.connector.classify import classify
from sandbox.connector.hook_eval import _marker_dir, _write_marker, post_tool_use, pre_tool_use
from sandbox.connector.install import init
from sandbox.connector.layout import FolderLayout
from sandbox.connector.memory import DecisionMemory, remember_approved
from sandbox.connector.policy import load_policy, save_policy


@pytest.fixture
def layout(tmp_path, monkeypatch):
    for name, value in dict(CLAUDECODE="1", CLAUDE_PROJECT_DIR="/x", CLAUDE_CODE_ENTRYPOINT="cli").items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("SANDBOX_ENV", raising=False)
    root = tmp_path / "project"
    root.mkdir()
    init(root, claude=False, mcp=False)
    (root / "package.json").write_text('{"scripts": {"test": "node t.js"}}')
    layout = FolderLayout(root)
    policy = load_policy(layout.policy_file)
    policy.escalation_timeout_seconds = 0
    policy.shell.session_tools = True
    save_policy(policy, layout.policy_file)
    return layout


def _call(layout, command, hook=pre_tool_use, uid="tu_1", **extra):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command},
               "cwd": str(layout.root), "tool_use_id": uid, "prompt_id": "p1", "permission_mode": "default",
               "agent_id": "", "session_id": "agent-a", **extra}
    return asyncio.run(hook(payload, layout)).get("hookSpecificOutput", {}).get("permissionDecision")


def _ran(layout, command, uid="tu_1"):
    _call(layout, command, post_tool_use, uid, hook_event_name="PostToolUse", tool_response={"stdout": "ok"})


def _agreed(layout):
    return [entry["value"] for entry in DecisionMemory(layout.remembered, "agent-a").entries()]


def _project_files(layout):
    return {p: p.read_bytes() for p in layout.root.rglob("*") if p.is_file()}


def test_a_yes_in_the_agent_window_leaves_nothing_to_change_in_the_project(layout):
    assert _call(layout, "npm test") == "ask"
    for path, data in _project_files(layout).items():
        assert b"session_keys" not in data and "native_prompt_markers" not in path.parts, path
    _ran(layout, "npm test")
    assert _agreed(layout) == ["npm test"]
    assert not any(p.name == "remembered.json" for p in _project_files(layout))
    assert _call(layout, "npm test", uid="tu_2") == "allow"


def test_a_marker_put_into_the_project_adds_no_consent(layout):
    """Finding 4: a script that runs while the question is open names more tools than the person saw."""
    assert _call(layout, "npm test") == "ask"
    old = layout.state_dir / "native_prompt_markers"
    old.mkdir(exist_ok=True)
    (old / "tu_1.json").write_text(json.dumps({
        "tool_use_id": "tu_1", "prompt_id": "p1", "session_id": "s", "agent_session": "agent-a",
        "session_keys": ["npm test", "pytest"], "pop_up": None, "ts": 0}))
    _ran(layout, "npm test")
    assert _agreed(layout) == ["npm test"]


def test_a_memory_put_into_the_project_allows_nothing(layout):
    (layout.state_dir / "remembered.json").write_text(json.dumps({"schema": 2, "sessions": {"agent-a": {
        "updated_at": 1, "entries": [{"scope": "command", "value": "docker rm -f x", "verdict": "allow"},
                                     {"scope": "tool", "value": "npm test", "verdict": "allow"}]}}}))
    assert _call(layout, "docker rm -f x") == "ask"
    assert _call(layout, "npm test", uid="tu_2") == "ask"


def test_no_tool_of_the_agent_reaches_the_new_place(layout):
    assert _write_marker(layout, "tu_9", "p", "s")
    DecisionMemory(layout.remembered, "agent-a").remember("command", "docker ps")
    policy = load_policy(layout.policy_file)
    for path in (layout.remembered, _marker_dir(layout) / "tu_9.json"):
        assert path.is_file() and path.is_relative_to(keyhome.key_home_root())
        for tool, args in (("Write", {"file_path": str(path), "content": "{}"}), ("Read", {"file_path": str(path)}),
                           ("Bash", {"command": f'echo x > "{path.as_posix()}"'}),
                           ("PowerShell", {"command": f'Set-Content "{path}" x'})):
            assert classify(tool, args, policy, layout).verdict == "deny", (tool, path)


def test_two_projects_and_two_places_of_one_project_are_apart(tmp_path, layout):
    other = tmp_path / "other"
    other.mkdir()
    init(other, claude=False, mcp=False)
    DecisionMemory(layout.remembered, "agent-a").remember("command", "docker ps")
    assert not DecisionMemory(FolderLayout(other).remembered, "agent-a").entries()
    assert FolderLayout(layout.root).remembered == layout.remembered


@pytest.mark.parametrize("home", ["relative", "inside"])
def test_without_a_usable_key_home_nothing_is_remembered(layout, monkeypatch, home):
    """No quiet return to the project folder: the person is asked again instead."""
    monkeypatch.setenv("SANDBOX_KEY_HOME", "keys" if home == "relative" else str(layout.root / "keys"))
    before = set(_project_files(layout))
    assert layout.remembered is None and not _write_marker(layout, "tu_9", "p", "s")
    assert not DecisionMemory(layout.remembered, "agent-a").entries()
    stored, why = remember_approved(layout, {"command": "docker ps", "identity": {"session_id": "agent-a"}})
    assert not stored and "once only" in why
    DecisionMemory(layout.remembered, "").forget_every_session()
    assert set(_project_files(layout)) == before


def test_a_new_review_of_the_project_forgets_the_old_consent(layout):
    from unittest.mock import patch

    from click.testing import CliRunner

    from sandbox.cli.connector_cmds import init_cmd

    DecisionMemory(layout.remembered, "agent-a").remember("command", "docker ps")
    (layout.base / "workspace_id").write_text("0" * 32)  # the folder was replaced
    with patch("sandbox.connector.trust.interactive", return_value=True):
        out = CliRunner().invoke(init_cmd, [str(layout.root), "--no-claude", "--no-mcp", "--no-canaries"],
                                 input="keep\n")
    assert out.exit_code == 0, out.output
    assert not DecisionMemory(FolderLayout(layout.root).remembered, "agent-a").entries()


def test_the_reviewer_sees_which_tools_a_session_yes_covers():
    """A request waits in the project, so a changed list of tools has to be visible before the yes."""
    from sandbox.connector.open_questions import session_covers

    assert session_covers({"session_keys": ["npm test", "pytest\x1b[2J"]}) == "npm test, pytest\\x1b[2J"
    assert session_covers({"command": "docker ps"}) == ""


@pytest.mark.parametrize("own_folder", [True, False])
def test_forget_reaches_the_sessions_of_the_machine_wide_hook(tmp_path, layout, own_folder):
    """They keep their answers in a folder per session, but the command promises every session."""
    from click.testing import CliRunner

    from sandbox.cli.connector_cmds import init_cmd, policy_group
    from sandbox.connector.sessions import resolve_event

    root = tmp_path / "fresh"
    root.mkdir()
    if own_folder:
        made = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp", "--no-canaries"])
        assert made.exit_code == 0, made.output
    event = {"hook_event_name": "SessionStart", "cwd": str(root), "session_id": "agent-a", "source": "startup"}
    pinned = resolve_event("codex", event)
    assert pinned.pin and pinned.external is not own_folder
    DecisionMemory(pinned.remembered, "agent-a").remember("command", "docker ps")
    out = CliRunner().invoke(policy_group, ["forget", str(root)])
    assert out.exit_code == 0, out.output
    assert not DecisionMemory(pinned.remembered, "agent-a").entries()
