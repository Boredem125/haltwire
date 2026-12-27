"""The byte interface used by the machine launcher."""
import io
import json
import shutil
import sys

import pytest

from sandbox.connector import (
    codex_adapter,
    keyhome,
    machine_hook,
    sessions,
    tripwire,
    workspace,
    worktrees,
)
from tests.unit.test_worktree_sessions import add, repo

SID = "00000000-0000-4000-8000-000000000001"


def event(root, kind="PreToolUse", **extra):
    # codex-rs/hooks/src/events/{session_start,pre_tool_use}.rs
    payload = {"session_id": SID, "cwd": str(root), "transcript_path": None, "model": "test",
               "hook_event_name": kind, "permission_mode": "default"}
    if kind == "SessionStart":
        payload.update(source="startup")
    elif "ToolUse" in kind:
        payload.update(turn_id="turn", tool_use_id="call", tool_name="Bash",
                       tool_input={"command": "echo ok"}, tool_target_is_remote=False)
    return {**payload, **extra}


def decide(agent, payload):
    return machine_hook.decide(agent, json.dumps(payload).encode())


def start(root, agent="claude", **extra):
    decide(agent, event(root, "SessionStart", **extra))
    return sessions.resolve_event(agent, event(root, session_id=extra.get("session_id", SID)))


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    return tmp_path


@pytest.mark.parametrize("agent", ["codex", "claude"])
def test_solo(root, agent, capsys):
    layout = start(root, agent)
    assert layout.external and not (root / ".sandbox").exists()
    assert json.loads(layout.policy_file.read_text())["preset"] == "solo"
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("agent", ["codex", "claude"])
@pytest.mark.parametrize("source", ["startup", "resume", "fork", "clear", "compact"])
def test_generation(root, agent, source):
    first = start(root, agent)
    first.remembered.write_text("yes")
    first.task_file.write_text("task")
    after = start(root, agent, source=source)
    if source == "compact":
        assert after.pin == first.pin
        assert (after.remembered.read_text(), after.task_file.read_text()) == ("yes", "task")
    else:
        assert after.pin["generation"] != first.pin["generation"]
        assert not after.remembered.exists() and not after.task_file.exists()


def test_launch_follows_project_dir(root):
    other = root / "sub"
    other.mkdir()
    layout = start(other)
    decide("claude", event(other, "UserPromptSubmit", prompt="hello"))
    assert (layout.root, layout.task_file.read_text()) == (root.resolve(), "hello")


def test_missing_launch_refused(tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    said = decide("claude", event(tmp_path, "SessionStart"))["hookSpecificOutput"]["additionalContext"]
    assert "CLAUDE_PROJECT_DIR" in said
    refused = decide("claude", event(tmp_path))["hookSpecificOutput"]
    assert refused["permissionDecision"] == "deny" and "CLAUDE_PROJECT_DIR" in refused["permissionDecisionReason"]
    assert not (keyhome.key_home_root() / "sessions").exists()


def test_child_uses_parent_pin(root):
    start(root, "codex")
    sub = event(root, agent_id="00000000-0000-4000-8000-000000000002", agent_type="explorer")
    assert decide("codex", sub) == {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}


def test_child_cannot_pin(root):
    sub = event(root, agent_id="child", agent_type="explorer")
    hso = decide("codex", sub)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert "Missing SessionStart pin" in hso["permissionDecisionReason"]


def test_codex_patch_checks_all_files(root):
    start(root, "codex")
    patch = "*** Begin Patch\n*** Add File: ok\n+x\n*** Add File: .sandbox/x\n+y\n*** End Patch"
    out = decide("codex", event(root, tool_name="apply_patch", tool_input={"command": patch}))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert out["hookSpecificOutput"]["permissionDecisionReason"]


def test_legacy_no_setup(root, monkeypatch, capsys):
    raw = json.dumps(event(root)).encode()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw)))
    assert codex_adapter.main(["--machine"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
    assert not (keyhome.key_home_root() / "sessions").exists()


def test_newer_format_no_writes(root):
    home = keyhome.key_home_root()
    marker = home / "data-format"
    marker.write_text(str(machine_hook.DATA_FORMAT + 1))
    said = decide("claude", event(root, "SessionStart"))["hookSpecificOutput"]["additionalContext"]
    assert "newer" in said
    refused = decide("claude", event(root))["hookSpecificOutput"]
    assert refused["permissionDecision"] == "deny" and "newer" in refused["permissionDecisionReason"]
    assert list(home.iterdir()) == [marker] and marker.read_text() == "2"
    assert not list(root.iterdir())


@pytest.mark.parametrize("kind", ["PostToolUse", "PostToolUseFailure"])
def test_lost_worktree_freezes_group(root, monkeypatch, kind):
    main = repo(root / "main")
    tree = add(main, "tree")
    owner = workspace.resolve_session(main)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tree))
    layout = start(tree)
    canaries = tripwire.mint("test")
    (layout.state_dir / "canaries.json").write_text(json.dumps(canaries))
    token = canaries["aws_access_key"]
    output = {"error": token} if kind.endswith("Failure") else {"tool_response": {"stdout": token}}
    shutil.rmtree(tree)
    with pytest.raises(workspace.WorkspaceError):
        decide("claude", event(tree, kind, **output))
    assert worktrees.freeze_state(owner) == "frozen"
    assert not tree.exists()


@pytest.mark.parametrize("kind", ["PostToolUse", "PostToolUseFailure"])
def test_a_call_from_before_the_installation_is_no_damage(root, kind):
    """Claude Code turns new hooks on in open sessions too, even while a command runs. The end of
    that command belongs to a session haltwire never saw. An exception would ask for a repair."""
    answer = decide("claude", event(root, kind, tool_response={"stdout": "ok"}))
    assert "decision" not in answer
    note = answer["hookSpecificOutput"]
    assert note["hookEventName"] == kind
    assert "not checked" in note["additionalContext"] and "repair" not in note["additionalContext"]
    # The next call opens the session as usual.
    decide("claude", event(root))
    assert decide("claude", event(root, kind, tool_response={"stdout": "ok"})) == {}


@pytest.mark.parametrize("left", [".scan", ".json"])
def test_a_session_with_half_its_pin_is_damage(root, left):
    layout = start(root)
    pins = keyhome.key_home_root() / "sessions"
    for suffix in {".scan", ".json"} - {left}:
        (pins / (layout.pin["key"] + suffix)).unlink()
    if left == ".json":
        (pins / (layout.pin["key"] + ".json")).write_text("{}")
    with pytest.raises(workspace.WorkspaceError):
        decide("claude", event(root, "PostToolUse", tool_response={"stdout": "ok"}))


def test_worktree_change_journal(root, monkeypatch):
    main = repo(root / "main")
    tree = add(main, "tree")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(main))
    layout = start(main)
    target = tree / "file"
    target.write_text("before\n")
    call = event(tree, tool_name="Write", tool_input={"file_path": "file", "content": "after\n"})
    decide("claude", call)
    target.write_text("after\n")
    decide("claude", {**call, "hook_event_name": "PostToolUse"})
    final = json.loads((layout.originals_dir / "index.jsonl").read_text().splitlines()[-1])
    assert (final["worktree_root"], final["verdict"]) == (str(tree.resolve()), "modified")
    change, = layout.changes_dir.glob("*.txt")
    assert "-before\n+after" in change.read_text()


def test_unverified_post_does_not_journal(root, monkeypatch):
    layout = start(root)
    target = root / "file"
    target.write_text("changed")
    monkeypatch.delenv("CLAUDE_PROJECT_DIR")
    with pytest.raises(workspace.WorkspaceError, match="CLAUDE_PROJECT_DIR"):
        decide("claude", event(root, "PostToolUse", tool_name="Write",
                               tool_input={"file_path": "file"}))
    assert not (layout.originals_dir / "index.jsonl").exists()
    assert not list(layout.changes_dir.glob("*.txt"))


def test_corrupt_pin_freezes_without_journaling(root):
    layout = start(root)
    canaries = tripwire.mint("test")
    (layout.state_dir / "canaries.json").write_text(json.dumps(canaries))
    pin = keyhome.key_home_root() / "sessions" / (layout.pin["key"] + ".json")
    pin.write_text("{}")
    with pytest.raises(workspace.WorkspaceError):
        decide("claude", event(root, "PostToolUse", tool_name="Write",
                               tool_input={"file_path": "x"},
                               tool_response={"content": canaries["stripe_key"]}))
    assert worktrees.freeze_state(layout) == "frozen"
    assert not (layout.originals_dir / "index.jsonl").exists()


def test_child_remote_target(root):
    start(root, "codex")
    call = event(root, agent_id="child", agent_type="explorer", tool_target_is_remote=True)
    hso = decide("codex", call)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert hso["permissionDecisionReason"] == "Remote tool working folder cannot be verified."
