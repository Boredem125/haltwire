"""Finding 2 (D1-D3): an agent cannot use a worktree it creates.

Today a session pinned in the main project is refused every call in a new
worktree of the same project: "Start a session in the destination worktree
before using its policy."  That breaks the normal use, including Claude's own
worktrees in ``.claude/worktrees/``, and subagents that work in one.
"""
import asyncio
import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd
from sandbox.connector import approval, keyhome, presets, tripwire, workspace, worktrees
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import save_policy
from sandbox.connector.queue import EscalationQueue


# ---------------------------------------------------------------------------
# helpers (same style as test_worktree_sessions.py / test_session_pins.py)
# ---------------------------------------------------------------------------

def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
         "-C", str(root), *map(str, args)],
        input=data, capture_output=True, check=True, timeout=20,
    ).stdout


def repo(root):
    root.mkdir()
    git(root, "init", "-q")
    git(root, "fast-import", "--quiet", data=(
        b"commit refs/heads/main\ncommitter Test <t@local> 1000000000 +0000\n"
        b"data 4\ntest\n\ndone\n"))
    git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    return root


def add(main, name, parent=None):
    path = (parent or main.parent) / name
    git(main, "worktree", "add", "--detach", path, "HEAD")
    return path


def init(root):
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        out = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp",
                                             "--no-canaries"])
    assert out.exit_code == 0, out.output


def start(root, sid="parent", source="startup"):
    from sandbox.connector.sessions import resolve_event
    return resolve_event("codex", {"hook_event_name": "SessionStart",
                                    "source": source, "cwd": str(root),
                                    "session_id": sid})


def call(cwd, sid, tool, inp, agent="codex"):
    """Make a tool call through the full pinned-session path."""
    from sandbox.connector.sessions import pre_tool_use
    payload = {"hook_event_name": "PreToolUse", "cwd": str(cwd),
               "session_id": sid, "tool_name": tool, "tool_input": inp}
    return asyncio.run(pre_tool_use(agent, payload))


def decision(result):
    hso = result.get("hookSpecificOutput", {})
    return hso.get("permissionDecision"), hso.get("permissionDecisionReason", "")


# ---------------------------------------------------------------------------
# A call in a worktree of the pinned project uses the pinned policy
# ---------------------------------------------------------------------------

def test_worktree_call_allowed_under_pinned_policy(tmp_path):
    # FAILS-NOW: destination_policy raises "Start a session in the destination
    # worktree before using its policy."
    main = repo(tmp_path / "main")
    start(main, "s1")
    wt = add(main, "wt")

    result = call(wt, "s1", "Read", {"file_path": str(wt / "notes")})
    verdict, reason = decision(result)
    assert "Start a session" not in reason, \
        f"Worktree call wrongly refused with destination error: {reason}"


def test_worktree_call_denied_by_pinned_policy(tmp_path):
    # FAILS-NOW: the deny comes from "Start a session" instead of from
    # the pinned policy's deny_tools list.
    main = repo(tmp_path / "main")
    lo = start(main, "s1")
    policy = presets.build("solo")
    policy.deny_tools = ["Read"]
    save_policy(policy, lo.policy_file)

    wt = add(main, "wt")

    result = call(wt, "s1", "Read", {"file_path": str(wt / "notes")})
    verdict, reason = decision(result)
    assert verdict == "deny", "Call should be denied by the pinned policy"
    assert "Start a session" not in reason, \
        f"Deny reason must come from policy, not destination check: {reason}"


# ---------------------------------------------------------------------------
# Claude worktree inside .claude/worktrees/
# ---------------------------------------------------------------------------

def test_claude_worktree_in_project_dir(tmp_path, monkeypatch):
    # FAILS-NOW: same "Start a session" refusal for a worktree under
    # .claude/worktrees/, which Claude uses for its own subagent workspaces.
    main = repo(tmp_path / "main")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(main))

    from sandbox.connector.sessions import resolve_event
    resolve_event("claude", {"hook_event_name": "SessionStart",
                              "source": "startup", "cwd": str(main),
                              "session_id": "c1"})

    wt_dir = main / ".claude" / "worktrees"
    wt_dir.mkdir(parents=True, exist_ok=True)
    wt = wt_dir / "feature"
    git(main, "worktree", "add", "--detach", str(wt), "HEAD")

    result = call(wt, "c1", "Read", {"file_path": "notes"}, agent="claude")
    verdict, reason = decision(result)
    assert "Start a session" not in reason, \
        f"Claude worktree call wrongly refused: {reason}"


# ---------------------------------------------------------------------------
# Freeze is shared: freeze M -> W refused; freeze W -> M refused
# ---------------------------------------------------------------------------

def test_freeze_main_denies_worktree_call(tmp_path):
    # FAILS-NOW: the destination check raises "Start a session" before the
    # quarantine check can run, so the deny reason is wrong.
    main = repo(tmp_path / "main")
    lo = start(main, "s1")
    wt = add(main, "wt")

    tripwire.quarantine(lo, "s1", {"kind": "test"})

    result = call(wt, "s1", "Bash", {"command": "echo test"})
    verdict, reason = decision(result)
    assert verdict == "deny", "Call in worktree must be denied when main is frozen"
    assert "Start a session" not in reason, \
        f"Deny must be for freeze, not destination check: {reason}"


def test_freeze_worktree_denies_main_call(tmp_path):
    # PASSES-NOW guard: the freeze propagates through the group, and the call
    # in main uses the pinned layout directly (no destination check).
    main = repo(tmp_path / "main")
    lo = start(main, "s1")
    wt = add(main, "wt")

    # Freeze from the worktree's layout (not through the pinned session)
    wt_lo = workspace.resolve_session(wt)
    tripwire.quarantine(wt_lo, "s1", {"kind": "test"})

    result = call(main, "s1", "Bash", {"command": "echo test"})
    verdict, reason = decision(result)
    assert verdict == "deny", "Call in main must be denied when worktree is frozen"


# ---------------------------------------------------------------------------
# Worktree of ANOTHER known main project
# ---------------------------------------------------------------------------

def test_worktree_of_another_project_uses_its_policy(tmp_path):
    # FAILS-NOW: "Start a session in the destination worktree before using
    # its policy" because the worktree has no haltwire data, even though its
    # main project does.
    launch = repo(tmp_path / "launch")
    start(launch, "s1")

    other = repo(tmp_path / "other")
    workspace.resolve_session(other)

    # Set the other project's policy to deny Bash
    n_lo = workspace.existing(other)
    policy = presets.build("solo")
    policy.deny_tools = ["Bash"]
    save_policy(policy, n_lo.policy_file)

    wt = add(other, "wt_of_other")

    result = call(wt, "s1", "Bash", {"command": "echo test"})
    verdict, reason = decision(result)
    assert "Start a session" not in reason, \
        f"Worktree of another known project wrongly refused: {reason}"


# ---------------------------------------------------------------------------
# Worktree with its own .sandbox (guard tests)
# ---------------------------------------------------------------------------

def test_reviewed_worktree_uses_own_policy(tmp_path):
    # PASSES-NOW guard: a worktree with its own reviewed .sandbox already
    # works through the destination check because workspace.existing returns
    # a layout for it.
    main = repo(tmp_path / "main")
    start(main, "s1")
    wt = add(main, "wt")

    # Give the worktree its own reviewed .sandbox
    init(wt)
    wt_lo = workspace.existing(wt)
    policy = presets.build("solo")
    policy.deny_tools = ["Read"]
    save_policy(policy, wt_lo.policy_file)

    result = call(wt, "s1", "Read", {"file_path": str(wt / "notes")})
    verdict, reason = decision(result)
    assert verdict == "deny", "Reviewed worktree's policy must be enforced"
    assert "Start a session" not in reason


def test_unreviewed_worktree_refused(tmp_path):
    # PASSES-NOW guard: a worktree with an unreviewed .sandbox is refused
    # with an "Unreviewed destination" message, not "Start a session".
    main = repo(tmp_path / "main")
    start(main, "s1")
    wt = add(main, "wt")

    # Create an unreviewed .sandbox in the worktree
    sb = wt / ".sandbox"
    sb.mkdir()
    (sb / "policy.json").write_text("{}")

    result = call(wt, "s1", "Read", {"file_path": str(wt / "notes")})
    verdict, reason = decision(result)
    assert verdict == "deny", "Unreviewed worktree must be refused"


# ---------------------------------------------------------------------------
# Forged, stale or contradictory worktree links are still refused
# ---------------------------------------------------------------------------

def test_forged_worktree_links_still_refused(tmp_path):
    # PASSES-NOW guard: forged links must still be refused, even after the fix
    # loosens the destination check for valid worktrees.
    main = repo(tmp_path / "main")
    start(main, "s1")
    wt = add(main, "wt")

    # Forge the gitdir backlink to point somewhere wrong
    admin = main / ".git" / "worktrees" / "wt"
    gitdir_file = admin / "gitdir"
    if gitdir_file.exists():
        gitdir_file.write_text(str(tmp_path / "nowhere" / ".git"))

    result = call(wt, "s1", "Read", {"file_path": str(wt / "notes")})
    verdict, reason = decision(result)
    assert verdict == "deny", "Forged worktree links must be refused"


# ---------------------------------------------------------------------------
# Subagent-style call in a worktree: not refused for lack of a session
# ---------------------------------------------------------------------------

def test_subagent_in_worktree_not_refused(tmp_path):
    # FAILS-NOW: a subagent call (same session id, cwd in worktree, no
    # SessionStart in the worktree) is refused with "Start a session".
    main = repo(tmp_path / "main")
    start(main, "s1")
    wt = add(main, "wt")

    from sandbox.connector.sessions import pre_tool_use
    payload = {"hook_event_name": "PreToolUse", "cwd": str(wt),
               "session_id": "s1", "tool_name": "Read",
               "tool_input": {"file_path": "notes"},
               "agent_id": "sub-001", "agent_type": "task"}
    result = asyncio.run(pre_tool_use("codex", payload))
    verdict, reason = decision(result)
    assert "Start a session" not in reason, \
        f"Subagent call in worktree wrongly refused: {reason}"


# ---------------------------------------------------------------------------
# Approvals stay separate between worktrees
# ---------------------------------------------------------------------------

def test_approvals_separate_between_worktrees(tmp_path):
    # FAILS-NOW: the call in the worktree fails with "Start a session" before
    # the approval system can even run.  After the fix, an approval given in
    # the main project must not auto-allow the same command in the worktree.
    from sandbox.connector.sessions import pre_tool_use

    main = repo(tmp_path / "main")
    lo = start(main, "s1")

    # Policy: escalate network MCP tools
    policy = presets.build("solo")
    policy.native_prompt = False
    policy.triggers.network = "escalate"
    save_policy(policy, lo.policy_file)

    wt = add(main, "wt")

    # Make a network-classified call in main -> should escalate
    ev_m = {"hook_event_name": "PreToolUse", "cwd": str(main),
            "session_id": "s1", "tool_name": "mcp__docs__list",
            "tool_input": {}}
    asyncio.run(pre_tool_use("codex", ev_m))

    # Approve the pending request in main
    q = EscalationQueue(workspace.existing(main))
    pending = q.list_pending()
    if pending:
        rid = pending[0]["request_id"]
        asyncio.run(approval.approve(workspace.existing(main), rid, "bob"))

    # The same call in the worktree must NOT be auto-allowed
    ev_w = {"hook_event_name": "PreToolUse", "cwd": str(wt),
            "session_id": "s1", "tool_name": "mcp__docs__list",
            "tool_input": {}}
    result = asyncio.run(pre_tool_use("codex", ev_w))
    verdict, reason = decision(result)

    assert "Start a session" not in reason, \
        f"Wrong refusal reason: {reason}"
    if verdict == "allow":
        pytest.fail("Approval from main must not carry to worktree")
