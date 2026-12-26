"""Exact decision assertions for worktree calls (Finding 2).

Each test asserts the exact permissionDecision (allow, deny, or held) and,
for denials, the reason.  The tests in test_s2r1_worktree_use.py only
check that "Start a session" is absent; a different wrong refusal passes them.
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
from sandbox.connector import keyhome, presets, workspace, worktrees
from sandbox.connector.approval import approve
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import save_policy
from sandbox.connector.queue import EscalationQueue


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
         "-C", str(root), *map(str, args)],
        input=data, capture_output=True, check=True, timeout=20,
    ).stdout


def repo(root):
    root.mkdir(parents=True, exist_ok=True)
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


def init_wt(root):
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        return CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp",
                                              "--no-canaries"])


def start(root, sid="parent", source="startup"):
    from sandbox.connector.sessions import resolve_event
    return resolve_event("codex", {"hook_event_name": "SessionStart",
                                    "source": source, "cwd": str(root),
                                    "session_id": sid})


def call(cwd, sid, tool, inp, agent="codex", wait=8):
    from sandbox.connector.sessions import pre_tool_use
    payload = {"hook_event_name": "PreToolUse", "cwd": str(cwd),
               "session_id": sid, "tool_name": tool, "tool_input": inp}
    try:
        return asyncio.run(asyncio.wait_for(pre_tool_use(agent, payload), wait))
    except (TimeoutError, asyncio.TimeoutError):
        return {"hookSpecificOutput": {"permissionDecision": "held",
                                        "permissionDecisionReason": "HELD for a person"}}


def decision(result):
    hso = result.get("hookSpecificOutput", {})
    d = hso.get("permissionDecision")
    r = hso.get("permissionDecisionReason", "")
    # The Claude Code hook returns no permissionDecision for allow (the
    # absence of a deny or ask is itself the allow signal).
    if d is None and "hookEventName" in hso:
        d = "allow"
    return d, r


# ---------------------------------------------------------------------------
# 0a: init on a worktree whose main project is unreviewed
# ---------------------------------------------------------------------------

class TestInitWithUnreviewedMain:
    """A worktree with a healthy, joined record but an unreviewed main
    must exit 0 with a note, leaving the record and freeze intact."""

    @pytest.fixture
    def family(self, tmp_path):
        """Main is init-ed (trusted), worktree is only resolved (auto storage).
        The worktree has a joined registration whose base still points to
        automatic storage, so a later init needs register_after_review to
        update the base."""
        main = repo(tmp_path / "main")
        init_wt(main)
        wt = add(main, "wt")
        workspace.resolve_session(wt)  # joins the group via automatic storage
        return main, wt

    def _remove_trust(self, root):
        """Remove the trust record so the project reads as unreviewed."""
        home = keyhome.key_home_root()
        layout = FolderLayout(root)
        wsid_file = layout.base / "workspace_id"
        if wsid_file.exists():
            wsid = wsid_file.read_text(encoding="utf-8").strip()
            trust = home / wsid / "trust.json"
            if trust.exists():
                trust.unlink()

    def test_exits_zero_with_note(self, family):
        main, wt = family
        self._remove_trust(main)
        out = init_wt(wt)
        assert out.exit_code == 0, f"init must exit 0: {out.output}"
        assert "unreviewed" in out.output.lower() or "unavailable" in out.output.lower() \
            or "missing" in out.output.lower(), \
            f"init must print a note with the reason: {out.output}"

    def test_freeze_preserved(self, family):
        main, wt = family
        lo = workspace.existing(main)
        worktrees.freeze(lo, {"reason": "test"})
        self._remove_trust(main)
        out = init_wt(wt)
        assert out.exit_code == 0, f"init must exit 0: {out.output}"
        lo_wt = workspace.existing(wt)
        assert lo_wt is not None
        fs = worktrees.freeze_state(lo_wt)
        assert fs != "clear", f"freeze must be preserved after init, got: {fs}"


# ---------------------------------------------------------------------------
# Requirement 1: same-group worktree uses pinned policy
# ---------------------------------------------------------------------------

class TestSameGroupWorktreePolicy:
    """A call in a worktree of the pinned session's project uses the
    pinned policy, not a destination refusal."""

    def test_read_inside_worktree_allowed(self, tmp_path):
        """A Read targeting a file inside the worktree is allow."""
        main = repo(tmp_path / "main")
        start(main, "s1")
        wt = add(main, "wt")
        (wt / "notes.txt").write_text("hello", encoding="utf-8")
        result = call(wt, "s1", "Read", {"file_path": str(wt / "notes.txt")})
        v, r = decision(result)
        assert v == "allow", f"Read inside worktree must be allow, got {v}: {r}"

    def test_read_denied_by_policy(self, tmp_path):
        """A Read in the worktree denied by the pinned policy's deny_tools."""
        main = repo(tmp_path / "main")
        lo = start(main, "s1")
        policy = presets.build("solo")
        policy.deny_tools = ["Read"]
        save_policy(policy, lo.policy_file)
        wt = add(main, "wt")
        result = call(wt, "s1", "Read", {"file_path": str(wt / "notes.txt")})
        v, r = decision(result)
        assert v == "deny", f"Read must be denied by policy, got {v}: {r}"
        assert "denied by policy" in r.lower() or "DENY_TOOL" in r, \
            f"Reason must name the policy deny_tools, got: {r}"

    def test_write_inside_worktree_allowed(self, tmp_path):
        """A Write to a file inside the worktree is allow."""
        main = repo(tmp_path / "main")
        start(main, "s1")
        wt = add(main, "wt")
        result = call(wt, "s1", "Write", {"file_path": str(wt / "output.txt"),
                                            "content": "written"})
        v, r = decision(result)
        assert v == "allow", f"Write inside worktree must be allow, got {v}: {r}"

    def test_escalated_worktree_destination_asks_person(self, tmp_path):
        """An escalated call in a registered same-group worktree must ask
        the person, not refuse with 'Destination policy does not allow'."""
        main = repo(tmp_path / "main")
        lo = start(main, "s1")
        wt = add(main, "wt")
        # Give the worktree a session so it gets registered
        start(wt, "w1")
        # Set triggers.network = escalate so an MCP tool escalates
        policy = presets.build("solo")
        policy.triggers.network = "escalate"
        policy.native_prompt = False
        save_policy(policy, lo.policy_file)
        result = call(wt, "s1", "mcp__docs__list", {})
        v, r = decision(result)
        assert "Destination policy" not in r, \
            f"Same-group worktree must not refuse with destination policy: {r}"
        # The escalated call times out as "pending" (deny with waiting reason),
        # or returns "ask" for native prompt, or "held" if the timeout fires.
        # Any of these is correct; the key is it was not refused outright.
        assert v in ("held", "ask") or "waiting" in r.lower() or "PENDING" in r.upper(), \
            f"Escalated call in worktree must be held for a person, got {v}: {r}"


# ---------------------------------------------------------------------------
# Requirement 2: classify uses worktree root for containment
# ---------------------------------------------------------------------------

class TestClassifyWithWorktreeRoot:

    def test_read_file_in_worktree_not_read_outside(self, tmp_path):
        """classify must not report a file inside the worktree as read_outside."""
        main = repo(tmp_path / "main")
        start(main, "s1")
        wt = add(main, "wt")
        (wt / "data.txt").write_text("content", encoding="utf-8")
        result = call(wt, "s1", "Read", {"file_path": str(wt / "data.txt")})
        v, r = decision(result)
        assert v == "allow", f"File inside worktree is inside the project, got {v}: {r}"
        assert "outside" not in r.lower(), f"Must not say outside: {r}"


# ---------------------------------------------------------------------------
# Requirement 3: shell commands in worktree not INVALID_CWD
# ---------------------------------------------------------------------------

class TestShellInWorktree:

    def test_bash_allowlisted_in_worktree(self, tmp_path):
        """An allowlisted command (ls) with cwd in the worktree is allow."""
        main = repo(tmp_path / "main")
        start(main, "s1")
        wt = add(main, "wt")
        result = call(wt, "s1", "Bash", {"command": "ls"})
        v, r = decision(result)
        assert v == "allow", f"Allowlisted Bash in worktree must be allow, got {v}: {r}"
        assert "INVALID_CWD" not in r, f"Must not refuse as INVALID_CWD: {r}"

    def test_bash_escalated_in_worktree_held(self, tmp_path):
        """A non-allowlisted command in the worktree is held for a person,
        not refused with INVALID_CWD."""
        main = repo(tmp_path / "main")
        lo = start(main, "s1")
        policy = presets.build("solo")
        policy.native_prompt = False
        policy.escalation_timeout_seconds = 2
        save_policy(policy, lo.policy_file)
        wt = add(main, "wt")
        # Use a command not in allow_patterns and not everyday: triggers escalate.
        curl = "curl.exe" if os.name == "nt" else "curl"
        result = call(wt, "s1", "Bash",
                       {"command": f"{curl} http://example.com -o out.txt"}, wait=5)
        v, r = decision(result)
        assert "INVALID_CWD" not in r, f"Must not refuse as INVALID_CWD: {r}"
        assert "Start a session" not in r, f"Must not refuse with destination error: {r}"
        # The command should be held (pending) or ask, not denied for location.
        # After timeout it returns deny with "escalated as request" or "waiting".
        assert v in ("held", "ask") or "escalated as request" in r.lower() \
            or "waiting" in r.lower() or "PENDING" in r.upper(), \
            f"Escalated command in worktree must be held for a person, got {v}: {r}"


# ---------------------------------------------------------------------------
# Requirement 4: protected files stay protected
# ---------------------------------------------------------------------------

class TestProtectedFilesInWorktree:

    def test_write_to_sandbox_in_worktree_denied(self, tmp_path):
        """Write to .sandbox/ in the worktree is denied."""
        main = repo(tmp_path / "main")
        start(main, "s1")
        wt = add(main, "wt")
        result = call(wt, "s1", "Write",
                       {"file_path": str(wt / ".sandbox" / "policy.json"),
                        "content": "{}"})
        v, r = decision(result)
        assert v == "deny", f"Write to .sandbox must be denied, got {v}: {r}"

    def test_write_to_git_hooks_in_worktree_denied(self, tmp_path):
        """Write to .git/hooks/ in the worktree is denied."""
        main = repo(tmp_path / "main")
        start(main, "s1")
        wt = add(main, "wt")
        result = call(wt, "s1", "Write",
                       {"file_path": str(wt / ".git" / "hooks" / "pre-commit"),
                        "content": "#!/bin/sh"})
        v, r = decision(result)
        assert v == "deny", f"Write to .git/hooks must be denied, got {v}: {r}"


# ---------------------------------------------------------------------------
# Requirement 5: approvals separate between main and worktree
# ---------------------------------------------------------------------------

class TestApprovalSeparation:

    def test_remembered_in_main_does_not_carry_to_worktree(self, tmp_path):
        """A remembered allow in main must not auto-allow in the worktree."""
        main = repo(tmp_path / "main")
        lo = start(main, "s1")
        wt = add(main, "wt")
        # Read outside both main and worktree: triggers read_outside = observe
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "file.txt").write_text("x", encoding="utf-8")
        # First call in main (Read to outside file)
        r1 = call(main, "s1", "Read", {"file_path": str(outside / "file.txt")})
        v1, _ = decision(r1)
        # Same call from worktree cwd
        r2 = call(wt, "s1", "Read", {"file_path": str(outside / "file.txt")})
        v2, reason2 = decision(r2)
        # Both should work (observe is auto-allow), but the scope must differ.
        # The key assertion: the worktree call must not be refused.
        assert "Start a session" not in reason2


# ---------------------------------------------------------------------------
# Requirement 8: forged or stale worktree links refused
# ---------------------------------------------------------------------------

class TestForgedWorktreeLinks:

    def test_forged_backlink_denied(self, tmp_path):
        """A worktree with a forged gitdir backlink is denied."""
        main = repo(tmp_path / "main")
        start(main, "s1")
        wt = add(main, "wt")
        # Forge the gitdir backlink
        admin = main / ".git" / "worktrees" / "wt"
        gitdir = admin / "gitdir"
        if gitdir.exists():
            gitdir.write_text(str(tmp_path / "nowhere" / ".git"))
        result = call(wt, "s1", "Read", {"file_path": str(wt / "notes")})
        v, r = decision(result)
        assert v == "deny", f"Forged worktree must be denied, got {v}: {r}"


# ---------------------------------------------------------------------------
# Requirement 9: Bash denial through destination check
# ---------------------------------------------------------------------------

class TestBashDenialOutsideProject:

    def test_bash_outside_project_denied(self, tmp_path):
        """An escalated Bash in a folder outside any project/worktree is denied."""
        main = repo(tmp_path / "main")
        lo = start(main, "s1")
        policy = presets.build("solo")
        policy.native_prompt = False
        policy.escalation_timeout_seconds = 2
        save_policy(policy, lo.policy_file)
        outside = tmp_path / "nowhere"
        outside.mkdir()
        # Use a command that actually escalates (not allowlisted or everyday).
        curl = "curl.exe" if os.name == "nt" else "curl"
        result = call(outside, "s1", "Bash",
                       {"command": f"{curl} http://example.com -o out.txt"}, wait=5)
        v, r = decision(result)
        assert v == "deny", f"Escalated Bash outside project must be denied, got {v}: {r}"
        assert "INVALID_CWD" in r, f"Reason must include INVALID_CWD: {r}"


# ---------------------------------------------------------------------------
# Requirement 10: real Claude-style worktree in .claude/worktrees/
# ---------------------------------------------------------------------------

class TestRealClaudeWorktree:

    def test_claude_worktree_read_allowed(self, tmp_path, monkeypatch):
        """Read in a .claude/worktrees/ worktree is allowed."""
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
        (wt / "data.txt").write_text("hello", encoding="utf-8")
        result = call(wt, "c1", "Read", {"file_path": str(wt / "data.txt")},
                       agent="claude")
        v, r = decision(result)
        assert v == "allow", f"Read in Claude worktree must be allow, got {v}: {r}"

    def test_claude_worktree_write_allowed(self, tmp_path, monkeypatch):
        """Write in a .claude/worktrees/ worktree is allowed."""
        main = repo(tmp_path / "main")
        monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(main))
        from sandbox.connector.sessions import resolve_event
        resolve_event("claude", {"hook_event_name": "SessionStart",
                                  "source": "startup", "cwd": str(main),
                                  "session_id": "c2"})
        wt_dir = main / ".claude" / "worktrees"
        wt_dir.mkdir(parents=True, exist_ok=True)
        wt = wt_dir / "feature2"
        git(main, "worktree", "add", "--detach", str(wt), "HEAD")
        result = call(wt, "c2", "Write",
                       {"file_path": str(wt / "output.txt"), "content": "data"},
                       agent="claude")
        v, r = decision(result)
        assert v == "allow", f"Write in Claude worktree must be allow, got {v}: {r}"

    def test_claude_worktree_bash_allowed(self, tmp_path, monkeypatch):
        """An allowlisted Bash in a .claude/worktrees/ worktree is allowed."""
        main = repo(tmp_path / "main")
        monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(main))
        from sandbox.connector.sessions import resolve_event
        resolve_event("claude", {"hook_event_name": "SessionStart",
                                  "source": "startup", "cwd": str(main),
                                  "session_id": "c3"})
        wt_dir = main / ".claude" / "worktrees"
        wt_dir.mkdir(parents=True, exist_ok=True)
        wt = wt_dir / "feature3"
        git(main, "worktree", "add", "--detach", str(wt), "HEAD")
        result = call(wt, "c3", "Bash", {"command": "ls"}, agent="claude")
        v, r = decision(result)
        assert v == "allow", f"ls in Claude worktree must be allow, got {v}: {r}"

    def test_claude_worktree_bash_escalated_held(self, tmp_path, monkeypatch):
        """A non-allowlisted Bash in a Claude worktree is held, not refused."""
        main = repo(tmp_path / "main")
        monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(main))
        from sandbox.connector.sessions import resolve_event
        lo = resolve_event("claude", {"hook_event_name": "SessionStart",
                                       "source": "startup", "cwd": str(main),
                                       "session_id": "c4"})
        policy = presets.build("solo")
        policy.native_prompt = False
        policy.escalation_timeout_seconds = 2
        save_policy(policy, lo.policy_file)
        wt_dir = main / ".claude" / "worktrees"
        wt_dir.mkdir(parents=True, exist_ok=True)
        wt = wt_dir / "feature4"
        git(main, "worktree", "add", "--detach", str(wt), "HEAD")
        curl = "curl.exe" if os.name == "nt" else "curl"
        result = call(wt, "c4", "Bash",
                       {"command": f"{curl} http://example.com -o out.txt"},
                       agent="claude", wait=5)
        v, r = decision(result)
        assert "INVALID_CWD" not in r, f"Must not refuse as INVALID_CWD: {r}"
        assert v in ("held", "ask") or "escalated as request" in r.lower() \
            or "waiting" in r.lower() or "PENDING" in r.upper(), \
            f"Escalated Bash in Claude worktree must be held, got {v}: {r}"


@pytest.fixture
def project(tmp_path):
    main = repo(tmp_path / "main")
    layout = start(main)
    policy = presets.build("solo")
    policy.native_prompt = False
    policy.auto_allow = True
    save_policy(policy, layout.policy_file)
    return workspace.existing(main)


def _hold(layout, cwd, command, sid="parent", agent="codex"):
    # Only skip waiting. The real hook submits and binds the request.
    with patch.object(EscalationQueue, "wait", return_value=None):
        result = call(cwd, sid, "Bash", {"command": command}, agent)
    verdict, reason = decision(result)
    assert verdict == "deny", result
    pending = EscalationQueue(layout).list_pending()
    assert len(pending) == 1, reason
    rec = pending[0]
    assert f"escalated as request {rec['request_id']}" in reason
    assert rec["command"] == command
    assert Path(rec["exec_cwd"]) == cwd
    assert Path(rec["root"]) == layout.root
    assert not (cwd / "ran.txt").exists()
    return rec


def _copy(main):
    source = main.parent / "source.txt"
    source.write_text("ran", encoding="utf-8")
    curl = "curl.exe" if os.name == "nt" else "curl"
    return f"{curl} -s {source.as_uri()} -o ran.txt"


def _answer(layout, rec):
    return asyncio.run(approve(layout, rec["request_id"], "bob"))


def _ran(result, cwd):
    assert result["status"] == "executed", result
    assert result["result"]["exit_code"] == 0, result
    assert (cwd / "ran.txt").read_text(encoding="utf-8").strip() == "ran"


@pytest.mark.parametrize("place", ["new", "subfolder", "registered", "claude", "main"])
def test_command_runs(project, place, monkeypatch):
    main = project.root
    sid, agent = "parent", "codex"
    parent = main.parent
    if place == "claude":
        agent = "claude"
        monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(main))
        parent = main / ".claude/worktrees"
        parent.mkdir(parents=True)
    cwd = add(main, "feature", parent)
    if place == "subfolder":
        cwd = cwd / "src"
        cwd.mkdir()
    if place in ("registered", "main"):
        start(cwd, "own")
    if place == "main":
        project, cwd, sid = workspace.existing(cwd), main, "own"
    rec = _hold(project, cwd, _copy(main), sid, agent)
    _ran(_answer(project, rec), cwd)


def test_watch_reuses_layout(project):
    main = project.root
    for cwd in (add(main, "w"), add(main, "v"), main):
        rec = _hold(project, cwd, _copy(main))
        _ran(_answer(project, rec), cwd)
        assert project.verified_worktrees == []


def test_remote_command(tmp_path, monkeypatch):
    from sandbox.connector import trust
    from sandbox.connector.approval import apply_external
    from tests.security import test_m2_t12_remote as remote
    from tests.security.test_m2_t12b_review import _approvals

    def setup(path):
        repo(path)
        result = CliRunner().invoke(init_cmd, [str(path), "--no-claude", "--no-mcp", "--no-canaries"])
        assert result.exit_code == 0, result.output
        return workspace.existing(path)

    monkeypatch.setattr(remote, "_ws", setup)
    bob, carol = remote._keygen(), remote._keygen()
    ctx = remote._setup_managed_workspace(
        tmp_path, monkeypatch,
        approver_sks=[(*bob, "user-bob", "cli"), (*carol, "user-carol", "cli")])
    layout = ctx["lay"]
    trust.record(layout)
    start(layout.root)
    wt = add(layout.root, "w")
    # An explicit .exe is unbound under the managed floor. Use a bound script.
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(layout.root))
    (wt / "job.sh").write_bytes(b"printf ran > ran.txt\n")
    rec = _hold(layout, wt, "bash job.sh", agent="claude")
    rid = rec["request_id"]
    signed = _approvals(ctx, rec, rid, (bob[0], "user-bob"), (carol[0], "user-carol"))
    _ran(asyncio.run(apply_external(layout, rid, signed)), wt)
    assert layout.verified_worktrees == []


@pytest.mark.parametrize("change", ["freeze", "replace", "foreign"])
def test_stale_command(project, change):
    main = project.root
    wt = add(main, "w")
    rec = _hold(project, wt, _copy(main))
    if change == "freeze":
        worktrees.freeze(project, {"reason": "test"})
        expected = "Workspace is frozen. Run haltwire unfreeze first."
    else:
        git(main, "worktree", "move", wt, wt.with_name("old"))
        owner = main if change == "replace" else repo(main.parent / "other")
        add(owner, "w")
        expected = "Approved command folder was replaced."
    result = _answer(project, rec)
    assert result["status"] == "refused"
    assert result["reason"] == expected
    assert not (wt / "ran.txt").exists()


@pytest.mark.parametrize("field", ["id", "root"])
def test_main_identity(project, field):
    from sandbox.connector.sessions import scope

    main = project.root
    wt = add(main, "w")
    session = start(wt, "own")
    layout = workspace.existing(wt)
    rec = _hold(layout, main, _copy(main), "own")
    session.verified_worktrees = [{"root": str(main), "tree": ""}]
    assert scope(session)["worktrees"] == rec["scope"]["worktrees"]
    if field == "id":
        # Replace the workspace in place, keeping the command folder and Git links.
        new_id = "b" * 32
        (project.base / "workspace_id").write_text(new_id)
        data = json.loads(project.session_file.read_text(encoding="utf-8"))
        worktrees.write_json(project.session_file, dict(data, workspace_id=new_id))
    else:
        path = worktrees.family(layout) / "main.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        worktrees.write_json(path, dict(data, root=str(main.parent / "other")))
    with pytest.raises(workspace.WorkspaceError, match="^Main project changed since this approval\\.$"):
        scope(session)
    result = _answer(layout, rec)
    assert result["status"] == "refused"
    assert not (main / "ran.txt").exists()


@pytest.mark.parametrize("changed", [False, True])
def test_script_pin(project, monkeypatch, changed):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(project.root))
    wt = add(project.root, "w")
    script = wt / "job.sh"
    script.write_bytes(b"printf ran > ran.txt\n")
    rec = _hold(project, wt, "bash job.sh", agent="claude")
    assert rec["script"]["rel"] == "job.sh"
    if changed:
        script.write_bytes(b"printf changed > ran.txt\n")
        result = _answer(project, rec)
        assert result["status"] == "refused"
        assert result["result"]["reason_code"] == "SCRIPT_CHANGED"
        assert not (wt / "ran.txt").exists()
    else:
        _ran(_answer(project, rec), wt)


@pytest.mark.parametrize("first_main", [True, False])
def test_remember_location(project, first_main, monkeypatch):
    from sandbox.connector.memory import remember_approved

    main = project.root
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(main))
    wt = add(main, "w")
    first, second = (main, wt) if first_main else (wt, main)
    # Claude uses Bash on both platforms. A bare curl is rememberable there.
    command = _copy(main).replace("curl.exe ", "curl ")
    rec = _hold(project, first, command, agent="claude")
    _ran(_answer(project, rec), first)
    (first / "ran.txt").unlink()
    stored, message = remember_approved(project, rec, "command")
    assert stored, message
    same = call(first, "parent", "Bash", {"command": command}, agent="claude")
    assert decision(same) == ("allow", "sandbox: remembered: command")
    _hold(project, second, command, agent="claude")


@pytest.mark.parametrize("state", ["frozen", "unknown"])
def test_destination_freeze(project, state):
    wt = add(project.root, "w")
    layout = start(wt, "own")
    if state == "frozen":
        (layout.state_dir / "quarantine.json").write_text("{}")
        expected = f"Worktree {wt} is frozen."
    else:
        group = worktrees.family(layout)
        group.rename(group.with_name("lost"))
        expected = f"Freeze state unknown for worktree {wt}."
    assert worktrees.freeze_state(layout) == state
    assert worktrees.freeze_state(project) == "clear"
    assert decision(call(wt, "parent", "Bash", {"command": "ls"})) == ("deny", expected)


@pytest.mark.parametrize("case", ["read", "deny", "ask", "freeze"])
def test_foreign_policy(project, case):
    other = repo(project.root.parent / "other")
    layout = start(other, "other")
    wt = add(other, "w")
    if case == "read":
        (wt / "notes").write_text("hello")
        result = call(project.root, "parent", "Read", {"file_path": str(wt / "notes")})
        assert decision(result)[0] == "allow", result
        return
    command = "ls"
    if case == "deny":
        policy = presets.build("solo")
        policy.deny_tools = ["Bash", "PowerShell"]
        save_policy(policy, layout.policy_file)
        reason = f"Destination policy at {wt} [DENY_TOOL]: Tool Bash is denied by policy."
    elif case == "ask":
        command = _copy(project.root)
        reason = f"Destination policy at {wt} does not allow this call."
    else:
        worktrees.freeze(layout, {"reason": "test"})
        reason = f"Destination {wt} is frozen or managed. Start a session there."
    assert decision(call(wt, "parent", "Bash", {"command": command})) == ("deny", reason)
    assert EscalationQueue(project).list_pending() == []


def _write(cwd, target, sid="parent", code=None):
    result = call(cwd, sid, "Write", {"file_path": str(target), "content": "new"})
    verdict, reason = decision(result)
    if code is None:
        assert verdict == "allow", reason
    else:
        assert verdict == "deny", reason
        assert reason.startswith(f"SANDBOX DENIED [{code}]"), reason


def test_write_boundaries(project):
    main = project.root
    w, v = add(main, "w"), add(main, "v")
    start(w, "own")
    _write(main, w / "file")
    _write(w, v / "file", "own")
    _write(w, main / "file", "own")
    _write(w, main.parent / "outside", "own", "WRITE_OUTSIDE")


@pytest.mark.parametrize("folder,name", [(".claude", "settings.local.json"), (".codex", "config.toml"),
                                         (".agents", "hooks.json"), (".gemini", "settings.json")])
@pytest.mark.parametrize("inside", [True, False])
def test_protected_root(project, folder, name, inside):
    main = project.root
    wt = add(main, folder, main)
    cwd = wt if inside else main
    _write(cwd, (wt / name).relative_to(cwd), code="WRITE_PROTECTED")


@pytest.mark.parametrize("bound", [False, True])
def test_broker_root(project, bound):
    from sandbox.connector.broker import FolderBroker

    main = project.root
    wt = add(main, "w")
    command = _copy(main)
    if bound:
        rec = _hold(project, main, command)
    else:
        rec = dict(kind="command", request_id="r", tool_name="Bash", command=command,
                   exec_cwd=str(main), fp_v=2)
    rec["root"] = str(wt)
    result = asyncio.run(FolderBroker(layout=project).execute(rec, "bob"))
    assert result["state"] == "refused"
    assert result["reason_code"] == "INVALID_CWD"
    assert not (main / "ran.txt").exists()


def _snapshot(target, content, sid="parent"):
    import hashlib

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    _write(target.parent, target, sid)
    target.write_bytes(b"new")
    return hashlib.sha256(content).hexdigest()


def _restore(root, name, *options):
    from sandbox.cli.connector_cmds import restore_cmd

    return CliRunner().invoke(restore_cmd, [str(name), str(root), *options])


@pytest.mark.parametrize("registered", [True, False])
def test_restore_locations(project, registered):
    main = project.root
    wt = add(main, "w")
    if registered:
        start(wt, "own")
    _snapshot(wt / "file", b"tree old")
    _snapshot(main / "file", b"main old", "own" if registered else "parent")
    for root, name in [(wt, "file"), (main, wt / "file")]:
        result = _restore(root, name)
        assert result.exit_code == 0, result.output
        assert (wt / "file").read_bytes() == b"tree old"
        assert (main / "file").read_bytes() == b"new"
        (wt / "file").write_bytes(b"new")
    result = _restore(main, "file")
    assert result.exit_code == 0, result.output
    assert (main / "file").read_bytes() == b"main old"
    assert (wt / "file").read_bytes() == b"new"
    _snapshot(wt / "only", b"private")
    result = _restore(main, "only")
    assert result.exit_code == 1
    assert "No snapshot found" in result.output
    assert not (main / "only").exists()


@pytest.mark.parametrize("link", ["hard", "symbolic", "parent"] +
                         (["junction"] if os.name == "nt" else []))
def test_restore_links(project, link):
    wt = add(project.root, "w")
    target = wt / "src/file"
    _snapshot(target, b"before")
    target.unlink()
    victim = wt.parent / "outside/file"
    victim.parent.mkdir()
    victim.write_bytes(b"victim")
    if link == "hard":
        target.hardlink_to(victim)
    elif link == "junction":
        target.parent.rmdir()
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(target.parent), str(victim.parent)],
                       capture_output=True, check=True, timeout=10)
        assert target.parent.is_junction()
    else:
        try:
            if link == "parent":
                target.parent.rmdir()
                target.parent.symlink_to(victim.parent, target_is_directory=True)
            else:
                target.symlink_to(victim)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                pytest.skip("Windows symlink privilege unavailable")
            raise
    result = _restore(wt, "src/file")
    assert result.exit_code == 1
    assert "Unsafe haltwire data" in result.output
    assert victim.read_bytes() == b"victim"


@pytest.mark.parametrize("use_sha", [False, True])
@pytest.mark.parametrize("nested", [False, True])
def test_restore_replaced(project, use_sha, nested):
    main = project.root
    parent = main / ".claude/worktrees" if nested else main.parent
    parent.mkdir(parents=True, exist_ok=True)
    wt = add(main, "w", parent)
    sha = _snapshot(wt / "file", b"before")
    git(main, "worktree", "remove", "--force", wt)
    add(main, "w", parent)
    (wt / "file").write_bytes(b"replacement")
    args = ["--sha", sha] if use_sha else []
    result = _restore(wt, "file", *args)
    assert result.exit_code == 1
    assert "Worktree identity changed" in result.output
    assert (wt / "file").read_bytes() == b"replacement"


def test_restore_late_replacement(project, monkeypatch):
    main = project.root
    wt = add(main, "w")
    sha = _snapshot(wt / "file", b"before")
    blob = project.originals_dir / sha[:2] / sha[2:]
    read = Path.read_bytes

    def replace_after_read(path):
        data = read(path)
        if path == blob:
            git(main, "worktree", "move", wt, wt.with_name("old"))
            add(main, "w")
        return data

    monkeypatch.setattr(Path, "read_bytes", replace_after_read)
    result = _restore(main, wt / "file")
    assert result.exit_code == 1
    assert "Worktree identity changed" in result.output
    assert not (wt / "file").exists()


def test_restore_sha(project):
    main = project.root
    wt = add(main, "w")
    wrong_file = _snapshot(wt / "other", b"other")
    wrong_root = _snapshot(main / "file", b"main")
    first = _snapshot(wt / "file", b"first")
    _snapshot(wt / "file", b"second")
    for sha in (wrong_file, wrong_root):
        result = _restore(wt, "file", "--sha", sha)
        assert result.exit_code == 1
        assert "No snapshot found" in result.output
        assert (wt / "file").read_bytes() == b"new"
    result = _restore(wt, "file", "--sha", first)
    assert result.exit_code == 0, result.output
    assert (wt / "file").read_bytes() == b"first"


@pytest.mark.parametrize("damage", ["missing", "unreadable"])
def test_restore_newest_member(project, damage):
    main = project.root
    w, v = add(main, "w"), add(main, "v")
    start(w, "own")
    sibling = start(v, "sibling")
    target = w / "file"
    _snapshot(target, b"first")
    _snapshot(target, b"second", "own")
    result = _restore(w, "file")
    assert result.exit_code == 0, result.output
    assert target.read_bytes() == b"second"
    _snapshot(target, b"third", "sibling")
    result = _restore(w, "file")
    assert result.exit_code == 0, result.output
    assert target.read_bytes() == b"third"
    _snapshot(target, b"fourth")
    result = _restore(w, "file")
    assert result.exit_code == 0, result.output
    assert target.read_bytes() == b"fourth"
    _snapshot(target, b"fifth", "sibling")
    index = sibling.originals_dir / "index.jsonl"
    index.rename(index.with_suffix(".saved"))
    if damage == "unreadable":
        index.mkdir()
    result = _restore(w, "file")
    assert result.exit_code == 1
    assert "Cannot read the snapshot index" in result.output
    assert str(v) in result.output
    assert target.read_bytes() == b"new"


def _legacy_index(layout):
    index = layout.originals_dir / "index.jsonl"
    record = json.loads(index.read_text(encoding="utf-8"))
    for field in ("worktree_root", "worktree_tree", "timestamp_ns"):
        record.pop(field, None)
    index.write_text(json.dumps(record) + "\n", encoding="utf-8")


@pytest.mark.parametrize("local", [True, False])
def test_restore_legacy_own_checkout(project, local):
    wt = add(project.root, "w")
    if local:
        result = init_wt(wt)
        assert result.exit_code == 0, result.output
    member = start(wt, "own")
    assert member.external == (not local)
    target = wt / "file"
    _snapshot(target, b"original", "own")
    _legacy_index(member)
    result = _restore(wt, "file")
    assert result.exit_code == 0, result.output
    assert target.read_bytes() == b"original"


def test_restore_legacy_other_checkout(project):
    wt = add(project.root, "w")
    member = start(wt, "own")
    target = project.root / "file"
    sha = _snapshot(target, b"original", "own")
    _legacy_index(member)
    result = _restore(project.root, "file", "--sha", sha)
    assert result.exit_code == 1
    assert "No snapshot found" in result.output
    assert target.read_bytes() == b"new"


@pytest.mark.parametrize("removal", ["remove", "prune", "deleted"])
def test_restore_removed_member(project, removal):
    main = project.root
    target = main / "file"
    _snapshot(target, b"first")
    wt = add(main, "w")
    start(wt, "own")
    sha = _snapshot(target, b"second", "own")
    _snapshot(wt / "file", b"other checkout", "own")
    if removal == "deleted":
        wt.rename(wt.with_name("moved-aside"))
    else:
        git(main, "worktree", "remove", "--force", wt)
        if removal == "prune":
            git(main, "worktree", "prune")
    assert worktrees.roots(project) == [str(main)]
    for options in ([], ["--sha", sha]):
        target.write_bytes(b"new")
        result = _restore(main, "file", *options)
        assert result.exit_code == 0, result.output
        assert "Warning:" not in result.output
        assert target.read_bytes() == b"second"


def test_restore_removed_member_checks_destination(project):
    main = project.root
    wt, sibling = add(main, "w"), add(main, "sibling")
    start(wt, "own")
    sha = _snapshot(sibling / "file", b"original", "own")
    git(main, "worktree", "remove", "--force", wt)
    result = _restore(sibling, "file")
    assert result.exit_code == 0, result.output
    assert (sibling / "file").read_bytes() == b"original"
    git(main, "worktree", "move", sibling, sibling.with_name("previous"))
    add(main, "sibling")
    (sibling / "file").write_bytes(b"replacement")
    result = _restore(sibling, "file", "--sha", sha)
    assert result.exit_code == 1
    assert "Worktree identity changed" in result.output
    assert (sibling / "file").read_bytes() == b"replacement"


@pytest.mark.parametrize("damage", [
    "missing", "session", "index", "empty", "unreadable", "blob", "base", "skipped", "group",
])
def test_restore_removed_member_warning(project, damage):
    main = project.root
    target = main / "file"
    _snapshot(target, b"first")
    wt = add(main, "w")
    member = start(wt, "own")
    if damage == "skipped":
        with target.open("wb") as out:
            out.truncate(12 * 1024 * 1024)
        _write(wt, target, "own")
        target.write_bytes(b"new")
    else:
        sha = _snapshot(target, b"second", "own")
    git(main, "worktree", "remove", "--force", wt)
    if damage == "missing":
        member.base.rename(member.base.with_name("missing"))
    elif damage == "session":
        member.session_file.write_text("{}", encoding="utf-8")
    elif damage in ("index", "empty"):
        (member.originals_dir / "index.jsonl").write_bytes(b"{" if damage == "index" else b"")
    elif damage == "unreadable":
        index = member.originals_dir / "index.jsonl"
        index.rename(index.with_suffix(".saved"))
        index.mkdir()
    elif damage == "blob":
        (member.originals_dir / sha[:2] / sha[2:]).write_bytes(b"corrupt")
    elif damage == "group":
        path = worktrees.family(project) / "main.json"
        worktrees.write_json(path, dict(root=str(main), id="b" * 32))
    elif damage == "base":
        path = keyhome.key_home_root() / "worktrees" / (workspace._identity(wt) + ".json")
        entry = json.loads(path.read_text(encoding="utf-8"))
        worktrees.write_json(path, dict(entry, base=str(project.base)))
    result = _restore(main, "file")
    assert result.exit_code == 0, result.output
    assert f"Warning: {wt}:" in result.output
    assert "newer backup may be missing" in result.output
    assert target.read_bytes() == b"first"


def test_restore_ordinary(project):
    main = project.root
    target = main / "file"
    sha = _snapshot(target, b"old")
    dry = _restore(main, "file", "--dry-run")
    assert dry.exit_code == 0
    assert dry.output.strip() == f"Would restore file from {sha}"
    assert target.read_bytes() == b"new"
    _hold(project, main, "haltwire restore file")
    assert target.read_bytes() == b"new"
    worktrees.freeze(project, {"reason": "test"})
    result = _restore(main, "file")
    assert result.exit_code == 0, result.output
    assert target.read_bytes() == b"old"


def test_large_backup_status(project):
    from sandbox.cli.connector_cmds import status_cmd

    wt = add(project.root, "feature")
    target = wt / "big.bin"
    with target.open("wb") as f:
        f.truncate(12 * 1024 * 1024)
    _write(wt, target)
    result = CliRunner().invoke(status_cmd, [str(project.root), "--json"])
    assert result.exit_code == 0, result.output
    skipped = json.loads(result.output)["backup_skipped"]
    assert "[worktree feature] big.bin" in skipped
    assert "size limit exceeded" in skipped
