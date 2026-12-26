"""The parts of step 4 one after the other, with a throwaway machine-wide installation."""
import json

from sandbox.connector import machine_hook, trust, workspace
from sandbox.connector.policy_versions import enforced_policy

from .s3_fixture import machine_tree  # noqa: F401
from .s4_move_fixture import place  # noqa: F401
from .s4p_fixture import age, git

SID = "12345678-1234-1234-1234-123456789abc"


def test_a_worktree_with_old_hooks_moves_over_and_adopts_the_main_policy(place, monkeypatch):  # noqa: F811
    monkeypatch.setenv("SANDBOX_KEY_HOME", str(place.base / "keyhome"))
    main, tree = place.root, place.base / "tree"
    git(main, "init", "-q")
    git(main, "fast-import", "--quiet", data=(
        b"commit refs/heads/main\ncommitter T <t@local> 1000000000 +0000\ndata 1\nt\n\ndone\n"))
    git(main, "symbolic-ref", "HEAD", "refs/heads/main")
    git(main, "worktree", "add", "--detach", tree, "HEAD")
    place.cli("init", str(main), "--preset", "solo", "--no-canaries")
    place.old("--no-mcp", root=tree)  # its own strict policy, and project hooks for both agents
    monkeypatch.setattr(trust, "interactive", lambda: True)
    age(tree)
    assert "Nothing would check" in place.cli("init", str(tree), "--adopt-main", code=1)

    place.machine()
    assert "still has its own haltwire hooks" in place.cli("init", str(tree), "--adopt-main", code=1)
    place.init("--no-mcp", "--yes", root=tree)
    assert not place.own(tree) and (tree / ".sandbox").is_dir()
    assert enforced_policy(workspace.resolve_session(tree))[0].preset == "strict"
    age(tree)
    out = place.cli("init", str(tree), "--adopt-main", input="adopt\n")
    assert "now uses the policy and reviewers of" in out and not (tree / ".sandbox").exists()

    # The machine-wide hook checks the worktree with the main policy from the first call on.
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tree))
    event = dict(session_id=SID, cwd=str(tree))
    machine_hook.decide("claude", json.dumps(
        {**event, "hook_event_name": "SessionStart", "source": "startup"}).encode())
    layout = workspace.resolve_session(tree)
    assert layout.external and enforced_policy(layout)[0].preset == "solo"
    for path, verdict in ((".sandbox/x", "deny"), ("notes.txt", None)):
        call = dict(tool_name="Write", tool_input={"file_path": str(tree / path), "content": "x"})
        answer = machine_hook.decide("claude", json.dumps(
            {**event, **call, "hook_event_name": "PreToolUse", "tool_use_id": path}).encode())
        found = answer["hookSpecificOutput"].get("permissionDecision")
        assert found == verdict or verdict is None and found == "allow", answer
    assert "Claude: covered. The machine-wide hook" in place.cli("status", str(tree))
