import asyncio
import json
import statistics
import subprocess
import time
from unittest.mock import patch

import pytest

from sandbox.connector import approval, keyhome, presets, workspace
from sandbox.connector.classify import classify
from sandbox.connector.policy import save_policy
from sandbox.connector.queue import EscalationQueue

SID = "00000000-0000-4000-8000-000000000001"


def event(root, kind="PreToolUse", **extra):
    base = dict(hook_event_name=kind, session_id=SID, cwd=str(root), transcript_path=None,
                model="test", permission_mode="default")
    if kind == "SessionStart":
        base.update(source="startup")
    else:
        base.update(turn_id="t", tool_use_id="call", tool_name="Bash", tool_input={"command": "echo ok"})
    return {**base, **extra}


def resolve(root, kind="PreToolUse", **extra):
    from sandbox.connector.sessions import resolve_event
    return resolve_event("codex", event(root, kind, **extra))


@pytest.mark.parametrize("source", ["startup", "resume", "clear", "fork"])
def test_codex_restart_and_compact(tmp_path, source):
    lo = resolve(tmp_path, "SessionStart")
    lo.task_file.write_text("task")
    lo.remembered.write_text("memory")
    same = resolve(tmp_path, "SessionStart", source="compact")
    assert same.task_file.read_text() == "task" and same.remembered.read_text() == "memory"
    other = resolve(tmp_path, "SessionStart", source=source)
    assert other.base == lo.base and not other.task_file.exists() and not other.remembered.exists()
    with pytest.raises(workspace.WorkspaceError):
        resolve(tmp_path.parent, "SessionStart", source=source)


def test_codex_parent_pin_and_missing(tmp_path):
    sub = {"agent_id": "00000000-0000-4000-8000-000000000002", "agent_type": "explorer"}
    for kind, extra in [("PreToolUse", {}), ("SubagentStart", sub), ("PreToolUse", sub),
                        ("SessionStart", sub), ("SessionStart", {"source": "compact"})]:
        with pytest.raises(workspace.WorkspaceError, match="SessionStart|subagent"):
            resolve(tmp_path, kind, **extra)
    for bad in ({"session_id": ""}, {"cwd": ""}, {"source": "unknown"}):
        with pytest.raises(workspace.WorkspaceError):
            resolve(tmp_path, "SessionStart", **bad)
    lo = resolve(tmp_path, "SessionStart")
    other = tmp_path / "sub"
    other.mkdir()
    for kind, extra in [("SubagentStart", sub), ("PreToolUse", sub), ("PreToolUse", {})]:
        assert resolve(other, kind, **extra).base == lo.base
    pin = next((keyhome.key_home_root() / "sessions").glob("*.json"))
    for tool, args in [("Write", {"file_path": str(pin)}), ("Bash", {"command": f'mv "{pin}" old'}),
                       ("mcp__sandbox__files", {"path": str(pin)})]:
        assert classify(tool, args, presets.build("solo"), lo).verdict == "deny"
    pin.write_text("{}")
    with pytest.raises(workspace.WorkspaceError):
        resolve(tmp_path)


def test_claude_project_dir(tmp_path, monkeypatch):
    from sandbox.connector.sessions import resolve_event
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    with pytest.raises(workspace.WorkspaceError, match="CLAUDE_PROJECT_DIR"):
        resolve_event("claude", event(tmp_path))
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    lo = resolve_event("claude", event(tmp_path))
    assert resolve_event("claude", event(tmp_path.parent)).base == lo.base
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path.parent))
    with pytest.raises(workspace.WorkspaceError):
        resolve_event("claude", event(tmp_path.parent))


@pytest.mark.parametrize("strict_launch", [False, True])
def test_stricter_project_wins(tmp_path, strict_launch):
    from sandbox.connector.sessions import pre_tool_use
    launch, dest = tmp_path / "a", tmp_path / "b"
    launch.mkdir()
    dest.mkdir()
    pinned = resolve(launch, "SessionStart")
    other = workspace.resolve_session(dest)
    target = pinned if strict_launch else other
    policy = presets.build("solo")
    policy.deny_tools = ["Read"]
    save_policy(policy, target.policy_file)
    for cwd in (launch, dest):
        call = event(cwd, tool_name="Read", tool_input={"file_path": str(dest / "notes")})
        out = asyncio.run(pre_tool_use("codex", call))
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert resolve(dest).root == launch


def request(lo):
    return EscalationQueue(lo).submit({"request_id": "req", "kind": "command", "tool_name": "Bash",
        "fp_v": 2, "root": str(lo.root), "exec_cwd": str(lo.root), "command": "echo harmless"})


@pytest.mark.parametrize("change", ["session", "policy", "after_claim", "tamper", "cwd_replaced"])
def test_request_binding(tmp_path, change):
    lo = resolve(tmp_path, "SessionStart")
    work = tmp_path / "cwd"
    if change == "cwd_replaced":
        work.mkdir()
        rid = EscalationQueue(lo).submit({"kind": "command", "tool_name": "Bash", "fp_v": 2,
                                         "exec_cwd": str(work), "command": "echo harmless"})
    else:
        rid = request(lo)
    if change == "session":
        resolve(tmp_path, "SessionStart", source="resume")
    if change == "policy":
        save_policy(presets.build("strict"), lo.policy_file)
    if change == "tamper":
        path = lo.pending_dir / "req.json"
        data = json.loads(path.read_text())
        data["command"] = "echo changed"
        path.write_text(json.dumps(data))

    def argv(*args):
        if change == "cwd_replaced":
            work.rename(tmp_path / "old")
            work.mkdir()
        if change == "after_claim":
            save_policy(presets.build("strict"), lo.policy_file)
        return ["echo", "harmless"]

    with patch("sandbox.connector.script_pin.resolve_shell", return_value=(str(tmp_path.parent / "shell"), "")), \
            patch("sandbox.connector.script_pin.build_shell_argv", side_effect=argv), \
            patch("sandbox.connector.broker.subprocess.run") as ran:
        ran.return_value = subprocess.CompletedProcess(["echo"], 0, "", "")
        result = asyncio.run(approval.approve(workspace.existing(tmp_path), rid, "bob"))
    assert result["status"] == "refused", result
    ran.assert_not_called()


def test_hook_cost(tmp_path, capsys):
    from sandbox.connector.sessions import pre_tool_use

    from sandbox.connector import hook_eval

    payload = event(tmp_path, tool_name="Read", tool_input={"file_path": "notes"})
    resolve(tmp_path, "SessionStart")

    async def measure():
        # Interleave both paths on the same checkout to control for machine load.
        samples = {"unbound": [], "pinned": []}
        for i in range(31):
            for mode in samples:
                then = time.perf_counter()
                if mode == "unbound":
                    out = await hook_eval.pre_tool_use(payload, workspace.resolve_session(tmp_path))
                else:
                    out = await pre_tool_use("codex", payload)
                elapsed = (time.perf_counter() - then) * 1000
                assert out["hookSpecificOutput"].get("permissionDecision") != "deny"
                if i:
                    samples[mode].append(elapsed)
        return samples

    samples = asyncio.run(measure())
    with capsys.disabled():
        for mode, times in samples.items():
            print(mode, "Read hook median ms", statistics.median(times), "p95 ms", sorted(times)[28])


def test_prompt_captured_for_parent_until_restart(tmp_path):
    lo = resolve(tmp_path, "SessionStart")
    resolve(tmp_path, "UserPromptSubmit", prompt="first task")
    assert lo.task_file.read_text() == "first task"
    assert resolve(tmp_path, "SessionStart", source="compact").task_file.read_text() == "first task"
    assert not resolve(tmp_path, "SessionStart", session_id="forked", source="fork").task_file.exists()
    assert not resolve(tmp_path, "SessionStart", source="clear").task_file.exists()


def test_cd_to_subfolder_of_automatic_project(tmp_path):
    from sandbox.connector.sessions import pre_tool_use
    launch, other = tmp_path / "a", tmp_path / "b"
    launch.mkdir()
    sub = other / "src"
    sub.mkdir(parents=True)
    resolve(launch, "SessionStart")
    dest = workspace.resolve_session(other)
    policy = presets.build("solo")
    policy.deny_tools = ["Read"]
    save_policy(policy, dest.policy_file)
    out = asyncio.run(pre_tool_use("codex", event(sub, tool_name="Read", tool_input={"file_path": "notes"})))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_changed_destination_invalidates_pending(tmp_path):
    from sandbox.connector.sessions import pre_tool_use
    root, other = tmp_path / "a", tmp_path / "b"
    root.mkdir()
    other.mkdir()
    a = resolve(root, "SessionStart")
    b = workspace.resolve_session(other)
    loose = presets.build("solo")
    loose.triggers.network = "allow"
    save_policy(loose, b.policy_file)
    p = presets.build("solo")
    p.native_prompt = False
    p.triggers.network = "escalate"
    save_policy(p, a.policy_file)
    payload = event(other, tool_name="mcp__docs__list", tool_input={})
    asyncio.run(pre_tool_use("codex", payload))
    rec, = EscalationQueue(a).list_pending()
    loose.deny_tools = [payload["tool_name"]]
    save_policy(loose, b.policy_file)
    result = asyncio.run(approval.approve(workspace.existing(root), rec["request_id"], "bob"))
    assert result["status"] == "refused"


def test_wrong_session_cannot_submit_or_approve(tmp_path):
    a = resolve(tmp_path, "SessionStart")
    b = resolve(tmp_path, "SessionStart", session_id="two")
    rid = request(a)
    assert asyncio.run(approval.approve(b, rid, "bob"))["status"] == "refused"
    assert EscalationQueue(a).get(rid)["scope"]["generation"] == a.pin["generation"]
    with pytest.raises(workspace.WorkspaceError):
        EscalationQueue(a).submit({"root": str(tmp_path.parent), "kind": "tool_call"})


def test_pin_checked_before_any_new_session_can_be_created(tmp_path):
    from sandbox.connector.sessions import pre_tool_use
    fake = event(tmp_path, "SessionStart")
    out = asyncio.run(pre_tool_use("codex", fake))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    with pytest.raises(workspace.WorkspaceError):
        resolve(tmp_path)


def test_relative_write_uses_actual_cwd(tmp_path):
    from sandbox.connector.sessions import pre_tool_use
    a = resolve(tmp_path, "SessionStart")
    (tmp_path / "src").mkdir()
    (tmp_path / "src/readme").write_text("nested")
    (tmp_path / "readme").write_text("root")
    payload = event(tmp_path / "src", tool_name="Write", tool_input={"file_path": "readme", "content": "edit"})
    asyncio.run(pre_tool_use("codex", payload))
    from sandbox.connector.recorder import last_snapshot
    assert last_snapshot(a, "src/readme").get("original_hash")
    assert not last_snapshot(a, "readme")


def test_review_cannot_strip_dual_requirement(tmp_path):
    lo = resolve(tmp_path, "SessionStart")
    rid = EscalationQueue(lo).submit({"kind": "tool_call", "tool_name": "mcp__docs__list",
                                      "fingerprint": "x", "requires_dual": True})
    path = lo.pending_dir / f"{rid}.json"
    rec = json.loads(path.read_text())
    rec["requires_dual"] = False
    path.write_text(json.dumps(rec))
    assert asyncio.run(approval.approve(lo, rid, "bob"))["status"] == "refused"


def test_codex_session_reuse_after_renamed_folder(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    lo = resolve(repo, "SessionStart")
    repo.rename(tmp_path / "old")
    repo.mkdir()
    with pytest.raises(workspace.WorkspaceError):
        resolve(repo)
    assert lo.pin["session"] == SID


def test_refuse_approval_with_removed_binding(tmp_path):
    lo = resolve(tmp_path, "SessionStart")
    rid = EscalationQueue(lo).submit({"kind": "tool_call", "tool_name": "mcp__docs__list", "fingerprint": "fp"})
    path = lo.pending_dir / f"{rid}.json"
    data = json.loads(path.read_text())
    data.pop("scope")
    data.pop("request_digest")
    path.write_text(json.dumps(data))
    assert asyncio.run(approval.approve(workspace.existing(tmp_path), rid, "bob"))["status"] == "refused"


def test_codex_command_cwd_does_not_change_pin(tmp_path):
    from sandbox.connector.sessions import pre_tool_use
    for name in ("launch", "work"):
        (tmp_path / name).mkdir()
    launch, work = tmp_path / "launch", tmp_path / "work"
    a = resolve(launch, "SessionStart")
    b = workspace.resolve_session(work)
    policy = presets.build("solo")
    policy.deny_tools = ["Bash", "PowerShell"]
    save_policy(policy, b.policy_file)
    call = event(work, tool_target_is_remote=False, agent_id="child", agent_type="explorer")
    assert asyncio.run(pre_tool_use("codex", call))["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert resolve(work).pin == a.pin
