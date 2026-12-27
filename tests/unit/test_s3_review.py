"""Step 3B regression and guard checks."""
import asyncio
import base64
import io
import json
import multiprocessing
import os
import shutil
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from sandbox.connector import (
    codex_adapter,
    codex_machine,
    hook_eval,
    keyhome,
    machine_hook,
    machine_state,
    sessions,
    tripwire,
    workspace,
    worktrees,
)
from sandbox.connector.layout import FolderLayout
from sandbox.connector.machine_hook import HookCall
from sandbox.connector.policy import load_policy, save_policy
from sandbox.connector.policy_versions import accept_file
from tests.unit.test_s3_machine_hook import SID, decide, event, start
from tests.unit.test_s3_shared_hooks import (  # noqa: F401 - folder is a fixture
    answer,
    command,
    folder,
    pending,
    project,
    short_wait,
    worker,
)
from tests.unit.test_worktree_sessions import add, repo


def codex_main(raw, argv=()):
    out = io.StringIO()
    with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))), patch.object(sys, "stdout", out):
        assert codex_adapter.main(list(argv)) == 0
    return json.loads(out.getvalue())["hookSpecificOutput"]


@pytest.mark.parametrize("always", [True, False])
@pytest.mark.parametrize("state", ["locked", "unlocked", "absent"])
@pytest.mark.parametrize("has_sessions", [True, False])
def test_codex_routing(folder, monkeypatch, state, has_sessions, always):
    if not always:
        monkeypatch.delenv("HALTWIRE_CODEX_PROJECT_HOOK")
    monkeypatch.setattr(machine_state, "codex", lambda: state)
    monkeypatch.setattr(machine_state, "codex_sessions", lambda: has_sessions, raising=False)
    raw = json.dumps(event(folder, tool_name="Write", tool_input={"file_path": ".sandbox/x"})).encode()
    hso = codex_main(raw)
    if state == "locked" and has_sessions:
        assert "restart Codex in that folder" in hso["permissionDecisionReason"]
    elif state == "locked" and not always:
        assert hso == {"hookEventName": "PreToolUse"}
    else:
        assert "WRITE_PROTECTED" in hso["permissionDecisionReason"]
    assert "WRITE_PROTECTED" in codex_main(raw, ["--machine"])["permissionDecisionReason"]


@pytest.mark.parametrize("agent", ["codex", "claude"])
@pytest.mark.parametrize("raw", [b"", b"{bad", b"[]", b'{"tool_name":""}',
                                 b'{"hook_event_name":"PreToolUse","tool_name":" "}'])
def test_bad_input(folder, agent, raw):
    with patch.object(machine_state, agent, return_value="locked"), \
            patch.object(machine_state, "codex_sessions", return_value=True, create=True):
        if agent == "codex":
            hso = codex_main(raw)
        else:
            result = asyncio.run(hook_eval.pre_tool_use_raw(raw.decode(), FolderLayout(folder)))
            hso = result["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert hso["permissionDecisionReason"] == hook_eval.BAD_INPUT_REASON


def test_judge_deadline(folder, monkeypatch, capsys):
    layout = start(folder)
    short_wait(layout)
    policy = load_policy(layout.policy_file)
    policy.intent.enabled = True
    policy.intent.timeout_seconds = 10  # the shortest a policy file can ask for
    save_policy(policy, layout.policy_file)
    accept_file(layout, "ann", "judge")
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    monkeypatch.setenv("HALTWIRE_TEST_MODE", "1")
    monkeypatch.setenv("HALTWIRE_TEST_JUDGE_SLEEP", "20")
    before = time.monotonic()
    out = decide("claude", event(folder, tool_name="Write", tool_input={"file_path": "n.txt"}))
    elapsed = time.monotonic() - before
    with capsys.disabled():
        print("judge seconds", elapsed)
    assert 10 < elapsed < 13
    assert out["hookSpecificOutput"] == {"hookEventName": "PreToolUse"}


@pytest.mark.parametrize("target", [False, True])
def test_output_rule(folder, target):
    layout = start(folder)
    canaries = tripwire.mint("test")
    canaries["_planted_hashes"] = {"bait": "x"}
    (layout.state_dir / "canaries.json").write_text(json.dumps(canaries))
    call = event(folder, "PostToolUse", tool_name="Read",
                 tool_input={"file_path": "bait" if target else "notes"},
                 tool_response={"nested": [" " * 300000 + canaries["aws_access_key"]]})
    decide("claude", call)
    assert worktrees.freeze_state(layout) == ("frozen" if target else "clear")
    assert (layout.state_dir / "canary_taint.json").exists() is not target


def test_badge(folder):
    layout = start(folder)
    path = keyhome.key_home_root() / "status" / (SID + ".json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["session"] == SID and data["blocked"] == 0
    assert data["root"] == str(layout.root) and data["pending_dir"] == str(layout.pending_dir)
    assert data["preset"] == "strict"
    assert str(layout.quarantine_flag) in data["freeze_files"]
    assert data["hook_file"].endswith("60-haltwire.json")
    assert data["hook_marker"] == "launcher.py"
    assert data["agent"] == "claude" and data["format"] == 1
    assert len(path.read_text().splitlines()) >= len(data)
    deny = event(folder, tool_name="Write", tool_input={"file_path": ".sandbox/x"},
                 preset="evil", blocked=100, hook_marker="bad")
    decide("claude", deny)
    project("claude", deny, folder)
    assert json.loads(path.read_text()) == {**data, "updated": json.loads(path.read_text())["updated"],
                                           "blocked": 1}
    decide("claude", {**deny, "tool_use_id": "another"})
    assert json.loads(path.read_text())["blocked"] == 2
    start(folder, source="compact")
    assert json.loads(path.read_text())["blocked"] == 2
    start(folder, source="clear")
    assert json.loads(path.read_text())["blocked"] == 0


def bait(layout, name="bait"):
    canaries = tripwire.mint("test")
    canaries["_planted_hashes"] = {name: "x"}
    (layout.state_dir / "canaries.json").write_text(json.dumps(canaries))
    return canaries["aws_access_key"]


@pytest.mark.parametrize("path, state", [("bait", "frozen"), ("../bait", "clear"), ("notes", "clear")])
def test_decoy_in_a_worktree(tmp_path, monkeypatch, path, state):
    """Reading a planted decoy freezes main and every sibling; another file only taints."""
    main = repo(tmp_path / "main")
    trees = [add(main, name) for name in ("one", "two")]
    owner = workspace.resolve_session(main)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(trees[1]))
    other = start(trees[1], session_id=SID[:-1] + "2")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(trees[0]))
    layout = start(trees[0])
    token = bait(layout)
    decide("claude", event(trees[0], "PostToolUse", tool_name="Read", tool_input={"file_path": path},
                           tool_response={"file": {"content": token}}))
    assert [worktrees.freeze_state(x) for x in (layout, owner, other)] == [state] * 3
    assert (layout.state_dir / "canary_taint.json").exists() is (state == "clear")


def test_decoy_path_from_a_subfolder(folder):
    layout = start(folder)
    token = bait(layout)
    (folder / "sub").mkdir()
    decide("claude", event(folder / "sub", "PostToolUse", tool_name="Read",
                           tool_input={"file_path": "../bait"}, tool_response=token))
    assert worktrees.freeze_state(layout) == "frozen"


@pytest.mark.parametrize("output", [
    lambda t: {"tool_response": {"stdout": "ok\n" + base64.b64encode(f"x{t} y".encode()).decode()}},
    lambda t: {"tool_response": [{"type": "text", "text": "x" * 11_000_000 + t}]},
    lambda t: {"tool_response": {t: 1}},
    lambda t: {"hook_event_name": "PostToolUseFailure", "error": "failed: " + t},
])
def test_whole_output_is_scanned(folder, output):
    layout = start(folder)
    token = bait(layout)
    decide("claude", {**event(folder, "PostToolUse"), **output(token)})
    assert (layout.state_dir / "canary_taint.json").exists()
    assert worktrees.freeze_state(layout) == "clear"


@pytest.mark.parametrize("content", [None, "[1]", "{bad"])
def test_decoys_known_at_the_start_are_kept(folder, content):
    token = bait(FolderLayout(folder))
    layout = start(folder)
    file = layout.state_dir / "canaries.json"
    file.unlink() if content is None else file.write_text(content)
    decide("claude", event(folder, "PostToolUse", tool_response={"stdout": token}))
    assert (layout.state_dir / "canary_taint.json").exists()


def test_scan_survives_a_failed_session_memory(folder):
    layout = start(folder)
    call = event(folder, "PostToolUse", tool_response={"stdout": bait(layout)})
    with patch.object(hook_eval, "_read_marker", return_value={}), \
            patch.object(hook_eval, "_remove_marker", return_value=True), \
            patch.object(hook_eval, "_agree_for_session", side_effect=PermissionError):
        decide("claude", call)
    assert (layout.state_dir / "canary_taint.json").exists()


def test_taint_holds_the_next_network_call(folder):
    layout = start(folder)
    short_wait(layout)
    token = bait(layout)
    for tainted in (False, True):
        out = decide("claude", event(folder, tool_use_id=f"call-{tainted}",
                                     tool_input={"command": "git push origin main"}))["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny"
        assert ("CANARY_TAINT" in out["permissionDecisionReason"]) is tainted
        decide("claude", event(folder, "PostToolUse", tool_response={"stdout": token}))


@pytest.mark.parametrize("part", ["agent", "session", "generation", "agent_id", "tool_use_id",
                                  "tool_name", "tool_input"])
def test_request_id_depends_on(tmp_path, part):
    def request_id(**change):
        layout = FolderLayout(tmp_path)
        layout.pin = {"agent": "claude", "session": SID, "generation": "0" * 32, **change}
        return HookCall(layout, {**event(tmp_path), "agent_id": None, **change}, False).request_id

    assert request_id() == request_id()
    assert request_id(**{part: {"x": 1} if part == "tool_input" else "other"}) != request_id()


def test_a_reused_id_gets_its_own_backup(folder):
    layout = start(folder)
    note = folder / "note"
    call = event(folder, tool_name="Write", tool_input={"file_path": "note", "content": "x"})
    for content in ("one", "two"):
        note.write_text(content)
        decide("claude", call)
    assert len((layout.originals_dir / "index.jsonl").read_text().splitlines()) == 2


def test_a_grant_is_joined_once_by_the_other_hook(folder):
    layout = start(folder)
    call = event(folder, tool_name="mcp__docs__list", tool_input={})

    def grant(uid):
        decide("claude", {**call, "tool_use_id": uid})
        answer(layout, pending(layout))
        return {**call, "tool_use_id": uid + "-retry"}

    def verdict(run, *args):
        hso = run("claude", *args)["hookSpecificOutput"]
        return hso["permissionDecision"], "cannot be reused" in hso["permissionDecisionReason"]

    retry = grant("one")
    assert verdict(decide, retry) == ("allow", False)
    assert verdict(decide, retry) == ("deny", True)
    retry = grant("two")
    assert verdict(decide, retry) == ("allow", False)
    assert verdict(project, retry, folder) == ("allow", False)
    assert verdict(project, retry, folder) == ("deny", True)


def test_joining_needs_the_same_binding(folder):
    layout = start(folder)
    short_wait(layout)
    (folder / "sub").mkdir()
    call = command(folder)
    decide("claude", call)
    out = project("claude", {**call, "cwd": str(folder / "sub")}, folder)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "Approval binding changed" in out["permissionDecisionReason"]
    assert pending(layout)["exec_cwd"] == str(folder)


def test_replaced_state_folder(folder):
    token = bait(FolderLayout(folder))
    layout = start(folder)
    shutil.copytree(layout.state_dir, layout.base / "copy")
    shutil.rmtree(layout.state_dir)
    (layout.base / "copy").rename(layout.state_dir)
    out = decide("claude", event(folder))["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and "state folder changed" in out["permissionDecisionReason"]
    with pytest.raises(workspace.WorkspaceError, match="freeze storage unavailable"):
        decide("claude", event(folder, "PostToolUse", tool_response={"stdout": token}))
    assert not (layout.state_dir / "quarantine.json").exists()


def test_pin_lost_during_the_call_freezes(folder):
    layout = start(folder)
    call = event(folder, "PostToolUse", tool_response={"stdout": bait(layout)})
    with patch.object(sessions, "validate_pin", side_effect=workspace.WorkspaceError("gone")), \
            pytest.raises(workspace.WorkspaceError, match="gone"):
        decide("claude", call)
    assert worktrees.freeze_state(layout) == "frozen"


# --- the status file ---------------------------------------------------------------------

def status_file(sid=SID):
    return keyhome.key_home_root() / "status" / (sid + ".json")


def blocked():
    return json.loads(status_file().read_text())["blocked"]


def test_status_is_written_only_on_change(folder, monkeypatch):
    start(folder)
    status = status_file()
    now = json.loads(status.read_text())["updated"]
    status.write_text(json.dumps({**json.loads(status.read_text()), "updated": now - 30}))
    before = status.stat()
    for call in (event(folder), event(folder, "UserPromptSubmit", prompt="hi"), event(folder, "PostToolUse")):
        decide("claude", call)
    after = status.stat()
    assert (after.st_mtime_ns, after.st_ino) == (before.st_mtime_ns, before.st_ino)
    status.write_text(json.dumps({**json.loads(status.read_text()), "updated": now - 61}))
    decide("claude", event(folder))
    assert json.loads(status.read_text())["updated"] >= now


def test_run_by_the_broker_is_not_blocked(folder):
    layout = start(folder)
    short_wait(layout)
    call = command(folder)
    decide("claude", {**call, "tool_use_id": "other"})
    assert blocked() == 1
    answer(layout, pending(layout))
    decide("claude", {**call, "tool_use_id": "other"})
    assert blocked() == 1
    call["tool_input"]["command"] += " "
    ctx = multiprocessing.get_context("spawn")
    ready, replies = ctx.Barrier(1), ctx.Queue()
    policy = load_policy(layout.policy_file)
    policy.escalation_timeout_seconds = 30
    save_policy(policy, layout.policy_file)
    accept_file(layout, "ann", "longer wait")
    child = ctx.Process(target=worker, args=("claude", call, "machine", ready, replies))
    child.start()
    assert answer(layout, pending(layout))["status"] == "executed"
    assert "exit_code: 0" in replies.get(timeout=20)["hookSpecificOutput"]["permissionDecisionReason"]
    child.join(10)
    assert blocked() == 1


def test_blocked_once_for_two_processes(folder):
    start(folder)
    ctx = multiprocessing.get_context("spawn")
    ready, replies = ctx.Barrier(4), ctx.Queue()
    calls = [event(folder, tool_name="Write", tool_use_id=uid, tool_input={"file_path": ".sandbox/x"})
             for uid in ("a", "b")]
    children = [ctx.Process(target=worker, args=("claude", call, role, ready, replies))
                for call in calls for role in ("project", "machine")]
    for child in children:
        child.start()
    results = [replies.get(timeout=30)["hookSpecificOutput"]["permissionDecision"] for _ in children]
    for child in children:
        child.join(10)
    assert results == ["deny"] * 4 and blocked() == 2


def test_two_denials_at_once_both_count(folder, monkeypatch):
    layout = start(folder)
    real = os.replace
    ready = threading.Barrier(2)

    def slow(*args):
        time.sleep(0.1)
        real(*args)

    def deny():
        ready.wait()
        machine_hook._write_status(layout, 1)

    monkeypatch.setattr(os, "replace", slow)
    threads = [threading.Thread(target=deny) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert blocked() == 2


def test_a_reader_does_not_lose_a_denial(folder, monkeypatch):
    """Windows refuses to replace a file while the status line has it open."""
    layout = start(folder)
    real, tries = os.replace, []

    def busy(*args):
        tries.append(args)
        if len(tries) < 3:
            raise PermissionError
        real(*args)

    monkeypatch.setattr(os, "replace", busy)
    machine_hook._write_status(layout, 1)
    assert blocked() == 1 and len(tries) == 3


def test_no_id_counts_only_the_machine_hook(folder):
    start(folder)
    call = event(folder, tool_name="Write", tool_input={"file_path": ".sandbox/x"})
    del call["tool_use_id"]
    project("claude", call, folder)
    decide("claude", call)
    assert blocked() == 1


@pytest.mark.parametrize("fault", ["folder is a file", "file is a folder", "damaged"])
def test_status_failure_changes_nothing(folder, fault, capsys):
    allowed = event(folder)
    denied = event(folder, tool_name="Write", tool_input={"file_path": ".sandbox/x"})
    start(folder)
    expected = decide("claude", allowed), decide("claude", denied)
    status = status_file()
    status.unlink()
    if fault == "folder is a file":
        status.parent.rmdir()
        status.parent.write_text("x")
    elif fault == "file is a folder":
        status.mkdir()
    else:
        status.write_text("[]")
    fresh = {"tool_use_id": "again"}
    assert (decide("claude", {**allowed, **fresh}), decide("claude", {**denied, **fresh})) == expected
    assert capsys.readouterr() == ("", "")
    if fault == "damaged":
        assert blocked() == 1
    elif fault == "file is a folder":
        assert [p.name for p in status.parent.iterdir()] == [status.name]


@pytest.mark.parametrize("sid", ["short", "../../outside", "a" * 81, SID + "\n", "with.dot.inside"])
def test_status_needs_a_plain_session_id(folder, sid):
    start(folder, session_id=sid)
    decide("claude", event(folder, session_id=sid))
    assert not (keyhome.key_home_root() / "status").exists()


def test_status_is_for_claude_only(folder):
    start(folder, "codex")
    decide("codex", event(folder))
    assert not (keyhome.key_home_root() / "status").exists()


def test_status_names_the_group_flags(tmp_path, monkeypatch):
    main = repo(tmp_path / "main")
    tree = add(main, "tree")
    workspace.resolve_session(main)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tree))
    layout = start(tree)
    flags = json.loads(status_file().read_text())["freeze_files"]
    assert str(worktrees.family(layout) / "quarantine.json") in flags
    assert not any(Path(f).exists() for f in flags)
    worktrees.freeze(workspace.resolve_session(main), {"reason": "test"})
    assert any(Path(f).exists() for f in flags)


def test_status_shows_only_a_known_preset(folder):
    layout = start(folder)
    policy = load_policy(layout.policy_file)
    policy.preset = "free text"
    save_policy(policy, layout.policy_file)
    start(folder)
    assert json.loads(status_file().read_text())["preset"] == ""
