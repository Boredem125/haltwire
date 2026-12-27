"""Run the two real entry points in independent processes."""
import asyncio
import contextlib
import io
import json
import multiprocessing
import os
import sys
import time
from unittest.mock import patch

import pytest

from sandbox.connector import approval, codex_adapter, hook_eval, install, machine_state, trust
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import load_policy, save_policy
from sandbox.connector.policy_versions import accept_file
from sandbox.connector.queue import EscalationQueue
from tests.unit.test_s3_machine_hook import decide, event, start


def project(agent, call, root):
    raw = json.dumps(call)
    with patch.object(machine_state, agent, return_value="locked"), \
            patch.object(machine_state, "codex_sessions", return_value=True):
        if agent == "claude":
            return asyncio.run(hook_eval.pre_tool_use_raw(raw, FolderLayout(root)))
        stream = io.StringIO()
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw.encode()))), \
                contextlib.redirect_stdout(stream):
            assert codex_adapter.main([]) == 0
        return json.loads(stream.getvalue())


def worker(agent, call, role, ready, replies):
    ready.wait(timeout=30)
    result = project(agent, call, call["cwd"]) if role == "project" else decide(agent, call)
    replies.put(result)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("SANDBOX_ENV", raising=False)
    with patch.object(install, "_version_warnings", return_value=[]):
        install.init(tmp_path, mcp=False, codex_hooks=True, preset="strict")
    trust.record(FolderLayout(tmp_path))
    return tmp_path


def command(folder, **extra):
    source = folder / "source.txt"
    source.write_text("ran\n")
    curl = "curl.exe" if os.name == "nt" else "curl"
    return event(folder, tool_input={"command": f"{curl} -s {source.as_uri()} >> ran.txt"}, **extra)


def runs(folder):
    marker = folder / "ran.txt"
    return marker.read_bytes().replace(b"\x00", b"").count(b"ran") if marker.exists() else 0


def pending(layout):
    queue = EscalationQueue(layout)
    end = time.monotonic() + 15
    while time.monotonic() < end:
        if requests := queue.list_pending():
            rec, = requests
            return rec
        time.sleep(.05)
    pytest.fail("no pending request")


def answer(layout, rec, reviewer="bob"):
    return asyncio.run(approval.approve(layout, rec["request_id"], reviewer))


@pytest.mark.parametrize("agent", ["claude", "codex"])
def test_simultaneous(folder, agent):
    layout = start(folder, agent)
    call = command(folder, tool_use_id="../../CON")
    ctx = multiprocessing.get_context("spawn")
    ready, replies = ctx.Barrier(2), ctx.Queue()
    children = [ctx.Process(target=worker, args=(agent, call, role, ready, replies))
                for role in ("project", "machine")]
    for child in children:
        child.start()
    try:
        rec = pending(layout)
        assert answer(layout, rec)["status"] == "executed"
        results = [replies.get(timeout=20) for _ in children]
        assert results[0] == results[1]
        assert "exit_code: 0" in results[0]["hookSpecificOutput"]["permissionDecisionReason"]
        assert not EscalationQueue(layout).list_pending() and runs(folder) == 1
        records = layout.audit_dir / layout.pin["generation"] / "records.jsonl"
        assert records.read_text(encoding="utf-8").count('"shell_escalated"') == 1
    finally:
        for child in children:
            child.join(2)
            if child.is_alive():
                child.terminate()
                child.join()


def test_crash_after_publish(folder):
    layout = start(folder)
    call = command(folder)
    ctx = multiprocessing.get_context("spawn")
    ready, replies = ctx.Barrier(1), ctx.Queue()
    first = ctx.Process(target=worker, args=("claude", call, "project", ready, replies))
    first.start()
    try:
        rec = pending(layout)
    finally:
        first.terminate()
        first.join()
    assert answer(layout, rec)["status"] == "executed"
    out = decide("claude", call)
    assert "exit_code: 0" in out["hookSpecificOutput"]["permissionDecisionReason"]
    assert not EscalationQueue(layout).list_pending() and runs(folder) == 1


def short_wait(layout, dual=False):
    policy = load_policy(layout.policy_file)
    policy.escalation_timeout_seconds = 0
    if dual:
        policy.dual_control = ["network"]
    save_policy(policy, layout.policy_file)
    accept_file(layout, "ann", "short wait")


def test_dual_after_timeout(folder):
    layout = start(folder, "codex")
    short_wait(layout, dual=True)
    call = command(folder)
    first = decide("codex", call)
    rec = pending(layout)
    assert answer(layout, rec)["status"] == "awaiting_second"
    assert project("codex", call, folder) == first and runs(folder) == 0
    assert answer(layout, rec, "alice")["status"] == "executed"
    assert runs(folder) == 1


def test_input_digest(folder):
    layout = start(folder)
    short_wait(layout)
    call = command(folder)
    decide("claude", call)
    call["tool_input"]["command"] += " "
    project("claude", call, folder)
    records = EscalationQueue(layout).list_pending()
    assert len({r["request_id"] for r in records}) == 2 and runs(folder) == 0
    for rec in records:
        assert answer(layout, rec)["status"] == "executed"
    assert runs(folder) == 2


@pytest.mark.parametrize("fault", ["missing", "old"])
def test_unshareable(folder, fault):
    layout = start(folder)
    short_wait(layout)
    call = command(folder)
    if fault == "missing":
        del call["tool_use_id"]
    else:
        session = json.loads(layout.session_file.read_text())
        session["package_src"] = str(folder / "old")
        layout.session_file.write_text(json.dumps(session))
    hso = decide("claude", call)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert "haltwire init" in hso["permissionDecisionReason"]
    assert not EscalationQueue(layout).list_pending() and runs(folder) == 0


def test_single_backup(folder):
    layout = start(folder)
    (folder / "note").write_text("before")
    call = event(folder, tool_name="Write", tool_input={"file_path": "note", "content": "after"})
    assert project("claude", call, folder) == decide("claude", call)
    assert len((layout.originals_dir / "index.jsonl").read_text().splitlines()) == 1


def test_stricter_policy(folder):
    layout = start(folder)
    call = event(folder, tool_name="Read", tool_input={"file_path": "note"})
    assert "permissionDecision" not in decide("claude", call)["hookSpecificOutput"]
    policy = load_policy(layout.policy_file)
    policy.deny_tools = ["Read"]
    save_policy(policy, layout.policy_file)
    out = project("claude", call, folder)
    assert "DENY_TOOL" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_remembered_after_execution(folder):
    from sandbox.connector.memory import DecisionMemory

    layout = start(folder)
    short_wait(layout)
    call = command(folder)
    first = decide("claude", call)
    rec = pending(layout)
    assert rec["request_id"] in first["hookSpecificOutput"]["permissionDecisionReason"]
    assert answer(layout, rec)["status"] == "executed"
    DecisionMemory(layout.remembered, rec["identity"]["session_id"]).remember(
        "command", rec["command"], trigger="shell")
    late = project("claude", call, folder)["hookSpecificOutput"]
    assert late["permissionDecision"] == "deny"
    assert "exit_code: 0" in late["permissionDecisionReason"]
    fresh = decide("claude", {**call, "tool_use_id": "next"})
    assert "permissionDecision" not in fresh["hookSpecificOutput"]
    assert not EscalationQueue(layout).list_pending() and runs(folder) == 1


def test_grant_is_for_one_retry(folder):
    layout = start(folder)
    call = event(folder, tool_name="mcp__docs__list", tool_input={})
    first = decide("claude", call)
    rec = pending(layout)
    assert answer(layout, rec)["status"] == "executed"
    assert project("claude", call, folder) == first
    retry = {**call, "tool_use_id": "retry"}
    result = project("claude", retry, folder)
    assert result["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert decide("claude", retry) == result
    later = decide("claude", {**call, "tool_use_id": "later"})
    assert later["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_native_pair(folder, monkeypatch):
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "cli")
    layout = start(folder)
    policy = load_policy(layout.policy_file)
    policy.native_prompt = True
    policy.escalation_timeout_seconds = 0
    save_policy(policy, layout.policy_file)
    accept_file(layout, "ann", "native prompt")
    call = event(folder, tool_input={"command": "curl https://example.org"})
    first = decide("claude", call)
    assert first["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert project("claude", call, folder) == first
    assert not EscalationQueue(layout).list_pending()
    post = {**call, "hook_event_name": "PostToolUse", "tool_response": {"stdout": "ok"}}
    decide("claude", post)
    with patch.object(machine_state, "claude", return_value="locked"):
        asyncio.run(hook_eval.post_tool_use(post, FolderLayout(folder)))
    records = layout.audit_dir / layout.pin["generation"] / "records.jsonl"
    lines = records.read_text(encoding="utf-8").splitlines()
    events = [json.loads(line)["event"] for line in lines]
    assert (events.count("native_prompt_shown"), events.count("native_prompt_ran")) == (1, 1)


def test_session_id_is_never_a_path(folder):
    sid = "../outside"
    layout = start(folder, session_id=sid)
    short_wait(layout)
    call = command(folder, session_id=sid, tool_use_id="../../unsafe")
    assert project("claude", call, folder) == decide("claude", call)
    rec = pending(layout)
    assert rec["session_id"] == layout.pin["generation"]
    assert (layout.pending_dir / (rec["request_id"] + ".json")).is_file()
    assert not (layout.base / "outside").exists()


def test_hook_cost(folder, capsys):
    import statistics

    start(folder)
    samples = {"project": [], "machine": []}
    with patch.object(machine_state, "claude", return_value="absent"):
        for index in range(21):
            for path, times in samples.items():
                payload = event(folder, tool_use_id=f"{path}-{index}", tool_name="Read",
                                tool_input={"file_path": "note"})
                raw = json.dumps(payload)
                then = time.perf_counter()
                if path == "machine":
                    result = decide("claude", payload)
                else:
                    result = asyncio.run(hook_eval.pre_tool_use_raw(raw, FolderLayout(folder)))
                elapsed = (time.perf_counter() - then) * 1000
                assert result["hookSpecificOutput"] == {"hookEventName": "PreToolUse"}
                if index:
                    times.append(elapsed)
    with capsys.disabled():
        for path, times in samples.items():
            print(path, "Read median ms", statistics.median(times))
