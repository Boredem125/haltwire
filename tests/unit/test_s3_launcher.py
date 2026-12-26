"""Run the actual settings command with pipes, including a space in the path."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sandbox.connector import machine_runtime as rt

HEADER = {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
ALLOW = {**HEADER["hookSpecificOutput"], "permissionDecision": "allow"}


def start(command, payload, cwd):
    result = subprocess.run(command, shell=isinstance(command, str), cwd=cwd, capture_output=True,
                            input=payload, timeout=15)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture
def run(tmp_path):
    root = tmp_path / "with spaces"
    root.mkdir()
    shutil.copyfile(rt.LAUNCHER, root / "launcher.py")
    pointer = root / "active.json"
    pointer.write_text(json.dumps(dict(format=1, active="new", previous="old")))
    new = root / "versions/new/sandbox/connector"
    new.mkdir(parents=True)
    module = new / "machine_hook.py"
    module.write_text("def decide(a,b): return " + repr(HEADER))
    shutil.copytree(root / "versions/new", root / "versions/old")

    def call(body=None, event="PreToolUse", agent="claude"):
        if body:
            module.write_text("def decide(agent,raw):\n    " + body)
        entry = rt.handler(agent, root, Path(sys.executable))
        raw = b'  {"session_id":"abcd1234","hook_event_name":"' + event.encode() + b'"}\n'
        cmd = [entry["command"], *entry["args"]] if "args" in entry else entry["command"]
        return start(cmd, raw, tmp_path)

    call.module = module
    call.pointer = pointer
    return call


def denied(result):
    info = result["hookSpecificOutput"]
    assert info["permissionDecision"] == "deny"
    assert "repair" in info["permissionDecisionReason"]


@pytest.mark.parametrize("body", [
    "raise SystemExit(3)", "raise RuntimeError()", "return []", "return {}",
    "return dict(hookSpecificOutput={})",
    "return dict(hookSpecificOutput=dict(hookEventName='PreToolUse',permissionDecision='maybe'))",
    "return dict(hookSpecificOutput=dict(hookEventName='PreToolUse',permissionDecision='deny'))",
    "return dict(hookSpecificOutput=dict(hookEventName='PreToolUse',permissionDecision=None))",
    "print('noise'); return " + repr(HEADER),
    "import os; os.write(1,b'{}'); return " + repr(HEADER),
    "import subprocess,sys; subprocess.run([sys.executable,'-I','-c','print(1)']); return " + repr(HEADER),
])
def test_bad_decision(run, body):
    denied(run(body))


@pytest.mark.parametrize("fault", ["missing", "bad", "escape", "no code", "format"])
def test_no_fallback(run, fault):
    if fault == "missing":
        run.pointer.unlink()
    elif fault == "no code":
        run.module.unlink()
    else:
        run.pointer.write_text({"bad": "{", "escape": '{"format":1,"active":"../versions/old"}',
                                "format": '{"format":2,"active":"old"}'}[fault])
    denied(run())


def test_raw_no_decision_and_ask(run):
    assert run(r"assert raw.startswith(b'  {') and raw.endswith(b'\n'); return " + repr(HEADER)) == HEADER
    ask = dict(hookSpecificOutput=dict(ALLOW, permissionDecision="ask"))
    assert run("return " + repr(ask)) == ask
    denied(run(agent="codex"))
    assert run("return dict(hookSpecificOutput=" + repr(ALLOW) + ")")["hookSpecificOutput"] == ALLOW


def test_session_failure_sticks(run):
    msg = run("raise SystemExit(0)", "SessionStart")
    assert "repair" in msg["hookSpecificOutput"]["additionalContext"]
    denied(run("return " + repr(HEADER)))
    assert run("return {}", "SessionStart") == {}
    assert run("return " + repr(HEADER)) == HEADER


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PostToolUse", "PostToolUseFailure"])
def test_block(run, event):
    result = run("raise Exception()", event)
    assert result["decision"] == "block" and "repair" in result["reason"]
