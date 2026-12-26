"""Questions per 100 actions in `haltwire status`, against logs counted by hand."""
from __future__ import annotations

import os
import socket
import time

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import hook_eval, question_rate
from sandbox.connector.audit import FolderAudit
from sandbox.connector.policy import load_policy, save_policy
from tests.unit.s4w_fixture import project

DAY = 86400


@pytest.fixture
def layout(tmp_path):
    return project(tmp_path / "p")


def log(layout, *records, session="s", age=1.0):
    audit = FolderAudit(layout.audit_dir, session)
    for record in records:
        audit.append({"ts": time.time() - age * DAY, **record})


def status(layout) -> str:
    result = CliRunner().invoke(cli, ["status", str(layout.root)])
    assert result.exit_code == 0, result.output
    [line] = [x for x in result.output.splitlines() if x.startswith("Questions:")]
    return line


def event(name, **more):
    return {"event": name, "tool": "Bash", **more}


def test_a_log_counted_by_hand(layout):
    # 14 plain calls: 14 actions.
    log(layout, *[event("allowed")] * 8, event("observed"), event("denied"), event("rate_limited"),
        event("auto_allowed_remembered"), event("governance_denied"), event("escalate_redirect"))
    # A held command with its notes and its answer: 1 action, 1 question.
    log(layout, event("typosquat_escalated"), event("ai_flag"), event("shell_escalated", request_id="r1"),
        event("shell_decided", request_id="r1", state="denied"))
    # An MCP call, repeated while it waits, then let through: 3 actions, 1 question.
    log(layout, event("tool_call_escalated", request_id="r2"), event("tool_call_escalated", request_id="r2"),
        event("tool_call_grant_used", request_id="r2"), session="other")
    # Asked in the agent's window, and it ran: 1 action, 1 question.
    log(layout, event("native_prompt_shown", tool_use_id="t1"), event("native_prompt_ran", tool_use_id="t1"))
    # The agent asked through haltwire's own tool, then looked at the result: 2 actions, 1 question.
    log(layout, {"event": "allowed", "tool": "mcp__sandbox__fetch_url"},
        {"event": "allowed", "tool": "mcp__sandbox__check_request"})
    # A tripwire writes two records before a call and one more after a call: 1 action.
    log(layout, {"event": "tripwire_stop", "kind": "tripwire_stop", "trip_kind": "decoy"}, session="tripwire")
    log(layout, event("tripwire_stop", trip_kind="decoy"), event("tripwire_stop", canary_name="x"))
    # Governance nobody could judge: refused is 1 action, asked has its own record (1 action, 1 question).
    log(layout, event("governance_unevaluated", outcome="deny"), event("governance_unevaluated", outcome="escalate"),
        event("tool_call_escalated", request_id="r3"))
    # Not calls of an agent, too old, or from the future: nothing.
    log(layout, event("key_pinned"), event("unfreeze"), event("runner_allowed"), event("backup_skipped"))
    log(layout, *[event("shell_escalated", request_id=f"old{n}") for n in range(5)], age=7.1)
    log(layout, event("shell_escalated", request_id="new"), age=-1)
    assert question_rate.count(layout.audit_dir) == (24, 5, 0)
    assert status(layout) == "Questions: 20.8 per 100 actions in the last 7 days (5 questions, 24 actions)"


@pytest.mark.parametrize("actions, text", [
    (0, "too little data (0 actions"), (19, "too little data (19 actions"), (20, "0.0 per 100 actions")])
def test_under_20_actions_says_so(layout, actions, text):
    log(layout, *[event("allowed")] * actions)
    assert text in status(layout)


def test_a_policy_that_does_not_record_allowed_actions(layout):
    policy = load_policy(layout.policy_file)
    policy.audit.log_allowed = False
    save_policy(policy, layout.policy_file)
    log(layout, *[event("shell_escalated", request_id=str(n)) for n in range(30)])
    assert "not known" in status(layout)


def test_damaged_lines_are_named_and_other_values_do_not_count(layout):
    log(layout, *[event("allowed")] * 20, event("allowed", ts="soon"), event("allowed", ts=None), event(["x"]),
        {"event": ["x"], "tool": ["y"]}, {"event": "denied", "tool": ["y"], "ts": "x"})
    with (layout.audit_dir / "s/records.jsonl").open("a") as file:
        file.write("{half\n[]\n")
    assert "20 actions; 2 damaged log line(s) not counted" in status(layout)


def test_only_this_project_and_no_network(tmp_path, layout, monkeypatch):
    other = project(tmp_path / "other")
    log(other, *[event("shell_escalated", request_id=str(n)) for n in range(30)])
    log(layout, *[event("allowed")] * 20)
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network"))
    policy = load_policy(layout.policy_file)
    assert question_rate.line(layout, policy).startswith("0.0 per 100")
    assert question_rate.line(other, policy).startswith("100.0 per 100")


async def test_records_of_the_real_hook(layout, monkeypatch):
    """The names above are those the hook writes."""
    for name in [n for n in os.environ if n.startswith("CLAUDE")]:
        monkeypatch.delenv(name)
    policy = load_policy(layout.policy_file)
    policy.escalation_timeout_seconds = 0
    save_policy(policy, layout.policy_file)
    (layout.root / "a.txt").write_text("a")

    async def call(tool, **arguments):
        return await hook_eval.pre_tool_use({
            "hook_event_name": "PreToolUse", "session_id": "agent", "cwd": str(layout.root),
            "tool_name": tool, "tool_input": arguments}, layout)

    await call("Read", file_path=str(layout.root / "a.txt"))
    assert question_rate.count(layout.audit_dir) == (1, 0, 0)
    await call("Bash", command="curl https://example.com/x")
    assert question_rate.count(layout.audit_dir) == (2, 1, 0)
    for _ in range(2):  # the same call again while it waits
        await call("mcp__stripe__create_refund", amount=5)
    assert question_rate.count(layout.audit_dir) == (4, 2, 0)
    await call("Bash", command="haltwire watch --all")
    assert question_rate.count(layout.audit_dir) == (5, 2, 0)
    await call("mcp__sandbox__run_privileged", command="echo x")
    assert question_rate.count(layout.audit_dir) == (6, 3, 0)
