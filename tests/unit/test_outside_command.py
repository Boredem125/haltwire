from unittest.mock import patch

import pytest

from sandbox.connector.audit import FolderAudit
from sandbox.connector.hook_eval import pre_tool_use
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy
from sandbox.connector.queue import EscalationQueue


@pytest.fixture
def layout(tmp_path):
    folder = FolderLayout(tmp_path / "project")
    folder.ensure_dirs()
    policy = default_policy()
    policy.escalation_timeout_seconds = 0
    save_policy(policy, folder.policy_file)
    return folder


async def call(layout, cwd, cmd):
    return (await pre_tool_use({"tool_name": "Bash", "cwd": str(cwd),
                                "tool_input": {"command": cmd}}, layout))["hookSpecificOutput"]


def events(layout):
    return FolderAudit(layout.audit_dir).list_records()


async def test_cd_home_from_outside(layout):
    cmd = f"cd {layout.root.as_posix()}"
    out = await call(layout, layout.root.parent, cmd)
    assert out.get("permissionDecision") in ("allow", None)
    assert any(ev.get("command") == cmd for ev in events(layout))


async def test_outside_escalation_classified_and_logged(layout):
    out = await call(layout, layout.root.parent, "git status")
    assert out["permissionDecision"] == "deny"
    assert "READ_OUTSIDE" in out["permissionDecisionReason"]
    assert any(ev.get("reason_code") == "READ_OUTSIDE" and ev["command"] == "git status"
               for ev in events(layout))
    assert not EscalationQueue(layout).list_pending()


async def test_outside_native_approval_does_not_use_broker(layout):
    with patch("sandbox.connector.native_prompt.may_ask", return_value=(True, "")):
        out = await call(layout, layout.root.parent, "git status")
    assert out["permissionDecision"] == "ask"
    assert str(layout.root.parent) in out["permissionDecisionReason"]
    assert events(layout)[-1]["event"] == "native_prompt_shown"
    assert not EscalationQueue(layout).list_pending()


async def test_invalid_folder_refusal_logged(layout):
    out = await call(layout, layout.root / "missing", "pwd")
    assert out["permissionDecision"] == "deny"
    assert events(layout)[-1]["reason_code"] == "INVALID_CWD"


async def test_mcp_and_broker_refusals_logged(layout):
    from sandbox.connector.mcp_server import build_server
    from sandbox.connector.broker import FolderBroker

    await build_server(layout.root).call_tool("run_privileged", {"command": "pwd", "cwd": ".."})
    assert events(layout)[-1]["reason_code"] == "INVALID_CWD"
    before = len(events(layout))
    rec = {"kind": "command", "command": "pwd", "fp_v": 2, "tool_name": "Bash",
           "root": str(layout.root), "exec_cwd": str(layout.root.parent)}
    result = await FolderBroker(project_root=layout.root).execute(rec, "reviewer")
    assert result["state"] == "refused"
    assert len(events(layout)) == before + 1
    assert events(layout)[-1]["reason_code"] == "INVALID_CWD"
