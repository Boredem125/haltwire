import json
import sys
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from sandbox.connector import google_adapter, hook_eval
from sandbox.connector.approval import _binding_fingerprint
from sandbox.connector.broker import FolderBroker
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy
from sandbox.connector.queue import EscalationQueue


@pytest.fixture
def layout(tmp_path):
    folder = FolderLayout(tmp_path / "project")
    folder.ensure_dirs()
    policy = default_policy()
    policy.escalation_timeout_seconds = 0
    policy.read.deny_globs = ["pkg/private.txt"]
    save_policy(policy, folder.policy_file)
    (folder.root / "pkg").mkdir()
    return folder


def link_to(link, target):
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


async def call(layout, cwd, command="git status"):
    data = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)}
    return (await hook_eval.pre_tool_use(data, layout))["hookSpecificOutput"]


async def test_classify_bind_pin_and_run_in_subfolder(layout):
    pkg = layout.root / "pkg"
    (layout.root / "demo.py").write_bytes(b"print('root')")
    (pkg / "demo.py").write_bytes(b"print('subfolder')")
    link_to(layout.root / "alias", pkg)
    denied = await call(layout, layout.root / "alias", "cat private.txt")
    assert denied["permissionDecision"] == "deny"
    assert not EscalationQueue(layout).list_pending()
    await call(layout, layout.root / "alias", "python demo.py")
    rec, = EscalationQueue(layout).list_pending()
    assert rec["exec_cwd"] == str(pkg)
    assert rec["script"]["rel"] == "pkg/demo.py"
    assert "subfolder" in rec["script_preview"]["text"]
    assert rec["fingerprint"] == _binding_fingerprint(rec)
    assert rec["fingerprint"] != _binding_fingerprint(dict(rec, exec_cwd=str(layout.root)))
    with patch("sandbox.connector.script_pin.resolve_shell", return_value=(sys.executable, "")), \
            patch("sandbox.connector.broker.subprocess.run", return_value=CompletedProcess([], 0, "", "")) as run:
        result = await FolderBroker().execute(rec, "reviewer", "")
        assert result["state"] == "executed", result
        assert run.call_args.kwargs["cwd"] == str(pkg)
        (pkg / "demo.py").write_bytes(b"print('changed')")
        assert (await FolderBroker().execute(rec, "reviewer", ""))["state"] == "refused"
        assert run.call_count == 1


@pytest.mark.parametrize("name", ["outside", "link", "missing", "file"])
async def test_cwd_refused_before_allow(layout, name):
    path = layout.root / name
    if name == "outside":
        path = layout.root.parent
    elif name == "link":
        link_to(path, layout.root.parent)
    elif name == "file":
        path.write_bytes(b"sample")
    out = await call(layout, path)
    assert out.get("permissionDecision") == "deny" and "CWD" in out["permissionDecisionReason"]
    assert not EscalationQueue(layout).list_pending()


async def test_broker_rechecks_folder_after_review(layout):
    work = layout.root / "pkg"
    record = {"kind": "command", "command": "git status", "fp_v": 2, "tool_name": "Bash",
              "root": str(layout.root), "exec_cwd": str(work)}
    work.rmdir()
    link_to(work, layout.root.parent)
    with patch("sandbox.connector.script_pin.resolve_shell", return_value=(sys.executable, "")), \
            patch("sandbox.connector.broker.subprocess.run", return_value=CompletedProcess([], 0, "", "")) as run:
        out = await FolderBroker().execute(record, "reviewer", "")
        assert out["state"] == "refused" and "CWD" in out["reason_code"]
        run.assert_not_called()


@pytest.mark.parametrize("agent", ["gemini", "agy"])
async def test_google_cwd_cannot_change_project(layout, agent):
    outside = str(layout.root.parent)
    if agent == "agy":
        data = {"workspacePaths": [str(layout.root)], "toolCall": {"name": "run_command",
                "args": {"CommandLine": "git status", "Cwd": outside}}}
    else:
        data = {"cwd": str(layout.root), "hook_event_name": "BeforeTool",
                "tool_name": "run_shell_command", "tool_input": {"command": "git status", "dir_path": outside}}
    out = await google_adapter.evaluate(json.dumps(data))
    assert out.get("decision") == "deny" and "CWD" in out["reason"]


async def test_local_signature_cannot_follow_changed_cwd(layout):
    from sandbox.connector.approval import _valid_for
    from sandbox.connector.signing import sign_approval

    await call(layout, layout.root, "python demo.py")
    rec, = EscalationQueue(layout).list_pending()
    approval = sign_approval(layout, "reviewer", rec, 1234)
    assert _valid_for(approval, rec, layout)
    assert not _valid_for(approval, dict(rec, exec_cwd=str(layout.root / "pkg")), layout)


async def test_plain_and_native_display_cwd(layout, capsys):
    from sandbox.cli.connector_cmds import _watch_plain

    pkg = str(layout.root / "pkg")
    with patch("sandbox.connector.native_prompt.may_ask", return_value=(True, "")):
        out = await call(layout, pkg, "python demo.py")
    await call(layout, pkg, "python demo.py")
    with patch("click.prompt", return_value="s"):
        _watch_plain(str(layout.root), "reviewer", True)
    assert pkg in capsys.readouterr().out
    assert pkg in out["permissionDecisionReason"]


async def test_mcp_cwd_and_fingerprint(layout):
    from sandbox.connector.mcp_server import build_server

    server = build_server(layout.root)
    await server.call_tool("run_privileged", {"command": "python demo.py", "cwd": "pkg"})
    rec, = EscalationQueue(layout).list_pending()
    assert rec["exec_cwd"] == str(layout.root / "pkg")
    assert rec["fingerprint"] == _binding_fingerprint(rec)
    await server.call_tool("run_privileged", {"command": "git status", "cwd": ".."})
    assert len(EscalationQueue(layout).list_pending()) == 1
