"""Shell tool denials across native and translated PreToolUse calls."""
import io
import json

import pytest

from sandbox.connector import codex_adapter, google_adapter, hook_eval, sessions
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy
from tests.unit.test_worktree_sessions import add, repo, start


def set_denial(layout, entry):
    policy = default_policy()
    policy.deny_tools = [entry] if entry else []
    save_policy(policy, layout.policy_file)


@pytest.fixture
def layout(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    return layout


def event(root, name="Bash"):
    return {"hook_event_name": "PreToolUse", "session_id": "parent", "cwd": str(root),
            "tool_name": name, "tool_input": {"command": "echo hi"}}


def check_reason(reason, entry):
    header, message = reason.split(": ", 1)
    assert header.split(" (risk ", 1)[0] == "SANDBOX DENIED [DENY_TOOL]"
    assert message == (
        f"Tool {entry} is denied by policy. This tool is disabled by policy."
    )


def check_hook(result, entry):
    output = result["hookSpecificOutput"]
    if entry is None:
        assert output == {"hookEventName": "PreToolUse"}
    else:
        assert output["permissionDecision"] == "deny"
        check_reason(output["permissionDecisionReason"], entry)


@pytest.mark.parametrize("argv", [[], ["--machine"]], ids=["project", "machine"])
@pytest.mark.parametrize("shell", ["PowerShell", "Bash"])
@pytest.mark.parametrize("entry", ["Bash", "PowerShell", None])
def test_codex(layout, monkeypatch, capsys, argv, shell, entry):
    monkeypatch.setenv("AGG_SHELL_TOOL", shell)
    set_denial(layout, entry)
    raw = json.dumps(event(layout.root)).encode()
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw)))
    assert codex_adapter.main(argv) == 0
    check_hook(json.loads(capsys.readouterr().out), entry)


@pytest.mark.parametrize("host", ["run_command", "run_shell_command"])
@pytest.mark.parametrize("shell", ["PowerShell", "Bash"])
@pytest.mark.parametrize("deny", ["Bash", "PowerShell", "host", None])
async def test_google(layout, monkeypatch, host, shell, deny):
    monkeypatch.setenv("AGG_SHELL_TOOL", shell)
    entry = host if deny == "host" else deny
    set_denial(layout, entry)
    payload = event(layout.root, host)
    if host == "run_command":
        payload = {"workspacePaths": [str(layout.root)],
                   "toolCall": {"name": host, "args": {"CommandLine": "echo hi"}}}
    result = await google_adapter.evaluate(json.dumps(payload))
    if entry is None:
        expected = {"decision": "allow"} if host == "run_command" else {}
        assert result == expected
    else:
        assert result["decision"] == "deny"
        check_reason(result["reason"], entry)


@pytest.mark.parametrize("shell", ["PowerShell", "Bash"])
@pytest.mark.parametrize("entry", ["Bash", "PowerShell"])
async def test_claude(layout, shell, entry):
    set_denial(layout, entry)
    result = await hook_eval.pre_tool_use(event(layout.root, shell), layout)
    check_hook(result, entry if entry == shell else None)


@pytest.mark.parametrize("top_level", [False, True])
async def test_input_cannot_mark_claude(layout, top_level):
    set_denial(layout, "PowerShell")
    payload = event(layout.root)
    fields = payload if top_level else payload["tool_input"]
    fields["_shell_origin"] = "Bash"
    check_hook(await hook_eval.pre_tool_use(payload, layout), None)


async def test_input_cannot_clear_codex_mark(layout, monkeypatch):
    monkeypatch.setenv("AGG_SHELL_TOOL", "PowerShell")
    set_denial(layout, "Bash")
    payload = event(layout.root)
    payload["tool_input"]["_shell_origin"] = None
    check_hook(await codex_adapter.evaluate(json.dumps(payload)), "Bash")


async def test_patch_files_are_not_shells(layout):
    set_denial(layout, "Bash")
    payload = event(layout.root, "apply_patch")
    payload["tool_input"]["command"] = (
        "*** Begin Patch\n*** Add File: a.txt\n+a\n*** Add File: b.txt\n+b\n*** End Patch"
    )
    check_hook(await codex_adapter.evaluate(json.dumps(payload)), None)


async def test_pinned_worktree(tmp_path, monkeypatch):
    monkeypatch.setenv("AGG_SHELL_TOOL", "PowerShell")
    main = repo(tmp_path / "main")
    set_denial(start(main), "Bash")
    result = await sessions.pre_tool_use("codex", event(add(main, "wt")))
    check_hook(result, "Bash")


@pytest.mark.parametrize("worktree", [True, False])
async def test_destination(tmp_path, monkeypatch, worktree):
    monkeypatch.setenv("AGG_SHELL_TOOL", "PowerShell")
    start(repo(tmp_path / "launch"))
    other = repo(tmp_path / "other")
    set_denial(start(other, "other"), "Bash")
    root = add(other, "wt") if worktree else other
    result = await sessions.pre_tool_use("codex", event(root))
    output = result["hookSpecificOutput"]
    assert output["permissionDecision"] == "deny"
    assert output["permissionDecisionReason"] == (
        f"Destination policy at {root.resolve()} [DENY_TOOL]: Tool Bash is denied by policy."
    )
