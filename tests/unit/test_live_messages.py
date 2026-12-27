"""What haltwire tells the agent and the user, checked after the first real machine-wide
installation: no tool that isn't there, and it must be clear where to answer."""

import pytest

from sandbox.connector import hook_eval, presets, workspace
from sandbox.connector.classify import Classification, classify
from sandbox.connector.layout import FolderLayout

TOOLS = ("mcp__sandbox__", "MCP tool", "check_request", "request_path_access", "fetch_url",
         "run_privileged", "sandbox_status")


@pytest.fixture
def machine_only(tmp_path, monkeypatch):
    """A project that only the machine-wide hook covers: nobody ran `haltwire init` in it, so no
    haltwire MCP server is configured there."""
    folder = tmp_path / "project"
    folder.mkdir()
    layout = workspace.resolve_session(folder)
    assert layout.external
    return layout


@pytest.fixture
def with_tools(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    return layout


def messages(layout):
    policy = presets.build("solo")
    outside = classify("Write", {"file_path": str(layout.root.parent / "x.txt"), "content": "x"},
                       policy, layout, cwd=str(layout.root))
    assert outside.reason_code == "WRITE_OUTSIDE"
    yield outside.reason
    for code in ("WRITE_OUTSIDE", "NETWORK", "BLOCKLIST", "READ_DENIED", ""):
        yield hook_eval._recommended_action(code, layout)
    for trigger, code in (("network", "NETWORK"), ("write_outside", "WRITE_OUTSIDE"),
                          ("read_outside", "READ_OUTSIDE"), ("write_outside", "DATA_CLASS")):
        yield hook_eval._format_escalate_redirect(Classification(
            "escalate", trigger, reason="r", reason_code=code, target_path="x", host="h.example"), layout)
    yield hook_eval._format_pending("0" * 16, "SHELL", "", layout)
    yield hook_eval.session_start_context(layout)


def test_no_message_names_a_tool_that_is_not_there(machine_only):
    for text in messages(machine_only):
        assert not [name for name in TOOLS if name in text.replace("No sandbox MCP tools", "")], text


def test_after_haltwire_init_the_tools_are_still_named(with_tools):
    text = "\n".join(messages(with_tools))
    for name in ("check_request", "request_path_access", "fetch_url", "run_privileged"):
        assert name in text


def test_a_refused_write_outside_says_what_to_do(machine_only):
    text = hook_eval._recommended_action("WRITE_OUTSIDE", machine_only)
    assert "user" in text and "start" in text


def test_an_open_question_says_where_to_answer(machine_only):
    text = hook_eval._format_pending("0" * 16, "SHELL", "", machine_only)
    assert "`haltwire watch --all`" in text and "another terminal" in text
    assert "55 seconds" in text


@pytest.mark.parametrize("code, words", [(0, "APPROVED AND DONE"), (3, "APPROVED AND RUN, exit code 3")])
def test_an_approved_command_is_not_an_error(code, words):
    """Claude Code labels every result that a hook hands over "error"."""
    text = hook_eval._format_approved({"command": "ls", "root": "D:/p", "reviewer_id": "Dell",
                                       "request_id": "1", "exit_code": code, "stdout": "a.txt"})
    first = text.splitlines()[0]
    assert words in first and "not an error" in first
    assert f"exit_code: {code}" in text and "a.txt" in text and "do not retry" in text
