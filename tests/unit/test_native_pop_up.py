"""A question in Claude's own window gets a pop-up only while nobody has answered it.

Claude Code itself tells its Notification hook about a permission question that has been open for
some seconds. It does not run that hook when the person answered sooner (tried with 2.1.358)."""
from __future__ import annotations

import asyncio
import json

import pytest

from sandbox.connector import machine_hook, notify
from sandbox.connector.hook_eval import post_tool_use, pre_tool_use
from tests.unit.test_native_prompt import _base_payload, _claude_env, _events, _session_id, layout  # noqa: F401
from tests.unit.test_s3_machine_hook import decide, event, root, start  # noqa: F401


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "notify_wait", lambda layout, rec, where="watch", **k: calls.append((rec, where, k)) or True)
    return calls


@pytest.fixture
def ours(layout):  # noqa: F811
    """As `haltwire init` leaves it, with the Notification hook."""
    from sandbox.connector.install import init

    init(layout.root, claude=True, mcp=False)
    return layout


def reminder(session, prompt="p_1", kind="permission_prompt"):
    return {"hook_event_name": "Notification", "notification_type": kind, "session_id": session,
            "prompt_id": prompt, "message": "Claude needs your permission"}


def ask(layout, **extra):  # noqa: F811
    out = asyncio.run(pre_tool_use(_base_payload(layout, **extra), layout))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask", out


def remind(layout, **extra):  # noqa: F811
    assert not asyncio.run(post_tool_use(reminder(_session_id(layout), **extra), layout))


def test_only_when_the_question_stays_open(ours, sent):
    ask(ours)
    assert sent == [], "the person is looking at that window already"
    remind(ours)
    remind(ours)
    (rec, where, _), = sent
    assert where == "agent" and rec["command"] == "npm install express" and rec["reason_code"]


def test_not_for_somebody_elses_question(ours, sent):
    remind(ours)                          # a question of Claude itself, haltwire asked nothing
    ask(ours)
    remind(ours, kind="idle_prompt")      # not a permission question
    remind(ours, prompt="p_2")            # a later prompt: ours was answered with no
    asyncio.run(post_tool_use({**reminder("another-session")}, ours))
    assert sent == []


def test_not_after_the_call_ran(ours, sent):
    ask(ours)
    asyncio.run(post_tool_use({**_base_payload(ours), "hook_event_name": "PostToolUse", "tool_response": {}}, ours))
    remind(ours)
    assert sent == []


def test_two_open_questions_are_counted(ours, sent):
    ask(ours)
    ask(ours, tool_use_id="tu_2", tool_input={"command": "npm install lodash"})
    remind(ours)
    remind(ours)
    assert [(rec["command"], more["waiting"]) for rec, _, more in sent] == [
        ("npm install express", 2), ("npm install lodash", 2)]


def test_a_pop_up_that_could_not_be_sent_is_tried_again(ours, monkeypatch):
    tries = []
    monkeypatch.setattr(notify, "notify_wait", lambda *a, **k: tries.append(1) or len(tries) == 2)
    ask(ours)
    for _ in range(4):
        remind(ours)
    assert len(tries) == 2


def test_somebody_reading_the_marker_does_not_lose_the_audit_entry(ours):
    """Windows refuses to delete a file that is open, for example while a reminder reads it."""
    import threading

    from sandbox.connector.hook_eval import _marker_dir

    ask(ours)
    file, = _marker_dir(ours).glob("*.json")
    reader = file.open()
    threading.Timer(0.2, reader.close).start()
    asyncio.run(post_tool_use({**_base_payload(ours), "hook_event_name": "PostToolUse", "tool_response": {}}, ours))
    assert not file.exists()
    assert len(_events(ours, "native_prompt_ran")) == 1


def test_nothing_of_the_marker_stays(ours, sent):
    from sandbox.connector.hook_eval import _marker_dir

    ask(ours)
    remind(ours)
    asyncio.run(post_tool_use({**_base_payload(ours), "hook_event_name": "PostToolUse", "tool_response": {}}, ours))
    ask(ours, tool_use_id="tu_9")
    remind(ours)
    ask(ours, tool_use_id="tu_10", prompt_id="p_2")  # the sweep: tu_9 was answered with no
    assert [f.name for f in _marker_dir(ours).iterdir()] == ["tu_10.json"]


def test_an_old_installation_without_that_hook_still_says_it_at_once(layout, sent):  # noqa: F811
    ask(layout)
    assert len(sent) == 1


def test_a_strange_marker_changes_nothing(ours, sent):
    from sandbox.connector.hook_eval import _marker_dir

    ask(ours)
    file, = _marker_dir(ours).glob("*.json")
    for bad in ("[]", "{", '{"agent_session": 5}', json.dumps({**json.loads(file.read_text()), "pop_up": "x"})):
        file.write_text(bad)
        remind(ours)
    assert sent == []


def test_on_a_machine_wide_installation(root, sent):  # noqa: F811
    layout = start(root)  # noqa: F811
    call = dict(tool_input={"command": "npm install express"}, tool_use_id="tu_1", prompt_id="p_1")
    out = decide("claude", event(root, **call))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask", out
    assert sent == [] and layout.pin
    note = event(root, "Notification", notification_type="permission_prompt", prompt_id="p_1")
    assert decide("claude", note) == {}
    assert [rec["command"] for rec, *_ in sent] == ["npm install express"]


def test_codex_has_no_such_event(root):  # noqa: F811
    start(root, "codex")
    with pytest.raises(machine_hook.WorkspaceError):
        decide("codex", event(root, "Notification", notification_type="permission_prompt"))


def test_a_session_from_before_the_installation_gets_no_pin(root, sent):  # noqa: F811
    from sandbox.connector import sessions

    note = event(root, "Notification", notification_type="permission_prompt")
    with pytest.raises(machine_hook.WorkspaceError):
        decide("claude", note)
    assert sessions.never_seen(note) and sent == []
