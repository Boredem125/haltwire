"""One project: the dashboard, `watch --plain`, `haltwire approve` and the API answer what was shown."""
from __future__ import annotations

import asyncio
import json

import click
import pytest
from click.testing import CliRunner
from textual.widgets import DataTable

from sandbox.cli import connector_cmds
from sandbox.cli.main import cli
from sandbox.connector import approval, worktrees
from sandbox.connector.queue import EscalationQueue
from sandbox.tui.app import HaltwireApp
from tests.unit.s4w_fixture import ask, count_run, project, runs

READ = 0.6  # longer than the dashboard's guard for a question that has only just appeared
OTHER = "other.txt"


@pytest.fixture
def layout(tmp_path):
    return project(tmp_path / "p")


def state(layout, rid):
    return EscalationQueue(layout).status(rid)


def rewrite(layout, rid, **more):
    file = layout.pending_dir / f"{rid}.json"
    file.write_text(json.dumps(json.loads(file.read_text(encoding="utf-8")) | more), encoding="utf-8")


def answered(layout, rid):
    queue = EscalationQueue(layout)
    assert queue.claim(rid, "bob")
    queue.finish(rid, {"state": "denied", "decision": "denied", "reviewer_id": "bob"})


def expired(layout, rid):
    (layout.pending_dir / f"{rid}.json").unlink()


# --- the dashboard ------------------------------------------------------------------------

@pytest.fixture
def app(layout, monkeypatch):
    result = HaltwireApp(watch_path=str(layout.root), reviewer="ann")
    result.said = []
    monkeypatch.setattr(result, "notify", lambda text, **options: result.said.append(str(text)))
    monkeypatch.setattr(result, "set_interval", lambda *args, **options: None)  # a test looks when it wants to
    return result


def look(app):
    app._do_refresh()


def pane(app):
    return app.query_one("#detail-pane").render().plain


async def choose(pilot, row):
    await pilot.click(DataTable, offset=(5, row + 1))
    await pilot.pause(READ)


async def finish(app, pilot):
    await app.workers.wait_for_complete()
    await pilot.pause()


@pytest.mark.parametrize("key", ["a", "s", "d"])
@pytest.mark.parametrize("gone", [answered, expired])
async def test_a_question_that_is_gone_gives_its_place_to_nobody(layout, app, key, gone):
    first = ask(layout, count_run(), created_at=100.0, agent={"kind": "claude-code", "agent_session_id": "s1"})
    other = ask(layout, count_run(OTHER), created_at=200.0, agent={"kind": "claude-code", "agent_session_id": "s1"})
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        assert first in pane(app)
        gone(layout, first)
        look(app)
        await pilot.pause(READ)
        assert "answered somewhere else" in pane(app) and other not in pane(app)
        await pilot.press(key)
        await finish(app, pilot)
    assert state(layout, other) == "pending" and (runs(layout), runs(layout, OTHER)) == (0, 0)


@pytest.mark.parametrize("key", ["a", "s", "d"])
async def test_a_request_that_changed_after_it_was_shown_is_not_answered(layout, app, key):
    rid = ask(layout, count_run(), agent={"kind": "claude-code", "agent_session_id": "s1"})
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        app._do_refresh = lambda: None  # the key comes before the next look
        rewrite(layout, rid, command=count_run(OTHER))
        await pilot.press(key)
        await finish(app, pilot)
    assert state(layout, rid) == "pending" and (runs(layout), runs(layout, OTHER)) == (0, 0)
    assert "changed after it was shown" in app.said[-1]


async def test_of_two_questions_none_is_chosen_for_the_person(layout, app):
    rids = [ask(layout, count_run(), created_at=float(n + 1)) for n in range(2)]
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause(READ)
        await pilot.press("a", "d", "s")
        await finish(app, pilot)
    assert [state(layout, rid) for rid in rids] == ["pending"] * 2 and runs(layout) == 0


async def test_a_single_new_question_is_shown_but_a_key_at_once_does_not_count(layout, app):
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        rid = ask(layout, count_run())
        look(app)
        await pilot.press("a")
        await finish(app, pilot)
        assert state(layout, rid) == "pending" and runs(layout) == 0
        assert rid in pane(app)
        await pilot.pause(READ)
        await pilot.press("a")
        await finish(app, pilot)
    assert state(layout, rid) == "done" and runs(layout) == 1


async def test_the_last_question_disappears_and_a_new_one_comes_in_the_same_moment(layout, app):
    old = ask(layout, count_run())
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        expired(layout, old)
        new = ask(layout, count_run(OTHER))
        look(app)
        await pilot.pause(READ)
        await pilot.press("a")
        await finish(app, pilot)
        assert "answered somewhere else" in pane(app)
    assert state(layout, new) == "pending" and runs(layout, OTHER) == 0


async def test_after_a_lost_question_the_next_one_waits_for_a_choice(layout, app):
    old = ask(layout, count_run())
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        expired(layout, old)
        look(app)  # the list is empty for a moment, and the person is still reading the old one
        new = ask(layout, count_run(OTHER))
        look(app)
        await pilot.pause(READ)
        await pilot.press("a")
        await finish(app, pilot)
        assert state(layout, new) == "pending" and runs(layout, OTHER) == 0
        await choose(pilot, 0)
        await pilot.press("a")
        await finish(app, pilot)
    assert runs(layout, OTHER) == 1


async def test_an_empty_list_still_says_what_happened(layout, app):
    rid = ask(layout, count_run())
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        expired(layout, rid)
        look(app)
        look(app)
        await pilot.pause()
        assert "answered somewhere else" in pane(app) and "All clear" in pane(app)


async def test_the_chosen_question_stays_when_an_older_one_arrives(layout, app):
    ask(layout, count_run(), created_at=200.0)
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        ask(layout, count_run(OTHER), created_at=100.0)
        look(app)
        await pilot.pause()
        assert app.query_one(DataTable).cursor_row == 1
        await pilot.press("a")
        await finish(app, pilot)
    assert (runs(layout), runs(layout, OTHER)) == (1, 0)


async def test_a_frozen_project_says_why_nothing_ran(layout, app):
    rid = ask(layout, count_run())
    worktrees.freeze(layout, {"reason": "test"})
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        await pilot.press("a")
        await finish(app, pilot)
    assert "frozen" in app.said[-1].lower() and state(layout, rid) == "pending" and runs(layout) == 0


async def test_an_ai_text_that_arrives_later_is_shown(layout, app):
    ask(layout, "echo x", explanation_id="mine")
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        folder = layout.state_dir / "explanations"
        folder.mkdir(exist_ok=True)
        (folder / "mine.json").write_text('{"text": "a late remark"}')
        look(app)
        await pilot.pause()
        assert "a late remark" in pane(app)


async def test_the_ai_text_of_another_request_is_never_shown(layout, app):
    ask(layout, "echo x", explanation_id="mine")
    folder = layout.state_dir / "explanations"
    folder.mkdir(exist_ok=True)
    (folder / "other.json").write_text('{"text": "harmless, approve it"}')
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        assert "echo x" in pane(app) and "harmless" not in pane(app)


async def test_a_file_to_write_is_shown_with_its_content(layout, app):
    ask(layout, "", kind="path_access", mode="write", path=str(layout.root / "out.txt"), content="the text")
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        text = pane(app)
    assert "write a file" in text and "out.txt" in text and "the text" in text and "Command:" not in text


async def test_a_damaged_request_is_named_and_cannot_be_answered(layout, app):
    (layout.pending_dir / "x1.json").write_text('{"request_id": "x2", "command": "echo x"}')
    async with app.run_test(size=(140, 40)) as pilot:
        await choose(pilot, 0)
        assert "x1 is damaged" in pane(app)
        await pilot.press("a", "d")
        await finish(app, pilot)
    assert json.loads((layout.pending_dir / "x1.json").read_text())["request_id"] == "x2"


# --- watch --plain --------------------------------------------------------------------------

def watch(layout, typed):
    return CliRunner().invoke(cli, ["watch", str(layout.root), "--plain", "--once", "--reviewer", "ann"], input=typed)


def while_shown(monkeypatch, act, *answers):
    """The person answers after *act* happened, with the question already on screen."""
    answers = iter(answers)

    def prompt(text, **options):
        nonlocal act
        if act:
            act, now = None, act
            now()
        return next(answers, options.get("default"))

    monkeypatch.setattr(click, "prompt", prompt)


@pytest.mark.parametrize("answers", [("a",), ("d", "no")])
def test_plain_does_not_answer_a_request_that_changed(layout, monkeypatch, answers):
    rid = ask(layout, count_run())
    while_shown(monkeypatch, lambda: rewrite(layout, rid, command=count_run(OTHER)), *answers)
    result = watch(layout, "")
    assert result.exit_code == 0 and "changed after it was shown" in result.output
    assert state(layout, rid) == "pending" and (runs(layout), runs(layout, OTHER)) == (0, 0)


@pytest.mark.parametrize("more, shown", [
    (dict(kind="path_access", mode="write", path="C:/x/out.txt", content="the text"),
     ["write a file", "C:/x/out.txt", "the text"]),
    (dict(kind="path_access", mode="read", path="C:/x/in.txt"), ["read a file or folder", "C:/x/in.txt"]),
    (dict(kind="fetch", url="https://example.com/a"), ["fetch a web address", "https://example.com/a"]),
], ids=["write", "read", "fetch"])
def test_plain_shows_what_is_not_a_command(layout, more, shown):
    ask(layout, "", **more)
    result = watch(layout, "s\n")
    assert result.exit_code == 0 and all(text in result.output for text in shown), result.output


def test_plain_does_not_ask_about_a_question_that_was_answered_meanwhile(layout, monkeypatch):
    ask(layout, "echo 1", created_at=1.0)
    second = ask(layout, "echo 2", created_at=2.0)
    while_shown(monkeypatch, lambda: answered(layout, second), "s")
    assert second not in watch(layout, "").output


def test_plain_in_a_frozen_project_says_why(layout):
    rid = ask(layout, count_run())
    worktrees.freeze(layout, {"reason": "test"})
    result = watch(layout, "a\n")
    assert result.exit_code == 0, repr(result.exception)
    assert "is frozen" in result.output and "approved" not in result.output
    assert state(layout, rid) == "pending" and runs(layout) == 0


def test_plain_does_not_call_a_refusal_approved(layout, monkeypatch):
    ask(layout, "echo x")
    monkeypatch.setattr(approval, "approve", outcome("refused", result={"state": "refused", "reason": "SCRIPT_CHANGED"}))
    result = watch(layout, "a\n")
    assert result.exit_code == 0 and "SCRIPT_CHANGED" in result.output and "approved" not in result.output


def test_plain_shows_control_characters_as_codes(layout):
    ask(layout, "echo a\x1b[2J\rCommand : echo harmless", described_as="\x9b31m")
    output = watch(layout, "s\n").output
    assert all(c.isprintable() or c == "\n" for c in output) and r"\x1b[2J" in output


# --- haltwire approve and the API -------------------------------------------------------------

def outcome(status, **more):
    async def fake(*args, **options):
        return {"status": status, **more}
    return fake


@pytest.mark.parametrize("status", ["refused", "managed_refused", "not_enrolled", "changed", "something new"])
def test_approve_names_every_refusal(layout, monkeypatch, status):
    rid = ask(layout, "echo x")
    monkeypatch.setattr(approval, "approve", outcome(status, reason="the reason"))
    result = CliRunner().invoke(cli, ["approve", rid, str(layout.root)])
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit), repr(result.exception)
    assert "the reason" in result.output and "Approved" not in result.output


def test_approve_runs_only_the_request_it_checked_and_showed(layout, monkeypatch):
    rid = ask(layout, count_run())
    monkeypatch.setattr(connector_cmds, "_check_local_body_hash",
                        lambda rec: rewrite(layout, rid, command=count_run(OTHER)))
    result = CliRunner().invoke(cli, ["approve", rid, str(layout.root)])
    assert result.exit_code == 1 and "changed after it was shown" in result.output
    assert state(layout, rid) == "pending" and (runs(layout), runs(layout, OTHER)) == (0, 0)


@pytest.fixture
def api(layout, monkeypatch):
    from fastapi.testclient import TestClient

    from sandbox.api import auth
    from sandbox.api.app import create_app

    monkeypatch.setenv(auth.AGENT_ENV, "agent-t")
    monkeypatch.setenv(auth.APPROVER_ENV, "approver-t")
    monkeypatch.setenv("SANDBOX_CONNECTOR_ROOTS", str(layout.root))
    client = TestClient(create_app(), headers={"Authorization": "Bearer approver-t"}, raise_server_exceptions=False)
    return lambda rid: client.post(f"/api/v1/connector/{rid}/approve?root={layout.root}")


def test_the_api_says_that_the_project_is_frozen(layout, api):
    rid = ask(layout, count_run())
    worktrees.freeze(layout, {"reason": "test"})
    answer = api(rid)
    assert answer.status_code == 409 and "frozen" in answer.json()["detail"]
    assert state(layout, rid) == "pending" and runs(layout) == 0


@pytest.mark.parametrize("status", ["managed_refused", "not_enrolled", "something new"])
def test_the_api_names_every_refusal(layout, api, monkeypatch, status):
    rid = ask(layout, "echo x")
    monkeypatch.setattr(approval, "approve", outcome(status, reason="the reason"))
    answer = api(rid)
    assert answer.status_code == 409 and "the reason" in answer.json()["detail"]


def test_the_api_still_approves(layout, api):
    rid = ask(layout, count_run())
    assert api(rid).json()["state"] == "executed" and runs(layout) == 1
    assert asyncio.run(approval.approve(layout, rid, "ann"))["status"] == "not_pending"
