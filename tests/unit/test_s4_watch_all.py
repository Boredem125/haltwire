"""What a person sees and types in `haltwire watch --all`, as text and as a dashboard."""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from sandbox.cli import watch_all as plain
from sandbox.cli.main import cli
from sandbox.connector import open_questions as oq
from sandbox.connector import worktrees
from sandbox.connector.queue import EscalationQueue
from sandbox.tui import answering
from sandbox.tui import watch_all as tui
from tests.unit.s4w_fixture import ask, child, child_env, count_run, project, runs
from tests.unit.test_s3_repair import end_tree, start_hidden

NASTY = "echo a\x1b[2J\x07\r\nProject : C:/other\u202e \x9b31m"


def watch(typed="", *more):
    return CliRunner().invoke(cli, ["watch", "--all", "--plain", "--once", "--reviewer", "ann", *more], input=typed)


def state(layout, rid):
    return EscalationQueue(layout).status(rid)


# --- text -------------------------------------------------------------------------------

def test_yes_no_and_skip_each_reach_their_own_project(tmp_path):
    layouts = [project(tmp_path / name) for name in ("a", "b", "c")]
    rids = [ask(layout, count_run(), created_at=float(n + 1)) for n, layout in enumerate(layouts)]
    result = watch("a\nd\nnot today\ns\n")
    assert result.exit_code == 0, result.output
    assert [runs(layout) for layout in layouts] == [1, 0, 0]
    assert [state(*pair) for pair in zip(layouts, rids)] == ["done", "done", "pending"]
    done = json.loads((layouts[1].done_dir / f"{rids[1]}.json").read_text(encoding="utf-8"))
    assert done["reason"] == "not today"
    for layout in layouts:
        assert f"Project : {layout.root}" in result.output


def test_once_without_a_question_ends(tmp_path):
    project(tmp_path / "a")
    result = watch()
    assert result.exit_code == 0 and "1 project(s), 0 open question(s)" in result.output


def test_a_folder_and_all_contradict_each_other(tmp_path):
    result = CliRunner().invoke(cli, ["watch", str(tmp_path), "--all", "--plain", "--once"])
    assert result.exit_code == 2 and "Leave out the folder" in result.output


def test_once_with_an_unreadable_list_fails(monkeypatch):
    monkeypatch.setenv("SANDBOX_KEY_HOME", "relative")
    result = watch()
    assert result.exit_code == 1 and "can't be read" in result.output


def test_frozen_first_with_the_command_and_unreadable_named(tmp_path):
    fine, frozen, bad = (project(tmp_path / n) for n in ("a", "z", "bad"))
    ask(fine, "echo x")
    worktrees.freeze(frozen, {"reason": "test"})
    (bad.base / "workspace_id").write_text("0" * 32)
    lines = watch("s\n").output.splitlines()
    assert lines[1].startswith(f"FROZEN: {frozen.root}") and "haltwire unfreeze --reviewer" in lines[1]
    assert any(str(bad.root) in line and "can't be read" in line for line in lines)


def test_text_from_a_request_stays_on_its_line(tmp_path):
    layout = project(tmp_path / "p")
    ask(layout, "echo x", command=NASTY, described_as=NASTY, reason_code=NASTY, exec_cwd=NASTY,
        identity={"agent_type": NASTY}, risk={"score": NASTY, "band": NASTY},
        actual_actions=[{"label": NASTY}], kind=NASTY, tool_name=NASTY)
    output = watch("s\n").output
    assert all(c.isprintable() or c == "\n" for c in output)
    assert [line for line in output.splitlines() if line.startswith("Project")] == [f"Project : {layout.root}"]
    assert r"\x1b[2J" in output and r"\u202e" in output


def test_a_file_to_write_is_shown_with_its_content(tmp_path):
    layout = project(tmp_path / "p")
    EscalationQueue(layout).submit({"root": str(layout.root), "kind": "path_access", "mode": "write",
                                    "path": str(tmp_path / "out.txt"), "content": "the text"})
    output = watch("s\n").output
    assert "write a file" in output and "the text" in output and "out.txt" in output


def test_a_second_yes_of_the_same_person_is_not_asked_for(tmp_path, monkeypatch):
    layout = project(tmp_path / "p")
    rid = ask(layout, count_run(), requires_dual=True)
    rounds = iter([None, None, KeyboardInterrupt()])

    def pause(seconds):
        if stop := next(rounds):
            raise stop

    monkeypatch.setattr(plain.time, "sleep", pause)
    result = CliRunner().invoke(cli, ["watch", "--all", "--plain", "--reviewer", "ann"], input="a\n")
    assert result.output.count("[a]pprove") == 1 and "1 of 2" in result.output and "Stopped" in result.output
    assert state(layout, rid) == "pending" and runs(layout) == 0


def test_an_agent_cannot_start_it():
    from sandbox.connector import shellwords
    from sandbox.connector.classify import _seg_approver

    for command in ("haltwire watch --all", "haltwire watch --all --plain --once", "npx haltwire watch --all"):
        assert any(_seg_approver(seg) for seg in shellwords.lex(command).segments), command


class Watch:
    """A real `haltwire watch --all --plain --once` with a person who can take their time."""

    def __init__(self, tmp_path):
        self.process = start_hidden(
            child("-m", "sandbox.cli.main", "watch", "--all", "--plain", "--once", "--reviewer", "ann"),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=child_env(), cwd=tmp_path)
        self.text, self._bytes = "", queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        while data := self.process.stdout.read1(4096):
            self._bytes.put(data)
        self._bytes.put(b"")

    def until(self, text):
        limit = time.time() + 30
        while text not in self.text:
            data = self._bytes.get(timeout=max(0.1, limit - time.time()))
            assert data, self.text
            self.text += data.decode("utf-8", "replace")

    def type(self, text):
        self.process.stdin.write(text.encode())
        self.process.stdin.flush()

    def end(self):
        self.process.stdin.close()
        assert self.process.wait(timeout=30) == 0, self.text
        while data := self._bytes.get(timeout=10):
            self.text += data.decode("utf-8", "replace")
        return self.text


@pytest.fixture
def person(tmp_path):
    shown = Watch(tmp_path)
    yield shown
    if shown.process.poll() is None:
        end_tree(shown.process)


@pytest.fixture
def one(tmp_path):
    layout = project(tmp_path / "p")
    return layout, ask(layout, count_run())


def test_between_display_and_key_the_request_changes(one, person):
    layout, rid = one
    person.until("[s]kip")
    file = layout.pending_dir / f"{rid}.json"
    record = json.loads(file.read_text(encoding="utf-8")) | {"command": count_run("other.txt")}
    file.write_text(json.dumps(record), encoding="utf-8")
    person.type("a\n")
    assert "changed after it was shown" in person.end()
    assert state(layout, rid) == "pending" and runs(layout) == runs(layout, "other.txt") == 0


def test_between_display_and_key_another_question_takes_its_place(one, person):
    layout, rid = one
    person.until("[s]kip")
    assert oq.deny(oq.Reader().read().questions[0], "bob", "no")["status"] == "denied"
    new = ask(layout, count_run("other.txt"), created_at=1.0)
    person.type("a\n")
    assert "Already answered somewhere else" in person.end()
    assert state(layout, new) == "pending" and runs(layout) == runs(layout, "other.txt") == 0


# --- the cost of waking up ------------------------------------------------------------------

_scans: list | None = None


def _count_scans(event, args):
    if _scans is not None and event in ("os.scandir", "os.listdir"):
        _scans.append(str(args[0]))


def test_one_scan_per_project_and_second_with_50_projects(tmp_path, monkeypatch):
    global _scans
    for number in range(50):
        ask(project(tmp_path / f"p{number}"), f"echo {number}")
    sys.addaudithook(_count_scans)
    reader = oq.Reader()
    reader.read()
    _scans = []
    start, cpu = time.perf_counter(), time.process_time()
    for _ in range(5):
        assert len(reader.read().questions) == 50
    wall, cpu = time.perf_counter() - start, time.process_time() - cpu
    seen, _scans = _scans, None
    print(f"one look at 50 projects: {wall / 5 * 1000:.0f} ms, {cpu / 5 * 1000:.0f} ms CPU")
    inside = [path for path in seen if Path(path).is_relative_to(tmp_path)]
    assert len(inside) == 5 * 50 and max(map(inside.count, inside)) == 5
    assert len(seen) - len(inside) <= 5 * 2  # the key home itself, and its automatic projects
    assert cpu / 5 < 0.5  # processor time: other programs on this computer don't count

    waits = []

    def pause(seconds):
        waits.append(seconds)
        if len(waits) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(plain.time, "sleep", pause)
    CliRunner().invoke(cli, ["watch", "--all", "--plain"], input="s\n" * 50)
    assert waits == [1.0] * 3 and tui.LOOK >= 1


# --- the dashboard ----------------------------------------------------------------------------

@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(tui, "LOOK", 3600.0)  # a test looks when it wants to
    monkeypatch.setattr(answering, "READ_TIME", 0.0)
    monkeypatch.setattr(oq, "LIST_EVERY", 0.0)
    result = tui.WatchAllApp("ann")
    result.said = []
    monkeypatch.setattr(result, "notify", lambda text, **options: result.said.append(text))
    return result


async def look(app, pilot):
    app._show(app._reader.read())
    await pilot.pause()


async def settle(app, pilot, count=1):
    limit = time.time() + 20
    while len(app.said) < count:
        assert time.time() < limit, "no answer"
        await pilot.pause(0.05)


def rows(app):
    table = app._table
    return [[str(cell) for cell in table.get_row_at(i)] for i in range(table.row_count)]


def pane(app):
    return str(app.query_one("#chosen-project").render()) + "\n" + str(app.query_one("#detail-pane").render())


async def test_nothing_is_chosen_until_a_person_does(tmp_path, app):
    layout = project(tmp_path / "p")
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        ask(layout, count_run())
        for _ in range(3):
            await look(app, pilot)
        await pilot.press("a", "s", "d")
        assert app.said == ["Choose a question first, with the arrow keys or a click."] * 3
        await pilot.press("down", "a")
        await settle(app, pilot, 4)
        assert "Approved" in app.said[-1] and runs(layout) == 1


async def test_the_chosen_question_stays_chosen_when_rows_move(tmp_path, app):
    a, b = project(tmp_path / "a"), project(tmp_path / "b")
    ask(a, count_run(), created_at=100.0)
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        assert str(a.root) in pane(app)
        ask(b, count_run(), created_at=50.0)
        worktrees.freeze(project(tmp_path / "z"), {"reason": "test"})
        await look(app, pilot)
        assert [row[0].split(os.sep)[-1] for row in rows(app)] == ["z", "b", "a"]
        assert app._table.cursor_row == 2 and str(a.root) in pane(app)
        await pilot.press("a")
        await settle(app, pilot)
    assert (runs(a), runs(b)) == (1, 0)


@pytest.mark.parametrize("event", ["answered", "changed"])
@pytest.mark.parametrize("key", ["a", "d"])
async def test_a_lost_question_gives_its_place_to_nobody(tmp_path, app, event, key):
    a, b = project(tmp_path / "a"), project(tmp_path / "b")
    rid = ask(a, count_run(), created_at=100.0)
    other = ask(b, count_run(), created_at=200.0)
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        if event == "answered":
            oq.deny(app._chosen, "bob", "no")
        else:
            file = a.pending_dir / f"{rid}.json"
            file.write_text(json.dumps(json.loads(file.read_text()) | {"command": "echo 2"}))
        await look(app, pilot)
        await pilot.press(key)
        await pilot.pause(0.2)
        assert "answered somewhere else, or it changed" in pane(app)
        assert app.said == ["Choose a question first, with the arrow keys or a click."]
    assert state(b, other) == "pending" and (runs(a), runs(b)) == (0, 0)


async def test_a_key_pressed_before_the_refresh_is_refused_too(tmp_path, app):
    layout = project(tmp_path / "p")
    ask(layout, count_run())
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        oq.deny(app._chosen, "bob", "no")
        other = ask(layout, count_run("other.txt"))
        await pilot.press("a")
        await settle(app, pilot)
    assert "Already answered somewhere else" in app.said[0]
    assert state(layout, other) == "pending" and runs(layout) == runs(layout, "other.txt") == 0


async def test_a_key_right_after_a_new_choice_does_not_count(tmp_path, app, monkeypatch):
    monkeypatch.setattr(answering, "READ_TIME", 60.0)
    layout = project(tmp_path / "p")
    ask(layout, count_run())
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down", "a", "a")
        assert len(app.said) == 2 and "only just appeared" in app.said[0]
        monkeypatch.setattr(answering, "READ_TIME", 0.0)
        await pilot.press("a", "a")  # the second one has nothing to answer any more
        await settle(app, pilot, 4)
    assert sum("Choose a question first" in text for text in app.said) == 1
    assert runs(layout) == 1


async def test_a_click_chooses_the_row_under_it(tmp_path, app):
    for number in range(3):
        ask(project(tmp_path / f"p{number}"), "echo x", created_at=float(number + 1))
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.click(tui.QuestionTable, offset=(5, 3))  # a header line, then the rows
        assert app._chosen.project.root.name == "p2" and app._table.cursor_row == 2


async def test_frozen_row_names_the_command_and_offers_nothing(tmp_path, app):
    layout = project(tmp_path / "p")
    worktrees.freeze(layout, {"reason": "test"})
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        assert rows(app)[0][3] == "haltwire unfreeze"
        await pilot.press("down")
        assert "haltwire unfreeze --reviewer" in pane(app) and str(layout.root) in pane(app)
        await pilot.press("u", "a")
        assert len(app.said) == 1 and "Choose a question first" in app.said[0]
    assert worktrees.freeze_state(layout) == "frozen"


async def test_session_approval_is_remembered_for_that_agent_session(tmp_path, app):
    layout = project(tmp_path / "p")
    ask(layout, "echo x", agent={"kind": "claude-code", "agent_session_id": "s1"})
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down", "s")
        await settle(app, pilot)
    assert "approved for this agent session" in app.said[0], app.said
    assert "s1" in json.loads(layout.remembered.read_text(encoding="utf-8"))["sessions"]


async def test_control_characters_and_markup_do_not_reach_the_terminal(tmp_path, app):
    layout = project(tmp_path / "p")
    ask(layout, "echo x", command=NASTY + "[bold", described_as="[/]" + NASTY, reason_code=NASTY)
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        text = pane(app) + "".join(map("".join, rows(app)))
        assert all(c.isprintable() or c == "\n" for c in text) and "[bold" in text
        assert text.startswith(f"Project: {layout.root}\n")
        assert app._chosen is not None


async def test_what_cannot_be_shown_cannot_be_answered(tmp_path, app):
    layout = project(tmp_path / "p")
    rid = ask(layout, "echo x", risk={"factors": 5, "score": 1})
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down", "a")
        assert "can't be shown" in pane(app) and "Choose a question first" in app.said[0]
    assert state(layout, rid) == "pending"


@pytest.mark.parametrize("own, text", [
    ('{"text": "about this one"}', "about this one"), ("{", None), (None, None)])
async def test_the_ai_text_of_another_request_is_not_shown(tmp_path, app, own, text):
    layout = project(tmp_path / "p")
    folder = layout.state_dir / "explanations"
    folder.mkdir(exist_ok=True)
    if own:
        (folder / "mine.json").write_text(own)
    (folder / "other.json").write_text('{"text": "about another one"}')
    ask(layout, "echo x", explanation_id="mine")
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        assert "another one" not in pane(app) and (text is None or text in pane(app))


async def test_an_error_does_not_look_like_nothing_waiting(tmp_path, app, monkeypatch):
    ask(project(tmp_path / "p"), "echo x")
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        monkeypatch.setattr(oq, "projects", lambda: (_ for _ in ()).throw(OSError("gone")))
        await look(app, pilot)
        assert rows(app)[0][1] == "ERROR" and app._chosen is None
        monkeypatch.setattr(app._reader, "read", lambda: 1 / 0)
        app._look()
        await pilot.pause(0.3)
        assert "ZeroDivisionError" in rows(app)[0][3]


def test_projects_with_the_same_end_of_their_path_look_different(tmp_path):
    names = oq.short_names([tmp_path / "x/app/web", tmp_path / "y/app/web", tmp_path / "other"])
    assert len(set(names.values())) == 3
    assert names[tmp_path / "x/app/web"] == str(tmp_path / "x/app/web")
