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

from sandbox.cli import notify_cmds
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
    rids = [ask(layout, count_run(), created_at=float(9 - n)) for n, layout in enumerate(layouts)]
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


def test_frozen_after_questions_with_the_command_and_unreadable_named(tmp_path):
    fine, frozen, bad = (project(tmp_path / n) for n in ("a", "z", "bad"))
    ask(fine, "echo x")
    worktrees.freeze(frozen, {"reason": "test"})
    (bad.base / "workspace_id").write_text("0" * 32)
    lines = watch("s\n").output.splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("1 FROZEN:"))
    assert "haltwire unfreeze --reviewer" in lines[index] and lines[index + 1].strip() == str(frozen.root)
    assert lines.index(f"Project : {fine.root}") < index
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

    for command in ("haltwire watch --all", "haltwire watch --all --plain --once", "npx haltwire watch --all",
                    "haltwire open-question haltwire:question/abc"):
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
    limit = time.time() + 20
    while app._reading:  # the look at the start runs in a thread and would replace this newer one
        assert time.time() < limit, "the first look never ended"
        await pilot.pause(0.02)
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
        ask(b, count_run(), created_at=150.0)
        worktrees.freeze(project(tmp_path / "z"), {"reason": "test"})
        await look(app, pilot)
        assert [row[0].split(os.sep)[-1] for row in rows(app)] == ["OLDER (2)", "b", "a", "1 project"]
        assert app._table.cursor_row == 2 and str(a.root) in pane(app)
        await pilot.press("a")
        await settle(app, pilot)
    assert (runs(a), runs(b)) == (1, 0)


@pytest.mark.parametrize("event", ["answered", "changed"])
@pytest.mark.parametrize("key", ["a", "d"])
async def test_a_lost_question_gives_its_place_to_nobody(tmp_path, app, event, key):
    a, b = project(tmp_path / "a"), project(tmp_path / "b")
    rid = ask(a, count_run(), created_at=200.0)
    other = ask(b, count_run(), created_at=100.0)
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
        await pilot.click(tui.QuestionTable, offset=(5, 1))  # a header line, then the rows
        assert app._chosen is None and not app._table.show_cursor  # the name of a group
        await pilot.click(tui.QuestionTable, offset=(5, 4))
        assert app._chosen.project.root.name == "p0" and app._table.cursor_row == 3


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


async def test_a_session_yes_names_every_tool_it_covers_before_the_answer(tmp_path, app):
    layout = project(tmp_path / "p")
    ask(layout, "npm test", reason_code="WORKSPACE_RUNNER", session_keys=["npm test", "pytest"],
        agent={"kind": "claude-code", "agent_session_id": "s1"})
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        assert "Session approve (s): yes, covers npm test, pytest" in pane(app)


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


def test_group_frozen_after_questions(tmp_path):
    a, b, c = [project(tmp_path / name) for name in "abc"]
    rid = ask(a, "echo x")
    for layout in (a, b, c):
        worktrees.freeze(layout, {"reason": "test"})
    found = oq.Reader().read()
    table = tui.WatchAllApp("ann")._build(found)
    assert isinstance(table[0][1], answering.Heading) and table[1][1] == found.questions[0]
    assert len(table) == 4 and str(a.root) in table[2][1]
    assert "2" in str(table[3][2][0])
    assert all(str(p.root) in table[3][1] for p in (b, c))
    assert "haltwire unfreeze --reviewer" in table[3][1]
    output = watch("s\n").output
    assert output.index(rid) < output.index("FROZEN:")
    assert all(str(p.root) in output for p in (a, b, c))


# --- now, today, older ------------------------------------------------------------------------

@pytest.fixture
def noon(monkeypatch):
    """Midday, so that "today" is neither empty nor everything."""
    now = time.mktime((2026, 12, 27, 12, 0, 0, 0, 0, -1))
    monkeypatch.setattr(oq.time, "time", lambda: now)
    return now


def firsts(app):
    return [row[0].split(os.sep)[-1] for row in rows(app)]


async def test_groups_have_a_name_a_count_and_a_colour(tmp_path, app, noon):
    for name, age in (("old", 90 * 86400), ("morning", 7200), ("live", 5), ("morning2", 3600)):
        ask(project(tmp_path / name), "echo x", created_at=noon - age)
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        assert firsts(app) == ["WAITING NOW (1)", "live", "TODAY (2)", "morning2", "morning", "OLDER (1)", "old"]
        assert rows(app)[-1][2] == "90d"
        colours = [str(app._table.get_row_at(i)[0].style) for i in (1, 3, 6)]
        assert len(set(colours)) == 3
        await look(app, pilot)  # only the ages are written again
        assert str(app._table.get_row_at(6)[2].style) == colours[2]
        strip = str(app.query_one("#stats-strip").render())
        assert "1 now" in strip and "2 today" in strip and "1 older" in strip


async def test_the_keys_step_over_the_names_of_groups(tmp_path, app, noon):
    for name, age in (("old", 90 * 86400), ("morning", 7200), ("live", 5)):
        ask(project(tmp_path / name), "echo x", created_at=noon - age)
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        seen = []
        for key in ("down", "down", "down", "down", "up", "up", "up", "ctrl+end", "ctrl+home"):
            await pilot.press(key)
            seen.append(app._chosen.project.root.name)
        assert seen == ["live", "morning", "old", "old", "morning", "live", "live", "old", "live"]


async def test_many_older_questions_are_folded(tmp_path, app, noon):
    layout = project(tmp_path / "p")
    for number in range(11):
        ask(layout, f"echo {number}", created_at=noon - 90 * 86400 - number)
    ask(layout, count_run(), created_at=noon - 5)
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        assert firsts(app) == ["WAITING NOW (1)", "p", "OLDER (11)"]
        assert "o opens" in rows(app)[2][3]
        await pilot.press("down", "down")
        assert app._chosen.record["command"] == count_run()  # a closed group has nothing to choose
        await pilot.press("o")
        assert len(rows(app)) == 14 and app._chosen.record["command"] == count_run()
        await pilot.press("down")
        assert app._chosen.record["command"] == "echo 0"
        await look(app, pilot)
        assert len(rows(app)) == 14
        await pilot.press("o", "a")
        assert len(rows(app)) == 3 and app._chosen is None
        assert app.said == ["Choose a question first, with the arrow keys or a click."]
        assert "answered somewhere else" not in pane(app)


async def test_the_question_on_screen_is_never_folded_away(tmp_path, app, noon, monkeypatch):
    layout = project(tmp_path / "p")
    for number in range(11):
        ask(layout, f"echo {number}", created_at=noon - 90 * 86400 - number)
    ask(layout, count_run(), created_at=noon - 5)
    async with app.run_test(size=(140, 40)) as pilot:
        await look(app, pilot)
        await pilot.press("down")
        monkeypatch.setattr(oq.time, "time", lambda: noon + 86400)
        await look(app, pilot)
        assert firsts(app)[0] == "OLDER (12)" and app._chosen.record["command"] == count_run()
        await pilot.press("d")
        await settle(app, pilot)
    assert "Denied" in app.said[0]


def test_text_mode_names_the_groups_too(tmp_path):
    now = time.time()
    ask(project(tmp_path / "old"), "echo x", created_at=now - 90 * 86400)
    ask(project(tmp_path / "live"), "echo x", created_at=now)
    lines = watch("s\ns\n").output.splitlines()
    assert "2 project(s), 2 open question(s) (1 now, 0 today, 1 older), 0 frozen" in lines
    order = [line for line in lines if line.startswith(("WAITING NOW", "TODAY", "OLDER", "Project"))]
    assert order == ["WAITING NOW (1)", f"Project : {tmp_path / 'live'}", "OLDER (1)", f"Project : {tmp_path / 'old'}"]


def test_text_mode_repeats_the_notices_only_when_they_change(tmp_path, monkeypatch):
    layout = project(tmp_path / "p")
    worktrees.freeze(project(tmp_path / "z"), {"reason": "test"})
    rounds = iter([lambda: ask(layout, "echo x"), lambda: None])

    def pause(seconds):
        next(rounds, lambda: (_ for _ in ()).throw(KeyboardInterrupt()))()

    monkeypatch.setattr(plain.time, "sleep", pause)
    output = CliRunner().invoke(cli, ["watch", "--all", "--plain"], input="s\n").output
    assert output.count("open question(s)") == 2 and output.count("1 FROZEN:") == 1


async def test_idle_look_does_not_redraw_old_rows(tmp_path, app, monkeypatch):
    ask(project(tmp_path / "old"), "echo x", created_at=1)
    async with app.run_test(size=(120, 35)) as pilot:
        await look(app, pilot)
        writes = []
        monkeypatch.setattr(app._table, "update_cell", lambda *args: writes.append(args))
        await look(app, pilot)
        assert not writes
        monkeypatch.setattr(tui, "when", lambda q: "999d")
        await look(app, pilot)
        assert len(writes) == 1 and writes[0][1] == "Age"


@pytest.mark.parametrize("kind,label", [
    ("claude-code", "Claude"), ("codex", "Codex"), ("gemini-cli", "Gemini"),
    ("FROZEN", "?"), ("Claude\nERROR", "?"), ("Codex\u202e", "?"), ("OLDER (3)", "?"),
])
def test_agent_plain(tmp_path, kind, label):
    ask(project(tmp_path / "p"), "echo hi", identity={"agent_type": kind, "session_id": "one"})
    assert f"Agent   : {label}" in watch("s\n").output.splitlines()


async def test_a_question_for_two_people_says_so_in_the_list(tmp_path, app):
    ask(project(tmp_path / "p"), "npm publish", requires_dual=True)
    async with app.run_test(size=(120, 35)) as pilot:
        await look(app, pilot)
        assert rows(app)[1][3] == "2 reviewers: npm publish"


async def test_agent_column_and_selection(tmp_path, app):
    layout = project(tmp_path / "p")
    ask(layout, "echo first", identity={"agent_type": "claude-code", "session_id": "shared-one"})
    async with app.run_test(size=(120, 35)) as pilot:
        await look(app, pilot)
        table = app._table
        col = table.get_column_index("Agent")
        assert rows(app)[1][col] == "Claude"
        assert table.virtual_size.width <= table.size.width
        app.choose(1)
        ask(layout, "echo second", identity={"agent_type": "claude-code", "session_id": "shared-two"})
        await look(app, pilot)
        labels = [row[col] for row in rows(app)[1:]]
        assert len(set(labels)) == 2 and all(s.startswith("Claude ") for s in labels)
        assert app._chosen.record["command"] == "echo first"
        assert labels[-1] in pane(app)
        await pilot.resize_terminal(100, 35)
        assert table.get_column_index("Command") == 3
        assert labels[-1] in watch("s\ns\n").output


def test_subagent_label(tmp_path):
    ask(project(tmp_path / "p"), "echo x",
        identity={"agent_type": "Explore", "subagent_id": "abc123456789"})
    line = next(s for s in watch("s\n").output.splitlines() if s.startswith("Agent   :"))
    assert "Explore" in line and "abc12" in line and "789" not in line


# --- opened by a click on a pop-up ----------------------------------------------------------

def wanting(monkeypatch, request_id):
    monkeypatch.setattr(tui, "LOOK", 3600.0)
    monkeypatch.setattr(oq, "LIST_EVERY", 0.0)
    monkeypatch.setattr(answering, "READ_TIME", 60.0)  # whatever is typed now comes too early
    return tui.WatchAllApp("ann", request_id)


async def test_a_click_shows_its_question_and_answers_nothing(tmp_path, monkeypatch):
    app = wanting(monkeypatch, "b" * 16)
    for n in range(12):
        ask(project(tmp_path / f"p{n}"), "echo old", created_at=1)
    layout = project(tmp_path / "it")
    ask(layout, count_run(), request_id="b" * 16, created_at=2)
    async with app.run_test(size=(120, 35)) as pilot:
        await look(app, pilot)
        assert app._chosen.request_id == "b" * 16, "also among the older ones, which start closed"
        assert rows(app)[app._table.cursor_row][1] == "b" * 8 and app._table.show_cursor
        await pilot.press("a")  # typed for another window, just as this one came up
        await pilot.pause()
        assert runs(layout) == 0 and state(layout, "b" * 16) == "pending"
        app.choose(2)
        await look(app, pilot)
        assert app._chosen.request_id != "b" * 16, "only once, then the person moves about"


async def test_a_click_on_an_answered_question_chooses_nothing(tmp_path, monkeypatch):
    app = wanting(monkeypatch, "b" * 16)
    ask(project(tmp_path / "p"), "echo other")
    said = []
    monkeypatch.setattr(app, "_say", lambda text, good: said.append(text))
    async with app.run_test(size=(120, 35)) as pilot:
        await look(app, pilot)
        assert app._chosen is None and "no longer open" in said[0]


async def test_the_same_id_in_two_projects_chooses_nothing(tmp_path, monkeypatch):
    """A project could copy an id, so that a click shows its question in place of the real one."""
    app = wanting(monkeypatch, "b" * 16)
    for name in "pq":
        ask(project(tmp_path / name), "echo x", request_id="b" * 16)
    said = []
    monkeypatch.setattr(app, "_say", lambda text, good: said.append(text))
    async with app.run_test(size=(120, 35)) as pilot:
        await look(app, pilot)
        assert app._chosen is None and "Several projects" in said[0]


@pytest.mark.parametrize(("link", "wanted"), [
    ("haltwire:question/abc123", "abc123"), ("haltwire:approve/abc123", None), ("abc123", None)])
def test_the_command_behind_the_link(monkeypatch, link, wanted):
    seen = []
    monkeypatch.setattr(notify_cmds, "_at_a_terminal", lambda: True)
    monkeypatch.setattr(plain, "run", lambda *args: seen.append(args))
    result = CliRunner().invoke(cli, ["open-question", link])
    assert seen == ([(".", None, False, False, wanted)] if wanted else [])
    assert result.exit_code == (0 if wanted else 2)
    assert "open-question" not in CliRunner().invoke(cli, ["--help"]).output


def test_the_link_command_takes_no_answer_from_a_pipe(tmp_path):
    layout = project(tmp_path / "p")
    rid = ask(layout, count_run())
    result = CliRunner().invoke(cli, ["open-question", f"haltwire:question/{rid}"], input="a\na\n")
    assert result.exit_code == 2 and "terminal" in result.output
    assert runs(layout) == 0 and state(layout, rid) == "pending"


def test_the_link_command_takes_no_option(monkeypatch):
    monkeypatch.setattr(plain, "run", lambda *args: pytest.fail("started"))
    for more in ("--reviewer", "--once", "x"):
        assert CliRunner().invoke(cli, ["open-question", "haltwire:question/abc", more]).exit_code == 2


def test_subagent_sessions_fit_and_differ(tmp_path):
    layout = project(tmp_path / "p")
    for session in ("same-start-one", "same-start-two"):
        ask(layout, "echo x", identity={"agent_type": "Explore", "subagent_id": "abc1234",
                                        "session_id": session})
    labels = list(oq.agent_labels(oq.Reader().read().questions).values())
    assert len(set(labels)) == 2 and all(len(label) <= 18 for label in labels)


async def test_folded_session_change_updates_visible_agent(tmp_path, app):
    layout = project(tmp_path / "p")
    ask(layout, "echo visible", identity={"agent_type": "codex", "session_id": "visible"})
    for i in range(11):
        ask(layout, "echo old", created_at=i + 1)
    async with app.run_test(size=(120, 35)) as pilot:
        await look(app, pilot)
        col = app._table.get_column_index("Agent")
        assert rows(app)[1][col] == "Codex"
        path = next(q.path for q in app._found.questions if q.record["command"] == "echo old")
        record = json.loads(path.read_bytes())
        record["identity"] = {"agent_type": "codex", "session_id": "older"}
        path.write_text(json.dumps(record))
        await look(app, pilot)
        assert rows(app)[1][col] == "Codex visibl"
