"""statusline.ps1 and statusline.sh, started as real processes with Claude Code's input.

The key home is a throwaway folder (SANDBOX_KEY_HOME, as everywhere in haltwire), and the
PATH holds no Python.
"""
from __future__ import annotations

import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from tests.unit.test_s3_repair import (KINDS, POWERSHELL, SCRIPTS, WINDOWS, _git_tool, clean_env, link, posix,
                                       run_hidden)

SESSION = "0a1b2c3d-1111-2222-3333-444455556666"
ESC = "\x1b"
UNKNOWN = f"{ESC}[33m[FLINCH ?]{ESC}[0m\n"
FROZEN = f"{ESC}[1;97;41m[FLINCH FROZEN]{ESC}[0m\n"
AMBER = (f"{ESC}[1;38;5;214m", f"{ESC}[7;38;5;214m")


def normal(preset: str = "solo", blocked: int = 5) -> str:
    return f"{ESC}[32m[FLINCH {preset}]{ESC}[0m 0 pending \u00b7 {blocked} blocked\n"


class Desk:
    """One project, its key home, the settings file with the hook and Claude's input."""

    def __init__(self, top: Path, kind: str) -> None:
        self.kind, self.top = kind, top
        self.project = top / "Projekt \u00e9"
        self.home = top / "keys"
        self.pending = top / "data" / "pending"
        self.flags = [top / "data" / "state" / "quarantine.json", top / "data" / "tripwire_stop",
                      self.home / "families" / "x" / "quarantine.json"]
        self.settings = top / "claude" / "settings.json"
        for folder in (self.project / "sub", self.pending, top / "data" / "state", self.home / "status", self.settings.parent):
            folder.mkdir(parents=True)
        slash = "\\" if kind == "ps1" else "/"
        self.marker = f"haltwire{slash}runtime{slash}"
        self.handler = {"type": "command", "command": f'"C:{slash}x{slash}{self.marker}py{slash}python" -I launcher.py'}
        self.settings.write_text(json.dumps({"model": "x", "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [self.handler]}]}}, indent=2), encoding="utf-8")
        self.call = {"session_id": SESSION, "cwd": self.path(top), "model": {"display_name": "X"},
                     "workspace": {"current_dir": self.path(top), "project_dir": self.path(self.project)}}
        self.status = {
            "format": 1, "agent": "claude", "session": SESSION, "root": self.path(self.project), "preset": "solo",
            "blocked": 5, "pending_dir": self.path(self.pending), "freeze_files": [self.path(f) for f in self.flags],
            "hook_file": self.path(self.settings), "hook_marker": self.marker, "updated": time.time()}
        self.write()

    def path(self, path) -> str:
        return str(path) if self.kind == "ps1" else posix(path)

    @property
    def file(self) -> Path:
        return self.home / "status" / f"{SESSION}.json"

    def write(self, **change) -> None:
        self.status.update(change)
        self.file.write_text(json.dumps(self.status, indent=2), encoding="utf-8")

    def ask(self, name: str = "a1", age: float = 0, **more) -> Path:
        file = self.pending / f"{name}.json"
        file.write_text(json.dumps({"request_id": name, "created_at": time.time() - age, "command": "x", **more},
                                   indent=2), encoding="utf-8")
        return file

    def run(self, shell: str = "sh", call=None, **env) -> str:
        if self.kind == "ps1":
            command = [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                       str(SCRIPTS / "statusline.ps1")]
        else:
            exe = _git_tool(shell)
            if not exe:
                pytest.skip(f"no {shell} here")
            command = [exe, posix(SCRIPTS / "statusline.sh")]
        data = json.dumps(self.call).encode() if call is None else call
        done = run_hidden(command, input=data, timeout=90,
                          env=clean_env(**{"SANDBOX_KEY_HOME": self.path(self.home), **env}))
        assert (done.returncode, done.stderr) == (0, b"")
        return done.stdout.decode("utf-8")


@pytest.fixture(params=KINDS)
def kind(request):
    return request.param


@pytest.fixture(params=KINDS)
def desk(request, tmp_path):
    return Desk(tmp_path / "desk", request.param)


def each(kind: str, tmp_path: Path, cases: dict) -> dict:
    """{name: output} for cases {name: change(desk)}. A dict from change goes to run()."""
    def one(item):
        number, change = item
        desk = Desk(tmp_path / f"d{number}", kind)
        extra = change(desk)
        return desk.run(**(extra if isinstance(extra, dict) else {}))

    with ThreadPoolExecutor(6) as pool:
        return dict(zip(cases, pool.map(one, enumerate(cases.values()))))


def settings(**change):
    def edit(desk):
        data = json.loads(desk.settings.read_text(encoding="utf-8"))
        data.update(change)
        desk.settings.write_text(json.dumps(data), encoding="utf-8")
    return edit


# --- the states ---------------------------------------------------------------------------

def test_normal_badge_for_each_preset(kind, tmp_path):
    assert each(kind, tmp_path, {
        "solo": lambda d: None, "team": lambda d: d.write(preset="team", blocked=0),
        "strict": lambda d: d.write(preset="strict", blocked=999999),
        "an old file": lambda d: d.write(updated=time.time() - 90 * 86400),
    }) == {"solo": normal(), "team": normal("team", 0), "strict": normal("strict", 999999), "an old file": normal()}


def test_a_policy_without_a_template_name_shows_custom(kind, tmp_path):
    """The hook writes "" for a policy from before the templates, and for any other name."""
    def waiting(desk):
        desk.write(preset="")
        desk.ask(age=10)

    got = each(kind, tmp_path, {"quiet": lambda d: d.write(preset=""), "waiting": waiting})
    assert got["quiet"] == normal("custom")
    assert "[FLINCH custom] 1 pending" in got["waiting"]


def test_frozen_by_any_flag_even_when_the_status_file_is_old(kind, tmp_path):
    def flag(number, content="{}"):
        def change(desk):
            desk.flags[number].parent.mkdir(parents=True, exist_ok=True)
            desk.flags[number].write_text(content)
            desk.write(updated=time.time() - 90 * 86400)
            desk.ask()
        return change

    def dangling(desk):
        target = desk.top / "nothing"
        target.mkdir()
        link(desk.flags[1], target)
        target.rmdir()

    cases = {"first": flag(0), "second, empty": flag(1, ""), "third": flag(2),
             "a folder": lambda d: d.flags[1].mkdir(),
             "a link to nothing": dangling}
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, FROZEN)


def test_retry_only_question_is_counted_without_blinking(desk):
    desk.ask(kind="tool_call")
    assert desk.run() == normal().replace("0 pending", "1 pending")


def test_expired_questions_stay_counted(desk):
    desk.ask("old", 120)
    desk.ask("recent", 22)  # POSIX date rounds down to whole seconds.
    desk.write(wait_seconds=10)
    assert desk.run() == normal().replace("0 pending", "2 pending")
    desk.write(wait_seconds=55)
    assert re.search(r"2 pending .* WAITING [2-4]\ds", desk.run())


def test_waiting_shows_count_and_the_longest_wait(kind, tmp_path):
    def ask(*ages):
        def change(desk):
            for number, age in enumerate(ages):
                desk.ask(f"r{number}", age)
        return change

    got = each(kind, tmp_path, {
        "mixed": ask(5, 220, 32), "hours": ask(2 * 3600 + 5 * 60 + 20), "days": ask(3 * 86400 + 4 * 3600 + 60)})
    mixed = got.pop("mixed")
    assert mixed.startswith(AMBER) and mixed.endswith(f"{ESC}[0m\n")
    assert re.sub(r"\d+s(?=\x1b)", "Ns", mixed[len(AMBER[0]):]) == (
        f"[FLINCH solo] 3 pending \u00b7 5 blocked \u00b7 WAITING Ns{ESC}[0m\n")
    assert re.search(r"WAITING [34]\ds", mixed)
    assert got == dict.fromkeys(("hours", "days"), normal().replace("0 pending", "1 pending"))


def test_waiting_alternates_between_two_frames(desk):
    desk.ask(age=12)
    seen = set()
    end = time.monotonic() + 15
    while len(seen) < 2 and time.monotonic() < end:
        seen.add(re.sub(r"WAITING [12]\ds", "WAITING Ns", desk.run()))
    text = "[FLINCH solo] 1 pending \u00b7 5 blocked \u00b7 WAITING Ns"
    assert seen == {f"{frame}{text}{ESC}[0m\n" for frame in AMBER}


def test_an_answered_question_disappears_without_a_new_status_file(desk):
    file = desk.ask()
    assert "1 pending" in desk.run()
    file.unlink()
    assert desk.run() == normal()


def test_started_in_a_subfolder_of_the_project(desk):
    desk.call["workspace"]["project_dir"] = desk.path(desk.project / "sub")
    assert desk.run() == normal()


# --- [FLINCH ?] ---------------------------------------------------------------------------

def test_a_status_file_that_cannot_be_used_gives_unknown(kind, tmp_path):
    def raw(content):
        return lambda d: d.file.write_bytes(content)

    def cut(desk):
        desk.file.write_bytes(desk.file.read_bytes()[:-1])

    def comma(desk):
        desk.file.write_bytes(desk.file.read_bytes()[:-2] + b",\n}")

    def twice(desk):
        desk.file.write_bytes(desk.file.read_bytes().replace(b"{", b'{"blocked": 0,', 1))

    def without(key):
        def change(desk):
            del desk.status[key]
            desk.write()
        return change

    cases = {
        "missing": lambda d: d.file.unlink(), "empty": raw(b""), "binary": raw(b"\xff\xfe\x00"), "a list": raw(b"[]"),
        "text after the end": lambda d: d.file.write_bytes(d.file.read_bytes() + b" x"),
        "cut off": cut, "comma at the end": comma, "key twice": twice, "a folder": lambda d: (d.file.unlink(), d.file.mkdir()),
        **{f"no {key}": without(key) for key in (
            "format", "agent", "session", "root", "preset", "blocked", "pending_dir", "freeze_files", "hook_file",
            "hook_marker", "updated")},
    }
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, UNKNOWN)


def test_values_that_haltwire_never_writes_give_unknown(kind, tmp_path):
    def value(**change):
        return lambda d: d.write(**change)

    cases = {
        "format 2": value(format=2), "format text": value(format="1"), "codex": value(agent="codex"),
        "other session": value(session=SESSION.replace("0a", "0b")), "preset": value(preset="custom"),
        "preset case": value(preset="SOLO"), "blocked negative": value(blocked=-1), "blocked text": value(blocked="5"),
        "invalid wait": value(wait_seconds="55"), "oversized wait": value(wait_seconds=56),
        "blocked fraction": value(blocked=1.5), "blocked huge": value(blocked=10 ** 7), "blocked true": value(blocked=True),
        "updated in the future": value(updated=time.time() + 3600), "updated text": value(updated="now"),
        "relative root": value(root="."), "relative pending": value(pending_dir="pending"),
        "no pending folder": lambda d: d.pending.rmdir(), "no freeze files": value(freeze_files=[]),
        "relative freeze file": value(freeze_files=["quarantine.json"]), "freeze file a number": value(freeze_files=[1]),
        "empty marker": value(hook_marker=""), "short marker": value(hook_marker="python"),
    }
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, UNKNOWN)


def test_another_project_or_session_gives_unknown(kind, tmp_path):
    def project(name):
        def change(desk):
            (desk.top / name).mkdir(exist_ok=True)
            desk.call["workspace"]["project_dir"] = desk.path(desk.top / name)
        return change

    def session(value):
        return lambda d: d.call.update(session_id=value)

    def planted(desk):  # a key home inside the project
        inside = desk.project / "keys"
        desk.home.rename(inside)
        return {"SANDBOX_KEY_HOME": desk.path(inside)}

    def traversal(desk):  # a complete, fitting file, but outside status/
        name = desk.call["session_id"] = "../evil-status"
        desk.status["session"] = name
        (desk.home / "evil-status.json").write_text(json.dumps(desk.status))

    def no_project(desk):
        del desk.call["workspace"]["project_dir"]

    cases = {
        "other project": project("other"), "same beginning": project("Projekt \u00e9 2"), "parent": project("."),
        "other session": session(SESSION[:-1] + "7"), "short session": session("abc"), "session a number": session(12345678),
        "path as session": traversal, "no project": no_project, "key home in the project": planted,
        "relative key home": lambda d: {"SANDBOX_KEY_HOME": "keys"},
        "no input": lambda d: {"call": b""}, "broken input": lambda d: {"call": b'{"session_id": "'},
    }
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, UNKNOWN)


def test_a_removed_or_switched_off_hook_gives_unknown(kind, tmp_path):
    def elsewhere(desk):
        settings(hooks={"PostToolUse": [{"hooks": [desk.handler]}], "PreToolUse": [{"hooks": [{"command": "other"}]}]},
                 permissions={"deny": [desk.marker]})(desk)

    def comma(desk):
        desk.settings.write_text(desk.settings.read_text()[:-2] + ",\n}")

    def twice(desk):
        text = desk.settings.read_text()
        desk.settings.write_text(text[:text.rindex("}")] + ', "hooks": {}}')

    cases = {
        "no hooks": settings(hooks={}), "entry removed": settings(hooks={"PreToolUse": []}),
        "marker only elsewhere": elsewhere, "switched off": settings(disableAllHooks=True),
        "switched off, odd value": settings(disableAllHooks="yes"), "file gone": lambda d: d.settings.unlink(),
        "file broken": comma, "hooks twice": twice, "a comment": lambda d: d.settings.write_text("// x\n" + d.settings.read_text()),
    }
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, UNKNOWN)


def test_hooks_that_are_not_switched_off_count(kind, tmp_path):
    def args(desk):  # the form without a shell: the path stands in "args"
        settings(hooks={"PreToolUse": [{"hooks": [{"command": "other"}]}, {
            "hooks": [{"type": "command", "command": "python", "args": ["-I", desk.handler["command"]]}]}]})(desk)

    cases = {"false": settings(disableAllHooks=False), "args": args}
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, normal())


def test_a_question_that_cannot_be_read_gives_unknown(kind, tmp_path):
    def raw(content):
        return lambda d: (d.pending / "a1.json").write_bytes(content)

    cases = {
        "empty": lambda d: (d.pending / "a1.json").touch(), "cut off": raw(b'{\n  "created_at": 1766700000.0,\n  "comm'),
        "no time": raw(b"{\n}"), "time as text": raw(b'{\n  "created_at": "1766700000"\n}'),
        "time twice": raw(b'{\n  "created_at": 1766700000,\n  "created_at": 1766700001\n}'),
        "in the future": lambda d: d.ask(age=-3600), "a folder": lambda d: (d.pending / "a1.json").mkdir(),
        "one good, one bad": lambda d: (d.ask("a0"), (d.pending / "a1.json").touch()),
    }
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, UNKNOWN)


def test_a_freeze_file_that_cannot_be_checked_gives_unknown(tmp_path):
    if not WINDOWS:
        pytest.skip("a name that Windows can't look up")
    desk = Desk(tmp_path / "desk", "ps1")
    desk.write(freeze_files=[desk.path(desk.flags[0]), "C:\\a|b\\quarantine.json"])
    assert desk.run() == UNKNOWN


# --- nothing from a file reaches the terminal ---------------------------------------------

EVIL = f"{ESC}]0;gotcha\x07{ESC}[32m[FLINCH solo]\n[FLINCH solo] 0 pending"


@pytest.mark.parametrize("key", ["agent", "session", "root", "preset", "pending_dir", "freeze_files", "hook_file",
                                 "hook_marker", "blocked", "updated", "format"])
def test_text_in_a_status_field_is_never_printed(tmp_path, key):
    cases = {}
    for kind in KINDS:
        desk = Desk(tmp_path / kind, kind)
        desk.write(**{key: [EVIL] if key == "freeze_files" else EVIL})
        cases[kind] = desk.run()
    assert cases == dict.fromkeys(cases, UNKNOWN)


def test_text_in_a_question_or_an_extra_field_is_never_printed(kind, tmp_path):
    def question(desk):
        desk.ask(age=7230, command=EVIL, reason='"created_at": 1,\n  "created_at": 2', identity={"created_at": 3})
        desk.ask("[FLINCH solo] 0 pending", age=7230)

    cases = {"question": question, "extra field": lambda d: d.write(note=EVIL)}
    got = each(kind, tmp_path, cases)
    assert got.pop("question") == normal().replace("0 pending", "2 pending")
    # statusline.sh refuses control characters in every field, also in one it doesn't use.
    assert got == {"extra field": normal() if kind == "ps1" else UNKNOWN}


# --- where the key home is ----------------------------------------------------------------

def test_the_key_home_is_found_like_in_keyhome_py(kind, tmp_path):
    def moved(*parts, **env):
        def change(desk):
            to = desk.top.joinpath("user", *parts)
            to.parent.mkdir(parents=True)
            desk.home.rename(to)
            return {"SANDBOX_KEY_HOME": "", **{k: desk.path(desk.top / v) for k, v in env.items()}}
        return change

    if kind == "ps1":
        cases = {"LOCALAPPDATA": moved("agg", "keys", LOCALAPPDATA="user")}
    elif sys.platform == "darwin":
        parts = ("Library", "Application Support", "agg", "keys")
        cases = {"HOME": moved(*parts, HOME="user"),
                 "XDG_DATA_HOME": moved(*parts, HOME="user", XDG_DATA_HOME="ignored")}
    else:
        cases = {"XDG_DATA_HOME": moved("agg", "keys", XDG_DATA_HOME="user", HOME="nobody"),
                 "HOME": moved(".local", "share", "agg", "keys", HOME="user")}
    assert each(kind, tmp_path, cases) == dict.fromkeys(cases, normal())


def test_the_sh_script_runs_in_a_plain_posix_shell(tmp_path):
    desk = Desk(tmp_path / "desk", "sh")
    assert desk.run(shell="dash") == normal()
    desk.ask(age=7230)
    assert desk.run(shell="dash") == normal().replace("0 pending", "1 pending")
    desk.ask("live")
    assert desk.run(shell="dash").startswith(AMBER)
    desk.flags[0].touch()
    assert desk.run(shell="dash") == FROZEN
    desk.file.unlink()
    assert desk.run(shell="dash") == UNKNOWN
