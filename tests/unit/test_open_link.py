"""A click on a pop-up opens `haltwire watch --all` at that question, and never answers it."""
from __future__ import annotations

import sys
import uuid

import pytest

from sandbox.connector import notify, open_link
from sandbox.connector.layout import FolderLayout

ID = uuid.uuid4().hex
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="links are registered on Windows only")


@pytest.fixture
def scheme(monkeypatch):
    """Not the key that real links use."""
    monkeypatch.setattr(open_link, "_KEY", rf"Software\Classes\haltwire-test-{uuid.uuid4().hex}")
    monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
    monkeypatch.delenv("PYTHONPATH", raising=False)
    yield
    open_link.unregister()


def test_a_link_carries_the_request_id_and_nothing_else():
    assert open_link.request_of(open_link.link(ID)) == ID
    assert open_link.request_of(f"haltwire://question/{ID}/") == ID  # browsers write it like this


@pytest.mark.parametrize("text", [
    "", "haltwire:", f"haltwire:approve/{ID}", f"haltwire:question/{ID}?approve=1", f"haltwire:question/{ID}#a",
    f"haltwire:question/{ID}/a", f"haltwire:question/{ID} --reviewer x", f"haltwire:question/../{ID}",
    f"haltwire:question/{ID}\n", "haltwire:question/%2e%2e", f"http://question/{ID}", "--help",
    'haltwire:question/a" --reviewer "x', "haltwire:question/..\\..\\x"])
def test_anything_else_is_no_link(text):
    assert open_link.request_of(text) == ""


@pytest.mark.parametrize("bad", [None, "", "../x", 'a"b', "a b", 5])
def test_no_link_for_a_strange_id(bad):
    assert open_link.link(bad) == ""


@windows_only
def test_register_and_take_away(scheme):
    assert not open_link.ready()
    assert open_link.register() and open_link.register() and open_link.ready()
    assert open_link._registered() == f'"{sys.executable}" -I -m sandbox.cli.main open-question "%1"'
    open_link.unregister()
    assert not open_link.ready()


@windows_only
def test_no_link_to_a_haltwire_that_is_gone(scheme, monkeypatch):
    monkeypatch.setattr(sys, "executable", r"C:\gone\python.exe")
    assert open_link.register() and not open_link.ready()


@windows_only
def test_not_registered_where_a_click_could_not_start_it(scheme, monkeypatch):
    from pathlib import Path

    import sandbox

    monkeypatch.setenv("PYTHONPATH", str(Path(sandbox.__file__).parents[1]))
    assert not open_link.register()
    monkeypatch.delenv("PYTHONPATH")
    monkeypatch.setenv("HALTWIRE_NOTIFY", "off")
    assert not open_link.register() and not open_link.ready()


@pytest.mark.parametrize(("where", "ready", "linked"), [
    ("watch", True, True), ("watch", False, False), ("agent", True, False)])
def test_which_pop_ups_can_be_clicked(tmp_path, monkeypatch, where, ready, linked):
    layout = FolderLayout(tmp_path / "project")
    layout.ensure_dirs()
    sent = []
    monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
    monkeypatch.setattr(open_link, "ready", lambda: ready)
    monkeypatch.setattr(notify, "_commands", lambda *args: sent.append(args) or [])
    notify.notify_wait(layout, {"request_id": ID, "command": "npm install"}, where)
    (title, body, _, _, link), = sent
    assert link == (f"haltwire:question/{ID}" if linked else "")
    assert ("Click to read it" in body) == linked


def test_the_two_kinds_of_question_do_not_replace_each_other(tmp_path, monkeypatch):
    layout = FolderLayout(tmp_path / "project")
    layout.ensure_dirs()
    tags = []
    monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
    monkeypatch.setattr(notify, "_commands", lambda title, body, sound, tag, link: tags.append(tag) or [])
    for where, session in (("watch", ""), ("watch", ""), ("agent", "one"), ("agent", "one"), ("agent", "two")):
        notify.notify_wait(layout, {"command": "x", "asked_in": session}, where)
    assert tags[0] == tags[1] and tags[2] == tags[3] and len(set(tags)) == 3


@windows_only
def test_the_link_is_data_for_the_notifier():
    (argv, env), = notify._commands("t", "b", False, "tag", "haltwire:question/x")
    assert env["HALTWIRE_LINK"] == "haltwire:question/x" and "question/x" not in " ".join(argv)
    assert "'launch', $env:HALTWIRE_LINK" in argv[-1]
