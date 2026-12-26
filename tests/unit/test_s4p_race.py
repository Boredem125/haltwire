"""Another process works in the worktree at the moment it switches to the main policy."""
import json
import os
import subprocess
import sys
import threading

import pytest

from sandbox.connector import keyhome, tripwire, workspace
from sandbox.connector.policy_versions import enforced_policy
from tests.unit.s4p_fixture import (  # noqa: F401
    adopt, key_home, machine, pair, start, worktree_adopt, worktrees,
)


def test_freeze_through_a_layout_from_before(pair):
    main, tree = pair
    old = workspace.resolve_session(tree)
    adopt(tree)
    worktrees.freeze(old, {"reason": "late"})
    assert not (tree / ".sandbox").exists()
    assert all(tripwire.is_quarantined(workspace.resolve_session(p)) for p in (main, tree))


def test_freeze_does_not_bring_the_old_folder_back(pair, monkeypatch):
    """The switch happens after the freeze looked up its folder and before it writes there."""
    main, tree = pair
    old = workspace.resolve_session(tree)
    family, calls = worktrees.family, []

    def switch_after_lookup(layout):
        group = family(layout)
        if not calls:
            calls.append(1)
            monkeypatch.setattr(worktrees, "family", family)
            adopt(tree)
        return group

    monkeypatch.setattr(worktrees, "family", switch_after_lookup)
    worktrees.freeze(old, {"reason": "late"})
    assert calls and not (tree / ".sandbox").exists()
    assert all(tripwire.is_quarantined(workspace.resolve_session(p)) for p in (main, tree))


@pytest.mark.parametrize("moment", ["before", "during", "after"])
def test_freeze_while_it_switches(pair, monkeypatch, moment):
    """The other process has found its folder, then .sandbox is gone or still there."""
    main, tree = pair
    old = workspace.resolve_session(tree)
    rename, write = worktree_adopt._rename, worktrees.write_json
    reached, go = threading.Event(), threading.Event()

    def slow_write(path, data):
        if threading.current_thread() is other and not reached.is_set():
            reached.set()
            go.wait(20)
        return write(path, data)

    def freeze():
        worktrees.freeze(old, {"reason": "late"})

    other = threading.Thread(target=freeze)

    def switched(source, target):
        if source.name != ".sandbox":
            return rename(source, target)
        if moment == "before":
            worktrees.write_json(source / "state/quarantine.json", {"reason": "late"})
        elif moment == "during":
            other.start()
            assert reached.wait(20)
        rename(source, target)
        if moment == "after":
            other.start()
        go.set()

    monkeypatch.setattr(worktrees, "write_json", slow_write)
    monkeypatch.setattr(worktree_adopt, "_rename", switched)
    adopt(tree)
    if moment != "before":
        other.join(40)
        assert not other.is_alive()
    assert not (tree / ".sandbox").exists()
    assert all(tripwire.is_quarantined(workspace.resolve_session(p)) for p in (main, tree))


CHILD = """
import sys
from pathlib import Path
from sandbox.connector import machine_state, worktree_adopt as wa
import sandbox.connector.install as install
install._resolve_bash = install._resolve_pwsh = lambda *a, **k: None
try:
    plan = wa.look(Path(sys.argv[1]))
    print("ready", flush=True)
    sys.stdin.readline()
    wa.switch(plan)
    print("done")
except Exception as exc:
    print("refused", exc)
"""


def test_two_people_at_the_same_time(pair):
    from tests.unit.test_s3_repair import clean_env, start_hidden

    main, tree = pair
    env = clean_env(PYTHONPATH=os.pathsep.join(sys.path), SANDBOX_KEY_HOME=str(key_home()),
                    SANDBOX_REVIEWER="ann", HALTWIRE_NOTIFY="off", PATH=os.environ["PATH"])
    children = [start_hidden([sys.executable, "-c", CHILD, str(tree)], env=env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=main.parent)
                for _ in range(3)]
    for child in children:
        assert child.stdout.readline() == "ready\n"
    for child in children:
        child.stdin.write("go\n")
        child.stdin.flush()
    answers = [child.communicate(timeout=60)[0] for child in children]
    assert sorted(a.split()[0] for a in answers) == ["done", "refused", "refused"], answers
    layout = workspace.resolve_session(tree)
    assert enforced_policy(layout)[0].preset == "solo" and layout.external
    archives = [p for p in (key_home() / "worktrees").glob("*.json") if json.loads(p.read_text()).get("archive")]
    assert len(archives) == 1 and keyhome.read_pins(layout)


def test_session_starts_while_it_switches(pair, monkeypatch):
    """It gets the old policy or the new one. A pin for the old one never works afterwards."""
    main, tree = pair
    results = []

    def begin(sid):
        try:
            results.append(enforced_policy(start(tree, sid))[0].preset)
        except (OSError, ValueError, RuntimeError) as exc:
            results.append(type(exc).__name__)

    rename = worktree_adopt._rename
    others = [threading.Thread(target=begin, args=(f"session-{n}",)) for n in range(4)]

    def during(source, target):
        if source.name == ".sandbox":
            for other in others:
                other.start()
        rename(source, target)

    monkeypatch.setattr(worktree_adopt, "_rename", during)
    try:
        adopt(tree)
    except AssertionError as exc:  # Windows: a session that starts has a file open
        assert "A program is using" in str(exc)
    for other in others:
        other.join(60)
    assert len(results) == 4 and set(results) <= {"solo", "strict", "WorkspaceError"}
    layout = workspace.resolve_session(tree)
    assert enforced_policy(layout)[0].preset == ("solo" if layout.external else "strict")
