"""The switch to the main policy dies after every single file operation.

A dead process does nothing more: from the chosen operation on, every change of a file fails,
also those in ``finally`` blocks."""
import builtins
import io
import os
import shutil

import pytest

from sandbox.connector import tripwire, workspace
from sandbox.connector.policy_versions import enforced_policy
from sandbox.connector.queue import EscalationQueue
from sandbox.connector.recorder import restore_snapshot
from tests.unit.s4p_fixture import (  # noqa: F401
    FolderLayout, adopt, backup, key_home, machine, pair, record, start, worktree_adopt, worktrees,
)

OPERATIONS = ("replace", "rename", "mkdir", "unlink", "rmdir", "utime")
TAINT = b'{"canary_name": "aws"}'


class Dead(BaseException):
    pass


class Dying:
    """Count file operations, and die at number *last*."""

    def __init__(self, last=None):
        self.last, self.done, self.patch = last, [], pytest.MonkeyPatch()

    def step(self, name):
        if self.last is not None and len(self.done) >= self.last:
            raise Dead(name)
        self.done.append(name)

    def __enter__(self):
        for name in OPERATIONS:
            self.patch.setattr(os, name, self.wrap(name, getattr(os, name)))
        opened = io.open

        def guarded(file, mode="r", *args, **kwargs):
            if set(mode) & set("wax+") and not str(file).endswith(".lock"):
                self.step("open")
            return opened(file, mode, *args, **kwargs)

        self.patch.setattr(io, "open", guarded)
        self.patch.setattr(builtins, "open", guarded)
        return self

    def wrap(self, name, function):
        def run(*args, **kwargs):
            self.step(name)
            return function(*args, **kwargs)
        return run

    def __exit__(self, *_):
        self.patch.undo()


class Saved:
    """Put the worktree data and the key home back. The checkouts, and so their identity, stay."""

    def __init__(self, tree, top):
        self.tree, self.home, self.top = tree, key_home(), top
        shutil.copytree(tree / ".sandbox", top / "sandbox")
        shutil.copytree(self.home, top / "home")

    def back(self):
        for path in (self.tree / ".sandbox", self.tree / ".haltwire-preserving", *self.home.iterdir()):
            shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)
        shutil.copytree(self.top / "sandbox", self.tree / ".sandbox")
        shutil.copytree(self.top / "home", self.home, dirs_exist_ok=True)


def small(tree):
    """Few files, so that every operation can be tried."""
    base = FolderLayout(tree).base
    shutil.rmtree(base / "policy_history")
    shutil.rmtree(base / "hooks")
    backup(workspace.resolve_session(tree), "file", b"old version")
    for path in base.rglob("*ignore"):
        path.unlink()


def switch(tree):
    if worktree_adopt.finish_interrupted(tree) is None:
        worktree_adopt.switch(worktree_adopt.look(tree))


def check(main, tree, late):
    """Old or new, complete, with everything that must not get lost. True for new."""
    seen = workspace.existing(tree)  # what status and other sessions see, before anything is repaired
    assert seen is not None
    if late and (tree / ".sandbox").exists() is False:
        assert seen.git_problem or tripwire.is_quarantined(seen)
    layout = workspace.resolve_session(tree)
    preset = enforced_policy(layout)[0].preset
    new = not (tree / ".sandbox").exists()
    assert (layout.external, layout.policy_owner.root, preset) == (
        (True, main, "solo") if new else (False, tree, "strict"))
    assert not layout.git_problem
    if late:
        assert tripwire.is_quarantined(layout)
        # In the old state it is where the dead hook left it, as without an adoption.
        assert not new or tripwire.is_quarantined(FolderLayout(main))
        assert (layout.state_dir / "canary_taint.json").read_bytes() == TAINT
    else:
        assert worktrees.freeze_state(layout) == "clear"
    if new:
        assert not (tree / ".haltwire-preserving").exists() and "adopting" not in record(tree)
        assert EscalationQueue(layout).get("yes") is None
    warnings = []
    identity = worktrees.inspect(tree).identity
    assert restore_snapshot(layout, tree, identity, tree / "file", "", warnings.append)[1] == b"old version"
    assert not warnings
    return new


@pytest.mark.timeout(120)  # hundreds of short runs; the usual 30 s is too short on a busy computer
@pytest.mark.parametrize("part", range(4))  # one after the other they would take too long for one test
@pytest.mark.parametrize("late", [False, True], ids=["quiet", "freeze and taint at the last moment"])
def test_dies_anywhere(pair, tmp_path, monkeypatch, late, part):
    main, tree = pair
    small(tree)
    (tree / ".sandbox/escalations/done/yes.json").write_text("{}")
    saved = Saved(tree, tmp_path / "saved")
    rename = worktree_adopt._rename

    def hook_writes_first(source, target):
        if source.name == ".sandbox" and late:
            # Two hooks that were still running. They got no further than their own folder.
            for name, data in (("quarantine.json", b'{"reason": "late"}'), ("canary_taint.json", TAINT)):
                fd = os.open(source / "state" / name, os.O_WRONLY | os.O_CREAT)
                os.write(fd, data)
                os.close(fd)
        if source.name == ".sandbox":
            commit.append(len(count.done))
        rename(source, target)

    commit = []
    monkeypatch.setattr(worktree_adopt, "_rename", hook_writes_first)
    with Dying() as count:
        switch(tree)
    assert check(main, tree, late)
    total = len(count.done)
    assert total > 50
    results, near = [], commit[0] - 6
    # Long before the switch it is mostly one file copied after the other, so take samples there.
    for last in [*range(0, near, 40 if late else 5), *range(near, total)][part::4]:
        saved.back()
        with Dying(last) as dying, pytest.raises(Dead):
            switch(tree)
        moved = not (tree / ".sandbox").exists()
        frozen = late and (moved or (tree / ".sandbox/state/quarantine.json").exists())
        results.append(check(main, tree, frozen))
        assert results[-1] == moved, dying.done[-1]
        if not frozen and not moved:
            switch(tree)  # a second try completes it
            check(main, tree, late)
    assert results == sorted(results) and results[0] is False and results[-1] is True


def test_dies_while_a_session_start_repairs_it(pair, monkeypatch):
    main, tree = pair
    small(tree)
    with monkeypatch.context() as patch, pytest.raises(Dead):
        patch.setattr(worktree_adopt, "_open_joined", lambda root: (_ for _ in ()).throw(Dead()))
        switch(tree)
    waiting = next((tree / ".haltwire-preserving").iterdir())
    (waiting / "state/quarantine.json").write_text('{"reason": "late"}')
    last = 0
    while True:
        with Dying(last):
            try:
                workspace.resolve_session(tree)
                break
            except Dead:
                pass
        last += 1
        # nobody can work here on the strength of a half repaired state
        seen = workspace.existing(tree)
        assert seen.git_problem or tripwire.is_quarantined(seen)
    assert last > 10 and tripwire.is_quarantined(FolderLayout(main))
    assert not (tree / ".haltwire-preserving").exists()


def test_status_says_how_to_finish(pair, monkeypatch):
    from click.testing import CliRunner

    from sandbox.cli.connector_cmds import status_cmd

    with monkeypatch.context() as patch, pytest.raises(Dead):
        patch.setattr(worktree_adopt, "_open_joined", lambda root: (_ for _ in ()).throw(Dead()))
        switch(pair[1])
    out = CliRunner().invoke(status_cmd, [str(pair[1])])
    assert out.exit_code == 0 and "haltwire init --adopt-main" in out.output, out.output


def test_old_data_that_cannot_be_removed(pair, monkeypatch):
    """The session starts all the same, and the next one tries again."""
    main, tree = pair
    small(tree)
    with monkeypatch.context() as patch:
        patch.setattr(worktree_adopt.shutil, "rmtree", lambda *a, **k: None)
        switch(tree)
        assert (tree / ".haltwire-preserving").exists() and "adopting" in record(tree)
        assert enforced_policy(start(tree))[0].preset == "solo" and not workspace.existing(tree).git_problem
    assert check(main, tree, False)


def test_freeze_that_reaches_the_old_folder_later(pair, monkeypatch):
    """The switch is done and only the old folder is left. The whole group has to stop."""
    main, tree = pair
    small(tree)
    with monkeypatch.context() as patch:
        patch.setattr(worktree_adopt.shutil, "rmtree", lambda *a, **k: None)
        switch(tree)
        waiting = next((tree / ".haltwire-preserving").iterdir())
        (waiting / "state/quarantine.json").write_text('{"reason": "late"}')
        workspace.resolve_session(tree)
    assert all(tripwire.is_quarantined(workspace.resolve_session(p)) for p in (main, tree))
    archive = key_home() / "automatic" / waiting.name / ".sandbox/state/quarantine.json"
    assert "late" in archive.read_text()  # nothing of the old folder is lost


def test_program_that_keeps_a_file_open(pair):
    """Windows refuses the rename. Elsewhere it works, and the data is complete either way."""
    main, tree = pair
    with (tree / ".sandbox/logs/open.log").open("a") as log:
        log.write("x")
        log.flush()
        if os.name == "nt":
            assert "A program is using" in adopt(tree, ok=False)
            assert not workspace.resolve_session(tree).external
            assert not (tree / ".haltwire-preserving").exists()
        else:
            adopt(tree)
    if os.name == "nt":
        adopt(tree)
