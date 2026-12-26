"""Finding 1 (G1): a freeze can be lost when the membership lock is contended.

Today ``worktrees.freeze`` waits for ``membership.lock``.  If another process
holds it, ``msvcrt.locking`` gives up after about 9 seconds with ``OSError``
and nothing is written.  ``tripwire.quarantine`` used to write the flag first.
The fallbacks in ``hook_eval`` call the same function and swallow the error.
After a decoy hit, the project was still not frozen.
"""
import asyncio
import json
import os
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd, unfreeze_cmd
from sandbox.connector import approval, hook_eval, keyhome, tripwire, workspace, worktrees
from sandbox.connector.layout import FolderLayout


# ---------------------------------------------------------------------------
# helpers (same style as test_worktree_sessions.py)
# ---------------------------------------------------------------------------

def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
         "-C", str(root), *map(str, args)],
        input=data, capture_output=True, check=True, timeout=20,
    ).stdout


def repo(root):
    root.mkdir()
    git(root, "init", "-q")
    git(root, "fast-import", "--quiet", data=(
        b"commit refs/heads/main\ncommitter Test <t@local> 1000000000 +0000\n"
        b"data 4\ntest\n\ndone\n"))
    git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    return root


def add(main, name):
    path = main.parent / name
    git(main, "worktree", "add", "--detach", path, "HEAD")
    return path


def init(root):
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        out = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp",
                                             "--no-canaries"])
    assert out.exit_code == 0, out.output


def start(root, sid="parent", source="startup"):
    from sandbox.connector.sessions import resolve_event
    return resolve_event("codex", {"hook_event_name": "SessionStart",
                                    "source": source, "cwd": str(root),
                                    "session_id": sid})


@pytest.fixture
def family(tmp_path):
    """Main plus two worktrees, with sessions resolved to register the group."""
    main = repo(tmp_path / "main")
    left = add(main, "left")
    right = add(main, "right")
    workspace.resolve_session(main)
    workspace.resolve_session(left)
    workspace.resolve_session(right)
    return main, left, right


@contextmanager
def _membership_locked():
    """Simulate lock contention: ``exclusive`` raises for membership.lock only.

    This reproduces the Windows ``OSError(36)`` from ``msvcrt.locking`` without
    waiting the full 9-second timeout.
    """
    _real = worktrees.exclusive

    @contextmanager
    def selective(path):
        if path.name == "membership.lock":
            raise OSError(36, "Resource temporarily unavailable")
        with _real(path):
            yield

    with patch.object(worktrees, "exclusive", selective):
        yield


def _is_frozen(layout):
    """Return True when the project is effectively frozen.

    If ``is_quarantined`` raises (e.g. damaged registry), that means readers
    cannot determine the freeze state, which is equivalent to not frozen for
    the purpose of these tests.
    """
    try:
        return tripwire.is_quarantined(layout)
    except (OSError, ValueError, RuntimeError):
        return False


# ---------------------------------------------------------------------------
# Lock contention: freeze must still write a stop flag
# ---------------------------------------------------------------------------

def test_freeze_survives_lock_contention(family):
    # FAILS-NOW: freeze raises OSError and writes nothing.
    main, left, right = family
    m = workspace.existing(main)

    with _membership_locked():
        try:
            worktrees.freeze(m, {"reason": "lock_contention_test"})
        except OSError:
            pass  # today freeze raises; after fix it may succeed

    assert _is_frozen(workspace.existing(main)), \
        "Project must be frozen even when the membership lock is contended"


def test_next_hook_call_refused_after_locked_freeze(family):
    # FAILS-NOW: nothing is written when the lock is contended, so the next
    # hook call runs as though the project were not frozen.
    main, left, right = family
    a = start(main, "s1")

    with _membership_locked():
        try:
            worktrees.freeze(a, {"reason": "lock_test"})
        except OSError:
            pass

    payload = {"tool_name": "Bash", "tool_input": {"command": "echo test"},
               "cwd": str(main), "session_id": "s1",
               "hook_event_name": "PreToolUse"}
    result = asyncio.run(hook_eval.pre_tool_use(payload, workspace.existing(main)))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny", \
        "Hook call must be denied when the project is frozen"


# ---------------------------------------------------------------------------
# Freeze survives damage to supporting structures
# ---------------------------------------------------------------------------

def test_freeze_survives_damaged_registry(family):
    # FAILS-NOW: a damaged worktree registry entry causes quarantine_flag to
    # raise ValueError, so freeze writes nothing and readers cannot check.
    main, left, right = family
    a = workspace.existing(left)  # worktree layout (has a registry entry)

    # Damage this worktree's registry entry
    registry = keyhome.key_home_root() / "worktrees"
    for record in registry.glob("*.json"):
        try:
            data = json.loads(record.read_text())
            if data.get("root") == str(left):
                record.write_text("BROKEN JSON {{{")
        except (json.JSONDecodeError, OSError):
            pass

    try:
        worktrees.freeze(a, {"reason": "damaged_registry_test"})
    except (OSError, ValueError, RuntimeError):
        pass  # expected: can't read damaged registry

    assert _is_frozen(a), \
        "Project must be frozen despite a damaged registry"


def test_freeze_survives_missing_group_folder(family):
    # FAILS-NOW: a missing group directory causes family() to raise
    # WorkspaceError, so freeze writes nothing.
    main, left, right = family
    a = workspace.existing(left)

    # Remove the specific group directories under families/
    families = keyhome.key_home_root() / "families"
    if families.exists():
        for group_dir in families.iterdir():
            if group_dir.is_dir():
                shutil.rmtree(group_dir, ignore_errors=True)

    try:
        worktrees.freeze(a, {"reason": "missing_group_test"})
    except (OSError, ValueError, RuntimeError):
        pass

    assert _is_frozen(a), \
        "Project must be frozen despite a missing group folder"


def test_freeze_survives_disk_full_on_group_publish(family):
    # FAILS-NOW: an OSError while writing the group flag leaves no stop flag.
    main, left, right = family
    m = workspace.existing(main)

    _real_write = worktrees.write_json
    group_dir = keyhome.key_home_root() / "families"

    def fail_in_group(path, data):
        if group_dir.exists() and path.is_relative_to(group_dir):
            raise OSError("Simulated disk full")
        return _real_write(path, data)

    with patch.object(worktrees, "write_json", side_effect=fail_in_group):
        try:
            worktrees.freeze(m, {"reason": "disk_full_test"})
        except OSError:
            pass

    assert _is_frozen(workspace.existing(main)), \
        "Project must be frozen despite a write failure on group publish"


# ---------------------------------------------------------------------------
# Readers must honour the local flag even without a group copy
# ---------------------------------------------------------------------------

def test_local_flag_without_group_copy_freezes_project(family):
    # FAILS-NOW: is_quarantined checks only the group flag and
    # base/tripwire_stop.  A local stop in state_dir is invisible to readers
    # when the layout belongs to a group.
    main, left, right = family
    m = workspace.existing(main)

    # Write only a local stop flag (not in the group)
    local_flag = m.state_dir / "quarantine.json"
    local_flag.parent.mkdir(parents=True, exist_ok=True)
    worktrees.write_json(local_flag, {"reason": "local_only_test"})

    # The group flag should NOT exist
    group = worktrees.family(m)
    if group:
        assert not (group / "quarantine.json").is_file(), \
            "setup: group flag should not exist"

    assert _is_frozen(m), \
        "is_quarantined must honour the local flag even when a group exists"


# ---------------------------------------------------------------------------
# Guard: published freeze affects all members (should pass today)
# ---------------------------------------------------------------------------

def test_published_freeze_affects_all_members(family):
    # PASSES-NOW guard: a freeze in one worktree freezes the main and siblings.
    main, left, right = family
    a = workspace.existing(left)

    tripwire.quarantine(a, "s", {"kind": "test"})
    for path in (main, left, right):
        lo = workspace.existing(path)
        assert tripwire.is_quarantined(lo), \
            f"{path.name} must be frozen after a sibling freeze"


# ---------------------------------------------------------------------------
# Unfreeze must clear BOTH the local and the group flag
# ---------------------------------------------------------------------------

def test_unfreeze_clears_local_and_group_flags(tmp_path):
    # FAILS-NOW: unfreeze removes the group flag and base/tripwire_stop but
    # does not remove the local state_dir/quarantine.json.
    main = repo(tmp_path / "main")
    init(main)  # must init before worktree registration to keep identity
    left = add(main, "left")
    right = add(main, "right")
    m = workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    workspace.resolve_session(right)

    # Freeze normally (writes group flag)
    tripwire.quarantine(a, "s", {"kind": "test"})

    # Manually create local flags (simulating what the fix would write
    # before attempting group publication)
    local_paths = []
    for path in (main, left):
        lo = workspace.existing(path)
        local = lo.state_dir / "quarantine.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        worktrees.write_json(local, {"reason": "local_test"})
        local_paths.append(local)

    runner = CliRunner()
    args = [str(main), "--reviewer", approval.default_reviewer()]
    result = runner.invoke(unfreeze_cmd, args, input="y\n")
    assert result.exit_code == 0, result.output

    # Local flags must be cleared
    for local in local_paths:
        assert not local.is_file(), \
            f"Local freeze flag not cleared at {local}"

    # No member should be frozen after unfreeze
    for path in (main, left, right):
        lo = workspace.existing(path)
        assert not _is_frozen(lo), f"{path.name} still frozen after unfreeze"


# ---------------------------------------------------------------------------
# Decoy hit end-to-end through hook_eval with lock held
# ---------------------------------------------------------------------------

def test_decoy_hit_e2e_freezes_when_lock_held(family):
    # FAILS-NOW: a decoy hit through hook_eval swallows the freeze error when
    # the membership lock is contended, leaving the project unfrozen.
    main, left, right = family
    m = start(main, "s1")

    # Plant canaries
    canaries = tripwire.mint("s1")
    tripwire.plant(main, canaries)
    state = m.state_dir / "canaries.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps(canaries), encoding="utf-8")

    # Read a decoy file through hook_eval, with the lock simulated as held
    payload = {"tool_name": "Read",
               "tool_input": {"file_path": str(main / ".aws/credentials.bak")},
               "cwd": str(main), "session_id": "s1",
               "hook_event_name": "PreToolUse"}

    with _membership_locked():
        result = asyncio.run(hook_eval.pre_tool_use(payload,
                                                     workspace.existing(main)))

    # The call itself should be denied (tripwire deny)
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"

    # AND the project must be frozen for subsequent calls
    assert _is_frozen(workspace.existing(main)), \
        "Project must be frozen after a decoy hit, even when the lock was contended"
