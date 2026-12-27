"""Windows gives the Python of the Microsoft Store a private copy of AppData. What haltwire's commands
write there must reach the real key home, where the machine-wide hook looks."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import keyhome, policy_accepted, store_python
from sandbox.connector import policy_versions as pv
from sandbox.connector.layout import FolderLayout

FAMILY = "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0"


def put(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# --- moving the private files ------------------------------------------------------------------------------

@pytest.fixture
def both(tmp_path):
    return tmp_path / "private/agg/keys", tmp_path / "real/agg/keys"


def test_private_files_move_to_the_key_home(both):
    hidden, home = both
    put(hidden / "abc/trust.json", "trusted")
    put(hidden / "abc/deep/er/x.txt", "x")
    put(home / "other/y.txt", "y")
    assert store_python.move(hidden, home) == []
    assert (home / "abc/trust.json").read_text() == "trusted" and (home / "abc/deep/er/x.txt").exists()
    assert (home / "other/y.txt").read_text() == "y" and not hidden.exists()


def test_a_file_that_the_key_home_has_already_is_never_replaced_or_lost(both):
    hidden, home = both
    put(hidden / "signer/signer.seed", "private")
    put(home / "signer/signer.seed", "real")
    assert store_python.move(hidden, home) == []
    assert (home / "signer/signer.seed").read_text() == "real" and not hidden.exists()
    kept = list((home / store_python.ASIDE).rglob("signer.seed"))
    assert [f.read_text() for f in kept] == ["private"]


def test_equal_files_leave_no_second_copy(both):
    hidden, home = both
    put(hidden / "a/x", "same")
    put(home / "a/x", "same")
    assert store_python.move(hidden, home) == []
    assert not hidden.exists() and not (home / store_python.ASIDE).exists()


def test_a_file_that_cannot_be_moved_stays_and_is_reported(both, monkeypatch):
    hidden, home = both
    put(hidden / "a/busy", "1")
    put(hidden / "a/free", "2")
    rename = os.rename

    def busy(a, b):
        if Path(a).name == "busy":
            raise PermissionError("in use")
        rename(a, b)

    monkeypatch.setattr(store_python.os, "rename", busy)
    problem = store_python.move(hidden, home)[0]
    assert "busy" in problem and "in use" in problem
    assert (hidden / "a/busy").read_text() == "1" and (home / "a/free").read_text() == "2"


# --- when a command does it ----------------------------------------------------------------------------------

@pytest.fixture
def store(tmp_path, monkeypatch):
    """A command that runs in the package, with the key home in AppData."""
    local = tmp_path / "Local"
    home = local / "agg/keys"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("SANDBOX_KEY_HOME", str(home))
    monkeypatch.setattr(store_python, "package", lambda: FAMILY)
    made = []

    def make_outside(folder):
        made.append(folder)
        folder.mkdir(parents=True)

    monkeypatch.setattr(store_python, "make_outside", make_outside)
    monkeypatch.setattr(store_python, "hook_is_installed", lambda: True)
    return home, local / "Packages" / FAMILY / "LocalCache/Local/agg/keys", made


def test_a_command_moves_the_files_once(store):
    home, hidden, made = store
    put(hidden / "abc/trust.json", "1")
    store_python.settle()
    store_python.settle()
    assert (home / "abc/trust.json").exists() and made == [home] and list(hidden.parent.iterdir()) == []


def test_a_new_key_home_is_created_outside_the_package_for_this_user_only(store, monkeypatch):
    home, _, made = store
    secured = []
    monkeypatch.setattr(keyhome, "_secure_new_root", secured.append)
    store_python.settle()
    assert home.is_dir() and made == secured == [home] and list(home.iterdir()) == []


def test_an_interrupted_move_goes_on(store):
    home, hidden, _ = store
    put(hidden.with_name("keys" + store_python.MOVING) / "a/x", "1")
    put(hidden / "b/y", "2")
    store_python.settle()
    assert (home / "a/x").exists() and (home / "b/y").exists() and not hidden.exists()


def test_when_windows_still_redirects_the_command_stops_with_advice(store, monkeypatch):
    monkeypatch.setattr(store_python, "redirected", lambda home: True)
    result = CliRunner().invoke(cli, ["policy", "templates"])
    assert result.exit_code == 1 and "Microsoft Store" in result.output and "python.org" in result.output


def test_when_windows_still_redirects_the_private_files_stay_usable(store, monkeypatch):
    home, hidden, _ = store
    put(hidden / "abc/trust.json", "1")
    monkeypatch.setattr(store_python, "redirected", lambda home: True)
    with pytest.raises(store_python.StorePythonError):
        store_python.settle()
    assert (hidden / "abc/trust.json").read_text() == "1" and list(hidden.parent.iterdir()) == [hidden]


def test_without_the_machine_wide_hook_a_failure_stops_only_its_installation(store, monkeypatch):
    monkeypatch.setattr(store_python, "redirected", lambda home: True)
    monkeypatch.setattr(store_python, "hook_is_installed", lambda: False)
    assert CliRunner().invoke(cli, ["policy", "templates"]).exit_code == 0
    result = CliRunner().invoke(cli, ["init", "--global"])
    assert result.exit_code == 1 and "python.org" in result.output


def test_uninstall_is_never_stopped(store, monkeypatch, tmp_path):
    monkeypatch.setattr(store_python, "redirected", lambda home: True)
    (tmp_path / "p").mkdir()
    result = CliRunner().invoke(cli, ["uninstall", str(tmp_path / "p"), "--yes"])
    assert "python.org" not in result.output


def test_files_that_stay_behind_stop_the_command(store, monkeypatch):
    put(store[1] / "a/x", "1")
    monkeypatch.setattr(store_python, "move", lambda source, home: ["a/x: in use"])
    result = CliRunner().invoke(cli, ["policy", "templates"])
    assert result.exit_code == 1 and "a/x: in use" in result.output and "Traceback" not in result.output


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
@pytest.mark.parametrize("where", ["", "abc/deep"], ids=["the folder itself", "below it"])
@pytest.mark.parametrize("moving", [False, True])
def test_files_behind_a_link_are_never_moved(store, tmp_path, where, moving):
    """haltwire makes no links there. Following one would take files that belong to somebody else."""
    import _winapi

    home, hidden, _ = store
    theirs = put(tmp_path / "theirs/trust.json", "theirs")
    source = hidden.with_name(hidden.name + store_python.MOVING) if moving else hidden
    if where:
        put(source / "own.txt", "own")
    (source / where).parent.mkdir(parents=True, exist_ok=True)
    _winapi.CreateJunction(str(theirs.parent), str(source / where))
    with pytest.raises(store_python.StorePythonError) as error:
        store_python.settle(needed=True)
    assert str(source / where) in str(error.value)
    assert theirs.read_text() == "theirs" and not list(home.rglob("trust.json"))
    os.rmdir(source / where)  # what the message asks for
    store_python.settle(needed=True)
    assert theirs.exists() and (home / "own.txt").exists() == bool(where)


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
@pytest.mark.parametrize("taken", [False, True])
def test_paths_over_the_limit_of_windows_move_too(store, taken):
    home, hidden, _ = store
    long = Path("automatic") / ("a" * 64) / ("b" * 100) / ("c" * 90)
    for base, text in ((hidden, "private"), *([(home, "real")] if taken else [])):
        file = store_python.long(base / long)
        os.makedirs(os.path.dirname(file))
        with open(file, "w") as f:
            f.write(text)
    store_python.settle()
    with open(store_python.long(home / long)) as f:
        assert f.read() == ("real" if taken else "private")
    assert list(hidden.parent.iterdir()) == []
    assert (home / store_python.ASIDE).exists() == taken


@pytest.mark.parametrize("case", ["ordinary python", "key home elsewhere"])
def test_nothing_happens_without_redirection(store, monkeypatch, tmp_path, case):
    if case == "ordinary python":
        monkeypatch.setattr(store_python, "package", lambda: "")
    else:
        monkeypatch.setenv("SANDBOX_KEY_HOME", str(tmp_path / "elsewhere"))
    store_python.settle()
    assert store[2] == [] and not store[0].exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_the_private_copy_is_protected_like_the_key_home(store):
    home, hidden, _ = store
    hidden.mkdir(parents=True)
    keyhome._ROOTS_CACHE.clear()
    packages = hidden.parents[4]
    assert keyhome.touches(str(hidden / "abc/reviewer.seed"), "C:/x") == "inside"
    assert keyhome.touches(f"{packages}/PythonSoftwareFoundation*/LocalCache/Local/agg/**", "C:/x", search=True)
    assert keyhome.touches(str(packages), "C:/x", search=True) == "ancestor"
    assert keyhome.touches(str(packages / "Other.App/LocalCache/Local/x"), "C:/x", search=True) == ""


# --- the real thing, only where the Store Python is the base of this one --------------------------------------

CODE = """import os, sys; sys.path.insert(0, sys.argv[1])
from sandbox.connector import store_python as s, keyhome
home = keyhome.key_home_root()
if sys.argv[2] == "show": print("redirected" if s.redirected(home) else "real")
s.settle()
(home / "new").mkdir()
(home / "new/trust.json").write_text("new")
"""


@pytest.mark.skipif(not store_python.package(), reason="not the Python of the Microsoft Store")
@pytest.mark.parametrize("before", ["nothing", "private files", "files in both"])
def test_real_store_python(tmp_path, before):
    local = Path(os.environ["LOCALAPPDATA"])
    name = f"hwtest-{uuid.uuid4().hex}"
    home = local / name / "keys"
    hidden = store_python.private(home, store_python.package())
    script = put(tmp_path / "try.py", CODE)
    try:
        if before != "nothing":
            put(hidden / "old/trust.json", "old")
        if before == "files in both":
            store_python.make_outside(home / "hook")
        run = subprocess.run([sys.executable, str(script), str(Path(store_python.__file__).parents[2]),
                              "show" if before == "files in both" else "-"],
                             env={**os.environ, "SANDBOX_KEY_HOME": str(home)}, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, run.stderr
        assert run.stdout.split() == (["redirected"] if before == "files in both" else [])
        assert not hidden.exists()  # so every file that is there is in the real place
        assert (home / "new/trust.json").read_text() == "new" and "LocalCache" not in str((home / "new").resolve())
        assert (home / "old/trust.json").exists() == (before != "nothing")
        assert (home / "hook").exists() == (before == "files in both")
    finally:
        for folder in (hidden.parent, local / name):
            shutil.rmtree(folder, ignore_errors=True)


# --- the accepted policy copy exists from the start -------------------------------------------------------------

@pytest.mark.parametrize("versions", ["--no-versioning", "--versioning"])
def test_init_keeps_the_policy_so_a_script_cannot_loosen_it_before_the_first_call(tmp_path, versions):
    root = tmp_path / "p"
    root.mkdir()
    assert CliRunner().invoke(cli, ["init", str(root), "--no-claude", "--no-mcp", versions]).exit_code == 0
    layout = FolderLayout(root)
    assert policy_accepted.read(layout)
    data = json.loads(layout.policy_file.read_text(encoding="utf-8"))
    data["triggers"]["write_outside"] = "observe"
    layout.policy_file.write_text(json.dumps(data), encoding="utf-8")
    out = CliRunner().invoke(cli, ["status", str(root)]).output
    assert "'write_outside': 'deny'" in out and "policy restore" in out
    assert pv.enforced_policy(layout)[0].triggers.write_outside == "deny"


def test_init_with_a_reviewed_older_policy_keeps_that_one(tmp_path, monkeypatch):
    root = tmp_path / "p"
    root.mkdir()
    args = ["init", str(root), "--no-claude", "--no-mcp", "--no-versioning"]
    assert CliRunner().invoke(cli, args).exit_code == 0
    layout = FolderLayout(root)
    policy_accepted.forget(layout)
    assert CliRunner().invoke(cli, args).exit_code == 0
    assert policy_accepted.read(layout)["folder"] == pv.folder_content(layout)


def test_status_never_accepts_a_policy(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    assert CliRunner().invoke(cli, ["init", str(root), "--no-claude", "--no-mcp", "--no-versioning"]).exit_code == 0
    layout = FolderLayout(root)
    policy_accepted.forget(layout)
    for args in (["status", str(root)], ["status", str(root), "--json"]):
        assert CliRunner().invoke(cli, args).exit_code == 0
    assert policy_accepted.read(layout) is None


# --- a refusal names its reason -------------------------------------------------------------------------------

@pytest.mark.parametrize("event", ["SessionStart", "UserPromptSubmit"])
def test_an_unknown_project_is_told_to_run_init_not_repair(tmp_path, monkeypatch, event):
    from sandbox.connector import machine_hook

    root = tmp_path / "p"
    (root / ".sandbox").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(root))
    payload = {"session_id": str(uuid.uuid4()), "cwd": str(root), "hook_event_name": event,
               "source": "startup", "prompt": "hi"}
    out = machine_hook.decide("claude", json.dumps(payload).encode())
    said = out["reason"] if event == "UserPromptSubmit" else out["hookSpecificOutput"]["additionalContext"]
    assert "haltwire init" in said and "repair" not in said
    assert event != "UserPromptSubmit" or out["decision"] == "block"
