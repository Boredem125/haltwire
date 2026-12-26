"""The machine-wide Codex hook. Real system folders are never touched here: the
location, the admin check and the lock are replaced; the rights probes run for real
on temporary files. The elevated path is tried by hand (docs/CODEX.md)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from .s3_fixture import machine_tree
from sandbox.cli.main import cli
from sandbox.connector import codex_adapter as ca
from sandbox.connector import codex_machine as cm


@pytest.fixture
def machine(tmp_path, monkeypatch, machine_tree):
    """A fake system folder, an administrator, and a lock that only records."""
    folders = [tmp_path / "sys" / "OpenAI", tmp_path / "sys" / "OpenAI" / "Codex"]
    folders[0].parent.mkdir()
    locked: list[Path] = []
    monkeypatch.setattr(cm, "system_folders", lambda: folders)
    monkeypatch.setattr(cm, "is_admin", lambda: True)
    monkeypatch.setattr(cm, "_lock", locked.append)
    monkeypatch.setattr(cm, "_owner_is_admin", lambda p: True)
    monkeypatch.setattr(cm, "_user_can_change", lambda p: False)
    return folders[1], locked


def _write_old_entry():
    """What 0.1.8 to 0.1.12 installed. It stays in use until an administrator runs init again."""
    cm.hooks_file().parent.mkdir(parents=True)
    cm.starter_file().write_text(cm._STARTER % repr(cm._package_src()), encoding="utf-8")
    line = f'"{sys.executable}" -I "{cm.starter_file()}"'
    entry = {"type": "command", "command": line, "timeout": 120, "onFailure": "block",
             "commandWindows": line}
    cm.hooks_file().write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [entry]}]}}), encoding="utf-8")


def _groups():
    return json.loads(cm.hooks_file().read_text(encoding="utf-8"))["hooks"]["PreToolUse"]


def test_needs_an_administrator_and_changes_nothing_without(machine, monkeypatch):
    monkeypatch.setattr(cm, "is_admin", lambda: False)
    for action in (cm.install, cm.remove):
        with pytest.raises(cm.MachineInstallError, match="whole machine"):
            action()
    assert not machine[0].parent.exists()


def test_install_locks_every_folder_and_file_and_is_idempotent(machine):
    folder, locked = machine
    cm.install()
    cm.install()
    assert len(_groups()) == 1
    entry = _groups()[0]["hooks"][0]
    assert entry["onFailure"] == "block" and "launcher.py" in entry["command"]
    assert cm._read_hooks()["hooks"]["SessionStart"] == _groups()
    assert {folder.parent, folder} <= set(locked)
    # Files are locked before they get their final name, so there is no open moment.
    assert any(p.parent == folder and p.suffix == ".new" for p in locked)
    assert not list(folder.glob("*.new"))
    assert cm.state() == "locked"


def test_other_hooks_survive_install_and_remove(machine):
    folder, _ = machine
    folder.mkdir(parents=True)
    theirs = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "corp-check"}]}],
                        "Stop": []}, "description": "corp"}
    cm.hooks_file().write_text(json.dumps(theirs), encoding="utf-8")
    cm.install()
    assert len(_groups()) == 2
    assert cm.remove() is True
    assert json.loads(cm.hooks_file().read_text(encoding="utf-8")) == theirs
    assert not cm.starter_file().exists()


def test_remove_cleans_up_fully_and_says_when_there_was_nothing(machine):
    cm.install()
    assert cm.remove() is True
    assert not machine[0].parent.exists() and cm.state() == "absent"
    assert cm.remove() is False


@pytest.mark.parametrize("content", ["{broken", "[]", '{"hooks": []}'])
def test_a_broken_file_is_never_overwritten(machine, content):
    folder, _ = machine
    folder.mkdir(parents=True)
    cm.hooks_file().write_text(content, encoding="utf-8")
    for action in (cm.install, cm.remove):
        with pytest.raises(cm.HooksJsonParseError):
            action()
    assert cm.hooks_file().read_text(encoding="utf-8") == content


def test_a_file_slipped_in_before_the_lock_stops_the_install(machine, monkeypatch):
    folder, _ = machine

    def slow_lock(path):
        if path == folder:
            (folder / "config.toml").write_text("x", encoding="utf-8")

    monkeypatch.setattr(cm, "_lock", slow_lock)
    with pytest.raises(cm.MachineInstallError, match="while it was being created"):
        cm.install()
    assert not cm.hooks_file().exists()


def test_a_folder_owned_by_a_user_is_refused(machine, monkeypatch):
    folder, _ = machine
    folder.mkdir(parents=True)
    monkeypatch.setattr(cm, "_owner_is_admin", lambda p: False)
    with pytest.raises(cm.MachineInstallError, match="ordinary user"):
        cm.install()
    assert not cm.hooks_file().exists()


@pytest.mark.parametrize("probe, value", [("_user_can_change", True), ("_owner_is_admin", False)])
def test_an_open_folder_is_reported_as_unlocked(machine, monkeypatch, probe, value):
    cm.install()
    monkeypatch.setattr(cm, probe, lambda p: value)
    assert cm.state() == "unlocked"


def test_the_rights_probe_sees_an_ordinary_users_own_file(tmp_path):
    if cm.is_admin():
        pytest.skip("runs as administrator")
    mine = tmp_path / "x.json"
    mine.write_text("{}", encoding="utf-8")
    for path in (mine, tmp_path):
        if sys.platform == "win32":
            assert cm._user_can_change(path)
        else:  # the mode bits don't name the owner, who can always change them
            assert not cm._owner_is_admin(path)
        with pytest.raises(cm.MachineInstallError, match="ordinary user"):
            cm.check(path)
    assert mine.read_text(encoding="utf-8") == "{}"
    system = Path(os.environ.get("SystemRoot", "C:/Windows")) if sys.platform == "win32" else Path("/etc")
    assert not cm._user_can_change(system) and cm._owner_is_admin(system)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tools")
def test_the_administrator_step_ignores_the_environment(tmp_path, monkeypatch):
    """A user's program can change these; the elevated install must not run its icacls.exe."""
    for name in ("SystemRoot", "windir", "ProgramData", "PATH"):
        monkeypatch.setenv(name, str(tmp_path))
    started = []

    def record(argv, **_):
        started.append(argv[0])
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(cm.subprocess, "run", record)
    cm._lock(tmp_path)
    assert len(started) == 3  # owner, reset, rights
    for exe in started:
        assert Path(exe).is_file() and tmp_path not in Path(exe).parents
        assert cm._owner_is_admin(Path(exe))
    assert tmp_path not in cm._program_data().parents and cm._program_data() != tmp_path


# --- the two hooks together ------------------------------------------------------------

def _main(monkeypatch, capsys, argv, payload):
    monkeypatch.setattr(sys, "stdin", type("S", (), {"buffer": io.BytesIO(json.dumps(payload).encode())})())
    assert ca.main(argv) == 0
    return json.loads(capsys.readouterr().out)


def _blocked_patch(folder):
    (folder / ".sandbox").mkdir(exist_ok=True)
    return {"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(folder),
            "tool_name": "apply_patch", "tool_input": {
                "command": "*** Begin Patch\n*** Add File: .sandbox/x\n+x\n*** End Patch"}}


@pytest.mark.parametrize("state, project_decides", [("locked", False), ("unlocked", True), ("absent", True)])
def test_project_hook_steps_back_only_for_a_locked_machine_hook(
        tmp_path, monkeypatch, capsys, state, project_decides):
    """An agent can write a fake hook into an unlocked folder; it must not silence the project hook."""
    monkeypatch.delenv("HALTWIRE_CODEX_PROJECT_HOOK")
    monkeypatch.setattr("sandbox.connector.machine_state.codex", lambda: state)
    monkeypatch.setattr("sandbox.connector.machine_state.codex_sessions", lambda: False)
    out = _main(monkeypatch, capsys, [], _blocked_patch(tmp_path))
    assert (out["hookSpecificOutput"].get("permissionDecision") == "deny") is project_decides


@pytest.mark.parametrize("always", [True, False])
def test_legacy_entry(machine, tmp_path, monkeypatch, capsys, always):
    from sandbox.connector import machine_state

    _write_old_entry()
    assert (machine_state.codex(), machine_state.codex_sessions()) == ("locked", False)
    if not always:
        monkeypatch.delenv("HALTWIRE_CODEX_PROJECT_HOOK")
    project = tmp_path / "project"
    project.mkdir()
    blocked = _blocked_patch(project)
    echo = dict(blocked, tool_name="Bash", tool_input={"command": "echo ok"})
    for argv in ([], ["--machine"]):
        out = _main(monkeypatch, capsys, argv, echo)
        assert out == {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
        hso = _main(monkeypatch, capsys, argv, blocked)["hookSpecificOutput"]
        assert (hso.get("permissionDecision") == "deny") == (always or bool(argv))


def test_machine_hook_always_decides(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cm, "state", lambda: "locked")
    out = _main(monkeypatch, capsys, ["--machine"], _blocked_patch(tmp_path))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_the_starter_runs_for_real_and_denies_when_haltwire_is_gone(machine, tmp_path):
    _write_old_entry()
    project = tmp_path / "project"
    project.mkdir()

    def run(payload):
        # The sandbox test interpreter has no site packages of its own.
        import pydantic
        deps = str(Path(pydantic.__file__).parents[1])
        script = "import runpy,sys; sys.path.append(sys.argv[1]); runpy.run_path(sys.argv[2])"
        done = subprocess.run([sys.executable, "-I", "-B", "-c", script, deps,
                               str(cm.starter_file())], input=json.dumps(payload),
                              capture_output=True, text=True, timeout=25)
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)["hookSpecificOutput"]

    call = _blocked_patch(project)
    assert run(call)["permissionDecision"] == "deny"
    elsewhere = tmp_path / "not-haltwire"
    elsewhere.mkdir()
    assert "permissionDecision" not in run({**call, "cwd": str(elsewhere)})
    # haltwire moved or removed: refuse, with a reason that names haltwire's check.
    cm.starter_file().write_text(cm._STARTER % repr(str(tmp_path / "gone")), encoding="utf-8")
    gone = run(call)
    assert gone["permissionDecision"] == "deny" and "fail-closed" in gone["permissionDecisionReason"]


# --- commands --------------------------------------------------------------------------

def test_commands_install_and_remove_without_touching_the_folder(machine, tmp_path):
    here = tmp_path / "here"
    here.mkdir()
    out = CliRunner().invoke(cli, ["init", str(here), "--codex-machine"])
    assert out.exit_code == 0 and "no trust step" in out.output, out.output
    assert not list(here.iterdir())
    out = CliRunner().invoke(cli, ["uninstall", str(here), "--codex-machine"])
    assert out.exit_code == 0 and "removed" in out.output


def test_command_explains_the_missing_rights(machine, monkeypatch):
    monkeypatch.setattr(cm, "is_admin", lambda: False)
    out = CliRunner().invoke(cli, ["init", "--codex-machine"])
    assert out.exit_code != 0 and "run it again" in out.output and "Traceback" not in out.output


@pytest.mark.parametrize("state, words", [("locked", "machine-wide"), ("unlocked", "NOT SAFE"),
                                          ("absent", "not checked")])
def test_status_says_whether_codex_is_checked(tmp_path, monkeypatch, state, words):
    from sandbox.connector.install import init

    init(tmp_path, claude=False, mcp=False)
    monkeypatch.setattr(cm, "state", lambda: state)
    assert words in CliRunner().invoke(cli, ["status", str(tmp_path)]).output
