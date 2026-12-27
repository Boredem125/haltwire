"""The status line scripts with the status file that the real hook wrote.

On Windows the hook writes Windows paths, which statusline.sh refuses. For it the test writes the
same file again with the paths Git Bash uses.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sandbox.connector import keyhome, machine_install, machine_runtime, worktrees
from sandbox.connector.policy import load_policy, save_policy
from tests.unit.test_s3_machine_hook import SID, decide, event, start
from tests.unit.test_s3_repair import KINDS, WINDOWS, posix
from tests.unit.test_s3_statusline import EVIL, FROZEN, UNKNOWN, Desk, normal


@pytest.fixture(params=KINDS)
def kind(request):
    return request.param


def ask_claude(kind, tmp_path, project, sid=SID):
    """Start the script with the status file the hook wrote, and return its line."""
    home = keyhome.key_home_root()
    if kind == "sh" and WINDOWS:  # the hook writes Windows paths here, and the sh script refuses them
        file = home / "status" / f"{sid}.json"
        home = tmp_path / "posix keys"
        (home / "status").mkdir(parents=True, exist_ok=True)
        data = json.loads(file.read_text(encoding="utf-8"))
        for key in ("root", "pending_dir", "hook_file"):
            data[key] = posix(data[key])
        data["freeze_files"] = [posix(f) for f in data["freeze_files"]]
        (home / "status" / file.name).write_text(json.dumps(data, indent=2), encoding="utf-8")
    path = str if kind == "ps1" else posix
    call = {"session_id": sid, "cwd": path(project), "workspace": {"project_dir": path(project)}}
    return Desk.run(SimpleNamespace(kind=kind, path=path, home=home, call=call))


@pytest.fixture
def hooked(tmp_path, monkeypatch):
    """A folder nobody set up, and the hook entry of `init --global` in a throwaway place."""
    managed = tmp_path / "managed"
    monkeypatch.setattr(machine_install, "managed", lambda: managed)
    drop = machine_install.dropin()
    drop.parent.mkdir(parents=True)
    runtime = tmp_path / "haltwire" / "runtime" / "py"
    drop.write_text(json.dumps(machine_install.settings(
        machine_runtime.handler("claude", runtime, runtime / "python")), indent=2), encoding="utf-8")
    projects = [tmp_path / "Projekt \u00e9", tmp_path / "other"]
    for project in projects:
        project.mkdir()
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(projects[0]))
    return projects


def change_policy(layout, **change):
    policy = load_policy(layout.policy_file)
    for key, value in change.items():
        setattr(policy, key, value)
    save_policy(policy, layout.policy_file)


def test_status_reports_hook_wait_limit(hooked):
    layout = start(hooked[0])
    file = keyhome.key_home_root() / "status" / f"{SID}.json"
    assert json.loads(file.read_bytes())["wait_seconds"] == 55
    change_policy(layout, escalation_timeout_seconds=7)
    start(hooked[0], source="clear")
    assert json.loads(file.read_bytes())["wait_seconds"] == 7


@pytest.mark.timeout(180)  # a dozen script starts
def test_the_real_hook_and_the_real_script(kind, tmp_path, hooked, monkeypatch):
    project, other = hooked

    def show(where=project, sid=SID):
        return ask_claude(kind, tmp_path, where, sid)

    layout = start(project)
    assert show() == normal("solo", 0)
    denied = event(project, tool_name="Write", tool_input={"file_path": ".sandbox/x"})
    for number in range(2):
        decide("claude", {**denied, "tool_use_id": f"w{number}"})
    assert show() == normal("solo", 2)

    # A question that waits in haltwire's own queue.
    change_policy(layout, native_prompt=False, escalation_timeout_seconds=0)
    decide("claude", event(project, tool_use_id="q", tool_input={"command": "curl -s https://example.invalid"}))
    waiting = show()
    assert waiting == normal("solo", 3).replace("0 pending", "1 pending")

    # A session of another project has its own badge, and neither is shown in the other's place.
    second = SID[:-1] + "2"
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(other))
    start(other, session_id=second)
    assert show(other, second) == normal("solo", 0)
    assert show(other, SID) == show(project, second) == UNKNOWN
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(project))

    # /clear starts the count again. A question that nobody answered stays open.
    layout = start(project, source="clear")
    assert show() == normal("solo", 0).replace("0 pending", "1 pending")
    question, = layout.pending_dir.glob("*.json")
    question.unlink()
    assert show() == normal("solo", 0)

    drop = machine_install.dropin()
    installed = drop.read_bytes()
    drop.write_text(json.dumps(machine_install.settings({"type": "command", "command": "someone else's"})))
    assert show() == UNKNOWN
    drop.unlink()
    assert show() == UNKNOWN
    drop.write_bytes(installed)
    assert show() == normal("solo", 0)

    worktrees.freeze(layout, {"reason": EVIL})
    assert show() == FROZEN


@pytest.mark.parametrize("name", [None, "", EVIL], ids=["missing", "empty", "text"])
def test_the_real_hook_with_a_policy_that_names_no_template(kind, tmp_path, hooked, name):
    layout = start(hooked[0])
    data = json.loads(layout.policy_file.read_text(encoding="utf-8"))
    del data["preset"]
    if name is not None:
        data["preset"] = name
    layout.policy_file.write_text(json.dumps(data), encoding="utf-8")
    start(hooked[0])
    assert ask_claude(kind, tmp_path, hooked[0]) == normal("custom", 0)
