"""Coverage report: the saved verification, the last call, damaged files. No agent is started."""
# ruff: noqa: F811 - fixtures come from the other file
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sandbox.connector import coverage, machine_hook, sessions
from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt

from .s3_fixture import machine_tree  # noqa: F401
from .test_s3_coverage import DAY, place, sentences  # noqa: F401

# --- item 7: last verified ------------------------------------------------------------

@pytest.fixture
def verified(place):
    """A machine hook and a record that says a real agent was run."""
    place.machine()
    place.live = real_hook
    place.doctor("--live", code=0)
    place.live = None
    return place


def real_hook(argv, cwd, env, **_):
    """A stand-in for the agent: calls the real machine hook the way the agent would."""
    agent = Path(argv[0]).name
    cwd = Path(cwd)
    event = dict(session_id="12345678-1234-1234-1234-123456789abc", cwd=str(cwd))
    answers = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("SANDBOX_KEY_HOME", env["SANDBOX_KEY_HOME"])
        patch.setenv("CLAUDE_PROJECT_DIR", str(cwd))
        machine_hook.decide(agent, json.dumps(
            {**event, "hook_event_name": "SessionStart", "source": "startup"}).encode())
        for name in ("public.txt", "blocked.txt"):
            tool = (dict(tool_name="Read", tool_input={"file_path": str(cwd / name)}) if agent == "claude"
                    else dict(tool_name="Bash", tool_input={"command": "cat " + name}))
            answer = machine_hook.decide(agent, json.dumps(
                {**event, **tool, "hook_event_name": "PreToolUse", "tool_use_id": name}).encode())
            answers.append(answer["hookSpecificOutput"].get("permissionDecision"))
    assert answers[1] == "deny" and answers[0] != "deny", answers
    return subprocess.CompletedProcess(argv, 0, (cwd / "public.txt").read_bytes(), b"")


def test_a_live_run_proves_unattended_runs_and_one_action(verified):
    agents = verified.doctor(code=0)["coverage"]["agents"]
    for name, action in (("claude", "file_read"), ("codex", "shell")):
        agent = agents[name]
        assert agent["last_verified"]["agent_run"]["status"] == "covered"
        assert agent["last_verified"]["agent_run"]["time"]
        assert agent["environments"]["unattended"]["status"] == "covered"
        assert {k for k, v in agent["actions"].items() if v["status"] == "covered"} == {action}
        assert agent["actions"][action]["source"] == "tested here"


def records(place):
    files = sorted((place.keys / "coverage").glob("*.json"))
    assert files
    return files


def rewrite(place, change):
    for file in records(place):
        data = json.loads(file.read_text())
        for run in data["runs"].values():
            change(run)
        file.write_text(json.dumps(data))


@pytest.mark.parametrize("change, words", [
    ("agent", "version"), ("hook", "hook files"), ("age", "7 days"), ("future", "future"),
    ("haltwire", "haltwire"), ("machine", "another computer")])
def test_a_verification_goes_stale(verified, monkeypatch, change, words):
    if change == "agent":
        verified.claude = (2, 1, 359)
        verified.release("codex", "0.180.0")
    elif change == "hook":
        monkeypatch.setattr(rt, "payload", lambda *a: ("newer", {
            Path("sandbox/connector/machine_hook.py"): Path(rt.launcher.active(
                next((rt.home() / "runtime").iterdir())) / "sandbox/connector/machine_hook.py").read_bytes()}))
        verified.machine()
    elif change in ("age", "future"):
        when = time.time() + (-8 * DAY if change == "age" else DAY)
        rewrite(verified, lambda run: run.update(time=when))
    elif change == "haltwire":
        monkeypatch.setattr(coverage, "haltwire_version", lambda: "0.3.0")
    else:
        copy = verified.base / "copied"
        shutil.copytree(verified.keys, copy)
        monkeypatch.setenv("SANDBOX_KEY_HOME", str(copy))
    for name in ("claude", "codex"):
        agent = verified.agent(name, code=0)
        run = agent["last_verified"]["agent_run"]
        assert run["status"] == "unknown" and words in run["reason"], run
        assert agent["environments"]["unattended"]["status"] == "unknown"
        assert not [a for a in agent["actions"].values() if a["status"] == "covered"]


def test_an_old_settings_record_is_unknown_until_doctor_repeats_it(place):
    place.machine()
    place.doctor(code=0)
    rewrite(place, lambda run: run.update(time=time.time() - 8 * DAY))
    found = coverage.agent("claude", place.project)
    run = coverage.last_verified(found, "2.1.358")["settings"]
    assert run["status"] == "unknown" and "7 days" in run["reason"]
    assert place.agent("claude")["last_verified"]["settings"]["status"] == "covered"


def test_a_record_inside_the_project_is_ignored(verified, monkeypatch):
    for target in (".sandbox/coverage", "coverage", ".sandbox/keys/coverage"):
        shutil.copytree(verified.keys / "coverage", verified.project / target)
    shutil.rmtree(verified.keys / "coverage")
    assert verified.agent("claude")["last_verified"]["agent_run"]["status"] == "unknown"
    shutil.rmtree(verified.project / ".sandbox")
    # A key home inside the project, with a record that would be valid for that very folder.
    home = verified.project / "keys"
    monkeypatch.setenv("SANDBOX_KEY_HOME", str(home))
    shutil.copytree(verified.project / "coverage", home / "coverage")
    verified.keys = home
    rewrite(verified, lambda run: run.update(home=sessions._folder_id(home)))
    before = [file.read_bytes() for file in records(verified)]
    claude = verified.agent("claude")
    assert claude["status"] == "covered"
    assert {run["status"] for run in claude["last_verified"].values()} == {"unknown"}
    assert before == [file.read_bytes() for file in records(verified)]


@pytest.mark.parametrize("text", ["", "{", "[]", '{"format": 1}', '{"format":1,"runs":{"agent_run":7}}',
                                  '{"format":1,"runs":{"agent_run":{"time":"x"}}}', "[" * 100000])
def test_a_damaged_record_is_unknown(verified, text):
    for file in records(verified):
        file.write_text(text)
    assert verified.agent("claude", code=0)["last_verified"]["agent_run"]["status"] == "unknown"


def test_status_and_init_write_no_record(place):
    place.machine()
    place.folder()
    place.run("status", ".", code=0)
    assert not (place.keys / "coverage").exists()


# --- item 7: last call ------------------------------------------------------------------

def log(project, kind, when, session="s-1"):
    file = project / ".sandbox/audit" / session / "records.jsonl"
    file.parent.mkdir(parents=True, exist_ok=True)
    with file.open("a") as out:
        out.write(json.dumps({"event": "allowed", "tool": "Read", "ts": when,
                              "identity": {"agent_type": kind}}) + "\n")
    return file


def test_the_last_call_comes_from_registered_projects(place):
    place.folder()
    other = place.base / "second"
    other.mkdir()
    place.run("init", str(other), "--no-claude", "--no-mcp", "--no-canaries", code=0)
    stranger = place.base / "stranger"
    now = time.time()
    log(place.project, "claude-code", now - 500)
    log(other, "claude-code", now - 100)
    log(other, "claude-code", now + 9999)  # a wrong clock or a planted line
    log(stranger, "codex", now - 5)
    agents = place.doctor()["coverage"]["agents"]
    assert agents["claude"]["last_call"]["time"] == coverage.stamp(now - 100)
    assert agents["claude"]["last_call"]["environment"] == "unknown"
    assert agents["codex"]["last_call"]["time"] is None and agents["codex"]["last_call"]["reason"]


def test_a_plain_file_between_the_session_folders_is_passed_over(place):
    """On Linux and Mac, looking for a log below a file is another error than on Windows."""
    place.folder()
    now = time.time()
    file = log(place.project, "claude-code", now - 100)
    for number in range(20):  # a folder has no fixed order
        (file.parent.parent / f"{number}.lock").write_text("")
    assert place.agent("claude")["last_call"]["time"] == coverage.stamp(now - 100)


def test_a_log_of_another_project_does_not_count(place):
    """The folder was replaced by one with an id that this key home did not give it."""
    place.folder()
    log(place.project, "claude-code", time.time() - 5)
    (place.project / ".sandbox/workspace_id").write_text("0" * 32)
    assert place.agent("claude")["last_call"]["time"] is None


def test_a_call_in_an_automatic_project_counts(place):
    place.machine()
    before = time.time()
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("CLAUDE_PROJECT_DIR", str(place.project))
        event = dict(session_id="12345678-1234-1234-1234-123456789abc", cwd=str(place.project))
        for extra in (dict(hook_event_name="SessionStart", source="startup"),
                      dict(hook_event_name="PreToolUse", tool_name="Bash", tool_use_id="1",
                           tool_input={"command": "git status"})):
            machine_hook.decide("claude", json.dumps({**event, **extra}).encode())
    seen = place.agent("claude")["last_call"]["time"]
    assert seen and seen >= coverage.stamp(before)


def test_an_expensive_or_damaged_log_is_unknown(place, monkeypatch):
    place.folder()
    file = log(place.project, "claude-code", time.time() - 50)
    with file.open("ab") as out:
        out.write(b'{"ts": "x", "identity": 7}\n[]\n\xff\xfe\n{"torn')
    assert place.agent("claude")["last_call"]["time"]
    monkeypatch.setattr(coverage, "MAX_LOGS", 0)
    call = place.agent("claude")["last_call"]
    assert call["time"] is None and "too many" in call["reason"]


# --- faults and safety -------------------------------------------------------------------

@pytest.mark.parametrize("text", ["", "{TOPSECRET", "[]", '{"hooks": 7}', '{"hooks": {"PreToolUse": 7}}',
                                  '{"hooks": {"PreToolUse": [{"hooks": [7]}]}}', "[" * 100000])
def test_damaged_files_give_an_answer_and_no_traceback(place, text):
    place.machine()
    place.folder()
    for file in (mi.dropin(), cm.hooks_file(), place.project / ".claude/settings.json"):
        file.parent.mkdir(exist_ok=True)
        file.write_text(text)
    agents = place.doctor()["coverage"]["agents"]
    assert agents["claude"]["status"] != "covered" and agents["codex"]["status"] != "covered"
    for command in ("status", "doctor"):
        out = place.run(command, ".")
        assert "TOPSECRET" not in out and len(sentences(out)) == 2


def test_an_unreadable_file_is_not_covered(place, monkeypatch):
    place.machine()
    real = Path.read_bytes

    def denied(path):
        if path.name in ("60-haltwire.json", "active.json"):
            raise PermissionError(13, "denied")
        return real(path)

    monkeypatch.setattr(Path, "read_bytes", denied)
    assert place.agent("claude")["status"] == "not covered"


def test_a_key_home_that_cannot_be_written_only_warns(place, monkeypatch):
    place.machine()
    (place.keys / "coverage").write_text("a file, not a folder")
    report = place.doctor(code=0)
    assert report["coverage"]["agents"]["claude"]["last_verified"]["settings"]["status"] == "unknown"
    assert any("verification" in w for w in report["warnings"])


def test_no_agent_is_started_and_the_project_stays_untouched(place):
    place.run("init", ".", "--codex-hooks", code=0)
    place.started.clear()
    before = {p: p.read_bytes() for p in place.project.rglob("*") if p.is_file()}
    place.doctor()
    place.run("status", ".")
    assert {exe.stem for exe in place.started} <= {Path(sys.executable).stem, "git"}
    assert before == {p: p.read_bytes() for p in place.project.rglob("*") if p.is_file()}


def test_other_agents_have_the_same_fields_and_no_record():
    found = coverage.answer("gemini", "covered", "allow and deny verified", hook="project")
    part = coverage.details(found, None, True, ({}, ""))
    assert part["environments"]["terminal"]["status"] == "covered"
    assert part["environments"]["unattended"]["status"] == "unknown"
    assert "no record" in part["last_verified"]["settings"]["reason"]
    assert coverage.lines(part)[0] == "Gemini: covered. Allow and deny verified."


def test_status_points_to_doctor(place):
    place.machine()
    place.folder()
    lines = [x for x in place.run("status", ".", code=0).splitlines() if x.startswith("Coverage:")]
    assert len(lines) == 1 and "haltwire doctor" in lines[0]


def test_names_from_a_project_cannot_control_the_terminal():
    assert coverage.show("a\x1b[31m\nb\u202e") == "a?[31m?b?"
