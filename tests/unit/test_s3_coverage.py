"""One answer from init, status and doctor, and the coverage report. No agent is started."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import coverage, doctor, install
from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt
from sandbox.connector import machine_state as state

from .s3_fixture import machine_tree  # noqa: F401

DAY = 24 * 3600
LOCAL = {"terminal", "desktop_app", "ide_extension", "unattended", "subagents", "worktrees"}
VALUES = {"covered", "not covered", "unknown"}


class Place:
    """A project, two agents that are only files, and helpers to install hooks."""

    def __init__(self, base, monkeypatch):
        self.base, self.patch = base, monkeypatch
        self.project = base / "work"
        self.keys = base / "keys"
        self.started = []
        self.live = None
        self.bin = base / "bin"
        for folder in (self.project / ".git", self.keys, base / "home", base / "temp", self.bin):
            folder.mkdir(parents=True)
        for name, package in (("claude", "@anthropic-ai/claude-code"), ("codex", "@openai/codex")):
            (self.bin / name).write_text("not a program")
            self.version_file(name, package).parent.mkdir(parents=True)
        self.release("codex", "0.179.0")
        self.claude = (2, 1, 358)
        for key in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(key, str(base / "home"))
        monkeypatch.setenv("SANDBOX_KEY_HOME", str(self.keys))
        monkeypatch.setattr(tempfile, "tempdir", str(base / "temp"))
        monkeypatch.setattr(mi, "program", lambda name: self.bin / name)
        monkeypatch.setattr(mi, "version", lambda p: self.claude and ".".join(map(str, self.claude)))
        monkeypatch.setattr(doctor, "_program", lambda name, *_: (
            self.bin / name if name in ("claude", "codex") else None))
        monkeypatch.setattr(doctor, "_version", lambda exe, *_: self.claude)
        monkeypatch.chdir(self.project)
        real = subprocess.run

        def run(argv, **kwargs):
            self.started.append(Path(argv[0]))
            if Path(argv[0]) in (self.bin / "claude", self.bin / "codex"):
                assert self.live, "an agent was started"
                return self.live(argv, **kwargs)
            return real(argv, **kwargs)

        monkeypatch.setattr(subprocess, "run", run)

    def version_file(self, name, package):
        return self.bin / "node_modules" / package / "package.json"

    def release(self, name, version):
        assert name == "codex"
        self.version_file(name, "@openai/codex").write_text(
            json.dumps({"name": "@openai/codex", "version": version}))

    def run(self, *args, code=None):
        out = CliRunner().invoke(cli, [*args])
        assert out.exception is None or isinstance(out.exception, SystemExit), out.exc_info
        if code is not None:
            assert out.exit_code == code, out.output
        return out.output

    def machine(self, *args):
        self.run("init", "--global", *args, code=0)

    def old_hook(self, src=None):
        """What 0.1.8 to 0.1.12 wrote."""
        folder = cm.system_folders()[-1]
        folder.mkdir(exist_ok=True)
        cm.starter_file().write_text(cm._STARTER % repr(str(src or install._package_src())))
        line, windows = cm._command()
        hook = dict(type="command", command=line, timeout=120, onFailure="block")
        if windows:
            hook["commandWindows"] = windows
        cm.hooks_file().write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [hook]}]}}))

    def other_install(self):
        src = self.base / "other/src"
        for name in ("codex_adapter.py", "hook_eval.py"):
            file = src / "sandbox/connector" / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("raise SystemExit('never run this')")
        return src

    def folder(self):
        self.run("init", ".", "--no-claude", "--no-mcp", "--no-canaries", code=0)

    def doctor(self, *args, code=None):
        report = json.loads(CliRunner().invoke(cli, ["doctor", ".", "--json", *args]).stdout)
        if code is not None:
            assert report["exit_code"] == code, report["agents"]
        return report

    def agent(self, name, *args, code=None):
        return self.doctor(*args, code=code)["coverage"]["agents"][name]


@pytest.fixture
def place(machine_tree, monkeypatch):  # noqa: F811
    return Place(machine_tree, monkeypatch)


def sentences(text):
    return [line for line in text.splitlines() if line.startswith(("Claude: ", "Codex: "))]


# --- item 6: one answer --------------------------------------------------------------

@pytest.mark.parametrize("case, claude, codex", [
    ("none", "not covered", "not covered"), ("project", "covered", "unknown"),
    ("global", "covered", "covered"), ("both", "covered", "covered"),
    ("other install", "covered", "unknown")])
def test_init_status_and_doctor_print_the_same_sentence(place, case, claude, codex):
    if case in ("global", "both"):
        place.machine()
    if case == "other install":
        place.old_hook(place.other_install())
    if case in ("none", "global"):
        args = ["init", ".", "--no-claude", "--no-mcp"]
    else:
        args = ["init", ".", "--codex-hooks"]
    from_init = sentences(place.run(*args, code=0))
    assert len(from_init) == 2
    assert from_init[0].startswith(f"Claude: {claude}. ")
    assert from_init[1].startswith(f"Codex: {codex}. ")
    assert sentences(place.run("status", ".", code=0)) == from_init
    assert sentences(place.run("doctor", ".")) == from_init


def test_the_owner_is_named(place):
    other = place.other_install()
    place.old_hook(other)
    place.folder()
    old = place.agent("codex")
    assert (old["hook"], old["owner"]) == ("old machine", str(other))
    assert str(other) in old["sentence"] and "haltwire init --global" in old["sentence"]
    assert "administrator" in old["sentence"]
    place.machine()
    root, = (rt.home() / "runtime").iterdir()
    for name in ("claude", "codex"):
        new = place.agent(name)
        assert new["hook"] == "machine" and str(root) in new["owner"] and "haltwire test" in new["owner"]
        assert new["owner"] in new["sentence"]


def test_only_doctor_runs_the_complete_check(place, monkeypatch):
    place.machine()
    place.folder()
    calls = []
    monkeypatch.setattr(state, "verify", lambda agent: calls.append(agent) or ["damaged file"])
    place.run("status", ".", code=0)
    place.folder()
    assert not calls
    report = place.doctor(code=1)
    assert calls == ["claude", "codex"]
    assert report["agents"]["Claude"]["status"] == "not protected"
    assert "damaged file" in report["coverage"]["agents"]["claude"]["sentence"]


def test_a_damaged_launcher_is_not_covered_and_the_repair_is_named(place):
    """It refuses every call. `init --global` can't replace it, only the repair script can."""
    place.machine()
    place.folder()
    next(rt.home().rglob("launcher.py")).write_text("this is not python")
    texts = [sentences(place.run("status", ".", code=0)), sentences(place.run("doctor", "."))]
    assert texts[0] == texts[1] and len(texts[0]) == 2
    for text in texts[0]:
        assert "not covered" in text and f"{rt.home() / rt.REPAIR} repair" in text and "--global" not in text


def test_the_old_codex_hook_is_unknown_and_not_run_when_another_install_owns_it(place):
    place.old_hook(place.other_install())
    place.folder()
    report = place.doctor()
    assert report["agents"]["Codex"]["status"] == "unknown"
    assert not any(exe == Path(sys.executable) for exe in place.started)
    parts = [report["coverage"]["agents"]["codex"][k].values() for k in ("environments", "actions")]
    assert not [e for part in parts for e in part if e["status"] == "covered"]
    assert not (place.keys / "coverage").exists() or not list((place.keys / "coverage").glob("codex*"))
    place.old_hook()
    assert place.doctor()["agents"]["Codex"]["status"] == "protected"
    assert place.started.count(Path(sys.executable)) == 2


@pytest.mark.parametrize("fault", ["package", "starter", "extra line", "command", "python", "matcher"])
def test_an_old_hook_that_cannot_work_is_not_covered(place, fault):
    place.old_hook(place.base / "gone" if fault == "package" else None)
    place.folder()
    if fault == "starter":
        cm.starter_file().write_text("print('TOPSECRET')")
    if fault == "extra line":
        cm.starter_file().write_text(cm.starter_file().read_text() + "print('TOPSECRET')\n")
    data = json.loads(cm.hooks_file().read_text())
    group = data["hooks"]["PreToolUse"][0]
    if fault == "matcher":
        group["matcher"] = "Bash"
    for key in ("command", "commandWindows"):
        if key in group["hooks"][0]:
            line = group["hooks"][0][key]
            if fault == "command":
                line = "echo " + line
            if fault == "python":
                line = line.replace(sys.executable, sys.executable + "-gone")
            group["hooks"][0][key] = line
    cm.hooks_file().write_text(json.dumps(data))
    codex = place.agent("codex", code=1)
    assert codex["status"] == "not covered" and "TOPSECRET" not in json.dumps(codex)


def test_the_old_hook_only_checks_folders_that_were_set_up(place):
    place.old_hook()
    assert place.agent("codex")["status"] == "not covered"


def test_a_new_machine_hook_needs_no_setup(place):
    place.machine()
    report = place.doctor(code=0)
    assert {report["agents"][a]["status"] for a in ("Claude", "Codex")} == {"protected"}
    assert not (place.project / ".sandbox").exists()
    root, = (rt.home() / "runtime").iterdir()
    assert place.started.count(rt.read_python(root)) == 8  # start, refusal, read and grant lookup per agent


def test_a_machine_hook_that_answers_wrongly_is_not_covered(place, monkeypatch):
    body = "def decide(agent, raw):\n    return {'hookSpecificOutput': {'hookEventName': 'PreToolUse'}}\n"
    monkeypatch.setattr(rt, "payload", lambda *a: ("lax", {
        Path("sandbox/connector/machine_hook.py"): body.encode()}))
    place.machine()
    claude = place.agent("claude", code=1)
    assert claude["status"] == "not covered" and claude["environments"]["terminal"]["status"] != "covered"


def test_a_project_hook_of_another_install_is_unknown(place):
    place.run("init", ".", code=0)
    file = place.project / ".sandbox/session.json"
    data = json.loads(file.read_text())
    data["package_src"] = str(place.other_install())
    file.write_text(json.dumps(data))
    claude = place.agent("claude")
    assert claude["status"] == "unknown" and claude["owner"] == data["package_src"]
    shutil.copytree(data["package_src"], place.project / "src")
    data["package_src"] = str(place.project / "src")
    file.write_text(json.dumps(data))
    assert place.agent("claude")["status"] == "not covered"


# --- item 7: what switches the hook off -----------------------------------------------

def test_a_higher_ranked_source_switches_the_hook_off(place, monkeypatch):
    place.machine()
    place.folder()
    monkeypatch.setattr(mi, "higher_source", lambda: r"HKLM\SOFTWARE\Policies\ClaudeCode")
    claude = place.agent("claude", code=1)
    assert claude["status"] == "not covered"
    assert "HKLM" in claude["sentence"] and "HKLM" in claude["switched_off_by"][0]
    assert sentences(place.run("status", "."))[0] == claude["sentence"]


def test_a_higher_ranked_source_makes_a_project_hook_unknown(place, monkeypatch):
    place.run("init", ".", code=0)
    monkeypatch.setattr(mi, "higher_source", lambda: "remote policy X")
    assert place.agent("claude")["status"] == "unknown"


def test_a_managed_switch_and_an_old_claude(place):
    place.machine()
    main = mi.managed() / "managed-settings.json"
    main.write_text(json.dumps({"disableAllHooks": True}))
    claude = place.agent("claude", code=1)
    assert "disableAllHooks" in claude["switched_off_by"][0]
    main.unlink()
    place.claude = (2, 1, 294)
    claude = place.agent("claude", code=1)
    assert claude["status"] == "not covered" and "2.1.295" in claude["switched_off_by"][0]
    assert claude["environments"]["desktop_app"]["status"] == "unknown"  # may have its own version
    assert "2.1.295" in sentences(place.run("status", "."))[0]
    place.claude = None
    assert place.agent("claude", code=2)["status"] == "unknown"


def test_a_user_switch_does_not_stop_a_machine_hook(place):
    place.machine()
    place.folder()
    file = place.project / ".claude/settings.json"
    file.parent.mkdir()
    file.write_text(json.dumps({"disableAllHooks": True}))
    assert place.agent("claude")["status"] == "covered"


def test_an_open_link_of_the_chain_is_named(place, monkeypatch):
    place.machine()
    root, = (rt.home() / "runtime").iterdir()
    deep = rt.launcher.active(root) / "sandbox/other.py"
    deep.write_text("")
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == deep)
    claude = place.agent("claude", code=1)
    links = {link["link"]: link["state"] for link in claude["chain"]}
    assert links == {"settings": "locked", "launcher": "locked", "code": "not locked",
                     "dependencies": "locked", "interpreter": "locked"}
    assert str(deep) in claude["switched_off_by"][0]


# --- item 7: environments and actions --------------------------------------------------

def test_unknown_is_never_shown_as_covered(place):
    place.machine()
    report = place.doctor(code=0)
    text = place.run("doctor", ".", code=0)
    for name in ("claude", "codex"):
        agent = report["coverage"]["agents"][name]
        env = agent["environments"]
        assert set(env) == LOCAL | {"vendor_cloud"}
        assert {k for k, v in env.items() if v["status"] == "covered"} == {"terminal"}
        assert env["vendor_cloud"]["status"] == "not covered"
        assert not [a for a in agent["actions"].values() if a["status"] == "covered"]
        for entry in [*env.values(), *agent["actions"].values()]:
            assert entry["status"] in VALUES and entry["reason"] and entry["source"] in coverage.SOURCES
    details = [line for line in text.splitlines() if line.startswith("  ")]
    assert details and all(line.startswith(("  not covered: ", "  unknown: ", "  not locked: ",
                                            "  known gap: ")) for line in details)
    assert any("desktop app" in line and line.startswith("  unknown") for line in details)


def test_no_hook_means_no_environment(place):
    agent = place.agent("claude", code=1)
    assert {v["status"] for v in agent["environments"].values()} == {"not covered"}
    assert {v["status"] for v in agent["actions"].values()} == {"not covered"}


def test_known_gaps_are_listed_by_name(place):
    place.machine()
    agents = place.doctor()["coverage"]["agents"]
    assert any("whole project" in gap["name"] for gap in agents["claude"]["gaps"])
    assert any("web search" in gap["name"] for gap in agents["codex"]["gaps"])
    assert agents["codex"]["actions"]["web"]["status"] == "not covered"


def test_json_names_match_the_documented_list(place):
    place.machine()
    block = place.doctor()["coverage"]
    assert set(block) == {"format", "agents"} and block["format"] == 1
    assert set(block["agents"]) == {"claude", "codex", "gemini", "antigravity", "opencode"}
    for agent in block["agents"].values():
        assert set(agent) == {"installed", "status", "hook", "owner", "sentence", "environments",
                              "actions", "gaps", "switched_off_by", "chain", "last_verified",
                              "last_call"}
        assert set(agent["last_verified"]) == {"settings", "agent_run"}
        for run in agent["last_verified"].values():
            assert set(run) == {"status", "reason", "time", "agent_version", "haltwire_version"}
        assert set(agent["last_call"]) == {"time", "environment", "reason"}
        assert set(agent["actions"]) == {"shell", "file_read", "file_write", "search", "web", "mcp",
                                         "subagent_start"}


def test_doctor_names_mixed_coverage(monkeypatch):
    statuses = {"Claude": "protected", "Codex": "protected", "Antigravity": "not protected"}
    data = {"agents": {k: {"status": v} for k, v in statuses.items()},
            "coverage": {"agents": {k.lower(): {"installed": True} for k in statuses}},
            "exit_code": 1, "summary": "protection missing", "warnings": [], "note": "", "badge": {"state": "off"}}
    monkeypatch.setattr(doctor, "report", lambda *args: data)
    monkeypatch.setattr(coverage, "lines", lambda part: [])
    result = CliRunner().invoke(cli, ["doctor"])
    assert result.exit_code == 1
    assert result.output.splitlines()[-1] == "Result: Claude and Codex covered, Antigravity not covered"
    result = CliRunner().invoke(cli, ["doctor", "--json"])
    assert result.exit_code == 1 and json.loads(result.output) == data
