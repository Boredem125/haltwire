"""``haltwire badge``: only our own entry in the user's Claude settings, and nothing else."""
import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import badge
from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt
from .s3_fixture import machine_tree  # noqa: F401
from .test_s3_repair import KINDS, POWERSHELL, SCRIPTS, WINDOWS, _git_tool, clean_env, link, posix, run_hidden
from .test_s3_statusline import Desk, UNKNOWN, normal

pytestmark = pytest.mark.usefixtures("machine_tree")

MINE = {"type": "command", "command": "~/my-line.sh", "padding": 0}
# Odd on purpose: order, spacing, numbers, escapes and text that a rewrite would change.
ODD = '{\r\n\t"z": 1.0,\r\n\t"unknown": {"b":[1,  2],"a":"\\u00e9 \u00e9 \u65e5\u672c"},\r\n\t"env": {}  \r\n}\r\n\r\n'


def run(*args, ok=True):
    out = CliRunner().invoke(cli, args)
    assert (out.exit_code == 0) == ok and "Traceback" not in out.output, (out.output, out.exception)
    return out.output


def install(action="init"):
    return run(action, "--global", "--only", "claude")


@pytest.fixture
def file(tmp_path):
    """The user's settings file. haltwire is installed for the machine, with the real scripts."""
    for name in ("statusline.ps1", "statusline.sh"):
        (rt.SCRIPTS / name).write_bytes((SCRIPTS / name).read_bytes())
    install()
    path = Path(os.environ["CLAUDE_CONFIG_DIR"]) / "settings.json"
    assert path.is_relative_to(tmp_path)
    path.parent.mkdir()
    return path


def script():
    return rt.home() / ("statusline.ps1" if WINDOWS else "statusline.sh")


def line(file):
    return json.loads(file.read_text("utf-8"))["statusLine"]


def write(file, data):
    file.write_text(json.dumps(data), encoding="utf-8")


# --- on and off ----------------------------------------------------------------------------

def test_on_and_off_in_a_new_file(file):
    file.parent.rmdir()
    assert badge.check() == "off" and "off" in run("badge")
    assert str(file) in run("badge", "on")
    entry = line(file)
    assert entry["type"] == "command" and entry["refreshInterval"] == (5 if WINDOWS else 2)
    assert script().as_posix() in entry["command"]
    assert badge.check() == "on" and "on" in run("badge")
    before = file.stat().st_mtime_ns
    assert "already on" in run("badge", "on")
    assert file.stat().st_mtime_ns == before
    run("badge", "off")
    assert json.loads(file.read_bytes()) == {} and badge.check() == "off"
    assert "already off" in run("badge", "off")
    assert [p.name for p in file.parent.iterdir()] == ["settings.json"]


@pytest.mark.parametrize("text", [ODD, "\ufeff" + ODD, '{"a":1}', '{"a":{"statusLine":[]}, "b":"}"}', '{ "a" : [ ] }\n'])
def test_everything_else_keeps_its_bytes(file, text):
    raw = text.encode("utf-8")
    file.write_bytes(raw)
    run("badge", "on")
    new = file.read_bytes().decode("utf-8")
    assert new.startswith(text.rstrip().removesuffix("}").rstrip())
    assert "\n" not in (new.replace("\r\n", "") if "\r\n" in text else "") and ("\r" in new) == ("\r" in text)
    data = json.loads(new.removeprefix("\ufeff"))
    assert [*data] == [*json.loads(text.removeprefix("\ufeff")), "statusLine"]
    assert badge.check() == "on"
    run("badge", "off")
    assert file.read_bytes() == raw


@pytest.mark.parametrize("empty", ["{}", "{ }", "{\n}\n"])
def test_an_empty_object(file, empty):
    file.write_text(empty)
    run("badge", "on")
    assert badge.check() == "on"
    run("badge", "off")
    assert json.loads(file.read_text()) == {}


def test_off_when_ours_stands_first_or_in_the_middle(file):
    run("badge", "on")
    ours = json.dumps(line(file))
    for text, rest in ((f'{{"statusLine": {ours}, "b": 1}}', '{"b": 1}'),
                       (f'{{"a": 0, "statusLine": {ours}, "b": 1}}', '{"a": 0, "b": 1}')):
        file.write_text(text)
        assert badge.check() == "on"
        run("badge", "off")
        assert file.read_text() == rest


def test_the_default_folder_is_dot_claude_at_home(file, tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "user"))
    run("badge", "on")
    assert "statusLine" in json.loads((tmp_path / "user/.claude/settings.json").read_bytes())
    assert not file.exists()


def test_needs_no_administrator_and_leaves_the_managed_file_alone(file, monkeypatch):
    managed = mi.dropin().read_bytes()
    monkeypatch.setattr(cm, "is_admin", lambda: False)
    run("badge", "on")
    run("badge", "off")
    assert mi.dropin().read_bytes() == managed and b"statusLine" not in managed


# --- someone else's status line --------------------------------------------------------------

@pytest.mark.parametrize("entry", [
    MINE, None, "text", {}, {"type": "command"}, {"type": "command", "command": ["x"]},
    {"type": "command", "command": "sh both.sh /opt/haltwire/statusline.sh"},
    {"type": "command", "command": "/bin/sh /opt/haltwire/statusline.sh; my-line"},
    {"type": "command", "command": "my-line | /bin/sh /opt/haltwire/statusline.sh"},
    {"type": "command", "command": "/bin/sh /home/me/statusline.sh"},
])
def test_a_foreign_status_line_is_never_touched(file, entry):
    file.write_text(json.dumps({"statusLine": entry, "b": 1}, indent=1))
    before = file.read_bytes()
    out = run("badge", "on", ok=False)
    assert "Nothing was changed" in out and json.dumps(entry) in out
    assert script().as_posix() in out and "refreshInterval" in out
    assert "Nothing was changed" in run("badge", "off")
    assert badge.check() == "other" and "other" in run("badge")
    assert file.read_bytes() == before


def test_there_is_no_flag_to_overwrite(file):
    write(file, {"statusLine": MINE})
    for flag in ("--force", "--yes", "-f", "-y"):
        assert "No such option" in run("badge", "on", flag, ok=False)
    assert line(file) == MINE


def test_control_characters_of_a_foreign_line_are_not_printed(file):
    write(file, {"statusLine": {"command": "\x1b]0;x\x07 \u202e"}})
    out = run("badge", "on", ok=False)
    assert not set(out) & {"\x1b", "\x07", "\u202e"}


# --- refused, unchanged ------------------------------------------------------------------------

@pytest.mark.parametrize("raw", [
    b"", b"{", b"[]", b"null", b'{"a":1,}', b'// x\n{"a":1}', b'{"a":"\xff"}', b'{"a":NaN}', b'{"a":1} x',
    b'{"statusLine":1,"statusLine":2}', b"[" * 200000, '{"a":1}'.encode("utf-16")])
def test_a_malformed_file_is_refused_unchanged(file, raw):
    file.write_bytes(raw)
    for action in ("on", "off"):
        assert str(file) in run("badge", action, ok=False)
    assert file.read_bytes() == raw and badge.check() == "off"
    run("badge")


@pytest.mark.parametrize("what", ["file", "folder"])
def test_a_link_is_refused(file, tmp_path, monkeypatch, what):
    run("badge", "on")
    before = file.read_bytes()
    if what == "folder":
        real = tmp_path / "real"
        file.parent.rename(real)
        link(file.parent, real)
    else:  # an ordinary Windows user can't make a link to a file
        original = cm.link
        monkeypatch.setattr(cm, "link", lambda p: p == file or original(p))
    assert "link" in run("badge", "off", ok=False)
    assert file.read_bytes() == before and badge.check() == "on"
    file.write_bytes(b"{}")
    assert "link" in run("badge", "on", ok=False)
    assert file.read_bytes() == b"{}"


def test_a_file_of_another_user_is_refused(file, monkeypatch):
    """`sudo haltwire badge on` would leave a file that the user can't change any more."""
    file.write_bytes(b"{}")
    monkeypatch.setattr(os, "geteuid", lambda: file.stat().st_uid + 1, raising=False)
    assert "another user" in run("badge", "on", ok=False)
    assert file.read_bytes() == b"{}"


def test_the_replacement_is_atomic(file, monkeypatch):
    file.write_bytes(b'{"a":1}')

    def busy(*args):
        assert file.read_bytes() == b'{"a":1}'
        raise PermissionError("busy")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", busy)
        assert "Nothing was changed" in run("badge", "on", ok=False)
    assert file.read_bytes() == b'{"a":1}' and [*file.parent.iterdir()] == [file]


def test_a_change_made_meanwhile_is_kept(file, monkeypatch):
    file.write_bytes(b'{"a":1}')
    real = os.fsync

    def meanwhile(number):
        real(number)
        file.write_bytes(b'{"a":2}')

    monkeypatch.setattr(os, "fsync", meanwhile)
    assert "again" in run("badge", "on", ok=False)
    assert file.read_bytes() == b'{"a":2}' and [*file.parent.iterdir()] == [file]


def test_a_relative_config_folder_is_refused(file, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "remote")
    assert "CLAUDE_CONFIG_DIR" in run("badge", "on", ok=False)
    assert badge.check() == "off"


# --- the machine-wide install --------------------------------------------------------------------

def test_without_the_machine_install_it_says_what_to_run(file):
    install("uninstall")
    out = run("badge", "on", ok=False)
    assert "isn't installed" in out and "haltwire init --global" in out
    assert not file.exists()


@pytest.mark.parametrize("fault", ["hook", "script gone", "script cut off", "script open to users"])
def test_a_damaged_machine_install_is_refused(file, monkeypatch, fault):
    if fault == "hook":
        mi.dropin().write_text("{")
    elif fault == "script gone":
        script().unlink()
    elif fault == "script cut off":
        script().write_bytes(script().read_bytes()[:-20])
    else:
        monkeypatch.setattr(cm, "_user_can_change", lambda p: p == script())
    assert "haltwire init --global" in run("badge", "on", ok=False)
    assert not file.exists()


def test_off_works_after_the_machine_uninstall(file):
    run("badge", "on")
    install("uninstall")
    assert badge.check() == "broken"
    run("badge", "off")
    assert badge.check() == "off"


def test_init_and_uninstall_mention_the_badge(file):
    assert install().count("haltwire badge on") == 1
    assert "badge" not in run("init", "--global", "--only", "codex")
    assert "badge" not in run("uninstall", "--global", "--only", "codex")
    assert install("uninstall").count("haltwire badge off") == 1


def test_init_that_fails_does_not_mention_the_badge(monkeypatch):
    monkeypatch.setattr(mi, "version", lambda p: "2.1.294")
    assert "badge" not in run("init", "--global", "--only", "claude", ok=False)


# --- check() -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("fault", ["script gone", "script cut off", "script open to users", "other folder", "type",
                                   "no interval", "interval too short", "interval true", "hooks off", "malformed"])
def test_ours_but_damaged_is_broken(file, monkeypatch, fault):
    run("badge", "on")
    data = json.loads(file.read_text())
    entry = data["statusLine"]
    if fault == "script gone":
        script().unlink()
    elif fault == "script cut off":
        script().write_bytes(script().read_bytes()[:-20])
    elif fault == "script open to users":
        monkeypatch.setattr(cm, "_user_can_change", lambda p: p == script())
    elif fault == "malformed":
        file.write_text(file.read_text() + "}")
    else:
        if fault == "other folder":
            entry["command"] = entry["command"].replace("Program Files", "Old Files")
        elif fault == "type":
            entry["type"] = "text"
        elif fault == "no interval":
            del entry["refreshInterval"]
        elif fault == "interval too short":
            entry["refreshInterval"] = 1
        elif fault == "interval true":
            entry["refreshInterval"] = True
        else:
            data["disableAllHooks"] = True
        write(file, data)
    assert badge.check() == "broken" and "broken" in run("badge")
    if fault in ("other folder", "type", "no interval", "interval too short", "interval true"):
        run("badge", "on")
        assert badge.check() == "on"


def test_own_additions_to_our_entry_stay(file):
    run("badge", "on")
    write(file, {"statusLine": {**line(file), "padding": 2, "refreshInterval": 30}})
    before = file.read_bytes()
    assert badge.check() == "on" and "already on" in run("badge", "on")
    assert file.read_bytes() == before
    write(file, {"statusLine": {**line(file), "refreshInterval": 1}})
    run("badge", "on")
    assert line(file)["padding"] == 2 and line(file)["refreshInterval"] > 1


def test_the_form_in_the_script_header_is_ours(file):
    command = (f'powershell -NoProfile -ExecutionPolicy Bypass -File "{script()}"' if WINDOWS
               else f"/bin/sh '{script()}'")
    write(file, {"statusLine": {"type": "command", "refreshInterval": 5, "command": command}})
    assert badge.check() == "on"


# --- the command really runs -----------------------------------------------------------------------------

def shells():
    if not WINDOWS:
        return {"sh": ["/bin/sh", "-c"]}
    return {"Git Bash": [_git_tool("bash"), "-c"], "PowerShell": [str(POWERSHELL), "-NoProfile", "-Command"]}


@pytest.mark.parametrize("shell", shells())
def test_the_command_starts_the_script_in_each_shell(file, tmp_path, shell):
    run("badge", "on")
    desk = Desk(tmp_path / "desk", KINDS[0])
    done = run_hidden([*shells()[shell], line(file)["command"]], input=json.dumps(desk.call).encode(),
                      env=clean_env(SANDBOX_KEY_HOME=str(desk.home)), cwd=desk.project)
    assert (done.returncode, done.stderr, done.stdout.decode()) == (0, b"", normal())
    assert [p.name for p in desk.project.iterdir()] == ["sub"]


def test_the_advice_for_two_status_lines_works(file, tmp_path):
    write(file, {"statusLine": MINE})
    out = run("badge", "on", ok=False)
    lines = [text[4:] for text in out.splitlines() if text.startswith("    ")]
    both = tmp_path / "both.sh"
    both.write_bytes("\n".join(lines).replace("YOUR COMMAND", "sed 's/^/mine: /'").encode() + b"\n")
    sh = _git_tool("sh")
    env = clean_env(SANDBOX_KEY_HOME=str(tmp_path / "keys"))
    env["PATH"] = str(Path(sh).parent) + os.pathsep + env["PATH"]
    done = run_hidden([sh, posix(both)], input=b'{"a": "%s \\n"}', env=env)
    assert (done.stderr, done.stdout.decode()) == (b"", UNKNOWN + 'mine: {"a": "%s \\n"}')


@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
def test_a_status_line_of_the_project_is_reported(file, tmp_path, monkeypatch, name):
    """Claude prefers it to the user's own, so the project could show a badge of its own."""
    run("badge", "on")
    project = tmp_path / "project"
    (project / ".claude").mkdir(parents=True)
    monkeypatch.chdir(project)
    assert badge.check(project) == "on"
    (project / ".claude" / name).write_text(json.dumps({"statusLine": line(file)}))
    assert badge.check(project) == "other"
    assert f".claude/{name}" in run("badge")
    (project / ".claude" / name).write_text("{")
    assert badge.check(project) == "on"


def test_doctor_reports_the_badge(file, tmp_path, monkeypatch):
    from sandbox.connector import doctor

    run("badge", "on")
    monkeypatch.setattr(doctor, "_program", lambda *_: None)
    assert doctor.report(tmp_path, False)["badge"] == {"state": "on", "reason": ""}


@pytest.mark.parametrize("command", ["haltwire badge off", "haltwire badge on", "sandbox badge"])
def test_agents_may_not_change_the_badge(tmp_path, command):
    from sandbox.connector.classify import classify
    from sandbox.connector.layout import FolderLayout
    from sandbox.connector.policy import default_policy

    result = classify("Bash", {"command": command}, default_policy(), FolderLayout(tmp_path))
    assert result.verdict == "deny", result
