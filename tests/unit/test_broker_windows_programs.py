"""Approved commands must find ordinary programs on Windows."""
from __future__ import annotations

import shutil
import subprocess
import sys

import pytest

from sandbox.broker.privilege_broker import PrivilegeBroker


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")
@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_powershell_finds_git_in_the_environment_approved_commands_get():
    """Before 0.1.7 PATHEXT was dropped, so every approved `git ...` failed."""
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", "git --version"],
        env=PrivilegeBroker._clean_env(), capture_output=True, text=True, timeout=25)
    assert done.returncode == 0 and "git version" in done.stdout, done.stderr


def test_pathext_is_passed_on_and_secrets_are_not(monkeypatch):
    monkeypatch.setenv("PATHEXT", ".COM;.EXE")
    monkeypatch.setenv("GEMINI_API_KEY", "secret")
    env = PrivilegeBroker._clean_env()
    assert env["PATHEXT"] == ".COM;.EXE" and "GEMINI_API_KEY" not in env


_XML = '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">{}</Objs>'


def _progress(what="Preparing modules for first use.", more="", ref=0):
    types = "".join(f"<T>System.{t}</T>" for t in ("Management.Automation.PSCustomObject", "Object"))
    kind = f'<TN RefId="0">{types}</TN>' if ref == 0 else '<TNRef RefId="0" />'
    return (f'<Obj S="progress" RefId="{ref}">{kind}<MS><I64 N="SourceId">1</I64><PR N="Record"><AV>{what}</AV>'
            f'<AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD>{more}</PR></MS></Obj>')


_PROGRESS = _progress()


@pytest.mark.parametrize(("raw", "text"), [
    ("#< CLIXML\r\n" + _XML.format(_PROGRESS), ""),
    ("#< CLIXML\n" + _XML.format(_PROGRESS + '<S S="Error">no C:\\a_x005F_b &lt;x&gt;_x000D__x000A_</S><S S="warning">w</S>'),
     "no C:\\a_b <x>\nw\n"),
    ("before\n#< CLIXML\n" + _XML.format(_PROGRESS) + "\nafter", "before\n\nafter"),
    ("#< CLIXML\n" + _XML.format(_PROGRESS + _progress("Copying", ref=1) + _progress("Copying", ref=2)),
     "Progress: Copying\n"),
    ("#< CLIXML\n" + _XML.format('<S S="Error">_x001B_[31;1mGet-Item: _x001B_[0mno_x001B_[2K x_x000D__x000A_</S>'),
     "Get-Item: no\x1b[2K x\n"),
    ("plain error", "plain error"), ("", ""),
])
def test_powershell_progress_is_not_an_error(raw, text):
    from sandbox.connector.broker import plain_stderr

    assert plain_stderr(raw) == text


@pytest.mark.parametrize("raw", [
    "#< CLIXML\n<Objs><Obj S=\"progress\">cut off",                     # no end
    "#< CLIXML\n" + _XML.format(_PROGRESS + '<Obj S="other">x</Obj>'),   # a stream we don't know
    "#< CLIXML\n" + _XML.format("loose text"),
    "#< CLIXML\n" + _XML.format(_progress(more="<S>hidden</S>")),        # something hides in the progress
    "#< CLIXML\n" + _XML.format(_PROGRESS.replace("<Nil />", "<S>hidden</S>")),
    "#< CLIXML\n" + _XML.format(_PROGRESS) + "x" * 2_000_000,           # too long to look through
    "say #< CLIXML\n" + _XML.format(_PROGRESS),                          # not at the start of a line
])
def test_what_is_not_understood_stays_as_it_is(raw):
    """Nothing a command wrote to its error output may disappear without a trace."""
    from sandbox.connector.broker import plain_stderr

    assert plain_stderr(raw) == raw


@pytest.mark.parametrize("raw", [
    "#< CLIXML\n<Objs a>" * 50_000, "#< CLIXML\n<Objs a>" + '<Obj S="progress" RefId="0">' * 30_000 + "</Objs>",
    "#< CLIXML\n<Objs " * 50_000, "#< CLIXML\n" * 80_000, "#< CLIXML\n<Objs a>" + "<S S=\"Error\">" * 50_000 + "</Objs>"])
def test_hostile_error_output_takes_no_time(raw):
    """It is read on the thread that also answers the next question."""
    import time

    from sandbox.connector.broker import plain_stderr

    start = time.process_time()
    assert plain_stderr(raw) == raw
    assert time.process_time() - start < 2


def test_only_the_output_of_powershell_is_changed(tmp_path):
    import asyncio

    from sandbox.connector.broker import FolderBroker
    from sandbox.connector.install import init

    init(tmp_path, claude=False, mcp=False)
    (tmp_path / "x").write_text("#< CLIXML\n" + _XML.format(_PROGRESS), newline="\n")
    done = asyncio.run(FolderBroker().execute({
        "kind": "command", "request_id": "r1", "command": "cat x >&2", "exec_cwd": str(tmp_path), "root": str(tmp_path),
        "tool_name": "Bash", "fp_v": 2, "script": None, "requires_dual": False}, "bob"))
    assert "CLIXML" in done["stderr"], done


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")
@pytest.mark.parametrize(("command", "code", "error"), [
    ("(Get-Acl .).Owner", 0, ""), ("Get-Item nope_x", 1, "Get-Item: Cannot find path")])
def test_the_result_of_powershell_is_readable(tmp_path, command, code, error):
    """PowerShell 7 colours its errors, also when nobody sees them on a screen."""
    import asyncio

    from sandbox.connector.broker import FolderBroker
    from sandbox.connector.install import init

    init(tmp_path, claude=False, mcp=False)
    done = asyncio.run(FolderBroker().execute({
        "kind": "command", "request_id": "r1", "command": command, "exec_cwd": str(tmp_path), "root": str(tmp_path),
        "tool_name": "PowerShell", "fp_v": 2, "script": None, "requires_dual": False}, "bob"))
    assert done["exit_code"] == code and "CLIXML" not in done["stderr"], done
    # Version 5.1 writes "Get-Item : ".
    assert done["stderr"].replace(" : ", ": ").startswith(error) and bool(done["stderr"]) == bool(error)
    assert "\x1b" not in done["stderr"]
