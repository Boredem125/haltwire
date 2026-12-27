"""The link behind a desktop pop-up: a click opens ``haltwire watch --all`` at that question.

A link can be written by anyone, also by a web page or an agent. So it carries nothing but the id of
a request, and opening it only shows that question: a person still has to read it and press a key.

Windows only. The pop-ups of macOS and Linux are sent by tools that can't pass a click on.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from sandbox.connector.queue import valid_request_id

COMMAND = "open-question"
_KEY = r"Software\Classes\haltwire"
_LINK = re.compile(r"haltwire:(?://)?question/([^/?#]+)/?")


def link(request_id: object) -> str:
    return f"haltwire:question/{request_id}" if valid_request_id(request_id) else ""


def request_of(text: str) -> str:
    """The request id in a link, or "" for anything else."""
    found = _LINK.fullmatch(text)
    return found[1] if found and valid_request_id(found[1]) else ""


def _command_line() -> str:
    """This Python with this haltwire, or "" when it only runs with PYTHONPATH, which -I ignores."""
    import sandbox

    source = os.path.normcase(Path(sandbox.__file__).resolve().parents[1])
    extra = [os.path.normcase(Path(p).resolve()) for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]
    if source in extra or '"' in sys.executable or not os.path.isabs(sys.executable):
        return ""
    return f'"{sys.executable}" -I -m sandbox.cli.main {COMMAND} "%1"'


def register() -> bool:
    """Make links open this haltwire, for this Windows user only. Never raises."""
    from sandbox.connector.notify import mode

    if sys.platform != "win32" or mode() == "off" or not (line := _command_line()):
        return False
    import winreg

    try:
        if _registered() == line:
            return True
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _KEY) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "URL:haltwire")
            winreg.SetValueEx(key, "URL Protocol", 0, winreg.REG_SZ, "")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _KEY + r"\shell\open\command") as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, line)
        return True
    except OSError:
        return False


def unregister() -> None:
    """Take the link away again. Never raises."""
    if sys.platform != "win32":
        return
    import winreg

    for part in (r"\shell\open\command", r"\shell\open", r"\shell", ""):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _KEY + part)
        except OSError:
            pass


def _registered() -> str:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY + r"\shell\open\command") as key:
            return str(winreg.QueryValueEx(key, "")[0])
    except OSError:
        return ""


def ready() -> bool:
    """Would a click open something? Not after that haltwire was deleted."""
    if sys.platform != "win32":
        return False
    program = re.match(r'"([^"]+)"', _registered())
    return bool(program) and os.path.isfile(program[1])
