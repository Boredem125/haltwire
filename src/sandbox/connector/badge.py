"""The haltwire badge in the user's own Claude Code settings (``haltwire badge``).

Claude Code allows one ``statusLine``. This adds, repairs or removes only ours, in the user's
settings and never in the managed file: a managed status line would replace everybody's own.
The JSON text is edited in place, so everything else in the file keeps its bytes.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import tempfile
from pathlib import Path

from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_runtime as rt
from sandbox.connector import machine_state
from sandbox.connector.layout import FolderLayout

FIELD = "statusLine"
# Shorter than this and Claude cancels a slow script before it has printed (measured).
SECONDS = 5 if os.name == "nt" else 2
# The complete command. One that also runs something else belongs to the user.
OURS = re.compile(
    r"(?i:(?:[\w:./\\-]*[/\\])?powershell(?:\.exe)? -NoProfile -ExecutionPolicy Bypass -File "
    r'"([^"$`\r\n]*[/\\]haltwire[/\\]statusline\.ps1)")'
    r"|/bin/sh (?:'([^'\r\n]*/haltwire/statusline\.sh)'|([\w./-]*/haltwire/statusline\.sh))")
NAMES_US = re.compile(rb"haltwire[/\\]+statusline\.")
BLANK = re.compile(r"[ \t\r\n]*")


class BadgeError(Exception):
    """Refused, and nothing was changed."""


class OtherStatusLine(BadgeError):
    """The user has a status line that isn't ours."""

    def __init__(self, entry):
        super().__init__("there is another status line")
        self.entry = entry


def settings_file() -> Path:
    try:
        folder = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    except RuntimeError as exc:
        raise BadgeError("Can't find your home folder.") from exc
    if not folder.is_absolute():
        raise BadgeError("CLAUDE_CONFIG_DIR must be an absolute path.")
    return folder / "settings.json"


def script() -> Path:
    return rt.home() / rt.REPAIR.replace("repair", "statusline")


def entry() -> dict:
    """Our entry. The command works in Git Bash and in PowerShell; Claude uses either."""
    if os.name == "nt":
        shell = cm._system32() / "WindowsPowerShell/v1.0/powershell.exe"
        command = (f"{shell.as_posix()} -NoProfile -ExecutionPolicy Bypass "
                   f'-File "{script().as_posix()}"')
    else:
        command = shlex.join(["/bin/sh", str(script())])
    if not OURS.fullmatch(command):
        raise BadgeError(f"{script()} can't be written safely into a command.")
    return {"type": "command", "command": command, "refreshInterval": SECONDS}


def _target(value) -> str:
    """The script that *value* starts if it is our entry, else ""."""
    command = value.get("command") if isinstance(value, dict) else None
    match = OURS.fullmatch(command) if isinstance(command, str) else None
    return next(filter(None, match.groups())) if match else ""


def _script_fault() -> str:
    path = script()
    try:
        cm.chain(path)
        # Both scripts end with this line, so a file that was cut off is noticed.
        if path.read_bytes().rstrip().endswith(b"exit 0"):
            return ""
    except (OSError, cm.MachineInstallError):
        pass
    return f"{path} is missing, damaged or not protected"


def _fault(data: dict) -> str:
    """What is wrong with our entry in *data*, or ""."""
    value = data[FIELD]
    if Path(_target(value)) != script():
        return "the entry points to another haltwire folder"
    if value.get("type") != "command":
        return 'the entry needs "type": "command"'
    seconds = value.get("refreshInterval")
    if type(seconds) not in (int, float) or seconds < SECONDS:
        return f'the entry needs "refreshInterval": {SECONDS} or more'
    if data.get("disableAllHooks", False) is not False:
        return "disableAllHooks is on in the same file, and Claude then shows no status line"
    return _script_fault()


# --- the file --------------------------------------------------------------------------------

def _read(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BadgeError(f"Can't read {path}. Nothing was changed. {exc}") from exc


def _no_constant(name):
    raise ValueError(f"{name} isn't JSON")


def _parse(path: Path, raw: bytes) -> tuple[str, dict, list]:
    try:
        text = raw.decode("utf-8")
        data = json.loads(text.removeprefix("\ufeff"), parse_constant=_no_constant)
        if not isinstance(data, dict):
            raise ValueError("expected an object")
        members = _members(text)
        if [m[0] for m in members].count(FIELD) > 1:
            raise ValueError(f"{FIELD} is there twice")
    except (ValueError, RecursionError) as exc:
        raise BadgeError(f"{path} isn't valid JSON. Nothing was changed. {exc}") from exc
    return text, data, members


def _members(text: str) -> list[tuple[str, int, int]]:
    """(name, start, end) of each entry of the outer object. *text* is known to be valid."""
    decoder = json.JSONDecoder()
    found = []
    at = BLANK.match(text, text.index("{") + 1).end()
    while text[at] != "}":
        start = at
        name, at = decoder.raw_decode(text, start)
        colon = BLANK.match(text, at).end()
        _, at = decoder.raw_decode(text, BLANK.match(text, colon + 1).end())
        found.append((name, start, at))
        at = BLANK.match(text, at).end()
        if text[at] == ",":
            at = BLANK.match(text, at + 1).end()
    return found


def _place(members: list) -> int:
    return [m[0] for m in members].index(FIELD)


def _put(text: str, members: list, value: dict) -> str:
    """*text* with our entry, written the way the entries around it are written."""
    newline = "\r\n" if "\r\n" in text else "\n"
    first = text.index("{") + 1
    gap = text[first:members[0][1]] if members else newline + "  "
    indent = gap.rsplit("\n", 1)[1] if "\n" in gap else None
    new = json.dumps({FIELD: value}, indent=indent)[1:-1].strip().replace("\n", newline)
    if any(m[0] == FIELD for m in members):
        _, start, end = members[_place(members)]
        return text[:start] + new + text[end:]
    if members:
        end = members[-1][2]
        return text[:end] + "," + gap + new + text[end:]
    rest = text[first:]
    return text[:first] + gap + new + (newline if rest[0] == "}" else "") + rest


def _take_out(text: str, members: list) -> str:
    index = _place(members)
    _, start, end = members[index]
    if index:
        start = members[index - 1][2]
    elif len(members) > 1:
        end = members[1][1]
    return text[:start] + text[end:]


def _check_place(path: Path) -> None:
    """No link, and nobody else's file (`sudo` would leave one the user can't change)."""
    for item in (path.parent, path):
        if not cm.exists(item):
            continue
        if cm.link(item):
            raise BadgeError(f"{item} is a link. Nothing was changed.")
        if hasattr(os, "geteuid") and item.stat().st_uid != os.geteuid():
            raise BadgeError(f"{item} belongs to another user. Nothing was changed. "
                             "Run this as yourself, without sudo.")


def _write(path: Path, old: bytes | None, text: str) -> None:
    tmp = None
    try:
        _check_place(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix="settings.", suffix=".tmp",
                                         delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        if old is not None:
            shutil.copymode(path, tmp)
        _check_place(path)
        if _read(path) != old:
            raise BadgeError(f"{path} was just changed by another program. Run the command again.")
        os.replace(tmp, path)
    except OSError as exc:
        raise BadgeError(f"Can't write {path}. Nothing was changed. {exc}") from exc
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


# --- what the commands and doctor use ----------------------------------------------------------

def turn_on() -> bool:
    """Add or repair our entry. False if it was already in order."""
    state = machine_state.claude()
    if state == "absent":
        raise BadgeError("The badge needs haltwire for the whole machine, and that isn't installed "
                         "for Claude. As administrator run: haltwire init --global")
    if state != "locked" or _script_fault():
        raise BadgeError("The haltwire installation for the whole machine is damaged or not "
                         "locked. As administrator run: haltwire init --global")
    path = settings_file()
    raw = _read(path)
    text, data, members = _parse(path, raw if raw is not None else b"{}\n")
    old = {}
    if FIELD in data:
        old = data[FIELD]
        if not _target(old):
            raise OtherStatusLine(old)
        if not _fault(data):
            return False
    _write(path, raw, _put(text, members, {**old, **entry()}))
    return True


def turn_off() -> bool:
    """Remove our entry. False if there is no status line."""
    path = settings_file()
    raw = _read(path)
    if raw is None:
        return False
    text, data, members = _parse(path, raw)
    if FIELD not in data:
        return False
    if not _target(data[FIELD]):
        raise OtherStatusLine(data[FIELD])
    _write(path, raw, _take_out(text, members))
    return True


def _project_line(folder) -> str:
    """The project's own status line, which Claude prefers to the user's. "" if there is none."""
    root = FolderLayout.discover(folder)
    root = root.root if root else Path(folder)
    for name in ("settings.local.json", "settings.json"):
        try:
            data = json.loads((root / ".claude" / name).read_bytes())
        except (OSError, ValueError, RecursionError):
            continue
        if isinstance(data, dict) and data.get(FIELD):
            return f"this project's .claude/{name} has its own status line, which replaces yours here"
    return ""


def status(folder=None) -> tuple[str, str]:
    """(state, reason). See :func:`check`."""
    state, reason = _user_status()
    if folder is not None and state != "off" and (other := _project_line(folder)):
        return "other", other
    return state, reason


def _user_status() -> tuple[str, str]:
    raw = None
    try:
        path = settings_file()
        raw = _read(path)
        if raw is None:
            return "off", ""
        data = _parse(path, raw)[1]
    except BadgeError as exc:
        return "broken" if raw and NAMES_US.search(raw) else "off", str(exc)
    if FIELD not in data:
        return "off", ""
    if not _target(data[FIELD]):
        return "other", "your settings have another status line"
    try:
        fault = _fault(data)
    except (OSError, cm.MachineInstallError) as exc:
        fault = str(exc)
    return ("broken", fault) if fault else ("on", "")


def check(folder=None) -> str:
    """For doctor: "on", "off", "other" (someone else's status line) or "broken" (ours, but the
    script or the settings are damaged). Looks at the user's own settings file, and with *folder* at
    a status line of that project, which hides the badge."""
    return status(folder)[0]
