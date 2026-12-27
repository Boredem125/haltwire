"""System Codex hook settings, legacy starter signature and shared machine locks."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import subprocess
import sys
from pathlib import Path
from typing import Any

from sandbox.connector.codex_install import (
    _HOOK_TIMEOUT,
    HooksJsonParseError,
    UnsupportedPathError,
    _interpreter,
    _package_src,
    windows_command,
)

STARTER_NAME = "haltwire_codex_machine.py"

_STARTER = '''"""haltwire: machine-wide Codex hook. Written by `haltwire init --codex-machine`."""
import json
import os
import sys

PACKAGE_SRC = %s


def deny(why):
    sys.stdout.write(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": "SANDBOX: %%s (fail-closed)" %% why}}))
    sys.stdout.flush()
    sys.exit(0)


try:
    sys.path.insert(0, PACKAGE_SRC)
    import sandbox
    src = os.path.normcase(os.path.realpath(PACKAGE_SRC)) + os.sep
    if not os.path.normcase(os.path.realpath(sandbox.__file__)).startswith(src):
        deny("package origin mismatch")
    from sandbox.connector.codex_adapter import main
except Exception as exc:
    deny("haltwire can't be loaded: %%s" %% type(exc).__name__)
sys.exit(main(["--machine"]))
'''


class MachineInstallError(RuntimeError):
    """The machine-wide hook can't be installed or removed safely."""


class OpenPlaceError(MachineInstallError):
    """An ordinary user owns *path* or can change it."""

    def __init__(self, text: str, path: Path) -> None:
        super().__init__(text)
        self.path = path


# ---------------------------------------------------------------------------
# where things live
# ---------------------------------------------------------------------------

def _program_data() -> Path:
    """The real ProgramData folder. Not the environment variable: the agent's
    parent process could have changed that, and Codex does not read it either."""
    import ctypes
    from ctypes import wintypes

    class Guid(ctypes.Structure):
        _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD), ("c", wintypes.WORD),
                    ("d", ctypes.c_ubyte * 8)]

    # FOLDERID_ProgramData {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}
    folder = Guid(0x62AB5D82, 0xFDC1, 0x4DC3,
                  (ctypes.c_ubyte * 8)(0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97))
    out = ctypes.c_wchar_p()
    if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(folder), 0, None, ctypes.byref(out)):
        raise MachineInstallError("Windows did not give the ProgramData folder")
    try:
        return Path(str(out.value))
    finally:
        ctypes.windll.ole32.CoTaskMemFree(out)


def program_files() -> Path:
    import ctypes

    buf = ctypes.create_unicode_buffer(32768)
    # CSIDL_PROGRAM_FILES
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x26, None, 0, buf) or not buf.value:
        raise MachineInstallError("Windows did not give the Program Files folder")
    return Path(buf.value)


def _system32() -> Path:
    """System32, asked from Windows. This runs as administrator, and a user's own
    program can change SystemRoot in the user's environment to point elsewhere."""
    import ctypes

    buf = ctypes.create_unicode_buffer(32768)
    size = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < size < len(buf):
        raise MachineInstallError("Windows did not give its system folder")
    return Path(buf.value)


def system_folders() -> list[Path]:
    """The folders that must be locked, outermost first. The last one holds both files."""
    if sys.platform == "win32":
        base = _program_data() / "OpenAI"
        return [base, base / "Codex"]
    return [Path("/private/etc/codex" if sys.platform == "darwin" else "/etc/codex")]


def hooks_file() -> Path:
    return system_folders()[-1] / "hooks.json"


def starter_file() -> Path:
    return system_folders()[-1] / STARTER_NAME


# ---------------------------------------------------------------------------
# rights
# ---------------------------------------------------------------------------

def is_admin() -> bool:
    if sys.platform == "win32":
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def _owner_is_admin(path: Path) -> bool:
    """The owner can always change the rights, so it must not be an ordinary user."""
    if sys.platform != "win32":
        return path.lstat().st_uid == 0
    import ctypes
    from ctypes import wintypes

    advapi, kernel = ctypes.windll.advapi32, ctypes.windll.kernel32
    owner, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    if advapi.GetNamedSecurityInfoW(wintypes.LPCWSTR(str(path)), 1, 1, ctypes.byref(owner),
                                    None, None, None, ctypes.byref(descriptor)):
        return False
    try:
        text = ctypes.c_wchar_p()
        if not advapi.ConvertSidToStringSidW(owner, ctypes.byref(text)):
            return False
        sid = str(text.value)
        kernel.LocalFree(text)
    finally:
        kernel.LocalFree(descriptor)
    return sid in TRUSTED


# Administrators, SYSTEM, TrustedInstaller
TRUSTED = ("S-1-5-32-544", "S-1-5-18",
           "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")


def _user_can_change(path: Path) -> bool:
    """Check grants to ordinary users even when the installer is elevated."""
    if sys.platform != "win32":
        return bool(path.lstat().st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    return _writable_acl(path, 0x500D0156)


def _writable_acl(path, rights):
    import ctypes as c
    from ctypes import wintypes

    advapi, kernel = c.windll.advapi32, c.windll.kernel32
    acl, descriptor = c.c_void_p(), c.c_void_p()
    if advapi.GetNamedSecurityInfoW(wintypes.LPCWSTR(str(path)), 1, 4, None, None,
                                    c.byref(acl), None, c.byref(descriptor)):
        return True
    try:
        if not acl.value:
            return True
        count = c.c_ushort.from_address(acl.value + 4).value
        for index in range(count):
            ace = c.c_void_p()
            if not advapi.GetAce(acl, index, c.byref(ace)):
                return True
            kind, flags = c.string_at(ace, 2)
            if flags & 8 or kind == 1:  # inherit-only or deny
                continue
            if kind != 0:  # unsupported ACE
                return True
            if c.c_uint32.from_address(ace.value + 4).value & rights:
                text = c.c_wchar_p()
                if not advapi.ConvertSidToStringSidW(c.c_void_p(ace.value + 8), c.byref(text)):
                    return True
                sid = text.value
                kernel.LocalFree(text)
                if sid not in TRUSTED:
                    return True
        return False
    finally:
        kernel.LocalFree(descriptor)


def link(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def check(path, *, ancestor=False):
    if link(path):
        raise MachineInstallError(f"{path} is a link")
    if not _owner_is_admin(path):
        raise OpenPlaceError(f"{path} belongs to an ordinary user", path)
    if _user_can_change(path):
        # Some system ancestors allow creation of siblings, but never replacement.
        if not (ancestor and os.name == "nt" and not _writable_acl(path, 0x500D0040)):
            raise OpenPlaceError(f"ordinary users can change {path}", path)


def chain(path):
    if not path.is_absolute() or ".." in path.parts:
        raise MachineInstallError(f"unsafe path {path}")
    for parent in reversed(path.parents):
        check(parent, ancestor=True)
    check(path)


def ensure(folder):
    if exists(folder):
        chain(folder)
        if not folder.is_dir():
            raise MachineInstallError(f"expected directory {folder}")
        return
    for parent in reversed(folder.parents):
        check(parent, ancestor=True)
    folder.mkdir()
    if link(folder):
        raise MachineInstallError(f"{folder} is a link")
    _lock(folder)
    if any(folder.iterdir()):
        raise MachineInstallError(f"something was put into {folder} while it was being created")
    check(folder)


def _lock_steps(folder: bool) -> tuple[list[str], ...]:
    """What icacls has to do, one call each."""
    inherit = "(OI)(CI)" if folder else ""
    # /inheritance:r keeps entries that aren't marked as inherited, and Windows Server doesn't
    # mark all of them. /reset first removes every entry that is not the parent's.
    return (["/setowner", "*S-1-5-32-544"], ["/reset"],
            ["/inheritance:r", "/grant:r", f"*S-1-5-32-544:{inherit}F",
             f"*S-1-5-18:{inherit}F", f"*S-1-5-32-545:{inherit}RX"])


def how_to_lock(path: Path) -> list[str]:
    """The commands with which an administrator does what :func:`_lock` does."""
    folder = path.is_dir()
    if sys.platform != "win32":
        import shlex

        name = shlex.quote(str(path))
        return [f"sudo chown 0:0 {name}", f"sudo chmod {'755' if folder else '644'} {name}"]
    # All in quotes: PowerShell reads brackets without them as code.
    return [" ".join([f'icacls "{path}"', *(f'"{part}"' for part in step)]) for step in _lock_steps(folder)]


def _lock(path: Path) -> None:
    """Administrators may change *path*; everyone else may only read it."""
    if sys.platform != "win32":
        os.chown(path, 0, 0)
        path.chmod(0o755 if path.is_dir() else 0o644)
        return
    icacls = str(_system32() / "icacls.exe")
    for args in _lock_steps(path.is_dir()):
        done = subprocess.run([icacls, str(path), *args], capture_output=True, text=True)  # noqa: S603
        if done.returncode != 0:
            raise MachineInstallError(
                f"could not lock {path}: {(done.stderr or done.stdout).strip()[:200]}")


# ---------------------------------------------------------------------------
# install, remove, check
# ---------------------------------------------------------------------------

def _command() -> tuple[str, str | None]:
    """(command, commandWindows) that start the locked starter."""
    if sys.platform == "win32":
        line = windows_command(_interpreter(), str(starter_file()))
        return line, line
    import shlex

    return f"{shlex.quote(_interpreter())} -I {shlex.quote(str(starter_file()))}", None


def _read_hooks() -> dict[str, Any]:
    path = hooks_file()
    if not exists(path):
        return {}
    chain(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HooksJsonParseError(f"cannot read {path}: {exc}. Fix or remove it first") from exc
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
        raise HooksJsonParseError(f"{path} does not have the expected layout. Fix or remove it first")
    return data


def _is_ours(group: Any) -> bool:
    hooks = group.get("hooks") if isinstance(group, dict) else None
    return isinstance(hooks, list) and any(
        isinstance(h, dict) and STARTER_NAME in str(h.get("command", "")) for h in hooks)


def _write(path: Path, text: str, *, executable=False) -> None:
    chain(path.parent)
    raw = text.encode("utf-8")
    if exists(path):
        check(path)
        if path.read_bytes() == raw:
            return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, suffix=".new") as out:
        tmp = Path(out.name)
        out.write(raw)
    try:
        _lock(tmp)
        if executable and os.name != "nt":
            tmp.chmod(0o755)
        check(tmp)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def _require_admin() -> None:
    if not is_admin():
        how = ("Open a terminal with \"Run as administrator\"" if sys.platform == "win32"
               else "Use sudo")
        raise MachineInstallError(f"this changes Codex for the whole machine. {how} and run it again")


EVENTS = ("SessionStart", "PreToolUse")


def ours(entry):
    line = str(entry.get("command", "")).replace("\\", "/")
    return STARTER_NAME in line or ("/haltwire/runtime/" in line and "/launcher.py" in line)


def legacy(data):
    """An entry of 0.1.8 to 0.1.12: our starter for PreToolUse, and nothing newer."""
    entries = [item for event in EVENTS for group in data.get("hooks", {}).get(event, [])
               for item in group["hooks"] if ours(item)]
    return bool(entries) and all(STARTER_NAME in str(item.get("command", "")) for item in entries)


def edit(data, entry=None):
    hooks = data.setdefault("hooks", {})
    found = False
    for event in EVENTS:
        groups = hooks.get(event, [])
        if not isinstance(groups, list):
            raise HooksJsonParseError(f"invalid {event}")
        kept = []
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                raise HooksJsonParseError(f"invalid {event} group")
            if not all(isinstance(item, dict) for item in group["hooks"]):
                raise HooksJsonParseError(f"invalid {event} handler")
            remaining = [item for item in group["hooks"] if not ours(item)]
            if len(remaining) == len(group["hooks"]):
                kept.append(group)
            else:
                found = True
                if remaining:
                    kept.append(dict(group, hooks=remaining))
        if entry:
            kept.append({"hooks": [entry]})
        if kept:
            hooks[event] = kept
        elif groups:
            del hooks[event]
    if not hooks:
        data.pop("hooks")
    return found


def preflight():
    for path in [*system_folders(), hooks_file(), starter_file()]:
        if exists(path):
            chain(path)
    edit(_read_hooks())


def install(entry=None) -> Path:
    _require_admin()
    preflight()
    if entry is None:
        from sandbox.connector.machine_install import install_agent
        return install_agent("codex", False, print)
    for folder in system_folders():
        ensure(folder)
    data = _read_hooks()
    edit(data, entry)
    _write(hooks_file(), json.dumps(data, indent=2))
    return hooks_file()


def remove() -> bool:
    _require_admin()
    preflight()
    data = _read_hooks()
    found = edit(data)
    if found:
        if data:
            _write(hooks_file(), json.dumps(data, indent=2))
        else:
            hooks_file().unlink()
    if exists(starter_file()) and starter_file().read_text("utf-8").startswith(_STARTER.splitlines()[0]):
        starter_file().unlink()
    for folder in reversed(system_folders()):
        try:
            folder.rmdir()
        except OSError:
            break
    return found


def state() -> str:
    from sandbox.connector.machine_state import codex
    return codex()
