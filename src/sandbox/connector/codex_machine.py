"""One Codex hook for every project on this machine (``haltwire init --codex-machine``).

Codex treats hooks in its system folder as managed: they run in every project and
need no trust step (codex-rs/hooks/src/engine/discovery.rs, HookSource::System):

    Windows  %ProgramData%\\OpenAI\\Codex\\hooks.json
    others   /etc/codex/hooks.json

That only protects anything if the agent, which runs as the user, can't change it.
So installing needs administrator rights, and the hook file, its starter and the
folders around them are writable by administrators only. Folders that already exist
with looser rights are refused, never silently taken over.

The hook has no effect in a folder without ``.sandbox/``: the adapter makes no
decision there. ``onFailure`` is "block", so if haltwire is removed while the hook
is still installed, Codex stops everything. Remove the hook first.
"""
from __future__ import annotations

import json
import os
import stat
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
    return [Path("/etc/codex")]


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
    # Administrators, SYSTEM, TrustedInstaller
    return sid in ("S-1-5-32-544", "S-1-5-18") or sid.startswith("S-1-5-80-956008885-")


def _user_can_change(path: Path) -> bool:
    """Whether the current user could edit, replace, delete or re-permission *path*."""
    if sys.platform != "win32":
        mode = path.lstat().st_mode
        return (path.lstat().st_uid == os.geteuid() != 0
                or stat.S_ISLNK(mode) or bool(mode & (stat.S_IWGRP | stat.S_IWOTH)))
    import ctypes
    from ctypes import wintypes

    create = ctypes.windll.kernel32.CreateFileW
    create.restype = wintypes.HANDLE
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    # Ask Windows for each right and close at once; nothing is modified.
    # FILE_WRITE_DATA/ADD_FILE, FILE_APPEND/ADD_SUBDIR, DELETE_CHILD, DELETE, WRITE_DAC, WRITE_OWNER
    for right in (0x2, 0x4, 0x40, 0x10000, 0x40000, 0x80000):
        handle = create(str(path), right, 0x7, None, 3, 0x02200000, None)
        if handle not in (None, wintypes.HANDLE(-1).value):
            ctypes.windll.kernel32.CloseHandle(wintypes.HANDLE(handle))
            return True
    return False


def _lock(path: Path) -> None:
    """Administrators may change *path*; everyone else may only read it."""
    if sys.platform != "win32":
        os.chown(path, 0, 0)
        path.chmod(0o755 if path.is_dir() else 0o644)
        return
    icacls = str(_system32() / "icacls.exe")
    inherit = "(OI)(CI)" if path.is_dir() else ""
    for args in (["/setowner", "*S-1-5-32-544"],
                 ["/inheritance:r", "/grant:r", f"*S-1-5-32-544:{inherit}F",
                  f"*S-1-5-18:{inherit}F", f"*S-1-5-32-545:{inherit}RX"]):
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
    if not path.exists():
        return {}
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


def _write(path: Path, text: str) -> None:
    """Replace *path* with a locked file; it is never readable half-written."""
    tmp = path.with_name(path.name + ".new")
    tmp.unlink(missing_ok=True)
    tmp.write_text(text, encoding="utf-8")
    _lock(tmp)
    os.replace(tmp, path)


def _require_admin() -> None:
    if not is_admin():
        how = ("Open a terminal with \"Run as administrator\"" if sys.platform == "win32"
               else "Use sudo")
        raise MachineInstallError(f"this changes Codex for the whole machine. {how} and run it again")


def install() -> Path:
    """Write the machine-wide hook. Administrator only; safe to run again."""
    _require_admin()
    data = _read_hooks()  # fail on a broken file before changing anything
    command, command_windows = _command()
    for folder in system_folders():
        if folder.is_symlink() or getattr(os.path, "isjunction", lambda _p: False)(folder):
            raise MachineInstallError(f"{folder} is a link; refusing to use it")
        if folder.exists():
            if not _owner_is_admin(folder):
                raise MachineInstallError(
                    f"{folder} belongs to an ordinary user, who could undo the lock. Check what is in "
                    "it, remove it or give it to Administrators, then run this again")
            _lock(folder)
        else:
            folder.mkdir()
            _lock(folder)
            # Between mkdir and the lock another program could have put a file here,
            # which its owner could still change and Codex would read as managed.
            if any(folder.iterdir()):
                raise MachineInstallError(
                    f"something was put into {folder} while it was being created; check it, "
                    "remove it and run this again")
    _write(starter_file(), _STARTER % repr(_package_src()))
    entry: dict[str, Any] = {"type": "command", "command": command,
                             "timeout": _HOOK_TIMEOUT, "onFailure": "block"}
    if command_windows:
        entry["commandWindows"] = command_windows
    hooks = data.setdefault("hooks", {})
    groups = hooks.get("PreToolUse")
    groups = groups if isinstance(groups, list) else []
    hooks["PreToolUse"] = [g for g in groups if not _is_ours(g)] + [{"hooks": [entry]}]
    _write(hooks_file(), json.dumps(data, indent=2))
    return hooks_file()


def remove() -> bool:
    """Take our entry out again. True if there was one."""
    _require_admin()
    data = _read_hooks()
    hooks = data.get("hooks", {})
    groups = hooks.get("PreToolUse")
    kept = [g for g in groups if not _is_ours(g)] if isinstance(groups, list) else []
    found = isinstance(groups, list) and len(kept) != len(groups)
    if found:
        if kept:
            hooks["PreToolUse"] = kept
        else:
            hooks.pop("PreToolUse")
        if not hooks:
            data.pop("hooks")
        # The entry goes first: a hook whose starter is missing blocks all of Codex.
        if data:
            _write(hooks_file(), json.dumps(data, indent=2))
        else:
            hooks_file().unlink()
    starter_file().unlink(missing_ok=True)
    for folder in reversed(system_folders()):
        try:
            folder.rmdir()  # only if empty
        except OSError:
            break
    return found


def state() -> str:
    """"locked", "unlocked" (installed, but this user could change it) or "absent"."""
    try:
        groups = _read_hooks().get("hooks", {}).get("PreToolUse")
        if not isinstance(groups, list) or not any(_is_ours(g) for g in groups):
            return "absent"
        paths = [*system_folders(), hooks_file(), starter_file()]
        if all(p.exists() and _owner_is_admin(p) and not _user_can_change(p) for p in paths):
            return "locked"
        return "unlocked"
    except (OSError, ValueError, MachineInstallError):
        return "absent"


__all__ = ["HooksJsonParseError", "MachineInstallError", "UnsupportedPathError",
           "install", "is_admin", "remove", "state"]
