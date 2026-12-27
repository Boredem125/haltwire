"""Windows gives a program from the Microsoft Store a private copy of AppData: a new file goes there when
the nearest folder that exists is there too, as `AppData\\Local` always is. The machine-wide hook is an
ordinary program and never sees those files. A project that `init` registered would be unknown to it.

So a command that runs in the Python of the Store moves private files to the real key home first. From
then on that folder exists only in the real place, and Windows writes there. Every command checks that.
"""
from __future__ import annotations

import ctypes
import filecmp
import os
import time
import uuid
from pathlib import Path

ASIDE = "from-store"  # in the key home: private files with the name of a real one
MOVING = "-moving"  # the private folder while its files are on the way
ADVICE = ("Windows hides the files of the Microsoft Store Python from haltwire's hook. Install Python from "
          "python.org (or run `uv python install 3.12`) and install haltwire again with it.")
STAYED = ("Could not move all haltwire files out of the private folder of the Microsoft Store Python. Nothing is "
          "lost. If a file is in use, close other haltwire windows and agent sessions. Then run this command again.")


class StorePythonError(RuntimeError):
    """This command must not go on: the hook would not see what it writes."""


def package() -> str:
    """The family name of the package this process runs in, or ""."""
    if os.name != "nt":
        return ""
    size = ctypes.c_uint32(0)
    ask = ctypes.WinDLL("kernel32").GetCurrentPackageFamilyName
    if ask(ctypes.byref(size), None) != 122:  # ERROR_INSUFFICIENT_BUFFER: there is a name
        return ""
    name = ctypes.create_unicode_buffer(size.value)
    return name.value if ask(ctypes.byref(size), name) == 0 else ""


def private(home: Path, family: str) -> Path | None:
    """Where Windows puts files of this package that are meant for *home*. None: not redirected."""
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return None
    for variable, name in (("LOCALAPPDATA", "Local"), ("APPDATA", "Roaming")):
        base = os.environ.get(variable)
        try:
            if base:
                return Path(local) / "Packages" / family / "LocalCache" / name / home.relative_to(base)
        except ValueError:
            continue
    return None


def private_homes(home: Path) -> list[Path]:
    """The private copies of the key home that a Store Python on this computer has or could have."""
    local = os.environ.get("LOCALAPPDATA")
    if os.name != "nt" or not local:
        return []
    try:
        names = [name for name in os.listdir(Path(local) / "Packages")
                 if name.lower().startswith("pythonsoftwarefoundation.")]
    except OSError:
        return []
    found = [copy for name in names if (copy := private(home, name))]
    return found + [copy.with_name(copy.name + MOVING) for copy in found]


def redirected(home: Path) -> bool:
    """Try it: does a new file in the key home land in the private copy?"""
    probe = home / f".probe-{uuid.uuid4().hex}"
    try:
        probe.write_bytes(b"")
        return os.path.normcase(probe.resolve()) != os.path.normcase(home.resolve() / probe.name) or (
            "\\localcache\\" in str(probe.resolve()).lower() and "\\localcache\\" not in str(home).lower())
    except OSError:
        return False  # not writable: the command itself says so
    finally:
        probe.unlink(missing_ok=True)


def long(path: Path) -> str:
    """Backups lie deep: a longer folder name can pass the 260 characters Windows allows otherwise."""
    text = os.path.abspath(path)
    return "\\\\?\\" + text if os.name == "nt" and not text.startswith("\\\\") else text


def move(source: Path, home: Path) -> list[str]:
    """What could not be moved, and why. A real file is never replaced: the hook has used that one."""
    source, home = Path(long(source)), Path(long(home))
    aside = home / ASIDE / f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    problems = []
    for folder, _, files in os.walk(source, topdown=False):
        rel = Path(folder).relative_to(source)
        for name in files:
            file, target = Path(folder) / name, home / rel / name
            try:
                if os.path.lexists(target):
                    if target.is_file() and filecmp.cmp(file, target, shallow=False):
                        file.unlink()
                        continue
                    target = aside / rel / name
                target.parent.mkdir(parents=True, exist_ok=True)
                os.rename(file, target)
            except FileNotFoundError:
                continue  # another command moved it
            except OSError as exc:
                problems.append(f"{rel / name}: {exc.strerror or exc}")
        try:
            os.rmdir(folder)
        except FileNotFoundError:
            pass
        except OSError as exc:
            problems.append(f"{rel}: {exc.strerror or exc}")
    return problems


def make_outside(folder: Path) -> None:
    """Create a folder in the real AppData. Only a program outside the package can: cmd.exe is one, the
    Python of the Store gets its package back wherever it is started."""
    from ctypes import wintypes as w

    class Startup(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("texts", ctypes.c_void_p * 3), ("numbers", w.DWORD * 8),
                    ("words", w.WORD * 2), ("handles", ctypes.c_void_p * 4), ("attributes", ctypes.c_void_p)]

    class Process(ctypes.Structure):
        _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.c_size_t, ctypes.c_void_p,
                                                 ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
    size = ctypes.c_size_t(0)
    kernel.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    attributes = ctypes.create_string_buffer(size.value)
    # PROC_THREAD_ATTRIBUTE_DESKTOP_APP_POLICY, PROCESS_CREATION_DESKTOP_APP_BREAKAWAY_ENABLE_PROCESS_TREE
    policy = w.DWORD(1)
    if not (kernel.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size))
            and kernel.UpdateProcThreadAttribute(attributes, 0, 0x00020012, ctypes.byref(policy),
                                                 ctypes.sizeof(policy), None, None)):
        raise ctypes.WinError(ctypes.get_last_error())
    system = ctypes.create_unicode_buffer(300)
    kernel.GetSystemDirectoryW(system, 300)
    line = ctypes.create_unicode_buffer(f'"{system.value}\\cmd.exe" /d /v:off /c mkdir "{folder}"')
    start, made = Startup(cb=ctypes.sizeof(Startup), attributes=ctypes.addressof(attributes)), Process()
    # EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW
    if not kernel.CreateProcessW(None, line, None, None, False, 0x08080000, None, None,
                                 ctypes.byref(start), ctypes.byref(made)):
        raise ctypes.WinError(ctypes.get_last_error())
    kernel.WaitForSingleObject(made.process, 20000)
    kernel.CloseHandle(made.thread)
    kernel.CloseHandle(made.process)


def hook_is_installed() -> bool:
    from sandbox.connector import machine_runtime

    return (machine_runtime.home() / "install.json").exists()


def settle(needed: bool = False) -> None:
    """Call it before a command reads or writes the key home. Costs nothing in an ordinary Python.

    Without the machine-wide hook a project works with private files too, because its own hook runs in the
    same Python. So a failure stops the command only if that hook is installed, or about to be (*needed*)."""
    try:
        _settle()
    except StorePythonError:
        if needed or hook_is_installed():
            raise


def link_in(source: Path) -> Path | None:
    """The first link at or below *source*. haltwire makes none there."""
    if source.is_symlink() or source.is_junction():
        return source
    for folder, folders, files in os.walk(long(source)):
        for name in folders + files:
            path = Path(folder) / name
            if path.is_symlink() or path.is_junction():
                return source / path.relative_to(long(source))
    return None


def _settle() -> None:
    family = package()
    if not family:
        return
    from sandbox.connector import keyhome

    home = keyhome.key_home_root()
    hidden = private(home, family) if home else None
    if home is None or hidden is None:
        return
    moving = hidden.with_name(hidden.name + MOVING)
    for folder in (hidden, moving):
        if found := link_in(folder):
            raise StorePythonError(f"{found} is a link to another folder or file. haltwire never makes one there, so "
                                   "it moves nothing. Find out who made it, delete the link and run this again.")
    try:
        if hidden.exists() and not moving.exists():
            os.rename(hidden, moving)  # from here on Windows shows and uses the real folder
        if not home.exists():
            make_outside(home)
            keyhome._secure_new_root(home)
        if redirected(home):
            if moving.exists():  # put them back, where this Python finds them
                move(moving, hidden)
            raise StorePythonError(ADVICE)
        # Twice: an older command may have written to the private folder during an unfinished move.
        problems = [text for folder in (moving, hidden) if folder.exists() for text in move(folder, home)]
    except OSError as exc:
        raise StorePythonError(f"{STAYED} ({exc})") from exc
    if problems:
        raise StorePythonError(f"{STAYED}\nFirst of {len(problems)}: {problems[0]}")
