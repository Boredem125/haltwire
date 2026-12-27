"""Make the copy of a macOS framework Python independent of the original.

python.org's Python, and the one of Homebrew, load their libraries by fixed paths from their own
folder. A plain copy therefore still runs the original, which every user of the group `admin` may
be able to change without a password. Here the libraries come along, and the copy finds them
relative to itself. macOS only starts signed programs, so the changed files get a local signature.
"""
from __future__ import annotations

import posixpath
import shutil
import struct
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

from sandbox.connector.codex_machine import MachineInstallError, link

LIBRARY = {0xC, 0x20, 0x80000018, 0x8000001F, 0x80000023}  # needed, lazy, weak, passed on, upward
ID = 0xD
SEARCH = 0x8000001C
SYSTEM = ("/usr/lib/", "/System/Library/")  # sealed by macOS
NOWHERE = "/System/Library/haltwire-"  # nobody can create a folder there
CODESIGN = "/usr/bin/codesign"


def _slices(raw: bytes) -> list[int]:
    """Where a program for one processor starts. A file can hold several."""
    if raw[:4] == b"\xcf\xfa\xed\xfe":
        return [0]
    if raw[:4] not in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return []
    entry = struct.Struct(">5I" if raw[3] == 0xBE else ">2I2Q2I")
    count = struct.unpack_from(">I", raw, 4)[0]
    if not 0 < count < 32:
        raise ValueError("unexpected number of processors")
    starts = [entry.unpack_from(raw, 8 + i * entry.size)[2] for i in range(count)]
    return [start for start in starts if raw[start:start + 4] == b"\xcf\xfa\xed\xfe"]


def _commands(raw: bytes) -> Iterator[tuple[int, int, int]]:
    """(kind, start, end) of each name of a library or search path."""
    for start in _slices(raw):
        count = struct.unpack_from("<I", raw, start + 16)[0]
        at = start + 32
        for _ in range(count):
            kind, size = struct.unpack_from("<II", raw, at)
            if size < 8 or at + size > len(raw):
                raise ValueError("damaged list of libraries")
            if kind in LIBRARY or kind in (ID, SEARCH):
                offset = struct.unpack_from("<I", raw, at + 8)[0]
                if not 12 <= offset < size:
                    raise ValueError("damaged list of libraries")
                yield kind, at + offset, at + size
            at += size


def names(raw: bytes) -> list[tuple[int, str]]:
    try:
        return [(kind, raw[start:end].split(b"\0")[0].decode()) for kind, start, end in _commands(raw)]
    except struct.error as exc:
        raise ValueError("incomplete program file") from exc


def _rename(raw: bytes, new: Callable[[int, str], str]) -> bytes:
    out = bytearray(raw)
    for (kind, start, end), (_, name) in zip(list(_commands(raw)), names(raw), strict=True):
        text = new(kind, name).encode() + b"\0"
        if len(text) > end - start:
            raise ValueError(f"no room for the new place of {name}")
        out[start:end] = text.ljust(end - start, b"\0")
    return bytes(out)


def detach(base: Path, target: Path, prefix: str | None = None) -> list[Path]:
    """Copy each library of *base* that *target* needs, and let *target* use only its own.

    Returns the changed files; each needs a new signature."""
    prefix = (prefix or str(base)).rstrip("/") + "/"
    old = prefix[:-1].encode()
    nowhere = NOWHERE.encode().ljust(len(old), b"-")
    if len(nowhere) != len(old):
        raise MachineInstallError(f"no room for a new place instead of {prefix}")
    waiting = sorted(p for p in target.rglob("*") if p.is_file())
    changed = []

    def bring(relative: str) -> None:
        copied = target / relative
        if copied.exists():
            return
        copied.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base / relative, copied)
        waiting.append(copied)

    while waiting:
        path = waiting.pop()
        if link(path):
            raise MachineInstallError(f"{path} is a link")
        with path.open("rb") as file:
            if file.read(4) not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
                continue
        folder = path.parent.relative_to(target).as_posix()

        def own(kind: int, name: str, folder: str = folder) -> str:
            if ".." not in name.split("/") and name.startswith(SYSTEM):
                return name
            if name.startswith(prefix) and ".." not in name.split("/"):
                relative = name.removeprefix(prefix)
                if kind in LIBRARY:
                    bring(relative)
                return "@loader_path/" + posixpath.relpath(relative, folder)
            if kind == ID:  # only a name, nothing is loaded by it
                return name
            if name.startswith("@loader_path/"):
                inside = posixpath.normpath(posixpath.join(folder, name.removeprefix("@loader_path/")))
                if inside.split("/")[0] != "..":
                    return name
            raise ValueError(f"it needs {name}, which is outside of this Python")

        try:
            raw = path.read_bytes()
            # Other uses of the old place: OpenSSL would read settings there, and they can load code.
            new = _rename(raw, own).replace(old, nowhere)
        except (ValueError, struct.error, OSError) as exc:
            raise MachineInstallError(f"cannot make a copy of {path.name}: {exc}") from exc
        if new != raw:
            path.write_bytes(new)
            changed.append(path)
    return changed


def sign(paths: list[Path], env: dict[str, str]) -> None:
    """A local signature without a name. It only says that the file is complete."""
    if not paths:
        return
    done = subprocess.run([CODESIGN, "--force", "--sign", "-", *map(str, paths)], env=env,
                          capture_output=True, timeout=60)
    if done.returncode:
        text = done.stderr.decode("utf-8", "replace").strip()[-300:]
        raise MachineInstallError(f"cannot sign the copy of Python: {text}")
