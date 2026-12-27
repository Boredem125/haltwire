"""A copy of python.org's Python for macOS must not load anything from the original folder.

The files here are the smallest that have the structure of a real program for macOS."""
from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from sandbox.connector import machine_framework as mf
from sandbox.connector.codex_machine import MachineInstallError

BASE = "/Library/Frameworks/Python.framework/Versions/3.12"
LOAD, WEAK, ID, RPATH = 0xC, 0x80000018, 0xD, 0x8000001C


def thin(*commands: tuple[int, str]) -> bytes:
    body = b""
    for kind, name in commands:
        start = 12 if kind == RPATH else 24
        text = name.encode() + b"\0"
        text += b"\0" * (-(start + len(text)) % 8)
        body += struct.pack("<III", kind, start + len(text), start).ljust(start, b"\1") + text
    return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, len(commands), len(body), 0, 0) + body + b"code"


def fat(*parts: bytes) -> bytes:
    offset, table, body = 4096, b"", b""
    for part in parts:
        table += struct.pack(">5I", 0x0100000C, 0, offset + len(body), len(part), 12)
        body += part.ljust(4096, b"\0")
    return (b"\xca\xfe\xba\xbe" + struct.pack(">I", len(parts)) + table).ljust(4096, b"\0") + body


@pytest.fixture
def place(tmp_path):
    base, target = tmp_path / "base", tmp_path / "copy"

    def write(root: Path, name: str, raw: bytes) -> Path:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    crypto = thin((ID, f"{BASE}/lib/libcrypto.3.dylib"), (LOAD, "/usr/lib/libSystem.B.dylib"))
    write(base, "Python", fat(thin((ID, f"{BASE}/Python")), thin((ID, f"{BASE}/Python"))))
    write(base, "lib/libcrypto.3.dylib", crypto)
    write(base, "lib/libssl.3.dylib", thin((ID, f"{BASE}/lib/libssl.3.dylib"),
                                           (LOAD, f"{BASE}/lib/libcrypto.3.dylib")))
    write(target, "bin/python3.12", fat(thin((LOAD, f"{BASE}/Python")), thin((LOAD, f"{BASE}/Python"))))
    write(target, "lib/python3.12/lib-dynload/_ssl.so", thin((WEAK, f"{BASE}/lib/libssl.3.dylib")))
    write(target, "lib/python3.12/os.py", BASE.encode())
    return base, target, write


def names(path: Path) -> list[str]:
    return [name for _, name in mf.names(path.read_bytes())]


def test_every_library_comes_along_and_is_found_from_the_copy(place):
    base, target, _ = place
    changed = mf.detach(base, target, prefix=BASE)
    assert names(target / "bin/python3.12") == ["@loader_path/../Python"] * 2
    assert names(target / "lib/python3.12/lib-dynload/_ssl.so") == ["@loader_path/../../libssl.3.dylib"]
    assert names(target / "lib/libssl.3.dylib")[1] == "@loader_path/libcrypto.3.dylib"
    assert "/usr/lib/libSystem.B.dylib" in names(target / "lib/libcrypto.3.dylib")
    assert {p.name for p in changed} == {"python3.12", "_ssl.so", "Python", "libssl.3.dylib", "libcrypto.3.dylib"}
    for path in changed:
        assert BASE.encode() not in path.read_bytes()


def test_nothing_but_the_names_changes(place):
    base, target, _ = place
    path = target / "bin/python3.12"
    before = path.read_bytes()
    mf.detach(base, target, prefix=BASE)
    after = path.read_bytes()
    assert len(after) == len(before)
    assert after.replace(b"@loader_path/../Python".ljust(len(BASE) + 7, b"\0"), f"{BASE}/Python".encode()) == before
    assert (target / "lib/python3.12/os.py").read_bytes() == BASE.encode()


def test_the_original_is_not_touched(place):
    base, target, _ = place
    before = {p: p.read_bytes() for p in base.rglob("*") if p.is_file()}
    mf.detach(base, target, prefix=BASE)
    assert {p: p.read_bytes() for p in base.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("name", [
    "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", "@rpath/libssl.3.dylib", "@executable_path/x.dylib",
    "libssl.3.dylib", "@loader_path/../../../../outside.dylib", f"{BASE}/../../../other.dylib",
    "/usr/lib/../../tmp/x.dylib"])
def test_a_library_from_elsewhere_is_refused(place, name):
    base, target, write = place
    write(target, "lib/python3.12/lib-dynload/_ssl.so", thin((LOAD, name)))
    with pytest.raises(MachineInstallError, match="outside"):
        mf.detach(base, target, prefix=BASE)


def test_a_search_path_outside_is_refused(place):
    base, target, write = place
    write(target, "lib/python3.12/lib-dynload/_ssl.so", thin((RPATH, "/opt/homebrew/lib")))
    with pytest.raises(MachineInstallError, match="outside"):
        mf.detach(base, target, prefix=BASE)


def test_a_new_name_that_does_not_fit_is_refused(place):
    base, target, write = place
    (base / "P").write_bytes(b"x")
    short = "/Library/" + "f" * 18
    write(target.parent / "other", "a/b/c/d/e/f/g/x.so", thin((LOAD, short + "/P")))
    with pytest.raises(MachineInstallError, match="room"):
        mf.detach(base, target.parent / "other", prefix=short)
    with pytest.raises(MachineInstallError, match="room"):
        mf.detach(base, target.parent / "other", prefix="/f")


def test_other_uses_of_the_old_place_lead_nowhere(place):
    """OpenSSL reads its settings from a fixed folder, and those can load code."""
    base, target, write = place
    crypto = base / "lib/libcrypto.3.dylib"
    crypto.write_bytes(crypto.read_bytes() + f"\0{BASE}/etc/openssl\0end".encode())
    mf.detach(base, target, prefix=BASE)
    raw = (target / "lib/libcrypto.3.dylib").read_bytes()
    assert BASE.encode() not in raw and len(raw) == crypto.stat().st_size
    assert raw.endswith(b"-/etc/openssl\0end") and b"\0/System/Library/haltwire-" in raw


@pytest.mark.parametrize("raw", [
    b"", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + b"\0" * 50,
    struct.pack("<8I", 0xFEEDFACF, 0, 0, 2, 3, 24, 0, 0) + struct.pack("<II", LOAD, 0) + b"\0" * 16,
    struct.pack("<8I", 0xFEEDFACF, 0, 0, 2, 1, 24, 0, 0) + struct.pack("<III", LOAD, 24, 900) + b"\0" * 12])
def test_a_damaged_file_ends_with_a_clear_error_or_is_left_alone(place, raw):
    base, target, write = place
    path = write(target, "lib/broken.so", raw)
    try:
        mf.detach(base, target, prefix=BASE)
    except MachineInstallError as exc:
        assert "broken.so" in str(exc)
    assert path.read_bytes() == raw


def test_changed_files_are_signed_and_a_failure_is_named(tmp_path, monkeypatch):
    calls = []

    class Done:
        returncode, stderr = 1, b"no identity found"

    monkeypatch.setattr(mf.subprocess, "run", lambda args, **kw: calls.append(args) or Done)
    with pytest.raises(MachineInstallError, match="no identity found"):
        mf.sign([tmp_path / "a", tmp_path / "b"], {})
    assert calls == [["/usr/bin/codesign", "--force", "--sign", "-", str(tmp_path / "a"), str(tmp_path / "b")]]


@pytest.mark.skipif(os.name == "nt", reason="the layout of macOS")
def test_the_runtime_copies_a_framework_completely(tmp_path, monkeypatch):
    from sandbox.connector import machine_runtime as rt

    base, target = tmp_path / "Versions/3.12", tmp_path / "runtime/python"
    app = "Resources/Python.app/Contents/MacOS/Python"
    for name, raw in {
            "bin/python3.12": thin((LOAD, f"{base}/Python")), "Python": thin((ID, f"{base}/Python")),
            app: thin((LOAD, f"{base}/Python")), "lib/python3.12/os.py": b"", "lib/libcrypto.3.dylib": thin(),
            "lib/python3.12/lib-dynload/_hashlib.so": thin((LOAD, f"{base}/lib/libcrypto.3.dylib")),
            "lib/python3.12/config-3.12-darwin/x.a": b"", "lib/python3.12/test/x.py": b"",
            "lib/python3.12/site-packages/x.py": b"", "lib/libunused.dylib": thin()}.items():
        (base / name).parent.mkdir(parents=True, exist_ok=True)
        (base / name).write_bytes(raw)
    (base / "lib/libpython3.12.dylib").symlink_to("../Python")
    signed = []
    monkeypatch.setattr(rt, "framework", lambda: True)
    monkeypatch.setattr(rt, "sign", lambda paths, env: signed.extend(paths))
    monkeypatch.setattr(rt.sys, "base_prefix", str(base))
    monkeypatch.setattr(rt.sysconfig, "get_path", lambda name: str(base / "lib/python3.12"))
    for name in ("test_python", "verify_python"):
        monkeypatch.setattr(rt, name, lambda *args: None)
    monkeypatch.setattr(rt.subprocess, "run", lambda *args, **kw: None)
    copied = rt.copy_python(base / "bin/python3.12", target)
    files = {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}
    assert files == {"bin/python3.12", "Python", app, "lib/python3.12/os.py", "lib/libcrypto.3.dylib",
                     "lib/python3.12/lib-dynload/_hashlib.so"}
    assert {p.relative_to(target).as_posix() for p in signed} == files - {
        "lib/python3.12/os.py", "lib/libcrypto.3.dylib"}
    assert {p for p in files if (target / p).stat().st_mode & 0o111} == {"bin/python3.12", app}
    assert copied == target / "bin/python3.12"
    assert set(rt.python_files(copied)) >= {target / "Python", target / app, target / "lib/libcrypto.3.dylib"}
