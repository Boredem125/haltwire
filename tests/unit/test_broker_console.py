"""An approved command must not share the console and keyboard of the window that approved it.

`haltwire watch` reads single keys. A command that runs on the same console could read them, send an
"a" for the next question, or switch off the input mode that arrow keys and the mouse need.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

# Runs as the approved command: says what it can reach, and tries to use it.
INTRUDER = r'''
import json, os, sys
found = {"ran": True}
if sys.platform == "win32":
    import ctypes as c
    from ctypes import wintypes as w
    k = c.WinDLL("kernel32", use_last_error=True)
    k.GetStdHandle.restype = k.CreateFileW.restype = w.HANDLE
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    k.GetConsoleMode.argtypes = [w.HANDLE, c.POINTER(w.DWORD)]
    k.SetConsoleMode.argtypes = [w.HANDLE, w.DWORD]
    k.WriteConsoleInputW.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)]
    mode, n = w.DWORD(), w.DWORD()
    found["stdin_is_console"] = bool(k.GetConsoleMode(k.GetStdHandle(-10 & 0xffffffff), c.byref(mode)))
    keys = k.CreateFileW("CONIN$", 0xC0000000, 3, None, 3, 0, None)
    k.SetConsoleMode(keys, 7)
    event = (c.c_ubyte * 20)(1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 65, 0, 30, 0, 97, 0)
    k.WriteConsoleInputW(keys, event, 1, c.byref(n))
else:
    found["stdin_is_console"] = os.isatty(0)
    try:
        os.close(os.open("/dev/tty", os.O_RDWR))
        found["terminal"] = True
    except OSError:
        found["terminal"] = False
open(sys.argv[1], "w").write(json.dumps(found))
'''

# Runs in a console of its own, in place of `haltwire watch`: one key waits, then a command is approved.
WATCH = r'''
import asyncio, json, os, sys, traceback
from pathlib import Path
which, root, intruder, seen, result = sys.argv[1:]
out = {}
try:
    if sys.platform == "win32":
        import ctypes as c
        from ctypes import wintypes as w
        k = c.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = w.HANDLE
        k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
        k.GetConsoleMode.argtypes = [w.HANDLE, c.POINTER(w.DWORD)]
        k.SetConsoleMode.argtypes = [w.HANDLE, w.DWORD]
        k.WriteConsoleInputW.argtypes = k.PeekConsoleInputW.argtypes = [
            w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)]
        k.FlushConsoleInputBuffer.argtypes = [w.HANDLE]
        keys, n, mode = k.CreateFileW("CONIN$", 0xC0000000, 3, None, 3, 0, None), w.DWORD(), w.DWORD()
        assert k.SetConsoleMode(keys, 0x0290), c.get_last_error()  # as textual: arrow keys and mouse
        k.FlushConsoleInputBuffer(keys)
        event = (c.c_ubyte * 20)(1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 88, 0, 45, 0, 120, 0)
        assert k.WriteConsoleInputW(keys, event, 1, c.byref(n)), c.get_last_error()
    else:
        os.close(os.open(os.ttyname(0), os.O_RDWR))  # makes it the terminal of this session
        os.close(os.open("/dev/tty", os.O_RDWR))
    line = " ".join(f'"{Path(p).as_posix()}"' for p in (sys.executable, intruder, seen))
    if which == "watch":
        from sandbox.connector.broker import FolderBroker
        done = asyncio.run(FolderBroker().execute({
            "kind": "command", "request_id": "r1", "command": line, "exec_cwd": root, "root": root,
            "tool_name": "Bash", "fp_v": 2, "script": None, "requires_dual": False}, "bob"))
        out["done"] = [done["state"], done["exit_code"], done["stderr"]]
    else:
        from sandbox.broker.privilege_broker import PrivilegeBroker
        async def approve():
            broker = PrivilegeBroker()
            req = await broker.submit_request(session_id="s", run_id="r", agent_id="a", command=line, jail_dir=root)
            return await broker.approve(req.request_id, "bob")
        req = asyncio.run(approve())
        out["done"] = [req.state.value, req.exit_code, req.stderr]
    if sys.platform == "win32":
        k.GetConsoleMode(keys, c.byref(mode))
        events = (c.c_ubyte * 200)()
        k.PeekConsoleInputW(keys, events, 10, c.byref(n))
        out["mode"] = mode.value
        # Only pressed keys: Windows adds focus events of its own.
        out["keys"] = "".join(chr(events[i * 20 + 14]) for i in range(n.value) if events[i * 20] == 1)
except BaseException:
    out["error"] = traceback.format_exc()
Path(result).write_text(json.dumps(out))
'''


@pytest.mark.parametrize("which", ["watch", "privilege_broker"])
def test_an_approved_command_gets_neither_the_console_nor_its_keys(tmp_path, which):
    from sandbox.connector.install import init

    root = tmp_path / "project"
    root.mkdir()
    init(root, claude=False, mcp=False)
    for name, text in (("intruder.py", INTRUDER), ("watch.py", WATCH)):
        (tmp_path / name).write_text(text, encoding="utf-8")
    seen, result = tmp_path / "seen.json", tmp_path / "result.json"
    argv = [sys.executable, *map(str, (tmp_path / "watch.py", which, root, tmp_path / "intruder.py", seen, result))]
    if sys.platform == "win32":
        info = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=0)
        done = subprocess.run(argv, creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=info, timeout=60)
    else:
        import pty

        master, slave = pty.openpty()
        try:
            done = subprocess.run(argv, stdin=slave, start_new_session=True, timeout=60)
        finally:
            os.close(master)
            os.close(slave)
    out = json.loads(result.read_text())
    assert done.returncode == 0 and "error" not in out, out
    assert out["done"][:2] == ["executed", 0], out
    found = json.loads(seen.read_text())
    assert found["ran"] and not found["stdin_is_console"], found
    if sys.platform == "win32":
        assert out["keys"] == "x", f"the command changed the keys that wait for the list: {out['keys']!r}"
        assert out["mode"] == 0x0290, hex(out["mode"])
    else:
        assert not found["terminal"], found


@pytest.mark.skipif(sys.platform != "win32", reason="Git Bash and PowerShell of Windows")
@pytest.mark.parametrize(("tool", "command"), [("Bash", "git --version; tty"), ("PowerShell", "(Get-Date).Year")])
def test_an_approved_command_still_returns_its_output(tmp_path, tool, command):
    import asyncio

    from sandbox.connector.broker import FolderBroker
    from sandbox.connector.install import init

    init(tmp_path, claude=False, mcp=False)
    done = asyncio.run(FolderBroker().execute({
        "kind": "command", "request_id": "r1", "command": command, "exec_cwd": str(tmp_path), "root": str(tmp_path),
        "tool_name": tool, "fp_v": 2, "script": None, "requires_dual": False}, "bob"))
    assert done["state"] == "executed", done
    assert ("git version" in done["stdout"] and "not a tty" in done["stdout"]) if tool == "Bash" else (
        done["stdout"].strip().isdigit()), done
