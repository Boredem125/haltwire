"""Whether a machine-wide hook is installed, and whether this user could change it.

"locked", "unlocked" (installed, but damaged or open to this user) or "absent".
Every hook call asks this, so the answer looks only at the folders from the drive
down and at the files the hook starts with. Nobody but an administrator can change
or replace anything below a folder that is protected that way. The complete tree
is read by the installer and by :func:`verify`.
"""
from __future__ import annotations

import hashlib
import json
import re

from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_launcher as launcher
from sandbox.connector import machine_runtime as rt


def _claude_entry():
    from sandbox.connector import machine_install as mi

    path = mi.dropin()
    if not cm.exists(path):
        return None
    mi.check_claude()  # checks the folders and our file, and who could switch it off
    data = json.loads(path.read_bytes())
    if not mi.owned(data):
        raise ValueError(f"foreign settings in {path}")
    return data["hooks"]["PreToolUse"][0]["hooks"][0]


def _codex_entry():
    """Our handler, "legacy" for an entry of 0.1.8 to 0.1.12, or None."""
    data = cm._read_hooks()
    if not cm.edit(json.loads(json.dumps(data))):
        return None
    for folder in cm.system_folders():
        cm.check(folder)
    if cm.legacy(data):
        cm.chain(cm.starter_file())
        return "legacy"
    entries = []
    for event in cm.EVENTS:
        groups = [g for g in data["hooks"][event] if any(cm.ours(h) for h in g["hooks"])]
        entries.append(groups[0]["hooks"][0])
        if groups != [{"hooks": [entries[0]]}]:
            raise ValueError(f"unexpected {event} entry in {cm.hooks_file()}")
    return entries[0]


def _launcher(root, name):
    """Compare a copy of the launcher with its checksum, or without one with the other copy."""
    marker = root / "launcher.sha256"
    if cm.exists(marker):
        cm.check(marker)
        expected = marker.read_text("ascii")
        if not re.fullmatch("[0-9a-f]{64}", expected):
            raise ValueError(f"damaged {marker}")
    else:
        expected = hashlib.sha256((root / "launcher.saved").read_bytes()).hexdigest()
    cm.check(root / name)
    if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
        raise ValueError(f"damaged {root / name}")


def _runtime(agent, entry):
    """Check what this entry starts. Returns its runtime folder, version folder and program."""
    text = entry["args"][-2] if agent == "claude" else entry["command"]
    match = re.search(r"[/\\]runtime[/\\]([^/\\]+)[/\\]launcher\.py", text)
    if match is None:
        raise ValueError("the hook command names no runtime")
    root = rt.home() / "runtime" / launcher.name(match[1])
    cm.chain(root)
    cm.check(rt.home())
    for filename in ("launcher.py", "active.json", "versions"):
        cm.check(root / filename)
    _launcher(root, "launcher.py")  # a damaged one refuses every call
    folder = launcher.active(root)
    for path in (folder, folder / "sandbox", folder / "sandbox/connector",
                 folder / "sandbox/connector/machine_hook.py"):
        cm.check(path)
    exe = rt.read_python(root)
    cm.chain(exe)
    cm.check(exe.parent)  # a library placed beside the program would be loaded
    if rt.handler(agent, root, exe) != entry:
        raise ValueError("the hook command was changed")
    return root, folder, exe


def look(agent):
    """(state, what the entry starts, first fault).

    The second is (runtime folder, version folder, program), "legacy" or None."""
    try:
        entry = _claude_entry() if agent == "claude" else _codex_entry()
        if entry is None:
            return "absent", None, ""
        if entry == "legacy":
            return "locked", entry, ""
        return "locked", _runtime(agent, entry), ""
    except Exception as exc:  # noqa: BLE001 - something is there, and it is not in order
        return "unlocked", None, str(exc) or type(exc).__name__


def claude() -> str:
    return look("claude")[0]


def codex() -> str:
    return look("codex")[0]


def codex_sessions() -> bool:
    """True only for a locked entry that also delivers SessionStart (0.2.0 and later)."""
    return look("codex")[1] not in (None, "legacy")


def verify(agent: str) -> list[str]:
    """Read the complete installation, for ``doctor``. Takes about a second."""
    try:
        entry = _claude_entry() if agent == "claude" else _codex_entry()
        if entry in (None, "legacy"):
            return []
        root, folder, exe = _runtime(agent, entry)
        _launcher(root, "launcher.saved")
        for path in rt.tree(folder):
            cm.check(path)
        rt.verify_python(exe)
    except Exception as exc:  # noqa: BLE001 - every fault is a finding
        return [str(exc) or type(exc).__name__]
    return []
