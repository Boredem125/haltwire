"""Only disposable machine roots. Guard the write boundary as well as discovery."""
import os
from pathlib import Path

import pytest

from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt

FAKE = """import json
def decide(agent, raw):
    data = json.loads(raw)
    if data["hook_event_name"] != "PreToolUse":
        return {}
    info = dict(hookEventName="PreToolUse")
    if "check" in str(data["tool_input"]):
        info.update(permissionDecision="deny", permissionDecisionReason="decoy")
    if data.get("tool_use_id") == "grant":
        info.update(permissionDecision="deny", permissionDecisionReason="retry exactly the same call")
    return dict(hookSpecificOutput=info)
"""


@pytest.fixture
def machine_tree(tmp_path, monkeypatch):
    root = tmp_path / "Program Files"
    root.mkdir()
    monkeypatch.setattr(cm, "system_folders", lambda: [tmp_path / "Codex"])
    monkeypatch.setattr(cm, "is_admin", lambda: True)
    monkeypatch.setattr(cm, "_owner_is_admin", lambda p: True)
    monkeypatch.setattr(cm, "_user_can_change", lambda p: False)
    monkeypatch.setattr(cm, "_lock", lambda p: None)
    monkeypatch.setattr(cm, "program_files", lambda: root)
    monkeypatch.setattr(cm, "_program_data", lambda: pytest.fail("real ProgramData"))
    monkeypatch.setattr(rt, "home", lambda: root / "haltwire")
    monkeypatch.setattr(mi, "managed", lambda: root / "ClaudeCode")
    monkeypatch.setattr(mi, "program", lambda a: tmp_path / a)
    monkeypatch.setattr(mi, "version", lambda p: "2.1.358")
    monkeypatch.setattr(mi, "higher_source", lambda: None)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "remote"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("repair.ps1", "repair.sh", "statusline.ps1", "statusline.sh"):
        (scripts / name).write_text("# test\n")
    monkeypatch.setattr(rt, "SCRIPTS", scripts)
    monkeypatch.setattr(rt, "interpreter", lambda root: rt.base_python())
    monkeypatch.setattr(rt, "payload", lambda *args: ("test", {
        Path("sandbox/connector/machine_hook.py"): FAKE.encode()}))
    monkeypatch.setattr(rt, "smoke", lambda *args: None)
    monkeypatch.setattr(rt, "python_files", lambda p: [p])
    for fn in ("mkdir", "unlink", "rmdir", "write_bytes", "write_text", "rename", "replace", "open"):
        original = getattr(Path, fn)

        def guarded(p, *args, func=original, **kwargs):
            if func.__name__ != "open" or any(x in str(args[0] if args else kwargs.get("mode", "r"))
                                              for x in "wax+"):
                if not p.absolute().is_relative_to(tmp_path):
                    pytest.fail(f"outside disposable tree: {p}")
            return func(p, *args, **kwargs)

        monkeypatch.setattr(Path, fn, guarded)
    yield tmp_path
