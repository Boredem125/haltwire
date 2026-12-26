"""Throwaway projects in a throwaway key home, and requests like the real ones."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

from sandbox.connector import keyhome, presets, script_pin
from sandbox.connector.approval import _binding_fingerprint
from sandbox.connector.install import _resolve_bash
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import save_policy
from sandbox.connector.queue import EscalationQueue
from tests.unit.test_s3_repair import clean_env, end_tree, start_hidden

SRC = Path(__file__).resolve().parents[2] / "src"


def project(root: Path) -> FolderLayout:
    root.mkdir(parents=True)
    layout = FolderLayout(root)
    layout.ensure_dirs()
    save_policy(presets.build("solo"), layout.policy_file)
    layout.session_file.write_text(json.dumps({
        "schema": 1, "root": str(layout.root), "session_id": "s", "started_at": time.time(),
        "shells": {"bash": _resolve_bash(layout.root, probe_git=False)}}), encoding="utf-8")
    keyhome.workspace_id(layout, audit=False)
    return layout


def ask(layout: FolderLayout, command: str, /, **more) -> str:
    """What the agent's own MCP tool submits."""
    found = script_pin.resolve(command, "Bash", str(layout.root), str(layout.root))
    record = {
        "root": str(layout.root), "origin": "mcp", "trigger": ["shell"], "kind": "command",
        "command": command, "exec_cwd": str(layout.root), "request_id": secrets.token_hex(8),
        "agent": {"kind": "mcp"}, "tool_name": "Bash", "fp_v": 2, "script": found.script,
        "script_unbound": found.script_unbound, "script_preview": found.script_preview, **more}
    record["fingerprint"] = _binding_fingerprint(record)
    return EscalationQueue(layout).submit(record)


def count_run(name: str = "ran.txt") -> str:
    """A command that leaves one line each time it runs."""
    return f"echo ran >> {name}"


def runs(layout: FolderLayout, name: str = "ran.txt") -> int:
    file = layout.root / name
    return len(file.read_text().splitlines()) if file.exists() else 0


def child(*args) -> list[str]:
    return [sys.executable, *map(str, args)]


def child_env() -> dict[str, str]:
    home = os.environ["SANDBOX_KEY_HOME"]
    assert "agg" not in Path(home).parts, "the real key home"
    # The copied interpreter gets its dependencies from the runner.
    packages = [p for p in sys.path if Path(p).name in ("site-packages", "dist-packages")]
    return clean_env(SANDBOX_KEY_HOME=home, PYTHONPATH=os.pathsep.join([str(SRC), *packages]),
                     PYTHONDONTWRITEBYTECODE="1", HALTWIRE_NOTIFY="off",
                     PYTHONIOENCODING="utf-8", PYTHONUTF8="1")


def start_together(tmp_path, commands) -> list[str]:
    """Start real processes, let all of them import first, then give one signal."""
    children = []
    try:
        for command in commands:
            children.append(start_hidden(child(*command), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         env=child_env(), cwd=tmp_path))
        limit = time.time() + 40
        while not all((tmp_path / f"ready{n}").exists() for n in range(len(commands))):
            assert time.time() < limit and all(c.poll() is None for c in children), \
                [c.communicate()[1] for c in children if c.poll() is not None]
            time.sleep(0.02)
        (tmp_path / "go.tmp").write_text(str(time.time() + 0.5))
        os.replace(tmp_path / "go.tmp", tmp_path / "go")
        outputs = []
        for process in children:
            out, err = process.communicate(timeout=60)
            assert process.returncode == 0, err.decode()
            outputs.append(out.decode())
        return outputs
    finally:
        for process in children:
            if process.poll() is None:
                end_tree(process)
