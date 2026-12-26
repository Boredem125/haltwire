"""A main project with a solo policy and a reviewed worktree with a strict one."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd
from sandbox.connector import keyhome, machine_state, trust, workspace, worktree_adopt, worktrees
from sandbox.connector.layout import FolderLayout
from tests.unit.test_s3_repair import clean_env, run_hidden

PLAIN = ["--no-claude", "--no-mcp", "--no-canaries"]


def git(root, *args, data=b""):
    git_env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "PATH": os.environ["PATH"]}
    done = run_hidden(["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(root), *map(str, args)],
                      input=data, env=clean_env(**git_env))
    assert done.returncode == 0, done.stderr
    return done.stdout


def init(root, *args, ok=True, answer=None):
    out = CliRunner().invoke(init_cmd, [str(root), *(args or PLAIN)], input=answer)
    assert (out.exit_code == 0) is ok, out.output
    return out.output


def adopt(root, ok=True, answer="adopt\n"):
    return init(root, "--adopt-main", ok=ok, answer=answer)


def key_home() -> Path:
    home = keyhome.key_home_root()
    assert home.is_absolute() and "keyhome" in home.name  # never the real one
    return home


def record(root) -> dict:
    return json.loads((key_home() / "worktrees" / (workspace._identity(root) + ".json")).read_text())


def backup(layout, name, content) -> str:
    """What the hook stores before an agent changes a file."""
    from sandbox.connector import hook_eval

    path = layout.root / name
    path.write_bytes(content)
    hook_eval._snapshot_write_targets({"tool_name": "Write", "tool_input": {"file_path": str(path)},
                                       "cwd": str(layout.root)}, layout)
    path.write_bytes(b"changed by an agent")
    return hashlib.sha256(content).hexdigest()


@pytest.fixture
def machine(monkeypatch):
    """The machine-wide hooks that the test pretends to have."""
    states = {"claude": ("locked", ("runtime", "version", "program"), ""), "codex": ("absent", None, "")}
    faults = {}
    monkeypatch.setattr(machine_state, "look", lambda agent: states[agent])
    monkeypatch.setattr(machine_state, "verify", lambda agent: faults.get(agent, []))
    states["faults"] = faults
    return states


@pytest.fixture
def pair(tmp_path, monkeypatch, machine):
    monkeypatch.setattr("sandbox.connector.install._resolve_shells", lambda root: {})
    monkeypatch.setattr("sandbox.connector.install._resolve_bash", lambda *a, **k: None)
    monkeypatch.setattr("sandbox.connector.install._resolve_pwsh", lambda *a, **k: None)
    monkeypatch.setattr(trust, "interactive", lambda: True)
    monkeypatch.setenv("SANDBOX_REVIEWER", "ann")
    main = tmp_path / "main"
    main.mkdir()
    git(main, "init", "-q")
    git(main, "fast-import", "--quiet", data=(
        b"commit refs/heads/main\ncommitter T <t@local> 1000000000 +0000\ndata 1\nt\n\ndone\n"))
    git(main, "symbolic-ref", "HEAD", "refs/heads/main")
    tree = tmp_path / "tree"
    git(main, "worktree", "add", "--detach", tree, "HEAD")
    init(main, *PLAIN, "--preset", "solo")
    init(tree, *PLAIN, "--preset", "strict")
    return main, tree


def start(root, sid="session-1", source="startup"):
    from sandbox.connector.sessions import resolve_event

    return resolve_event("codex", {"hook_event_name": "SessionStart", "source": source,
                                   "cwd": str(root), "session_id": sid})


def age(root, minutes=30):
    """Make every session of *root* look as if it ended a while ago."""
    layout = FolderLayout(root)
    for path in [*(key_home() / "sessions").glob("*.json"), *layout.audit_dir.glob("*/records.jsonl")]:
        then = path.stat().st_mtime - minutes * 60
        os.utime(path, (then, then))


def snapshot(root):
    """Everything a refusal must leave alone. Locks and folders don't count."""
    return {p: p.read_bytes() for base in (root / ".sandbox", key_home()) for p in base.rglob("*")
            if p.is_file() and p.suffix != ".lock" and p.name != ".lock"}


def refused(root, *texts, answer="adopt\n"):
    before = snapshot(root)
    out = adopt(root, ok=False, answer=answer)
    for text in texts:
        assert text in out, out
    assert snapshot(root) == before
    assert not (root / ".haltwire-preserving").exists()
    return out


__all__ = ["FolderLayout", "PLAIN", "Path", "adopt", "age", "backup", "git", "init", "key_home", "machine",
           "pair", "record", "refused", "start", "worktree_adopt", "worktrees"]
