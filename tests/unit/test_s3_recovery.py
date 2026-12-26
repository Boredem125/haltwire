import hashlib
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from sandbox.connector import codex_machine as cm, machine_install as mi, machine_runtime as rt, machine_state
from sandbox.connector import doctor, worktrees, workspace, recorder
from .s3_fixture import machine_tree
from .test_s3_coverage import place
from .test_s3_repair import Box, kind, sh
from .test_worktree_sessions import family
from .test_s2r1_worktree_calls import project, git, add, start, _snapshot, _restore

folders = cm.system_folders


def test_automatic_main_freeze(family):
    main, left, _ = family
    m = workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    worktrees.freeze(m, {"reason": "example"})
    snap = worktrees.freeze_snapshot(a)
    result = worktrees.freeze_clear(a, snap)
    assert result.outcome == "cleared"
    assert worktrees.freeze_state(m) == "clear"


def test_changed_taint(project):
    taint = project.state_dir / "canary_taint.json"
    taint.write_text('{"ts":1}')
    snap = worktrees.freeze_snapshot(project)
    taint.write_text('{"ts":2}')
    result = worktrees.freeze_clear(project, snap)
    assert taint.exists(), "new taint deleted"
    assert result.outcome != "cleared"


def test_flag_during_review(family):
    main, left, _ = family
    m = workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    worktrees.freeze(a, {})
    snap = worktrees.freeze_snapshot(a)
    local = m.state_dir / "quarantine.json"
    local.write_text("{}")
    result = worktrees.freeze_clear(a, snap)
    assert result.outcome == "new_freeze"
    assert str(main) in result.failed_paths and local.exists()


def test_taint_arrives_during_clear(project):
    worktrees.freeze(project, {})
    snap = worktrees.freeze_snapshot(project)
    result = worktrees.freeze_clear(project, snap, lambda: worktrees.write_taint(project, {"ts": 3}))
    assert result.outcome == "taint_changed"
    assert (project.state_dir / "canary_taint.json").exists()


def test_taint_receipt(project):
    from click.testing import CliRunner
    from sandbox.cli.connector_cmds import unfreeze_cmd
    from sandbox.cli.keys_cmds import keys_pin
    from sandbox.connector.signing import verify_record

    runner = CliRunner()
    assert runner.invoke(keys_pin, ["kim", "--path", str(project.root)]).exit_code == 0
    worktrees.write_taint(project, {"ts": 1})
    outcome = runner.invoke(unfreeze_cmd, [str(project.root), "--reviewer", "kim"])
    assert outcome.exit_code == 0, outcome.output
    receipts = [json.loads(line) for log in project.audit_dir.glob("*/records.jsonl")
                for line in log.read_text(encoding="utf-8").splitlines()]
    receipt = next(r for r in receipts if r.get("cleared_canary_taint"))
    assert verify_record(receipt)
    assert not verify_record(dict(receipt, cleared_canary_taint=False))


def test_reused_checkout(project):
    main = project.root
    target = main / "file"
    _snapshot(target, b"A")
    wt = add(main, "reuse")
    old = start(wt, "old")
    sha = _snapshot(target, b"B", "old")
    previous = _snapshot(wt / "file", b"old checkout", "old")
    git(main, "worktree", "remove", "--force", wt)
    current = start(add(main, "reuse"), "new")
    result = _restore(main, "file")
    assert result.exit_code == 0, result.output
    assert target.read_bytes() == b"B"
    assert _restore(main, "file", "--sha", sha).exit_code == 0
    assert _restore(wt, "file", "--sha", previous).exit_code != 0
    _, usage = recorder._budget(old.base.parent.parent, current.originals_dir, 0)
    assert old.tree_id in usage


def test_parallel_removal(machine_tree, monkeypatch):
    mi.install_agent("claude", False, print)
    clean = mi.clean

    def raced():
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(mi.install_agent, "codex", False, print)
            with pytest.raises(cm.MachineInstallError, match="busy"):
                future.result(timeout=10)
        clean()

    monkeypatch.setattr(mi, "clean", raced)
    mi.remove_agent("claude")
    assert not rt.home().exists()


def test_the_install_lock_is_a_protected_file(machine_tree):
    """Everyone can hold a named mutex or lock a folder. A file here only administrators can open."""
    before = sorted(rt.home().parent.iterdir())
    with mi.machine_lock():
        lock, = set(rt.home().parent.iterdir()) - set(before)
        assert lock.is_file()
        if os.name == "nt":
            with pytest.raises(PermissionError):
                lock.open("rb")
        else:
            assert lock.stat().st_mode & 0o777 == 0o600
    assert sorted(rt.home().parent.iterdir()) == before


def test_a_killed_installation_frees_the_lock(machine_tree, tmp_path):
    code = ("import os, sys; from pathlib import Path; from sandbox.connector import machine_install as mi\n"
            "mi._hold(Path(sys.argv[1])); os._exit(1)")
    path = rt.home().with_name(rt.home().name + "-install.lock")
    done = subprocess.run([sys.executable, "-c", code, str(path)], stdin=subprocess.DEVNULL, capture_output=True,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    assert done.returncode == 1 and not done.stderr
    with mi.machine_lock():
        pass


def test_foreign_claude(kind, tmp_path):
    box = Box(tmp_path / "box", kind)
    data = json.loads(box.claude.read_bytes())
    data["permissions"] = {"allow": ["Read"]}
    box.claude.write_bytes(json.dumps(data, indent=2).encode())
    box.refused("uninstall", box.yes, text="by hand")


def test_corrupt_saved(kind, tmp_path):
    box = Box(tmp_path / "box", kind)
    box.active("py-b", "v2", "")
    root = box.home / "runtime/py-b"
    (root / "launcher.sha256").write_bytes(hashlib.sha256((root / "launcher.py").read_bytes()).hexdigest().encode())
    (root / "launcher.saved").write_bytes(b"broken")
    box.refused("repair", text="launcher.saved")


def test_valid_saved(kind, tmp_path):
    box = Box(tmp_path / "box", kind)
    root = box.home / "runtime/py-b"
    saved = (root / "launcher.saved").read_bytes()
    (root / "launcher.sha256").write_bytes(hashlib.sha256(saved).hexdigest().encode())
    (root / "launcher.py").write_bytes(b"broken")
    result = box.run("repair")
    assert result.returncode == 0, result.stdout
    assert (root / "launcher.py").read_bytes() == saved


def test_partial_transform(sh):
    sh.active("py-b", "v2", "")
    sh.install(previous_runtime="py-a")
    script = sh.top / "repair.sh"
    stub = b'sed() { case $1 in s\\|*) printf partial; return 1;; *) command sed "$@";; esac; }'
    script.write_bytes(sh.script.read_bytes().replace(b"changed=''", stub + b"\nchanged=''"))
    sh.script = script
    sh.refused("repair", text="could not")


def test_short_write(sh):
    script = sh.top / "repair.sh"
    stub = (b'printf() { case $1 in *active*) command printf partial; return 1;; '
            b'*) command printf "$@";; esac; }')
    script.write_bytes(sh.script.read_bytes().replace(b"changed=''", stub + b"\nchanged=''"))
    sh.script = script
    sh.refused("repair", text="could not")


def test_mac_system_folder(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    assert folders() == [Path("/private/etc/codex")]


def test_shared_preflight(machine_tree, monkeypatch):
    for agent in mi.AGENTS:
        mi.install_agent(agent, False, print)
    root, = (rt.home() / "runtime").iterdir()
    old = rt.launcher.active(root)
    payload = rt.payload
    monkeypatch.setattr(rt, "payload", lambda *args: ("v2", payload(*args)[1]))

    def reject(agent, folder, exe):
        if agent == "codex":
            assert folder != root
            raise ValueError("Codex check failed")

    monkeypatch.setattr(rt, "smoke", reject)
    with pytest.raises(ValueError, match="Codex check failed"):
        mi.install_agent("claude", False, print)
    assert rt.launcher.active(root) == old


def test_no_cli(place, monkeypatch):
    place.machine()
    monkeypatch.setattr(doctor, "_program", lambda *args: None)
    codex = place.agent("codex")
    assert codex["environments"]["terminal"]["status"] == "unknown"
    monkeypatch.setattr(machine_state, "verify", lambda name: ["damaged file"])
    assert "damaged file" in place.agent("codex")["sentence"]


@pytest.mark.timeout(120)
def test_isolated_imports(tmp_path):
    files = rt.payload(True, lambda _: None)[1]
    root = tmp_path / "runtime"
    release = root / "versions/test"
    for name, raw in files.items():
        path = release / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    code = """
import ast, importlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root))
seen = set()
todo = ['sandbox.connector.machine_hook']
errors = set()
while todo:
    name = todo.pop()
    if name in seen:
        continue
    seen.add(name)
    try:
        module = importlib.import_module(name)
    except ImportError as exc:
        errors.add((name, str(exc)))
    if not name.startswith('sandbox.'):
        continue
    path = root.joinpath(*name.split('.')).with_suffix('.py')
    if not path.exists():
        path = path.with_suffix('') / '__init__.py'
    if not path.exists():
        continue
    for node in ast.walk(ast.parse(path.read_bytes())):
        if isinstance(node, ast.Import):
            imports = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports = [node.module]
            for alias in node.names:
                sub = node.module + '.' + alias.name
                if root.joinpath(*sub.split('.')).with_suffix('.py').exists():
                    imports.append(sub)
        else:
            continue
        for mod in imports:
            if mod.split('.')[0] not in sys.stdlib_module_names:
                todo.append(mod)
assert not errors, chr(10).join(map(str, sorted(errors)))
"""
    result = subprocess.run([sys.executable, *rt.FLAGS, "-c", code, str(release)],
                            cwd=tmp_path, capture_output=True, stdin=subprocess.DEVNULL,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    assert result.returncode == 0, result.stderr.decode()
    (root / "launcher.py").write_bytes(rt.LAUNCHER.read_bytes())
    (root / "active.json").write_text(json.dumps(dict(format=1, active="test", previous="")))
    for agent in mi.AGENTS:
        rt.smoke(agent, root, Path(sys.executable))
