import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt
from sandbox.connector import machine_state as state
from .s3_fixture import FAKE, machine_tree

pytestmark = pytest.mark.usefixtures("machine_tree")
from .test_s3_launcher import start

real_interpreter = rt.interpreter
real_payload = rt.payload
real_smoke = rt.smoke
real_python_files = rt.python_files
real_version = mi.version
real_source = mi.higher_source


def command(*args, action="init", ok=True):
    out = CliRunner().invoke(cli, [action, "--global", *args])
    assert (out.exit_code == 0) == ok, (out.output, out.exception)
    return out.output


def test_claude_shapes():
    from .test_s3_repair import FOREIGN_CLAUDE, foreign_claude

    command("--only", "claude")
    current = json.loads(mi.dropin().read_bytes())
    assert list(current["hooks"]) == ["SessionStart", "PreToolUse", "UserPromptSubmit", "PostToolUse",
                                      "PostToolUseFailure", "Notification"]
    assert mi.owned(current)
    assert [case for case in FOREIGN_CLAUDE if mi.owned(foreign_claude(current, case))] == []


@pytest.mark.parametrize("action", ["init", "uninstall"])
def test_claude_shapes_legacy(action):
    command("--only", "claude")
    data = json.loads(mi.dropin().read_bytes())
    del data["hooks"]["Notification"]
    mi.dropin().write_bytes(json.dumps(data).encode())
    assert state.claude() == "locked"
    command("--only", "claude", action=action)
    if action == "init":
        assert tuple(json.loads(mi.dropin().read_bytes())["hooks"]) == mi.EVENTS
    else:
        assert not mi.dropin().exists()


def test_both_and_only(tmp_path):
    folder = mi.managed() / "managed-settings.d"
    folder.mkdir(parents=True)
    other = [folder.parent / "managed-settings.json", folder / "10-it.json"]
    for file in other:
        file.write_bytes(b'{ "org":1 }\r\n')
    command()
    command()
    assert state.claude() == state.codex() == "locked"
    assert set(json.loads(mi.dropin().read_bytes())["hooks"]) == {
        "PreToolUse", "PostToolUse", "PostToolUseFailure", "UserPromptSubmit", "SessionStart",
        "Notification"}
    meta = json.loads((rt.home() / "install.json").read_bytes())
    assert meta["claude_file"] == str(mi.dropin()) and meta["codex_file"] == str(cm.hooks_file())
    assert (rt.home() / rt.REPAIR).is_file()
    command("--only", "claude", action="uninstall")
    assert state.claude() == "absent" and state.codex() == "locked"
    command(action="uninstall")
    assert state.codex() == "absent" and not rt.home().exists()
    assert all(file.read_bytes() == b'{ "org":1 }\r\n' for file in other)


def test_uninstall_says_what_happens_to_open_sessions():
    """An open session keeps the hook in memory. Its program is gone then, so the agent blocks
    every message, and nothing in that window says why."""
    command()
    out = command(action="uninstall")
    assert out.index("Open Claude Code and Codex sessions may go on without protection") < out.index("claude: removed")
    assert "`claude --resume`" in out[out.index("claude: removed"):]
    assert "sessions" not in command(action="uninstall"), "nothing was installed any more"


@pytest.mark.parametrize("fault", ["_user_can_change", "_owner_is_admin"])
def test_an_open_folder_of_ours_comes_with_the_commands_that_lock_it(monkeypatch, fault):
    """Seen in the first real installation: "ordinary users can change C:\\ProgramData\\OpenAI" and
    nothing about what to do."""
    folder = cm.system_folders()[0]
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "Codex").mkdir(exist_ok=True)
    monkeypatch.setattr(cm, fault, lambda p: (p == folder) == (fault == "_user_can_change"))
    if os.name == "nt":
        monkeypatch.setattr(cm, "_writable_acl", lambda p, rights: p == folder)
    out = command("--only", "codex", ok=False)
    assert out.count("Lock it") == 1, out
    hint = out[out.index("codex: failed"):]
    assert str(folder) in hint and "It holds: Codex" in hint
    assert hint.index("It holds") < hint.index("Lock it"), "look first, then lock"
    if os.name == "nt":
        lines = [line.strip() for line in hint.splitlines() if line.strip().startswith("icacls")]
        # In quotes: PowerShell reads brackets without them as code.
        assert lines == [f'icacls "{folder}" "/setowner" "*S-1-5-32-544"', f'icacls "{folder}" "/reset"',
                         f'icacls "{folder}" "/inheritance:r" "/grant:r" "*S-1-5-32-544:(OI)(CI)F" '
                         '"*S-1-5-18:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"']
    else:
        assert f"sudo chown 0:0 {folder}" in hint and f"sudo chmod 755 {folder}" in hint


def test_no_command_is_offered_for_a_folder_that_is_not_ours(monkeypatch):
    """The same lock on ProgramData or a drive would break other programs."""
    folder = cm.system_folders()[0].parent
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == folder)
    if os.name == "nt":
        monkeypatch.setattr(cm, "_writable_acl", lambda p, rights: p == folder)
    out = command("--only", "codex", ok=False)
    assert f"ordinary users can change {folder}" in out
    assert "icacls" not in out and "chmod" not in out and "not made by haltwire" in out


def test_no_command_is_offered_for_a_name_somebody_else_chose(monkeypatch):
    """PowerShell runs `$( )` in a file name inside double quotes, and the reader is an administrator."""
    folder = mi.dropin().parent
    folder.mkdir(parents=True)
    trap = folder / "50-$(calc).json"
    trap.write_text("{}")
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == trap)
    if os.name == "nt":
        monkeypatch.setattr(cm, "_writable_acl", lambda p, rights: p == trap)
    out = command("--only", "claude", ok=False)
    assert "ordinary users can change" in out and "not made by haltwire" in out
    assert "icacls" not in out and "sudo" not in out and "Lock it" not in out


def test_missing_admin(monkeypatch):
    monkeypatch.setattr(cm, "is_admin", lambda: False)
    out = command("--only", "claude", "--from-source", "--claude-version", "2.1.300", ok=False)
    assert "haltwire init --global --only claude --from-source --claude-version 2.1.300" in out
    assert not mi.managed().exists() and not rt.home().exists()


@pytest.mark.parametrize("failure", ["HKLM", "remote", "plist", "version", "unknown", "malformed",
                                     "owner", "disableAllHooks", "race", "link"])
def test_independent(monkeypatch, failure):
    base = mi.managed()
    if failure in ("HKLM", "remote", "plist"):
        monkeypatch.setattr(mi, "higher_source", lambda: failure)
    if failure in ("unknown", "version"):
        monkeypatch.setattr(mi, "version", lambda p: None if failure == "unknown" else "2.1.294")
    if failure in ("malformed", "disableAllHooks", "owner", "link"):
        base.mkdir()
        (base / "managed-settings.json").write_text(
            "{" if failure == "malformed" else json.dumps({"disableAllHooks": failure == "disableAllHooks"}))
    if failure == "owner":
        monkeypatch.setattr(cm, "_owner_is_admin", lambda p: p != base)
    if failure == "link":
        orig = cm.link
        monkeypatch.setattr(cm, "link", lambda p: p == base or orig(p))
    if failure == "race":
        def plant(path):
            if path == base:
                (base / "bad").touch()
        monkeypatch.setattr(cm, "_lock", plant)
    out = command(ok=False)
    if failure in ("remote", "HKLM", "plist"):
        assert failure in out
    assert not mi.dropin().exists()
    assert state.codex() == "locked"
    if failure == "unknown":
        command("--only", "claude", "--claude-version", "2.1.295")


def test_absent_agent(monkeypatch, tmp_path):
    monkeypatch.setattr(mi, "program", lambda a: tmp_path / a if a == "claude" else None)
    assert "not found" in command()
    assert state.claude() == "locked" and state.codex() == "absent"


def test_state_fails_closed(monkeypatch):
    command()
    for path in (mi.dropin(), cm.hooks_file()):
        old = path.read_bytes()
        path.write_bytes(b"{")
        assert (state.claude if path == mi.dropin() else state.codex)() == "unlocked"
        path.write_bytes(old)
    for name in ("machine_hook.py", "launcher.py", "active.json", rt.base_python().name, "versions"):
        monkeypatch.setattr(cm, "_user_can_change", lambda p: p.name == name)
        assert state.claude() == state.codex() == "unlocked", name


def test_legacy(monkeypatch):
    cm.hooks_file().parent.mkdir()
    old = {"command": "python -I " + str(cm.starter_file()), "type": "command"}
    other = {"command": "corp", "type": "command"}
    cm.hooks_file().write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [old, other]}]}}))
    cm.starter_file().write_text(cm._STARTER % repr("legacy"))
    assert (state.codex(), state.codex_sessions()) == ("locked", False)
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == cm.starter_file())
    assert (state.codex(), state.codex_sessions()) == ("unlocked", False)
    monkeypatch.setattr(cm, "_user_can_change", lambda p: False)
    command("--only", "codex")
    assert state.codex() == "locked" and cm.STARTER_NAME not in cm.hooks_file().read_text()
    assert state.codex_sessions()
    command("--only", "codex", action="uninstall")
    assert cm._read_hooks()["hooks"]["PreToolUse"] == [{"hooks": [other]}]


LOADED = """import ctypes, hashlib, os, ssl, sqlite3
hashlib.new("sha256"); ssl.create_default_context()
c = ctypes.CDLL(None); c._dyld_get_image_name.restype = ctypes.c_char_p
for i in range(c._dyld_image_count()): print(os.path.realpath(c._dyld_get_image_name(i).decode()))
"""


@pytest.mark.timeout(120)
def test_real_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(rt, "interpreter", real_interpreter)
    monkeypatch.setattr(rt, "python_files", real_python_files)
    monkeypatch.setattr(rt, "smoke", real_smoke)
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == rt.base_python())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    for trap in ("sitecustomize.py", "sandbox/__init__.py", ".sandbox/hooks/pretooluse.py"):
        path = tmp_path / trap
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("open('TRIPPED','w').close(); raise SystemExit(7)")
    started = time.perf_counter()
    out = command()
    duration = time.perf_counter() - started
    assert ("Warning: ordinary users can change" in out) == (sys.platform == "darwin")
    entry = cm._read_hooks()["hooks"]["PreToolUse"][0]["hooks"][0]
    assert "Program Files" in entry["command"] and "launcher.py" in entry["command"]
    assert start(entry["command"], b'{"hook_event_name":"SessionStart"}', tmp_path) == {}
    assert not (tmp_path / "TRIPPED").exists()
    copied = rt.read_python(next((rt.home() / "runtime").iterdir()))
    assert copied.is_file() and copied.is_relative_to(rt.home())
    if sys.platform == "darwin":
        loaded = subprocess.run([str(copied), *rt.FLAGS, "-c", LOADED], cwd=tmp_path, check=True,
                                capture_output=True, text=True, timeout=30).stdout.splitlines()
        inside = str(rt.home().resolve())
        assert any(name.startswith(inside) and "libcrypto" in name for name in loaded), loaded
        assert [name for name in loaded
                if not name.startswith((inside, "/usr/lib/", "/System/"))] == []
    assert state.codex() == "locked"

    if os.name == "nt":
        ps = cm._system32() / "WindowsPowerShell/v1.0/powershell.exe"
        for source in ("startup", "resume", "clear", "compact", "fork"):
            raw = json.dumps(dict(session_id="call-1234", transcript_path=None, cwd=str(tmp_path),
                                  hook_event_name="SessionStart", model="test",
                                  permission_mode="default", source=source)).encode()
            assert start([str(ps), "-NoProfile", "-Command", entry["commandWindows"]], raw, tmp_path) == {}
    size = sum(p.stat().st_size for p in rt.home().rglob("*") if p.is_file())
    t = time.perf_counter()
    for _ in range(3):
        assert state.codex() == "locked"
    cost = (time.perf_counter() - t) / 3
    root = next((rt.home() / "runtime").iterdir())
    exe = str(rt.read_python(root))
    baseline = tmp_path / "baseline.py"
    baseline.write_text("import sys,json;sys.path.insert(0,sys.argv[1]);"
                        "from sandbox.connector.machine_hook import decide;"
                        "print(json.dumps(decide('codex',sys.stdin.buffer.read())))")
    raw = b'{"hook_event_name":"PreToolUse","tool_input":{}}'
    times = [[], []]
    for _ in range(11):
        for i, args in enumerate(([str(baseline), str(rt.launcher.active(root))],
                                  [str(root / "launcher.py"), "codex"])):
            t = time.perf_counter()
            start([exe, *rt.FLAGS, *args], raw, tmp_path)
            times[i].append(time.perf_counter() - t)
    (tmp_path / "measure.txt").write_text(str((duration, size, cost, *map(statistics.median, times))))


def test_source_and_closure():
    with pytest.raises(ValueError, match="from-source"):
        real_payload(False, print)
    messages = []
    version, files = real_payload(True, messages.append)
    assert any("WARNING" in m for m in messages)
    packages = {p.parts[0] for p in files}
    assert {"sandbox", "pydantic_core", "rich", "markdown_it", "mdurl", "typing_inspection"} <= packages
    assert not packages.intersection({"textual", "uvicorn", "fastapi", "pip"})
    assert version


def test_haltwire_declares_every_package_it_copies():
    """Otherwise pip may leave one out, and no machine installation is possible. colorama came
    with click until 8.5, and here it always comes with pytest."""
    import tomllib

    from packaging.requirements import Requirement

    from sandbox.connector.machine_packages import ROOTS
    project = tomllib.loads((Path(__file__).parents[2] / "pyproject.toml").read_text("utf-8"))["project"]
    declared = {Requirement(text).name for text in project["dependencies"]}
    assert {Requirement(text).name for text in ROOTS} <= declared


@pytest.mark.parametrize("damage", ["missing", "changed", "no-hash"])
def test_record(tmp_path, damage):
    import base64
    import hashlib
    import importlib.metadata as m

    from sandbox.connector.machine_packages import wheel
    info = tmp_path / "lib-1.dist-info"
    info.mkdir()
    value = base64.urlsafe_b64encode(hashlib.sha256(b"ok").digest()).decode().strip("=")
    record = info / "RECORD"
    record.write_text("lib.py,sha256=" + value + ",2\n")
    file = tmp_path / "lib.py"
    file.write_bytes(b"ok")
    dist = m.Distribution.at(info)
    assert dict(wheel(dist)) == {Path("lib.py"): b"ok"}
    if damage == "missing":
        file.unlink()
    elif damage == "changed":
        file.write_bytes(b"no")
    else:
        record.write_text("lib.py,,\n")
    with pytest.raises((OSError, ValueError)):
        dict(wheel(dist))


def test_installed_version_and_remote(tmp_path):
    name = tmp_path / "claude.cmd"
    name.touch()
    assert real_version(name) is None
    (tmp_path / "package.json").write_text('{"name":"@anthropic-ai/claude-code","version":"2.1.356"}')
    assert real_version(name) == "2.1.356"
    remote = tmp_path / "remote/remote-settings.json"
    remote.parent.mkdir()
    remote.write_text('{"policy":1}')
    assert "remote" in real_source()


def test_post_check_reverts(monkeypatch):
    command("--only", "codex")
    root = next((rt.home() / "runtime").iterdir())
    old = rt.launcher.active(root)
    update(monkeypatch)
    calls = []

    def smoke(agent, folder, exe):
        calls.append(folder)
        if folder == root:
            raise ValueError("post-switch failure")

    monkeypatch.setattr(rt, "smoke", smoke)
    command("--only", "codex", ok=False)
    assert len(calls) == 2 and rt.launcher.active(root) == old
    assert state.codex() == "locked"


def update(monkeypatch):
    files = {Path("sandbox/connector/machine_hook.py"): (FAKE + "\n# version two").encode(),
             Path("dependency.py"): b"# dependency"}
    monkeypatch.setattr(rt, "payload", lambda *args: ("two", files))


def test_interrupted_upgrade(monkeypatch, tmp_path):
    # Recreate the old machine for each interruption. Intercept the filesystem
    # operations themselves, including staging, locked temp writes and renames.
    import shutil
    import tempfile

    command("--only", "codex")
    original = tmp_path / "saved"
    shutil.copytree(rt.home(), original)
    update(monkeypatch)
    for stop in range(1, 50):
        calls = []
        with monkeypatch.context() as patch:
            for obj, method in [(Path, "mkdir"), (Path, "write_bytes"), (Path, "rename"),
                                (Path, "replace"), (tempfile, "NamedTemporaryFile"),
                                (tempfile, "mkdtemp"), (cm, "_lock")]:
                original_fn = getattr(obj, method)

                def attempt(*args, fn=original_fn, **kwargs):
                    calls.append(fn.__name__)
                    if len(calls) == stop:
                        raise OSError("power loss")
                    return fn(*args, **kwargs)

                patch.setattr(obj, method, attempt)
            out = CliRunner().invoke(cli, ["init", "--global", "--only", "codex"])
        assert state.codex() == "locked", (stop, calls, out.output)
        root = next((rt.home() / "runtime").iterdir())
        active = rt.launcher.active(root)
        assert (active / "sandbox/connector/machine_hook.py").read_text().startswith(FAKE)
        if active.name.startswith("two-"):
            assert (active / "dependency.py").is_file()
            assert json.loads((root / "active.json").read_bytes())["previous"].startswith("test-")
        if len(calls) < stop:
            assert out.exit_code == 0 and stop > 8 and active.name.startswith("two-")
            break
        assert out.exit_code and "power loss" in out.output
        shutil.rmtree(rt.home())
        shutil.copytree(original, rt.home())
    else:
        pytest.fail("incomplete fault sweep")


def test_fake_server_bind_needs_no_dns(monkeypatch):
    import socket
    from tests.m2_fakes import FakeSyncServer

    monkeypatch.setattr(socket, "getfqdn", lambda host: pytest.fail("DNS during bind"))
    with FakeSyncServer() as server:
        assert server.base_url.startswith("http://127.0.0.1:")
