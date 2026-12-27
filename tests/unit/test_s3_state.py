"""Rights on real files, the quick and the complete check, and what an upgrade removes."""
import compileall
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt
from sandbox.connector import machine_state as state

from .s3_fixture import FAKE, machine_tree  # noqa: F401

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows access lists")
real_base = rt.base_python
real_smoke = rt.smoke
real_rights = cm._user_can_change
real_lock = cm._lock
real_interpreter = rt.interpreter
ADMINS, SYSTEM, USERS, EVERYONE = "*S-1-5-32-544", "*S-1-5-18", "*S-1-5-32-545", "*S-1-1-0"


def icacls(path, *args):
    exe = cm._system32() / "icacls.exe"
    done = subprocess.run([str(exe), str(path), *args], capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


@windows
@pytest.mark.parametrize("extra, writable", [
    ((), False),
    (("/grant", USERS + ":(RX)"), False),
    (("/grant", USERS + ":(W)"), True),
    (("/grant", EVERYONE + ":(D)"), True),
    (("/grant", EVERYONE + ":(WDAC)"), True),
    (("/grant", EVERYONE + ":(DC)"), True),
    (("/grant", USERS + ":(OI)(CI)(IO)(F)"), False),  # only for files created later
    (("/deny", USERS + ":(W)"), False),
], ids=["admins", "read", "write", "delete", "rights", "delete-child", "inherit-only", "deny"])
def test_real_rights(tmp_path, extra, writable):
    folder = tmp_path / "folder"
    folder.mkdir()
    icacls(folder, "/reset")
    icacls(folder, "/inheritance:r", "/grant:r", ADMINS + ":(OI)(CI)F", SYSTEM + ":(OI)(CI)F")
    if extra:
        icacls(folder, *extra)
    assert cm._user_can_change(folder) is writable, icacls(folder)


@windows
@pytest.mark.parametrize("name", ["folder", "file"])
def test_the_lock_leaves_no_entry_from_before(tmp_path, monkeypatch, name):
    """Windows Server gives a new folder the rights of its parent without marking them as
    inherited. /inheritance:r keeps such entries, and the installation then refused itself."""
    path = tmp_path / name
    path.mkdir() if name == "folder" else path.write_text("x")
    icacls(path, "/grant", "*S-1-3-4:F", EVERYONE + ":M")  # owner rights
    run = subprocess.run
    monkeypatch.setattr(cm.subprocess, "run", lambda argv, **options: run(  # only an administrator can
        [argv[0], argv[1]] if "/setowner" in argv else argv, **options))
    real_lock(path)
    assert not cm._user_can_change(path), icacls(path)
    assert cm._writable_acl(path, 0x1)  # everybody can still read it


@windows
def test_a_missing_access_list_is_open(tmp_path):
    import ctypes

    file = tmp_path / "file"
    file.write_text("x")
    # DACL_SECURITY_INFORMATION with no list at all: everyone may do everything.
    assert ctypes.windll.advapi32.SetNamedSecurityInfoW(ctypes.c_wchar_p(str(file)), 1, 4, None, None, None, None) == 0
    assert cm._user_can_change(file)


@windows
def test_store_alias(tmp_path, monkeypatch):
    base = tmp_path / "WindowsApps/Python"
    base.mkdir(parents=True)
    (base / "python.exe").touch()
    monkeypatch.setattr(sys, "_base_executable", str(tmp_path / "alias-nobody-can-follow/python.exe"))
    monkeypatch.setattr(sys, "base_prefix", str(base))
    assert real_base() == (base / "python.exe").resolve()


def install(*args):
    out = CliRunner().invoke(cli, ["init", "--global", *args])
    assert out.exit_code == 0, out.output
    return out.output


def release(monkeypatch, number):
    files = {Path("sandbox/connector/machine_hook.py"): (FAKE + f"\n# {number}").encode()}
    monkeypatch.setattr(rt, "payload", lambda *args: (f"v{number}", files))


def runtime():
    root, = (rt.home() / "runtime").iterdir()
    return root


@pytest.fixture
def tree(machine_tree):  # noqa: F811
    return machine_tree


@pytest.mark.parametrize("name", ["haltwire", "sandbox", "connector", "folder of the program"])
def test_quick_check_refuses_an_open_folder(tree, monkeypatch, name):
    """Someone who can add a file there could have it loaded, or run by an administrator."""
    install()
    paths = {"haltwire": rt.home(), "folder of the program": rt.base_python().parent}
    release_folder = rt.launcher.active(runtime())
    paths |= {"sandbox": release_folder / "sandbox", "connector": release_folder / "sandbox/connector"}
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == paths[name])
    if os.name == "nt":  # an ancestor may let users create a sibling, but not replace anything
        monkeypatch.setattr(cm, "_writable_acl", lambda p, rights: False)
    assert state.claude() == state.codex() == "unlocked"


def test_verify_reads_what_the_quick_check_skips(tree, monkeypatch):
    install()
    assert state.verify("claude") == state.verify("codex") == []
    deep = rt.launcher.active(runtime()) / "sandbox/other.py"
    deep.write_text("")
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == deep)
    assert state.claude() == "locked"
    assert state.verify("claude") == [f"ordinary users can change {deep}"]
    monkeypatch.setattr(cm, "_user_can_change", lambda p: False)
    (runtime() / "launcher.saved").write_text("other")
    assert state.verify("codex") == [f"damaged {runtime() / 'launcher.saved'}"]


@pytest.mark.parametrize("marker", [True, False], ids=["checksum", "from before the checksum"])
def test_the_quick_check_sees_a_damaged_launcher(tree, marker):
    """Every call is refused then, so `status` must not say "covered"."""
    install()
    if not marker:
        (runtime() / "launcher.sha256").unlink()
    assert state.claude() == state.codex() == "locked"
    file = runtime() / "launcher.py"
    file.write_text("this is not python")
    for agent in ("claude", "codex"):
        assert state.look(agent) == ("unlocked", None, f"damaged {file}")
        assert state.verify(agent) == [f"damaged {file}"]


def test_release_is_compiled(tree):
    install()
    folder = rt.launcher.active(runtime()) / "sandbox/connector/__pycache__"
    assert [p.name.split(".")[0] for p in folder.iterdir()] == ["machine_hook"]


def test_only_the_previous_release_is_kept(tree, monkeypatch):
    for number in (1, 2, 3):
        release(monkeypatch, number)
        install()
    kept = sorted(p.name.split("-")[0] for p in (runtime() / "versions").iterdir())
    assert kept == ["v2", "v3"]
    assert state.claude() == state.codex() == "locked"


def test_old_runtimes_go_but_not_one_in_use(tree, monkeypatch):
    base = rt.base_python()
    install()
    first = runtime().name
    names = [first]
    for number in (1, 2, 3):  # another Python each time, and only Claude is upgraded
        other = tree / f"python{number}" / base.name
        other.parent.mkdir()
        other.write_bytes(str(number).encode())
        monkeypatch.setattr(rt, "base_python", lambda exe=other: exe)
        install("--only", "claude")
        names.append(json.loads((rt.home() / "install.json").read_bytes())["runtime"])
    left = {p.name for p in (rt.home() / "runtime").iterdir()}
    assert left == {first, names[2], names[3]}  # Codex still starts the first one
    assert state.codex() == "locked"


def test_removal_failure_only_warns(tree, monkeypatch):
    for number in (1, 2):
        release(monkeypatch, number)
        install()
    release(monkeypatch, 3)

    def busy(path, **_):
        if "versions" in str(path):
            raise PermissionError("in use")

    monkeypatch.setattr(shutil, "rmtree", busy)
    monkeypatch.setattr(rt.tempfile._shutil, "rmtree", busy)
    out = install("--only", "codex")
    assert "could not remove the unused" in out and state.codex() == "locked"
    assert mi.dropin().exists()


@pytest.mark.parametrize("answer", ["deny", None])
def test_self_check_needs_a_refusal_and_an_ordinary_read(tree, monkeypatch, answer):
    """A hook that refuses everything, or nothing, is not put into use."""
    monkeypatch.setattr(rt, "smoke", real_smoke)
    body = FAKE.replace('"check" in', "True or" if answer else "False and")
    monkeypatch.setattr(rt, "payload", lambda *args: ("bad", {
        Path("sandbox/connector/machine_hook.py"): body.encode()}))
    out = CliRunner().invoke(cli, ["init", "--global"])
    assert out.exit_code == 1 and "check failed for" in out.output
    assert state.claude() == state.codex() == "absent"


def test_active_pointer_cannot_leave_the_versions_folder(tree):
    install()
    root = runtime()
    shutil.copytree(rt.launcher.active(root), root / "evil")
    pointer = json.loads((root / "active.json").read_bytes())
    (root / "active.json").write_text(json.dumps({**pointer, "active": "../evil"}))
    with pytest.raises(ValueError, match="invalid version"):
        rt.launcher.active(root)
    assert state.claude() == state.codex() == "unlocked"


@pytest.mark.parametrize("change", [{"onFailure": "allow"}, {"timeout": 1}])
def test_a_changed_entry_is_not_locked(tree, change):
    install()
    for file in (mi.dropin(), cm.hooks_file()):
        data = json.loads(file.read_bytes())
        for groups in data["hooks"].values():
            groups[0]["hooks"][0].update(change)
        file.write_text(json.dumps(data))
    assert state.claude() == state.codex() == "unlocked"


def test_an_open_codex_folder_is_not_locked(tree, monkeypatch):
    install()
    monkeypatch.setattr(cm, "_user_can_change", lambda p: p == cm.system_folders()[-1])
    monkeypatch.setattr(cm, "_writable_acl", lambda p, rights: False)
    assert (state.codex(), state.claude()) == ("unlocked", "locked")


def test_python_is_always_copied(tree, monkeypatch):
    """Even one that only administrators can change: an update would block every agent."""
    copied = tree / "copy/python.exe"
    monkeypatch.setattr(rt, "verify_python", lambda p: None)
    monkeypatch.setattr(rt, "copy_python", lambda source, target: copied)
    assert real_interpreter(tree) == copied


@pytest.mark.parametrize("system, used", [("nt", False), ("posix", True)])
def test_original_python_only_where_a_copy_cannot_start(tree, monkeypatch, system, used):
    def broken(source, target):
        raise cm.MachineInstallError("copy did not start")

    exe = tree / "usr/bin/python3"
    monkeypatch.setattr(rt, "base_python", lambda: exe)
    monkeypatch.setattr(rt, "copy_python", broken)
    monkeypatch.setattr(rt, "verify_python", lambda p: None)
    monkeypatch.setattr(rt.sysconfig, "get_path", lambda name: str(tree / "usr/lib/python3.12"))
    monkeypatch.setattr(rt, "os", type("OS", (), {"name": system}))
    if used:
        assert real_interpreter(tree) == exe
    else:
        with pytest.raises(cm.MachineInstallError, match="did not start"):
            real_interpreter(tree)


def test_the_test_suite_of_python_is_not_copied(tmp_path, monkeypatch):
    """It holds files with deliberate syntax errors. They made the compile step, and with it the
    whole copy, fail for every Python that was installed with its test suite."""
    base = tmp_path / "base"
    lib = base / ("Lib" if os.name == "nt" else "lib/python3.12")
    for name, text in {"json/__init__.py": "", "json/test/kept.py": "", "test/__init__.py": "",
                       "test/badsyntax.py": "print 'x'"}.items():
        (lib / name).parent.mkdir(parents=True, exist_ok=True)
        (lib / name).write_text(text)
    exe = base / ("python.exe" if os.name == "nt" else "bin/python3.12")
    exe.parent.mkdir(exist_ok=True)
    exe.write_bytes(b"x")
    monkeypatch.setattr(sys, "base_prefix", str(base))
    monkeypatch.setattr(rt.sysconfig, "get_path", lambda name: str(lib))
    monkeypatch.setattr(rt, "framework", lambda: False)  # that layout: test_machine_framework.py
    rt.copy_base(exe, tmp_path / "copy")
    copied = tmp_path / "copy" / lib.relative_to(base)
    assert (copied / "json/test/kept.py").is_file()
    assert compileall.compile_dir(copied, quiet=2)
    assert not (copied / "test").exists()


def test_an_old_release_with_a_link_stays(tree, monkeypatch):
    for number in (1, 2):
        release(monkeypatch, number)
        install()
    oldest = next(p for p in (runtime() / "versions").iterdir() if p.name.startswith("v1-"))
    release(monkeypatch, 3)
    real = cm.link
    monkeypatch.setattr(cm, "link", lambda p: p == oldest / "sandbox" or real(p))
    assert "is a link" in install()
    assert oldest.is_dir()


@windows
def test_real_rights_after_an_upgrade(tree, monkeypatch):
    """Everybody can read and start the installation, and only administrators can change it.

    The test can't be an administrator, so it adds its own user to them."""
    me = subprocess.run([str(cm._system32() / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
                        capture_output=True, text=True, timeout=20).stdout.strip().split(",")[-1].strip('"')
    area = tree / "Program Files"

    def lock(path):
        kind = "(OI)(CI)" if path.is_dir() else ""
        icacls(path, "/reset")
        icacls(path, "/inheritance:r", "/grant:r", f"{ADMINS}:{kind}F", f"{SYSTEM}:{kind}F",
               f"{USERS}:{kind}RX", f"*{me}:{kind}F")

    lock(area)
    monkeypatch.setattr(cm, "TRUSTED", (*cm.TRUSTED, me))
    monkeypatch.setattr(cm, "_lock", lock)
    monkeypatch.setattr(cm, "_user_can_change",
                        lambda p: p.is_relative_to(area) and real_rights(p))
    for number in (1, 2):
        release(monkeypatch, number)
        install()
    assert state.verify("claude") == state.verify("codex") == []
    paths = [p for p in area.rglob("*") if "runtime" in p.parts or p.suffix in (".json", ".ps1")]
    assert len(paths) > 15
    for path in paths:
        assert cm._writable_acl(path, 0x1), f"users can't read {path}"
