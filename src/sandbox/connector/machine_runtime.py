"""Build a protected interpreter and publish verified releases beside one another."""
from __future__ import annotations

import compileall
import hashlib
import json
import os
import py_compile
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from contextlib import contextmanager
from pathlib import Path

from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_launcher as launcher
from sandbox.connector.codex_install import _HOOK_TIMEOUT, _PLAIN_PATH, UnsupportedPathError
from sandbox.connector.machine_framework import detach, sign

LAUNCHER = Path(launcher.__file__)
SCRIPTS = LAUNCHER.parent / "scripts"
REPAIR = "repair.ps1" if os.name == "nt" else "repair.sh"
FLAGS = ["-I", "-S", "-B"]
STAGE = ".stage-"
APP = "Resources/Python.app"  # bin/python3 of a macOS framework starts the program in it
# (tool, file, refused). No policy can allow the write; no preset refuses the read.
CHECKS = (("Write", ".sandbox/check", True), ("Read", "public.txt", False))


def home():
    if os.name == "nt":
        return cm.program_files() / "haltwire"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/haltwire")
    return Path("/opt/haltwire")


def handler(agent, root, python):
    script = root / "launcher.py"
    entry = dict(type="command", onFailure="block", timeout=_HOOK_TIMEOUT)
    if agent == "claude":
        # Exec form avoids both shell expansion and shell-dependent quoting.
        return dict(entry, command=str(python), args=[*FLAGS, str(script), agent])
    if os.name == "nt":
        if re.search(r'["$%!\x60\r\n]', str(python) + str(script)):
            raise UnsupportedPathError("unsafe Windows hook path")
        plain = _PLAIN_PATH.fullmatch(str(python))
        program = str(python) if plain else f'"{python}"'
        command = f'{program} -I -S -B "{script}" codex'
        return dict(entry, command=command, commandWindows=command if plain else "& " + command)
    return dict(entry, command=shlex.join([str(python), *FLAGS, str(script), agent]))


def payload(from_source, report):
    from sandbox.connector.machine_packages import payload as collect
    return collect(from_source, report)


def tree(folder):
    yield folder
    for path in folder.iterdir():
        if cm.link(path):
            raise cm.MachineInstallError(f"{path} is a link")
        if path.is_dir():
            yield from tree(path)
        else:
            yield path


def framework():
    """python.org's Python for macOS, or the one of Homebrew."""
    return sys.platform == "darwin" and bool(sysconfig.get_config_var("PYTHONFRAMEWORK"))


def python_files(exe):
    """All possible standard import locations with -I -S, excluding site packages."""
    yield exe
    if os.name == "nt":
        root = exe.parent
        for path in root.iterdir():
            if path.is_file() and path.suffix.lower() in (".dll", ".zip", "._pth", ".pyd"):
                yield path
        yield from tree(root / "DLLs")
        lib = root / "Lib"
    else:
        lib = exe.parent.parent / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}"
        for path in lib.parent.glob("libpython*"):
            yield path.resolve(strict=True)
        if framework():
            root = exe.parent.parent
            yield (root / "Python").resolve(strict=True)
            for path in lib.parent.glob("*.dylib"):
                yield path.resolve(strict=True)
            yield from tree(root / APP)
    yield lib
    for path in lib.iterdir():
        if path.name in ("site-packages", "dist-packages"):
            continue
        if path.is_dir():
            yield from tree(path)
        else:
            yield path


def verify_python(exe):
    cm.chain(exe)
    seen = set()
    for path in python_files(exe):
        if path.parent not in seen:
            cm.chain(path.parent)
            seen.add(path.parent)
        cm.check(path)
        if path.is_dir():
            seen.add(path)


def copy_base(exe, target):
    base = Path(sys.base_prefix).resolve()
    # Python's own test suite has files that can't be compiled, and is not needed.
    tests = Path(sysconfig.get_path("stdlib")).resolve() / "test"

    def without_tests(folder, names):
        return {tests.name} & set(names) if Path(folder) == tests.parent else set()

    if os.name == "nt":
        unused = shutil.ignore_patterns("site-packages", "__pycache__", "*.pyc", "*._pth")

        def ignore(folder, names):
            skip = set(unused(folder, names))
            if Path(folder) == base:  # headers, Tcl/Tk, Store package data
                skip |= {n for n in names if n not in ("DLLs", "Lib") and (base / n).is_dir()}
            return skip | without_tests(folder, names)

        shutil.copytree(base, target, ignore=ignore)
        # Pin the search path even when Python registry entries exist.
        tag = f"python{sys.version_info.major}{sys.version_info.minor}"
        (target / (tag + "._pth")).write_bytes(b"Lib\nDLLs\n.\n")
        return target / exe.name
    # Never copy unrelated trees such as /usr. Preserve the base layout.
    lib = tests.parent
    unused = shutil.ignore_patterns("site-packages", "dist-packages", "__pycache__", "*.pyc",
                                    *(["config-*"] if framework() else []))
    shutil.copytree(lib, target / lib.relative_to(base),
                    ignore=lambda folder, names: set(unused(folder, names)) | without_tests(folder, names))
    (target / "bin").mkdir()
    copied = target / "bin" / exe.name
    shutil.copyfile(exe, copied)
    copied.chmod(0o755)
    if framework():
        shutil.copytree(base / APP, target / APP)
        sign(detach(base, target), environment(target))
        return copied
    for path in lib.parent.glob("libpython*"):
        if path.is_file():
            shutil.copyfile(path, target / path.relative_to(base))
    return copied


def environment(folder):
    env = dict(PATH=str(folder), TEMP=str(folder), TMP=str(folder), TMPDIR=str(folder),
               HOME=str(folder), USERPROFILE=str(folder), LOCALAPPDATA=str(folder),
               SANDBOX_KEY_HOME=str(folder / "keys"), HALTWIRE_NOTIFY="off",
               CLAUDE_PROJECT_DIR=str(folder / "project"))
    if os.name == "nt":
        system = cm._system32()
        env.update(SystemRoot=str(system.parent), PATH=str(system))
    return env


def fault(exc):
    """The error, with the last words of a program that failed."""
    said = getattr(exc, "stderr", None) or b""
    return f"{type(exc).__name__}: {exc} {said.decode('utf-8', 'replace').strip()[-300:]}".strip()


def test_python(exe, root):
    try:
        code = "import json,sys,ctypes; print(json.dumps([sys.executable,json.__file__]))"
        result = subprocess.run([str(exe), *FLAGS, "-c", code], env=environment(root),
                                cwd=root, capture_output=True, check=True, timeout=20)
        real, library = map(Path, json.loads(result.stdout))
        if not real.samefile(exe) or not library.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"copy refers to another installation: {real}, {library}")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise cm.MachineInstallError(
            "Python copy did not start independently. Install a system-wide CPython 3.12+ "
            f"from python.org or your OS package manager. {fault(exc)}") from exc


def base_python():
    exe = Path(sys._base_executable)
    try:
        return exe.resolve(strict=True)
    except OSError:
        if os.name != "nt":
            raise
        # Microsoft Store: an alias that Windows starts, but no file call can follow.
        return (Path(sys.base_prefix) / exe.name).resolve(strict=True)


def interpreter(root):
    """Always a copy of its own: an update or removal of the original Python would
    otherwise block every agent, and an older runtime could not be started again."""
    exe = base_python()
    try:
        return copy_python(exe, root / "python")
    except (OSError, ValueError, cm.MachineInstallError, subprocess.SubprocessError) as exc:
        if os.name == "nt":
            raise
        # Some Linux and macOS builds only start from their own place.
        shutil.rmtree(root / "python", ignore_errors=True)
        try:
            verify_python(exe)
        except (OSError, cm.MachineInstallError) as open_place:
            raise cm.MachineInstallError(
                f"{open_place}, and a protected copy of this Python did not work: {fault(exc)}") from exc
        if Path(sysconfig.get_path("stdlib")).resolve().parent.parent != exe.parent.parent:
            raise
        return exe


def copy_python(exe, target):
    copied = copy_base(exe, target)
    if os.name != "nt":
        for path in tree(target):
            program = path == copied or path.parent == target / APP / "Contents/MacOS"
            path.chmod(0o755 if path.is_dir() or program else 0o644)
    verify_python(copied)
    test_python(copied, target)
    # Precompile in the protected copy. -B on normal hook calls prevents
    # writes and still allows reading these administrator-built caches.
    subprocess.run([str(copied), *FLAGS, "-m", "compileall", "-q", "-j", "1",
                    str(target / ("Lib" if os.name == "nt" else "lib"))],
                   cwd=target, env=environment(target), check=True, timeout=60)
    return copied


def smoke(agent, root, python):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        exercise(agent, root, python, Path(tmp))


def exercise(agent, root, python, folder):
    """A real SessionStart, a refusal and an ordinary read in *folder*, without starting an agent."""
    project = folder / "project"
    project.mkdir()
    # No .sandbox here: the hook sets the folder up itself, as in a new project.
    (project / "public.txt").write_text("synthetic", encoding="ascii")
    event = dict(session_id="12345678-1234-1234-1234-123456789abc", cwd=str(project),
                 transcript_path=None, model="test", permission_mode="default")

    def run(**fields):
        result = subprocess.run([str(python), *FLAGS, str(root / "launcher.py"), agent],
                                input=json.dumps({**event, **fields}).encode(),
                                env=environment(folder), cwd=project,
                                check=True, timeout=25, capture_output=True)
        return json.loads(result.stdout)

    started = run(hook_event_name="SessionStart", source="startup")
    if "repair." in str(started):
        raise ValueError("SessionStart check failed")
    for tool, filename, blocked in CHECKS:
        out = run(hook_event_name="PreToolUse", tool_name=tool, tool_use_id=tool,
                  tool_input={"file_path": str(project / filename), "content": "x"})
        info = out["hookSpecificOutput"]
        decision = info.get("permissionDecision")
        if "repair." in str(out) or (decision != "deny" if blocked else decision not in (None, "allow")):
            raise ValueError(f"{agent} check failed for {filename}")
    result = run(hook_event_name="PreToolUse", tool_use_id="grant",
                 tool_name="mcp__docs__list", tool_input={})
    info = result["hookSpecificOutput"]
    if (info.get("permissionDecision") != "deny"
            or "retry exactly the same call" not in info.get("permissionDecisionReason", "")):
        raise ValueError(f"{agent} grant lookup failed: {info}")


@contextmanager
def staging(parent):
    """A temporary folder with the rights of *parent*. Folders made by tempfile can be read
    by administrators only on Windows, and files keep those rights when they are moved out:
    no user could start the hook, and every agent would be blocked."""
    folder = parent / (STAGE + secrets.token_hex(8))
    folder.mkdir()
    if os.name != "nt":
        folder.chmod(0o755)
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def digest(files):
    h = hashlib.sha256()
    for path, data in sorted(files.items()):
        h.update(path.as_posix().encode() + b"\0" + hashlib.sha256(data).digest())
    return h.hexdigest()[:20]


def compile_release(folder):
    """Hook calls run with -B and can't write caches themselves. Without these files
    every call would compile all packages again. The source is as protected as they are."""
    compileall.compile_dir(folder, quiet=2, force=True,
                           invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)


def write_release(folder, files):
    folder.mkdir()
    for path, raw in files.items():
        dest = folder / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        if os.name != "nt":
            dest.chmod(0o644)
    compile_release(folder)
    if os.name != "nt":
        for path in tree(folder):
            path.chmod(0o755 if path.is_dir() else 0o644)
    for path in tree(folder):
        cm.check(path)


def read_python(root):
    path = root / "python.json"
    cm.check(path)
    value = Path(json.loads(path.read_bytes())["executable"])
    if ".." in value.parts:
        raise ValueError("invalid interpreter")
    return root / value


def build_root(parent, root, script):
    if not cm.exists(root):
        with staging(parent) as tmp:
            stage = tmp / "runtime"
            cm.ensure(stage)
            exe = interpreter(stage)
            if exe.is_relative_to(stage):
                exe = exe.relative_to(stage)
            cm._write(stage / "python.json", json.dumps(dict(executable=str(exe)), indent=2))
            for filename in ("launcher.py", "launcher.saved"):
                cm._write(stage / filename, script.decode("utf-8"))
            cm.ensure(stage / "versions")
            stage.rename(root)
    cm.ensure(root)
    cm.ensure(root / "versions")
    for filename in ("launcher.py", "launcher.saved"):
        path = root / filename
        cm.check(path)
        if path.read_bytes() != script:
            raise ValueError(f"damaged {path}. Run {REPAIR} repair")
    cm._write(root / "launcher.sha256", hashlib.sha256(script).hexdigest())
    exe = read_python(root)
    verify_python(exe)
    if not exe.is_relative_to(root) and exe != base_python():
        raise ValueError("unexpected base interpreter")
    return exe


def switch(agent, root, python, release, files):
    pointer = root / "active.json"
    previous = ""
    if cm.exists(pointer):
        cm.check(pointer)
        previous = launcher.active(root).name
    target = root / "versions" / release
    new = json.dumps(dict(format=1, active=release, previous=previous), indent=2)
    if cm.exists(target):
        for path in tree(target):
            cm.check(path)
        if {p.relative_to(target): p.read_bytes() for p in tree(target)
                if p.is_file() and p.parent.name != "__pycache__"} != files:
            raise ValueError(f"damaged release {target}")
        compile_release(target)
    if previous == release:
        smoke(agent, root, python)
        return
    with staging(root) as stage:
        dest = stage / "versions" / release
        dest.parent.mkdir()
        write_release(dest, files)
        cm._write(stage / "launcher.py", (root / "launcher.py").read_text("utf-8"))
        cm._write(stage / "active.json", new)
        from sandbox.connector.machine_install import dropin
        users = {agent}
        for other, hook in (("claude", dropin()), ("codex", cm.hooks_file())):
            if other != agent and cm.exists(hook) and root.name in hook.read_text("utf-8-sig"):
                users.add(other)
        for user in sorted(users):
            smoke(user, stage, python)
        if not cm.exists(target):
            dest.rename(target)
    old = pointer.read_text("utf-8") if previous else None
    cm._write(pointer, new)
    try:
        for user in sorted(users):
            smoke(user, root, python)
    except BaseException:
        if old is not None:
            cm._write(pointer, old)
        else:
            pointer.unlink()
        raise


def prune(keep, report):
    """Remove runtimes and releases nobody uses any more. Never fails an installation."""
    parent = home() / "runtime"
    old = [path for path in parent.iterdir() if path.name not in keep]
    for name in keep:
        root = parent / name
        old += root.glob(STAGE + "*")  # left over from an interrupted installation
        if cm.exists(root / "active.json"):
            pointer = json.loads((root / "active.json").read_bytes())
            old += [path for path in (root / "versions").iterdir()
                    if path.name not in (pointer["active"], pointer["previous"])]
    for path in old:
        try:
            for item in tree(path):  # a link inside must not lead the removal elsewhere
                cm.check(item)
            shutil.rmtree(path)
        except (OSError, cm.MachineInstallError) as exc:
            report(f"Warning: could not remove the unused {path}: {exc}")


def prepare(agent, from_source, report):
    version, files = payload(from_source, report)
    release = launcher.name(version.replace("+", "-") + "-" + digest(files))
    script = files.get(Path("sandbox/connector/machine_launcher.py"), LAUNCHER.read_bytes())
    exe = base_python()
    identity = digest({Path("launcher"): script, Path("base"): str(exe).encode(),
                       Path("python"): exe.read_bytes(), Path("version"): sys.version.encode()})
    parent = home() / "runtime"
    cm.ensure(home())
    cm.ensure(parent)
    root = parent / identity
    python = build_root(parent, root, script)
    report(f"Python from {exe}, running {python}")
    if sys.platform == "darwin" and python.is_relative_to(root):
        try:
            verify_python(exe)
        except (OSError, cm.MachineInstallError) as exc:
            report(f"Warning: {exc}. A program of such a user could have changed this Python before now. "
                   "haltwire made its own protected copy and runs only that. Keep this installation "
                   "only if you trust the Python it was made from.")
    for filename in (REPAIR, REPAIR.replace("repair", "statusline")):
        path = SCRIPTS / filename
        if filename != REPAIR and not path.exists():
            continue
        raw = files.get(Path("sandbox/connector/scripts") / filename)
        if raw is None and files.get(Path("sandbox/connector/machine_launcher.py")):
            raise ValueError(f"missing {filename} in package")
        cm._write(home() / filename, (raw or path.read_bytes()).decode("utf-8"), executable=True)
    switch(agent, root, python, release, files)
    return root, handler(agent, root, python)
