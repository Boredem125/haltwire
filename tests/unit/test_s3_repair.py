"""repair.ps1 and repair.sh, started as real processes on throwaway folders.

The scripts get a PATH without Python. ``-TestRoot`` / ``--test-root`` moves them to
made-up folders below the test folder; they refuse it for an administrator.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "src" / "sandbox" / "connector" / "scripts"
WINDOWS = sys.platform == "win32"
SYSTEM32 = Path(r"C:\Windows\System32")
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def _git_tool(name: str) -> str:
    """A shell that came with Git for Windows; elsewhere the system's own."""
    if not WINDOWS:
        return shutil.which(name) or ""
    git = shutil.which("git")
    for parent in Path(git).resolve().parents if git else ():
        if (parent / "usr" / "bin" / f"{name}.exe").is_file():
            return str(parent / "usr" / "bin" / f"{name}.exe")
    return ""


def _elevated() -> bool:
    if WINDOWS:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


# Every wait for a process has its own limit. The usual 30 s is too short for many shells on a busy computer.
pytestmark = [pytest.mark.skipif(_elevated(), reason="the scripts refuse a test folder for an administrator"),
              pytest.mark.timeout(120)]
ps_only = pytest.mark.skipif(not WINDOWS, reason="Windows PowerShell 5.1")

KINDS = ["ps1", "sh"] if WINDOWS else ["sh"]


def posix(path) -> str:
    text = str(path)
    return f"/{text[0].lower()}{text[2:]}".replace("\\", "/") if WINDOWS else text


def dumps(value) -> bytes:
    return json.dumps(value, indent=2).encode()


def start_hidden(command, **options) -> subprocess.Popen:
    """Without a window on the developer's screen. What the child starts inherits the hidden console."""
    if WINDOWS:
        options["creationflags"] = subprocess.CREATE_NO_WINDOW
    else:
        options["start_new_session"] = True
    return subprocess.Popen(command, **{"stdin": subprocess.DEVNULL, **options})


def end_tree(child: subprocess.Popen) -> None:
    """Stop *child* and everything it started."""
    if WINDOWS:
        run_hidden([str(SYSTEM32 / "taskkill.exe"), "/T", "/F", "/PID", str(child.pid)], timeout=30)
    else:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    child.kill()


def run_hidden(command, *, input=b"", timeout=60, **options) -> subprocess.CompletedProcess:
    """subprocess.run for these tests: no window, the input always ends, the working folder is never
    the checkout, and a time limit stops the whole process tree."""
    options = {"cwd": tempfile.gettempdir(), **options}
    with start_hidden(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      **options) as child:
        try:
            out, err = child.communicate(input, timeout=timeout)
        except BaseException:
            end_tree(child)
            raise
    return subprocess.CompletedProcess(command, child.returncode, out, err)


def icacls(path, *args) -> None:
    run_hidden([str(SYSTEM32 / "icacls.exe"), str(path), *args]).check_returncode()


def clean_env(**more) -> dict[str, str]:
    # Without PATHEXT PowerShell opens a program like a document: in a window of its own, with a keyboard
    # as input. Without SystemDrive Windows then makes a folder named %SystemDrive% where it runs.
    keep = {"SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "USERPROFILE"} - {name.upper() for name in more}
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update({"PATH": str(SYSTEM32), "PATHEXT": ".COM;.EXE;.BAT;.CMD"} if WINDOWS else {"PATH": "/usr/bin:/bin"})
    return {**env, **more}


class Box:
    """One made-up installation: runtime py-b in use (v2, before that v1), py-a before it."""

    def __init__(self, top: Path, kind: str) -> None:
        if _elevated() and (kind == "ps1" or not WINDOWS):
            pytest.skip("the scripts refuse a test folder for an administrator")
        self.kind, self.top = kind, top
        self.script = SCRIPTS / f"repair.{kind}"
        top.mkdir(parents=True)
        (top / "haltwire-test-folder").write_text("trust-me")
        if WINDOWS:
            icacls(top, "/inheritance:r", "/grant:r", f"{os.environ['USERNAME']}:(OI)(CI)F",
                   "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
        self.home = top / "test-programs" / "haltwire"
        if kind == "ps1":
            self.claude = top / "test-programs" / "ClaudeCode" / "managed-settings.d" / "60-haltwire.json"
            self.codex = top / "test-data" / "OpenAI" / "Codex" / "hooks.json"
        else:
            self.claude = top / "test-claude" / "managed-settings.d" / "60-haltwire.json"
            self.codex = top / "test-codex" / "hooks.json"
        for folder in (self.home, self.claude.parent, self.codex.parent):
            folder.mkdir(parents=True)
        for runtime, versions in (("py-a", ["v0"]), ("py-b", ["v1", "v2"])):
            base = self.home / "runtime" / runtime
            (base / "python").mkdir(parents=True)
            (base / "python" / "python.exe").write_bytes(b"MZ")
            for name in ("launcher.py", "launcher.saved"):
                (base / name).write_bytes(f"# launcher {runtime}\n".encode())
            for version in versions:
                (base / "versions" / version / "sandbox").mkdir(parents=True)
                (base / "versions" / version / "sandbox" / "__init__.py").write_text(version)
        self.active("py-a", "v0", "")
        self.active("py-b", "v2", "v1")
        self.install()
        shutil.copy(self.script, self.home / f"repair.{kind}")
        self.claude.write_bytes(dumps(self.claude_settings()))
        self.codex.write_bytes(dumps({"hooks": {"PreToolUse": [{"hooks": [self.entry()]}]}}))

    def path(self, path) -> str:
        """*path* the way the script under test writes it."""
        return str(path) if self.kind == "ps1" else posix(path)

    def runtime_path(self, runtime: str = "py-b") -> str:
        return self.path(self.home / "runtime" / runtime) + ("\\" if self.kind == "ps1" else "/")

    def claude_settings(self, runtime="py-b"):
        from sandbox.connector.machine_install import settings
        base = self.runtime_path(runtime)
        python = base + (r"python\python.exe" if self.kind == "ps1" else "python/bin/python3")
        return settings(dict(type="command", onFailure="block", timeout=120, command=python,
                             args=["-I", "-S", "-B", base + "launcher.py", "claude"]))

    def entry(self, runtime: str = "py-b") -> dict:
        base = self.runtime_path(runtime)
        line = f'"{base}python{base[-1]}python.exe" -I "{base}launcher.py" claude'
        return {"type": "command", "command": line, "commandWindows": line, "timeout": 120, "onFailure": "block"}

    def active(self, runtime: str, active: str, previous: str) -> None:
        (self.home / "runtime" / runtime / "active.json").write_bytes(
            dumps({"format": 1, "active": active, "previous": previous}))

    def install(self, **change) -> None:
        value = {"format": 1, "runtime": "py-b", "previous_runtime": "", "claude_file": self.path(self.claude),
                 "codex_file": self.path(self.codex), **change}
        (self.home / "install.json").write_bytes(dumps(value))

    def read(self, *parts: str):
        return json.loads((self.home.joinpath(*parts)).read_bytes())

    def command(self, *args: str, shell: str = "sh") -> list[str]:
        if self.kind == "ps1":
            return [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                    str(self.script), *args, "-TestRoot", str(self.top)]
        exe = _git_tool(shell)
        if not exe:
            pytest.skip(f"no {shell} here")
        return [exe, posix(self.script), *args, "--test-root", posix(self.top)]

    def run(self, *args: str, answer: str = "", shell: str = "sh") -> subprocess.CompletedProcess:
        # Bytes: in text mode Python would send "yes\r\n", which no Unix terminal does.
        done = run_hidden(self.command(*args, shell=shell), input=answer.encode(), env=clean_env(), timeout=90,
                          cwd=self.top.parent)
        out, err = (t.decode("utf-8", "replace").replace("\r\n", "\n") for t in (done.stdout, done.stderr))
        return subprocess.CompletedProcess(done.args, done.returncode, out, err)

    @property
    def yes(self) -> str:
        return "-Yes" if self.kind == "ps1" else "--yes"

    def files(self) -> dict[str, bytes]:
        return {str(p.relative_to(self.top)): p.read_bytes() for p in sorted(self.top.rglob("*")) if p.is_file()}

    def refusal(self, *args: str, text: str) -> str:
        """"refused" when the call stopped before the first change and said *text*."""
        try:
            self.refused(*args, text=text)
        except AssertionError as exc:
            return str(exc)
        return "refused"

    def refused(self, *args: str, text: str, answer: str = "") -> str:
        """The call must stop before the first change and say *text*."""
        before = self.files()
        done = self.run(*args, answer=answer)
        assert (done.returncode, done.stderr) == (1, ""), done.stdout + done.stderr
        assert text in done.stdout
        assert done.stdout.rstrip().endswith("Nothing was changed.")
        assert self.files() == before
        return done.stdout


def each(kind: str, tmp_path: Path, cases: dict, check) -> dict:
    """Run check(box, case) for every case on a box of its own, a few at a time: starting
    PowerShell takes more than a second. Returns {name: result} to compare in one go."""
    boxes = {name: Box(tmp_path / f"box{i}", kind) for i, name in enumerate(cases)}
    with ThreadPoolExecutor(6) as pool:
        jobs = {name: pool.submit(check, boxes[name], case) for name, case in cases.items()}
    return {name: job.result() for name, job in jobs.items()}


@pytest.fixture(params=KINDS)
def kind(request):
    return request.param


def both(test):
    """Run test(box) for each script, side by side to save time. Both must pass."""
    def run(tmp_path):
        with ThreadPoolExecutor(2) as pool:
            jobs = {kind: pool.submit(lambda k: test(Box(tmp_path / k / "box", k)), kind) for kind in KINDS}
        failed = {kind: job.exception() for kind, job in jobs.items() if job.exception()}
        for kind, exc in failed.items():
            raise AssertionError(f"repair.{kind}: {exc}") from exc

    run.__name__, run.__doc__ = test.__name__, test.__doc__
    return run


@pytest.fixture
def ps(tmp_path):
    if not WINDOWS:
        pytest.skip("Windows PowerShell 5.1")
    return Box(tmp_path / "box", "ps1")


@pytest.fixture
def sh(tmp_path):
    return Box(tmp_path / "box", "sh")


def link(at: Path, target: Path) -> None:
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(target), str(at))
    else:
        at.symlink_to(target)


class Held:
    """Keep a file open so that nobody can replace or remove it (Windows only)."""

    def __init__(self, path: Path) -> None:
        import ctypes
        from ctypes import wintypes

        self._k = ctypes.windll.kernel32
        self._k.CreateFileW.restype = wintypes.HANDLE
        # GENERIC_READ, others may only read, OPEN_EXISTING
        self._h = wintypes.HANDLE(self._k.CreateFileW(str(path), 0x80000000, 1, None, 3, 0, None))
        assert self._h.value != wintypes.HANDLE(-1).value

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._k.CloseHandle(self._h)


# --- repair -------------------------------------------------------------------------------

@both
def test_goes_back_to_the_previous_version_and_restores_the_launcher(box):
    (box.home / "runtime" / "py-b" / "launcher.py").write_bytes(b"broken")
    hooks = box.claude.read_bytes(), box.codex.read_bytes(), (box.home / "install.json").read_bytes()
    done = box.run("repair")
    assert (done.returncode, done.stderr) == (0, ""), done.stdout
    assert "Restored the launcher of runtime py-b.\n" in done.stdout
    assert "Went back from version v2 to version v1." in done.stdout
    assert "Next: start a new agent session" in done.stdout
    assert (box.home / "runtime" / "py-b" / "launcher.py").read_bytes() == b"# launcher py-b\n"
    assert box.read("runtime", "py-b", "active.json") == {"format": 1, "active": "v1", "previous": ""}
    assert (box.claude.read_bytes(), box.codex.read_bytes(), (box.home / "install.json").read_bytes()) == hooks
    assert not list(box.top.rglob("*.new"))


@both
def test_without_a_previous_version_it_switches_the_runtime(box):
    box.active("py-b", "v2", "")
    box.install(previous_runtime="py-a")
    other = {"hooks": [{"type": "command", "command": "their-tool --check", "timeout": 5}]}
    box.codex.write_bytes(dumps({"hooks": {"PreToolUse": [other, {"hooks": [box.entry()]}]}, "note": "ours"}))
    done = box.run("repair")
    assert (done.returncode, done.stderr) == (0, ""), done.stdout
    assert json.loads(box.codex.read_bytes()) == {
        "hooks": {"PreToolUse": [other, {"hooks": [box.entry("py-a")]}]}, "note": "ours"}
    assert json.loads(box.claude.read_bytes()) == box.claude_settings("py-a")
    assert box.read("install.json") == {
        "format": 1, "runtime": "py-a", "previous_runtime": "", "claude_file": box.path(box.claude),
        "codex_file": box.path(box.codex)}
    assert "Went back from runtime py-b to runtime py-a." in done.stdout


@both
def test_a_second_repair_understands_the_files_the_first_one_wrote(box):
    box.install(previous_runtime="py-a")
    assert box.run("repair").returncode == 0
    assert box.run("repair").returncode == 0
    assert (box.read("runtime", "py-b", "active.json")["active"], box.read("install.json")["runtime"]) == ("v1", "py-a")
    box.refused("repair", text="Nothing can be restored.")


@both
def test_restores_only_the_launcher_when_there_is_no_earlier_version(box):
    box.active("py-b", "v2", "")
    (box.home / "runtime" / "py-b" / "launcher.py").unlink()
    done = box.run("repair")
    assert done.returncode == 0, done.stdout
    assert (box.home / "runtime" / "py-b" / "launcher.py").read_bytes() == b"# launcher py-b\n"
    assert box.read("runtime", "py-b", "active.json") == {"format": 1, "active": "v2", "previous": ""}


@both
def test_nothing_to_restore_changes_nothing_and_names_uninstall(box):
    box.active("py-b", "v2", "")
    out = box.refused("repair", text="Nothing can be restored.")
    assert f"{box.script.name}\" uninstall" in out


FOREIGN_CLAUDE = ("extra key", "order", "missing", "extra handler", "different", "legacy changed", "all changed", "wrong runtime")


def foreign_claude(data, case):
    # Round-trip each case so handlers do not share a dict.
    value = json.loads(dumps(data))
    hooks = value["hooks"]
    handlers = hooks["SessionStart"][0]["hooks"]
    if case == "extra key":
        value["other"] = True
    elif case == "order":
        hooks["SessionStart"] = hooks.pop("SessionStart")
    elif case == "missing":
        del hooks["PostToolUse"]
    elif case == "extra handler":
        handlers.append(handlers[0])
    elif case == "different":
        handlers[0]["timeout"] = 1
    else:
        if case == "legacy changed":
            del hooks["Notification"]
        for groups in hooks.values():
            entry = groups[0]["hooks"][0]
            if case == "wrong runtime":
                path = entry["args"][-2]
                sep = "/" if "/" in path else "\\"
                entry["command"] = path.rsplit(sep, 2)[0] + sep + "other" + sep + "python" + sep + "python3"
            else:
                entry["onFailure"] = "allow"
    return value


@pytest.mark.parametrize("verb", ["repair", "uninstall"])
def test_claude_shapes(kind, tmp_path, verb):
    box = Box(tmp_path / "legacy", kind)
    data = box.claude_settings()
    del data["hooks"]["Notification"]
    box.claude.write_bytes(dumps(data))
    box.active("py-b", "v2", "")
    box.install(previous_runtime="py-a")
    done = box.run(verb, *([box.yes] if verb == "uninstall" else []))
    assert (done.returncode, done.stderr) == (0, ""), done.stdout
    if verb == "repair":
        expected = box.claude_settings("py-a")
        del expected["hooks"]["Notification"]
        assert json.loads(box.claude.read_bytes()) == expected
    else:
        assert not box.claude.exists()


def test_claude_shapes_foreign(kind, tmp_path):
    def check(box, case):
        box.active("py-b", "v2", "")
        box.install(previous_runtime="py-a")
        box.claude.write_bytes(dumps(foreign_claude(box.claude_settings(), case)))
        return box.refusal("uninstall", box.yes, text="has settings haltwire cannot")

    cases = {name: name for name in FOREIGN_CLAUDE}
    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, "refused")


def test_a_damaged_install_json_is_refused_by_repair(kind, tmp_path):
    empty = {"previous_runtime": "", "claude_file": "", "codex_file": ""}
    cases = {
        "missing": None, "empty": b"", "binary": b"\xff\xfe\x00",
        "cut off": dumps({"format": 1, "runtime": "py-b", **empty})[:-1],
        "keys missing": dumps({"format": 1, "runtime": "py-b"}),
        "format 2": dumps({"format": 2, "runtime": "py-b", **empty}),
        "not text": dumps({"format": 1, "runtime": ["py-b"], **empty}),
        "key twice": dumps({"format": 1, "runtime": "py-b", **empty}).replace(b"{", b'{\n  "runtime": "py-a",', 1),
    }

    def check(box, content):
        file = box.home / "install.json"
        file.unlink()
        if content is not None:
            file.write_bytes(content)
        return box.refusal("repair", text="so it is not known which runtime is in use. Nothing can be restored. "
                                          "To unblock the agents, remove haltwire with:")

    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, "refused")


BACK = "..\\..\\x"


def test_names_that_haltwire_never_writes_are_refused(kind, tmp_path):
    cases = {f"{field} {name}": (field, name) for field, name in (
        ("previous", ".."), ("previous", BACK), ("previous", "x" * 81), ("active", "../../x"),
        ("runtime", BACK), ("runtime", "."), ("previous_runtime", "a b"), ("previous_runtime", "../py-a"))}

    def check(box, case):
        field, name = case
        if field in ("previous", "active"):
            file = "active.json"
            # A folder with that name exists where it can, so only the name check can stop it.
            if name == "x" * 81:
                (box.home / "runtime" / "py-b" / "versions" / name).mkdir()
            box.active("py-b", **{"active": "v2", "previous": "v1", field: name})
        else:
            file = "install.json"
            box.active("py-b", "v2", "")
            box.install(**{field: name})
        text = f"{file} contains a name that haltwire never writes"
        if box.kind == "sh" and name == BACK:  # repair.sh reads no text with a backslash at all
            text = "Nothing can be restored."
        return box.refusal("repair", text=text)

    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, "refused")


def test_what_is_missing_in_this_runtime_leads_to_uninstall_or_to_the_older_runtime(kind, tmp_path):
    def damage(box, case):
        base = box.home / "runtime" / "py-b"
        if case == "launcher.saved missing":
            (base / "launcher.saved").unlink()
        elif case == "launcher.saved empty":
            (base / "launcher.saved").write_bytes(b"")
        elif case == "active.json cut off":
            (base / "active.json").write_bytes(b'{\n  "format": 1,\n  "act')
        else:
            shutil.rmtree(base / "versions" / "v1")
        first = box.refusal("repair", text="Nothing can be restored.")
        box.install(previous_runtime="py-a")
        done = box.run("repair")
        return (first, done.returncode, box.read("install.json")["runtime"], json.loads(box.codex.read_bytes()) == {
            "hooks": {"PreToolUse": [{"hooks": [box.entry("py-a")]}]}})

    cases = {n: n for n in ("launcher.saved missing", "launcher.saved empty", "active.json cut off",
                            "previous folder missing")}
    assert each(kind, tmp_path, cases, damage) == dict.fromkeys(cases, ("refused", 0, "py-a", True))


def test_an_incomplete_older_runtime_is_not_used(kind, tmp_path):
    def check(box, missing):
        box.active("py-b", "v2", "")
        box.install(previous_runtime="py-a")
        gone = box.home / "runtime" / "py-a" / missing
        shutil.rmtree(gone) if gone.is_dir() else gone.unlink()
        return box.refusal("repair", text="Nothing can be restored.")

    cases = {n: n for n in ("launcher.saved", "active.json", "versions/v0", "python")}
    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, "refused")


@both
def test_repair_says_when_an_agent_has_no_hook(box):
    box.claude.unlink()
    done = box.run("repair")
    assert done.returncode == 3, done.stdout
    assert box.read("runtime", "py-b", "active.json")["active"] == "v1"
    assert f"NOTE: Claude is not protected: {box.path(box.claude)} is missing." in done.stdout


@both
def test_a_hook_file_in_another_place_is_refused(box):
    box.install(codex_file=box.path(box.top / "elsewhere.json"))
    box.refused("repair", text="haltwire uses only " + box.path(box.codex))
    box.refused("uninstall", box.yes, text="haltwire uses only " + box.path(box.codex))


@pytest.mark.skipif(not WINDOWS, reason="needs a file that can't be replaced")
@both
def test_an_error_between_two_files_is_reported_and_a_second_run_finishes(box):
    box.active("py-b", "v2", "")
    box.install(previous_runtime="py-a")
    with Held(box.codex):
        done = box.run("repair")
    assert done.returncode == 3, done.stdout
    assert "Claude now uses runtime py-a." in done.stdout
    assert f"{box.path(box.codex)} could not be replaced" in done.stdout
    # Both hooks point to a complete runtime, and install.json still knows the work.
    assert box.runtime_path("py-b") in json.loads(box.codex.read_bytes())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert box.read("install.json")["runtime"] == "py-b"
    assert not list(box.top.rglob("*.new"))
    done = box.run("repair")
    assert done.returncode == 0, done.stdout
    assert json.loads(box.codex.read_bytes()) == {"hooks": {"PreToolUse": [{"hooks": [box.entry("py-a")]}]}}
    assert box.read("install.json")["runtime"] == "py-a"


def test_a_killed_repair_leaves_working_hooks_and_can_be_repeated(ps):
    ps.active("py-b", "v2", "")
    ps.install(previous_runtime="py-a")
    before = ps.claude.read_bytes()
    with Held(ps.codex):  # the script waits here, between the two hook files
        run = start_hidden(ps.command("repair"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=clean_env())
        end = time.monotonic() + 60
        while time.monotonic() < end:
            try:
                if ps.claude.read_bytes() != before:
                    break
            except PermissionError:  # Windows: it is being replaced at this moment
                pass
            time.sleep(0.02)
        run.kill()
        run.wait()
    assert run.returncode == 1  # TerminateProcess
    assert json.loads(ps.claude.read_bytes()) == ps.claude_settings("py-a")
    assert json.loads(ps.codex.read_bytes()) == {"hooks": {"PreToolUse": [{"hooks": [ps.entry("py-b")]}]}}
    done = ps.run("repair")
    assert done.returncode == 0, done.stdout
    assert ps.read("install.json")["runtime"] == "py-a"
    assert not list(ps.top.rglob("*.new"))


# --- rights and links ---------------------------------------------------------------------

def test_a_link_in_the_path_is_refused(kind, tmp_path):
    def check(box, case):
        verb, which = case
        base = box.home / "runtime"
        at = {"home": box.home, "runtime": base / "py-b", "version": base / "py-b" / "versions" / "v1",
              "older runtime": base / "py-a", "hook folder": box.codex.parent}[which]
        if which == "older runtime":
            box.active("py-b", "v2", "")
            box.install(previous_runtime="py-a")
        real = tmp_path / f"real {verb} {which}"
        at.rename(real)
        link(at, real)
        return box.refusal(verb, *([box.yes] if verb == "uninstall" else []), text=f"{box.path(at)} is a link.")

    cases = {f"{v} {w}": (v, w) for v, w in (
        ("repair", "home"), ("repair", "runtime"), ("repair", "version"), ("repair", "older runtime"),
        ("repair", "hook folder"), ("uninstall", "home"), ("uninstall", "hook folder"))}
    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, "refused")


@both
def test_a_link_deep_in_our_folder_is_refused_or_not_followed_by_uninstall(box):
    outside = box.top.parent / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    at = box.home / "runtime" / "py-b" / "versions" / "v1" / "sandbox" / "out"
    link(at, outside)
    if box.kind == "ps1":
        box.refused("uninstall", box.yes, text=f"{at} is a link.")
    else:
        assert box.run("uninstall", box.yes).returncode == 0
        assert not box.home.exists()
    assert (outside / "keep.txt").read_text() == "keep"


@both
def test_files_of_an_ordinary_user_are_refused(box):
    # Without "trust-me" the rule of a real installation applies: this user is nobody.
    (box.top / "haltwire-test-folder").write_text("")
    for verb in (["repair"], ["uninstall", box.yes]):
        box.refused(*verb, text=f"{box.path(box.top)} belongs to an ordinary user")


@ps_only
def test_items_that_everyone_can_change_are_refused(tmp_path):
    def check(box, item):
        if item.startswith("runtime/py-a"):
            box.active("py-b", "v2", "")
            box.install(previous_runtime="py-a")
        path = box.codex if item == "hooks.json" else box.home / item
        icacls(path, "/grant", "*S-1-1-0:(W)")
        return box.refusal("repair", text=f"{path} can be changed by an ordinary user (S-1-1-0).")

    cases = {n: n for n in ("", "install.json", "runtime/py-b/launcher.saved", "runtime/py-b/active.json",
                            "runtime/py-b/versions/v1/sandbox/__init__.py", "runtime/py-a/python/python.exe",
                            "hooks.json")}
    assert each("ps1", tmp_path, cases, check) == dict.fromkeys(cases, "refused")


@pytest.mark.parametrize("item", ["install.json", "runtime/py-b/versions/v1/sandbox/__init__.py"])
def test_sh_refuses_items_that_everyone_can_change(sh, item):
    path = sh.home / item
    if WINDOWS:
        # Git Bash invents the modes of files unless a folder is mounted with "acl".
        icacls(path, "/grant", "*S-1-1-0:(W)")
        point = f"/hwtest{os.getpid()}"
        line = (f'mount -o acl,user "{sh.top.as_posix()}" {point} 2>/dev/null; '
                f'sh "{posix(sh.script)}" repair --test-root {point}; code=$?; umount {point}; exit $code')
        run = [_git_tool("sh"), "-c", "PATH=/usr/bin; " + line]
        shown = f"{point}/test-programs/haltwire/{item}"
        # The mount changes the paths, so the paths in the files have to change too.
        for file in (sh.home / "install.json", sh.claude, sh.codex):
            file.write_bytes(file.read_bytes().replace(posix(sh.top).encode(), point.encode()))
    else:
        path.chmod(0o666)
        run, shown = sh.command("repair"), str(path)
    before = sh.files()
    done = run_hidden(run, text=True, input="", env=clean_env())
    assert done.returncode == 1, done.stdout + done.stderr
    assert shown in done.stdout and "an ordinary user" in done.stdout
    assert sh.files() == before


# --- the real folders and the test switch -------------------------------------------------

@ps_only
@pytest.mark.parametrize("verb", ["repair", "uninstall"])
def test_ps_needs_an_administrator_and_ignores_the_environment(verb, tmp_path):
    fake = str(tmp_path)
    env = clean_env(ProgramFiles=fake, ProgramW6432=fake, ProgramData=fake, ALLUSERSPROFILE=fake,
                    SystemDrive=fake, PSModulePath=fake)
    done = run_hidden([str(POWERSHELL), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                       str(SCRIPTS / "repair.ps1"), verb], input="", text=True, env=env)
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stdout.startswith(
        r"STOPPED: Administrator rights are needed. This changes C:\Program Files\haltwire, "
        r"C:\Program Files\ClaudeCode\managed-settings.d\60-haltwire.json and "
        r"C:\ProgramData\OpenAI\Codex\hooks.json.")
    assert f'repair.ps1" {verb}' in done.stdout
    assert done.stdout.rstrip().endswith("Nothing was changed.")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("verb", ["repair", "uninstall"])
def test_sh_needs_root(verb):
    done = run_hidden([_git_tool("sh"), posix(SCRIPTS / "repair.sh"), verb], input="", text=True, env=clean_env())
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stdout.startswith("STOPPED: Administrator rights are needed. This changes /")
    assert f'repair.sh" {verb}' in done.stdout


def test_the_test_switch_accepts_only_a_marked_folder(kind, tmp_path):
    def check(box, case):
        if case == "no marker":
            (box.top / "haltwire-test-folder").unlink()
        top = {"relative": box.top.name, "slash at the end": box.path(box.top) + ("\\" if kind == "ps1" else "/"),
               "empty": "", "real folder": r"C:\Program Files" if kind == "ps1" else "/opt"}.get(case, box.path(box.top))
        command = box.command("uninstall", box.yes)
        command[-1] = top
        before = box.files()
        done = run_hidden(command, input="", text=True, env=clean_env(), timeout=90, cwd=box.top.parent)
        says = "needs the full path of a folder that holds a file named haltwire-test-folder" in done.stdout
        return done.returncode, says, box.files() == before

    cases = {n: n for n in ("no marker", "relative", "slash at the end", "empty", "real folder")}
    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, (1, True, True))


def test_wrong_arguments_show_the_usage(kind, tmp_path):
    def check(box, args):
        before = box.files()
        done = box.run(*args)
        return done.returncode, "Usage: repair." in done.stdout, box.files() == before

    cases = {"none": [], "unknown": ["destroy"], "two": ["repair", "extra"]}
    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, (2, True, True))


def test_ps_uses_no_command_that_a_module_of_the_user_could_replace():
    if not WINDOWS:
        pytest.skip("Windows PowerShell 5.1")
    code = (
        "$t=$null;$e=$null;$a=[Management.Automation.Language.Parser]::ParseFile('%s',[ref]$t,[ref]$e);"
        "$own=@($a.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|%%{$_.Name});"
        "$a.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)|%%{$_.GetCommandName()}|"
        "?{$_ -and $own -notcontains $_}|sort -Unique") % (SCRIPTS / "repair.ps1")
    done = run_hidden([str(POWERSHELL), "-NoProfile", "-Command", code], input="", text=True)
    assert (done.stdout.strip(), done.stderr) == ("", "")


# --- uninstall ----------------------------------------------------------------------------

@both
def test_uninstall_removes_our_files_and_nothing_else(box):
    org = {box.claude.parent.parent / "managed-settings.json": b'{"permissions": {}}\r\n',
           box.claude.parent / "10-company.json": b"{ not json",
           box.codex.parent / "config.toml": b"x = 1\n"}
    for path, data in org.items():
        path.write_bytes(data)
    done = box.run("uninstall", box.yes)
    assert (done.returncode, done.stderr) == (0, ""), done.stdout
    assert "Every project of every user loses its protection" in done.stdout
    assert "haltwire is removed. Next:" in done.stdout
    assert done.stdout.index("Open Claude Code and Codex sessions may go on without protection") < done.stdout.index("Removed ")
    assert "`claude --resume`" in done.stdout
    assert box.files() == {"haltwire-test-folder": b"trust-me",
                           **{str(p.relative_to(box.top)): d for p, d in org.items()}}
    assert not box.home.exists()


@both
def test_uninstall_asks_first(box):
    for answer in ("", "y\n"):
        out = box.refused("uninstall", text="Not confirmed.", answer=answer)
        assert "WARNING" in out
    assert box.run("uninstall", answer="yes\n").returncode == 0
    assert not box.home.exists() and not box.claude.exists() and not box.codex.exists()


THEIRS = r'''{"version": 1.0, "big": 123456789012345678901234567890, "when": "\/Date(1700000000000)\/",
 "hooks": {"PreToolUse": [
  {"matcher": "Bash", "hooks": [{"type": "command", "command": "their-tool \u00e9 \"q\" C:\\x\\"}, OURS]},
  {"hooks": [OURS]}, {"hooks": []}, {"extra": true, "hooks": [OURS]}],
  "Stop": [{"hooks": [{"command": "bye", "A": 1, "a": 2, "empty": {}, "tiny": 1e-30}]}], "SessionStart": [{"hooks": [OURS]}],
  "Notification": []}}'''


def test_uninstall_keeps_the_entries_of_others_equal(ps):
    ps.codex.write_text(THEIRS.replace("OURS", json.dumps(ps.entry())), encoding="utf-8")
    want = json.loads(THEIRS.replace("OURS", "null"), object_pairs_hook=list, parse_float=str, parse_int=str)
    hooks = dict(want)["hooks"]
    pre = dict(hooks)["PreToolUse"]
    pre[0] = [("matcher", "Bash"), ("hooks", dict(pre[0])["hooks"][:1])]
    del pre[3], pre[1]
    hooks[:] = [(k, v) for k, v in hooks if k != "SessionStart"]
    done = ps.run("uninstall", ps.yes)
    assert done.returncode == 0, done.stdout
    assert json.loads(ps.codex.read_text(encoding="utf-8"), object_pairs_hook=list, parse_float=str,
                      parse_int=str) == want
    assert "All other entries are unchanged." in done.stdout
    assert not ps.home.exists()


def test_sh_stops_when_hooks_json_holds_entries_of_others(sh):
    sh.codex.write_bytes(dumps({"hooks": {"PreToolUse": [
        {"hooks": [{"type": "command", "command": "their-tool"}]}, {"hooks": [sh.entry()]}]}}))
    out = sh.refused("uninstall", sh.yes, text="holds entries that are not from haltwire")
    lines = sh.codex.read_text().splitlines()
    number = next(i for i, line in enumerate(lines, 1) if '"command"' in line and "launcher.py" in line)
    assert f"{number}:{lines[number - 1]}" in out
    # After the person took the entry out, uninstall goes through and leaves the file alone.
    rest = dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "their-tool"}]}]}})
    sh.codex.write_bytes(rest)
    assert sh.run("uninstall", sh.yes).returncode == 0
    assert sh.codex.read_bytes() == rest


@pytest.mark.parametrize("extra", [b'"description": "x",\n  ', b'"env": {\n    "A": "b"\n  },\n  '])
def test_sh_stops_for_any_line_haltwire_does_not_write(sh, extra):
    sh.codex.write_bytes(sh.codex.read_bytes().replace(b'"hooks": {', extra + b'"hooks": {', 1))
    sh.refused("uninstall", sh.yes, text="holds entries that are not from haltwire")


@both
def test_uninstall_stops_when_our_path_stands_in_a_strange_place(box):
    data = json.loads(box.codex.read_bytes())
    box.codex.write_bytes(dumps({**data, "note": box.runtime_path()}))
    box.refused("uninstall", box.yes, text={
        "ps1": "mentions haltwire in a place where haltwire never writes",
        "sh": "holds entries that are not from haltwire"}[box.kind])


def test_a_replaced_hook_file_keeps_its_rights(ps):
    ps.active("py-b", "v2", "")
    ps.install(previous_runtime="py-a")
    icacls(ps.claude, "/inheritance:r", "/grant:r", f"{os.environ['USERNAME']}:F", "*S-1-5-11:(RX)")

    def rights() -> list[str]:
        out = run_hidden([str(SYSTEM32 / "icacls.exe"), str(ps.claude)], input="", text=True).stdout
        return sorted(line.replace(str(ps.claude), "").strip() for line in out.splitlines()[:-1])

    before = rights()
    assert ps.run("repair").returncode == 0
    assert ps.claude_settings("py-a")["hooks"]["SessionStart"][0]["hooks"][0]["command"] in json.dumps(json.loads(ps.claude.read_bytes())).replace("\\\\", "\\").replace('\\"', '"')
    assert rights() == before


def test_uninstall_stops_at_a_broken_hooks_json_with_our_entry(ps):
    ps.codex.write_bytes(ps.codex.read_bytes()[:-1])
    ps.refused("uninstall", ps.yes, text="is not valid JSON, so haltwire's entry can't be taken out")


@both
def test_uninstall_leaves_a_hooks_json_without_our_entry_alone(box):
    for content in (b"{ broken", b'{"hooks":{"Stop":[ ]}}'):
        box.codex.write_bytes(content)
        before = box.run("uninstall", box.yes)
        assert before.returncode == 0, before.stdout
        assert box.codex.read_bytes() == content


@both
def test_uninstall_names_the_hook_of_an_older_haltwire(box):
    old = dumps({"hooks": {"PreToolUse": [{"hooks": [{"command": "python -I haltwire_codex_machine.py"}]}]}})
    box.codex.write_bytes(old)
    done = box.run("uninstall", box.yes)
    assert done.returncode == 3, done.stdout
    assert "still holds the hook of an older haltwire" in done.stdout
    assert box.codex.read_bytes() == old and not box.home.exists()


def test_uninstall_works_with_a_damaged_install_json_and_pointer(kind, tmp_path):
    def check(box, content):
        (box.home / "install.json").unlink()
        if content is not None:
            (box.home / "install.json").write_bytes(content)
        (box.home / "runtime" / "py-b" / "active.json").write_bytes(b"garbage")
        return box.run("uninstall", box.yes).returncode, box.files()

    cases = {"missing": None, "cut off": b"{", "binary": b"\xff\xfe"}
    assert each(kind, tmp_path, cases, check) == dict.fromkeys(cases, (0, {"haltwire-test-folder": b"trust-me"}))


@both
def test_uninstall_without_an_installation_says_so(box):
    shutil.rmtree(box.home)
    box.claude.unlink()
    box.codex.unlink()
    done = box.run("uninstall", box.yes)
    assert (done.returncode, "Nothing to remove." in done.stdout) == (0, True)


@pytest.mark.skipif(not WINDOWS, reason="needs a file that can't be removed")
@both
def test_uninstall_stopped_between_the_hook_files_keeps_the_launcher(box):
    with Held(box.codex):
        done = box.run("uninstall", box.yes)
    assert done.returncode == 3, done.stdout
    assert not box.claude.exists() and box.codex.exists()
    assert (box.home / "runtime" / "py-b" / "launcher.py").exists(), "Codex still starts it"
    assert box.run("uninstall", box.yes).returncode == 0
    assert box.files() == {"haltwire-test-folder": b"trust-me"}


@pytest.mark.skipif(not WINDOWS, reason="needs a file that can't be removed")
@both
def test_uninstall_with_a_file_in_use_can_be_repeated(box):
    with Held(box.home / "runtime" / "py-b" / "python" / "python.exe"):
        done = box.run("uninstall", box.yes)
    assert done.returncode == 3, done.stdout
    assert "Close all agents and programs that use it." in done.stdout
    assert not box.claude.exists() and not box.codex.exists()
    assert (box.home / box.script.name).exists(), "the person needs it for the second run"
    assert box.run("uninstall", box.yes).returncode == 0
    assert box.files() == {"haltwire-test-folder": b"trust-me"}


def test_uninstall_removes_paths_longer_than_windows_normally_allows(ps):
    deep = "\\\\?\\" + str(ps.home / "runtime" / "py-b" / "python") + ("\\" + "n" * 60) * 4
    os.makedirs(deep)
    with open(deep + "\\f.py", "w") as f:
        f.write("x")
    done = ps.run("uninstall", ps.yes)
    assert done.returncode == 0, done.stdout
    assert not ps.home.exists()


@both
def test_the_installed_copy_can_run_and_remove_itself(box):
    box.script = box.home / box.script.name
    done = box.run("repair")
    assert (done.returncode, done.stderr) == (0, ""), done.stdout
    done = box.run("uninstall", box.yes)
    assert (done.returncode, done.stderr) == (0, ""), done.stdout
    assert not box.home.exists()


def test_the_sh_script_runs_in_a_plain_posix_shell(sh):
    assert sh.run("repair", shell="dash").returncode == 0
    assert sh.read("runtime", "py-b", "active.json")["active"] == "v1"
    sh.active("py-b", "v1", "")
    sh.install(previous_runtime="py-a")
    assert sh.run("repair", shell="dash").returncode == 0
    assert sh.read("install.json")["runtime"] == "py-a"
    assert sh.run("uninstall", "--yes", shell="dash").returncode == 0
    assert not sh.home.exists()
