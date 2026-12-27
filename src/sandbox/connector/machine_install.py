"""Independent managed hook installation for Claude Code and Codex."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from contextlib import contextmanager
from pathlib import Path


from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_runtime as rt

EVENTS = (*cm.EVENTS, "UserPromptSubmit", "PostToolUse", "PostToolUseFailure", "Notification")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
AGENTS = ("claude", "codex")


def managed():
    if os.name == "nt":
        return cm.program_files() / "ClaudeCode"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    return Path("/etc/claude-code")


def dropin():
    return managed() / "managed-settings.d/60-haltwire.json"


def program(agent):
    # Inspect files only. In particular, do not run a PATH hit with --version.
    suffixes = (".exe", ".cmd", ".bat", ".ps1") if os.name == "nt" else ("",)
    for folder in [*map(Path, os.get_exec_path()), Path.home() / ".local/bin"]:
        if not folder.is_absolute() or folder == Path.cwd():
            continue
        for ext in suffixes:
            path = folder / (agent + ext)
            if path.is_file():
                return path
    return None


def version(path):
    path = path.resolve()
    if VERSION.fullmatch(path.stem if path.suffix == ".exe" else path.name):
        return path.stem if path.suffix == ".exe" else path.name
    for folder in (path.parent, path.parent / "node_modules/@anthropic-ai/claude-code"):
        try:
            data = json.loads((folder / "package.json").read_bytes())
            if data.get("name") == "@anthropic-ai/claude-code":
                return data["version"]
        except (OSError, ValueError, AttributeError, KeyError):
            pass
    if os.name == "nt" and path.suffix.lower() == ".exe":
        import ctypes as c
        api = c.windll.version
        size = api.GetFileVersionInfoSizeW(str(path), None)
        if size:
            buf = c.create_string_buffer(size)
            info, length = c.POINTER(c.c_uint32)(), c.c_uint()
            if (api.GetFileVersionInfoW(str(path), 0, size, buf)
                    and api.VerQueryValueW(buf, "\\", c.byref(info), c.byref(length))
                    and length.value >= 16 and info[0] == 0xFEEF04BD):
                return f"{info[2] >> 16}.{info[2] & 65535}.{info[3] >> 16}"
    return None


def higher_source():
    # Offline evidence only. A remote policy for another login may be invisible.
    config = Path(os.getenv("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    for name in ("remote-settings.json", "remote-settings"):
        path = config / name
        if cm.exists(path) and (not path.is_file() or json.loads(path.read_bytes())):
            return f"remote policy {path}"
    if os.name == "nt":
        import winreg
        key = r"SOFTWARE\Policies\ClaudeCode"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as handle:
                if winreg.QueryInfoKey(handle)[:2] != (0, 0):
                    return "HKLM\\" + key
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ValueError(f"cannot check HKLM\\{key}") from exc
    elif sys.platform == "darwin":
        path = Path("/Library/Managed Preferences/com.anthropic.claudecode.plist")
        if cm.exists(path):
            return f"managed plist {path}"
    return None


def settings(entry):
    return {"hooks": {event: [{"hooks": [entry]}] for event in EVENTS}}


def check_claude():
    source = higher_source()
    if source:
        raise ValueError(f"higher-ranked Claude settings from {source}")
    folder = dropin().parent
    for path in (managed(), folder):
        if cm.exists(path):
            cm.chain(path)
    main = managed() / "managed-settings.json"
    paths = [main] if cm.exists(main) else []
    if cm.exists(folder):
        paths += sorted(p for p in folder.iterdir() if p.suffix.lower() == ".json")
    for path in paths:
        cm.chain(path)
        try:
            data = json.loads(path.read_text("utf-8-sig"))
            if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
                raise ValueError()
        except ValueError as exc:
            raise ValueError(f"malformed managed settings in {path}") from exc
        if data.get("disableAllHooks", False) is not False:
            raise ValueError(f"disableAllHooks in {path}")
        if path == dropin() and not owned(data):
            raise ValueError(f"foreign settings in {path}")


def owned(data):
    try:
        entry = data["hooks"]["PreToolUse"][0]["hooks"][0]
        root = Path(entry["args"][-2]).parent
        program = Path(entry["command"])
        if root.parent != rt.home() / "runtime" or not program.is_absolute():
            return False
        if not re.fullmatch(r"python[0-9.]*(?:\.exe)?", program.name) or ".." in program.parts or root.name == "..":
            return False
        # A copied interpreter belongs to the launcher's own runtime.
        copied = root / ("python" if os.name == "nt" else "python/bin")
        if program.is_relative_to(root.parent) and program.parent != copied:
            return False
        expected = settings(rt.handler("claude", root, program))
        # Only the last event was absent before Notification.
        if "Notification" not in data["hooks"]:
            del expected["hooks"]["Notification"]
        return json.dumps(data) == json.dumps(expected)
    except (TypeError, KeyError, IndexError, AttributeError):
        return False


def check_version(path, override):
    actual = version(path) if path else None
    if not actual or not VERSION.fullmatch(str(actual)):
        actual = override
    if not actual or not VERSION.fullmatch(actual):
        raise ValueError("unknown Claude version. Specify --claude-version X.Y.Z")
    if tuple(map(int, actual.split("."))) < (2, 1, 295):
        raise ValueError("Claude Code 2.1.295 or later required for onFailure")


def record(agent, root, path):
    file = rt.home() / "install.json"
    data = dict(format=1, runtime="", previous_runtime="", claude_file="", codex_file="")
    if cm.exists(file):
        cm.chain(file)
        data = json.loads(file.read_bytes())
        if data["format"] != 1:
            raise ValueError("unknown install format")
    if root and data["runtime"] != root.name:
        data.update(previous_runtime=data["runtime"], runtime=root.name)
    data[agent + "_file"] = str(path) if path else ""
    cm._write(file, json.dumps(data, indent=2))


def _hold(path):
    """A descriptor of the lock file, or None while another installation holds it."""
    if os.name == "nt":
        import ctypes as c
        import msvcrt
        from ctypes import wintypes as w

        create = c.WinDLL("kernel32", use_last_error=True).CreateFileW
        create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
        create.restype = w.HANDLE
        # Shared with nobody, and Windows deletes it with the last handle, also after a crash.
        # GENERIC_WRITE, OPEN_ALWAYS, DELETE_ON_CLOSE | OPEN_REPARSE_POINT
        handle = create(str(path), 0x40000000, 0, None, 4, 0x04200000, None)
        if handle != w.HANDLE(-1).value:
            return msvcrt.open_osfhandle(handle, 0)
        if c.get_last_error() == 32:  # sharing violation
            return None
        raise c.WinError(c.get_last_error())
    import fcntl

    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.samestat(os.fstat(fd), os.stat(path, follow_symlinks=False)):
            return fd
    except (BlockingIOError, FileNotFoundError):
        pass  # held, or removed by its last holder a moment ago
    except BaseException:
        os.close(fd)
        raise
    os.close(fd)
    return None


@contextmanager
def machine_lock():
    """One installation or removal at a time, for the whole computer.

    The file is next to the installation folder, so it outlives a removal. Only administrators
    can open it: an ordinary program can't hold the lock and block an upgrade or a removal."""
    path = rt.home().with_name(rt.home().name + "-install.lock")
    until = time.monotonic() + 2
    while (fd := _hold(path)) is None:
        if time.monotonic() >= until:
            raise cm.MachineInstallError("Machine installation is busy. Try again in a few seconds.")
        time.sleep(.05)
    try:
        yield
    finally:
        if os.name != "nt":
            path.unlink(missing_ok=True)
        os.close(fd)


@machine_lock()
def install_agent(agent, from_source, report):
    return _install_agent(agent, from_source, report)


def _install_agent(agent, from_source, report):
    cm._require_admin()
    root, entry = rt.prepare(agent, from_source, report)
    if agent == "claude":
        cm.ensure(managed())
        cm.ensure(dropin().parent)
        check_claude()
        path = dropin()
        cm._write(path, json.dumps(settings(entry), indent=2))
    else:
        path = cm.install(entry)
    record(agent, root, path)
    data = json.loads((rt.home() / "install.json").read_bytes())
    text = "".join(file.read_text("utf-8") for file in (dropin(), cm.hooks_file()) if cm.exists(file))
    keep = {data["runtime"], data["previous_runtime"]}
    keep |= {p.name for p in (rt.home() / "runtime").iterdir() if p.name in text}
    rt.prune(keep - {""}, report)
    return path


@machine_lock()
def remove_agent(agent):
    return _remove_agent(agent)


def _remove_agent(agent):
    cm._require_admin()
    if agent == "codex":
        found = cm.remove()
    else:
        path = dropin()
        found = cm.exists(path)
        if found:
            cm.chain(path)
            if not owned(json.loads(path.read_bytes())):
                raise ValueError(f"foreign settings in {path}")
            path.unlink()
    if cm.exists(rt.home()):
        cm.chain(rt.home())
        if cm.exists(dropin()) or (cm.exists(cm.hooks_file()) and cm.edit(cm._read_hooks())):
            record(agent, None, None)
        else:
            clean()
    return found


def clean():
    folder = rt.home()
    runtime = folder / "runtime"
    if cm.exists(runtime):
        for path in rt.tree(runtime):
            cm.check(path)
        shutil.rmtree(runtime)
    for name in (rt.REPAIR, rt.REPAIR.replace("repair", "statusline"), "install.json"):
        path = folder / name
        if cm.exists(path):
            cm.check(path)
            path.unlink()
    if not any(folder.iterdir()):
        folder.rmdir()


def run(install, only, from_source=False, override=None):
    import click

    if not cm.is_admin():
        return _run(install, only, from_source, override)
    try:
        with machine_lock():
            return _run(install, only, from_source, override)
    except (cm.MachineInstallError, OSError) as exc:
        raise click.ClickException(f"Cannot lock the machine installation. {exc}") from exc


def _advice(exc):
    """What a person can do about a place that ordinary users can change."""
    if not isinstance(exc, cm.OpenPlaceError):
        return []
    path = exc.path
    ours = {*cm.system_folders(), managed(), dropin().parent, dropin(), cm.hooks_file(), cm.starter_file(),
            rt.home()}
    if path not in ours:
        # The same lock on ProgramData or a drive would break other programs. And a command never
        # contains a name that somebody else chose: PowerShell runs `$( )` in it, as administrator.
        return [f"{path} was not made by haltwire. Find out who needs that right before you take it away."]
    lines = []
    if path.is_dir():
        from sandbox.connector.open_questions import clean

        try:
            names = sorted(clean(p.name, 60) for p in path.iterdir())
        except OSError:
            names = ["(can't be read)"]
        more = f" and {len(names) - 10} more" if len(names) > 10 else ""
        lines.append(f"Check what is in {path} first: an ordinary user could have put it there. "
                     f"It holds: {', '.join(names[:10]) or 'nothing'}{more}")
    else:
        lines.append(f"Read {path} first: an ordinary user could have changed it.")
    return [*lines, "Lock it as administrator if that is right, then start this again:",
            *(f"  {line}" for line in cm.how_to_lock(path))]


def _run(install, only, from_source, override):
    import click

    from sandbox.connector import machine_state, project_hooks

    agents = (only,) if only else AGENTS
    action = "init" if install else "uninstall"
    if override and not VERSION.fullmatch(override):
        raise click.UsageError("use --claude-version X.Y.Z")
    if not install:
        click.echo("Warning: removing a machine hook ends its protection in every project.")
    admin = cm.is_admin()
    results, ready, advice = {}, [], []
    failed = not admin
    for agent in agents:
        try:
            path = program(agent) if install else None
            if install and not path and not (agent == "claude" and override):
                results[agent] = "not found"
                continue
            if install and agent == "claude":
                check_version(path, override)
                check_claude()
            elif agent == "codex":
                cm.preflight()
            ready.append(agent)
        except Exception as exc:
            failed = True
            advice += _advice(exc)
            results[agent] = f"failed: {exc}"
    click.echo("Plan: " + ", ".join(f"{a} {action if a in ready else results[a]}" for a in agents))
    if not admin:
        cmd = f"haltwire {action} --global"
        if only:
            cmd += f" --only {only}"
        if from_source:
            cmd += " --from-source"
        if override:
            cmd += " --claude-version " + override
        click.echo("As administrator run it again: " + cmd)
    elif install and ready:
        click.echo("Only elevate a trusted installation. Anyone who could modify it could "
                   "also change the files and hashes being copied.")
    if not install:
        project_hooks.warn_unprotected(agents)
        installed = [agent for agent in ready if machine_state.look(agent)[0] != "absent"]
        if installed:
            # They keep the hook in memory, and a hook without its program blocks the agent.
            # Not always: some sessions notice that the hook is gone and go on.
            click.echo("Open Claude Code and Codex sessions may go on without protection, or block every "
                       "message until they are started again. Close them first if you can.")
    for agent in ready:
        try:
            if not admin:
                results[agent] = "administrator rights required"
            elif install:
                path = _install_agent(agent, from_source, click.echo)
                results[agent] = f"installed {path}" + (" (no trust step)" if agent == "codex" else "")
            else:
                results[agent] = "removed" if _remove_agent(agent) else "absent"
        except Exception as exc:
            failed = True
            advice += _advice(exc)
            results[agent] = f"failed: {exc}"
    for agent in agents:
        click.echo(f"{agent}: {results[agent]}")
    for line in dict.fromkeys(advice):  # both agents can meet the same folder
        click.echo(line)
    claude = results.get("claude", "")
    if claude.startswith("installed"):
        click.echo("Each user can show the status line badge, without administrator rights: haltwire badge on")
    elif claude in ("removed", "absent"):
        click.echo("Each user who turned the status line badge on should run: haltwire badge off")
    if "removed" in results.values():
        click.echo("Start your agents again now. In Claude Code, `claude --resume` in the same folder "
                   "continues a conversation.")
    if install:
        project_hooks.list_old()
    if failed:
        raise click.exceptions.Exit(1)
