"""Independent managed hook installation for Claude Code and Codex."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path


from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_runtime as rt

EVENTS = (*cm.EVENTS, "UserPromptSubmit", "PostToolUse", "PostToolUseFailure")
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
        return data == settings(entry) and entry["args"][-1] == "claude" and "launcher.py" in entry["args"][-2]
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


def install_agent(agent, from_source, report):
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


def remove_agent(agent):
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

    agents = (only,) if only else AGENTS
    action = "init" if install else "uninstall"
    if override and not VERSION.fullmatch(override):
        raise click.UsageError("use --claude-version X.Y.Z")
    if not install:
        click.echo("Warning: removing a machine hook ends its protection in every project.")
    admin = cm.is_admin()
    results, ready = {}, []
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
    for agent in ready:
        try:
            if not admin:
                results[agent] = "administrator rights required"
            elif install:
                path = install_agent(agent, from_source, click.echo)
                results[agent] = f"installed {path}" + (" (no trust step)" if agent == "codex" else "")
            else:
                results[agent] = "removed" if remove_agent(agent) else "absent"
        except Exception as exc:
            failed = True
            results[agent] = f"failed: {exc}"
    for agent in agents:
        click.echo(f"{agent}: {results[agent]}")
    claude = results.get("claude", "")
    if claude.startswith("installed"):
        click.echo("Each user can show the status line badge, without administrator rights: haltwire badge on")
    elif claude in ("removed", "absent"):
        click.echo("Each user who turned the status line badge on should run: haltwire badge off")
    if failed:
        raise click.exceptions.Exit(1)
