"""Projects that still have haltwire's own hooks, once a machine-wide hook checks every project.

``haltwire init`` uses :class:`Move`. The order keeps a working check in place at every moment,
also after a crash: a project hook goes last, one file at a time, and only right after the
machine-wide hook was read completely and found in order. The stub files stay in .sandbox/hooks,
because a session that is already running may still start them.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import click

from sandbox.connector import (
    codex_install,
    codex_machine,
    coverage,
    doctor,
    install,
    keyhome,
    machine_install,
    machine_state,
    trust,
    workspace,
)
from sandbox.connector.json_cut import cut, unique_object
from sandbox.connector.layout import FolderLayout
from sandbox.connector.quiet import git_probe
from sandbox.connector.workspace import WorkspaceError, _plain, _present, _read

AGENTS = machine_install.AGENTS
LOCAL = ".claude/settings.local.json"
FILES = {"claude": install._SETTINGS_CANDIDATES, "codex": (".codex/hooks.json",)}
ABSENT = "there is no machine-wide hook"
MAX_SIZE = 4_000_000
_ERRORS = (OSError, ValueError, RuntimeError)  # also WorkspaceError and RecursionError

_NAMES = {"claude": "(?:pretooluse|posttooluse|sessionstart|userpromptsubmit)", "codex": "codex_pretooluse"}
_STUB = {agent: re.compile(rf"(?:^|/)\.sandbox/hooks/{name}\.py\Z", re.I) for agent, name in _NAMES.items()}
_PYTHON = re.compile(r"(?:pythonw?(?:\d+(?:\.\d+)*)?t?|python~\d+|pypy3?)(?:\.exe)?", re.I)
_LINE = re.compile(r"""(?:"([^"]+)"|([^\s"']+)) -I (?:"([^"]+)"|'([^']+)')""")


def _python(program: str) -> bool:
    path = program.replace("\\", "/")
    if "/" in path and not re.match(r"^(?:[A-Za-z]:)?/", path):
        return False
    return bool(_PYTHON.fullmatch(path.split("/")[-1]))


def _script(command) -> str:
    if not isinstance(command, str):
        return ""
    line = _LINE.fullmatch(command)
    if not line or not _python(line[1] or line[2]):
        return ""
    return (line[3] or line[4]).replace("\\", "/")


def _starts_our_stub(agent: str, handler) -> bool:
    if not isinstance(handler, dict) or handler.get("type") != "command":
        return False
    command = handler.get("command")
    if "args" in handler:
        args = handler["args"]
        if (agent != "claude" or not isinstance(command, str) or not _python(command)
                or not isinstance(args, list) or len(args) != 2 or args[0] != "-I"
                or not isinstance(args[1], str)):
            return False
        script = args[1].replace("\\", "/")
    else:
        script = _script(command)
    if "commandWindows" in handler:
        if agent != "codex" or _script(handler["commandWindows"]) != script:
            return False
    return bool(re.match(r"^(?:[A-Za-z]:)?/", script) and _STUB[agent].search(script))


def keep_other_handlers(agent: str, groups: list) -> list:
    """Refresh only our handlers. A shared matcher still belongs to the user."""
    kept = []
    for group in groups:
        if not isinstance(group, dict) or agent == "claude" and not group.get(install._MARKER):
            kept.append(group)
            continue
        handlers = group.get("hooks")
        if not isinstance(handlers, list):
            kept.append(group)
            continue
        others = [h for h in handlers if not _starts_our_stub(agent, h)]
        if others or not handlers:
            group = dict(group, hooks=others)
            if agent == "claude":
                group.pop(install._MARKER, None)
            kept.append(group)
    return kept


def _group(agent: str, group) -> list[tuple] | None:
    """What to take out of one matcher group. ``[()]`` is the whole group, None is nothing."""
    if not isinstance(group, dict):
        return None
    marked = agent == "claude" and bool(group.get(install._MARKER))
    handlers = group.get("hooks")
    if not isinstance(handlers, list):
        return None
    ours = [i for i, handler in enumerate(handlers) if _starts_our_stub(agent, handler)]
    if not ours:
        return None
    if len(ours) == len(handlers):
        return [()]
    return [("hooks", i) for i in ours] + ([(install._MARKER,)] if marked else [])


def _entries(agent: str, data: dict) -> dict[str, list[tuple]]:
    """{event: paths of our entries}, as short as possible: an emptied list goes with them."""
    hooks, result = data.get("hooks"), {}
    for event, groups in hooks.items() if isinstance(hooks, dict) else ():
        if not isinstance(groups, list):
            continue
        found = {i: paths for i, group in enumerate(groups) if (paths := _group(agent, group))}
        if not found:
            continue
        if len(found) == len(groups) and all(paths == [()] for paths in found.values()):
            result[event] = [("hooks", event)]
        else:
            result[event] = [("hooks", event, i, *path) for i, paths in found.items() for path in paths]
    if result and len(result) == len(hooks) and all(paths == [("hooks", e)] for e, paths in result.items()):
        return {event: [("hooks",)] for event in result}
    return result


def _load(root: Path, name: str) -> bytes | None:
    """The content, or None if there is no such file. Never through a link."""
    path = root / name
    if not _present(path.parent):
        return None
    _plain(path.parent, directory=True)
    if not _present(path):
        return None
    _plain(path)
    if path.stat().st_size > MAX_SIZE:
        raise ValueError("the file is too large")
    return path.read_bytes()


def _parse(raw: bytes) -> dict:
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def _name_others(agent: str, name: str, data: dict) -> None:
    hooks = data.get("hooks")
    for event, groups in hooks.items() if isinstance(hooks, dict) else ():
        for group in groups if isinstance(groups, list) else ():
            handlers = group.get("hooks") if isinstance(group, dict) else None
            for handler in handlers if isinstance(handlers, list) else ():
                if not _starts_our_stub(agent, handler):
                    command = handler.get("command") if isinstance(handler, dict) else None
                    label = command or "(custom)"
                    if isinstance(handler, dict) and "args" in handler:
                        label = f"{label} {handler['args']}"
                    if isinstance(handler, dict) and "commandWindows" in handler:
                        label = f"{label} (Windows: {handler['commandWindows']})"
                    _say(f"{coverage.NAMES[agent]}: keeping {name} {event} handler {label}")


def own(root: Path, agent: str, *, report: bool = False) -> tuple[dict[str, set], dict[str, str]]:
    """({file: events with our entry}, {file that can't be read: why})."""
    found, faults = {}, {}
    for name in FILES[agent]:
        try:
            raw = _load(root, name)
            data = _parse(raw) if raw is not None else {}
            events = set(_entries(agent, data))
            if report:
                _name_others(agent, name, data)
        except _ERRORS as exc:
            faults[name] = str(exc) or type(exc).__name__
            continue
        if events:
            found[name] = events
    return found, faults


# --- taking them out ------------------------------------------------------------------------

def _swap(path: Path, before: bytes, after: bytes | None) -> None:
    """Replace or delete *path* in one step, but not if somebody has just changed it."""
    tmp = None
    try:
        if after is not None:
            with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".haltwire-", delete=False) as out:
                tmp = Path(out.name)
                out.write(after)
                out.flush()
                os.fsync(out.fileno())
            shutil.copymode(path, tmp)
        _plain(path)
        if path.read_bytes() != before:
            raise WorkspaceError("the file was changed at the same moment. Run haltwire init again")
        if tmp is None:
            path.unlink()
        else:
            os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def remove(root: Path, agent: str, name: str) -> None:
    """Take our entries out of one file. Everything else stays byte for byte."""
    raw = _load(root, name)
    if raw is None:
        return
    paths = {path for found in _entries(agent, _parse(raw)).values() for path in found}
    if paths:
        text = cut(raw.decode("utf-8"), sorted(paths, key=str))
        _swap(root / name, raw, text.encode("utf-8") if _parse(text.encode("utf-8")) else None)


def _tracked(root: Path, name: str) -> bool | None:
    """Is this file in version control? None if that can't be told."""
    marks = {mark for folder in (root, *root.parents) for mark in (".git", ".hg", ".svn")
             if _present(folder / mark)}
    if not marks:
        return False
    if marks != {".git"}:
        return None
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    try:
        done = subprocess.run(
            git_probe(str(root), "-C", str(root), "ls-files", "-z", "--", f":(icase){name}"),
            capture_output=True, timeout=5, stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(done.stdout) if done.returncode == 0 else None


# --- one project: haltwire init -------------------------------------------------------------

def machine_fault(agent: str, root: Path) -> str:
    """Why the machine-wide hook can't replace the project's own hook, or "". Reads all of it.

    ``verify`` alone is not enough: it finds no fault in a hook that is absent or of 0.1.x."""
    try:
        state, runtime, fault = machine_state.look(agent)
        if state == "absent":
            return ABSENT
        if state != "locked":
            return fault or "it is damaged"
        if not isinstance(runtime, tuple):
            return ("it is the old one of haltwire 0.1.8 to 0.1.12. Run `haltwire init --global` "
                    "as administrator to replace it")
        if agent == "claude":
            fault = _claude_version()
        else:
            fault = doctor.codex_switch(FolderLayout(root))
        return fault or "; ".join(machine_state.verify(agent))
    except Exception as exc:  # noqa: BLE001 - what can't be checked is a fault
        return str(exc) or type(exc).__name__


def _claude_version() -> str:
    """An older Claude Code may not read our file in the managed folder at all."""
    version = coverage.file_version("claude", machine_install.program("claude"))
    if version is None:
        return "the version of Claude Code could not be read"
    if tuple(map(int, version.split("."))) < install._MIN_CLAUDE:
        return f"Claude Code {version} is too old for it"
    return ""


class Move:
    """The part of ``haltwire init`` that leaves the checks to the machine-wide hook."""

    def __init__(self, folder, *, claude: bool, codex_hooks: bool):
        """Decide before init writes anything. Without *claude*, Claude's settings are left alone."""
        self.layout = FolderLayout(folder)
        self.root = self.layout.root
        self.wanted = {"claude": claude, "codex": codex_hooks}
        # The complete check takes a second: only where there is a hook to write or to remove.
        self.faults = {agent: machine_fault(agent, self.root) for agent in AGENTS
                       if self.wanted[agent] or agent == "codex" and any(own(self.root, agent))}

    def writes(self, agent: str) -> bool:
        """Does init write a project hook for this agent, as before 0.2.0?"""
        return self.wanted[agent] and bool(self.faults[agent])

    def finish(self, yes: bool) -> None:
        """Call this last: from here on the machine-wide hook accepts the project.

        All questions come first. An answer can take minutes, so the complete check follows them."""
        found = {}
        if "codex" not in self.faults:
            own(self.root, "codex", report=True)
        for agent, fault in self.faults.items():
            name = coverage.NAMES[agent]
            files, unread = own(self.root, agent, report=True)
            for file, why in unread.items():
                _say(f"{name}: {file} can't be read and was not changed: {why}")
            if fault:
                if fault != ABSENT and files:
                    _say(f"{name}: the project hook stays. The machine-wide hook can't replace it: {fault}")
                continue
            found[agent] = list(files)
        closed = any(found.values()) and self._sessions_closed([a for a in found if found[a]], yes)
        chosen = {agent: [file for file in files if closed and self._may_change(agent, file, yes)]
                  for agent, files in found.items()}
        for agent, files in chosen.items():
            self._finish(agent, files, bool(found[agent]))

    def _finish(self, agent: str, files: list[str], had_hook: bool) -> None:
        name = coverage.NAMES[agent]
        fault = machine_fault(agent, self.root) if files else ""
        removed = [] if fault else [file for file in files if self._remove(agent, name, file)]
        if not fault and not isinstance(machine_state.look(agent)[1], tuple):
            fault = "it has just been changed"
        if fault:
            self._put_back(agent, name, fault, bool(removed))
        elif not had_hook:
            _say(f"{name}: the machine-wide hook checks this folder, no project hook is needed")

    def _sessions_closed(self, agents: list[str], yes: bool) -> bool:
        """A running session drops a removed project hook at once, but may never have loaded the
        machine-wide one. Files can't show whether there is such a session."""
        if yes:
            return True
        times = ", ".join(f"{coverage.NAMES[agent]}: {_written(agent)}" for agent in agents)
        _say("The machine-wide hook replaces the project hooks here. But a session that was opened before "
             f"it was installed ({times}) would then run without any check.")
        if _ask("Are all agent sessions in this folder and its worktrees closed?"):
            return True
        _say("The project hooks stay, both hooks check each call. Later, close all agent sessions in this "
             "folder and its worktrees, then run haltwire init again (without a terminal: haltwire init --yes)")
        return False

    def _may_change(self, agent: str, file: str, yes: bool) -> bool:
        tracked = _tracked(self.root, file)
        if tracked is False or tracked is None and file == LOCAL or yes:
            return True
        name = coverage.NAMES[agent]
        about = "is in version control" if tracked else "may be in version control"
        _say(f"{name}: {file} {about} and holds haltwire's project hook. The machine-wide hook "
             "replaces it on this computer only. Other people who use this file may have no other check.")
        if _ask(f"Remove the hook from {file}?"):
            return True
        _say(f"{name}: {file} was not changed, both hooks check each call. To remove the hook later, "
             "close all agent sessions here, then run haltwire init --yes")
        return False

    def _remove(self, agent: str, name: str, file: str) -> bool:
        try:
            remove(self.root, agent, file)
        except _ERRORS as exc:
            _say(f"{name}: the old project hook in {file} stays: {exc}")
            return False
        _say(f"{name}: removed haltwire's old project hook from {file}")
        return True

    def _put_back(self, agent: str, name: str, fault: str, removed: bool) -> None:
        """The machine-wide hook broke after init had relied on it."""
        if self.wanted[agent] or removed:
            if agent == "claude":
                install._merge_settings(self.layout, self.layout.hooks_dir / "pretooluse.py")
            else:
                codex_install.write_hooks_json(self.root)
        _say(f"{name}: the project hook stays. The machine-wide hook can't replace it: {fault}")


def _say(text: str) -> None:
    click.echo("  " + coverage.show(text))


def _ask(question: str) -> bool:
    """Only a yes that a person types at a terminal counts. A pipe doesn't."""
    try:
        return trust.interactive() and click.confirm("  " + question, default=False)
    except click.Abort:
        click.echo("")
        return False


def _written(agent: str) -> str:
    """When the settings file with the machine-wide hook was written."""
    file = machine_install.dropin() if agent == "claude" else codex_machine.hooks_file()
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(file.stat().st_mtime))
    except (OSError, ValueError, OverflowError):
        return "time unknown"


# --- all projects of this user: init --global, uninstall --global ------------------------------

def _known() -> dict[Path, bool]:
    """{project folder: was it set up with init}. From the key home only.

    ``workspace.legacy_candidates`` leaves out reviewed projects, but those have old hooks too."""
    home, result = keyhome.key_home_root(), {}
    if home is None or not home.is_dir():
        return result
    for folder in home.iterdir():
        if folder.name == "automatic":
            for project in folder.iterdir():
                if root := _recorded(project / ".sandbox/session.json"):
                    result.setdefault(root, False)
        elif keyhome._ID_RE.fullmatch(folder.name):
            if root := _recorded(folder / "workspace_root") or _recorded(folder / "trust.json"):
                result[root] = True
    return result


def _recorded(file: Path) -> Path | None:
    try:
        text = _read(file)
        root = Path(json.loads(text)["root"] if file.suffix == ".json" else text)
        return root if root.is_absolute() else None
    except (*_ERRORS, KeyError, TypeError):
        return None


def _hooks(root: Path, agent: str) -> set | None:
    """Events that this project's own hook handles, or None if that can't be read."""
    found, faults = own(root, agent)
    events = set().union(*found.values())
    return None if faults and "PreToolUse" not in events else events


def _rows(agents, wanted) -> list[str]:
    """One line for each known project with an agent whose own hooks are *wanted*."""
    result = []
    for root, reviewed in sorted(_known().items(), key=lambda item: (not item[1], str(item[0]))):
        try:
            # First of all: this may run as administrator, and must not contact a server.
            if workspace.network_drive(root) or not _present(Path(root.anchor)):
                hooks = dict.fromkeys(agents)
            elif not _present(root):
                continue
            else:
                hooks = {agent: _hooks(root, agent) for agent in agents}
        except _ERRORS:
            hooks = dict.fromkeys(agents)
        names = [coverage.NAMES[agent] + (" can't be read" if events is None else "")
                 for agent, events in hooks.items() if events is None or wanted(events)]
        if names:
            result.append(coverage.show(f"  {root} ({', '.join(names)})"))
    return result


def list_old() -> None:
    """The end of ``init --global``. Changes nothing."""
    agents = [agent for agent in AGENTS if isinstance(machine_state.look(agent)[1], tuple)]
    if rows := _rows(agents, bool):
        click.echo("\nThese projects still have haltwire's own project hook. They stay protected. To remove "
                   "the old hook, close the agent sessions in the folder and run this in it, without "
                   "administrator rights: haltwire init")
        click.echo("\n".join(rows))
        click.echo("Only projects that this user account knows are listed.")


def warn_unprotected(agents) -> None:
    """Before ``uninstall --global`` removes anything."""
    agents = [agent for agent in agents if machine_state.look(agent)[0] != "absent"]
    if rows := _rows(agents, lambda events: "PreToolUse" not in events):
        click.echo("These projects have no haltwire hook of their own and will be unprotected:")
        click.echo("\n".join(rows))
        click.echo("To protect one again, run `haltwire init` in it afterwards (for Codex: "
                   "`haltwire init --codex-hooks`). Only projects that this user account knows are listed.")
