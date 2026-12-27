"""What haltwire covers on this computer, and what it does not know.

:func:`agent` is the only answer to "is this agent checked here, by which hook, owned by
which installation". init, status and doctor print its sentence. :func:`details` adds the
report of ``haltwire doctor``. Three values only: what no check proved is "unknown", and
unknown is never shown or counted as covered.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shlex
import stat
import sys
import time
from pathlib import Path

from sandbox.connector import (
    codex_install,
    doctor,
    install,
    keyhome,
    machine_install,
    machine_state,
    sessions,
    workspace,
)
from sandbox.connector import codex_machine as cm
from sandbox.connector import machine_runtime as rt
from sandbox.connector.layout import FolderLayout
from sandbox.connector.worktrees import write_json

COVERED, NOT_COVERED, UNKNOWN = "covered", "not covered", "unknown"
TESTED, VENDOR, OURS, NOT_KNOWN = ("tested here", "vendor documentation",
                                   "haltwire documentation", "not known")
SOURCES = (TESTED, VENDOR, OURS, NOT_KNOWN)
NAMES = {"claude": "Claude", "codex": "Codex", "gemini": "Gemini",
         "antigravity": "Antigravity", "opencode": "OpenCode"}
KINDS = {"claude": "claude-code", "codex": "codex", "gemini": "gemini-cli",
         "antigravity": "antigravity-cli"}  # agent names in the audit log
MAX_AGE = 7 * 24 * 3600
MAX_LOGS = 200  # projects
MAX_SECONDS = 2.0
TAIL = 256 * 1024
_READ_FILE = object()  # "find the version yourself"


def show(text) -> str:
    """One line without terminal control characters. Some paths come from a project file."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def stamp(when: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


def haltwire_version() -> str:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("haltwire")
    except PackageNotFoundError:
        return "0.0.0-dev"


# --- one answer -------------------------------------------------------------------------

def answer(name, status, reason, action="", *, hook="none", owner="", off=(), **private) -> dict:
    """*private* is for this process only and never printed."""
    reason, action = show(reason).rstrip("."), show(action).rstrip(".")
    reason = reason[:1].upper() + reason[1:]
    sentence = f"{NAMES[name]}: {status}. {reason}." + (f" {action}." if action else "")
    return {"name": name, "status": status, "hook": hook, "owner": show(owner), "reason": reason,
            "next": action, "sentence": sentence, "switched_off_by": [show(x) for x in off],
            "private": private}


def agent(name, folder, version=_READ_FILE, *, full=False, warnings=None) -> dict:
    """Is *name* ("claude" or "codex") checked in *folder*? Quick, unless *full* is set."""
    found = hook(name, folder, full=full, warnings=warnings)
    if name != "claude" or found["status"] != COVERED:
        return found
    if version is _READ_FILE:
        version = file_version("claude", machine_install.program("claude"))
    keep = {"hook": found["hook"], "owner": found["owner"], **found["private"]}
    if version is None:
        return answer(name, UNKNOWN, "A haltwire hook is installed, but this check could not "
                      "determine Claude Code version", **keep)
    if tuple(map(int, version.split("."))) < install._MIN_CLAUDE:
        fault = "Claude Code older than 2.1.295 lets a call pass when a hook fails"
        return answer(name, NOT_COVERED, fault, "Update Claude Code", off=[fault],
                      **{**keep, "version_only": True})
    return found


def hook(name, folder, *, full=False, warnings=None) -> dict:
    """The same without looking at the agent's version."""
    try:
        layout = FolderLayout.discover(folder) or FolderLayout(folder)
        if layout.exists() and (fault := doctor.structure(layout)):
            return answer(name, NOT_COVERED, fault, _set_up(name))
        find = _claude if name == "claude" else _codex
        return find(layout, full, [] if warnings is None else warnings)
    except doctor.Uncertain as exc:
        return answer(name, UNKNOWN, str(exc), "Check the file or installation and retry")
    except Exception:  # noqa: BLE001 - never a traceback, never a guess
        return answer(name, UNKNOWN, "The hook settings could not be read safely",
                      "Check settings and permissions")


def _set_up(name):
    if name == "codex":
        return "Run `haltwire init --codex-machine` as administrator"
    return "Run `haltwire init` in this folder"


def _claude(layout, full, warnings):
    state, runtime, fault = machine_state.look("claude")
    if state != "absent":
        return _machine("claude", layout, state, runtime, fault, full)
    source = machine_install.higher_source()
    session = _session(layout)
    error = doctor._claude(layout, warnings, session["python"])
    if error or session["fault"]:
        off = [error] if "disableAllHooks" in error or "managed" in error else []
        return answer("claude", NOT_COVERED,
                      f"Claude is not checked here: {session['fault'] or error}",
                      "Review that setting and restart Claude Code" if off else _set_up("claude"), off=off)
    facts = dict(hook="project", owner=session["src"], root=layout.root, files={
        "hook file": layout.hooks_dir / "pretooluse.py", "code": Path(session["src"]),
        "interpreter": Path(session["python"])})
    if source:
        return answer("claude", UNKNOWN, f"This project has a hook, but {source} can switch it off "
                      "and is not checked", "Ask whoever manages that policy", **facts)
    if not session["ours"]:
        return _other_project("claude", session["src"], facts)
    return answer("claude", COVERED, f"This project's hook checks this folder (haltwire in {session['src']})",
                  testable=True, **facts)


def _codex(layout, full, warnings):
    state = cm.state()
    if state == "unlocked":
        return _machine("codex", layout, state, None, machine_state.look("codex")[2], full)
    error = doctor.codex_switch(layout)
    if error:
        return answer("codex", NOT_COVERED, error, "Review that setting and restart Codex", off=[error])
    if state == "locked":
        doctor._codex_file(cm.hooks_file(), "system hooks.json")
        data = doctor._read(cm.hooks_file(), "system hooks.json")
        if cm.legacy(data):
            return _old_machine(layout, data)
        return _machine("codex", layout, *machine_state.look("codex"), full)
    session = _session(layout)
    if not layout.exists() or not doctor.codex_group(layout, any_install=not session["ours"]):
        return answer("codex", NOT_COVERED, "Codex is not checked here: missing or different haltwire "
                      "hook in Codex settings", _set_up("codex"))
    if session["fault"] or not doctor._stub(layout.hooks_dir / codex_install._STUB_NAME,
                                            codex_install._stub_content()):
        return answer("codex", NOT_COVERED, "Codex is not checked here: "
                      + (session["fault"] or "missing or modified Codex haltwire stub"), _set_up("codex"))
    facts = dict(hook="project", owner=session["src"], root=layout.root, files={
        "settings": layout.root / ".codex/hooks.json",
        "hook file": layout.hooks_dir / codex_install._STUB_NAME, "code": Path(session["src"]),
        "interpreter": Path(session["python"])})
    if not session["ours"]:
        return _other_project("codex", session["src"], facts)
    return answer("codex", UNKNOWN, "This project's hook is written, trust not confirmed "
                  f"(haltwire in {session['src']})",
                  "Open Codex in this project, trust the project, then review and trust haltwire in "
                  "/hooks. Or run `haltwire init --codex-machine` as administrator", testable=True, **facts)


def _other_project(name, src, facts):
    return answer(name, UNKNOWN, f"This project's hook starts another haltwire installation ({src}), "
                  "which this one can't test",
                  "Run `haltwire doctor` there, or `haltwire init` here to use this one", **facts)


def _session(layout) -> dict:
    """Which installation the project's hook files start."""
    ours = {"python": sys.executable, "src": install._package_src()}
    if not layout.exists():
        return {**ours, "ours": True, "fault": ""}
    data = doctor._read(layout.session_file, ".sandbox/session.json", optional=False)
    found = {"python": data.get("python"), "src": data.get("package_src")}
    missing = {**ours, "ours": True, "fault": doctor.OTHER_INSTALL}
    if not all(isinstance(value, str) and Path(value).is_absolute() for value in found.values()):
        return missing
    if found == ours:
        try:
            install._refuse_in_root(layout.root)
        except install.InstallLayoutError:
            return {**missing, "fault": doctor.INSIDE}
        return {**ours, "ours": True, "fault": "" if Path(sys.executable).is_file() else doctor.OTHER_INSTALL}
    src = Path(found["src"])
    if (keyhome._inside(src, layout.root) or not (src / "sandbox/connector/hook_eval.py").is_file()
            or not Path(found["python"]).is_file()):
        return missing
    return {**found, "ours": False, "fault": ""}


def _machine(name, layout, state, runtime, fault, full):
    """The hook of 0.2.0 and later: a launcher in the protected folder."""
    settings = machine_install.dropin() if name == "claude" else cm.hooks_file()
    repair = ("Run `haltwire init --codex-machine` as administrator" if name == "codex" else
              "Run `haltwire init --global` as administrator")
    if fault.startswith("damaged") and "launcher.py" in fault:
        repair = f"As administrator, run {rt.home() / rt.REPAIR} repair"
    facts = dict(hook="machine", root=layout.root, runtime=runtime, files={"settings": settings})
    if state == "locked" and runtime is None:
        return answer(name, UNKNOWN, "The machine-wide hook could not be read", repair, **facts)
    if state == "locked":
        root, folder, _ = runtime
        facts["owner"] = f"haltwire {folder.name.rpartition('-')[0]} in {root}"
        fault = "; ".join(machine_state.verify(name)) if full else ""
    if fault.startswith(("higher-ranked", "disableAllHooks")):
        return answer(name, NOT_COVERED, f"The machine-wide hook is switched off by {fault}",
                      "Ask whoever manages that setting", off=[fault], **facts)
    if state != "locked" or fault:
        return answer(name, NOT_COVERED, "NOT SAFE: the machine-wide hook is damaged, or can be "
                      f"changed without administrator rights ({fault})", repair, off=[fault], **facts)
    action = "" if _reviewed(layout) else ("It refuses every call here until you review this folder "
                                           "with `haltwire init`")
    return answer(name, COVERED, f"The machine-wide hook checks this folder ({facts['owner']})",
                  action, testable=True, **facts)


def _reviewed(layout) -> bool:
    try:
        return not layout.exists() or workspace.trusted(layout)
    except (OSError, ValueError, RuntimeError):
        return False


def _old_machine(layout, data):
    """The hook of 0.1.8 to 0.1.12. Read, never started unless it is this installation's."""
    advice = "Run `haltwire init --global` as administrator once to get the new one"
    src, python, fault = _old_parts(data)
    facts = dict(hook="old machine", owner=src or "", root=layout.root, files={
        "settings": cm.hooks_file(), "launcher": cm.starter_file()})
    if fault:
        return answer("codex", NOT_COVERED, f"The old machine-wide hook can't work: {fault}",
                      "Run `haltwire init --codex-machine` as administrator", **facts)
    facts["files"] |= {"code": Path(src), "interpreter": Path(python)}
    if not layout.exists():
        return answer("codex", NOT_COVERED, "The old machine-wide hook only checks folders that were "
                      f"set up (haltwire in {src})", "Run `haltwire init` here. " + advice, **facts)
    if src != install._package_src() or python != codex_install._interpreter():
        return answer("codex", UNKNOWN, "The old machine-wide hook starts another haltwire installation "
                      f"({src}), which this one can't test", advice, **facts)
    return answer("codex", COVERED, f"The old machine-wide hook checks this folder (haltwire in {src})",
                  advice, testable=True, **facts)


def _old_parts(data):
    """(package folder, interpreter, fault) of an entry of 0.1.8 to 0.1.12."""
    file = cm.starter_file()
    text = file.read_text(encoding="utf-8") if cm.exists(file) else ""
    line = next((x for x in text.splitlines() if x.startswith("PACKAGE_SRC = ")), "")
    try:
        src = ast.literal_eval(line.partition(" = ")[2])
    except (ValueError, SyntaxError):
        src = None
    if not isinstance(src, str) or text != cm._STARTER % repr(src):
        return None, None, "its starter is missing or was changed"
    groups = [g for g in data["hooks"].get("PreToolUse", []) if cm._is_ours(g)]
    command = str(groups[0]["hooks"][0].get("command", "")) if groups else ""
    quoted = f'"{cm.starter_file()}"' if os.name == "nt" else shlex.quote(str(cm.starter_file()))
    python, _, rest = command.partition(" -I ")
    expected = dict(type="command", command=command, timeout=codex_install._HOOK_TIMEOUT, onFailure="block")
    if os.name == "nt":
        expected["commandWindows"] = command
    if groups != [{"hooks": [expected]}] or rest != quoted:
        return src, None, "its entry in hooks.json was changed"
    if os.name != "nt":
        python = "".join(shlex.split(python)[:1])
    if not Path(python).is_file():
        return src, None, f"{python} no longer exists"
    if not (Path(src) / "sandbox/connector/codex_adapter.py").is_file():
        return src, None, f"no haltwire in {src}"
    return src, python, ""


def failed(found, fault) -> dict:
    """The hook was tried by doctor, and did not do its work."""
    return answer(found["name"], NOT_COVERED, f"A test of the hook failed: {fault}",
                  "Check hook trust and restart the agent, then retry", hook=found["hook"],
                  owner=found["owner"], **found["private"])


def file_version(name, program) -> str | None:
    """The version as the installed files state it. Starts nothing."""
    if program is None:
        return None
    try:
        if name == "claude":
            value = machine_install.version(program)
        else:
            file = program.parent / "node_modules/@openai/codex/package.json"
            if not file.is_file():
                file = program.resolve().parent.parent / "package.json"
            data = json.loads(file.read_bytes())
            value = data["version"] if data.get("name") == "@openai/codex" else None
        return value if value and machine_install.VERSION.fullmatch(value) else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def summary(found) -> str:
    """The one line of ``status``."""
    return ("Coverage: " + ", ".join(f"{NAMES[f['name']]} {f['status']}" for f in found)
            + ". Run `haltwire doctor` for the full report.")


# --- last verified ------------------------------------------------------------------------

def _fingerprint(found) -> str:
    """The files that make up the hook. Any change makes a verification stale."""
    private, parts = found["private"], []
    files = [private["files"][k] for k in ("settings", "launcher", "hook file") if k in private["files"]]
    if private.get("runtime"):
        files += [private["runtime"][0] / n for n in ("launcher.py", "active.json", "python.json")]
    elif found["hook"] == "old machine":
        files += [private["files"]["code"] / "sandbox/connector" / n for n in ("codex_adapter.py", "hook_eval.py")]
    for path in files:
        parts.append([str(path), hashlib.sha256(path.read_bytes()).hexdigest()])
    return sessions.digest([found["hook"], found["owner"], parts])


def _record_file(found, *, create=False) -> Path:
    """In the key home, which agent tools are refused. A key home inside the project is not used."""
    root = found["private"]["root"]
    home = workspace.storage(root, create=create)
    scope = str(root) if found["hook"] == "project" else ""
    folder = home / "coverage"
    if create:
        workspace._directory(folder)
    return folder / f"{found['name']}-{sessions.digest([found['hook'], scope])[:32]}.json"


def _bound(found, version) -> dict:
    home = workspace.storage(found["private"]["root"])
    # The id of the key home's folder on disk differs on every computer and in every copy.
    return {"agent_version": version, "haltwire_version": haltwire_version(),
            "hook": _fingerprint(found), "home": sessions._folder_id(home)}


def remember(found, version, *runs) -> str:
    """Save that these checks passed now. Returns a problem, or ""."""
    if version is None:
        return ""  # nothing to tie it to: it stays unknown, with that reason
    try:
        path = _record_file(found, create=True)
        entry = {"time": time.time(), **_bound(found, version)}
        write_json(path, {"format": 1, "runs": {**_runs(path), **dict.fromkeys(runs, entry)}})
        return ""
    except (OSError, ValueError, RuntimeError):
        return f"The verification of {NAMES[found['name']]} could not be saved in the key home."


def _runs(path) -> dict:
    try:
        data = json.loads(workspace._read(path))
        runs = data["runs"] if data["format"] == 1 else {}
        return {k: v for k, v in runs.items() if k in ("settings", "agent_run") and isinstance(v, dict)}
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError):
        return {}


def last_verified(found, version) -> dict:
    """"settings": files read and hook tried. "agent_run": a real agent, one read refused, one allowed."""
    runs, now, fault = {}, {}, ""
    if found["status"] != COVERED:
        fault = "no working hook was found now"
    elif not found["private"]:
        fault = "haltwire keeps no record for this agent"
    elif version is None:
        fault = "the agent's version could not be read"
    else:
        try:
            runs, now = _runs(_record_file(found)), _bound(found, version)
        except (OSError, ValueError, RuntimeError):
            fault = "the key home could not be read"
    return {name: _judge(runs.get(name), now, fault) for name in ("settings", "agent_run")}


def _judge(run, now, fault) -> dict:
    result = {"status": UNKNOWN, "reason": fault, "time": None, "agent_version": None,
              "haltwire_version": None}
    if fault:
        return result
    if run is None:
        return {**result, "reason": "no such check is on record"}
    when = run.get("time")
    if type(when) not in (int, float) or not 0 < when < 1e11:
        return {**result, "reason": "the record is damaged"}
    result |= {"time": stamp(when)}
    result |= {k: show(run.get(k)) for k in ("agent_version", "haltwire_version")}
    age = time.time() - when
    for stale, reason in (
        (run.get("home") != now["home"], "the record was made on another computer or in another key home"),
        (run.get("agent_version") != now["agent_version"], "the agent's version changed since"),
        (run.get("haltwire_version") != now["haltwire_version"], "haltwire's version changed since"),
        (run.get("hook") != now["hook"], "the hook files changed since"),
        (age > MAX_AGE, "the check is older than 7 days"),
        (age < -60, "the record is dated in the future"),
    ):
        if stale:
            return {**result, "reason": reason}
    return {**result, "status": COVERED, "reason": "still valid"}


# --- last real call --------------------------------------------------------------------------

def _logs():
    """Audit folders of the projects known to the key home. A folder that only claims to be a
    haltwire project is not one of them."""
    home = keyhome.key_home_root()
    if home is None or not home.is_dir():
        return
    for folder in home.iterdir():
        if folder.name == "automatic":
            for project in folder.iterdir():
                yield project / ".sandbox/audit"
        elif keyhome._ID_RE.fullmatch(folder.name):
            try:
                root = Path(workspace._read(folder / "workspace_root"))
                if workspace.network_drive(root):
                    raise TimeoutError
                if workspace._read(root / ".sandbox/workspace_id") == folder.name:
                    yield root / ".sandbox/audit"
            except TimeoutError:
                yield None
            except (OSError, ValueError, RuntimeError):
                continue


def last_calls() -> tuple[dict, str]:
    """({agent kind: time of its last recorded call}, why that may be incomplete)."""
    seen, limit = {}, ""
    until, now = time.monotonic() + MAX_SECONDS, time.time()
    try:
        for count, folder in enumerate(_logs()):
            if count >= MAX_LOGS or time.monotonic() > until:
                return seen, "there are too many projects to read every log"
            if folder is None:
                limit = "a project on a network drive was not read"
                continue
            if not folder.is_dir() or folder.is_symlink() or folder.is_junction():
                continue
            for session in folder.iterdir():
                if time.monotonic() > until:
                    return seen, "there are too many logs to read them all"
                if not _tail(session / "records.jsonl", seen, now):
                    limit = limit or "only the end of a long log was read"
    except (OSError, ValueError, RuntimeError):
        limit = "a log could not be read"
    return seen, limit


def _tail(path, seen, now) -> bool:
    """Add the calls at the end of one log. False if the log is longer."""
    try:
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError):  # the second: a plain file next to the sessions
        return True
    if not stat.S_ISREG(info.st_mode):
        return True
    with path.open("rb") as file:
        file.seek(max(0, info.st_size - TAIL))
        lines = file.read(TAIL).splitlines()
    for line in lines:
        try:
            record = json.loads(line)
            kind, when = record["identity"]["agent_type"], record["ts"]
        except (ValueError, TypeError, KeyError, RecursionError):
            continue
        if isinstance(kind, str) and type(when) in (int, float) and 0 < when <= now + 60:
            seen[kind] = max(when, seen.get(kind, 0))
    return info.st_size <= TAIL


def _last_call(name, calls) -> dict:
    seen, limit = calls
    when = seen.get(KINDS.get(name))
    if when:
        reason = "The log does not say in which environment" + (f"; {limit}" if limit else "")
    else:
        reason = limit or "haltwire's log has no call of this agent"
    return {"time": stamp(when) if when else None, "environment": UNKNOWN, "reason": reason}


# --- the report -------------------------------------------------------------------------------

ENVIRONMENTS = {
    "terminal": "terminal", "desktop_app": "desktop app", "ide_extension": "IDE extension",
    "unattended": "unattended runs", "subagents": "subagents", "worktrees": "worktrees",
    "vendor_cloud": "sessions on the vendor's machines"}
ACTIONS = {
    "shell": "shell commands", "file_read": "file reads", "file_write": "file writes and edits",
    "search": "searches", "web": "web requests", "mcp": "MCP tool calls",
    "subagent_start": "subagent starts"}
LIVE_ACTION = {"claude": "file_read", "codex": "shell"}  # what doctor --live makes the agent do
GAPS = {
    "claude": [("a search or git diff over the whole project can print a line from a blocked file", OURS)],
    "codex": [("a search or git diff over the whole project can print a line from a blocked file", OURS),
              ("Codex's hosted web search calls no hook", OURS),
              ("input to a program that is already running (write_stdin) calls no hook", OURS)]}
POLICY_GAP = ("a remote or system policy that this check can't see switches the machine hook off "
              "without a warning", VENDOR)


def _entry(status, reason, source):
    return {"status": status, "reason": reason, "source": source}


def _environments(found, run) -> dict:
    blocked = found["status"] != COVERED
    everywhere = blocked and not found["private"].get("version_only")
    result = {}
    for key in ENVIRONMENTS:
        entry = _entry(UNKNOWN, "no check has run there", NOT_KNOWN)
        if key == "vendor_cloud":
            entry = _entry(NOT_COVERED, "a hook on this computer can't reach them", OURS)
        elif key == "terminal" and found["private"].get("untried"):
            entry = _entry(UNKNOWN, "command absent from PATH, hook not tried", NOT_KNOWN)
        elif everywhere or blocked and key in ("terminal", "unattended"):
            entry = _entry(found["status"], found["reason"], TESTED)
        elif key == "terminal":
            entry = _entry(COVERED, "settings read and hook tried, no agent started", TESTED)
        elif key == "unattended":
            entry = _entry(run["status"], "a real agent run was checked" if run["status"] == COVERED
                           else f"{run['reason']}; `haltwire doctor --live` tests it",
                           TESTED if run["status"] == COVERED else NOT_KNOWN)
        result[key] = entry
    return result


def _actions(found, run) -> dict:
    result = {}
    for key in ACTIONS:
        if found["status"] == NOT_COVERED:
            entry = _entry(NOT_COVERED, found["reason"], TESTED)
        elif found["name"] == "codex" and key == "web":
            entry = _entry(NOT_COVERED, "Codex's hosted web search calls no hook", OURS)
        elif run["status"] == COVERED and key == LIVE_ACTION.get(found["name"]):
            entry = _entry(COVERED, "one refused and one allowed call in a real agent run", TESTED)
        else:
            entry = _entry(UNKNOWN, "no real agent run has shown it", NOT_KNOWN)
        result[key] = entry
    return result


def _link(check) -> str:
    try:
        check()
        return "locked"
    except cm.MachineInstallError:
        return "not locked"
    except (OSError, ValueError, RuntimeError):
        return UNKNOWN


def _chain(found) -> list[dict]:
    """Each file the hook starts with: can only an administrator change it?"""
    private = found["private"]
    checks = {label: (path, lambda p=path: cm.chain(p)) for label, path in private.get("files", {}).items()}
    if private.get("runtime"):
        root, folder, exe = private["runtime"]

        def tree(ours):
            for path in rt.tree(folder):
                if path == folder or (path.relative_to(folder).parts[0] == "sandbox") == ours:
                    cm.check(path)

        checks |= {"launcher": (root / "launcher.py", lambda: cm.chain(root / "launcher.py")),
                   "code": (folder / "sandbox", lambda: tree(True)),
                   "dependencies": (folder, lambda: tree(False)),
                   "interpreter": (exe, lambda: rt.verify_python(exe))}
    # verify() has just read all of it: look again only if it found something.
    clean = found["hook"] == "machine" and found["status"] == COVERED
    return [{"link": label, "path": show(path), "state": "locked" if clean else _link(check)}
            for label, (path, check) in checks.items()]


def details(found, version, installed, calls) -> dict:
    """One agent's part of the ``coverage`` block. The names are fixed, see docs/COVERAGE.md."""
    verified = last_verified(found, version)
    run = verified["agent_run"]
    gaps = list(GAPS.get(found["name"], []))
    if found["name"] == "claude" and found["hook"] == "machine":
        gaps.append(POLICY_GAP)
    return {
        "installed": installed,
        **{key: found[key] for key in ("status", "hook", "owner", "sentence", "switched_off_by")},
        "environments": _environments(found, run), "actions": _actions(found, run),
        "gaps": [{"name": name, "source": source} for name, source in gaps],
        "chain": _chain(found), "last_verified": verified, "last_call": _last_call(found["name"], calls)}


def lines(part) -> list[str]:
    """The text report of one agent: its sentence, then only what is not covered or not known."""
    result = [part["sentence"]]
    if part["status"] == NOT_COVERED:
        return result
    for names, entries, words in ((ENVIRONMENTS, part["environments"], "{}"),
                                  (ACTIONS, part["actions"], "whether the hook sees {}")):
        groups: dict = {}
        for key, entry in entries.items():
            if entry["status"] != COVERED:
                groups.setdefault((entry["status"], entry["reason"]), []).append(names[key])
        for (status, reason), found in groups.items():
            text = ", ".join(found)
            if status == UNKNOWN:
                text = words.format(text)
            # Don't repeat the reason of the first line.
            result.append(f"  {status}: {text}" + ("" if reason in part["sentence"] else f" ({reason})"))
    open_links = [f"{link['link']} {link['path']}" for link in part["chain"] if link["state"] == "not locked"]
    if open_links:
        result.append("  not locked: " + ", ".join(open_links)
                      + " (can be changed without administrator rights)")
    said = {entry["reason"] for entry in part["actions"].values()}
    result += [f"  known gap: {gap['name']}" for gap in part["gaps"] if gap["name"] not in said]
    settings = part["last_verified"]["settings"]  # the line on unattended runs has the other one
    if settings["status"] == UNKNOWN and part["status"] == COVERED:
        result.append(f"  unknown: last check of the settings ({settings['reason']})")
    if part["last_call"]["time"] is None:
        result.append(f"  unknown: last real call ({part['last_call']['reason']})")
    return result
