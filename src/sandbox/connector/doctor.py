"""Read-only inspection of agent wiring. Treat the project and settings as data."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from contextlib import contextmanager
from pathlib import Path

from sandbox.connector import badge, codex_install, codex_machine, install, machine_install
from sandbox.connector.doctor_probe import probe
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import FolderPolicy

_AGENTS = {"Claude": "claude", "Codex": "codex", "Gemini": "gemini",
           "Antigravity": "agy", "OpenCode": "opencode"}
_INIT = {"Gemini": " --gemini", "Antigravity": " --agy"}


class Uncertain(Exception):
    """Only fixed diagnostics, never exception text from a settings parser."""


OTHER_INSTALL = "UNSAFE LAYOUT: session points to another or missing haltwire installation"
INSIDE = "UNSAFE LAYOUT: install haltwire outside the project"


def _checkout(folder: Path) -> Path | None:
    home = Path.home().resolve()
    for parent in (folder, *folder.parents):
        if parent == home or parent.parent == parent:
            break
        if (parent / ".git").exists():
            return parent
    return None


def _project_path(folder: Path, roots: set[Path]) -> bool:
    # Only the checked roots and their checkouts are untrusted. Installers can use Git too.
    return any(folder.is_relative_to(r) for r in roots)


def _path(roots: set[Path]) -> str:
    safe = []
    for part in os.get_exec_path():
        if not os.path.isabs(part):
            continue
        try:
            folder = Path(part)
            target = folder.resolve(strict=True)
            if (target.is_dir() and not _project_path(folder, roots)
                    and (target == folder or not _project_path(target, roots))):
                safe.append(str(folder))
        except (OSError, RuntimeError):
            continue
    return os.pathsep.join(safe)


def _program(name: str, path: str, roots: set[Path]) -> Path | None:
    # Inspect the original order. A project executable shadowing an installed
    # one cannot be silently skipped or passed to --version or --live.
    extensions = (".exe", ".cmd", ".bat", ".com") if os.name == "nt" else ("",)
    safe = {Path(p) for p in path.split(os.pathsep) if p}
    for part in os.get_exec_path():
        folder = Path(part)
        for ext in extensions:
            file = folder / (name + ext)
            if file.is_file() and os.access(file, os.X_OK):
                if folder not in safe or _project_path(file.resolve().parent, roots):
                    raise Uncertain(f"{name} found on PATH but skipped as unsafe")
                return file
    return None


def _version(exe: Path, cwd: Path, path: str) -> tuple[int, ...] | None:
    env = dict(os.environ, PATH=path, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    for key in ("NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV", "PYTHONPATH", "PWD"):
        env.pop(key, None)
    try:
        result = subprocess.run([str(exe), "--version"], cwd=cwd, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=4)
        match = re.search(rb"\b(\d+)\.(\d+)\.(\d+)\b", result.stdout)
        if result.returncode == 0 and match:
            return tuple(map(int, match.groups()))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def _read(file: Path, label: str, *, optional: bool = True) -> dict:
    try:
        info = file.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4_000_000:
            raise ValueError
        raw = file.read_text(encoding="utf-8-sig")
        data = tomllib.loads(raw) if file.suffix == ".toml" else json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        return data
    except FileNotFoundError:
        if optional:
            return {}
        raise Uncertain(f"missing {label}") from None
    except (OSError, ValueError, RecursionError):
        raise Uncertain(f"unreadable or invalid {label}") from None


def _groups(data: dict, event: str, label: str) -> list:
    hooks = data.get("hooks", {})
    groups = hooks.get(event, []) if isinstance(hooks, dict) else None
    if not isinstance(groups, list) or any(
        not isinstance(group, dict) or not isinstance(group.get("hooks"), list)
        or not all(isinstance(h, dict) for h in group["hooks"]) for group in groups
    ):
        raise Uncertain(f"invalid hooks in {label}")
    return groups


def _stub(file: Path, expected: str) -> bool:
    return (not file.is_symlink() and file.is_file() and file.stat().st_size < 100_000
            and file.read_text(encoding="utf-8") == expected)


def _managed() -> list[Path]:
    base = machine_install.managed()
    dropins = base / "managed-settings.d"
    return [base / "managed-settings.json", *sorted(dropins.glob("*.json"))]


def _claude(lo: FolderLayout, warnings: list[str], python: str = sys.executable) -> str:
    """Why the project's own hook does not work, or "". *python* starts it."""
    user = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    sources = [(user / "settings.json", "user .claude/settings.json")]
    sources += [(lo.root / rel, rel) for rel in reversed(install._SETTINGS_CANDIDATES)]
    sources += [(p, f"managed {p.name}") for p in _managed()]
    found = False
    disabled = ""
    for file, label in sources:
        data = _read(file, label)
        if "disableAllHooks" in data:
            if type(data["disableAllHooks"]) is not bool:
                raise Uncertain(f"invalid disableAllHooks in {label}")
            if data["disableAllHooks"]:
                warnings.append(f"disableAllHooks is true in {label}")
            disabled = label if data["disableAllHooks"] else ""
        if label.startswith("managed ") and data.get("allowManagedHooksOnly"):
            return "managed settings exclude project hooks"
        for group in _groups(data, "PreToolUse", label):
            if group.get(install._MARKER) is not True:
                continue
            stub = lo.hooks_dir / "pretooluse.py"
            expected = {"type": "command", "command": python,
                        "args": ["-I", str(stub)], "timeout": 600, "onFailure": "block"}
            if group != {install._MARKER: True, "matcher": "*", "hooks": [expected]}:
                return f"UNSAFE LAYOUT: wrong haltwire command or hook options in {label}"
            if not _stub(stub, install.PRETOOLUSE_STUB):
                return "UNSAFE LAYOUT: missing or modified haltwire PreToolUse stub"
            found = True
    if disabled:
        return f"disableAllHooks is true in {disabled}"
    return "" if found else "no connector PreToolUse hook in Claude settings"


def _codex_file(file: Path, label: str) -> list:
    data = _read(file, label)
    # Unlike command handlers, Codex HooksFile rejects unknown fields.
    if data.keys() - {"description", "hooks"}:
        raise Uncertain(f"invalid fields in {label}")
    return _groups(data, "PreToolUse", label)


def _codex_configs(lo: FolderLayout):
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    for folder, label in ((codex_machine.hooks_file().parent, "system"), (home, "user"),
                          (lo.root / ".codex", "project")):
        yield folder, label, _read(folder / "config.toml", f"{label} Codex config.toml")


def codex_switch(lo: FolderLayout) -> str:
    """The setting that switches Codex hooks off, or ""."""
    for _, label, config in _codex_configs(lo):
        features = config.get("features", {})
        if not isinstance(features, dict):
            raise Uncertain(f"invalid {label} Codex config.toml")
        if features.get("hooks") is False or features.get("codex_hooks") is False:
            return f"hooks disabled in {label} Codex config.toml"
    return ""


def codex_group(lo: FolderLayout, *, any_install: bool) -> bool:
    """Is the project's own hook entered, by this or by *any_install* of haltwire?"""
    groups = []
    for folder, label, config in _codex_configs(lo):
        groups.extend(_groups(config, "PreToolUse", f"{label} config.toml"))
        if label != "system":
            groups.extend(_codex_file(folder / "hooks.json", f"{label} .codex/hooks.json"))
    if any_install:
        return any(codex_install._is_haltwire_group(group) for group in groups)
    return codex_install._haltwire_matcher_group(lo.root) in groups


def _gemini_system() -> tuple[Path, Path]:
    if sys.platform == "win32":
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "gemini-cli"
    elif sys.platform == "darwin":
        base = Path("/Library/Application Support/GeminiCli")
    else:
        base = Path("/etc/gemini-cli")
    return (Path(os.environ.get("GEMINI_CLI_SYSTEM_DEFAULTS_PATH") or base / "system-defaults.json"),
            Path(os.environ.get("GEMINI_CLI_SYSTEM_SETTINGS_PATH") or base / "settings.json"))


def _google(lo: FolderLayout, agent: str) -> str:
    gemini = Path.home() / ".gemini"
    if agent == "Antigravity":
        for path, label in ((lo.root / ".agents/hooks.json", ".agents/hooks.json"),
                            (gemini / "config/hooks.json", "global hooks.json")):
            data = _read(path, label)
            if install._AGY_MARKER in data:
                if data[install._AGY_MARKER] == install._agy_hook_entry(sys.executable):
                    return ""
                return f"disabled or different haltwire hook in {label}"
        return "no haltwire hook in .agents/hooks.json"
    defaults, system = _gemini_system()
    found = False
    disabled = ""
    for path, label in ((defaults, "system defaults"), (gemini / "settings.json", "user"),
                        (lo.root / ".gemini/settings.json", "project"), (system, "system")):
        data = _read(path, f"{label} Gemini settings")
        config = data.get("hooksConfig", {})
        groups = _groups(data, "BeforeTool", label)
        if not isinstance(config, dict):
            raise Uncertain(f"invalid hooksConfig in {label} settings")
        enabled = config.get("enabled", data.get("hooksEnabled"))
        if enabled is not None:
            if not isinstance(enabled, bool):
                raise Uncertain(f"invalid hook switch in {label} settings")
            disabled = "" if enabled else label
        for obj in (config, data.get("hooks", {})):
            names = obj.get("disabled", [])
            if not isinstance(names, list):
                raise Uncertain(f"invalid disabled hook list in {label} settings")
            if install._AGY_MARKER in names:
                return f"haltwire disabled in {label} Gemini settings"
        found |= install._gemini_hook_entry(sys.executable) in groups
    if disabled:
        return f"hooks disabled in {disabled} Gemini settings"
    return "" if found else "missing or different haltwire hook in Gemini settings"


def structure(lo: FolderLayout) -> str:
    """A fault that stops every hook in this folder, or ""."""
    for folder in (lo.base, lo.hooks_dir):
        if folder.is_symlink() or folder.is_junction():
            return "UNSAFE LAYOUT: redirected runtime directory"
    if not lo.session_file.exists():
        return "UNSAFE LAYOUT: missing .sandbox/session.json"
    return ""


def _layout(lo: FolderLayout, warnings: list[str]) -> str:
    if not lo.exists():
        return "no .sandbox in this folder or its parents"
    if fault := structure(lo):
        return fault
    session = _read(lo.session_file, ".sandbox/session.json", optional=False)
    try:
        install._refuse_in_root(lo.root)
    except install.InstallLayoutError:
        return INSIDE
    if (session.get("python") != sys.executable
            or session.get("package_src") != install._package_src()
            or not Path(sys.executable).is_file()):
        return OTHER_INSTALL
    from sandbox.connector.classify import allow_pattern_gaps
    from sandbox.connector.runners import stale_patterns

    # enforced_policy can append drift records. Inspect without mutating the workspace.
    try:
        policy = FolderPolicy.model_validate(_read(lo.policy_file, ".sandbox/policy.json",
                                                   optional=False))
    except ValueError:
        raise Uncertain("invalid .sandbox/policy.json") from None
    from sandbox.connector.policy_versions import version_info

    if drift := version_info(lo).get("drift"):
        warnings.append(f"The policy was changed outside haltwire ({', '.join(drift)}). Only stricter settings "
                        "of it count. See `haltwire policy diff approved current`, undo with `haltwire policy restore`.")
    patterns = policy.shell.allow_patterns
    for pattern, sample in stale_patterns(patterns):
        warnings.append(f"allow_patterns entry {patterns.index(pattern) + 1} matches {sample}. "
                        "Runner pattern is inert unless allow_runners is approved by two reviewers.")
    for pattern in allow_pattern_gaps(patterns):
        warnings.append(f"allow_patterns entry {patterns.index(pattern) + 1} has no end boundary. "
                        "It may match more than intended.")
    return ""


def _row(status: str, reason: str, action: str) -> dict:
    return {"status": status, "reason": reason, "next": action}


def _check(agent: str, exe: Path, lo: FolderLayout, path: str, folder: Path, live: bool,
           warnings: list[str]) -> tuple[dict, dict, str | None]:
    """Claude or Codex: (row, coverage answer, agent version)."""
    from sandbox.connector import coverage

    name = agent.lower()
    if agent == "Claude":
        numbers = _version(exe, folder, path)
    else:  # its files say it. Only --live may start the program.
        version = coverage.file_version(name, exe)
        numbers = _version(exe, folder, path) if live and version is None else None
    if numbers:
        version = ".".join(map(str, numbers))
    elif agent == "Claude":
        version = None
    found = coverage.agent(name, lo.root, version, full=True, warnings=warnings)
    private = found["private"]
    if found["status"] == "not covered":
        return _row("not protected", found["reason"], found["next"]), found, version
    if version is None and agent == "Claude" or not private.get("testable") and found["status"] == "unknown":
        return _row("unknown", found["reason"], found["next"] or "Check the installation and retry."), found, version
    failure = probe(agent, exe, folder, path, live, found["hook"] != "project",
                    runtime=private.get("runtime"))
    if failure:
        found = coverage.failed(found, failure)
        return _row("not protected", failure, found["next"]), found, version
    if found["status"] == "unknown":  # Codex keeps its trust in a project to itself
        return _row("unknown", found["reason"], found["next"]), found, version
    reason = "allow and deny verified " + ("through the agent in a temporary folder" if live
                                           else "with the installed hook")
    runs = ("settings", "agent_run") if live else ("settings",)
    if problem := coverage.remember(found, version, *runs):
        warnings.append(problem)
    return (_row("protected", reason, found["next"] or "Recheck after settings or installation changes."),
            found, version)


def _check_google(agent: str, exe: Path, lo: FolderLayout, path: str, folder: Path, live: bool,
                  layout_error: str) -> dict:
    action = "Run haltwire init" + _INIT[agent] + " from this installation."
    error = layout_error or _google(lo, agent)
    if error:
        return _row("not protected", error, action)
    failure = probe(agent, exe, folder, path, live, False)
    if failure:
        if "different haltwire" in failure:
            return _row("not protected", failure,
                        f"Use the haltwire installation in this Python, then run haltwire init{_INIT[agent]}.")
        return _row("not protected", failure, "Check hook trust and restart the agent, then retry.")
    return _row("protected", "allow and deny verified " + (
        "through the agent in a temporary folder" if live else "with this installation's hook"),
        "Recheck after settings or installation changes.")


@contextmanager
def _temporary_project(warnings: list[str]):
    # Some agents leave an updater holding the working directory on Windows.
    # Keep the verdict even if it outlives this short cleanup window.
    folder = Path(tempfile.mkdtemp(prefix="haltwire-doctor-"))
    try:
        yield folder.resolve()
    finally:
        for delay in (0, 0.1, 0.25, 0.5):
            if delay:
                time.sleep(delay)
            try:
                shutil.rmtree(folder)
                break
            except FileNotFoundError:
                if not folder.exists():
                    break
            except OSError:
                pass
        else:
            warnings.append(f"Could not remove temporary folder {folder}. "
                            "Remove it after the agent exits.")


def report(start: Path, live: bool) -> dict:
    start = start.resolve()
    lo = FolderLayout.discover(start) or FolderLayout(start)
    home = Path.home().resolve()
    roots = {p for p in (start, lo.root, Path.cwd().resolve())
             if p != home and p.parent != p}
    # Keep sibling directories inside the same checkout out of live config and temp paths.
    for folder in tuple(roots):
        if checkout := _checkout(folder):
            roots.add(checkout)
    path = _path(roots)
    warnings: list[str] = []
    from sandbox.connector import coverage

    rows, covers = {}, {}
    uncertain = ""
    try:
        layout_error = _layout(lo, warnings)
    except Uncertain as exc:
        uncertain = str(exc)
        layout_error = ""
    if uncertain:
        warnings.append(uncertain)
    for agent, name in _AGENTS.items():
        try:
            exe = _program(name, path, roots)
            if exe is None:
                if agent in ("Claude", "Codex"):
                    # Its app or extension can be there without the command.
                    found = coverage.hook(name, lo.root, full=True, warnings=warnings)
                    if agent == "Claude" and lo.exists() and found["status"] != "covered":
                        warnings.append(found["reason"])
                    if agent == "Claude" and found["status"] == coverage.COVERED:
                        found = coverage.agent(name, lo.root, None, full=True)
                    found["private"]["untried"] = True
                    covers[agent] = (found, None)
                rows[agent] = _row("not installed", f"{name} not found on safe PATH",
                                   "If installed, add its directory to PATH.")
            elif agent == "OpenCode":
                rows[agent] = _row("not protected yet", "OpenCode integration is pending",
                                   "Use a protected agent for this project.")
            elif uncertain:
                raise Uncertain(uncertain)
            else:
                config_dirs = {"Claude": ["CLAUDE_CONFIG_DIR"], "Codex": ["CODEX_HOME"],
                               "Gemini": ["GEMINI_CLI_HOME", "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
                                          "GEMINI_CLI_SYSTEM_DEFAULTS_PATH"]}
                if live or agent == "Claude":
                    for key in config_dirs.get(agent, []):
                        if os.getenv(key) and any(Path(os.environ[key]).resolve().is_relative_to(r)
                                                  for r in roots):
                            raise Uncertain(f"{key} points into the project")
                if any(Path(tempfile.gettempdir()).resolve().is_relative_to(r) for r in roots):
                    raise Uncertain("temporary directory is inside the project")
                with _temporary_project(warnings) as tmp:
                    if agent in ("Claude", "Codex"):
                        rows[agent], *covers[agent] = _check(agent, exe, lo, path, tmp, live, warnings)
                    else:
                        rows[agent] = _check_google(agent, exe, lo, path, tmp, live, layout_error)
        except Uncertain as exc:
            action = ("Use a trusted installation outside the project on PATH."
                      if "unsafe" in str(exc) else "Check the file or installation and retry.")
            rows[agent] = _row("unknown", str(exc), action)
        except (OSError, ValueError, TypeError, RuntimeError):
            rows[agent] = _row("unknown", "could not inspect configuration safely",
                               "Check settings, permissions and temporary storage.")
    if layout_error and not any(found["hook"] != "project" and found["status"] == "covered"
                                for found, _ in covers.values()):
        warnings.append(layout_error)
    statuses = {row["status"] for agent, row in rows.items() if agent != "OpenCode"}
    code = 1 if "not protected" in statuses else 2 if "unknown" in statuses else 0
    note = ("Live checks use a temporary project. Verify trust in your working folder." if live
            else "Offline hook checks only. For each tested hook, the agent itself was not tested.")
    summary = {0: "checks passed", 1: "protection missing", 2: "coverage unknown"}[code]
    if all(row["status"] == "not installed" for row in rows.values()):
        summary = "nothing to check"
    calls = coverage.last_calls()
    parts = {}
    for agent, row in rows.items():
        # Without an answer of its own, an agent has the one of its row.
        found, version = covers.get(agent) or (coverage.answer(
            agent.lower(), {"protected": "covered", "unknown": "unknown"}.get(row["status"], "not covered"),
            row["reason"], row["next"], hook="project" if row["status"] == "protected" else "none"), None)
        parts[agent.lower()] = coverage.details(found, version, row["status"] != "not installed", calls)
    return {"agents": rows, "warnings": warnings, "live": live, "note": note,
            "exit_code": code, "summary": summary, "badge": dict(zip(("state", "reason"), badge.status(lo.root))),
            "coverage": {"format": 1, "agents": parts}}
