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

from sandbox.connector import codex_install, codex_machine, install
from sandbox.connector.doctor_probe import probe
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import FolderPolicy

_AGENTS = {"Claude": "claude", "Codex": "codex", "Gemini": "gemini",
           "Antigravity": "agy", "OpenCode": "opencode"}
_INIT = {"Claude": "", "Codex": " --codex-machine", "Gemini": " --gemini",
         "Antigravity": " --agy"}


class Uncertain(Exception):
    """Only fixed diagnostics, never exception text from a settings parser."""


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
    if sys.platform == "win32":
        base = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode"
    elif sys.platform == "darwin":
        base = Path("/Library/Application Support/ClaudeCode")
    else:
        base = Path("/etc/claude-code")
    dropins = base / "managed-settings.d"
    return [base / "managed-settings.json", *sorted(dropins.glob("*.json"))]


def _claude(lo: FolderLayout, warnings: list[str]) -> str:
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
            expected = {"type": "command", "command": sys.executable,
                        "args": ["-I", str(stub)], "timeout": 600, "onFailure": "block"}
            if group != {install._MARKER: True, "matcher": "*", "hooks": [expected]}:
                return f"UNSAFE LAYOUT: wrong haltwire command or hook options in {label}"
            if not _stub(stub, install.PRETOOLUSE_STUB):
                return "UNSAFE LAYOUT: missing or modified haltwire PreToolUse stub"
            found = True
    if disabled:
        return f"disableAllHooks is true in {disabled}"
    return "" if found else "UNSAFE LAYOUT: no connector PreToolUse hook in Claude settings"


def _codex_file(file: Path, label: str) -> list:
    data = _read(file, label)
    # Unlike command handlers, Codex HooksFile rejects unknown fields.
    if data.keys() - {"description", "hooks"}:
        raise Uncertain(f"invalid fields in {label}")
    return _groups(data, "PreToolUse", label)


def _codex(lo: FolderLayout) -> tuple[str, bool]:
    system = codex_machine.hooks_file()
    managed = _codex_file(system, "system hooks.json")
    machine = False
    if any(codex_machine._is_ours(group) for group in managed):
        cmd, windows = codex_machine._command()
        hook = dict(type="command", command=cmd, timeout=codex_install._HOOK_TIMEOUT,
                    onFailure="block")
        if windows:
            hook["commandWindows"] = windows
        if ({"hooks": [hook]} not in managed or codex_machine.state() != "locked"
                or not _stub(codex_machine.starter_file(),
                             codex_machine._STARTER % repr(install._package_src()))):
            return "missing, different or unlocked machine haltwire hook", False
        machine = True
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    groups = []
    for folder, label in ((system.parent, "system"), (home, "user"), (lo.root / ".codex", "project")):
        config = _read(folder / "config.toml", f"{label} Codex config.toml")
        features = config.get("features", {})
        if not isinstance(features, dict):
            raise Uncertain(f"invalid {label} Codex config.toml")
        if features.get("hooks") is False or features.get("codex_hooks") is False:
            return f"hooks disabled in {label} Codex config.toml", machine
        groups.extend(_groups(config, "PreToolUse", f"{label} config.toml"))
        if label != "system":
            groups.extend(_codex_file(folder / "hooks.json", f"{label} .codex/hooks.json"))
    if machine:
        return "", True
    if codex_install._haltwire_matcher_group(lo.root) not in groups:
        return "missing or different haltwire hook in Codex settings", False
    if not _stub(lo.hooks_dir / codex_install._STUB_NAME, codex_install._stub_content()):
        return "missing or modified Codex haltwire stub", False
    return "", False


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


def _layout(lo: FolderLayout, warnings: list[str]) -> str:
    if not lo.exists():
        return "no .sandbox in this folder or its parents"
    for folder in (lo.base, lo.hooks_dir):
        if folder.is_symlink() or folder.is_junction():
            return "UNSAFE LAYOUT: redirected runtime directory"
    if not lo.session_file.exists():
        return "UNSAFE LAYOUT: missing .sandbox/session.json"
    session = _read(lo.session_file, ".sandbox/session.json", optional=False)
    try:
        install._refuse_in_root(lo.root)
    except install.InstallLayoutError:
        return "UNSAFE LAYOUT: install haltwire outside the project"
    if (session.get("python") != sys.executable
            or session.get("package_src") != install._package_src()
            or not Path(sys.executable).is_file()):
        return "UNSAFE LAYOUT: session points to another or missing haltwire installation"
    from sandbox.connector.classify import allow_pattern_gaps
    from sandbox.connector.runners import stale_patterns

    # enforced_policy can append drift records. Inspect without mutating the workspace.
    try:
        policy = FolderPolicy.model_validate(_read(lo.policy_file, ".sandbox/policy.json",
                                                   optional=False))
    except ValueError:
        raise Uncertain("invalid .sandbox/policy.json") from None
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
           layout_error: str, warnings: list[str]) -> dict:
    action = "Run haltwire init" + _INIT[agent] + " from this installation."
    machine = False
    version = None
    if agent == "Claude":
        version = _version(exe, folder, path)
        if version and version < install._MIN_CLAUDE:
            warnings.append("Claude Code older than 2.1.295 cannot block hook failures.")
        error = _claude(lo, warnings)
        if version and version < install._MIN_CLAUDE:
            return _row("not protected", "Claude Code older than 2.1.295", "Update Claude Code.")
        if "disableAllHooks" in error:
            action = "Review that setting and restart Claude Code."
    elif agent == "Codex":
        error, machine = _codex(lo)
        action = ("Run haltwire init in this folder." if machine else
                  "Run haltwire init --codex-machine as administrator.")
    else:
        error = _google(lo, agent)
    if layout_error or error:
        return _row("not protected", layout_error or error, action)
    if agent == "Claude" and version is None:
        raise Uncertain("could not determine Claude Code version")
    failure = probe(agent, exe, folder, path, live, machine)
    if failure:
        if agent in ("Antigravity", "Gemini") and "different haltwire" in failure:
            return _row("not protected", failure,
                        f"Use the haltwire installation in this Python, then run haltwire init{_INIT[agent]}.")
        return _row("not protected", failure, "Check hook trust and restart the agent, then retry.")
    reason = "allow and deny verified " + ("through the agent in a temporary folder" if live
                                         else "with this installation's hook")
    if agent == "Codex" and not machine:
        trust = "Open Codex in this project, trust the project, then review and trust haltwire in /hooks."
        if not live:
            return _row("unknown", "trust not confirmed",
                        f"{trust} Or run haltwire init --codex-machine as administrator.")
        return _row("protected", reason, trust)
    return _row("protected", reason, "Recheck after settings or installation changes.")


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
    rows = {}
    uncertain = ""
    try:
        layout_error = _layout(lo, warnings)
    except Uncertain as exc:
        uncertain = str(exc)
        layout_error = ""
    if layout_error or uncertain:
        warnings.append(layout_error or uncertain)
    for agent, name in _AGENTS.items():
        try:
            exe = _program(name, path, roots)
            if exe is None:
                if agent == "Claude" and lo.exists():
                    try:
                        warning = _claude(lo, warnings)
                        if warning:
                            warnings.append(warning)
                    except Uncertain as exc:
                        warnings.append(str(exc))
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
                    rows[agent] = _check(agent, exe, lo, path, tmp, live,
                                         layout_error, warnings)
        except Uncertain as exc:
            action = ("Use a trusted installation outside the project on PATH."
                      if "unsafe" in str(exc) else "Check the file or installation and retry.")
            rows[agent] = _row("unknown", str(exc), action)
        except (OSError, ValueError, TypeError, RuntimeError):
            rows[agent] = _row("unknown", "could not inspect configuration safely",
                               "Check settings, permissions and temporary storage.")
    statuses = {row["status"] for agent, row in rows.items() if agent != "OpenCode"}
    code = 1 if "not protected" in statuses else 2 if "unknown" in statuses else 0
    note = ("Live checks use a temporary project. Verify trust in your working folder." if live
            else "Offline hook checks only. For each tested hook, the agent itself was not tested.")
    summary = {0: "checks passed", 1: "protection missing", 2: "coverage unknown"}[code]
    if all(row["status"] == "not installed" for row in rows.values()):
        summary = "nothing to check"
    return {"agents": rows, "warnings": warnings, "live": live, "note": note,
            "exit_code": code, "summary": summary}
