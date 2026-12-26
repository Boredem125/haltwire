"""Write and remove a project ``.codex/hooks.json`` entry for haltwire.

Merges with existing hooks and never clobbers other hook entries.

The generated command runs a stub file under .sandbox/hooks/ with
``python -I <stub>``. The stub adds package_src to sys.path and verifies
the package origin, following the same pattern as the existing stubs in
hook_templates.py. ``-I`` makes Python ignore PYTHONPATH, user site and
cwd on sys.path, so agent-written files cannot shadow the package.

Same origin checks as the other install stubs: the connector code must not
live inside the governed root.

Codex config notes (read in source, 2026-12-20):
* HooksFile struct uses ``#[serde(deny_unknown_fields)]`` with only
  ``description`` and ``hooks`` fields (codex-rs/config/src/hook_config.rs).
* HookHandlerConfig is a tagged enum (``#[serde(tag = "type")]``) WITHOUT
  deny_unknown_fields; extra fields on the handler entry survive deserialization.
  However, we do not rely on this: we recognise our entry by its command
  string, not by a marker field.
* MatcherGroup has ``matcher`` and ``hooks`` only.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

# Signature string in the generated command to identify our hook entry.
# The command runs the stub file, so we match on its name.
_COMMAND_SIGNATURE = "codex_pretooluse.py"

# The hook timeout in the config. Codex default is 600 s; we set 120 s
# which gives margin over the 55 s human wait and the 90 s internal deadline.
_HOOK_TIMEOUT = 120

# The stub file name written into .sandbox/hooks/.
_STUB_NAME = "codex_pretooluse.py"


def _package_src() -> str:
    """Directory that must be on sys.path to import ``sandbox``."""
    import sandbox
    return str(Path(sandbox.__file__).resolve().parent.parent)


def _interpreter() -> str:
    """Absolute path to the current Python interpreter."""
    return sys.executable


def _stub_content() -> str:
    """The stub script content. Same pattern as hook_templates.py stubs:
    adds package_src, verifies origin, then delegates to the adapter."""
    return r'''#!/usr/bin/env python3
"""Haltwire Codex PreToolUse hook (stub -- do not edit; logic lives in the package)."""
import json
import os
import sys


def _fail_closed(msg):
    out = {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": "SANDBOX: %s (fail-closed)" % msg,
    }}
    sys.stdout.write(json.dumps(out))
    sys.stdout.flush()
    sys.exit(0)


def main():
    session_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "session.json")
    session = {}
    try:
        with open(session_path, "r", encoding="utf-8") as fh:
            session = json.load(fh)
    except Exception:
        session = {}

    package_src = session.get("package_src")
    if not package_src:
        _fail_closed("no package_src in session.json")

    # Add package_src to sys.path (same as _prepend_trusted in hook_templates.py)
    sys.path[:] = [p for p in sys.path if p != package_src]
    sys.path.insert(0, package_src)

    # Verify origin
    try:
        import sandbox
        src = os.path.normcase(os.path.realpath(package_src)) + os.sep
        if not os.path.normcase(os.path.realpath(sandbox.__file__)).startswith(src):
            _fail_closed("package origin mismatch")
    except Exception:
        _fail_closed("cannot verify package origin")

    try:
        # main() reads stdin strictly, keeps stray prints out of the answer and
        # holds the time limit.
        from sandbox.connector.codex_adapter import main as adapter_main
        code = adapter_main([])
    except Exception as exc:
        _fail_closed("adapter error: %s" % type(exc).__name__)
    sys.exit(code)


if __name__ == "__main__":
    main()
'''


def write_stub(root: Path) -> Path:
    """Write the Codex hook stub into .sandbox/hooks/."""
    hooks_dir = root / ".sandbox" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    stub_path = hooks_dir / _STUB_NAME
    stub_path.write_text(_stub_content(), encoding="utf-8")
    return stub_path


def _make_command(root: Path) -> str:
    """The command string for the hook handler.

    Runs ``python -I <stub>`` where the stub is under .sandbox/hooks/.
    -I (isolated mode) means Python ignores PYTHONPATH, user site, and
    does not add cwd or the script directory to sys.path. The stub itself
    reads package_src from session.json and adds it explicitly.

    Paths are quoted to handle spaces on both platforms.
    """
    python = _interpreter().replace("\\", "/")
    stub = str(root / ".sandbox" / "hooks" / _STUB_NAME).replace("\\", "/")
    return f'"{python}" -I "{stub}"'


def _make_command_windows(root: Path) -> str:
    """The Windows command for a project hook."""
    return windows_command(_interpreter(), str(root / ".sandbox" / "hooks" / _STUB_NAME))


def windows_command(python: str, script: str) -> str:
    """``python -I script`` as one line that is valid in both PowerShell and cmd.exe.

    Codex runs hooks through the session's shell (command_runner.rs:459-517):
    PowerShell for most users, cmd.exe for some. A line that starts with a quoted
    path is only text in PowerShell, and one that starts with ``&`` is an error
    in cmd.exe. A line that starts with an unquoted program works in both.
    """
    for path in (python, script):
        if re.search(r'["$`%!\r\n]', path):
            raise UnsupportedPathError(
                f"the path {path} contains a character that Windows shells expand; "
                "Codex hooks can't be started from it safely")
    plain = python if _PLAIN_PATH.fullmatch(python) else _short_path(python)
    if not _PLAIN_PATH.fullmatch(plain):
        raise UnsupportedPathError(
            f"Codex on Windows can't start a hook from {python}: the path has a space or "
            "special character and the drive has no short names. Install haltwire under a path "
            "without spaces (for uv: set UV_TOOL_DIR) and run init again")
    return f'{plain} -I "{script}"'


# Letters, digits and these only: safe without quotes in both shells.
_PLAIN_PATH = re.compile(r"[A-Za-z]:[\w\\.\-~]+", re.ASCII)


def _short_path(path: str) -> str:
    """The 8.3 form of *path* (no spaces), or *path* itself if there is none."""
    if sys.platform != "win32":
        return path
    import ctypes

    buf = ctypes.create_unicode_buffer(32768)
    size = ctypes.windll.kernel32.GetShortPathNameW(path, buf, len(buf))
    return buf.value if 0 < size < len(buf) else path


class UnsupportedPathError(ValueError):
    """The hook command can't be written safely for this path."""


def _haltwire_hook_entry(root: Path) -> dict[str, Any]:
    """Build the hook handler entry for haltwire."""
    entry: dict[str, Any] = {
        "type": "command",
        "command": _make_command(root),
        "timeout": _HOOK_TIMEOUT,
        "onFailure": "block",
    }
    if sys.platform == "win32":
        entry["commandWindows"] = _make_command_windows(root)
    return entry


def _haltwire_matcher_group(root: Path) -> dict[str, Any]:
    """Build the matcher group: match all tools (no matcher = match all)."""
    return {
        "hooks": [_haltwire_hook_entry(root)],
    }


class HooksJsonParseError(ValueError):
    """The existing hooks.json cannot be parsed. We must not overwrite it."""


def write_hooks_json(root: Path) -> Path:
    """Write or update ``.codex/hooks.json`` in the project.

    Merges with existing hooks: only the haltwire entry is added or replaced.
    Other hooks are preserved.

    Raises HooksJsonParseError if an existing file cannot be parsed (issue #11:
    never silently overwrite a file we cannot parse).
    """
    codex_dir = root / ".codex"
    codex_dir.mkdir(parents=True, exist_ok=True)
    hooks_file = codex_dir / "hooks.json"

    existing: dict[str, Any] = {}
    if hooks_file.exists():
        from sandbox.connector.json_cut import unique_object

        raw = hooks_file.read_text(encoding="utf-8")
        try:
            existing = json.loads(raw, object_pairs_hook=unique_object)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HooksJsonParseError(
                f"cannot parse existing {hooks_file}: {exc}. "
                "Fix the file or remove it, then retry."
            ) from exc
        if not isinstance(existing, dict):
            raise HooksJsonParseError(
                f"{hooks_file} is not a JSON object. "
                "Fix the file or remove it, then retry."
            )

    hooks = existing.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        existing["hooks"] = hooks

    pre_tool_groups: list[dict[str, Any]] = hooks.get("PreToolUse", [])
    if not isinstance(pre_tool_groups, list):
        pre_tool_groups = []

    from sandbox.connector.project_hooks import keep_other_handlers

    pre_tool_groups = keep_other_handlers("codex", pre_tool_groups)

    pre_tool_groups.append(_haltwire_matcher_group(root))
    hooks["PreToolUse"] = pre_tool_groups
    existing["hooks"] = hooks

    # Also write the stub
    write_stub(root)

    hooks_file.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    return hooks_file


def remove_hooks_json(root: Path) -> bool:
    """Remove the haltwire entry from ``.codex/hooks.json``.

    Returns True if the file was modified, False otherwise.
    Preserves other hooks.
    """
    hooks_file = root / ".codex" / "hooks.json"
    if not hooks_file.exists():
        return False

    try:
        existing = json.loads(hooks_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(existing, dict):
        return False

    hooks = existing.get("hooks", {})
    if not isinstance(hooks, dict):
        return False

    pre_tool_groups = hooks.get("PreToolUse", [])
    if not isinstance(pre_tool_groups, list):
        return False

    new_groups = [g for g in pre_tool_groups if not _is_haltwire_group(g)]
    if len(new_groups) == len(pre_tool_groups):
        return False

    if new_groups:
        hooks["PreToolUse"] = new_groups
    else:
        hooks.pop("PreToolUse", None)

    if not hooks:
        existing.pop("hooks", None)

    meaningful = {k for k in existing if k != "description"}
    if not meaningful:
        try:
            hooks_file.unlink()
        except OSError:
            pass
        # Also remove stub
        stub = root / ".sandbox" / "hooks" / _STUB_NAME
        try:
            stub.unlink(missing_ok=True)
        except (OSError, TypeError):
            pass
        return True

    hooks_file.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    return True


def _is_haltwire_group(group: Any) -> bool:
    """True if a matcher group contains a haltwire hook.
    Recognised by the command string containing our signature,
    not by a custom field (issue #5)."""
    if not isinstance(group, dict):
        return False
    hooks = group.get("hooks", [])
    if not isinstance(hooks, list):
        return False
    return any(
        isinstance(h, dict)
        and isinstance(h.get("command"), str)
        and _COMMAND_SIGNATURE in h["command"]
        for h in hooks
    )


def origin_check(root: Path) -> str | None:
    """Return an error message if the connector code is inside the project root."""
    base = os.path.normcase(os.path.realpath(root))
    for d in [_package_src(), _interpreter()]:
        real = os.path.normcase(os.path.realpath(d))
        if real == base or real.startswith(base + os.sep):
            return (
                f"refusing to install: {d} is inside the governed folder {root}. "
                "Install the connector outside the project and re-run."
            )
    return None
