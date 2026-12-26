"""Hook adapter for OpenAI Codex CLI.

Translates each Codex PreToolUse payload into the Claude-shaped payload that
``hook_eval.pre_tool_use`` already evaluates, so every verdict comes from the
same parser, policy, risk score, escalation and audit chain.

Codex hook contract (read in the source of github.com/openai/codex, commit ad29dc1):

Stdin: JSON with session_id, hook_event_name, tool_name, tool_input, cwd.
  Source: hooks/src/events/pre_tool_use.rs:190-213 command_input().

Stdout JSON schema (additionalProperties:false top-level AND inside
  hookSpecificOutput): hooks/schema/generated/pre-tool-use.command.output
  .schema.json. hookEventName:"PreToolUse" is required.

hookSpecificOutput.permissionDecision: "deny", or absent when the call may go on.
  "ask" sets invalid_reason, marks run failed, tool call continues
  (output_parser.rs:444 unsupported_pre_tool_use_hook_specific_output).
  Exit code 2 blocks with stderr reason (pre_tool_use.rs:285-299).

No-decision form: exit 0 with empty stdout, or hookSpecificOutput with
  hookEventName but no permissionDecision/Reason/updatedInput
  (output_parser.rs:132-136 use_hook_specific_decision is false).

Deny with non-empty reason: output_parser.rs:144-152 produces block_reason
  from permissionDecisionReason via trimmed_reason (must be non-whitespace).

tool_name "Bash": tool_input is {"command":"..."} (exec_command.rs:415-425
  pre_tool_use_payload remaps cmd->command).  exec_command.rs:234 calls
  intercept_apply_patch on the resolved command, so apply_patch heredocs
  in Bash reach us as tool_name "Bash". Such a command is always refused.

apply_patch tool: tool_input.command is a custom patch format.
  Grammar: apply-patch/src/parser.rs:1-25.  Lenient mode (default):
  <<EOF/<<'EOF'/<<"EOF" heredoc wrapper is stripped (parser.rs:227-249).
  Whitespace around patch markers is trimmed (parser.rs:255-256).
  "*** Environment ID:" (streaming_parser.rs:19,86) is refused.

Invocation forms intercepted by Codex (invocation.rs:108-137):
  [apply_patch, body], [applypatch, body], [bash -lc script],
  [bash -c script], [sh -c script], [zsh -lc script],
  [pwsh -NoProfile? -Command script], [powershell.exe -Command script],
  [cmd.exe /c script].  Within the script: apply_patch/applypatch heredoc
  optionally preceded by cd <literal> &&.

onFailure:"block" on our PreToolUse command hook: valid.  discovery.rs:699-705
  rejects Block only on SessionEnd/PreModelRequest/PostModelRequest or async
  hooks.  PreToolUse sync command is accepted.

Hook command is run through the shell: on Windows cmd.exe /C with raw_arg
  double-quoting (command_runner.rs:459-480); on POSIX default shell -lc
  (command_runner.rs:473-474).

Run as: ``python -m sandbox.connector.codex_adapter``
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from sandbox.connector.classify import ShellOrigin
from sandbox.connector.hook_eval import _input_problem, pre_tool_use
from sandbox.connector.layout import FolderLayout

CODEX = "codex"

ERROR_REASON = "SANDBOX: hook adapter error, blocking (fail-closed)"
BAD_INPUT_REASON = "SANDBOX: unreadable hook input (fail-closed)"

# Must outlast the 55 s human wait in hook_eval, so an unanswered request gives
# its own message. Watchdog at +5 s, hook timeout (codex_install) at 120 s.
_DEFAULT_DEADLINE_MS = 90_000


class BadInput(ValueError):
    """The payload cannot be translated; the caller denies."""


def _shell_tool() -> str:
    override = os.environ.get("AGG_SHELL_TOOL")
    if override in {"Bash", "PowerShell"}:
        return override
    return "PowerShell" if os.name == "nt" else "Bash"


def _abs(path: Any, base: str) -> str:
    if not isinstance(path, str) or not path:
        return path
    p = Path(path)
    return str(p if p.is_absolute() else Path(base) / p)


# ---------------------------------------------------------------- output

def _no_decision() -> dict[str, Any]:
    """Codex no-decision form: hookSpecificOutput with hookEventName only.
    output_parser.rs:132-136: use_hook_specific_decision is false when
    permissionDecision, permissionDecisionReason and updatedInput are absent."""
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}


def _deny_hso(reason: str) -> dict[str, Any]:
    """Deny with non-empty reason. output_parser.rs:517 trimmed_reason
    returns None for whitespace-only, so our reason is always non-empty."""
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}


# ---------------------------------------------------------------- detection

def detect(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    if payload.get("hook_event_name") == "PreToolUse" and "tool_name" in payload:
        return CODEX
    return None


# ---------------------------------------------------------------- apply_patch parser

def _parse_patch(command: str) -> list[dict[str, Any]]:
    """Parse Codex apply_patch format. Matches the Rust parser's lenient mode:
    - Trims whitespace from patch text (parser.rs:190 patch.trim())
    - Strips <<EOF / <<'EOF' / <<"EOF" heredoc wrappers (parser.rs:227-249)
    - Refuses *** Environment ID: (streaming_parser.rs:86)
    - Trims whitespace on Begin/End markers (parser.rs:255-256)
    """
    if not isinstance(command, str) or not command.strip():
        raise BadInput("empty apply_patch command")
    if re.search(r"\r(?!\n)", command):
        # Codex ends lines at \n and drops one \r before it (streaming_parser.rs:143).
        # A lone \r has no honest use here and reads as a line break to some tools.
        raise BadInput("apply_patch contains a stray carriage return")

    text = command.strip()

    # Lenient mode: strip heredoc wrapper (parser.rs:227-249)
    lines_raw = text.split("\n")
    if len(lines_raw) >= 4:
        first = lines_raw[0].strip()
        if first in ("<<EOF", "<<'EOF'", '<<"EOF"'):
            last = lines_raw[-1].strip()
            if last.endswith("EOF"):
                text = "\n".join(lines_raw[1:-1]).strip()

    lines = text.split("\n")

    # Check Begin/End Patch (parser.rs:251-269, whitespace trimmed)
    if not lines or lines[0].strip() != "*** Begin Patch":
        raise BadInput("missing *** Begin Patch")
    if lines[-1].strip() != "*** End Patch":
        raise BadInput("missing *** End Patch")

    changes: list[dict[str, Any]] = []
    i = 1  # skip Begin Patch

    # "*** Environment ID:" sends the patch to another machine or container
    # (streaming_parser.rs:86). Paths there can't be judged from here.
    if i < len(lines) and lines[i].strip().startswith("*** Environment ID:"):
        raise BadInput("apply_patch to another environment is not supported")

    end = len(lines) - 1  # the *** End Patch line

    while i < end:
        stripped = lines[i].strip()

        if stripped.startswith("*** Add File: "):
            path = stripped[len("*** Add File: "):]
            i += 1
            content_lines = []
            while i < end:
                cl = lines[i]
                if cl.strip().startswith("***"):
                    break
                if cl.startswith("+"):
                    content_lines.append(cl[1:])
                else:
                    raise BadInput(f"unexpected line in add hunk: {cl[:80]!r}")
                i += 1
            content = "\n".join(content_lines)
            if content_lines:
                content += "\n"
            changes.append({"action": "add", "path": path, "content": content})

        elif stripped.startswith("*** Delete File: "):
            path = stripped[len("*** Delete File: "):]
            i += 1
            changes.append({"action": "delete", "path": path})

        elif stripped.startswith("*** Update File: "):
            path = stripped[len("*** Update File: "):]
            i += 1
            move_to = None
            if i < end and lines[i].strip().startswith("*** Move to: "):
                move_to = lines[i].strip()[len("*** Move to: "):]
                i += 1
            old_lines: list[str] = []
            new_lines: list[str] = []
            while i < end:
                cl = lines[i]
                cl_stripped = cl.strip()
                if cl_stripped.startswith("***"):
                    if cl_stripped == "*** End of File":
                        i += 1
                    break
                if cl.startswith("@@") or cl_stripped.startswith("@@"):
                    i += 1
                    continue
                if cl.startswith("-"):
                    old_lines.append(cl[1:])
                elif cl.startswith("+"):
                    new_lines.append(cl[1:])
                elif cl.startswith(" "):
                    old_lines.append(cl[1:])
                    new_lines.append(cl[1:])
                else:
                    raise BadInput(f"unexpected line in update hunk: {cl[:80]!r}")
                i += 1
            if not old_lines and not new_lines and not move_to:
                raise BadInput(f"empty update hunk for {path!r}")
            entry: dict[str, Any] = {
                "action": "move" if move_to else "update",
                "path": path, "old_lines": old_lines, "new_lines": new_lines,
            }
            if move_to:
                entry["move_to"] = move_to
            changes.append(entry)
        else:
            raise BadInput(f"unexpected line: {stripped[:80]!r}")

    return changes


def _check_patch_path(path: str) -> None:
    """Refuse names whose meaning depends on more than the folder we judge them in."""
    if re.search(r"[\x00-\x1f\x7f]", path):
        raise BadInput("apply_patch path contains a control character")
    if re.match(r"[A-Za-z]:(?![\\/])", path):
        raise BadInput("apply_patch path is relative to a drive's current folder")


# ---------------------------------------------------------------- patches inside shell commands

# Codex applies a patch it finds in a shell command as a patch, not as a
# command (exec_command.rs:234, names from invocation.rs:31).
_APPLY_PATCH_RE = re.compile(r"apply_?patch", re.IGNORECASE)
SHELL_PATCH_REASON = ("SANDBOX: patches inside shell commands are not accepted. "
                      "Use the apply_patch tool, so that each file can be checked.")


class ShellPatch(BadInput):
    """A shell command that mentions apply_patch.

    Always refused and never interpreted: judging only the patch would let the
    rest of the command (`cd ..`, a second line, another patch) run unchecked.
    """


# ---------------------------------------------------------------- translation

def to_claude(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate a Codex PreToolUse payload into Claude-shaped payload(s)."""
    name = payload.get("tool_name")
    if not isinstance(name, str) or not name.strip():
        raise BadInput("missing tool_name")
    args = payload.get("tool_input") or {}
    if not isinstance(args, dict):
        raise BadInput("tool_input is not an object")
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        cwd = os.getcwd()
    session_id = str(payload.get("session_id", ""))
    base = {"cwd": cwd, "session_id": session_id, "agent_type": "codex"}

    # Bash: hook stdin has {"command":"..."} (exec_command.rs:415-425)
    if name == "Bash":
        cmd = args.get("command")
        if not isinstance(cmd, str) or not cmd:
            raise BadInput("Bash tool_input.command missing or not a string")
        if _APPLY_PATCH_RE.search(cmd):
            raise ShellPatch(SHELL_PATCH_REASON)
        return {"tool_name": _shell_tool(), "tool_input": {"command": cmd},
                "_shell_origin": ShellOrigin.CODEX, **base}

    # apply_patch tool
    if name == "apply_patch":
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            raise BadInput("apply_patch command missing or not a string")
        return _build_patch_payloads(command, cwd, base)

    # MCP tools
    if name.startswith("mcp__"):
        return {"tool_name": name, "tool_input": args, **base}

    # Everything else
    return {"tool_name": name, "tool_input": args, **base}


def _build_patch_payloads(
    patch_text: str, cwd: str, base: dict[str, Any],
) -> dict[str, Any]:
    """Parse a patch and build one Claude payload per file change."""
    changes = _parse_patch(patch_text)
    if not changes:
        raise BadInput("no file changes in patch")

    payloads = []
    for c in changes:
        for name in (c["path"], c.get("move_to")):
            if name:
                _check_patch_path(name)
        path = _abs(c["path"], cwd)
        if c["action"] == "add":
            payloads.append({"tool_name": "Write",
                             "tool_input": {"file_path": path,
                                            "content": c.get("content", "")},
                             **base})
        elif c["action"] == "delete":
            payloads.append({"tool_name": "Write",
                             "tool_input": {"file_path": path, "content": ""},
                             **base})
        elif c["action"] == "update":
            payloads.append({"tool_name": "Edit",
                             "tool_input": {"file_path": path,
                                            "old_string": "\n".join(c.get("old_lines", [])),
                                            "new_string": "\n".join(c.get("new_lines", []))},
                             **base})
        elif c["action"] == "move":
            payloads.append({"tool_name": "Write",
                             "tool_input": {"file_path": path, "content": ""},
                             **base})
            new_path = _abs(c["move_to"], cwd)
            payloads.append({"tool_name": "Write",
                             "tool_input": {"file_path": new_path,
                                            "content": "\n".join(c.get("new_lines", []))},
                             **base})

    result = payloads[0].copy()
    result["_patch_payloads"] = payloads
    return result


def from_claude(out: dict[str, Any]) -> dict[str, Any]:
    """Translate a hook_eval result into Codex output format."""
    hso = out.get("hookSpecificOutput") if isinstance(out, dict) else None
    if not isinstance(hso, dict):
        return _deny_hso(ERROR_REASON)
    decision = hso.get("permissionDecision")
    reason = str(hso.get("permissionDecisionReason") or "")
    # Codex treats a bare "allow" as a failed hook, and ours blocks on failure
    # (output_parser.rs:456). Without a decision the call goes on under Codex's own settings.
    if decision in (None, "allow"):
        return _no_decision()
    if decision == "deny":
        return _deny_hso(reason or "SANDBOX: denied by policy")
    if decision == "ask":
        return _deny_hso(
            "SANDBOX: this action needs a human's confirmation. "
            f"Ask the user to approve it in `haltwire watch`. {reason}".strip())
    return _deny_hso(ERROR_REASON)


# ---------------------------------------------------------------- entry points

def _read_stdin_bytes() -> str:
    """Read stdin as bytes with strict UTF-8 (matches hook_templates.py)."""
    data = sys.stdin.buffer.read()
    try:
        raw = data.decode("utf-8")
    except UnicodeDecodeError:
        raise BadInput("hook input is not valid UTF-8")
    if "\x00" in raw:
        raise BadInput("hook input contains a NUL byte")
    return raw


async def evaluate(raw: str) -> dict[str, Any]:
    """Evaluate one raw stdin payload; always returns Codex-format output."""
    deadline_ms = int(os.environ.get(
        "HALTWIRE_CODEX_DEADLINE_MS", str(_DEFAULT_DEADLINE_MS)))
    try:
        payload = json.loads(raw)
    except ValueError:
        return _deny_hso(BAD_INPUT_REASON)
    if detect(payload) is None:
        return _deny_hso(BAD_INPUT_REASON)
    # A machine-wide hook also sees folders that do not use haltwire: no say there.
    folder = payload.get("cwd")
    layout = FolderLayout.discover(folder if isinstance(folder, str) and folder else os.getcwd())
    if layout is None:
        return _no_decision()
    try:
        claude_payload = to_claude(payload)
    except ShellPatch:
        return _deny_hso(SHELL_PATCH_REASON)
    except BadInput as exc:
        reason = str(exc) if str(exc) else BAD_INPUT_REASON
        if "apply_patch" in reason:
            return _deny_hso(f"SANDBOX: {reason}")
        return _deny_hso(BAD_INPUT_REASON)

    patch_payloads = claude_payload.pop("_patch_payloads", None)
    if patch_payloads:
        return await _evaluate_patch(patch_payloads, layout, deadline_ms)
    return await _evaluate_single(claude_payload, layout, deadline_ms)


async def _evaluate_single(
    claude_payload: dict[str, Any], layout: FolderLayout, deadline_ms: int,
) -> dict[str, Any]:
    try:
        result = await asyncio.wait_for(
            pre_tool_use(claude_payload, layout),
            timeout=deadline_ms / 1000.0,
        )
    except asyncio.TimeoutError:
        return _deny_hso("SANDBOX: hook deadline exceeded (fail-closed)")
    out = from_claude(result)
    hso = out.get("hookSpecificOutput", {})
    if hso.get("permissionDecision") == "ask":
        return _deny_hso(
            "SANDBOX: this action needs a human's confirmation. "
            "Ask the user to approve it in `haltwire watch`.")
    return out


async def _evaluate_patch(
    payloads: list[dict[str, Any]], layout: FolderLayout, deadline_ms: int,
) -> dict[str, Any]:
    """Every file must pass; the first one that does not decides."""
    result = _no_decision()
    for p in payloads:
        p.pop("_patch_payloads", None)
        result = await _evaluate_single(p, layout, deadline_ms)
        if result.get("hookSpecificOutput", {}).get("permissionDecision") == "deny":
            return result
    # What haltwire says about an ordinary file edit: usually nothing, so
    # Codex's own approval settings still apply.
    return result


def _machine_route() -> str:
    """How this project hook works with a machine-wide haltwire hook.

    "alone": judge the call here. Only a locked machine hook counts: an agent could
    write a fake one into an unlocked folder to silence us.
    "shared": the machine hook pins sessions, so both judge the call with that pin.
    "aside": a machine hook of 0.1.8 to 0.1.12 never sees SessionStart, so there is no
    pin to share; it judges alone, and one hold per call is enough.
    HALTWIRE_CODEX_PROJECT_HOOK=always can only add a check, never remove one."""
    try:
        from sandbox.connector import machine_state

        if machine_state.codex() != "locked":
            return "alone"
        if machine_state.codex_sessions():
            return "shared"
    except Exception:  # noqa: BLE001 - can't tell: judge the call here
        return "alone"
    return "alone" if os.environ.get("HALTWIRE_CODEX_PROJECT_HOOK") == "always" else "aside"


async def _evaluate_shared(raw: str) -> dict[str, Any]:
    try:
        payload = json.loads(raw)
    except ValueError:
        return _deny_hso(BAD_INPUT_REASON)
    if detect(payload) is None or _input_problem(payload):
        return _deny_hso(BAD_INPUT_REASON)
    from sandbox.connector.machine_hook import pre

    return await pre(CODEX, payload, project=True)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    log_path = argv[argv.index("--log") + 1] if "--log" in argv[:-1] else None
    real_stdout = sys.stdout
    route = "alone" if "--machine" in argv else _machine_route()
    if route == "aside":
        real_stdout.write(json.dumps(_no_decision()))
        real_stdout.flush()
        return 0
    raw = ""

    deadline_ms = int(os.environ.get(
        "HALTWIRE_CODEX_DEADLINE_MS", str(_DEFAULT_DEADLINE_MS)))
    watchdog_fired = threading.Event()

    def _watchdog():
        if not watchdog_fired.wait(timeout=(deadline_ms + 5000) / 1000.0):
            try:
                real_stdout.write(json.dumps(
                    _deny_hso("SANDBOX: hook watchdog timeout (fail-closed)")))
                real_stdout.flush()
            except Exception:  # noqa: BLE001
                pass
            sys.stderr.write("SANDBOX: watchdog fired, exiting\n")
            sys.stderr.flush()
            os._exit(2)

    wd = threading.Thread(target=_watchdog, daemon=True)
    wd.start()

    try:
        try:
            raw = _read_stdin_bytes()
        except BadInput:
            raw = ""
            result = _deny_hso(BAD_INPUT_REASON)
        else:
            with contextlib.redirect_stdout(sys.stderr):
                result = asyncio.run(_evaluate_shared(raw) if route == "shared" else evaluate(raw))
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"SANDBOX: adapter internal error: {exc}\n")
        sys.stderr.flush()
        result = _deny_hso(ERROR_REASON)

    watchdog_fired.set()

    if log_path:
        with contextlib.suppress(OSError):
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"in": raw, "out": result}) + "\n")

    real_stdout.write(json.dumps(result))
    real_stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
