"""Run one machine hook in this interpreter. Keep this file standalone."""
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent
REPAIR = "haltwire failed. Ask an administrator to run " + str(
    ROOT.parent.parent / ("repair.ps1" if os.name == "nt" else "repair.sh")) + " repair."


def name(value):
    if value in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", value):
        raise ValueError("invalid version")
    return value


def active(root):
    pointer = json.loads((root / "active.json").read_text("utf-8"))
    if type(pointer.get("format")) is not int or pointer["format"] != 1:
        raise ValueError("invalid format")
    if pointer["previous"] != "":
        name(pointer["previous"])
    return root / "versions" / name(pointer["active"])


def refusal(event):
    if event == "SessionStart":
        return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": REPAIR}}
    if event == "Notification":
        return {}  # only a pop-up is missing, and Claude reads no answer to this event
    if event in ("UserPromptSubmit", "PostToolUse", "PostToolUseFailure"):
        return {"decision": "block", "reason": REPAIR}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": REPAIR}}


def validate(agent, event, result):
    if type(result) is not dict:
        raise ValueError()
    if "hookSpecificOutput" in result:
        info = result["hookSpecificOutput"]
        if type(info) is not dict or info.get("hookEventName") != event:
            raise ValueError()
    if event == "PreToolUse":
        info = result["hookSpecificOutput"]
        choices = ("deny", "allow", "ask") if agent == "claude" else ("deny", "allow")
        if "permissionDecision" in info and info["permissionDecision"] not in choices:
            raise ValueError()
        reason = info.get("permissionDecisionReason", "")
        if not isinstance(reason, str) or (info.get("permissionDecision") == "deny" and not reason.strip()):
            raise ValueError()
        if "decision" in result:
            raise ValueError()
    elif "decision" in result and result["decision"] != "block":
        raise ValueError()
    return json.dumps(result, allow_nan=False).encode("ascii")


def failure_marker(agent, session):
    # Same key-home layout as keyhome.py, even when the package won't import.
    override = os.getenv("SANDBOX_KEY_HOME")
    if override:
        folder = Path(override)
    elif os.name == "nt":
        folder = Path(os.environ["LOCALAPPDATA"]) / "agg/keys"
    elif sys.platform == "darwin":
        folder = Path.home() / "Library/Application Support/agg/keys"
    else:
        folder = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local/share") / "agg/keys"
    if not folder.is_absolute():
        raise ValueError()
    return folder / ("failed-" + agent + "-" + hashlib.sha256(session.encode()).hexdigest())


def evaluate(agent, event, raw, capture):
    folder = active(ROOT)
    module = folder / "sandbox/connector/machine_hook.py"
    if not module.is_file():
        raise ImportError()
    sys.path.insert(0, str(folder))
    from sandbox.connector import machine_hook

    if Path(machine_hook.__file__) != module:
        raise ImportError()
    answer = validate(agent, event, machine_hook.decide(agent, raw))
    sys.stdout.flush()
    if os.fstat(capture.fileno()).st_size:
        raise ValueError("unexpected output")
    return answer


def main():
    event = "PreToolUse"
    marker = None
    output = os.dup(1)
    try:
        raw = sys.stdin.buffer.read()
        payload = json.loads(raw.decode("utf-8"))
        agent = sys.argv[1]
        events = ["PreToolUse", "SessionStart"]
        if agent == "claude":
            events += ["UserPromptSubmit", "PostToolUse", "PostToolUseFailure", "Notification"]
        if agent not in ("claude", "codex") or payload["hook_event_name"] not in events:
            raise ValueError()
        event = payload["hook_event_name"]
        marker = failure_marker(agent, payload.get("session_id", ""))
        if event == "PreToolUse" and marker.exists():
            raise ValueError()
        with tempfile.TemporaryFile() as capture:
            # Also redirect the OS handle inherited by subprocesses on Windows.
            os.dup2(capture.fileno(), 1)
            if os.name == "nt":
                import ctypes
                import msvcrt
                if not ctypes.windll.kernel32.SetStdHandle(-11, ctypes.c_void_p(msvcrt.get_osfhandle(1))):
                    raise OSError()
            answer = evaluate(agent, event, raw, capture)
        if event == "SessionStart":
            marker.unlink(missing_ok=True)
    except BaseException:
        answer = json.dumps(refusal(event)).encode("ascii")
        if event == "SessionStart" and marker:
            try:
                marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with marker.open("xb"):
                    pass
            except OSError:
                pass
    # Don't restore stdout, even for finalizers or atexit handlers.
    while answer:
        answer = answer[os.write(output, answer):]
    os._exit(0)


if __name__ == "__main__":
    main()
