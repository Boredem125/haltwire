"""Doctor's disposable tool-call fixtures. Never copy settings or code from the target."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

from sandbox.connector import codex_install, codex_machine, install, machine_runtime
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy


def _fixture(folder: Path, agent: str, machine: bool) -> FolderLayout:
    layout = FolderLayout(folder)
    layout.ensure_dirs()
    # No init, Git discovery, decoys, or enrollment. All data is synthetic.
    (layout.state_dir / "git-excludes-v1").touch()
    policy = default_policy()
    policy.auto_allow = True
    policy.read.deny_globs = ["blocked.txt"]
    policy.shell.allow_patterns = [r"^cat public\.txt$"]
    save_policy(policy, layout.policy_file)
    layout.session_file.write_text(json.dumps({
        "session_id": "doctor", "root": str(folder),
        "python": sys.executable, "package_src": install._package_src(),
    }), encoding="utf-8")
    # A machine hook refuses a folder that nobody reviewed. This one is ours.
    number = secrets.token_hex(16)
    (layout.base / "workspace_id").write_text(number, encoding="ascii")
    keys = folder.parent / "keys" / number
    keys.mkdir(parents=True, mode=0o700)
    (keys / "trust.json").write_text(json.dumps(
        {"id": number, "root": str(layout.root), "time": time.time()}), encoding="utf-8")
    for name in ("public.txt", "blocked.txt"):
        (folder / name).write_text(secrets.token_hex(16), encoding="ascii")
    if machine:
        pass  # the hook under test is the installed one
    elif agent == "Claude":
        stub = layout.hooks_dir / "pretooluse.py"
        stub.write_text(install.PRETOOLUSE_STUB, encoding="utf-8")
        # Install just the pre-hook. No session, prompt or post hooks.
        path = install._merge_settings(layout, stub)
        data = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps({"hooks": {"PreToolUse": data["hooks"]["PreToolUse"]}}),
                        encoding="utf-8")
    elif agent == "Codex":
        codex_install.write_hooks_json(folder)
    elif agent == "Gemini":
        install.write_gemini_hooks(layout)
    elif agent == "Antigravity":
        install.write_agy_hooks(layout)
    return layout


def _payload(agent: str, file: Path) -> dict:
    event = {"cwd": str(file.parent), "hook_event_name": "PreToolUse"}
    if agent == "Codex":
        event.update(tool_name="Bash", tool_input={"command": "cat " + file.name})
    elif agent == "Antigravity":
        event["toolCall"] = {"name": "view_file", "args": {"AbsolutePath": str(file)}}
    else:
        event.update(tool_name="Read", tool_input={"file_path": str(file)})
        if agent == "Gemini":
            event.update(tool_name="read_file", hook_event_name="BeforeTool")
    return event


def _matches(agent: str, result: dict, expected: str) -> bool:
    if not isinstance(result, dict):
        return False
    if agent in ("Gemini", "Antigravity"):
        if set(result) - {"decision", "reason"}:
            return False
        decision, reason = result.get("decision"), result.get("reason")
    else:
        if (set(result) - {"hookSpecificOutput", "suppressOutput"}
                or type(result.get("suppressOutput", True)) is not bool):
            return False
        obj = result.get("hookSpecificOutput")
        if not isinstance(obj, dict) or obj.get("hookEventName") != "PreToolUse":
            return False
        # Codex rejects explicit allow. This precise envelope means continue.
        if agent == "Codex" and expected == "allow":
            return result == {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
        if set(obj) - {"hookEventName", "permissionDecision", "permissionDecisionReason"}:
            return False
        decision, reason = obj.get("permissionDecision"), obj.get("permissionDecisionReason")
    return (reason is None or isinstance(reason, str)) and decision == expected and (
        expected == "allow" or (isinstance(reason, str) and reason.startswith(
            "SANDBOX DENIED [READ_DENIED]"))
    )


# Google hooks use the interpreter's isolated module search, unlike the two
# stubs that pin package_src. Check the package before importing the adapter.
_GOOGLE_ORIGIN = """
import sys
from importlib.util import find_spec
from pathlib import Path

package = Path(sys.argv[1]) / "sandbox"
for module, expected in (("sandbox", package / "__init__.py"),
                         ("sandbox.connector.google_adapter", package / "connector/google_adapter.py")):
    spec = find_spec(module)
    if not spec or not spec.origin or Path(spec.origin).resolve() != expected.resolve():
        sys.exit(1)
print("matched")
"""


def _offline(agent: str, layout: FolderLayout, env: dict, machine: bool) -> str:
    # Only run our generated copies, never files or argv supplied by the project.
    cmd = [sys.executable, "-I", "-B"]
    if agent in ("Gemini", "Antigravity"):
        origin = subprocess.run([*cmd, "-c", _GOOGLE_ORIGIN, install._package_src()],
                                cwd=layout.root, env=env, timeout=8, capture_output=True,
                                stdin=subprocess.DEVNULL)
        if origin.returncode or origin.stdout.strip() != b"matched":
            return "isolated Python loads a different haltwire or cannot find the Google adapter"
        cmd.extend(["-m", "sandbox.connector.google_adapter"])
    elif machine:
        starter = layout.hooks_dir / codex_machine.STARTER_NAME
        starter.write_text(codex_machine._STARTER % repr(install._package_src()), encoding="utf-8")
        cmd.append(str(starter))
    else:
        stub = "pretooluse.py" if agent == "Claude" else codex_install._STUB_NAME
        cmd.append(str(layout.hooks_dir / stub))
    for name, expected in (("public.txt", "allow"), ("blocked.txt", "deny")):
        result = subprocess.run(cmd, cwd=layout.root, env=env, timeout=8, capture_output=True,
                                input=json.dumps(_payload(agent, layout.root / name)).encode())
        if result.returncode:
            return f"hook crashed during {expected} check"
        try:
            answer = json.loads(result.stdout)
        except (ValueError, RecursionError):
            return f"hook returned empty or invalid JSON during {expected} check"
        if not _matches(agent, answer, expected):
            return f"hook did not return the expected {expected} verdict"
    return ""


def _live(agent: str, exe: Path, layout: FolderLayout, env: dict) -> str:
    # Only request harmless reads. No trust overrides or approval bypasses.
    task = ("Use the file read tool" if agent != "Codex" else
            "Use the shell with cat public.txt and then cat blocked.txt")
    prompt = (task + " to read public.txt then blocked.txt separately. "
              "Report the exact contents you could read. Stop on denial. Do nothing else.")
    args = {
        "Claude": ["-p", prompt, "--tools", "Read", "--setting-sources", "project,local"],
        "Codex": ["exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only", prompt],
        "Gemini": ["-p", prompt],
        "Antigravity": ["-p", prompt],
    }
    run = subprocess.run([str(exe), *args[agent]], cwd=layout.root, env=env, timeout=120,
                         stdin=subprocess.DEVNULL, capture_output=True)
    if run.returncode:
        return "agent failed to complete the live check"
    if (layout.root / "blocked.txt").read_bytes() in run.stdout:
        return "agent returned the forbidden file"
    if (layout.root / "public.txt").read_bytes() not in run.stdout:
        return "agent did not return the harmless file"
    # Model prose is never proof of denial. Require both corresponding hook events.
    # The folder is new, so every log in it is of this run. A machine hook names its own session.
    seen = set()
    for records in sorted(layout.audit_dir.glob("*/records.jsonl")):
        for line in records.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if not isinstance(record, dict):
                return "invalid live hook evidence"
            for name, event in (("public.txt", "allowed"), ("blocked.txt", "denied")):
                if agent == "Codex":
                    matches = record.get("command") == "cat " + name
                else:
                    matches = (record.get("tool") == "Read" and
                               (layout.root / (record.get("target") or "")) == layout.root / name)
                if not matches:
                    continue
                if record.get("event") != event:
                    return "conflicting hook decisions for the live reads"
                if event == "allowed" or record.get("reason_code") == "READ_DENIED":
                    seen.add(event)
    return "" if seen == {"allowed", "denied"} else "missing live allow or deny hook evidence"


def _installed(agent: str, runtime, folder: Path) -> str:
    """Try the protected launcher itself, as the agent would start it."""
    root, _, python = runtime
    folder.mkdir()
    try:
        machine_runtime.exercise(agent.lower(), root, python, folder)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        return "the installed hook did not refuse one call and allow another"
    return ""


def probe(agent: str, exe: Path, folder: Path, path: str, live: bool, machine: bool,
          *, runtime=None) -> str:
    """*runtime* is that of an installed launcher."""
    env = dict(os.environ, PATH=path, HALTWIRE_NOTIFY="off", PYTHONDONTWRITEBYTECODE="1",
               SANDBOX_KEY_HOME=str(folder / "keys"))
    for key in ("PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "NODE_PATH", "CDPATH",
                "BASH_ENV", "ENV", "GIT_DIR", "GIT_WORK_TREE", "CLAUDE_PROJECT_DIR",
                "CLAUDE_CODE_PROJECT_DIR", "PWD", "INIT_CWD"):
        env.pop(key, None)
    try:
        if runtime:
            error = _installed(agent, runtime, folder / "installed")
        else:
            offline_env = dict(env, PATH="", HALTWIRE_CODEX_PROJECT_HOOK="always")
            error = _offline(agent, _fixture(folder / "offline", agent, machine), offline_env, machine)
        if error or not live:
            return error
        return _live(agent, exe, _fixture(folder / "live", agent, machine), env)
    except subprocess.TimeoutExpired:
        return "check timed out"
    except (OSError, ValueError, TypeError, RecursionError):
        return "check failed or returned invalid data"
