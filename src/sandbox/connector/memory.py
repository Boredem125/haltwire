"""Remembered decisions — per-session approvals so a human isn't re-prompted.

Stored in ``remembered.json`` in the key home (``FolderLayout.consent_dir``), one list of entries per *agent*
session id (the ``session_id`` the agent sends with each hook call). An approval
remembered for one agent session never applies to another one, even in the same
folder. This is deliberately *not* persistent: persistent grants belong in
``policy.json`` allowlists, which are versioned and signed.

Files written before 0.1.7 were keyed to the folder, not to an agent session, and before
0.2.0 the file was in the project. Their entries are ignored, so the worst case after an upgrade is one more prompt.

Scopes:

* ``once``    — a single request (never actually stored; the default)
* ``command`` — an exact shell command string
* ``prefix``  — the first **two** tokens of a shell command (e.g. ``npm run``);
                one token (``git``) is refused — that is how ``git push --force``
                gets silently auto-approved. It never matches a command that
                chains, pipes, redirects or substitutes: ``npm run x && curl y``
                is not covered by ``npm run``
* ``dir``     — a directory subtree (for read/write-outside)
* ``host``    — a network host
* ``tool``    — a test, build or lint tool (``npm test``; keys from connector/quiet.py).
                The hook matches it itself; ``recall`` never returns it

A remembered entry only ever upgrades a verdict toward ``allow``; it can never
turn an ``allow`` into a ``deny``. Blocklist and self-protection denials are
checked *before* memory in the hook, so memory can't resurrect a blocked
command.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any

_VALID_SCOPES = {"once", "command", "prefix", "dir", "host", "tool"}

# Calls that always face a human, whatever was approved before. hook_eval checks
# this when a call arrives; session_refusal checks it when a human approves.
NEVER_REMEMBER = frozenset({
    "TYPOSQUAT", "AI_INTENT", "CANARY_TAINT", "EXFIL", "TRIPWIRE", "QUARANTINE",
    "WORKSPACE_RUNNER", "MONEY_FLOOR",
})

# Agent sessions kept in the file; the least recently approved ones are dropped.
MAX_SESSIONS = 50

# Any of these can make one command line do more than its first two words say.
_COMPOUND_CHARS = frozenset(";&|<>`$(){}\n\r")


# Programs that run or apply something defined in project files the agent can
# change later: the command text stays the same, what it does not.
_PROJECT_DRIVEN = frozenset("""
    make gmake nmake cmake ninja just task rake ant gradle gradlew mvn mvnw bazel buck sbt lein
    npm npx pnpm pnpx yarn bun bunx deno corepack turbo nx lerna grunt gulp vite webpack tsc jest
    pip pip3 pipx uv uvx poetry pdm hatch tox nox pytest conda mamba pre-commit husky
    cargo go dotnet msbuild nuget swift xcodebuild flutter dart mix rebar3 composer php artisan
    bundle bundler gem ruby perl lua python python3 py node ts-node tsx r rscript julia java
    bash sh zsh dash fish ksh pwsh powershell cmd wsl env xargs eval exec source nohup sudo su
    docker-compose podman-compose podman buildah skaffold tilt helm helmfile kustomize
    terraform tofu terragrunt pulumi ansible ansible-playbook vagrant packer serverless sls cdk sam
    vercel netlify wrangler fly flyctl heroku firebase act direnv mise asdf ssh
""".split())
# For these only the listed subcommands are independent of project files.
_SAFE_SUBCOMMANDS = {
    "docker": frozenset({"ps", "logs", "images", "inspect", "version", "info", "stats", "top",
                         "--version", "--help"}),
    # commit, push, merge, checkout... run hooks (.husky/ is an ordinary folder).
    "git": frozenset({"fetch", "ls-remote", "status", "log", "diff", "show"}),
    "kubectl": frozenset({"get", "describe", "logs", "top", "version"}),
}


def _depends_on_project_files(command: str, root: str) -> bool:
    """True if a later change in the folder could change what *command* does.

    Looks at every word, not only the first, so a wrapper or a chained command
    does not hide one. It errs toward True: the cost is one more approval.
    """
    words = [w.strip("\"'") for w in re.split(r"[\s;&|()<>`{}=,]+", command)]
    words = [w for w in words if w]
    for i, word in enumerate(words):
        name = re.split(r"[\\/]", word)[-1].lower()
        name = re.sub(r"\.(exe|cmd|bat|ps1|sh)$", "", name)
        if name in _PROJECT_DRIVEN or re.fullmatch(r"(python|pip|node|ruby|php|perl)[\d.]+", name):
            return True
        if name in _SAFE_SUBCOMMANDS and (
                i + 1 >= len(words) or words[i + 1].lower() not in _SAFE_SUBCOMMANDS[name]):
            return True
        if "$" in word or "%" in word or word.startswith(("./", ".\\", "@", "~")):
            return True
        if root and "://" not in word:
            try:
                path = Path(root, word)
                if path.exists() and path.resolve() != Path(root).resolve():
                    return True
            except (OSError, ValueError):
                return True
    return False


def agent_session_of(rec: dict[str, Any]) -> str:
    """The agent session an escalation record came from, or "" if it has none
    (a request made through the MCP server carries no agent session)."""
    agent = rec.get("agent")
    ident = rec.get("identity")
    return str(
        (agent.get("agent_session_id") if isinstance(agent, dict) else "")
        or (ident.get("session_id") if isinstance(ident, dict) else "")
        or rec.get("session_id")
        or ""
    )


def session_refusal(rec: dict[str, Any]) -> str | None:
    """Why this request can't be approved for the whole session, or None if it can."""
    if rec.get("requires_dual"):
        return "it needs two reviewers"
    code = str(rec.get("reason_code") or "")
    if code == "WORKSPACE_RUNNER" and rec.get("session_keys") and agent_session_of(rec):
        return None  # the hook adds session_keys only when the policy allows it
    if code in NEVER_REMEMBER:
        return f"{code} requests are approved one at a time"
    if rec.get("script") or rec.get("script_unbound"):
        return "it runs a script, and the agent can change the script later"
    command = str(rec.get("command") or "")
    if command and _depends_on_project_files(command, str(rec.get("root") or "")):
        return "it depends on project files, and the agent can change them later"
    if rec.get("governance_violations") or rec.get("governance"):
        return "a governance clause applies to it"
    if not agent_session_of(rec):
        return "the request does not name an agent session"
    return None


class DecisionMemory:
    """Load/query/record remembered decisions for one agent session."""

    def __init__(self, path: str | Path | None, session_id: str) -> None:
        self.path = Path(path) if path else None  # None: no usable key home, so nothing is remembered
        self.session_id = session_id or "default"
        self._entries: list[dict[str, Any]] = (
            self._load_all().get(self.session_id, {}).get("entries", []))

    def _load_all(self) -> dict[str, dict[str, Any]]:
        """Every session's block; {} for a missing, broken or pre-0.1.7 file."""
        if self.path is None:
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        sessions = data.get("sessions") if isinstance(data, dict) else None
        if not isinstance(sessions, dict):
            return {}
        return {sid: block for sid, block in sessions.items()
                if isinstance(block, dict) and isinstance(block.get("entries"), list)}

    def _save(self) -> None:
        # Re-read first: another approver may have written for another session.
        sessions = self._load_all()
        if self._entries:
            sessions[self.session_id] = {"updated_at": time.time(), "entries": self._entries}
        else:
            sessions.pop(self.session_id, None)
        self._write(sessions)

    def _write(self, sessions: dict[str, dict[str, Any]]) -> None:
        if self.path is None:
            if sessions:
                raise OSError("the key home is not usable")
            return
        newest = sorted(sessions.items(), key=lambda kv: _updated(kv[1]), reverse=True)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_name(f"{self.path.name}.{uuid.uuid4().hex}.tmp")
        tmp.write_text(json.dumps({"schema": 2, "sessions": dict(newest[:MAX_SESSIONS])}, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.path)

    # --- recording -------------------------------------------------------
    def remember(
        self, scope: str, value: str, *, trigger: str = "", verdict: str = "allow"
    ) -> None:
        """Record a remembered decision. ``once`` is a no-op (nothing stored)."""
        if scope == "once" or scope not in _VALID_SCOPES:
            return
        if scope == "prefix" and len(value.split()) < 2:
            raise ValueError(
                "prefix scope requires at least two tokens "
                "(one-token prefixes like 'git' are unsafe)"
            )
        entry = {"scope": scope, "value": value, "trigger": trigger, "verdict": verdict}
        # De-dup.
        if entry not in self._entries:
            self._entries.append(entry)
            self._save()

    def forget_all(self) -> None:
        """Forget this session's entries."""
        self._entries = []
        self._save()

    def forget_every_session(self) -> None:
        """Forget the entries of every agent session in the folder."""
        self._entries = []
        self._write({})

    # --- querying --------------------------------------------------------
    def recall(
        self, *, command: str = "", target_path: str = "", host: str = ""
    ) -> dict[str, Any] | None:
        """Return a matching remembered entry, or None."""
        for entry in self._entries:
            if self._matches(entry, command, target_path, host):
                return entry
        return None

    def _matches(
        self, entry: dict[str, Any], command: str, target_path: str, host: str
    ) -> bool:
        scope, value = entry.get("scope"), entry.get("value", "")
        if scope == "command":
            return bool(command) and command.strip() == value.strip()
        if scope == "prefix":
            return bool(command) and _shares_prefix(command, value)
        if scope == "dir":
            return bool(target_path) and _under_dir(target_path, value)
        if scope == "host":
            return bool(host) and host.lower() == value.lower()
        return False

    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)


def forget_folder(layout: Any) -> None:
    """Forget the answers of every agent session in this folder, also of the sessions that the
    machine-wide hook started: each of those has its own file."""
    if layout.remembered is None:
        return
    sessions = layout.state_dir / "sessions" if layout.external else layout.consent_dir
    for path in (layout.remembered, *sessions.glob("*/remembered.json")):
        DecisionMemory(path, "").forget_every_session()


def _updated(block: dict[str, Any]) -> float:
    try:
        return float(block.get("updated_at") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _shares_prefix(command: str, prefix: str) -> bool:
    if _COMPOUND_CHARS.intersection(command):
        return False
    cmd_tokens = command.split()
    pre_tokens = prefix.split()
    if len(cmd_tokens) < len(pre_tokens):
        return False
    return cmd_tokens[: len(pre_tokens)] == pre_tokens


def _under_dir(target_path: str, directory: str) -> bool:
    try:
        t = os.path.normcase(os.path.abspath(target_path))
        d = os.path.normcase(os.path.abspath(directory))
        return t == d or t.startswith(d + os.sep)
    except (ValueError, OSError):
        return False


def remember_approved(layout: Any, rec: dict[str, Any], scope: str = "command") -> tuple[bool, str]:
    """Remember an approved escalation for the agent session that raised it.

    The one path for every approver surface (CLI and watch). Call it only after
    the approval went through. Returns (stored, message for the human).
    """
    if scope == "once":
        return False, ""
    if rec.get("scope", {}).get("pin"):
        from sandbox.connector.sessions import _open, _load, recheck_request
        from sandbox.connector.workspace import storage
        try:
            recheck_request(layout, rec)
            key = rec["scope"]["pin"]
            layout = _open(_load(storage(layout.root) / "sessions" / (key + ".json")))
        except (OSError, ValueError, RuntimeError, KeyError):
            return False, "Session or policy changed."
    why = session_refusal(rec)
    if why is not None:
        return False, f"approved once only: {why}"
    command = str(rec.get("command") or "")
    keys = [str(k) for k in rec.get("session_keys") or []]
    if keys:
        memory = DecisionMemory(layout.remembered, agent_session_of(rec))
        try:
            for key in keys:
                memory.remember("tool", key, trigger="shell")
        except OSError as exc:
            return False, f"approved once only: {exc}"
        return True, f"approved for this agent session: {', '.join(keys)}"
    if scope == "prefix":
        value = " ".join(command.split()[:2])
    elif scope == "dir":
        value = str(rec.get("path") or rec.get("exec_cwd") or "")
    elif scope == "host":
        from urllib.parse import urlparse

        url = str(rec.get("url") or "")
        try:
            value = urlparse(url).hostname or url
        except ValueError:
            value = url
    else:
        value = command
    if not value:
        return False, f"approved once only: the request has no {scope} to remember"
    try:
        DecisionMemory(layout.remembered, agent_session_of(rec)).remember(
            scope, value, trigger=str((rec.get("trigger") or [""])[0]))
    except (ValueError, OSError) as exc:
        return False, f"approved once only: {exc}"
    return True, f"approved for this agent session ({scope}: {value})"
