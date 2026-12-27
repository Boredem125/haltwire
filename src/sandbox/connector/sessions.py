"""Resolve and bind machine hook events to their original checkout."""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path

from sandbox.connector import keyhome, workspace
from sandbox.connector.layout import FolderLayout
from sandbox.connector.workspace import WorkspaceError, _directory, _plain, _present, _read, exclusive
from sandbox.connector.worktrees import write_json


def digest(data) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _absolute(value, field: str) -> Path:
    if not isinstance(value, str) or not value.strip() or not Path(value).is_absolute():
        raise WorkspaceError(f"Missing or invalid absolute {field}.")
    try:
        path = Path(value).resolve(strict=True)
        if path.is_dir():
            return path
    except (OSError, ValueError, RuntimeError):
        pass
    raise WorkspaceError(f"Cannot verify {field}: {value}")


def _load(path: Path) -> dict:
    _plain(path.parent, directory=True)
    data = json.loads(_read(path))
    if (not isinstance(data, dict) or data.get("key") != path.stem
            or not re.fullmatch("[0-9a-f]{32}", str(data.get("generation")))
            or not all(isinstance(data.get(k), str) and data[k]
                       for k in ("root", "launch", "workspace", "owner", "agent", "session"))):
        raise WorkspaceError("Invalid session pin. Refusing to replace it.")
    if data["key"] != digest([data["agent"], data["session"]]):
        raise WorkspaceError("Contradictory agent or session ID in pin.")
    return data


def _folder_id(path: Path) -> list[int]:
    _plain(path, directory=True)
    folder = path.lstat()
    return [folder.st_dev, folder.st_ino, getattr(folder, "st_birthtime_ns", 0)]


def effective_root(layout: FolderLayout, path: str | Path,
                   worktrees: list[dict] | None = None) -> Path | None:
    """Use the innermost verified checkout, including nested Claude worktrees."""
    resolved = Path(path).resolve()
    roots = [layout.root]
    if worktrees is None:
        worktrees = layout.verified_worktrees
    roots.extend(Path(wt["root"]) for wt in worktrees)
    return max((r for r in roots if resolved.is_relative_to(r)),
               key=lambda r: len(r.parts), default=None)


def _command_folder(layout: FolderLayout, record: dict) -> list[int]:
    from sandbox.connector.layout import command_cwd
    cwd = record.get("exec_cwd") or str(layout.root)
    root = effective_root(layout, cwd)
    if root is None:
        raise WorkspaceError("Command folder must be inside the project or a verified worktree.")
    actual = Path(command_cwd(root, cwd))
    if actual != Path(cwd):
        raise WorkspaceError("Command folder changed.")
    return _folder_id(actual)


def _ids(layout: FolderLayout) -> dict:
    return {"root": str(layout.root), "tree": layout.tree_id,
            "folder": _folder_id(layout.root),
            "workspace": keyhome.workspace_id(layout, create=False),
            "owner": keyhome.workspace_id(layout.policy_owner, create=False)}


def _attach(layout: FolderLayout, pin: dict) -> FolderLayout:
    # A session that began in isolation keeps its original policy and keys.
    if pin["owner"] == pin["workspace"]:
        layout.policy_owner = layout
    if not all(pin.get(k) == v for k, v in _ids(layout).items()):
        raise WorkspaceError("Pinned project or worktree changed. Refusing to move this session.")
    if not layout.external and not workspace.trusted(layout):
        raise WorkspaceError("Project trust changed. Run haltwire init.")
    layout.pin = pin
    _plain(layout.state_dir / "sessions", directory=True)
    _plain(layout.session_dir, directory=True)
    return layout


def _open(pin: dict) -> FolderLayout:
    launch = _absolute(pin["launch"], "pinned launch folder")
    if pin.get("launch_id") != _folder_id(launch):
        raise WorkspaceError("Pinned launch folder was replaced.")
    layout = workspace.existing(launch)
    if layout is None:
        raise WorkspaceError("Pinned project is missing. Refusing to create a replacement.")
    return _attach(layout, pin)


def _resolve(agent: str, payload: dict) -> FolderLayout:
    if not isinstance(payload, dict):
        raise WorkspaceError("Expected a hook event object.")
    if agent not in {"claude", "codex"}:
        raise WorkspaceError("Unknown agent.")
    sid = payload.get("session_id")
    if not isinstance(sid, str) or not sid.strip() or len(sid) > 512:
        raise WorkspaceError("Missing or invalid session_id.")
    nested = payload.get("agent") or {}
    if not isinstance(nested, dict) or nested.get("agent_session_id", sid) != sid:
        raise WorkspaceError("Contradictory agent session_id.")
    kind = payload.get("hook_event_name")
    if not kind:
        raise WorkspaceError("Missing hook_event_name.")
    cwd = _absolute(payload.get("cwd"), "cwd")
    if payload.get("tool_target_is_remote"):
        raise WorkspaceError("Remote tool working folder cannot be verified.")
    starting = kind == "SessionStart"
    child = bool(payload.get("agent_id")) or kind in ("SubagentStart", "SubagentStop")
    if starting and child:
        raise WorkspaceError("A subagent cannot set the SessionStart pin.")
    source = payload.get("source") if starting else None
    if starting and source not in {"startup", "resume", "clear", "fork", "compact"}:
        raise WorkspaceError("Missing or unknown SessionStart source.")
    launch = _absolute(os.getenv("CLAUDE_PROJECT_DIR"), "CLAUDE_PROJECT_DIR") if agent == "claude" else None
    if agent == "codex" and starting:
        launch = cwd
    key = digest([agent, sid])
    can_create = source != "compact" and not child and (
        starting or agent == "claude" and kind not in ("PostToolUse", "PostToolUseFailure", "Notification")
    )
    home = keyhome.key_home_root()
    if home is None:
        raise WorkspaceError("Cannot resolve key home.")
    folder = home / "sessions"
    path = folder / (key + ".json")
    found = _present(path)
    if not found and not can_create:
        name = "Codex" if agent == "codex" else "Claude Code"
        raise WorkspaceError("Missing SessionStart pin: haltwire did not see this session start. "
                             f"Go to the project folder and restart {name} in that folder.")
    if not starting and found:
        pin = _load(path)
        if launch and str(launch) != pin["launch"]:
            raise WorkspaceError("CLAUDE_PROJECT_DIR contradicts the pinned launch folder.")
        return _open(pin)

    # Validate before publishing a pin or creating a sessions directory.
    layout = None if found else workspace.resolve_session(launch)
    _directory(folder)
    with exclusive(folder / (key + ".lock")):
        if _present(path):
            old = _load(path)
            if str(launch) != old["launch"]:
                raise WorkspaceError("SessionStart contradicts the pinned launch folder.")
            layout = _open(old)
            if not starting or source == "compact":
                return layout
            # A new generation can adopt a newly registered main project.
            layout = workspace.resolve_session(launch)
            if keyhome.workspace_id(layout, create=False) != old["workspace"]:
                raise WorkspaceError("Pinned workspace changed during restart.")
        elif layout is None or not can_create:
            raise WorkspaceError("Missing SessionStart pin.")
        pin = dict(key=key, agent=agent, session=sid, launch=str(launch),
                   launch_id=_folder_id(launch), generation=uuid.uuid4().hex, **_ids(layout))
        # Retain the state location for a final output scan even when the
        # checkout is gone. Only a freeze may use this fallback.
        layout.pin = pin
        _directory(layout.state_dir / "sessions")
        _directory(layout.session_dir)
        if layout.consent_dir:
            _directory(layout.consent_dir)
        if agent == "claude":
            pin["base"] = str(layout.base)
            pin["state_id"] = _folder_id(layout.state_dir)
            file = layout.state_dir / "canaries.json"
            if _present(file):
                from sandbox.connector.exfil_scan import canary_values
                pin["decoys"] = dict(canary_values(json.loads(_read(file))))
            # A lost or corrupt pin must not disable the last output scan.
            # This copy is never accepted as authority to run a tool.
            write_json(path.with_suffix(".scan"), pin)
        write_json(path, pin)
        return layout


def never_seen(payload: dict) -> bool:
    """The key home has nothing about this Claude session: it was open before the installation.
    A session that lost only part of its records is damaged, not new."""
    home = keyhome.key_home_root()
    sid = payload.get("session_id")
    if not home or not isinstance(sid, str) or not sid.strip() or len(sid) > 512:
        return False
    file = home / "sessions" / (digest(["claude", sid]) + ".json")
    return not _present(file) and not _present(file.with_suffix(".scan"))


def scan_lost_session(payload: dict) -> None:
    """Recover the original storage from the key home, never from tool cwd."""
    from sandbox.connector.hook_eval import scan_pinned_output

    home = keyhome.key_home_root()
    sid = payload.get("session_id")
    if not home or not isinstance(sid, str):
        return
    file = home / "sessions" / (digest(["claude", sid]) + ".json")
    scan = file.with_suffix(".scan")
    if not _present(scan) and not _present(file):
        return
    pin = _load(scan if _present(scan) else file)
    root = Path(pin["root"])
    layout = FolderLayout(root, base=pin.get("base"))
    if layout.root != root:
        raise WorkspaceError("Replaced checkout path.")
    layout.tree_id = pin.get("tree", "")
    layout.pin = pin
    scan_pinned_output(payload, layout)


def resolve_event(agent: str, payload: dict) -> FolderLayout:
    """Resolve trusted hook input. Only SessionStart can create a Codex pin."""
    try:
        layout = _resolve(agent, payload)
        layout.consent = digest(scope(layout))
        if payload.get("hook_event_name") == "UserPromptSubmit":
            prompt = payload.get("prompt") or (payload.get("hookSpecificInput") or {}).get("userPrompt")
            if isinstance(prompt, str) and prompt:
                tmp = layout.session_dir / (uuid.uuid4().hex + ".tmp")
                with tmp.open("x", encoding="utf-8") as out:
                    out.write(prompt[:2000])
                os.replace(tmp, layout.task_file)
        return layout
    except WorkspaceError:
        raise
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        raise WorkspaceError(f"Cannot verify session pin: {exc}") from exc


def scope(layout: FolderLayout) -> dict:
    from sandbox.connector.policy_versions import current_version
    from sandbox.connector.sync.state import is_managed

    owner = layout.policy_owner
    pin = layout.pin or {}
    revision = [current_version(owner), _read(owner.policy_file), is_managed(owner)]
    # Read freeze-generation from BOTH the state_dir AND the group (if any).
    # Both must be included so a freeze of a group member still invalidates
    # approvals even after unfreeze, and a worktree with its own old file
    # cannot ignore a freeze of the group.
    _fg_paths = [layout.state_dir / "freeze-generation"]
    try:
        from sandbox.connector.worktrees import family as _family
        _grp = _family(layout)
        if _grp:
            _fg_paths.append(_grp / "freeze-generation")
    except (OSError, RuntimeError, ValueError):
        pass
    _fg_all = []
    for _fgp in _fg_paths:
        if _present(_fgp):
            _fg_all.append(_read(_fgp))
    _fg_data = _fg_all if _fg_all else None
    for file in (owner.base / "policy_history/head.json", owner.state_dir / "sync/bundle.json"):
        revision.append(_read(file) if _present(file) else None)
    revision.append(_fg_data)
    destinations = {}
    for root in layout.destinations:
        other = workspace.existing(root)
        from sandbox.connector.worktrees import freeze_state as _fs
        if (not other or str(other.root) != root or _fs(other) != "clear"
                or not other.external and not workspace.trusted(other)):
            raise WorkspaceError("Destination trust, freeze or checkout changed.")
        destinations[root] = scope(other)
    # Same-group verified worktrees: stored under "worktrees" (not "destinations")
    # so recheck_request can reconstruct verified_worktrees correctly.
    wt_scopes = {}
    for wt in layout.verified_worktrees:
        from sandbox.connector.worktrees import inspect as _wt_inspect, freeze_state as _wt_fs
        from sandbox.connector.sync.state import is_managed as _wt_managed
        _wt_root = Path(wt["root"])
        if wt.get("tree"):
            # A linked worktree: verify tree identity, freeze and managed state.
            _wt_tree = _wt_inspect(_wt_root)
            if not _wt_tree or _wt_tree.identity != wt["tree"]:
                raise WorkspaceError("Worktree destination changed.")
            _wt_lo = workspace.existing(_wt_root)
            if _wt_lo:
                if _wt_fs(_wt_lo) != "clear":
                    raise WorkspaceError(f"Worktree {wt['root']} is frozen.")
                if _wt_managed(_wt_lo) and not _wt_managed(layout):
                    raise WorkspaceError(f"Worktree {wt['root']} is managed.")
            wt_scopes[wt["root"]] = {"tree": wt["tree"]}
        else:
            # The main project of the group (session started in a worktree).
            # Verify through the group main.json identity and root.
            from sandbox.connector.worktrees import family as _wt_family
            _grp = _wt_family(layout)
            if not _grp:
                raise WorkspaceError("Group identity unavailable.")
            from sandbox.connector.worktrees import _read_group_main
            _gm = _read_group_main(_grp / "main.json")
            # Compare the main project root and id as they are now, so a
            # replaced main project refuses an earlier approval.
            _main_lo = workspace.existing(_wt_root)
            _current_id = ""
            if _main_lo:
                from sandbox.connector import keyhome as _kh
                _current_id = _kh.workspace_id(_main_lo, create=False)
            if _current_id != _gm.get("id", "") or _gm.get("root", "") != str(_wt_root):
                raise WorkspaceError("Main project changed since this approval.")
            wt_scopes[wt["root"]] = {"main_id": _gm.get("id", ""), "root": _gm.get("root", "")}
    return {**_ids(layout), "destinations": destinations, "worktrees": wt_scopes,
            "pin": pin.get("key"), "generation": pin.get("generation"),
            "revision": digest(revision)}


def validate_pin(layout: FolderLayout, payload: dict | None = None) -> None:
    if not layout.pin:
        return
    pin = layout.pin
    path = workspace.storage(layout.root) / "sessions" / (pin["key"] + ".json")
    if _load(path) != pin or (payload is not None and payload.get("session_id") != pin["session"]):
        raise WorkspaceError("Session changed or restarted.")
    if "state_id" in pin and _folder_id(layout.state_dir) != pin["state_id"]:
        raise WorkspaceError("Pinned state folder changed.")
    if any(pin.get(k) != v for k, v in _ids(layout).items()):
        raise WorkspaceError("Pinned project changed.")
    if not layout.external and not workspace.trusted(layout):
        raise WorkspaceError("Pinned project trust changed.")
    if layout.tree_id:
        from sandbox.connector.worktrees import recheck
        recheck(layout)


def bind_request(layout: FolderLayout, record: dict, *, save: bool = True) -> None:
    if not (layout.pin or layout.tree_id):
        return
    from sandbox.connector.approval import _binding_fingerprint
    validate_pin(layout)
    if record.get("root", str(layout.root)) != str(layout.root):
        raise WorkspaceError("Request belongs to a different project.")
    context = scope(layout)
    if layout.pin and layout.consent != digest(context):
        raise WorkspaceError("Policy changed while evaluating this call.")
    record["scope"] = context
    record["session_id"] = context["generation"] or _read_session_id(layout)
    record["root"] = str(layout.root)
    if record.get("kind") == "command":
        record["exec_folder"] = _command_folder(layout, record)
        record["fingerprint"] = _binding_fingerprint(record)
    if save:
        save_binding(layout, record)


def _binding_path(home: Path, layout: FolderLayout, request_id: str) -> Path:
    return home / "bindings" / (digest([str(layout.root), request_id]) + ".json")


def save_binding(layout: FolderLayout, record: dict) -> None:
    """Keep evidence outside the queue so stripping scope cannot make a legacy request."""
    path = _binding_path(workspace.storage(layout.root), layout, record["request_id"])
    _directory(path.parent)
    record["request_digest"] = _request_digest(record)
    write_json(path, {"digest": record["request_digest"]})


def _read_session_id(layout):
    return json.loads(_read(layout.session_file))["session_id"]


def _request_digest(record: dict) -> str:
    return digest({k: record.get(k) for k in (
        "scope", "session_id", "root", "request_id", "kind", "command", "tool_name",
        "exec_cwd", "exec_folder", "fingerprint", "path", "mode", "content", "url", "script", "fp_v",
        "policy_version", "identity", "agent", "session_keys", "requires_dual", "bundle_sequence",
    )})


def recheck_request(layout: FolderLayout, record: dict) -> list[dict]:
    """Recheck a request binding and return the verified worktrees for this request.

    Returns the list of verified worktree dicts reconstructed from the request
    scope, so each approval uses only the worktrees that were recorded with
    the request, not stale state from a shared layout.
    """
    context = record.get("scope")
    home = keyhome.key_home_root()
    path = _binding_path(home, layout, record.get("request_id")) if home else None
    bound = path is not None and _present(path)
    if not bound and context is None and not (layout.pin or layout.tree_id):
        from sandbox.connector.worktrees import freeze_state as _fstate
        _fs = _fstate(layout)
        if _fs != "clear":
            raise WorkspaceError("Worktree group is frozen." if _fs == "frozen"
                                 else "Freeze state unknown.")
        return []
    if not bound or not isinstance(context, dict):
        raise WorkspaceError("Missing request binding.")
    _plain(path.parent, directory=True)
    expected = json.loads(_read(path))["digest"]
    if record.get("request_digest") != expected or expected != _request_digest(record):
        raise WorkspaceError("Changed request binding.")
    if layout.tree_id:
        from sandbox.connector.worktrees import recheck
        recheck(layout)
    key = context.get("pin")
    if key:
        if not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key):
            raise WorkspaceError("Invalid approval pin.")
        pin = _load(workspace.storage(layout.root) / "sessions" / (key + ".json"))
        if layout.pin and layout.pin != pin:
            raise WorkspaceError("Approval belongs to another session.")
        fresh = _open(pin)
        fresh.destinations = tuple(context.get("destinations", {}))
        # Reconstruct verified_worktrees from the "worktrees" scope key.
        _wt_scope = context.get("worktrees", {})
        fresh.verified_worktrees = [
            {"root": r, "tree": v.get("tree", "")}
            for r, v in _wt_scope.items()
        ]
        if fresh.base != layout.base or fresh.policy_owner.base != layout.policy_owner.base:
            raise WorkspaceError("Approval belongs to another project or policy.")
    else:
        fresh = layout
    if record.get("kind") == "command" and _command_folder(fresh, record) != record.get("exec_folder"):
        raise WorkspaceError("Approved command folder was replaced.")
    from sandbox.connector.worktrees import freeze_state as _fstate2
    if _fstate2(fresh) != "clear" or scope(fresh) != context:
        raise WorkspaceError("Project frozen or approval session, worktree or policy changed.")
    return fresh.verified_worktrees


async def pre_tool_use(agent: str, payload: dict, *, project: bool | None = None) -> dict:
    """A host call, or an opt-in evaluation without installed hook coordination."""
    from sandbox.connector import hook_eval
    layout = None
    try:
        if not isinstance(payload, dict) or payload.get("hook_event_name") != "PreToolUse":
            raise WorkspaceError("Expected PreToolUse.")
        if not isinstance(payload.get("tool_input"), dict):
            raise WorkspaceError("Expected tool_input object.")
        layout = resolve_event(agent, payload)
        if project is not None:
            from sandbox.connector.machine_hook import HookCall
            layout.hook_call = HookCall(layout, payload, project)
        if agent == "codex":
            from sandbox.connector.codex_adapter import to_claude
            translated = to_claude(payload)
            calls = translated.get("_patch_payloads", [translated])
        else:
            calls = [payload]
        result = {}
        for index, call in enumerate(calls):
            if project is not None:
                layout.hook_call.part = index
            result = await hook_eval.pre_tool_use(call, layout)
            if result.get("hookSpecificOutput", {}).get("permissionDecision") in ("deny", "ask"):
                break
    except (ValueError, RuntimeError, OSError, KeyError, TypeError) as exc:
        result = hook_eval._pre_output("deny", str(exc).strip() or "Cannot verify hook input.")
    if project is not None and layout is not None:
        from sandbox.connector.machine_hook import update_status
        decision = result.get("hookSpecificOutput", {}).get("permissionDecision")
        update_status(layout, denied=decision == "deny")
    return result


def _same_group(tree_main: Path, layout: FolderLayout) -> bool:
    """True when the worktree belongs to the same project group as layout."""
    return tree_main.resolve() == layout.policy_owner.root


def destination_policy(layout: FolderLayout, payload: dict, policy):
    """Tighten the launch policy. Never issue a grant on behalf of a second project."""
    from sandbox.connector.classify import ShellOrigin, classify
    from sandbox.connector.policy import FolderPolicy
    from sandbox.connector.policy_versions import enforced_policy, meet
    from sandbox.connector.sync.state import is_managed

    cwd = _absolute(payload.get("cwd"), "cwd")
    args = payload.get("tool_input") or {}
    tool = payload["tool_name"]
    origin = payload.get("_shell_origin")

    def check_destination(root, second, destination):
        result = classify(tool, args, second, destination, cwd=str(cwd), shell_origin=origin)
        if result.reason_code == "DENY_TOOL" and isinstance(origin, ShellOrigin):
            raise WorkspaceError(f"Destination policy at {root} [DENY_TOOL]: {result.reason}")
        if result.verdict in ("deny", "escalate"):
            raise WorkspaceError(f"Destination policy at {root} does not allow this call.")

    targets = {cwd}
    for name in ("file_path", "notebook_path", "path"):
        value = args.get(name)
        if isinstance(value, str) and value:
            p = (cwd / value).resolve()
            while not p.is_dir() and p != p.parent:
                p = p.parent
            targets.add(p)
    seen = set()
    vwts: list[dict] = []
    vwt_roots: set[str] = set()
    for path in targets:
        root, local = workspace._roots(path)
        if root == layout.root or root in seen or str(root) in vwt_roots:
            continue
        # Automatic non-Git projects are exact launch roots for setup. For
        # destination checks, also honor a registered ancestor of the target.
        if not local and not _present(root / ".git"):
            projects = workspace.storage(layout.root) / "automatic"
            home = Path.home().resolve()
            for parent in (path, *path.parents):
                if parent in (layout.root, home) or parent.parent == parent:
                    root = None
                    break
                if _present(projects / workspace._identity(parent)):
                    root = parent
                    break
            if root is None:
                continue
        other = workspace.existing(root)
        if other is None:
            from sandbox.connector.worktrees import inspect, main_layout
            tree = inspect(root)
            if not tree:
                # Not a worktree. Check if it is the main project of a worktree
                # session (point 9: session pinned in a worktree, calling main).
                if root.resolve() == layout.policy_owner.root:
                    vwts.append({"root": str(root), "tree": ""})
                    vwt_roots.add(str(root))
                continue
            # Same group: the pinned policy already applies.
            if _same_group(tree.main, layout):
                vwts.append({"root": str(root), "tree": tree.identity})
                vwt_roots.add(str(root))
                continue
            # Different known project: apply its policy.
            main_lo = main_layout(tree.main)
            if main_lo is None:
                continue
            # Add the main project root (which has storage) to destinations,
            # not the worktree root (which may have no storage for scope).
            seen.add(main_lo.root)
            if not main_lo.external and not workspace.trusted(main_lo):
                raise WorkspaceError(f"Unreviewed destination {root}. Run haltwire init there.")
            from sandbox.connector.worktrees import freeze_state as _fstate_wt
            if _fstate_wt(main_lo) != "clear" or is_managed(main_lo):
                raise WorkspaceError(f"Destination {root} is frozen or managed. Start a session there.")
            second, info = enforced_policy(main_lo)
            if second.semantic.governance_policy or info.get("bundle_enforced"):
                raise WorkspaceError(f"Destination {root} requires its own governance review.")
            # Classify with the worktree root so files inside it are inside the project.
            _wt_layout = FolderLayout(root, base=main_lo.base)
            _wt_layout.policy_owner = main_lo.policy_owner
            check_destination(root, second, _wt_layout)
            policy = FolderPolicy.model_validate(meet(policy.model_dump(), second.model_dump()))
            continue
        if other.root == layout.root or other.root in seen:
            continue
        from sandbox.connector.worktrees import freeze_state, inspect
        state = freeze_state(other)
        if state == "unknown":
            raise WorkspaceError(f"Freeze state unknown for worktree {root}.")
        if other.git_problem:
            raise WorkspaceError(other.git_problem)
        # Same group (registered worktree): the pinned policy applies,
        # but the worktree must not be frozen or managed independently.
        if other.policy_owner.root == layout.policy_owner.root:
            if state != "clear":
                raise WorkspaceError(f"Worktree {root} is frozen.")
            if is_managed(other) and not is_managed(layout):
                raise WorkspaceError(f"Worktree {root} is managed.")
            _sg_tree = inspect(root)
            vwts.append({"root": str(other.root), "tree": _sg_tree.identity if _sg_tree else ""})
            vwt_roots.add(str(other.root))
            continue
        seen.add(other.root)
        if not other.external and not workspace.trusted(other):
            raise WorkspaceError(f"Unreviewed destination {root}. Run haltwire init there.")
        if state != "clear" or is_managed(other):
            raise WorkspaceError(f"Destination {root} is frozen or managed. Start a session there.")
        second, info = enforced_policy(other)
        if second.semantic.governance_policy or info.get("bundle_enforced"):
            raise WorkspaceError(f"Destination {root} requires its own governance review.")
        check_destination(root, second, other)
        policy = FolderPolicy.model_validate(meet(policy.model_dump(), second.model_dump()))
    layout.verified_worktrees = vwts
    layout.destinations = tuple(sorted(map(str, seen)))
    if seen or vwts:
        layout.consent = digest(scope(layout))
    return policy
