"""`haltwire init --adopt-main`: a reviewed worktree takes over the main project's policy.

One rename is the switch. Everything before it can be repeated and changes nothing that is
in use:

1. The registration names the archive (``adopting``) and the folder that is given up (``former``).
2. ``.sandbox`` is copied to ``<key home>/automatic/<archive>``, with a registration of its own,
   so ``restore`` finds the old file versions.
3. ``.sandbox`` is renamed to ``.haltwire-preserving/<archive>``. Until then the worktree has its
   own policy. From then on it is an ordinary joined worktree with an empty store.

:func:`finish` then takes over what the old folder got since the copy, above all a freeze or
taint, and removes it. The next session start does the same if this process dies.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from sandbox.connector import keyhome, workspace, worktrees
from sandbox.connector.layout import PRESERVING, FolderLayout
from sandbox.connector.workspace import WorkspaceError, _directory, _plain, _present, _read, exclusive

RECENT = 10 * 60  # seconds without a call before a session counts as closed
TAINTS = ("canary_taint.json", "taint.json")
AGENTS = {"claude": "Claude", "codex": "Codex"}


class Refused(WorkspaceError):
    """Nothing was changed. The text says why, and what to run next."""


@dataclass
class Plan:
    root: Path
    tree: worktrees.Tree
    local: FolderLayout
    main: FolderLayout
    binding: str  # everything the person was shown
    lines: list[str] = field(default_factory=list)


# --- may it be done --------------------------------------------------------------------------

def _refuse(reason: str, command: str = "") -> None:
    raise Refused(reason + (f" Run: {command}" if command else ""))


def _open_main(tree: worktrees.Tree) -> FolderLayout:
    command = f'haltwire init "{tree.main}"'
    try:
        main = worktrees.main_layout(tree.main)
    except (OSError, ValueError, RuntimeError) as exc:
        raise Refused(f"The main project can't be used: {exc} Run: {command}") from exc
    if main is None or main.external:
        _refuse("The main project has not been reviewed.", command)
    group = workspace.storage(tree.main) / "families" / workspace._identity(tree.main)
    if _present(group) and _present(group / "main.json"):
        binding = dict(root=str(main.root), id=keyhome.workspace_id(main, create=False))
        try:
            same = worktrees._read_group_main(group / "main.json") == binding
        except WorkspaceError:
            same = False
        if not same:
            _refuse("The registration of the main project is damaged or out of date.", command)
    return main


def _check_frozen(root: Path, tree, local, main) -> None:
    for layout in (local, main):
        state = worktrees.freeze_state(layout)
        if state == "frozen":
            _refuse(f"{layout.root} is frozen.", f'haltwire unfreeze "{layout.root}"')
        if state != "clear":
            _refuse(f"The freeze state of {layout.root} can't be read.", f'haltwire status "{layout.root}"')
    home = workspace.storage(root)
    group = home / "families" / workspace._identity(tree.main)
    earlier = home / "automatic" / tree.identity / ".sandbox"
    flags = worktrees._group_flag_paths(group) + worktrees._flag_paths(earlier)
    if any(worktrees._flag_state(flag) != "absent" for flag in flags):
        _refuse("This worktree or its main project is frozen.", f'haltwire unfreeze "{tree.main}"')


def _check_questions(root: Path, local, main) -> None:
    from sandbox.connector.policy_versions import list_changes, unfinished_changes
    from sandbox.connector.queue import open_claims

    if any(local.pending_dir.glob("*.json")) or any(open_claims(local)):
        _refuse("This worktree has open questions. Answer them first.", f'haltwire watch "{root}"')
    for layout in (local, main):
        if list_changes(layout, "open") or unfinished_changes(layout):
            _refuse(f"A policy change in {layout.root} is waiting for a second reviewer. Approve or "
                    "reject it first.", f'haltwire policy changes "{layout.root}"')


def _tool_call_since(records: Path, since: float) -> float:
    """Time of the last tool call at the end of an audit log, if it is after *since*."""
    try:
        if records.lstat().st_mtime < since:
            return 0.0
        with records.open("rb") as f:
            f.seek(max(0, f.seek(0, os.SEEK_END) - 64 * 1024))
            lines = f.read().splitlines()
    except FileNotFoundError:
        return 0.0
    for line in reversed(lines):
        try:
            record = json.loads(line)
            if record.get("tool") and record["ts"] >= since:
                return float(record["ts"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # a cut first line
    return 0.0


def last_activity(local: FolderLayout) -> float:
    """The last sign of an agent session of the past minutes in this worktree, or 0.

    The agents report no end of a session, so this can't see one that is only waiting. Such a
    session is refused after the switch: its pin names data that is no longer in use."""
    since = time.time() - RECENT
    seen = [0.0]
    if _present(local.audit_dir):
        seen += [_tool_call_since(p / "records.jsonl", since) for p in local.audit_dir.iterdir() if p.is_dir()]
    home = workspace.storage(local.root)
    folder = home / "sessions"
    for path in folder.glob("*.json") if _present(folder) else ():
        try:
            changed = path.lstat().st_mtime
            pin = json.loads(_read(path))
            if pin.get("root") != str(local.root):
                continue
            seen.append(changed)
            seen.append(float(json.loads(_read(home / "status" / f"{pin['session']}.json"))["updated"]))
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError):
            continue
    latest = max(seen)
    return latest if latest >= since else 0.0


def look(root: Path) -> Plan:
    """Check the state of both projects. Changes nothing, and is repeated under the lock."""
    from sandbox.connector.native_prompt import effective_native_prompt
    from sandbox.connector.policy_versions import enforced_policy, under_change_control
    from sandbox.connector.policy_words import looser
    from sandbox.connector.sync.state import is_managed

    tree = worktrees.inspect(root)
    if tree is None:
        _refuse(f"{root} is not the top folder of a linked Git worktree, so there is no main "
                "project to take a policy from.")
    review = f'haltwire init "{root}"'
    try:
        _, own = workspace._roots(root)
        if not own:
            _refuse("This worktree has no policy of its own. A session here uses the main "
                    "project's policy once the main project is reviewed.")
        local = FolderLayout(root)
        if not workspace.trusted(local):
            _refuse("This worktree has not been reviewed.", review)
        workspace._validate(local)
        worktrees._entry(local)
    except Refused:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise Refused(f"{exc} Run: {review}") from exc
    if _present(root / PRESERVING) and any((root / PRESERVING).iterdir()):
        _refuse(f"Data of an interrupted setup is still in {root / PRESERVING}. Look at it, and move "
                "it out of the worktree first.")
    main = _open_main(tree)
    if is_managed(local):
        _refuse("This worktree is managed by an administrator, who decides on its policy.")
    _check_frozen(root, tree, local, main)
    _check_questions(root, local, main)
    if last := last_activity(local):
        minutes = int((time.time() - last) // 60)
        _refuse(f"An agent session was active here {minutes} minute(s) ago. Close it, wait "
                f"{RECENT // 60} minutes and try again.", f'haltwire init --adopt-main "{root}"')

    a, b = {}, {}
    for layout, shown in ((local, a), (main, b)):
        policy, info = enforced_policy(layout)
        shown.update(policy.model_dump())
        shown["native_prompt"] = effective_native_prompt(policy, under_change_control(info))
    reviewers = sorted(keyhome.read_pins(local))
    _check_reviewers(root, main, reviewers, looser(a, b))
    ids = [keyhome.workspace_id(layout, create=False) for layout in (local, main)]
    binding = json.dumps([str(main.root), tree.identity, ids, a, b, reviewers,
                          sorted(keyhome.read_pins(main))], sort_keys=True)
    return Plan(root, tree, local, main, binding, _lines(local, main, a, b))


def _check_reviewers(root, main, reviewers, loose) -> None:
    from sandbox.connector.approval import default_reviewer

    if loose and (len(reviewers) > 1 or reviewers and default_reviewer() not in reviewers):
        _refuse("Another reviewer has a say in this worktree, and the main project's policy is less "
                "strict in some points. Propose it here first, so that they agree too.",
                f'haltwire policy propose "{main.policy_file}" "{root}" --reason "use the main policy"')


def _lines(local, main, a, b) -> list[str]:
    from sandbox.connector.policy_versions import read_governance, summarize
    from sandbox.connector.policy_words import difference, printable

    lines = difference(a, b)
    clauses = [read_governance(layout, policy["semantic"]["governance_policy"])
               for layout, policy in ((local, a), (main, b))]
    if any(clauses):
        lines += [f"Governance {printable(text)}" for text in
                  summarize(clauses[0] or {"clauses": []}, clauses[1] or {"clauses": []})]
    return lines


def _own_hooks(root: Path) -> list[str]:
    """Agents that haltwire checks here through a file of this worktree."""
    from sandbox.connector.install import _AGY_MARKER
    from sandbox.connector.machine_hook import _project_hook

    found = [name for name in AGENTS if _project_hook(root, name)]
    for name, file in (("antigravity", ".agents/hooks.json"), ("gemini", ".gemini/settings.json")):
        if _present(root / file) and _AGY_MARKER in _read(root / file):
            found.append(name)
    if _present(root / ".mcp.json"):
        # This server makes a .sandbox wherever it runs.
        if "sandbox.connector.mcp_server" in _read(root / ".mcp.json"):
            found.append("mcp")
    return found


def check_hooks(root: Path) -> None:
    """After the switch only a machine-wide hook checks this folder. Make sure there is one."""
    from sandbox.connector import machine_state

    install = "haltwire init --global (as administrator)"
    states = {}
    for name, label in AGENTS.items():
        state, started, fault = machine_state.look(name)
        states[name] = state
        if state == "absent":
            continue
        if started == "legacy":
            _refuse(f"The machine-wide {label} hook is from an older haltwire and only checks folders "
                    "with their own setup.", "haltwire init --codex-machine (as administrator)")
        faults = [fault] if state != "locked" else machine_state.verify(name)
        if faults:
            _refuse(f"The machine-wide {label} hook is not in order: {faults[0]}.", install)
    try:
        own = _own_hooks(root)
    except (OSError, ValueError, RuntimeError, AttributeError) as exc:
        raise Refused(f"The agent settings in this worktree can't be read: {exc}") from exc
    for name in ("antigravity", "gemini"):
        if name in own:
            _refuse(f"{name.capitalize()} is checked here through this worktree's own setup, and there is no "
                    "machine-wide hook for it. Keep the policy of this worktree.")
    for name, label in AGENTS.items():
        if name in own and states[name] == "absent":
            _refuse(f"Nothing would check {label} here after the switch.", install)
    if set(states.values()) == {"absent"}:
        _refuse("Nothing would check this worktree after the switch.", install)
    if own:
        _refuse("This worktree still has its own haltwire hooks or MCP entry, which need its own setup. "
                "The machine-wide hook checks it already.", f'haltwire uninstall --keep-data "{root}"')


def check_git(root: Path) -> None:
    """A .sandbox that Git tracks would come back with the next checkout, and stop all work here."""
    from sandbox.connector.quiet import git_probe

    try:
        result = subprocess.run(git_probe(str(root), "-C", str(root), "ls-files", "-z", "--", ".sandbox"),
                                capture_output=True, timeout=10, stdin=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused(f"Git can't be asked whether it tracks .sandbox: {exc}") from exc
    if result.returncode or result.stdout:
        _refuse("Git tracks files in .sandbox here, and would bring them back." if result.stdout else
                "Git can't say whether it tracks .sandbox here.", f'git -C "{root}" rm -r --cached .sandbox')


# --- copying ---------------------------------------------------------------------------------

def _files(base: Path):
    """Every file below *base*. A link is an error: it could lead anywhere."""
    _plain(base, directory=True)
    for folder, names, files in os.walk(base, onerror=_raise):
        for name in names:
            _plain(Path(folder, name), directory=True)
        for name in files:
            _plain(Path(folder, name))
            yield Path(folder, name)


def _raise(exc: OSError):
    raise exc


def _same(source: os.stat_result, copy: Path) -> bool:
    if not _present(copy):
        return False
    _plain(copy)
    there = copy.lstat()
    return (there.st_size, there.st_mtime_ns) == (source.st_size, source.st_mtime_ns)


def _digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _copy(source: Path, target: Path) -> None:
    """Copy one file, read the copy back, and only then give it its name."""
    tmp = target.with_name(f"{hashlib.sha256(os.urandom(16)).hexdigest()[:16]}.copying")
    try:
        for _ in range(5):
            before = source.lstat()
            with source.open("rb") as src, tmp.open("wb") as out:
                shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
            after = source.lstat()
            if ((before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
                    and _digest(tmp) == _digest(source)):
                os.utime(tmp, ns=(after.st_atime_ns, after.st_mtime_ns))
                os.replace(tmp, target)
                return
        raise WorkspaceError(f"{source} keeps changing. Close the program that writes it.")
    finally:
        tmp.unlink(missing_ok=True)


def sync(source: Path, archive: Path, *, verify: bool = False) -> None:
    """Make *archive* hold every file of *source*. Never removes anything."""
    todo = []
    for path in _files(source):
        target = archive / path.relative_to(source)
        if not _same(path.lstat(), target) or (verify and _digest(path) != _digest(target)):
            todo.append(path)
    _directory(archive.parent)
    _directory(archive)
    from sandbox.connector.recorder import FREE_RESERVE

    size = sum(p.lstat().st_size for p in todo)
    if size and shutil.disk_usage(archive).free - size < FREE_RESERVE:
        raise WorkspaceError(f"The old data needs {size // 1024**2 + 1} MiB in {archive.parent.parent}, and "
                             "500 MiB must stay free there. Make room first.")
    for path in todo:
        target = archive / path.relative_to(source)
        for folder in reversed(target.relative_to(archive).parents[:-1]):
            _directory(archive / folder)
        _copy(path, target)


# --- after the switch ------------------------------------------------------------------------

def _carry_taint(source: Path, target: Path) -> None:
    """A taint only ever adds questions, so the later end counts."""
    from sandbox.semantic import taint

    for name in TAINTS:
        if not _present(source / name):
            continue
        if name == taint.TAINT_FILE and _present(target / name):
            old, new = taint.read(source), taint.read(target)
            if new and (not old or new["until"] >= old["until"]):
                continue
        elif _present(target / name):
            continue
        _copy(source / name, target / name)


def finish(layout: FolderLayout, waiting: Path) -> bool:
    """Under the membership lock: take over what the old folder still has, then remove it.

    True when nothing is left. An error means that the session can't start: never go on
    without a freeze or a taint that may be there."""
    if _present(waiting):
        _plain(waiting.parent, directory=True)
        sync(waiting, waiting_archive(layout, waiting), verify=True)
        worktrees.carry_freeze(layout.state_dir, [waiting])
        if _present(waiting / "state"):
            _carry_taint(waiting / "state", layout.state_dir)
            decoys = layout.state_dir / "canaries.json"  # the decoy files are still in the checkout
            if _present(waiting / "state/canaries.json") and not _present(decoys):
                _copy(waiting / "state/canaries.json", decoys)
        shutil.rmtree(waiting, onexc=_writable)
    try:
        waiting.parent.rmdir()
    except OSError:
        pass
    return not _present(waiting.parent)


def waiting_archive(layout: FolderLayout, waiting: Path) -> Path:
    return workspace.storage(layout.root) / "automatic" / waiting.name / ".sandbox"


def _writable(function, path, exc) -> None:
    """Git and some editors leave read-only files. What still can't be removed waits for next time."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        function(path)
    except OSError:
        pass


def finish_interrupted(root: Path) -> FolderLayout | None:
    """Complete a switch that was interrupted after the rename. None when there is none."""
    root = Path(root).resolve()
    registry = worktrees._registry()
    record = registry / (workspace._identity(root) + ".json") if registry else None
    if record is None or not _present(record):
        return None
    try:
        if worktrees._waiting(root, worktrees._read_registration(record)) is None:
            return None
    except WorkspaceError:
        return None  # init repairs a damaged registration
    return _open_joined(root)


def _open_joined(root: Path) -> FolderLayout:
    """Exactly what the next session start does."""
    tree = worktrees.inspect(root)
    if tree is None:
        raise WorkspaceError(f"{root} is no longer a Git worktree.")
    return worktrees.open_tree(root, tree, False, True)


# --- the switch ------------------------------------------------------------------------------

def _archive_name(layout: FolderLayout) -> str:
    """The same for a second try, so nothing is copied twice."""
    wsid = keyhome.workspace_id(layout, create=False)
    return hashlib.sha256(f"set aside {wsid}".encode()).hexdigest()


def _local_archive(plan: Plan, home: Path) -> Path:
    registry = worktrees._registry()
    entry = worktrees._read_registration(registry / (workspace._identity(plan.root) + ".json"))
    name = _archive_name(plan.local)
    # A restored workspace can have the same id as a completed adoption.
    while name != entry.get("adopting") and _present(registry / (name + ".json")):
        name = hashlib.sha256(name.encode()).hexdigest()
    return home / "automatic" / name / ".sandbox"


def _register_archive(name: str, layout: FolderLayout, tree: worktrees.Tree) -> None:
    base = workspace.storage(layout.root) / "automatic" / name / ".sandbox"
    worktrees.write_json(worktrees._registry() / (name + ".json"), dict(
        root=str(layout.root), base=str(base), main=str(tree.main), tree=name, slot="", joined=True,
        archive=tree.identity, workspace=keyhome.workspace_id(layout, create=False)))


def _rename(source: Path, target: Path) -> None:
    """Windows refuses while a program has a file open there. A virus scanner only does so briefly."""
    for wait in (0.05, 0.1, 0.2, 0.5, None):
        try:
            os.rename(source, target)
            return
        except PermissionError as exc:
            if wait is None:
                raise Refused(f"A program is using {source}. Close haltwire watch and agents that "
                              "work here, then try again.") from exc
            time.sleep(wait)


def _clear_store(plan: Plan) -> FolderLayout | None:
    """Set aside a store from the time before this worktree had its own policy: its approvals
    must not come back. Its file versions become available to ``restore``."""
    home = workspace.storage(plan.root)
    folder = home / "automatic" / plan.tree.identity
    if not _present(folder):
        return None
    earlier = FolderLayout(plan.root, base=folder / ".sandbox")
    _plain(folder, directory=True)
    name = _archive_name(earlier)
    if _present(home / "automatic" / name):
        raise WorkspaceError(f"{home / 'automatic' / name} already exists.")
    _register_archive(name, earlier, plan.tree)
    _rename(folder, home / "automatic" / name)
    return FolderLayout(plan.root, base=home / "automatic" / name / ".sandbox")


def _audit(layout: FolderLayout, event: str, **more) -> None:
    from sandbox.connector.approval import default_reviewer
    from sandbox.connector.audit import FolderAudit

    session = json.loads(_read(layout.session_file))["session_id"]
    FolderAudit(layout.audit_dir, session).append(
        {"event": event, "ts": time.time(), "by": default_reviewer(), "root": str(layout.root), **more})


def _prepare(plan: Plan, archive: Path) -> None:
    """Under the membership lock. Nothing here is in use before the rename."""
    record = worktrees._registry() / (workspace._identity(plan.root) + ".json")
    entry = worktrees._read_registration(record)
    earlier = None
    if entry.get("adopting") != archive.parent.name:
        earlier = _clear_store(plan)
        worktrees.write_json(record, dict(entry, adopting=archive.parent.name, former=str(plan.local.base)))
    store = workspace._automatic(plan.root, workspace.storage(plan.root), True, plan.tree.identity)
    if earlier is not None and _present(earlier.state_dir):
        _carry_taint(earlier.state_dir, store.state_dir)
    _audit(plan.local, "main_policy_adoption", main=str(plan.main.root), archive=str(archive))
    sync(plan.local.base, archive)
    _register_archive(archive.parent.name, plan.local, plan.tree)


def _again(plan: Plan) -> None:
    if look(plan.root).binding != plan.binding:
        raise Refused("A policy, a reviewer or the worktree changed in the meantime. Nothing was "
                      "changed. Start again.")


def switch(plan: Plan) -> tuple[FolderLayout, Path]:
    """Do what the person agreed to. Returns the layout in use from now on, and the archive."""
    home = workspace.storage(plan.root)
    _directory(home / "worktrees")
    with exclusive(home / "worktrees" / (workspace._identity(plan.root) + ".lock")):
        _again(plan)
        # Join the group first, as a session start does. Then a freeze that comes in at any
        # moment also reaches the group.
        worktrees.open_tree(plan.root, plan.tree, True, True)
        archive = _local_archive(plan, home)
        sync(plan.local.base, archive)  # the long part, without holding up other projects
        with exclusive(home / "worktrees" / "membership.lock"):
            _again(plan)
            _prepare(plan, archive)
            _again(plan)
            waiting = _directory(plan.root / PRESERVING) / archive.parent.name
            try:
                _rename(plan.local.base, waiting)  # the switch
            except BaseException:
                if _present(plan.local.base):
                    waiting.parent.rmdir()
                raise
        layout = _open_joined(plan.root)
        _audit(layout, "main_policy_adopted", main=str(plan.main.root), archive=str(archive))
        return layout, archive


# --- the command -----------------------------------------------------------------------------

def _show(plan: Plan) -> None:
    import click

    click.echo(f"Worktree:     {plan.root}")
    click.echo(f"Main project: {plan.main.root}")
    if plan.lines:
        click.echo("What changes here when this worktree uses the main project's policy:")
        for line in plan.lines:
            click.echo(f"  - {line}")
    else:
        click.echo("Both policies are the same.")
    names = ", ".join(sorted(keyhome.read_pins(plan.main))) or "none yet"
    click.echo(f"Reviewers from then on: {names}. Later changes of the main policy count here too.")
    click.echo("Approvals and remembered answers of this worktree end. Its old data is set aside, and "
               "`haltwire restore` still finds old file versions.")
    click.echo("Close all agents in this worktree first. A session that is still open is refused until "
               "you start a new one.")


def run_alone(path: str) -> None:
    """`init --adopt-main`. Options for another kind of setup would be ignored, so refuse them."""
    import click
    from click.core import ParameterSource

    context = click.get_current_context()
    others = [name for name in context.params if name not in ("path", "adopt_main")
              and context.get_parameter_source(name) is ParameterSource.COMMANDLINE]
    if others:
        raise click.UsageError("--adopt-main can't be combined with other options")
    run(path)


def run(path: str) -> None:
    import click

    from sandbox.connector import trust

    root = Path(path).resolve()
    try:
        if finish_interrupted(root) is not None:
            click.echo("The interrupted switch is complete. This worktree uses the main project's policy.")
            return
        plan = look(root)
        check_hooks(root)
        check_git(root)
        _show(plan)
        if not trust.interactive():
            raise Refused("Only a person can agree to this. Run it in a terminal.")
        if click.prompt("Type adopt or cancel", default="cancel", show_default=True) != "adopt":
            raise Refused("Cancelled. Nothing was changed.")
        check_hooks(root)
        layout, archive = switch(plan)
    except (OSError, ValueError, RuntimeError) as exc:
        if isinstance(exc, OSError) and exc.errno == errno.EDEADLK:  # Windows, after ten seconds
            exc = "Another haltwire command is changing this worktree. Try again when it is done."
        raise click.ClickException(str(exc)) from None
    click.echo(f"This worktree now uses the policy and reviewers of {layout.policy_owner.root}.")
    click.echo(f"Old data: {archive}")
