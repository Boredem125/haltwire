"""The only trust writer is the human CLI init path."""
from __future__ import annotations

import json
import os
import sys
import time
import uuid
from pathlib import Path

import click

from sandbox.connector import keyhome, policy_accepted, presets
from sandbox.connector.layout import PRESERVING, FolderLayout
from sandbox.connector.policy import FolderPolicy
from sandbox.connector.workspace import WorkspaceError, _plain, _present, _read, storage, trusted


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _check_replacement(layout: FolderLayout) -> str | None:
    """Return a matching legacy ID only after enforcing all reset restrictions."""
    from sandbox.connector.approval import default_reviewer

    for directory in (layout.state_dir, layout.state_dir / "sync"):
        if _present(directory):
            _plain(directory, directory=True)
    if _present(layout.state_dir / "sync/managed"):
        raise WorkspaceError("Cannot reset managed or frozen data. Review it with the administrator.")
    home = storage(layout.root)
    wsid = ""
    if _present(layout.base / "workspace_id"):
        wsid = _read(layout.base / "workspace_id")
        if not keyhome._ID_RE.fullmatch(wsid):
            raise WorkspaceError("Invalid workspace ID. Review the old data before setup.")
    legacy_id = None
    # The ID in the project is replaceable. Also check previous IDs for
    # this root. Legacy registrations can restrict a reset, never grant trust.
    registrations = home.iterdir() if _present(home) else ()
    for folder in registrations:
        if not keyhome._ID_RE.fullmatch(folder.name):
            continue
        _plain(folder, directory=True)
        registered = folder / "workspace_root"
        same_root = _present(registered) and _read(registered) == str(layout.root)
        if folder.name != wsid and not same_root:
            continue
        if same_root and folder.name == wsid and not _present(folder / "trust.json"):
            legacy_id = wsid
        if _present(folder / "managed"):
            raise WorkspaceError("Cannot reset a managed project. Review it with the administrator.")
        if _present(folder / keyhome.PINS_FILE):
            pins = json.loads(_read(folder / keyhome.PINS_FILE))
            if not isinstance(pins, dict) or len(pins) > 1 or (pins and default_reviewer() not in pins):
                raise WorkspaceError("Cannot reset a project with another reviewer.")
    from sandbox.connector.worktrees import freeze_state as _fstate
    _fs = _fstate(layout)
    if _fs == "frozen":
        raise WorkspaceError("Project is frozen. Review it and run haltwire unfreeze first.")
    if _fs == "unknown":
        raise WorkspaceError("Freeze state unknown. Check storage and run haltwire status.")
    return legacy_id


def show_fields(old: dict, new: dict, fields: list[str]) -> None:
    for field in fields:
        a, b = old, new
        for key in field.split("."):
            a = a.get(key) if isinstance(a, dict) else None
            b = b.get(key) if isinstance(b, dict) else None
        click.echo(f"  {json.dumps(field)}  {json.dumps(a)} -> {json.dumps(b)}")


def _review(layout: FolderLayout, legacy: bool) -> str | None:
    from sandbox.connector.policy_versions import loosened_fields

    if not interactive():
        raise WorkspaceError("Existing policy is untrusted. Run haltwire init in a terminal to "
                             "review it or choose solo instead. --replace-policy cannot skip review.")
    raw = _read(layout.policy_file)
    current = FolderPolicy.model_validate_json(raw).model_dump()
    solo = presets.build("solo").model_dump()
    click.echo("Existing policy compared with solo. Looser or unclassified changes:")
    fields = loosened_fields(solo, current)
    show_fields(solo, current, fields)
    if not fields:
        click.echo("  No looser settings detected.")
    if legacy:
        click.echo("The project ID and root match a local record. This shows haltwire ran here "
                   "before. It does not show that you approved this policy.")
        click.echo("Keep retains your audit log, backups, policy history and decoys. "
                   "Solo sets old data aside and cannot restore old backups.")
    else:
        click.echo("Old runtime data will be preserved separately. The new setup cannot restore old backups.")
    click.echo("Saved approvals will not apply.")
    choice = click.prompt("Type keep, solo or cancel", default="cancel", show_default=True)
    if choice not in ("keep", "solo"):
        raise WorkspaceError("Setup cancelled. No trust granted.")
    if _read(layout.policy_file) != raw:
        raise WorkspaceError("Policy changed during review. Run haltwire init again.")
    return raw if choice == "keep" else None


def _unfinished(parent: Path) -> Path | None:
    """Locate the single original directory, never load a leftover stage."""
    if not _present(parent):
        return None
    _plain(parent, directory=True)
    found = None
    for stage in parent.iterdir():
        for path in (stage, stage / ".sandbox", stage / ".sandbox/state"):
            if not _present(path):
                break
            _plain(path, directory=True)
        else:
            previous = path / "previous"
            if _present(previous):
                _plain(previous, directory=True)
                if found is not None:
                    raise WorkspaceError("Multiple interrupted archives. Review them before setup.")
                found = previous
    return found


def prepare(layout: FolderLayout) -> str | None:
    """Keep registered legacy data only after interactive policy review."""
    storage(layout.root)
    pending = layout.root / PRESERVING
    old = _unfinished(pending)
    if old is not None:
        if _present(layout.base):
            raise WorkspaceError("Both current and interrupted setups exist. Review both before init.")
        source = FolderLayout(layout.root, base=old)
    elif not _present(layout.base) or trusted(layout):
        return None
    else:
        source = layout
    legacy_id = _check_replacement(source)
    had_policy = _present(source.policy_file)
    keep = _review(source, bool(legacy_id)) if had_policy else None
    if layout.remembered:
        layout.remembered.unlink(missing_ok=True)  # consent for what was here before
    policy_accepted.forget(layout)
    if legacy_id and keep is not None:
        if _check_replacement(source) != legacy_id:
            raise WorkspaceError("Registration changed during review. Run haltwire init again.")
        if old is not None:
            os.replace(old, layout.base)
        (layout.state_dir / "remembered.json").unlink(missing_ok=True)  # written before 0.2.0
        return "keep"
    if not any(source.base.iterdir()) and old is None:
        return None

    # Never promote an existing staging area. After a crash, re-review
    # the original and move it intact into another new, private state tree.
    pending.mkdir(mode=0o700, exist_ok=True)
    stage = pending / uuid.uuid4().hex
    stage.mkdir(mode=0o700)
    fresh = FolderLayout(layout.root, base=stage / ".sandbox")
    fresh.ensure_private_ignores()
    os.replace(source.base, fresh.state_dir / "previous")
    if keep is not None:
        with fresh.policy_file.open("x", encoding="utf-8") as f:
            f.write(keep)
    os.replace(fresh.base, layout.base)
    stage.rmdir()
    try:
        pending.rmdir()
    except OSError:
        pass  # interrupted staging trees may remain, never delete their contents
    click.echo(f"Preserved old data in {layout.state_dir / 'previous'}")
    if had_policy:
        return "keep" if keep is not None else "solo"
    return None


def record(layout: FolderLayout) -> None:
    wsid = keyhome.workspace_id(layout, create=False)
    folder = keyhome.workspace_key_dir(layout)
    _plain(folder, directory=True)
    dest = folder / "trust.json"
    if _present(dest):
        if not trusted(layout):
            raise WorkspaceError("Trust record belongs to another folder.")
        return
    tmp = folder / (uuid.uuid4().hex + ".tmp")
    from sandbox.connector.audit import FolderAudit

    session_id = json.loads(_read(layout.session_file))["session_id"]
    entry = {"id": wsid, "root": str(layout.root), "time": time.time()}
    previous = layout.state_dir / "previous"
    with tmp.open("x", encoding="utf-8") as f:
        json.dump(entry, f)
    FolderAudit(layout.audit_dir, session_id).append({
        "event": "workspace_trusted", **entry,
        "preserved": str(previous) if _present(previous) else None,
    })
    os.replace(tmp, dest)
