"""Verify local Git metadata without running Git or loading checkout configuration."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path

from sandbox.connector import keyhome
from sandbox.connector.layout import FolderLayout, PRESERVING
from sandbox.connector.workspace import (
    WorkspaceError, _automatic, _directory, _identity, _plain, _present,
    _read, _validate, exclusive, network_drive, storage, trusted,
)


@dataclass(frozen=True)
class Tree:
    main: Path
    identity: str
    slot: str


def _valid_registration(data: object) -> bool:
    """True when *data* is a registration record with the expected shape."""
    return (isinstance(data, dict)
            and isinstance(data.get("root"), str)
            and isinstance(data.get("base"), str)
            and isinstance(data.get("main"), str)
            and isinstance(data.get("tree"), str)
            and isinstance(data.get("slot"), str)
            and isinstance(data.get("joined"), bool))


def _read_registration(path: Path) -> dict:
    """Read and validate a worktree registration record.

    Raises WorkspaceError when the file exists but is not a valid record
    (truncated, wrong JSON type, missing fields).
    """
    try:
        data = json.loads(_read(path))
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        raise WorkspaceError(
            f"Damaged worktree registration at {path}. "
            "Run haltwire init in that worktree to repair it."
        ) from exc
    if not _valid_registration(data):
        raise WorkspaceError(
            f"Damaged worktree registration at {path}. "
            "Run haltwire init in that worktree to repair it."
        )
    return data


def _valid_group_main(data: object) -> bool:
    """True when *data* is a group main.json with the expected shape."""
    return (isinstance(data, dict)
            and isinstance(data.get("root"), str)
            and isinstance(data.get("id"), str))


def _read_group_main(path: Path) -> dict:
    """Read and validate a group main.json.

    Raises WorkspaceError when the file is not a valid group identity.
    """
    try:
        data = json.loads(_read(path))
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        raise WorkspaceError(
            f"Damaged group main.json at {path}. "
            "The worktree group identity cannot be read."
        ) from exc
    if not _valid_group_main(data):
        raise WorkspaceError(
            f"Damaged group main.json at {path}. "
            "The worktree group identity cannot be read."
        )
    return data


def _owned(path: Path) -> bool:
    if os.name != "nt":
        return path.lstat().st_uid == os.geteuid()

    # st_uid is always zero on Windows. Compare the security descriptor
    # owner to the current process token's user, never an environment name.
    import ctypes as c
    from ctypes import wintypes as w

    adv, kernel = c.windll.advapi32, c.windll.kernel32
    owner, descriptor, token = c.c_void_p(), c.c_void_p(), w.HANDLE()
    if adv.GetNamedSecurityInfoW(str(path), 1, 1, c.byref(owner), None, None, None, c.byref(descriptor)):
        return False
    try:
        if not adv.OpenProcessToken(w.HANDLE(-1), 8, c.byref(token)):
            return False
        try:
            size = w.DWORD()
            adv.GetTokenInformation(token, 1, None, 0, c.byref(size))
            buf = c.create_string_buffer(size.value)
            if not adv.GetTokenInformation(token, 1, buf, size, c.byref(size)):
                return False
            if adv.EqualSid(owner, c.c_void_p.from_buffer(buf)):
                return True
            # Git accepts the Administrators group (S-1-5-32-544) as owner
            # when the current user is a member.  Do the same.
            try:
                admin_sid = c.c_void_p()
                # SECURITY_NT_AUTHORITY {0,0,0,0,0,5}
                SID_NT = (c.c_byte * 6)(0, 0, 0, 0, 0, 5)
                DOMAIN_ALIAS_RID_ADMINS = 0x220  # 544
                if adv.AllocateAndInitializeSid(
                    c.byref(SID_NT), 2,
                    32, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                    c.byref(admin_sid),
                ):
                    try:
                        if adv.EqualSid(owner, admin_sid):
                            is_member = w.BOOL(False)
                            if adv.CheckTokenMembership(
                                None, admin_sid, c.byref(is_member)
                            ):
                                return bool(is_member)
                    finally:
                        adv.FreeSid(admin_sid)
            except (OSError, ValueError):
                pass
            return False
        finally:
            kernel.CloseHandle(token)
    finally:
        kernel.LocalFree(descriptor)


def _check(path: Path, directory: bool = False) -> None:
    _plain(path, directory=directory)
    if not _owned(path):
        hint = ""
        if os.name == "nt":
            hint = (
                ". If the repository was created from an administrator terminal, "
                "re-clone it as a regular user or take ownership with "
                "'takeown /F <path> /R /D Y' from an administrator prompt"
            )
        raise WorkspaceError(
            f"Git worktree metadata has a different owner at {path}{hint}"
        )


def _link(path: Path, prefix: str = "") -> Path:
    _check(path)
    if path.stat().st_size > 32768:
        raise WorkspaceError(f"Oversized Git worktree link at {path}")
    value = path.read_bytes().decode("utf-8", "surrogateescape").rstrip("\r\n")
    if not value.startswith(prefix):
        raise WorkspaceError(f"Invalid Git worktree link at {path}")
    value = value[len(prefix):]
    if not value or any(c in value for c in "\r\n\0") or value.replace("\\", "/").startswith("//"):
        raise WorkspaceError(f"Missing or network Git worktree link at {path}")
    target = Path(os.path.abspath(path.parent / value))
    if network_drive(target):
        raise WorkspaceError(f"Network Git worktree link at {path}")
    # Do not resolve a junction and then accept the resulting, different path.
    for part in reversed(target.parents):
        _plain(part, directory=True)
    if target.resolve(strict=True) != target:
        raise WorkspaceError(f"Redirected Git worktree link at {path}")
    return target


def inspect(root: Path) -> Tree | None:
    marker = root / ".git"
    try:
        if not _present(marker):
            return None
        if stat.S_ISDIR(marker.lstat().st_mode):
            _plain(marker, directory=True)
            return None
        admin = _link(marker, "gitdir: ")
        _check(admin, True)
        if admin.parent.name != "worktrees" or admin.parent.parent.name != ".git":
            # Submodules, bare-repo worktrees and --separate-git-dir have
            # their own object store or a non-standard admin layout.  When
            # the links that exist are consistent, treat the folder as a
            # separate project rather than refusing it.  A mismatch is a
            # forged or stale link and must raise.
            backlink = admin / "gitdir"
            if _present(backlink):
                _check(backlink)
                target = _link(backlink)
                if target != marker:
                    raise WorkspaceError(
                        f"Git worktree backlink mismatch at {root}: "
                        f"admin gitdir points to {target}, expected {marker}"
                    )
            common_file = admin / "commondir"
            if _present(common_file):
                common_target = _link(common_file)
                if not common_target.is_dir():
                    raise WorkspaceError(
                        f"Git worktree commondir at {root} resolves to "
                        f"{common_target} which is not a directory"
                    )
            return None
        common = admin.parent.parent
        main = common.parent
        if main == root or main.parent == main or main == Path.home().resolve():
            raise WorkspaceError("Invalid Git worktree main project.")
        for folder in (root, main, common, admin.parent, common / "objects", common / "refs"):
            _check(folder, True)
        for file in (common / "HEAD", admin / "HEAD"):
            _check(file)
        if _link(admin / "commondir") != common or _link(admin / "gitdir") != marker:
            raise WorkspaceError("Git worktree backlink or common directory does not match.")
        # Re-adding at the same path (even the same Git slot) is a new checkout.
        def identity(path):
            s = path.lstat()
            return (s.st_dev, s.st_ino, getattr(s, "st_birthtime_ns", 0),
                    s.st_ctime_ns if stat.S_ISREG(s.st_mode) else 0)

        slot_parts = [os.path.normcase(str(admin)), identity(admin), identity(admin / "commondir")]
        parts = [os.path.normcase(str(root)), identity(root), identity(marker),
                 identity(common), identity(admin / "gitdir"), *slot_parts]
        # Git updates the backlink on move but retains its administration
        # directory and commondir file. Remember that slot separately.
        slot = hashlib.sha256(json.dumps(slot_parts).encode()).hexdigest()
        return Tree(main, hashlib.sha256(json.dumps(parts).encode()).hexdigest(), slot)
    except (OSError, ValueError, RuntimeError) as exc:
        raise WorkspaceError(f"Invalid or stale Git worktree at {root}: {exc}") from exc


def write_json(path: Path, data: dict) -> None:
    tmp = path.with_name(uuid.uuid4().hex + ".tmp")
    with tmp.open("x", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def main_layout(main: Path) -> FolderLayout | None:
    home = storage(main)
    if _present(main / PRESERVING) and not _present(main / ".sandbox"):
        raise WorkspaceError("Main project setup was interrupted. Review it with haltwire init.")
    if _present(main / ".sandbox"):
        layout = FolderLayout(main)
        if not trusted(layout):
            raise WorkspaceError("Unreviewed main project. Run haltwire init there before sharing.")
        return _validate(layout)
    return _automatic(main, home, False)


def _registry() -> Path | None:
    home = keyhome.key_home_root()
    return home / "worktrees" if home else None


def _entry(layout: FolderLayout) -> dict | None:
    registry = _registry()
    if registry is None or not _present(registry):
        return None
    _plain(registry, directory=True)
    path = registry / (_identity(layout.root) + ".json")
    if not _present(path):
        return None
    entry = _read_registration(path)
    if entry["root"] != str(layout.root) or entry["base"] != str(layout.base):
        raise WorkspaceError("Stale worktree registration. Check the project folder.")
    return entry


def family(layout: FolderLayout) -> Path | None:
    """Look up joined members, including layouts retained before the first join."""
    home = keyhome.key_home_root()
    if not home or not _present(home / "families"):
        return None
    entry = _entry(layout)
    if entry and not entry["joined"]:
        return None
    main = Path(entry["main"]) if entry else layout.root
    group = home / "families" / _identity(main)
    # A group directory can exist before the first join finishes.
    # Keep reading the main's local flag until the copy is published.
    if not _present(group) or not _present(group / "main.json"):
        if entry:
            raise WorkspaceError("Shared worktree freeze storage is missing.")
        return None
    _plain(home / "families", directory=True)
    _plain(group, directory=True)
    return group


def roots(layout: FolderLayout, *, report_damaged: list | None = None,
          report_stale: list[dict] | None = None) -> list[str]:
    group = family(layout)
    if group is None:
        return [str(layout.root)]
    gm = _read_group_main(group / "main.json")
    main = Path(gm["root"])
    paths = [str(main)]
    damaged: list[str] = []
    for record in _registry().glob("*.json"):
        try:
            member = _read_registration(record)
        except (WorkspaceError, OSError, RuntimeError):
            damaged.append(record.name)
            continue  # damaged records for other projects cannot block ours
        if member.get("main") != str(main) or not member.get("joined"):
            continue
        try:
            root = Path(member["root"])
            tree = inspect(root)
            if tree and tree.main == main and tree.identity == member["tree"]:
                paths.append(str(root))
                continue
        except (WorkspaceError, OSError):
            pass  # Stale members are never part of the live freeze list.
        if report_stale is not None:
            report_stale.append(member)
    if report_damaged is not None:
        report_damaged.extend(damaged)
    return sorted(paths)


def _join(layout: FolderLayout, tree: Tree, main: FolderLayout | None, create: bool,
          reviewed: bool = False, check_fn=None) -> None:
    """Join a worktree to its main project's group.

    *reviewed*: when True, accept a damaged or re-pointed old record
    (init is the human review step).
    *check_fn*: if given, called inside the lock before the record is
    written.  Receives the old registration dict (or {} if absent/damaged).
    Raise WorkspaceError to abort; the old record is left as it was.
    """
    registry = _registry()
    path = registry / (_identity(layout.root) + ".json")
    layout.tree_id = tree.identity
    if not create and not reviewed and not _present(path):
        return
    if create or reviewed:
        _directory(registry)
    _plain(registry, directory=True)
    with exclusive(registry / "membership.lock"):
        old = {}
        if _present(path):
            try:
                old = _read_registration(path)
            except (WorkspaceError, OSError, RuntimeError, ValueError):
                if not reviewed:
                    raise
                # reviewed: accept a damaged record
        same = old.get("tree") == tree.identity
        if same and old.get("joined") and main is None:
            raise WorkspaceError("The registered worktree main project is missing. Refusing solo fallback.")
        if not create and not reviewed and not same:
            raise WorkspaceError("Stale Git worktree registration.")
        if check_fn is not None:
            check_fn(old)
        joined = main is not None and (create or reviewed or old.get("joined"))
        entry = dict(root=str(layout.root), base=str(layout.base), main=str(tree.main),
                     tree=tree.identity, slot=tree.slot, joined=bool(joined))
        if create and not same and layout.external:
            for record in registry.glob("*.json"):
                try:
                    prev = _read_registration(record)
                except (WorkspaceError, OSError, RuntimeError):
                    continue  # skip damaged records belonging to other projects
                if prev.get("slot") == tree.slot and prev.get("root") != entry["root"]:
                    raise WorkspaceError("Git worktree moved. Run haltwire init in its new folder to review it.")
        transferred = []
        if joined:
            if layout.external:
                layout.policy_owner = main
            groups = storage(layout.root) / "families"
            group = groups / _identity(tree.main)
            if create or reviewed:
                _directory(groups)
                _directory(group)
            _plain(group, directory=True)
            info = group / "main.json"
            binding = dict(root=str(main.root), id=keyhome.workspace_id(main, create=False))
            if _present(info):
                saved_binding = _read_group_main(info)
                if saved_binding != binding:
                    raise WorkspaceError("Main worktree identity has changed. Review the project.")
            elif not create and not reviewed:
                raise WorkspaceError("Missing main worktree identity.")
            if (create or reviewed) and entry != old:
                # Move a pre-existing stop into the group BEFORE publishing membership.
                for member in (main, layout):
                    local = member.state_dir / "quarantine.json"
                    shared = group / "quarantine.json"
                    if _present(local):
                        if not _present(shared):
                            write_json(shared, json.loads(_read(local)))
                        write_json(group / "freeze-generation", {"id": uuid.uuid4().hex})
                        transferred.append(member)
                if not _present(info):
                    write_json(info, binding)
        if (create or reviewed) and entry != old:
            write_json(path, entry)
            # Keep both copies until readers can discover the group from
            # either checkout, even if publication is interrupted.
            for member in transferred:
                (member.state_dir / "quarantine.json").unlink(missing_ok=True)
                (member.base / "tripwire_stop").unlink(missing_ok=True)


def open_tree(root: Path, tree: Tree, local: bool, create: bool) -> FolderLayout | None:
    if local:
        layout = FolderLayout(root)
        if not trusted(layout):
            if not create:
                return layout
            raise WorkspaceError("Unreviewed worktree. Run haltwire init in this worktree.")
        # An existing project's CLI must not opt its pending queue into
        # session binding before the first machine session.
        if not create and _entry(layout) is None:
            return layout
        _validate(layout)
    main = main_layout(tree.main)
    if not local:
        layout = _automatic(root, storage(root, create=create), create, tree.identity)
        if layout is None:
            return None
    _join(layout, tree, main, create)
    return layout


def recheck(layout: FolderLayout) -> None:
    tree = inspect(layout.root)
    if not tree or tree.identity != layout.tree_id:
        raise WorkspaceError("Git worktree moved, removed or replaced. Start a new session.")
    entry = _entry(layout)
    if not entry or entry["tree"] != tree.identity:
        raise WorkspaceError("Stale Git worktree registration.")
    if layout.policy_owner is not layout:
        current = main_layout(tree.main)
        if not current or current.base != layout.policy_owner.base or not entry["joined"]:
            raise WorkspaceError("Main worktree policy is no longer available.")
        group = family(layout)
        gm = _read_group_main(group / "main.json")
        if gm["id"] != keyhome.workspace_id(current, create=False):
            raise WorkspaceError("Main worktree identity changed.")


def freeze_lock(layout: FolderLayout):
    """Serialize group membership changes, freeze publication and confirmed clears."""
    from contextlib import nullcontext

    registry = _registry()
    if registry is None or not _present(registry):
        return nullcontext()
    _plain(registry, directory=True)
    return exclusive(registry / "membership.lock")


def freeze(layout: FolderLayout, incident: dict) -> None:
    """Write a freeze flag that survives lock contention, damaged registry and
    missing group folders.  Order: local flag first (never requires the lock),
    then group without the lock (immediate sibling visibility), then under the
    lock (so a concurrent join or unfreeze cannot drop it).  Raises only if no
    flag at all could be written."""
    incident["generation"] = uuid.uuid4().hex
    wrote_any = False

    # 1. Local flag first -- state_dir/quarantine.json.  This never touches
    #    the registry, the group directory or the lock.
    try:
        local_flag = layout.state_dir / "quarantine.json"
        local_flag.parent.mkdir(parents=True, exist_ok=True)
        write_json(local_flag, incident)
        wrote_any = True
    except OSError:
        pass

    # freeze-generation in state_dir for solo projects (scope reads it).
    try:
        write_json(layout.state_dir / "freeze-generation",
                   {"id": incident["generation"]})
    except OSError:
        pass

    # Legacy tripwire_stop for readers that only check base/.
    try:
        write_json(layout.base / "tripwire_stop", incident)
        wrote_any = True
    except OSError:
        pass

    # 2. Group flag without the lock (best-effort immediate publish).
    try:
        group = family(layout)
        if group:
            write_json(group / "quarantine.json", incident)
            write_json(group / "freeze-generation", {"id": incident["generation"]})
            wrote_any = True
    except (OSError, WorkspaceError, ValueError, RuntimeError):
        pass

    # 3. Under the lock so a concurrent join or unfreeze cannot drop it.
    try:
        with freeze_lock(layout):
            try:
                group = family(layout)
                if group:
                    write_json(group / "quarantine.json", incident)
                    write_json(group / "freeze-generation",
                               {"id": incident["generation"]})
                    wrote_any = True
            except (OSError, WorkspaceError, ValueError, RuntimeError):
                pass
    except OSError:
        pass  # lock contention -- local flag is enough

    if not wrote_any:
        raise OSError("Could not write any freeze flag")


def _flag_state(path: Path) -> str:
    """Check a single flag file using lstat, not exists()/is_file().

    Returns "present" if the file exists (regular or otherwise),
    "absent" if the file is definitely not there (FileNotFoundError),
    or "error" if the check itself failed (permissions, broken path, etc.).
    """
    try:
        path.lstat()
        return "present"
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "error"


# The aside name used by snapshot-based unfreeze.  freeze_state must
# recognise this so a process killed between rename and delete still
# reads as frozen.
_ASIDE_SUFFIX = ".clearing"


def freeze_state(layout: FolderLayout) -> str:
    """Return "frozen", "clear" or "unknown".

    Checks the local flag (state_dir/quarantine.json), the group flag
    (via family()), the legacy base/tripwire_stop, and the aside files
    left by an interrupted unfreeze.  Any flag present means "frozen".
    Any location that can't be checked with no flag found means "unknown".

    Arena layouts without quarantine_flag or state_dir keep working via
    the legacy base/tripwire_stop check.
    """
    any_error = False

    # 1. Local flag -- state_dir/quarantine.json (never touches group/registry).
    #    Check quarantine.json, then .clearing, then quarantine.json again
    #    so a concurrent unfreeze that puts a flag back between the first
    #    two checks cannot hide it from the reader.
    state_dir = getattr(layout, "state_dir", None)
    if state_dir is not None:
        for name in ("quarantine.json", "quarantine.json" + _ASIDE_SUFFIX,
                      "quarantine.json"):
            st = _flag_state(state_dir / name)
            if st == "present":
                return "frozen"
            if st == "error":
                any_error = True

    # 2. Group flag (may fail with damaged registry/group).
    try:
        group = family(layout)
        if group is not None:
            for name in ("quarantine.json", "quarantine.json" + _ASIDE_SUFFIX,
                          "quarantine.json"):
                st = _flag_state(group / name)
                if st == "present":
                    return "frozen"
                if st == "error":
                    any_error = True
    except (OSError, WorkspaceError, ValueError, RuntimeError):
        # Can't determine group -- if no flag was found, state is unknown.
        any_error = True

    # 3. Legacy base/tripwire_stop.
    try:
        base = layout.base
        for name in ("tripwire_stop", "tripwire_stop" + _ASIDE_SUFFIX):
            st = _flag_state(base / name)
            if st == "present":
                return "frozen"
            if st == "error":
                any_error = True
    except (OSError, AttributeError):
        any_error = True

    # 4. A project with a registration whose group can't be found is unknown.
    if not any_error:
        try:
            entry = _entry(layout)
            if entry and entry.get("joined"):
                grp = family(layout)
                if grp is None:
                    any_error = True
        except (OSError, WorkspaceError, ValueError, RuntimeError):
            any_error = True

    return "unknown" if any_error else "clear"


@dataclass
class FreezeSnapshot:
    """Immutable record of every freeze flag seen at snapshot time."""
    flags: list  # [(Path, bytes), ...]  — flag path and its content
    group: Path | None
    affected: list  # root paths (strings) of group members
    damaged_records: list  # registration file names that couldn't be read


class FreezeClearResult:
    """Result of freeze_clear."""
    CLEARED = "cleared"
    NEW_FREEZE = "new_freeze"
    MEMBERSHIP_CHANGED = "membership_changed"
    FAILED = "failed"
    LOCK_TIMEOUT = "lock_timeout"

    def __init__(self, outcome: str, failed_paths: list | None = None):
        self.outcome = outcome
        self.failed_paths = failed_paths or []


def freeze_snapshot(layout: FolderLayout) -> FreezeSnapshot:
    """Record every freeze flag (local, group, legacy, set-aside) for all members.

    Call before the person confirms.  The snapshot is then passed to
    freeze_clear which clears exactly these flags under the lock.
    """
    flags: list[tuple[Path, bytes]] = []
    group = None
    damaged_records: list[str] = []

    def snap(flag_path: Path) -> None:
        try:
            flag_path.lstat()
            flags.append((flag_path, flag_path.read_bytes()))
        except FileNotFoundError:
            pass

    affected = roots(layout, report_damaged=damaged_records)
    try:
        group = family(layout)
    except (OSError, WorkspaceError, ValueError, RuntimeError):
        pass

    _QNAME = "quarantine.json"
    _QNAME_ASIDE = "quarantine.json" + _ASIDE_SUFFIX
    _TSNAME = "tripwire_stop"
    _TSNAME_ASIDE = "tripwire_stop" + _ASIDE_SUFFIX

    if group:
        snap(group / _QNAME)
        snap(group / _QNAME_ASIDE)

    # Snap local flags for every member root.
    registry_dir = _registry()
    for root_path in affected:
        rp = Path(root_path)
        for name in (_QNAME, _QNAME_ASIDE):
            snap(rp / ".sandbox" / "state" / name)
        snap(rp / ".sandbox" / _TSNAME)
        snap(rp / ".sandbox" / _TSNAME_ASIDE)
        # Also check the base from the registration (may differ from .sandbox).
        if registry_dir is not None:
            reg_file = registry_dir / (_identity(rp) + ".json")
            try:
                reg_file.lstat()
                entry = _read_registration(reg_file)
                base = Path(entry["base"])
                for name in (_QNAME, _QNAME_ASIDE):
                    snap(base / "state" / name)
                snap(base / _TSNAME)
                snap(base / _TSNAME_ASIDE)
            except FileNotFoundError:
                pass
            except Exception:  # noqa: BLE001
                damaged_records.append(reg_file.name)

    # Also snap the layout's own state_dir and base flags.
    for name in (_QNAME, _QNAME_ASIDE):
        snap(layout.state_dir / name)
    snap(layout.base / _TSNAME)
    snap(layout.base / _TSNAME_ASIDE)

    # Deduplicate by path (keep first seen bytes).
    seen: dict[Path, bytes] = {}
    unique: list[tuple[Path, bytes]] = []
    for p, b in flags:
        if p not in seen:
            seen[p] = b
            unique.append((p, b))

    return FreezeSnapshot(flags=unique, group=group, affected=affected,
                          damaged_records=damaged_records)


def freeze_clear(layout: FolderLayout, snapshot: FreezeSnapshot,
                  audit_fn=None) -> FreezeClearResult:
    """Clear exactly the flags in *snapshot* under the membership lock.

    *audit_fn*, if given, is called under the lock after the membership and
    new-flag checks pass but before any flag is removed.  The caller uses
    this to write the signed audit record at the right moment.

    Returns FreezeClearResult.  Never deletes freeze-generation.
    Clears the group flag last.  Verifies freeze_state is "clear" at the end.
    """
    new_freeze_found = False
    failed_paths: list[str] = []

    def _clear_flag(flag_path: Path, expected_bytes: bytes) -> bool:
        nonlocal new_freeze_found
        aside = flag_path.with_name(flag_path.name + _ASIDE_SUFFIX)
        if flag_path.name.endswith(_ASIDE_SUFFIX):
            try:
                actual = flag_path.read_bytes()
                if actual == expected_bytes:
                    flag_path.unlink()
                    return True
                new_freeze_found = True
                return False
            except FileNotFoundError:
                return True
            except OSError:
                failed_paths.append(str(flag_path))
                return False
        try:
            os.replace(flag_path, aside)
        except FileNotFoundError:
            return True
        except OSError:
            failed_paths.append(str(flag_path))
            return False
        try:
            actual = aside.read_bytes()
        except OSError:
            try:
                os.replace(aside, flag_path)
            except OSError:
                pass
            failed_paths.append(str(flag_path))
            return False
        if actual == expected_bytes:
            try:
                aside.unlink()
            except OSError:
                try:
                    os.replace(aside, flag_path)
                except OSError:
                    pass
                failed_paths.append(str(flag_path))
                return False
            return True
        new_freeze_found = True
        try:
            os.replace(aside, flag_path)
        except OSError:
            pass
        return False

    try:
        ctx = freeze_lock(layout)
    except OSError:
        return FreezeClearResult(FreezeClearResult.LOCK_TIMEOUT)

    # Enter the lock; an OSError here is a lock timeout, not a flag failure.
    _lock_entered = False
    try:
        with ctx:
            _lock_entered = True
            try:
                current_affected = roots(layout, report_damaged=[])
            except (OSError, RuntimeError, ValueError):
                current_affected = [str(layout.root)]
            if sorted(current_affected) != sorted(snapshot.affected):
                return FreezeClearResult(FreezeClearResult.MEMBERSHIP_CHANGED)

            snapped_paths = {p for p, _ in snapshot.flags}
            registry_dir = _registry()
            for root_path in current_affected:
                rp = Path(root_path)
                for chk in _flag_paths(rp / ".sandbox"):
                    if chk not in snapped_paths:
                        try:
                            chk.lstat()
                            new_freeze_found = True
                        except FileNotFoundError:
                            pass
                if registry_dir is not None:
                    rfile = registry_dir / (_identity(rp) + ".json")
                    try:
                        rfile.lstat()
                        rentry = _read_registration(rfile)
                        rbase = Path(rentry["base"])
                        for chk2 in _flag_paths(rbase):
                            if chk2 not in snapped_paths:
                                try:
                                    chk2.lstat()
                                    new_freeze_found = True
                                except FileNotFoundError:
                                    pass
                    except (FileNotFoundError, OSError, WorkspaceError):
                        pass

            if new_freeze_found:
                return FreezeClearResult(FreezeClearResult.NEW_FREEZE)

            # Audit record goes here: after checks pass, before removal.
            # An audit failure means nothing is removed and the message names
            # the audit log so the person can fix it.
            if audit_fn is not None:
                try:
                    audit_fn()
                except OSError as _audit_exc:
                    return FreezeClearResult(
                        FreezeClearResult.FAILED,
                        [f"audit log: {_audit_exc}"],
                    )

            group_entries: list[tuple[Path, bytes]] = []
            for flag_path, expected_bytes in snapshot.flags:
                if snapshot.group and flag_path.parent == snapshot.group:
                    group_entries.append((flag_path, expected_bytes))
                    continue
                _clear_flag(flag_path, expected_bytes)

            if new_freeze_found:
                return FreezeClearResult(FreezeClearResult.NEW_FREEZE)

            for flag_path, expected_bytes in group_entries:
                _clear_flag(flag_path, expected_bytes)

            taint_file = layout.state_dir / "canary_taint.json"
            taint_file.unlink(missing_ok=True)

            if new_freeze_found:
                return FreezeClearResult(FreezeClearResult.NEW_FREEZE)

            # Check failed_paths before freeze_state: if flags could not be
            # deleted, freeze_state will return non-clear because the aside
            # files are still present.  That is a clear failure, not a new
            # freeze.
            if failed_paths:
                return FreezeClearResult(FreezeClearResult.FAILED, failed_paths)

            final = freeze_state(layout)
            if final != "clear":
                return FreezeClearResult(FreezeClearResult.NEW_FREEZE)

            return FreezeClearResult(FreezeClearResult.CLEARED)
    except OSError as _ctx_exc:
        if not _lock_entered:
            return FreezeClearResult(FreezeClearResult.LOCK_TIMEOUT)
        return FreezeClearResult(FreezeClearResult.FAILED,
                                [str(_ctx_exc)] if str(_ctx_exc) else [])


def _flag_paths(base: Path) -> list[Path]:
    """Return the four freeze flag paths under a .sandbox base folder.

    state/quarantine.json, state/quarantine.json.clearing in the state
    subfolder, and tripwire_stop, tripwire_stop.clearing in the base
    folder itself.  Used by freeze_clear and _any_flag_in.
    """
    state = base / "state"
    return [
        state / "quarantine.json",
        state / ("quarantine.json" + _ASIDE_SUFFIX),
        base / "tripwire_stop",
        base / ("tripwire_stop" + _ASIDE_SUFFIX),
    ]


def _group_flag_paths(group: Path) -> list[Path]:
    """Return the freeze flag paths at the top of a group folder.

    Groups keep their flags at the top level, not in a state/ subfolder.
    """
    return [
        group / "quarantine.json",
        group / ("quarantine.json" + _ASIDE_SUFFIX),
    ]


def _any_flag_in(folder: Path) -> bool:
    """True when any freeze flag or set-aside exists in *folder*.

    Checks quarantine.json, quarantine.json.clearing, tripwire_stop
    and tripwire_stop.clearing directly inside *folder*.  Used for
    group directories where flags sit at the top level.
    """
    for name in ("quarantine.json", "quarantine.json" + _ASIDE_SUFFIX,
                  "tripwire_stop", "tripwire_stop" + _ASIDE_SUFFIX):
        st = _flag_state(folder / name)
        if st == "present":
            return True
        if st == "error":
            return True  # unreadable counts as frozen
    return False


def carry_freeze(target_state_dir: Path, sources: list[Path]) -> list[tuple[Path, bytes]]:
    """Carry every freeze flag from *sources* into *target_state_dir*.

    Called by init before trust.record so that a freeze in automatic storage
    or in an old registration is never lost.  Only FileNotFoundError is
    ignored; a flag that exists but cannot be read or parsed (including an
    empty file) is still a freeze and produces a new flag saying so.  Any
    other write failure raises so init can stop before trust.record.

    Returns a list of (source_path, bytes_read) for every flag that was
    handled, so the caller can remove them after trust.record succeeds
    (only when the bytes still match).
    """
    _QNAME = "quarantine.json"
    _QNAME_ASIDE = "quarantine.json" + _ASIDE_SUFFIX
    _TSNAME = "tripwire_stop"
    _TSNAME_ASIDE = "tripwire_stop" + _ASIDE_SUFFIX
    _FGNAME = "freeze-generation"

    handled: list[tuple[Path, bytes]] = []
    target_state_dir.mkdir(parents=True, exist_ok=True)
    for src_base in sources:
        for search_dir in (src_base / "state", src_base):
            for name in (_QNAME, _QNAME_ASIDE, _FGNAME):
                src = search_dir / name
                try:
                    src.lstat()
                except FileNotFoundError:
                    continue
                except OSError:
                    # Flag exists but stat failed: treat as frozen.
                    dest = target_state_dir / _QNAME
                    if not _present(dest):
                        write_json(dest, {"reason": "unreadable flag at " + str(src)})
                    continue
                try:
                    data = src.read_bytes()
                except OSError:
                    data = b""
                dest = target_state_dir / name
                if _present(dest):
                    # Target already exists; record the source for cleanup.
                    handled.append((src, data))
                    continue
                try:
                    parsed = json.loads(data.decode("utf-8"))
                    write_json(dest, parsed)
                    handled.append((src, data))
                except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
                    # Flag exists but content is damaged or empty: still frozen.
                    write_json(dest, {"reason": "unreadable flag at " + str(src)})
                    handled.append((src, data))
                # OSError from read_bytes or write_json propagates to caller.
        for name in (_TSNAME, _TSNAME_ASIDE):
            src = src_base / name
            try:
                src.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                dest = target_state_dir / _QNAME
                if not _present(dest):
                    write_json(dest, {"reason": "unreadable flag at " + str(src)})
                continue
            try:
                data = src.read_bytes()
            except OSError:
                data = b""
            dest = target_state_dir / _QNAME
            if not _present(dest):
                try:
                    d = json.loads(data.decode("utf-8"))
                except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
                    d = {"reason": "tripwire_stop (unreadable)"}
                write_json(dest, d)
            handled.append((src, data))
    return handled


def remove_carried_flags(handled: list[tuple[Path, bytes]]) -> list[str]:
    """Remove source flags after trust.record, only if bytes still match.

    Uses rename-aside-compare-delete.  A ".removing" aside left by a
    crash is not read by any freeze check, so the new copy in .sandbox
    is the only one that matters; the orphaned aside is harmless.
    Returns a list of messages for flags that could not be removed.
    """
    warnings: list[str] = []
    for src, expected_bytes in handled:
        try:
            if not src.is_file():
                continue
            current = src.read_bytes()
            if current != expected_bytes:
                continue
            aside = src.with_name(src.name + ".removing")
            os.replace(src, aside)
            if aside.read_bytes() == expected_bytes:
                aside.unlink()
            else:
                os.replace(aside, src)
        except OSError as exc:
            warnings.append(f"could not remove carried flag {src}: {exc}")
    return warnings


def check_repoint_before_init(root: Path) -> None:
    """Refuse a re-pointed worktree before init changes anything.

    Only acts when a joined registration exists and Git now points to a
    different main project.  If the old group is frozen (including .clearing),
    unknown, or missing, raises WorkspaceError.
    """
    root = root.resolve()
    registry = _registry()
    if registry is None or not _present(registry):
        return
    reg_file = registry / (_identity(root) + ".json")
    if not _present(reg_file):
        return
    try:
        old_data = _read_registration(reg_file)
    except (WorkspaceError, OSError, RuntimeError, ValueError):
        return  # damaged record handled by register_after_review
    if not old_data.get("joined"):
        return
    try:
        tree = inspect(root)
    except (WorkspaceError, OSError, ValueError, RuntimeError):
        return  # Git metadata unreadable; not a re-point, handled later
    if not tree:
        return
    old_main = str(Path(old_data["main"]).resolve())
    new_main = str(tree.main.resolve())
    if old_main == new_main:
        return  # not re-pointed

    # Re-pointed: check old group.
    home = keyhome.key_home_root()
    if not home:
        raise WorkspaceError(
            "Key home unavailable; cannot verify old group before re-pointing."
        )
    old_group = home / "families" / _identity(Path(old_data["main"]).resolve())
    if _present(old_group):
        if _any_flag_in(old_group):
            raise WorkspaceError(
                f"Old group is frozen. Run haltwire unfreeze in {old_data['main']} first."
            )
    else:
        raise WorkspaceError(
            f"Old group is missing. Run haltwire unfreeze in {old_data['main']} first."
        )

    # Worktree's own local flags are carried by carry_freeze into the new
    # .sandbox, preserving the freeze.  Only the old group state blocks a
    # re-point; a local-only flag does not, because the user can unfreeze
    # normally after init.


def register_after_review(root: Path) -> str | None:
    """Register a worktree after a human review (init).

    Delegates to _join with reviewed=True, which creates the group,
    moves flags into it and replaces the record last.  Any failure
    leaves the old record as it was, and init exits non-zero with
    the reason.  Directly after init, status shows the true state.

    When the record is readable, joined, not re-pointed, and its base
    already matches the folder's .sandbox, nothing is done.  When
    the base differs (e.g. still points to automatic storage), _join
    updates the record.  When Git metadata can't be read, the record
    stays as it is and a short note is returned (init does not fail).

    Returns a message string on success, None when nothing was needed,
    or raises WorkspaceError.
    """
    root = root.resolve()
    registry = _registry()
    if registry is None:
        return None

    if not _present(registry):
        _directory(registry)

    reg_file = registry / (_identity(root) + ".json")
    if not _present(reg_file):
        return None  # no existing registration to repair

    # Try reading the existing registration to decide the message.
    old_data = None
    try:
        old_data = _read_registration(reg_file)
    except (WorkspaceError, OSError, RuntimeError, ValueError):
        pass

    # Read Git metadata; if it fails, the record stays as is.
    try:
        tree = inspect(root)
    except (WorkspaceError, OSError, ValueError, RuntimeError):
        tree = None
    if not tree:
        if old_data is None:
            # Damaged record but no Git metadata: can't repair.
            return "damaged record, Git metadata unavailable"
        return "Git metadata unavailable, registration unchanged"

    # Readable, joined, same main, and base matches the folder's storage:
    # nothing to do.  When the base still points to automatic storage,
    # _join must update the record so workspace.existing opens the right path.
    if old_data is not None and old_data.get("joined"):
        old_main = str(Path(old_data["main"]).resolve())
        new_main = str(tree.main.resolve())
        current_base = str((root / ".sandbox").resolve()
                           if (root / ".sandbox").is_dir()
                           else root / ".sandbox")
        if old_main == new_main and old_data.get("base") == current_base:
            return None

    # For re-pointed worktrees, build a check that runs inside the lock.
    def _repoint_check(old_reg):
        if not old_reg or not old_reg.get("joined"):
            return
        old_main_s = str(Path(old_reg["main"]).resolve())
        new_main_s = str(tree.main.resolve())
        if old_main_s == new_main_s:
            return
        home = keyhome.key_home_root()
        if home:
            _old_grp = home / "families" / _identity(Path(old_reg["main"]).resolve())
            if _present(_old_grp) and _any_flag_in(_old_grp):
                raise WorkspaceError("old group is frozen.")
            if not _present(_old_grp):
                raise WorkspaceError(
                    f"Old group is missing. Run haltwire unfreeze in "
                    f"{old_reg['main']} first."
                )

    layout = FolderLayout(root)
    # For a damaged or re-pointed record, let main_layout errors through
    # so init exits non-zero with the reason.  For a healthy record
    # that just needs a base update, swallow the error so init exits 0
    # even when the main is moved away or unreviewed.
    _is_damaged = old_data is None
    _is_repointed = (old_data is not None and old_data.get("joined")
                     and str(Path(old_data["main"]).resolve()) != str(tree.main.resolve()))
    _main_error = None
    try:
        main = main_layout(tree.main)
    except (WorkspaceError, OSError, ValueError, RuntimeError) as _me:
        _main_error = str(_me)
        if _is_damaged or _is_repointed:
            raise
        main = None

    # 0a: healthy joined record, same tree, but main unavailable.
    # Leave the record as-is so the freeze is preserved.
    if (main is None and old_data is not None and old_data.get("joined")
            and old_data.get("tree") == tree.identity):
        return _main_error or "main project unavailable"

    _join(layout, tree, main, create=False, reviewed=True,
          check_fn=_repoint_check)

    if old_data is None:
        return "repaired (record replaced under the lock)"
    if old_data.get("joined"):
        old_main = str(Path(old_data["main"]).resolve())
        new_main = str(tree.main.resolve())
        if old_main != new_main:
            return "re-registered under the new main project"
    return None


def update_group_main_after_init(root: Path) -> str | None:
    """After trust.record, update the group main.json if this project is the
    main project of an existing group.

    The group's freeze flag, freeze-generation and members are preserved.
    Only the main.json binding is updated to match the new workspace id.
    Returns a message, or None if no update was needed.
    Raises WorkspaceError if the update fails.
    """
    root = root.resolve()
    home = keyhome.key_home_root()
    if not home:
        return None
    group_dir = home / "families" / _identity(root)
    if not _present(group_dir):
        return None
    info = group_dir / "main.json"
    if not _present(info):
        return None
    layout = FolderLayout(root)
    if not trusted(layout):
        return None
    new_binding = dict(root=str(root), id=keyhome.workspace_id(layout, create=False))
    try:
        saved = _read_group_main(info)
    except (WorkspaceError, OSError):
        saved = {}
    if saved == new_binding:
        return None
    registry = _registry()
    if registry is None:
        return None
    if not _present(registry):
        _directory(registry)
    with exclusive(registry / "membership.lock"):
        # Re-read under the lock
        try:
            saved2 = _read_group_main(info)
        except (WorkspaceError, OSError):
            saved2 = {}
        if saved2 == new_binding:
            return None
        write_json(info, new_binding)
    return "group main.json updated"


def _archived_store(entry: dict, group: Path) -> FolderLayout:
    """Only the original automatic store survives loss of the verified checkout."""
    root = Path(entry["root"])
    home = storage(root)
    tree_id = entry["tree"]
    if (not re.fullmatch("[0-9a-f]{64}", tree_id)
            or Path(entry["base"]) != home / "automatic" / tree_id / ".sandbox"):
        raise WorkspaceError("Cannot verify the original external store.")
    # A live checkout verifies this binding when it joins the group.
    main = main_layout(Path(entry["main"]))
    binding = _read_group_main(group / "main.json")
    if not main or binding != dict(root=str(main.root), id=keyhome.workspace_id(main, create=False)):
        raise WorkspaceError("Main worktree identity changed.")
    member = _automatic(root, home, False, tree_id)
    if (not member or not member.external or member.root != root
            or _entry(member) != entry or family(member) != group):
        raise WorkspaceError("Backup store missing or registration changed.")
    return member


def restore_stores(layout: FolderLayout, warn):
    """Yield live stores first, then any verified archives of stale members."""
    from sandbox.connector.workspace import existing

    group = family(layout)
    if group is None:
        yield layout, False
        return
    _plain(_registry(), directory=True)
    stale = []
    for name in roots(layout, report_stale=stale):
        try:
            member = existing(name)
            if (not member or member.root != Path(name) or member.git_problem
                    or family(member) != group):
                raise WorkspaceError("Member is missing or has changed.")
            if not member.external and not trusted(member):
                raise WorkspaceError("Unreviewed member. Run haltwire init there.")
            _plain(member.base, directory=True)
            _plain(member.originals_dir, directory=True)
        except (OSError, ValueError, RuntimeError) as exc:
            raise WorkspaceError(f"Cannot read backup store for {name}: {exc}") from exc
        yield member, False
    for entry in stale:
        try:
            member = _archived_store(entry, group)
        except (OSError, ValueError, RuntimeError) as exc:
            warn(f"{entry['root']}: {exc} A newer backup may be missing.")
            continue
        yield member, True


def restore_target(layout: FolderLayout | None, start: Path, name: str):
    """Resolve the checkout separately from the session that stored the backup."""
    from sandbox.connector.workspace import _roots

    anchor = layout.root if layout else _roots(start)[0]
    tree = inspect(anchor)
    if layout is None and tree:
        layout = main_layout(tree.main)
    if not layout:
        raise WorkspaceError("No .sandbox/ found.")
    if layout.git_problem:
        raise WorkspaceError(layout.git_problem)

    # Keep the lexical path so a link cannot disappear through resolve().
    target = anchor / name
    if ".." in target.parts:
        raise WorkspaceError("Restore path cannot contain '..'.")
    owner, _ = _roots(target.parent)
    if owner != anchor and _present(owner / ".git"):
        other = inspect(owner)
        if not other or other.main != anchor or tree:
            raise WorkspaceError("Restore target belongs to a different project or worktree.")
        anchor, tree = owner, other
    if not target.is_relative_to(anchor) or target == anchor:
        raise WorkspaceError(f"Path {name} is outside the root.")
    tree_id = tree.identity if tree else ""
    check_restore(layout, target, root=anchor, tree_id=tree_id)
    return layout, anchor, tree_id, target


def check_restore(layout: FolderLayout, target: Path, *, root: Path | None = None,
                  tree_id: str = "") -> None:
    """Recheck the store owner, checkout and every component immediately before writing."""
    from sandbox.connector.workspace import _roots, validate_external

    if layout.external:
        validate_external(layout)
    elif layout.tree_id:
        recheck(layout)
    root = root or layout.root
    current = inspect(root)
    expected = tree_id or (layout.tree_id if root == layout.root else "")
    if (current.identity if current else "") != expected:
        raise WorkspaceError(f"Worktree identity changed at {root}. Refusing to restore.")
    parent = root
    _plain(parent, directory=True)
    for part in target.relative_to(root).parts[:-1]:
        parent /= part
        if _present(parent):
            _plain(parent, directory=True)
    if _present(target):
        _plain(target)
    owner, _ = _roots(target.parent)
    if owner != root and (_present(owner / ".git") or _present(owner / ".sandbox")):
        raise WorkspaceError("Restore target belongs to a different project or worktree.")
