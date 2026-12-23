"""Layout resolution for a future machine hook. Never infer the launch root from tool cwd."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from sandbox.connector import keyhome, presets
from sandbox.connector.layout import PRESERVING, PRIVATE_DIRS, FolderLayout
from sandbox.connector.policy import FolderPolicy, save_policy


class WorkspaceError(RuntimeError):
    """Refuse the call. A failed lookup is never permission to proceed."""


def _present(path: Path) -> bool:
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _plain(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid or path.is_junction() or (not directory and info.st_nlink != 1):
        raise WorkspaceError(f"Unsafe haltwire data at {path}")


def _read(path: Path) -> str:
    _plain(path)
    return path.read_text(encoding="utf-8").strip()


def _directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    _plain(path, directory=True)
    return path


def storage(root: Path, *, create: bool = False) -> Path:
    home = keyhome.key_home_root()
    if home is None:
        raise WorkspaceError("Cannot resolve the key home. Check SANDBOX_KEY_HOME.")
    if keyhome._inside(home, root) or keyhome._inside(root, home):
        raise WorkspaceError("The key home overlaps this folder. Start the agent in a project folder.")
    if create and not _present(home):
        _directory(home)
        keyhome._secure_new_root(home)
    if _present(home):
        _plain(home, directory=True)
    return home


@contextmanager
def exclusive(path: Path):
    """An OS lock, also released if a writer dies. Never unlink a held lock."""
    if _present(path):
        _plain(path)
    with path.open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _darwin_local(path: str | Path) -> bool:
    """Darwin sys/mount.h, 64-bit inode ABI on both Apple Silicon and Intel."""
    import ctypes as c
    import platform

    class StatFS(c.Structure):
        _fields_ = [
            ("f_bsize", c.c_uint32), ("f_iosize", c.c_int32),
            ("f_blocks", c.c_uint64), ("f_bfree", c.c_uint64), ("f_bavail", c.c_uint64),
            ("f_files", c.c_uint64), ("f_ffree", c.c_uint64), ("f_fsid", c.c_int32 * 2),
            ("f_owner", c.c_uint32), ("f_type", c.c_uint32), ("f_flags", c.c_uint32),
            ("f_fssubtype", c.c_uint32), ("f_fstypename", c.c_char * 16),
            ("f_mntonname", c.c_char * 1024), ("f_mntfromname", c.c_char * 1024),
            ("f_flags_ext", c.c_uint32), ("f_reserved", c.c_uint32 * 7),
        ]

    try:
        symbol = {"arm64": "statfs", "x86_64": "statfs$INODE64"}[platform.machine()]
        statfs = getattr(c.CDLL(None), symbol)
        statfs.argtypes = [c.c_char_p, c.POINTER(StatFS)]
        statfs.restype = c.c_int
        info = StatFS()
        return statfs(os.fsencode(path), c.byref(info)) == 0 and bool(info.f_flags & 0x1000)  # MNT_LOCAL
    except (AttributeError, KeyError, OSError, ValueError):
        return False


def network_drive(path: str | Path) -> bool:
    name = str(path).replace("\\", "/")
    if name.startswith("//") or re.match(r"^/mnt/[a-z](?:/|$)", name, re.I):
        return True
    if sys.platform == "win32":
        import ctypes
        anchor = Path(path).absolute().anchor
        # Unknown drives cannot safely be treated as local.
        return ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(anchor)) in (0, 1, 4)
    if sys.platform == "darwin":
        return not _darwin_local(path)
    if sys.platform.startswith("linux"):
        longest = -1
        fs = ""
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as f:
            for line in f:
                left, _, right = line.partition(" - ")
                mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), left.split()[4])
                if len(mount) > longest and PurePosixPath(name).is_relative_to(mount):
                    longest, fs = len(mount), right.split()[0]
        # WSL reports Linux storage as ordinary local mounts. A FUSE
        # subtype may also be local, so check the actual filesystem.
        return not fs or fs.removeprefix("fuse.").startswith((
            "nfs", "cifs", "smb", "9p", "drvfs", "ceph", "afs", "davfs",
            "sshfs", "glusterfs", "rclone", "s3fs", "gcsfuse", "curlftpfs",
        ))
    return True


def _identity(root: Path) -> str:
    return hashlib.sha256(os.fsencode(os.path.normcase(str(root)))).hexdigest()


def _roots(start: Path):
    """Walk metadata only. A worktree's gitfile is a boundary, never an instruction."""
    home = Path.home().resolve()
    git = None
    for folder in (start, *start.parents):
        if folder != start and (folder == home or folder.parent == folder):
            break
        if _present(folder / ".sandbox"):
            return folder, True
        if _present(folder / PRESERVING):
            raise WorkspaceError("Interrupted setup. Run haltwire init to finish review.")
        if git is None and not home.is_relative_to(folder) and folder.parent != folder:
            if _present(folder / ".git"):
                git = folder
    return git or start, False


def trusted_at(layout: FolderLayout) -> float | None:
    """No lazy ID generation, enrollment or trust on read."""
    home = storage(layout.root)
    _plain(layout.base, directory=True)
    if not _present(layout.base / "workspace_id"):
        return None
    wsid = _read(layout.base / "workspace_id")
    if not keyhome._ID_RE.fullmatch(wsid):
        return None
    record = home / wsid / "trust.json"
    if not _present(record):
        return None
    _plain(record.parent, directory=True)
    entry = json.loads(_read(record))
    if (isinstance(entry, dict) and entry.get("id") == wsid
            and entry.get("root") == str(layout.root)
            and isinstance(entry.get("time"), (int, float))):
        return entry["time"]
    return None


def trusted(layout: FolderLayout) -> bool:
    return bool(trusted_at(layout))


def legacy_candidates() -> list[Path]:
    """Evidence of previous use only. The caller must obtain human confirmation."""
    home = keyhome.key_home_root()
    if not home or not home.is_dir():
        return []
    result = []
    for folder in home.iterdir():
        if not keyhome._ID_RE.fullmatch(folder.name):
            continue
        try:
            _plain(folder, directory=True)
            root = Path(_read(folder / "workspace_root"))
            if not root.is_absolute() or root != root.resolve(strict=True):
                continue
            layout = FolderLayout(root)
            if _read(layout.base / "workspace_id") == folder.name and not trusted(layout):
                result.append(root)
        except (OSError, ValueError, RuntimeError):
            continue
    return sorted(result)


def _validate(layout: FolderLayout) -> FolderLayout:
    _plain(layout.base, directory=True)
    session = json.loads(_read(layout.session_file))
    if not isinstance(session, dict) or session.get("root") != str(layout.root):
        raise WorkspaceError("Haltwire data belongs to a different project. Check the recorded root.")
    wsid = _read(layout.base / "workspace_id")
    if not keyhome._ID_RE.fullmatch(wsid) or not session.get("session_id"):
        raise WorkspaceError("Invalid haltwire workspace or session ID.")
    if layout.external:
        if session.get("workspace_id") != wsid:
            raise WorkspaceError("Automatic workspace ID does not match the saved session.")
        for name in PRIVATE_DIRS:
            _plain(layout.base / name, directory=True)
        for queue in (layout.pending_dir, layout.claimed_dir, layout.done_dir, layout.out_dir):
            _plain(queue, directory=True)
    FolderPolicy.model_validate_json(_read(layout.policy_file))
    return layout


def validate_external(layout: FolderLayout) -> None:
    """Recheck a retained layout before allowing access to its mutable state."""
    projects = storage(layout.root) / "automatic"
    target = projects / _identity(layout.root)
    if layout.base != target / ".sandbox":
        raise WorkspaceError("Invalid storage for this project.")
    _plain(projects, directory=True)
    _plain(target, directory=True)
    _validate(layout)


def _publish(stage: Path, destination: Path) -> None:
    os.replace(stage, destination)


def _automatic(root: Path, home: Path, create: bool) -> FolderLayout | None:
    projects = home / "automatic"
    target = projects / _identity(root)
    layout = FolderLayout(root, base=target / ".sandbox")
    if _present(projects):
        _plain(projects, directory=True)
    if not _present(target):
        if not create:
            return None
        _directory(projects)
        with exclusive(projects / "setup.lock"):
            if not _present(target):
                # A crash before publish leaves no discoverable workspace. Never
                # "repair" a corrupt published policy by replacing it with solo.
                with tempfile.TemporaryDirectory(dir=projects, prefix=".building-") as tmp:
                    stage = Path(tmp) / "project"
                    fresh = FolderLayout(root, base=stage / ".sandbox")
                    fresh.ensure_dirs()
                    save_policy(presets.build("solo"), fresh.policy_file)
                    wsid = uuid.uuid4().hex
                    (fresh.base / "workspace_id").write_text(wsid, encoding="ascii")
                    from sandbox.connector.install import _resolve_bash, _resolve_pwsh
                    fresh.session_file.write_text(json.dumps({
                        "shells": {"bash": _resolve_bash(root, probe_git=False),
                                   "pwsh": _resolve_pwsh(root)},
                        "schema": 1, "root": str(root), "workspace_id": wsid,
                        "session_id": "auto-" + uuid.uuid4().hex, "started_at": time.time(),
                    }), encoding="utf-8")
                    _validate(fresh)
                    _publish(stage, target)
    _plain(target, directory=True)
    return _validate(layout)


def resolve_session(start: str | Path) -> FolderLayout:
    """Resolve each call against the immutable session start, never the current cwd."""
    try:
        try:
            launch = Path(start).resolve(strict=True)
        except OSError:
            if network_drive(start):
                raise WorkspaceError("Cannot access network or WSL folder. Run haltwire init there.")
            raise
        if not launch.is_dir():
            raise WorkspaceError("The agent must start in a project folder.")
        root, local = _roots(launch)
        if local:
            layout = FolderLayout(root)
            if not trusted(layout):
                raise WorkspaceError("Unrecognised .sandbox. Review the project and run haltwire init.")
            return _validate(layout)
        if launch == Path.home().resolve() or launch.parent == launch:
            raise WorkspaceError("Start the agent in a project folder, outside home or drive roots.")
        # Compare absolute paths with mount points, retaining a mapped drive
        # spelling as well as the resolved target of any links.
        original = Path(start).absolute()
        if network_drive(original) or (original != launch and network_drive(launch)):
            raise WorkspaceError("Network or WSL folder. Run haltwire init there before starting.")
        layout = _automatic(root, storage(root, create=True), True)
        if layout is None:
            raise WorkspaceError("Automatic haltwire data is unavailable.")
        return layout
    except (OSError, ValueError, RuntimeError) as exc:
        if isinstance(exc, WorkspaceError):
            raise
        raise WorkspaceError("Cannot open or create haltwire data. Check storage and permissions.") from exc


def existing(start: str | Path) -> FolderLayout | None:
    """User-facing commands may open an existing archive, never create one."""
    launch = Path(start).resolve()
    root, local = _roots(launch)
    if local:
        return FolderLayout(root)
    home = keyhome.key_home_root()
    if not home or not _present(home / "automatic"):
        return None
    return _automatic(root, storage(root), False)
