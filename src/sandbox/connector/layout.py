"""FolderLayout — the project root and its local or external data directory.

Keeping all path construction here means the hook stub, the MCP server, the
approver, and the tests never disagree about where something lives.
"""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

FOLDER_NAME = ".sandbox"
PRESERVING = ".haltwire-preserving"
PRIVATE_DIRS = ("originals", "changes", "escalations", "audit", "logs", "state", "tmp")
IGNORE_FILES = (".gitignore", ".ignore")


def is_private_dir(path: Path) -> bool:
    return path.parent.name.casefold() == FOLDER_NAME and path.name.casefold() in PRIVATE_DIRS


def _ensure_ignore(path: Path) -> None:
    # Preserve comments, custom rules and line endings byte for byte. Never
    # follow a link to another file when adding our rule.
    try:
        info = path.lstat()
    except FileNotFoundError:
        try:
            with path.open("xb") as f:
                f.write(b"*\n")
            return
        except FileExistsError:
            info = path.lstat()  # another hook created it
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OSError(f"Unsafe ignore file: {path}")
    data = path.read_bytes()
    # A later negation takes precedence, so the blanket rule must follow it.
    for line in reversed(data.splitlines()):
        if line == b"*":
            return
        if line.startswith(b"!"):
            break
    with path.open("ab") as f:
        if data and not data.endswith(b"\n"):
            f.write(b"\n")
        f.write(b"*\n")


def resolve_cwd(root: Path, value: str) -> Path:
    """Classify in the agent's actual folder, even when returning from outside."""
    if not isinstance(value, str) or not value:
        raise ValueError("missing command folder")
    folder = (root / value).resolve(strict=True)
    if not folder.is_dir():
        raise ValueError("command folder is not a directory")
    return folder


def command_cwd(root: Path, value: str) -> str:
    """Broker execution requires a directory inside the project."""
    folder = resolve_cwd(root, value)
    if not folder.is_relative_to(root):
        raise ValueError("command folder must be a directory inside the project")
    return str(folder)


class FolderLayout:
    """Use root for project files and base for state. Explicit projects keep root/.sandbox."""

    def __init__(self, root: str | os.PathLike[str], *, base: str | os.PathLike[str] | None = None) -> None:
        self.root = Path(root).resolve()
        self.base = Path(base).absolute() if base is not None else self.root / FOLDER_NAME
        self.external = self.base != self.root / FOLDER_NAME
        self.policy_owner = self
        self.tree_id = ""
        self.pin = None
        self.consent = ""
        self.destinations: tuple[str, ...] = ()
        self.verified_worktrees: list[dict] = []
        self.git_problem = ""

    @property
    def session_dir(self) -> Path:
        if self.pin:
            return self.state_dir / "sessions" / self.pin["generation"]
        return self.state_dir

    @property
    def task_file(self) -> Path:
        return self.session_dir / "task.txt"

    # --- top-level files -------------------------------------------------
    @property
    def policy_file(self) -> Path:
        return self.policy_owner.base / "policy.json"

    @property
    def session_file(self) -> Path:
        return self.base / "session.json"

    # --- directories -----------------------------------------------------
    @property
    def hooks_dir(self) -> Path:
        return self.base / "hooks"

    @property
    def state_dir(self) -> Path:
        return self.base / "state"

    @property
    def escalations_dir(self) -> Path:
        return self.base / "escalations"

    @property
    def pending_dir(self) -> Path:
        return self.escalations_dir / "pending"

    @property
    def claimed_dir(self) -> Path:
        return self.escalations_dir / "claimed"

    @property
    def done_dir(self) -> Path:
        return self.escalations_dir / "done"

    @property
    def out_dir(self) -> Path:
        return self.escalations_dir / "out"

    @property
    def audit_dir(self) -> Path:
        return self.base / "audit"

    @property
    def logs_dir(self) -> Path:
        return self.base / "logs"

    @property
    def originals_dir(self) -> Path:
        return self.base / "originals"

    @property
    def changes_dir(self) -> Path:
        # Human-readable, browsable change journal: one file per modification,
        # each showing the diff + a pointer to the preserved old version.
        return self.base / "changes"

    @property
    def tmp_dir(self) -> Path:
        # Must live inside .sandbox so os.replace() from here is same-volume.
        return self.base / "tmp"

    # --- state files -----------------------------------------------------
    @property
    def known_files(self) -> Path:
        return self.state_dir / "known_files.json"

    @property
    def consent_dir(self) -> Path | None:
        """What a person agreed to, and the open questions that lead to it. Never in the project:
        code of the project that already runs could add to it there. Automatic storage is in the key
        home anyway. None without a usable key home: then nothing is remembered."""
        if self.external:
            return self.session_dir
        folder = self.consent_home
        return folder / self.pin["generation"] if self.pin and folder else folder

    @property
    def consent_home(self) -> Path | None:
        """The folder in the key home for a project that keeps its data in `.sandbox`."""
        from sandbox.connector import keyhome

        home = keyhome.key_home_root()
        if home is None or keyhome._inside(home, self.root) or keyhome._inside(self.root, home):
            return None
        name = hashlib.sha256(os.path.normcase(self.base).encode("utf-8", "surrogatepass")).hexdigest()
        return home / "consent" / name

    @property
    def remembered(self) -> Path | None:
        folder = self.consent_dir
        return folder / "remembered.json" if folder else None

    @property
    def quarantine_flag(self) -> Path:
        from sandbox.connector.worktrees import family

        return (family(self) or self.state_dir) / "quarantine.json"

    # --- helpers ---------------------------------------------------------
    def exists(self) -> bool:
        return self.base.is_dir()

    def ensure_private_ignores(self) -> None:
        """Protect new and pre-upgrade folders before hooks store runtime data."""
        if self.base.is_symlink() or self.base.is_junction():
            raise OSError(f"Unsafe runtime directory: {self.base}")
        for name in PRIVATE_DIRS:
            folder = self.base / name
            if folder.is_symlink() or folder.is_junction():
                raise OSError(f"Unsafe runtime directory: {folder}")
            if not folder.is_dir():
                folder.mkdir(parents=True, exist_ok=True)
            for filename in IGNORE_FILES:
                _ensure_ignore(folder / filename)

    def ensure_dirs(self) -> None:
        """Create the full directory skeleton (idempotent)."""
        self.ensure_private_ignores()
        for d in (self.hooks_dir, self.pending_dir, self.claimed_dir, self.done_dir, self.out_dir):
            d.mkdir(parents=True, exist_ok=True)

    @classmethod
    def discover(cls, start: str | os.PathLike[str]) -> "FolderLayout | None":
        """Walk up from *start* looking for a ``.sandbox/`` directory."""
        cur = Path(start).resolve()
        for candidate in (cur, *cur.parents):
            if (candidate / FOLDER_NAME).is_dir():
                return cls(candidate)
        return None
