"""The open questions of every project this user has, and one safe way to answer them.

The list of projects comes from the key home, which agent tools are refused. A file inside a
project never adds or hides one. A question is bound to what was shown: the project (folder, id
and the folder's identity on disk), the request id and a digest of the whole request. All three are
checked again after the claim. Only one reviewer can win the claim, and nothing is approved or run
before it.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

from sandbox.connector import keyhome, sessions, workspace, worktrees
from sandbox.connector.layout import FolderLayout
from sandbox.connector.queue import EscalationQueue, StillClaimed, valid_request_id
from sandbox.connector.workspace import WorkspaceError, _plain, _present, _read

FAULTS = (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError)
LIST_EVERY = 5.0  # seconds between two looks at the list of projects; an answer checks its project anew
CHANGED = "This request changed after it was shown. Look at it again"
REPLACED = "This project was moved or replaced after the question was shown"
_AUTOMATIC = re.compile("[0-9a-f]{64}")


@dataclass(frozen=True)
class Project:
    root: Path
    base: Path
    id: str = ""
    folders: tuple = ()  # the identity of root and base on disk
    fault: str = ""      # why it can't be read
    gone: bool = False   # the folder, or haltwire in it, no longer exists

    @property
    def layout(self) -> FolderLayout:
        """For reading only. An answer opens the project the way `haltwire watch` does."""
        return FolderLayout(self.root, base=self.base)


@dataclass(frozen=True)
class Question:
    project: Project
    request_id: str
    digest: str
    record: dict = field(compare=False)

    @property
    def slot(self) -> tuple:
        return str(self.project.base), self.request_id

    @property
    def key(self) -> str:
        """Another project folder, another request or another content: another key."""
        return sessions.digest([*self.slot, self.project.id, self.project.folders, self.digest])

    @property
    def path(self) -> Path:
        return self.project.base / "escalations/pending" / f"{self.request_id}.json"


@dataclass
class Snapshot:
    questions: list[Question] = field(default_factory=list)      # oldest first
    frozen: list[tuple[Project, str]] = field(default_factory=list)
    problems: list[tuple[Project, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    projects: int = 0
    error: str = ""  # the list of projects itself can't be read


# --- the projects -----------------------------------------------------------------------

def projects() -> tuple[list[Project], int]:
    """(every project the key home knows, entries of an old haltwire that name no folder)."""
    home = keyhome.key_home_root()
    if home is None:
        raise WorkspaceError("Cannot resolve the key home. Check SANDBOX_KEY_HOME.")
    if not _present(home):
        return [], 0
    _plain(home, directory=True)
    found, nameless = [], 0
    for folder in home.iterdir():
        if keyhome._ID_RE.fullmatch(folder.name):
            local = _registered(folder)
            found += local
            nameless += not local
        elif folder.name == "automatic":
            found += [_automatic(home, item) for item in folder.iterdir()
                      if _AUTOMATIC.fullmatch(item.name)]
    return _unique(found), nameless


def _unique(found: list[Project]) -> list[Project]:
    """One entry per folder. A new setup leaves the old id in the key home: a working entry wins,
    then one that needs attention."""
    best: dict[Path, Project] = {}
    for project in sorted(found, key=lambda p: (p.gone, bool(p.fault), str(p.base))):
        best.setdefault(project.root, project)
    return sorted(best.values(), key=lambda p: str(p.root).casefold())


def _registered(folder: Path) -> list[Project]:
    """trust.json names the folder a person reviewed, workspace_root the one where the id was made."""
    try:
        _plain(folder, directory=True)
        names = []
        if _present(folder / "trust.json"):
            names.append(json.loads(_read(folder / "trust.json"))["root"])
        if _present(folder / "workspace_root"):
            names.append(_read(folder / "workspace_root"))
        roots = list(dict.fromkeys(map(Path, names)))
        if not all(root.is_absolute() for root in roots):
            raise ValueError
    except FAULTS:
        return [Project(folder, folder, fault="Its entry in the key home is damaged")]
    result = [_open(root, root / ".sandbox", folder.name) for root in roots]
    # A project that was moved and reviewed again: only its present folder counts.
    return [p for p in result if not p.fault and not p.gone] or result[:1]


def _automatic(home: Path, folder: Path) -> Project:
    base = folder / ".sandbox"
    try:
        _plain(folder, directory=True)
        _plain(base, directory=True)
        session = json.loads(_read(base / "session.json"))
        root = Path(session["root"])
        if not root.is_absolute():
            raise ValueError
    except FAULTS:
        return Project(folder, base, fault="Its data in the key home is damaged")
    if folder.name != workspace._identity(root):
        # The store of a worktree. After a removal the store stays, for `haltwire restore`.
        record = home / "worktrees" / (workspace._identity(root) + ".json")
        try:
            if not _present(record) or worktrees._read_registration(record)["base"] != str(base):
                return Project(root, base, gone=True)
        except FAULTS:
            return Project(root, base, fault="Its worktree registration is damaged")
    project = _open(root, base, session.get("workspace_id"))
    if not project.gone and not project.fault and _present(root / ".sandbox"):
        return Project(root, base, fault="An unreviewed .sandbox folder is in it. Run haltwire init there")
    return project


def _open(root: Path, base: Path, wsid) -> Project:
    try:
        if workspace.network_drive(root):
            return Project(root, base, fault="It is on a network drive. Run haltwire watch in that folder")
        if not _present(root):
            if not _present(Path(root.anchor)):
                return Project(root, base, fault="Its drive is not connected")
            return Project(root, base, gone=True)
        if not _present(base):
            return Project(root, base, gone=True)
        if root.resolve(strict=True) != root:
            return Project(root, base, fault="The folder was replaced by a link")
        workspace.storage(root)
        if _read(base / "workspace_id") != wsid:
            return Project(root, base, fault="Its id does not match the key home. Run haltwire init there")
        return Project(root, base, wsid, _folders(root, base))
    except FAULTS:
        return Project(root, base, fault="Its files can't be read. Check the folder and its permissions")


def _folders(root: Path, base: Path) -> tuple:
    return tuple(tuple(sessions._folder_id(path)) for path in (root, base))


def one_project(layout: FolderLayout) -> Project:
    """The project that `haltwire watch` opened. Without an id only its folders identify it."""
    return Project(layout.root, layout.base, _id(layout.base), _folders(layout.root, layout.base))


def _id(base: Path) -> str:
    return _read(base / "workspace_id") if _present(base / "workspace_id") else ""


# --- the questions ----------------------------------------------------------------------

def _digest(record: dict) -> str:
    """Of the request as it waits. A claim adds these two fields and a release takes them out."""
    return sessions.digest({k: v for k, v in record.items() if k not in ("reviewer_id", "claimed_at")})


def _age_key(question: Question) -> float:
    when = question.record.get("created_at")
    return when if type(when) in (int, float) else 0.0


class Reader:
    """Reads one folder per project and look. A file is opened again only after it changed."""

    def __init__(self) -> None:
        self._seen: dict[str, tuple] = {}
        self._known: tuple[list[Project], int] = ([], 0)
        self._list_at = float("-inf")

    def read(self) -> Snapshot:
        result, seen, gone = Snapshot(), {}, []
        try:
            if time.monotonic() - self._list_at >= LIST_EVERY:
                self._known = projects()
                self._list_at = time.monotonic()
            known, nameless = self._known
        except FAULTS as exc:
            detail = str(exc) if isinstance(exc, WorkspaceError) else "Check its permissions"
            return Snapshot(error=f"The list of projects in the key home can't be read. {detail}")
        for project in known:
            if project.gone:
                gone.append(project)
                continue
            result.projects += 1
            if project.fault:
                result.problems.append((project, f"can't be read: {project.fault}"))
                continue
            self._project(project, result, seen)
        self._seen = seen
        result.questions.sort(key=_age_key)
        if gone:
            result.notes.append(f"{len(gone)} known folder(s) no longer exist or no longer use haltwire: "
                                + ", ".join(str(p.root) for p in gone))
        if nameless:
            result.notes.append(f"{nameless} project(s) of an older haltwire can't be listed: the key home "
                                "does not say where they are. Run haltwire init in them once.")
        return result

    def _project(self, project: Project, result: Snapshot, seen: dict) -> None:
        try:
            layout = project.layout
            state = worktrees.freeze_state(layout)
            if state != "clear":
                result.frozen.append((project, "FROZEN" if state == "frozen" else "FREEZE UNKNOWN"))
            from sandbox.connector.audit import audit_error

            if failure := audit_error(layout.audit_dir):
                result.problems.append((project, f"AUDIT ERROR: {failure}. Records may be missing. "
                                                 "Run haltwire verify in that folder"))
            for found in waiting(project, self._seen, seen):
                if isinstance(found, Question):
                    result.questions.append(found)
                else:
                    result.problems.append((project, found))
        except FAULTS:
            result.problems.append((project, "can't be read: Check the folder and its permissions"))


def waiting(project: Project, before: dict | None = None, seen: dict | None = None) -> list[Question | str]:
    """The questions of one project, oldest first, then what is wrong with a request that can't be
    read. *before* and *seen* let a caller that looks again skip the files that did not change."""
    before, seen = before or {}, {} if seen is None else seen
    found = [_question(project, entry, before, seen) for entry in _pending(project.layout)]
    return (sorted((q for q in found if isinstance(q, Question)), key=_age_key)
            + sorted(text for text in found if isinstance(text, str)))


def _question(project: Project, entry: os.DirEntry, before: dict, seen: dict) -> Question | str | None:
    name = entry.name.removesuffix(".json")
    try:
        info = entry.stat(follow_symlinks=False)
        state = (info.st_mtime_ns, info.st_size, project)
        old = before.get(entry.path)
        if old is None or old[0] != state:
            old = state, _load(project, name, Path(entry.path))
        seen[entry.path] = old
        return old[1]
    except FileNotFoundError:
        return None  # answered a moment ago
    except FAULTS:
        return f"can't be read: request {name} is damaged"


def _pending(layout: FolderLayout) -> list[os.DirEntry]:
    try:
        for folder in (layout.escalations_dir, layout.pending_dir):
            _plain(folder, directory=True)
        with os.scandir(layout.pending_dir) as entries:
            return [entry for entry in entries if entry.name.endswith(".json")]
    except FileNotFoundError:
        return []


def _load(project: Project, name: str, path: Path) -> Question:
    record = json.loads(_read(path))
    # The file name is what gets claimed, so both must name the same request of this project.
    if (not isinstance(record, dict) or not valid_request_id(name) or record.get("request_id") != name
            or Path(record.get("root", project.root)) != project.root):
        raise ValueError("not a request of this project")
    return Question(project, name, _digest(record), record)


# --- the answer ---------------------------------------------------------------------------

def _fault(question: Question, record: dict) -> str:
    """Is the claimed record, in the folder as it is now, the question that was shown?"""
    project = question.project
    try:
        if (_folders(project.root, project.base) != project.folders
                or project.id and _id(project.base) != project.id):
            return REPLACED
        if record.get("request_id") != question.request_id or _digest(record) != question.digest:
            return CHANGED
    except FAULTS:
        return REPLACED
    return ""


def same_as(shown: dict):
    """A check for :func:`approval.approve`: only the request that *shown* is a copy of."""
    digest = _digest(shown)
    return lambda record: "" if _digest(record) == digest else CHANGED


def open_layout(question: Question) -> FolderLayout:
    """The project as `haltwire watch` opens it, if it is still the one that was shown."""
    project = question.project
    layout = workspace.existing(project.root)
    if layout is None or (layout.root, layout.base) != (project.root, project.base):
        raise WorkspaceError(f"{REPLACED}, or another project's haltwire covers it now")
    if fault := _fault(question, question.record):
        raise WorkspaceError(fault)
    return layout


def _once_free(question: Question, act) -> dict:
    """Windows refuses a claim while another window reads the file. That is not a lost race."""
    for _ in range(20):
        outcome = act()
        if outcome["status"] != "not_pending" or not _present(question.path):
            break
        time.sleep(0.05)
    return outcome


def approve(question: Question, reviewer: str, reason: str = "", *, session: bool = False) -> dict:
    """The outcome of :func:`approval.approve`, or "changed" if this is no longer what was shown."""
    from sandbox.connector import approval
    from sandbox.connector.memory import remember_approved, session_refusal

    if session and (why := session_refusal(question.record)):
        return {"status": "refused", "reason": f"It can't be approved for the session: {why}"}
    try:
        layout = open_layout(question)
    except FAULTS as exc:
        return {"status": "refused", "reason": str(exc)}
    outcome = _once_free(question, lambda: asyncio.run(approval.approve(
        layout, question.request_id, reviewer, reason, check=partial(_fault, question))))
    if session and ran(outcome):
        outcome["note"] = ("not remembered: approvals came too fast" if outcome.get("oversight")
                           else remember_approved(layout, question.record)[1])
    return outcome


def deny(question: Question, reviewer: str, reason: str) -> dict:
    from sandbox.connector.broker import FolderBroker

    try:
        queue = EscalationQueue(open_layout(question))
    except FAULTS as exc:
        return {"status": "refused", "reason": str(exc)}

    def act():
        record = queue.claim(question.request_id, reviewer)
        if record is None:
            return {"status": "not_pending"}
        if fault := _fault(question, record):
            queue.release(question.request_id, record)
            return {"status": "changed", "reason": fault}
        queue.finish(question.request_id, FolderBroker.denial(record, reviewer, reason))
        return {"status": "denied"}

    try:
        return _once_free(question, act)
    except StillClaimed as exc:
        return {"status": "refused", "reason": str(exc)}


# --- words ----------------------------------------------------------------------------------

def clean(value, limit: int = 0) -> str:
    """One line. Control characters, also line ends and text direction marks, become visible codes."""
    raw = str(value)
    text = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in (raw[:limit] if limit else raw))
    return text + (f"... ({len(raw) - limit} more characters)" if limit and len(raw) > limit else "")


def subject(record: dict) -> str:
    return str(record.get("command") or record.get("path") or record.get("url") or "")


def wants(record: dict) -> str:
    kind = record.get("kind", "command")
    if kind == "path_access":
        return "write a file" if record.get("mode") == "write" else "read a file or folder"
    return {"fetch": "fetch a web address", "tool_call": f"call {record.get('tool_name') or 'a tool'} once"
            }.get(kind, "run a command")


def content(record: dict, limit: int = 4000) -> str:
    """The text of a file to write. A long one says how much is not shown."""
    text = str(record.get("content") or "")
    more = len(text) - limit
    return text[:limit] + (f"\n... ({more} more characters are not shown)" if more > 0 else "") or "(empty)"


def short_names(roots) -> dict[Path, str]:
    """The last two parts of each path, or all of it where two projects would look the same."""
    roots = list(dict.fromkeys(roots))
    short = {root: os.path.join(*root.parts[-2:]) if len(root.parts) > 2 else str(root) for root in roots}
    names = [name.casefold() for name in short.values()]
    return {root: name if names.count(name.casefold()) == 1 else str(root) for root, name in short.items()}


def unfreeze_hint(state: str) -> str:
    if state == "FROZEN":
        return "To unfreeze it, run in that folder: haltwire unfreeze --reviewer <your id>"
    return "Its freeze state can't be read. Run haltwire status in that folder"


def ran(outcome: dict) -> bool:
    """It ran, or for another tool the agent may now repeat the call."""
    result = outcome.get("result") or {}
    return outcome.get("status") == "executed" and result.get("state", "executed") in ("executed", "approved")


def sentence(outcome: dict) -> tuple[str, bool]:
    """(what happened, did the answer count). The text can hold output of a command: clean it."""
    status, result = outcome.get("status"), outcome.get("result") or {}
    reason = str(outcome.get("reason") or result.get("reason") or "").rstrip(".")
    if status == "executed":
        note = f". {outcome['note']}" if outcome.get("note") else ""
        if result.get("kind") == "tool_call":
            return f"Approved. The agent may repeat this exact call once{note}", True
        if not ran(outcome):
            return f"Approved, but it failed: {result.get('stderr') or 'unknown error'}", False
        return f"Approved and done (exit {result.get('exit_code')}){note}", True
    if status == "denied":
        return "Denied", True
    if status == "awaiting_second":
        return "Approval 1 of 2 recorded. Nothing has run. A different reviewer must approve it too", True
    fixed = {
        "not_pending": "Already answered somewhere else. Your answer was not used",
        "same_reviewer": "You gave the first approval. A different reviewer must give the second",
        "reason_required": "You approved many requests quickly, so this one needs a written reason. "
                           "Run in that folder: haltwire approve <request id> --reason \"...\"",
    }
    if status in fixed:
        return fixed[status], False
    return f"Nothing was done: {reason or status or 'unknown result'}", False
