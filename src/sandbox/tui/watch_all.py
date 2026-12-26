"""Dashboard of ``haltwire watch --all``: the open questions of every project.

How a question is chosen and answered is in :mod:`sandbox.tui.answering`.
"""
from __future__ import annotations

import json
from typing import Any

from rich.text import Text
from sandbox.tui.answering import NOTHING, Answering, QuestionTable, when
from sandbox.tui.app import HaltwireApp, _full_text, _short_id
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Footer, Static

from sandbox.connector import open_questions as oq
from sandbox.connector.queue import valid_request_id

LOOK = 1.0  # seconds between two looks at the projects
NAME = 22   # width of the project column


class WatchAllApp(Answering, App[None]):
    CSS_PATH = "styles.tcss"
    CSS = """
    #pending-panel { height: 1fr; max-height: 100%; }
    #escalation-table { height: 100%; }
    #chosen-project { height: auto; padding: 0 1; }
    """
    TITLE = "haltwire"
    BINDINGS = [
        Binding("a", "answer('approve')", "Approve"),
        Binding("s", "answer('session')", "Session"),
        Binding("d", "answer('deny')", "Deny"),
        Binding("q", "quit", "Quit"),
    ]

    _show_detail = HaltwireApp._show_detail  # needs #detail-pane, #detail-scroll and _layout

    def __init__(self, reviewer: str, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._reviewer = reviewer
        self._reader = oq.Reader()
        self._reading = False
        self._layout: Any = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="header-bar"):
            yield Static(" haltwire ", id="header-title")
            yield Static("all projects", id="header-path", markup=False)
            yield Static("", id="header-status", markup=False)
        yield Static("", id="stats-strip", markup=False)
        with Horizontal(id="main-area"):
            with Vertical(id="left-column"):
                with Vertical(id="pending-panel"):
                    yield QuestionTable(id="escalation-table", cursor_type="row", show_cursor=False)
            with Vertical():
                # Apart from the details: a request can't write a line that looks like this one.
                yield Static("", id="chosen-project", markup=False)
                with VerticalScroll(id="detail-scroll", can_focus=True):
                    yield Static(NOTHING, id="detail-pane", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#pending-panel").border_title = "Waiting for you"
        self.query_one("#detail-scroll").border_title = "Details"
        table = self._table
        for name, width in (("Project", NAME), ("ID", 8), ("Age", 5), ("Command", 26), ("Reason", 16)):
            table.add_column(name, width=width, key=name)
        table.focus()
        self._look()
        self.set_interval(LOOK, self._look)

    # --- reading ---

    def _look(self) -> None:
        if not self._reading:  # a slow disk must not pile up looks
            self._reading = True
            self._read()

    @work(thread=True)
    def _read(self) -> None:
        try:
            found = self._reader.read()
        except Exception as exc:  # noqa: BLE001 - never look like "nothing is waiting"
            found = oq.Snapshot(error=f"The projects can't be read ({type(exc).__name__})")
        self.call_from_thread(self._show, found)

    def _show(self, found: oq.Snapshot) -> None:
        self._reading = False
        self._fill(self._build(found))
        self._count(found)

    def _build(self, found: oq.Snapshot) -> list[tuple[str, Any, list]]:
        names = oq.short_names([p.root for p, _ in found.frozen + found.problems]
                               + [q.project.root for q in found.questions])
        rows: list[tuple[str, Any, list]] = []

        def notice(kind: str, name: str, text: str, style: str, detail: str) -> None:
            key = "\0".join((kind, name, text, detail))
            if all(key != row[0] for row in rows):
                rows.append((key, detail, [Text(_tail(name), style), Text(kind, style), "",
                                           Text(oq.clean(text, 200)), ""]))

        if found.error:
            notice("ERROR", "key home", found.error, "bold red", found.error)
        for project, state in found.frozen:
            hint = oq.unfreeze_hint(state)
            command = "haltwire unfreeze" if state == "FROZEN" else "haltwire status"
            notice(state, names[project.root], command, "bold red", f"{state}: {project.root}\n\n{hint}")
        for question in found.questions:
            record = question.record
            reason = str(record.get("reason_code") or record.get("kind") or "")
            if record.get("requires_dual"):
                reason = f"2 reviewers {reason}"
            rows.append((question.key, question, [
                Text(_tail(names[question.project.root])), _short_id(question.request_id), when(question),
                Text(oq.clean(oq.subject(record), 60)), Text(oq.clean(reason, 40))]))
        for project, text in found.problems:
            notice("NOTE", names[project.root], text, "yellow", f"{project.root}\n\n{text}")
        for text in found.notes:
            notice("NOTE", "key home", text, "yellow", text)
        return rows

    def _count(self, found: oq.Snapshot) -> None:
        status = self.query_one("#header-status", Static)
        status.update(f" {len(found.frozen)} FROZEN " if found.frozen else " ERROR " if found.error else "")
        status.set_classes("badge-frozen" if found.frozen or found.error else "")
        self.query_one("#stats-strip", Static).update(Text(
            f"  {found.projects} projects    {len(found.questions)} waiting    "
            f"answering as {oq.clean(self._reviewer, 60)}"))

    # --- the details ---

    def _show_question(self, question: oq.Question) -> None:
        record = question.record
        self._layout = _with_explanation(question)
        self._show_detail(record)
        self.query_one("#chosen-project", Static).update(Text(
            f"Project: {oq.clean(question.project.root)}\nThe agent wants to {oq.clean(oq.wants(record), 600)}", "bold"))

    def _show_text(self, text: str) -> None:
        self.query_one("#chosen-project", Static).update("")
        self.query_one("#detail-pane", Static).update(_full_text(text))


def _tail(name: str) -> str:
    """The end of a long path tells projects apart, the start doesn't."""
    name = oq.clean(name)
    return name if len(name) <= NAME else "..." + name[3 - NAME:]


def _with_explanation(question: oq.Question):
    """The layout for the details, or None when this request has no AI text of its own that can be read."""
    layout, name = question.project.layout, question.record.get("explanation_id")
    if not valid_request_id(name):
        return None
    try:
        json.loads((layout.state_dir / "explanations" / f"{name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return layout
