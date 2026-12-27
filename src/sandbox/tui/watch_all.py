"""Dashboard of ``haltwire watch --all``: the open questions of every project.

How a question is chosen and answered is in :mod:`sandbox.tui.answering`.
"""
from __future__ import annotations

import json
from typing import Any

from rich.text import Text
from sandbox.tui.answering import NOTHING, Answering, Heading, QuestionTable, when
from sandbox.tui.app import HaltwireApp, _full_text, _short_id
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Footer, Static

from sandbox.connector import open_questions as oq
from sandbox.connector.queue import valid_request_id

LOOK = 1.0  # seconds between two looks at the projects
NAME = 17   # width of the project column
FOLD = 10   # more older questions than this are hidden until a person opens them
COLOURS = {"now": "bold #ffa502", "today": "#dfe6e9", "older": "#8395a7"}


class WatchAllApp(Answering, App[None]):
    CSS_PATH = "styles.tcss"
    CSS = """
    #left-column { width: 3fr; }
    #pending-panel { height: 1fr; max-height: 100%; }
    #escalation-table { height: 100%; }
    #chosen-project { height: auto; padding: 0 1; }
    """
    TITLE = "haltwire"
    BINDINGS = [
        Binding("a", "answer('approve')", "Approve"),
        Binding("s", "answer('session')", "Session"),
        Binding("d", "answer('deny')", "Deny"),
        Binding("o", "older", "Older"),
        Binding("q", "quit", "Quit"),
    ]

    _show_detail = HaltwireApp._show_detail  # needs #detail-pane, #detail-scroll and _layout

    def __init__(self, reviewer: str, wanted: str = "", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._wanted = wanted  # the request id of a pop-up that was clicked
        self._reviewer = reviewer
        self._reader = oq.Reader()
        self._reading = False
        self._layout: Any = None
        self._found = oq.Snapshot()
        self._labels: dict[tuple, str] = {}
        self._older: bool | None = None  # shown or hidden by a person, else by their number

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
        for name, width in (("Project", NAME), ("ID", 8), ("Age", 5), ("Command", 29), ("Agent", 18)):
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
        if self._wanted and not found.error:
            self._open_wanted(found)
            return
        if found == self._found and self._rows:
            table = self._table
            for key, item in self._rows:
                if isinstance(item, oq.Question):
                    age = when(item)
                    if str(table.get_cell(key, "Age")) != age:
                        table.update_cell(key, "Age", Text(age, COLOURS[found.group(item)]))
            return
        self._found = found
        previous = self._labels
        self._fill(self._build(found), ("Age", "Agent"))
        if self._chosen and previous.get(self._chosen.slot) != self._labels[self._chosen.slot]:
            try:
                self._show_question(self._chosen)
            except Exception:  # noqa: BLE001 - never answer without the updated details
                self._drop("This request can't be shown, so it can't be answered here.")
        self._count(found)

    def _open_wanted(self, found: oq.Snapshot) -> None:
        """Choose the question of the pop-up, once. It still takes a key to answer it."""
        wanted, self._wanted = self._wanted, ""
        match = [q for q in found.questions if q.request_id == wanted]
        if len(match) == 1 and found.group(match[0]) == "older":
            self._older = True
        self._show(found)
        if len(match) != 1:
            self._say("The question of that pop-up is no longer open" if not match else
                      "Several projects have a question with that id. Choose one yourself", False)
            return
        row = next(i for i, (key, _) in enumerate(self._rows) if key == match[0].key)
        self._table.show_cursor = True
        self._table.move_cursor(row=row)
        self.choose(row)

    def _older_shown(self, found: oq.Snapshot) -> bool:
        """The question on screen is never hidden by a refresh."""
        if any(q.key == self._chosen_key and found.group(q) == "older" for q in found.questions):
            return True
        return found.counts()["older"] <= FOLD if self._older is None else self._older

    def action_older(self) -> None:
        self._older = not self._older_shown(self._found)
        if not self._older and any(q.key == self._chosen_key and self._found.group(q) == "older"
                                   for q in self._found.questions):
            self._drop(NOTHING)
        self._fill(self._build(self._found))

    def _build(self, found: oq.Snapshot) -> list[tuple[str, Any, list]]:
        self._labels = oq.agent_labels(found.questions)
        names = oq.short_names([p.root for p, _ in found.frozen + found.problems]
                               + [q.project.root for q in found.questions])
        rows: list[tuple[str, Any, list]] = []

        def notice(kind: str, name: str, text: str, style: str, detail: str) -> None:
            key = "\0".join((kind, name, text, detail))
            if all(key != row[0] for row in rows):
                rows.append((key, detail, [Text(_tail(name), style), Text(kind, style), "",
                                           Text(oq.clean(text, 200)), ""]))

        counts, older = found.counts(), self._older_shown(found)
        hints = {"now": "an agent waits for you", "today": "",
                 "older": "o closes this list" if older else "o opens this list"}
        group = None
        for question in found.questions:
            if group != found.group(question):
                group = found.group(question)
                name, style = f"{oq.GROUP_NAMES[group]} ({counts[group]})", COLOURS[group]
                rows.append((f"\0{name}\0{hints[group]}", Heading(name), [
                    Text(name, f"bold {style}"), "", "", Text(hints[group], style), ""]))
            if group == "older" and not older:
                continue
            record = question.record
            wants = oq.clean(oq.subject(record), 60)  # the reason is in the details
            if record.get("requires_dual"):
                wants = f"2 reviewers: {wants}"
            rows.append((question.key, question, [
                Text(text, COLOURS[group]) for text in (
                    _tail(names[question.project.root]), _short_id(question.request_id), when(question),
                    wants, self._labels[question.slot])]))
        if found.error:
            notice("ERROR", "key home", found.error, "bold red", found.error)
        for state, roots, grouped in found.freeze_groups():
            name = names[roots[0]]
            if grouped:
                name = "1 project" if len(roots) == 1 else f"{len(roots)} projects"
            command = "haltwire unfreeze" if state == "FROZEN" else "haltwire status"
            folders = "\n".join(oq.clean(root) for root in roots)
            notice(state, name, command, "bold red", f"{state}: {folders}\n\n{oq.unfreeze_hint(state)}")
        for project, text in found.problems:
            notice("NOTE", names[project.root], text, "yellow", f"{project.root}\n\n{text}")
        for text in found.notes:
            notice("NOTE", "key home", text, "yellow", text)
        return rows

    def _count(self, found: oq.Snapshot) -> None:
        status = self.query_one("#header-status", Static)
        status.update(f" {len(found.frozen)} FROZEN " if found.frozen else " ERROR " if found.error else "")
        status.set_classes("badge-frozen" if found.frozen or found.error else "")
        counts = [(f"{number} {group}    ", COLOURS[group] if number else "")
                  for group, number in found.counts().items()]
        self.query_one("#stats-strip", Static).update(Text.assemble(
            f"  {found.projects} projects    ", *counts, f"answering as {oq.clean(self._reviewer, 60)}"))

    # --- the details ---

    def _show_question(self, question: oq.Question) -> None:
        record = question.record
        self._layout = _with_explanation(question)
        self._show_detail(record, agent_label=self._labels[question.slot])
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
