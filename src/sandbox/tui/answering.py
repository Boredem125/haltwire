"""Choosing and answering a question, the same way in both dashboards.

An answer goes to ``_chosen``, the object whose details are on screen. A person's key or click sets
it. A refresh can take it away, when that question was answered or changed, but never puts another
one in its place.
"""
from __future__ import annotations

import time
from typing import Any

from textual import work
from textual.widgets import DataTable

from sandbox.connector import open_questions as oq

READ_TIME = 0.5  # a key pressed sooner was meant for what was on screen before
NOTHING = "Choose a question with the arrow keys or a click. Then a approves, s approves for the session, d denies."
LOST = "The question you were looking at was answered somewhere else, or it changed. Nothing was sent.\n\n" + NOTHING


class Heading(str):
    """The row with the name of a group. The keys step over it, and a click can't choose it."""


class QuestionTable(DataTable):
    """Shows no cursor until a question is chosen. The app ignores the table's own messages, because
    a refresh causes them as well."""

    def _move(self, action, step: int = 1) -> None:
        if self.show_cursor:
            action()
        row = self._beside_headings(step)
        if row is None:
            self.show_cursor = False
            return
        self.show_cursor = True
        if row != self.cursor_row:
            self.move_cursor(row=row)
        self.app.choose(row)

    def _beside_headings(self, step: int) -> int | None:
        """The row of the cursor, or the next one in this direction that isn't a heading, or the next
        one the other way. None when there are only headings."""
        rows = self.app._rows
        start = self.cursor_row
        ahead = range(start, len(rows) if step > 0 else -1, step)
        behind = range(start, -1 if step > 0 else len(rows), -step)
        for row in (*ahead, *behind):
            if 0 <= row < len(rows) and not isinstance(rows[row][1], Heading):
                return row
        return None if rows else start

    def action_cursor_down(self) -> None:
        self._move(super().action_cursor_down)

    def action_cursor_up(self) -> None:
        self._move(super().action_cursor_up, -1)

    def action_page_down(self) -> None:
        self._move(super().action_page_down)

    def action_page_up(self) -> None:
        self._move(super().action_page_up, -1)

    def action_scroll_top(self) -> None:
        self._move(super().action_scroll_top)

    def action_scroll_bottom(self) -> None:
        self._move(super().action_scroll_bottom, -1)

    def action_select_cursor(self) -> None:
        self._move(lambda: None)

    async def _on_click(self, event) -> None:
        event.prevent_default()
        row = event.style.meta.get("row", -1)
        if 0 <= row < self.row_count:
            event.stop()
            if isinstance(self.app._rows[row][1], Heading):
                return
            self.show_cursor = True
            self.move_cursor(row=row)
            self.app.choose(row)


class Answering:
    """For an app with one QuestionTable that has a column "Age". The app says how to show things."""

    _reviewer: str | None = None
    _rows: list[tuple[str, Any]] = []  # (key, a Question or the text of another row)
    _chosen: oq.Question | None = None
    _chosen_key = ""
    _since = 0.0

    def _show_question(self, question: oq.Question) -> None:
        raise NotImplementedError

    def _show_text(self, text: str) -> None:
        """In place of a question's details."""
        raise NotImplementedError

    def _answered(self) -> None:
        """An answer was given, whatever came of it."""

    @property
    def _table(self) -> QuestionTable:
        return self.query_one(QuestionTable)

    def _fill(self, rows: list[tuple[str, Any, list]], columns=("Age",)) -> None:
        """Only ages and session labels can change without changing row keys."""
        table = self._table
        if [key for key, *_ in rows] == [key for key, _ in self._rows]:
            indices = [(name, table.get_column_index(name)) for name in columns]
            for key, item, cells in rows:
                if isinstance(item, oq.Question):
                    for name, index in indices:
                        if table.get_cell(key, name) != cells[index]:
                            table.update_cell(key, name, cells[index])
            return
        self._rows = [(key, item) for key, item, _ in rows]
        table.clear()
        for key, _, cells in rows:
            table.add_row(*cells, key=key)
        self._keep_place()

    def _keep_place(self) -> None:
        """After a refresh the same row stays chosen, or none."""
        place = next((i for i, (key, _) in enumerate(self._rows) if key == self._chosen_key), None)
        if place is not None:
            self._table.move_cursor(row=place)
        elif self._chosen_key:
            self._drop(LOST)

    def _drop(self, text: str) -> None:
        self._chosen, self._chosen_key = None, ""
        self._table.show_cursor = False
        self._show_text(text)

    def choose(self, row: int) -> None:
        """Called by the table for a key or a click, and by a refresh only for the one question in a
        list that was empty."""
        if not 0 <= row < len(self._rows):
            self._drop(NOTHING)
            return
        key, item = self._rows[row]
        if key == self._chosen_key:
            return
        self._chosen, self._chosen_key, self._since = None, key, time.monotonic()
        self.query_one("#detail-scroll").scroll_home(animate=False)
        if not isinstance(item, oq.Question):
            self._show_text(item)
            return
        try:
            self._show_question(item)
        except Exception:  # noqa: BLE001 - what can't be shown can't be answered
            self._show_text("This request can't be shown, so it can't be answered here.")
            return
        self._chosen = item

    def action_answer(self, verdict: str) -> None:
        from sandbox.connector.memory import session_refusal

        question = self._chosen
        if question is None:
            self._say("Choose a question first, with the arrow keys or a click.", False)
        elif time.monotonic() - self._since < READ_TIME:
            self._say("This question has only just appeared. Read it, then press the key again.", False)
        elif verdict == "session" and (why := session_refusal(question.record)):
            self._say(f"Cannot approve for session: {why}. Press a to approve once.", False)
        else:
            self._drop(f"Your answer to {question.request_id} was sent.\n\n{NOTHING}")
            self._send(question, verdict)

    @work(thread=True)
    def _send(self, question: oq.Question, verdict: str) -> None:
        try:
            if verdict == "deny":
                outcome = oq.deny(question, self._reviewer, "denied via TUI")
            else:
                outcome = oq.approve(question, self._reviewer, session=verdict == "session")
            text, good = oq.sentence(outcome)
        except Exception as exc:  # noqa: BLE001 - it may have run: say so, and never try again
            text, good = (f"It is not known how this ended ({type(exc).__name__}: {exc}). "
                          "Run haltwire logs in that folder"), False
        self.call_from_thread(self._say, f"{question.request_id[:8]}: {text}", good)
        self.call_from_thread(self._answered)

    def _say(self, text: str, good: bool) -> None:
        self.notify(oq.clean(text, 400), severity="information" if good else "warning", markup=False)


def when(question: oq.Question) -> str:
    from sandbox.tui.app import _age

    try:
        days = int((time.time() - question.record["created_at"]) / 86400)
        return f"{days}d" if days > 0 else _age(question.record["created_at"])
    except (KeyError, TypeError, ValueError, OverflowError):
        return "?"
