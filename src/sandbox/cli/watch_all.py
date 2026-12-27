"""``haltwire watch --all``: one list of open questions for every project of this user."""
from __future__ import annotations

import os
import sys
import time

import click

from sandbox.connector import open_questions as oq

PAUSE = 1.0  # seconds between two looks: at most one directory scan per project and second


def run(path: str, reviewer: str | None, once: bool, plain: bool, wanted: str = "") -> None:
    from sandbox.connector.approval import default_reviewer

    if path != ".":
        raise click.UsageError("--all shows every project. Leave out the folder.")
    reviewer = reviewer or default_reviewer()
    if not (plain or once) and hasattr(sys.stdout, "isatty") and sys.stdout.isatty():
        try:
            from sandbox.tui.watch_all import WatchAllApp
        except ImportError:
            click.echo("textual is not installed; falling back to --plain mode.")
        else:
            from sandbox.connector.open_link import register

            register()  # from now on a click on a pop-up opens this list
            WatchAllApp(reviewer, wanted).run()
            return
    try:
        _plain_loop(reviewer, once)
    except KeyboardInterrupt:
        click.echo("\nStopped.")


def _plain_loop(reviewer: str, once: bool) -> None:
    click.echo(f"Watching every project of this user as {oq.clean(reviewer)} (Ctrl-C to stop)...")
    reader, settled, before = oq.Reader(), set(), ("", [])
    while True:
        found = reader.read()
        if found.error and once:
            raise click.ClickException(oq.clean(found.error))
        header, *notices = _overview(found)
        if header != before[0]:
            click.echo(header)
        counts, group = found.counts(), None
        labels = oq.agent_labels(found.questions)
        for question in found.questions:
            if question.key not in settled and question.slot not in settled:
                if group != found.group(question):
                    group = found.group(question)
                    click.echo(f"\n{oq.GROUP_NAMES[group]} ({counts[group]})")
                _ask(question, reviewer, settled, labels[question.slot])
        if notices != before[1] and notices:
            click.echo("\n".join(notices))
        before = header, notices
        if once:
            return
        time.sleep(PAUSE)


def _overview(found: oq.Snapshot) -> list[str]:
    """Print the header before the prompts and the notices afterwards."""
    if found.error:
        return [oq.clean(found.error)]
    groups = ", ".join(f"{number} {group}" for group, number in found.counts().items())
    lines = [f"{found.projects} project(s), {len(found.questions)} open question(s)"
             + (f" ({groups})" if found.questions else "") + f", {len(found.frozen)} frozen"]
    for state, roots, grouped in found.freeze_groups():
        if grouped:
            lines.append(f"{len(roots)} FROZEN: {oq.unfreeze_hint(state)}")
            lines.extend(f"  {oq.clean(root)}" for root in roots)
        else:
            lines.append(f"{state}: {oq.clean(roots[0])}. {oq.unfreeze_hint(state)}")
    lines += [f"{oq.clean(project.root)}: {oq.clean(text)}" for project, text in found.problems]
    return lines + [oq.clean(note) for note in found.notes]


def _details(question: oq.Question, label: str = "") -> list[str]:
    record = question.record

    def part(name) -> dict:
        return record[name] if isinstance(record.get(name), dict) else {}

    risk, approvals = part("risk"), record.get("approvals") or []
    lines = [
        "=" * 60,
        f"Project : {oq.clean(question.project.root)}",
        f"Request : {question.request_id}",
        f"Agent   : {label or oq.agent_labels([question])[question.slot]}",
        f"Wants to: {oq.clean(oq.wants(record), 100)}",
        f"Command : {oq.clean(oq.subject(record))}",
    ]
    if record.get("mode") == "write":
        lines.append(f"Content : {oq.clean(record.get('content', ''), 2000)}")
    if record.get("exec_cwd"):
        lines.append(f"Folder  : {oq.clean(record['exec_cwd'])}")
    lines.append(f"Reason  : {oq.clean(record.get('reason_code') or record.get('trigger') or '?', 200)}")
    if risk:
        lines.append(f"Risk    : {oq.clean(risk.get('score', '?'), 10)}/100, {oq.clean(risk.get('band', '?'), 20)}")
    if record.get("requires_dual"):
        by = ", ".join(oq.clean(a.get("reviewer_id"), 60) for a in approvals if isinstance(a, dict))
        lines.append(f"Needs two different reviewers: {len(approvals)} of 2" + (f" (by {by})" if by else ""))
    lines.append(f"Agent says: {oq.clean(record.get('described_as') or '(no description)', 500)}")
    actions = [a.get("label") for a in record.get("actual_actions") or [] if isinstance(a, dict)]
    if actions:
        lines.append("Actually: " + oq.clean("; ".join(map(str, actions))))
    return lines + [f"          (run in that folder: haltwire explain {question.request_id})"]


def _ask(question: oq.Question, reviewer: str, settled: set, label: str = "") -> None:
    if not question.path.exists():
        return  # answered while the question before it was on screen
    try:
        text = _details(question, label)
        layout = oq.open_layout(question)
    except oq.FAULTS as exc:
        settled.add(question.key)
        click.echo(f"\nRequest {question.request_id} in {oq.clean(question.project.root)} "
                   f"can't be answered here: {oq.clean(exc)}")
        return
    click.echo("\n" + "\n".join(text))
    _warn_fatigue(layout, reviewer)
    _drop_typed_ahead()
    choice = click.prompt("[a]pprove / [d]eny / [s]kip", default="s").strip().lower()
    if choice == "a":
        outcome = oq.approve(question, reviewer)
        if outcome["status"] == "reason_required":
            note = click.prompt(f"  reason (at least {outcome['oversight']['min_reason_chars']} characters)",
                                default="", show_default=False)
            outcome = oq.approve(question, reviewer, note)
        if outcome["status"] in ("awaiting_second", "same_reviewer"):
            settled.add(question.slot)  # only somebody else can finish it
    elif choice == "d":
        outcome = oq.deny(question, reviewer, click.prompt("  reason", default="denied by reviewer"))
    else:
        settled.add(question.key)
        click.echo("  skipped (left open; start watch again to see it here)")
        return
    if outcome["status"] in ("reason_required", "refused"):
        settled.add(question.key)
    click.echo(f"  {oq.clean(oq.sentence(outcome)[0], 1000)}")


def _warn_fatigue(layout, reviewer: str) -> None:
    from sandbox.connector.oversight import assess_fatigue, response_text
    from sandbox.connector.policy_versions import policy_in_force

    fatigue = assess_fatigue(layout, reviewer)
    if fatigue.fatigued:
        needs = response_text(policy_in_force(layout).oversight)
        click.echo(f"WARNING : approval fatigue: {'; '.join(fatigue.reasons)}. Your approvals now need {needs}.")


def _drop_typed_ahead() -> None:
    """A key pressed before this question was on screen must not answer it."""
    try:
        if not sys.stdin.isatty():
            return
        if os.name == "nt":
            import msvcrt

            while msvcrt.kbhit():
                msvcrt.getwch()
        else:
            import termios

            termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except (OSError, ValueError, AttributeError):
        pass
