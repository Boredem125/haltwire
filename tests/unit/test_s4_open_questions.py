"""The project list of `watch --all`, and an answer that reaches only the question that was shown."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from sandbox.connector import keyhome, workspace, worktrees
from sandbox.connector import open_questions as oq
from sandbox.connector.approval import approve as approve_directly
from sandbox.connector.layout import FolderLayout
from sandbox.connector.queue import EscalationQueue
from tests.unit.s4w_fixture import ask, count_run, project, runs, start_together


def home() -> Path:
    return Path(os.environ["SANDBOX_KEY_HOME"])


def only(snapshot) -> oq.Question:
    assert len(snapshot.questions) == 1, snapshot
    return snapshot.questions[0]


def pending(layout, rid) -> Path:
    return layout.pending_dir / f"{rid}.json"


# --- the list ---------------------------------------------------------------------------

def test_questions_of_every_project_newest_first(tmp_path):
    a, b, quiet = (project(tmp_path / n) for n in ("a", "b", "quiet"))
    second = ask(b, "echo 2", created_at=200.0)
    first = ask(a, "echo 1", created_at=100.0)
    found = oq.Reader().read()
    assert [(q.project.root, q.request_id) for q in found.questions] == [(b.root, second), (a.root, first)]
    assert found.projects == 3 and not found.problems and not found.notes and not found.frozen


def test_a_folder_that_only_claims_to_be_a_project_is_not_listed(tmp_path):
    real = project(tmp_path / "real")
    fake = tmp_path / "fake"
    shutil.copytree(real.root, fake)
    ask(real, "echo real")
    assert only(oq.Reader().read()).project.root == real.root


def test_an_automatic_project_is_listed_and_can_be_answered(tmp_path):
    (tmp_path / "auto").mkdir()
    layout = workspace.resolve_session(tmp_path / "auto")
    assert layout.external
    ask(layout, count_run())
    question = only(oq.Reader().read())
    assert question.project.base == layout.base
    assert oq.approve(question, "ann")["status"] == "executed"
    assert runs(layout) == 1


@pytest.mark.parametrize("damage, text", [
    (lambda p: (p.base / "workspace_id").write_text("0" * 32), "id does not match"),
    (lambda p: (p.base / "workspace_id").unlink(), "can't be read"),
    (lambda p: (p.pending_dir.rmdir(), p.pending_dir.write_text("x")), "can't be read"),
])
def test_a_project_that_cannot_be_read_is_a_row(tmp_path, damage, text):
    layout, fine = project(tmp_path / "bad"), project(tmp_path / "fine")
    ask(fine, "echo fine")
    damage(layout)
    found = oq.Reader().read()
    assert only(found).project.root == fine.root
    [(where, why)] = found.problems
    assert where.root == layout.root and text in why


def test_a_damaged_key_home_entry_is_a_row(tmp_path):
    layout = project(tmp_path / "p")
    (home() / keyhome.workspace_id(layout) / "trust.json").write_text("{")
    [(where, why)] = oq.Reader().read().problems
    assert where.root.name == keyhome.workspace_id(layout) and "damaged" in why


def test_a_network_drive_is_a_row_and_is_not_opened(tmp_path, monkeypatch):
    layout = project(tmp_path / "p")
    ask(layout, "echo x")
    monkeypatch.setattr(workspace, "network_drive", lambda path: True)
    found = oq.Reader().read()
    assert not found.questions and "network drive" in found.problems[0][1]


def test_an_unreadable_list_is_an_error_not_silence(tmp_path, monkeypatch):
    monkeypatch.setenv("SANDBOX_KEY_HOME", "relative")
    assert "key home" in oq.Reader().read().error


def test_a_deleted_folder_is_named_once(tmp_path):
    layout = project(tmp_path / "old")
    shutil.rmtree(layout.root)
    found = oq.Reader().read()
    assert not found.problems and found.projects == 0
    [note] = found.notes
    assert str(layout.root) in note


def test_an_entry_without_a_folder_is_reported(tmp_path):
    (home() / ("a" * 32)).mkdir(parents=True)
    assert "older haltwire" in oq.Reader().read().notes[0]


def test_a_new_setup_hides_the_old_id_not_the_project(tmp_path):
    layout = project(tmp_path / "p")
    (layout.base / "workspace_id").unlink()
    keyhome.workspace_id(layout, audit=False)
    ask(layout, "echo x")
    found = oq.Reader().read()
    assert only(found).project.id == keyhome.workspace_id(layout) and not found.problems


def test_the_old_store_of_a_replaced_worktree_is_not_a_project(tmp_path):
    (tmp_path / "auto").mkdir()
    layout = workspace.resolve_session(tmp_path / "auto")
    ask(layout, "echo x")
    os.rename(layout.base.parent, layout.base.parent.with_name("f" * 64))
    found = oq.Reader().read()
    assert not found.questions and str(layout.root) in found.notes[0]


@pytest.mark.parametrize("state", ["frozen", "unknown"])
def test_frozen_projects_are_listed_and_cannot_approve(tmp_path, monkeypatch, state):
    layout = project(tmp_path / "p")
    ask(layout, count_run())
    if state == "frozen":
        worktrees.freeze(layout, {"reason": "test"})
    else:
        monkeypatch.setattr(worktrees, "freeze_state", lambda layout: "unknown")
    found = oq.Reader().read()
    assert [p.root for p, _ in found.frozen] == [layout.root]
    assert oq.approve(only(found), "ann")["status"] == "refused"
    assert runs(layout) == 0


@pytest.mark.parametrize("content", [
    "{", "[]", '{"request_id": "other"}', '{"request_id": "x1", "root": "C:/elsewhere"}',
    '{"request_id": "x1", "root": 5}', "[" * 100_000])
def test_a_damaged_request_is_a_row_without_an_answer(tmp_path, content):
    layout = project(tmp_path / "p")
    pending(layout, "x1").write_text(content)
    found = oq.Reader().read()
    assert not found.questions and "x1 is damaged" in found.problems[0][1]


def test_a_linked_queue_is_not_followed(tmp_path):
    victim, layout = project(tmp_path / "victim"), project(tmp_path / "p")
    ask(victim, "echo x")
    shutil.rmtree(layout.pending_dir)
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(victim.pending_dir), str(layout.pending_dir))
    else:
        layout.pending_dir.symlink_to(victim.pending_dir)
    found = oq.Reader().read()
    assert only(found).project.root == victim.root
    assert found.problems[0][0].root == layout.root


# --- the binding --------------------------------------------------------------------------

def rewrite(layout, rid, **more):
    file = pending(layout, rid)
    record = json.loads(file.read_text(encoding="utf-8")) | more
    file.write_text(json.dumps(record), encoding="utf-8")


@pytest.mark.parametrize("answer", ["approve", "deny"])
@pytest.mark.parametrize("change", [
    {"command": "echo other >> other.txt"}, {"reason_code": "X"}, {"requires_dual": True}, {"described_as": "y"}])
def test_a_changed_request_is_not_answered(tmp_path, monkeypatch, answer, change):
    layout = project(tmp_path / "p")
    rid = ask(layout, count_run())
    question = only(oq.Reader().read())
    claim = EscalationQueue.claim

    def late(self, *args):  # after every earlier look, just before the claim
        monkeypatch.setattr(EscalationQueue, "claim", claim)
        rewrite(layout, rid, **change)
        return claim(self, *args)

    monkeypatch.setattr(EscalationQueue, "claim", late)
    outcome = getattr(oq, answer)(question, "ann", "no")
    assert outcome == {"status": "changed", "reason": oq.CHANGED}
    assert EscalationQueue(layout).status(rid) == "pending"
    assert runs(layout) == runs(layout, "other.txt") == 0
    again = only(oq.Reader().read())
    assert again.key != question.key and again.record | change == again.record


@pytest.mark.parametrize("answer", ["approve", "deny"])
@pytest.mark.parametrize("late", [False, True])
def test_a_replaced_project_is_not_answered(tmp_path, monkeypatch, answer, late):
    """Same path, same id, same request: only the folder is another one."""
    layout = project(tmp_path / "p")
    rid = ask(layout, count_run())
    question = only(oq.Reader().read())

    def replace():
        os.rename(layout.root, tmp_path / "away")
        shutil.copytree(tmp_path / "away", layout.root)

    if late:
        claim = EscalationQueue.claim

        def late_claim(self, *args):
            monkeypatch.setattr(EscalationQueue, "claim", claim)
            replace()
            return claim(self, *args)

        monkeypatch.setattr(EscalationQueue, "claim", late_claim)
    else:
        replace()
    outcome = getattr(oq, answer)(question, "ann", "no")
    assert outcome["status"] == ("changed" if late else "refused") and oq.REPLACED in outcome["reason"]
    assert EscalationQueue(layout).status(rid) == "pending" and runs(layout) == 0


def test_a_new_project_appears_and_a_replaced_one_is_refused_between_two_lists(tmp_path, monkeypatch):
    """The list of projects is read less often than the questions."""
    old, reader = project(tmp_path / "old"), oq.Reader()
    ask(old, count_run())
    reader.read()
    new = project(tmp_path / "new")
    ask(new, "echo new")
    os.rename(old.root, tmp_path / "away")
    shutil.copytree(tmp_path / "away", old.root)
    assert oq.approve(only(reader.read()), "ann")["status"] == "refused" and runs(old) == 0
    monkeypatch.setattr(oq, "LIST_EVERY", 0.0)
    found = reader.read()
    assert {q.project.root for q in found.questions} == {old.root, new.root}


def test_a_project_that_got_its_own_haltwire_meanwhile_is_not_answered(tmp_path):
    """The old data still exists, with the same id and folder. It no longer covers the project."""
    (tmp_path / "auto").mkdir()
    layout = workspace.resolve_session(tmp_path / "auto")
    ask(layout, count_run())
    question = only(oq.Reader().read())
    local = FolderLayout(tmp_path / "auto")
    local.ensure_dirs()
    keyhome.workspace_id(local, audit=False)
    outcome = oq.approve(question, "ann")
    assert outcome["status"] == "refused" and oq.REPLACED in outcome["reason"] and runs(layout) == 0


def test_the_same_request_id_in_two_projects(tmp_path):
    a, b = project(tmp_path / "a"), project(tmp_path / "b")
    for layout in (a, b):
        ask(layout, count_run(), request_id="same")
    found = {q.project.root: q for q in oq.Reader().read().questions}
    assert oq.approve(found[b.root], "ann")["status"] == "executed"
    assert (runs(a), runs(b)) == (0, 1)
    assert EscalationQueue(a).status("same") == "pending"


def test_two_reviewers_each_see_the_present_state(tmp_path):
    layout = project(tmp_path / "p")
    ask(layout, count_run(), requires_dual=True)
    shown = only(oq.Reader().read())
    assert oq.approve(shown, "ann")["status"] == "awaiting_second"
    # Bob still has the old picture. His yes would now run it, and he was not told.
    assert oq.approve(shown, "bob")["status"] == "changed" and runs(layout) == 0
    assert oq.approve(only(oq.Reader().read()), "ann")["status"] == "same_reviewer"
    assert oq.approve(only(oq.Reader().read()), "bob")["status"] == "executed" and runs(layout) == 1


def test_reviewer_and_signature_are_those_of_watch(tmp_path):
    from sandbox.connector.signing import verify_record

    layout = project(tmp_path / "p")
    yes, no = ask(layout, "echo 1"), ask(layout, "echo 2")
    for question in oq.Reader().read().questions:
        oq.approve(question, "ann") if question.request_id == yes else oq.deny(question, "ann", "no")
    for rid, decision in ((yes, "approved"), (no, "denied")):
        record = json.loads((layout.done_dir / f"{rid}.json").read_text(encoding="utf-8"))
        assert (record["reviewer_id"], record["decision"]) == ("ann", decision)
        assert verify_record(record)
        assert record["signer_public_key"] == keyhome.get_pinned_key(layout, "ann")


def test_a_reader_does_not_make_an_answer_lose(tmp_path):
    """Windows refuses to rename a file that another dashboard has open at that moment."""
    import threading

    layout = project(tmp_path / "p")
    rid = ask(layout, count_run())
    question = only(oq.Reader().read())
    with pending(layout, rid).open("rb") as busy:
        threading.Timer(0.3, busy.close).start()
        assert oq.approve(question, "ann")["status"] == "executed"
    assert runs(layout) == 1


# --- real parallel processes ----------------------------------------------------------------

RACER = """
import asyncio, os, sys, time
from pathlib import Path
from sandbox.connector import approval, open_questions as oq, workspace
from click.testing import CliRunner
from sandbox.cli.main import cli

kind, name, folder, ready, go, count = sys.argv[1:]
shown = {q.request_id: q for q in oq.Reader().read().questions}
layout = workspace.existing(folder)
Path(ready).write_text("x")
start = None
while start is None:
    try:
        start = float(Path(go).read_text())
    except OSError:  # not there yet, or Windows still blocks the new file
        time.sleep(0.002)
for number in range(int(count)):
    rid = f"r{number}"
    time.sleep(max(0, start + number * 0.6 - time.time()))
    if kind == "all":
        text = oq.sentence(oq.approve(shown[rid], name))[0]
    elif kind == "deny":
        text = oq.sentence(oq.deny(shown[rid], name, "no"))[0]
    elif kind == "watch":
        text = asyncio.run(approval.approve(layout, rid, name))["status"]
    else:
        text = CliRunner().invoke(cli, ["approve", rid, folder, "--reviewer", name]).output.strip()
    print(rid, "|", text.splitlines()[0], flush=True)
"""
WON = ("Approved", "executed", "Denied")
LOST = ("Already answered", "not_pending", "Could not claim")


def race(tmp_path, layout, kinds, count) -> dict[str, list[str]]:
    script = tmp_path / "racer.py"
    script.write_text(RACER)
    results: dict[str, list[str]] = {}
    for out in start_together(tmp_path, [
            [script, kind, f"rev{n}", layout.root, tmp_path / f"ready{n}", tmp_path / "go", count]
            for n, kind in enumerate(kinds)]):
        for line in out.splitlines():
            rid, _, text = line.partition(" | ")
            results.setdefault(rid, []).append(text)
    return results


CLAIMER = """
import sys, time
from pathlib import Path
from sandbox.connector.layout import FolderLayout
from sandbox.connector.queue import EscalationQueue

folder, ready, go, count = sys.argv[1:]
queue = EscalationQueue(FolderLayout(folder))
Path(ready).write_text("x")
start = None
while start is None:
    try:
        start = float(Path(go).read_text())
    except OSError:  # not there yet, or Windows still blocks the new file
        time.sleep(0.002)
for number in range(int(count)):
    while time.time() < start + number * 0.01:  # all at the same instant
        pass
    if queue.claim(f"r{number}", "x"):
        print(number, flush=True)
"""


def test_a_claim_has_one_winner(tmp_path):
    """Windows renames through an open handle: without a lock two of 100 claims had two winners."""
    layout, count = project(tmp_path / "p"), 400
    for number in range(count):
        pending(layout, f"r{number}").write_text('{"command": "x"}')
    script = tmp_path / "claimer.py"
    script.write_text(CLAIMER)
    won = [int(line) for out in start_together(
        tmp_path, [[script, layout.root, tmp_path / f"ready{n}", tmp_path / "go", count] for n in range(4)])
        for line in out.split()]
    assert sorted(won) == list(range(count))


def test_four_windows_at_once_run_the_command_once(tmp_path):
    layout, count = project(tmp_path / "p"), 8
    for number in range(count):
        ask(layout, count_run(f"ran{number}.txt"), request_id=f"r{number}")
    results = race(tmp_path, layout, ["all", "all", "watch", "cli"], count)
    for number in range(count):
        texts = results[f"r{number}"]
        assert len(texts) == 4
        assert sum(t.startswith(WON) for t in texts) == 1, texts
        assert sum(t.startswith(LOST) for t in texts) == 3, texts
        assert runs(layout, f"ran{number}.txt") == 1


def test_yes_and_no_at_once(tmp_path):
    layout, count = project(tmp_path / "p"), 8
    for number in range(count):
        ask(layout, count_run(f"ran{number}.txt"), request_id=f"r{number}")
    results = race(tmp_path, layout, ["all", "deny", "deny"], count)
    for number in range(count):
        texts = results[f"r{number}"]
        [winner] = [t for t in texts if t.startswith(WON)]
        assert sum(t.startswith(LOST) for t in texts) == 2, texts
        assert runs(layout, f"ran{number}.txt") == winner.startswith("Approved")
        done = json.loads((layout.done_dir / f"r{number}.json").read_text(encoding="utf-8"))
        assert done["decision"] == ("approved" if winner.startswith("Approved") else "denied")


def test_the_plain_watch_of_one_project_is_unchanged(tmp_path):
    import asyncio

    layout = project(tmp_path / "p")
    rid = ask(layout, count_run())
    rewrite(layout, rid, described_as="changed")
    assert asyncio.run(approve_directly(layout, rid, "ann"))["status"] == "executed"


@pytest.mark.parametrize("local", [True, False])
def test_darwin_checks_nearest_existing_folder(tmp_path, monkeypatch, local):
    calls = []
    monkeypatch.setattr(workspace.sys, "platform", "darwin")
    monkeypatch.setattr(workspace, "_darwin_local", lambda p: calls.append(p) or local)
    assert workspace.network_drive(tmp_path / "gone" / "child") is not local
    assert calls == [tmp_path]


def test_darwin_asks_about_a_folder_behind_a_link(tmp_path, monkeypatch):
    """/tmp and /var are links on every Mac: a project there is not on a network drive."""
    calls = []
    link = tmp_path / "link"
    link.mkdir()  # statfs follows a real link by itself
    monkeypatch.setattr(workspace.sys, "platform", "darwin")
    monkeypatch.setattr(workspace.stat, "S_ISDIR", lambda mode: pytest.fail("looked at the kind"))
    monkeypatch.setattr(workspace, "_darwin_local", lambda p: calls.append(p) or True)
    assert not workspace.network_drive(link)
    assert not workspace.network_drive(link / "gone")
    assert calls == [link, link]


def test_darwin_unreadable_folder_counts_as_network(tmp_path, monkeypatch):
    real = os.lstat

    def refused(path, *args, **kwargs):
        if str(path).endswith("secret"):
            raise PermissionError(13, "no", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(workspace.sys, "platform", "darwin")
    monkeypatch.setattr(workspace.os, "lstat", refused)
    monkeypatch.setattr(workspace, "_darwin_local", lambda p: pytest.fail("asked about the parent"))
    assert workspace.network_drive(tmp_path / "secret")


def test_live_questions_precede_old_ones(tmp_path):
    import time

    layout = project(tmp_path / "p")
    now = time.time()
    ids = [ask(layout, "echo x", created_at=now - age) for age in (200, 30, 90, 5)]
    retry = ask(layout, "echo retry", kind="tool_call", created_at=now - 1)
    reader = oq.Reader()
    found = reader.read()
    # The agent of a tool_call has its answer already and tries again later: nobody waits.
    assert [q.request_id for q in found.questions] == [ids[3], ids[1], retry, ids[2], ids[0]]
    assert [found.group(q) for q in found.questions[:2]] == ["now", "now"]
    assert "now" not in [found.group(q) for q in found.questions[2:]]
    policy = json.loads(layout.policy_file.read_bytes())
    layout.policy_file.write_text(json.dumps(dict(policy, escalation_timeout_seconds=0)), encoding="utf-8")
    found = reader.read()
    assert [q.request_id for q in found.questions] == [retry, ids[3], ids[1], ids[2], ids[0]]
    assert "now" not in map(found.group, found.questions)


def test_groups_follow_the_calendar_day(tmp_path, monkeypatch):
    import time

    layout = project(tmp_path / "p")
    noon = time.mktime((2026, 12, 27, 12, 0, 0, 0, 0, -1))
    monkeypatch.setattr(oq.time, "time", lambda: noon)
    ages = {"now": 10, "today": 11 * 3600, "older": 13 * 3600, "very old": 90 * 86400}
    ids = {ask(layout, "echo x", created_at=noon - age): name for name, age in ages.items()}
    broken = ask(layout, "echo x", created_at=noon - 5)
    file = layout.pending_dir / f"{broken}.json"
    file.write_text(json.dumps(json.loads(file.read_text()) | {"created_at": "yesterday"}))
    found = oq.Reader().read()
    assert [(ids.get(q.request_id, "no date"), found.group(q)) for q in found.questions] == [
        ("now", "now"), ("today", "today"), ("older", "older"), ("very old", "older"), ("no date", "older")]
    assert found.counts() == {"now": 1, "today": 1, "older": 3}


def test_a_half_read_state_is_never_shown(tmp_path, monkeypatch):
    for name in "ab":
        worktrees.freeze(project(tmp_path / name), {"reason": "test"})
    reader = oq.Reader()
    assert len(reader.read().frozen) == 2
    seen, real = [], worktrees.freeze_state

    def freeze_state(layout):
        if not seen:
            seen.append(None)
            monkeypatch.setattr(oq, "LIST_EVERY", 3600)
            seen.append(len(reader.read().frozen))  # a second look, while the first is on its way
        return real(layout)

    monkeypatch.setattr(oq, "LIST_EVERY", 0)
    monkeypatch.setattr(worktrees, "freeze_state", freeze_state)
    reader.read()
    assert seen == [None, 2]


def test_idle_look_reuses_health_but_reads_pending(tmp_path, monkeypatch):
    layout = project(tmp_path / "old")
    reader = oq.Reader()
    reader.read()
    calls = []
    freeze = worktrees.freeze_state
    monkeypatch.setattr(worktrees, "freeze_state", lambda p: calls.append(p) or freeze(p))
    rid = ask(layout, "echo one", created_at=1)
    assert only(reader.read()).request_id == rid
    path = pending(layout, rid)
    path.write_text(path.read_text().replace("echo one", "echo changed"))
    assert only(reader.read()).record["command"] == "echo changed"
    path.unlink()
    assert not reader.read().questions
    assert not calls
    layout.quarantine_flag.write_text("{}")
    (layout.state_dir / "audit_error.txt").write_text("disk full")
    monkeypatch.setattr(oq, "LIST_EVERY", 0)
    found = reader.read()
    assert found.frozen and "disk full" in found.problems[0][1]


def test_a_rewrite_with_preserved_times_reaches_the_list(tmp_path, monkeypatch):
    layout = project(tmp_path / "p")
    rid = ask(layout, "echo one", created_at=1)
    reader = oq.Reader()
    assert only(reader.read()).record["command"] == "echo one"
    path = pending(layout, rid)
    info = path.stat()
    path.write_bytes(path.read_bytes().replace(b"echo one", b"echo two"))
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    monkeypatch.setattr(oq.time, "monotonic", lambda: reader._list_at + 2)
    assert only(reader.read()).record["command"] == "echo two"
