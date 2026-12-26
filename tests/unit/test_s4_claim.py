"""Exactly one process takes a request or a policy change, and a failed claim leaves it as it was."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from sandbox.connector import policy_versions as pv
from sandbox.connector.policy import load_policy
from sandbox.connector.queue import EscalationQueue
from tests.unit.s4w_fixture import ask, project, start_together


@pytest.fixture
def layout(tmp_path):
    return project(tmp_path / "p")


def fail_in(monkeypatch, target, name, folder, times=10**9):
    """*name* fails for a file that is read from, or moved into, *folder*."""
    real, left = getattr(target, name), [times]

    def broken(*args, **options):
        if Path(args[-1] if target is os else args[0]).parent == folder and left[0]:
            left[0] -= 1
            raise PermissionError("in use")
        return real(*args, **options)

    monkeypatch.setattr(target, name, broken)


# --- a claim that fails half way ------------------------------------------------------------

@pytest.mark.parametrize("target, name", [(Path, "read_text"), (os, "replace")], ids=["read", "write"])
def test_a_claim_that_fails_half_way_puts_the_request_back_unchanged(layout, monkeypatch, target, name):
    rid = ask(layout, "echo x")
    file, queue = layout.pending_dir / f"{rid}.json", EscalationQueue(layout)
    before = file.read_bytes()
    with monkeypatch.context() as patch:
        fail_in(patch, target, name, layout.claimed_dir)
        assert queue.claim(rid, "ann") is None
    assert file.read_bytes() == before and queue.status(rid) == "pending"
    assert not list(layout.tmp_dir.glob("*.tmp")) and not list(layout.claimed_dir.glob("*.json"))
    assert queue.claim(rid, "bob")["command"] == "echo x"


@pytest.mark.parametrize("content", ["{", "[]", "", "[" * 100_000])
def test_a_damaged_request_is_not_replaced_by_an_empty_one(layout, content):
    file = layout.pending_dir / "x1.json"
    file.write_text(content)
    assert EscalationQueue(layout).claim("x1", "ann") is None
    assert file.read_text() == content


# --- the folder of older versions --------------------------------------------------------------

def old_folder(layout):
    folder = layout.base / "pending"
    folder.mkdir(exist_ok=True)
    return folder


def test_a_request_in_both_folders_is_answered_once(layout):
    """The old copy must not be left as a second question after the first was answered."""
    queue, rid = EscalationQueue(layout), ask(layout, "echo x")
    text = (layout.pending_dir / f"{rid}.json").read_text(encoding="utf-8")
    (old_folder(layout) / f"{rid}.json").write_text(text, encoding="utf-8")
    assert queue.claim(rid, "ann")
    assert queue.claim(rid, "bob", old=True) is None  # somebody is answering it
    queue.finish(rid, {"state": "executed", "decision": "approved", "reviewer_id": "ann"})
    assert queue.claim(rid, "bob", old=True) is None  # and now it is done
    assert (old_folder(layout) / f"{rid}.json").read_text(encoding="utf-8") == text


def test_a_failed_claim_goes_back_to_the_old_folder(layout, monkeypatch):
    file = old_folder(layout) / "x1.json"
    file.write_text('{"request_id": "x1"}')
    with monkeypatch.context() as patch:
        fail_in(patch, os, "replace", layout.claimed_dir)
        assert EscalationQueue(layout).claim("x1", "ann", old=True) is None
    assert file.exists() and not (layout.pending_dir / "x1.json").exists()
    assert EscalationQueue(layout).claim("x1", "ann", old=True)["request_id"] == "x1"


# --- policy changes -----------------------------------------------------------------------------

def proposal(layout, more=1) -> str:
    if not versions(layout):
        pv.baseline(layout, "alice", "start")
    policy = load_policy(layout.policy_file)
    policy.escalation_timeout_seconds += more
    return pv.propose(layout, pv.FOLDER, pv.folder_content(layout) | {
        "escalation_timeout_seconds": policy.escalation_timeout_seconds}, "alice", "test")["change_id"]


APPROVER = """
import sys, time
from pathlib import Path
from sandbox.connector import policy_versions as pv
from sandbox.connector.layout import FolderLayout

name, folder, ready, go = sys.argv[1:]
work = [(FolderLayout(p), (p / "id").read_text()) for p in sorted(Path(folder).iterdir())]
Path(ready).write_text("x")
start = None
while start is None:
    try:
        start = float(Path(go).read_text())
    except OSError:  # not there yet, or Windows still blocks the new file
        time.sleep(0.002)
for number, (layout, change) in enumerate(work):
    while time.time() < start + number * 0.25:
        pass
    print(number, pv.approve_change(layout, change, name)["status"], flush=True)
"""


def versions(layout) -> int:
    return len([e for e in pv.read_log(layout) if e["kind"] == pv.FOLDER])


def test_a_policy_change_is_applied_by_one_of_four_processes(tmp_path):
    layouts = [project(tmp_path / "all" / f"{n:03}") for n in range(40)]
    for layout in layouts:
        (layout.root / "id").write_text(proposal(layout))
    before = [versions(layout) for layout in layouts]
    script = tmp_path / "approver.py"
    script.write_text(APPROVER)
    outputs = start_together(tmp_path, [
        [script, f"rev{n}", tmp_path / "all", tmp_path / f"ready{n}", tmp_path / "go"] for n in range(4)])
    applied = [line.split()[0] for out in outputs for line in out.splitlines() if line.endswith(" applied")]
    assert sorted(map(int, applied)) == list(range(len(layouts)))
    assert [versions(layout) for layout in layouts] == [n + 1 for n in before]


@pytest.mark.parametrize("second", ["approve", "reject"])
def test_a_change_that_was_decided_meanwhile_is_not_decided_again(layout, monkeypatch, second):
    """The second reviewer read it while it was open, then the first one finished."""
    change, name = proposal(layout), {"approve": "load_object", "reject": "load_change"}[second]
    before, load = versions(layout), getattr(pv, name)

    def slow(*args):
        found = load(*args)
        monkeypatch.setattr(pv, name, load)
        assert pv.approve_change(layout, change, "bob")["status"] == "applied"
        return found

    monkeypatch.setattr(pv, name, slow)
    if second == "approve":
        assert pv.approve_change(layout, change, "carol")["status"] == "not_open"
    else:
        assert pv.reject_change(layout, change, "carol", "no") is False
    stored = pv.load_change(layout, change)
    assert (stored["status"], stored["approved_by"]) == ("approved", "bob") and versions(layout) == before + 1
    assert not list(pv._changes_dir(layout).glob("*.claimed"))


def test_of_two_changes_on_the_same_version_only_the_first_is_applied(layout, monkeypatch):
    """The second one was checked against the version in use, then the first one was applied."""
    first, second = proposal(layout), proposal(layout, more=2)
    before, load = versions(layout), pv.load_object

    def slow(*args):
        found = load(*args)
        monkeypatch.setattr(pv, "load_object", load)
        assert pv.approve_change(layout, first, "bob")["status"] == "applied"
        return found

    monkeypatch.setattr(pv, "load_object", slow)
    assert pv.approve_change(layout, second, "carol")["status"] == "stale"
    assert versions(layout) == before + 1 and pv.load_change(layout, second)["status"] == "open"
    assert pv.enforced_policy(layout)[0].escalation_timeout_seconds == load(
        layout, pv.load_change(layout, first)["new_sha256"])["escalation_timeout_seconds"]


def test_two_changes_on_the_same_version_from_two_processes(tmp_path):
    layouts = [project(tmp_path / "all" / f"{n:03}") for n in range(20)]
    for layout in layouts:
        for n in range(2):
            (layout.root / f"id{n}").write_text(proposal(layout, more=n + 1))
    before, script = [versions(layout) for layout in layouts], tmp_path / "approver.py"
    script.write_text(APPROVER.replace('p / "id"', 'p / f"id{name[-1]}"').replace("0.25", "0.4"))
    outputs = start_together(tmp_path, [
        [script, f"rev{n}", tmp_path / "all", tmp_path / f"ready{n}", tmp_path / "go"] for n in range(2)])
    results = [sorted(line.split()[1] for out in outputs for line in out.splitlines()
                      if line.split()[0] == str(number)) for number in range(len(layouts))]
    assert results == [["applied", "stale"]] * len(layouts)
    assert [versions(layout) for layout in layouts] == [n + 1 for n in before]


def test_a_change_stays_open_while_another_one_is_applied(layout, monkeypatch):
    from sandbox.connector import workspace

    change = proposal(layout)
    real = workspace.exclusive

    def busy(path):
        if path.name == "apply.lock":
            raise OSError("Resource deadlock avoided")
        return real(path)

    with monkeypatch.context() as patch:
        patch.setattr(workspace, "exclusive", busy)
        assert pv.approve_change(layout, change, "bob")["status"] == "busy"
    assert pv.approve_change(layout, change, "bob")["status"] == "applied"


def test_a_rejected_change_cannot_be_approved(layout):
    change = proposal(layout)
    assert pv.reject_change(layout, change, "bob", "no") is True
    assert pv.approve_change(layout, change, "carol")["status"] == "not_open"
    assert json.loads(pv._change_path(layout, change).read_text())["status"] == "rejected"


@pytest.mark.parametrize("stage", ["reject", "sign", "receipt", "list"])
def test_review_decision_write_failure(layout, monkeypatch, stage):
    from sandbox.connector import signing

    cid = proposal(layout)
    path = pv._change_path(layout, cid)
    before, count = path.read_bytes(), versions(layout)
    reason = "" if stage == "list" else "fine"
    replace = os.replace

    def fail(source, target):
        if Path(target) == path:
            raise PermissionError("busy")
        replace(source, target)

    def unavailable(*args, **kwargs):
        raise PermissionError("busy")

    with monkeypatch.context() as patch:
        if stage == "sign":
            patch.setattr(signing, "sign_approval", unavailable)
        else:
            patch.setattr(os, "replace", fail)
        with pytest.raises(PermissionError):
            if stage == "reject":
                pv.reject_change(layout, cid, "bob", "no")
            else:
                pv.approve_change(layout, cid, "bob", reason)
    if stage in ("reject", "sign"):
        assert path.exists() and path.read_bytes() == before
        assert versions(layout) == count
    else:
        if stage == "list":
            assert len(pv.list_changes(layout, "approved")) == 1
        stored = pv.load_change(layout, cid)
        assert stored and stored["status"] == "approved" and pv.verify_change(stored)
        assert stored["approved_by"] == "bob" and stored["approval_reason"] == reason
        assert pv.approve_change(layout, cid, "carol")["status"] == "not_open"
        assert versions(layout) == count + 1
    assert not path.with_suffix(".claimed").exists()


@pytest.mark.parametrize("times", [2, 100])
def test_review_release_retries_or_reports_failure(layout, monkeypatch, times):
    queue = EscalationQueue(layout)
    rid = ask(layout, "echo x")
    record = queue.claim(rid, "ann")
    fail_in(monkeypatch, os, "replace", layout.pending_dir, times)
    if times == 2:
        queue.release(rid, record)
        assert queue.status(rid) == "pending"
    else:
        with pytest.raises(OSError, match="claimed"):
            queue.release(rid, record)
        assert queue.status(rid) == "claimed"


def test_review_done_claim_is_not_a_question(layout, monkeypatch):
    from sandbox.connector import worktree_adopt

    rid = ask(layout, "echo x")
    queue = EscalationQueue(layout)
    queue.claim(rid, "ann")
    with monkeypatch.context() as patch:
        fail_in(patch, Path, "unlink", layout.claimed_dir)
        queue.finish(rid, {"decision": "denied", "reviewer_id": "ann"})
    assert (layout.claimed_dir / f"{rid}.json").exists()
    worktree_adopt._check_questions(layout.root, layout, layout)
    (layout.done_dir / f"{rid}.json").write_text("{}")
    with pytest.raises(worktree_adopt.Refused):
        worktree_adopt._check_questions(layout.root, layout, layout)


def test_review_head_write_failure_is_not_committed(layout, monkeypatch):
    cid = proposal(layout)
    path = pv._change_path(layout, cid)
    before, policy, count = path.read_bytes(), layout.policy_file.read_bytes(), versions(layout)
    replace = os.replace

    def fail(source, target):
        if Path(target) == pv._head_file(layout):
            raise PermissionError("busy")
        replace(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail)
        with pytest.raises(PermissionError):
            pv.approve_change(layout, cid, "bob")
    assert path.exists() and path.read_bytes() == before
    assert layout.policy_file.read_bytes() == policy
    assert pv.approve_change(layout, cid, "bob")["status"] == "applied"
    assert versions(layout) == count + 1


def test_review_reader_leaves_a_live_claim_alone(layout):
    from sandbox.connector.workspace import exclusive

    cid = proposal(layout)
    path = pv._change_path(layout, cid)
    pending = path.with_suffix(".claimed")
    with exclusive(path.with_name("apply.lock")):
        path.rename(pending)
        assert pv.load_change(layout, cid) is None and not pv.list_changes(layout)
        assert pending.exists()
    assert pv.load_change(layout, cid)["status"] == "open"


# --- a decision that can't be finished is said, not lost ------------------------------------

@pytest.mark.parametrize("answer", ["approve", "deny", "command"])
def test_a_request_that_stays_claimed_is_reported(layout, monkeypatch, answer):
    import asyncio

    from sandbox.connector import approval, open_questions as oq

    rid = ask(layout, "echo x")
    fail_in(monkeypatch, os, "replace", layout.pending_dir)
    if answer == "command":
        outcome = asyncio.run(approval.approve(layout, rid, "ann", check=lambda record: "other request"))
    else:
        question = next(q for q in oq.waiting(oq.one_project(layout)) if q.request_id == rid)
        monkeypatch.setattr(oq, "_fault", lambda *args, seen=[]: "" if not seen and not seen.append(1) else "other")
        outcome = getattr(oq, answer)(question, "ann", "no")
    assert outcome["status"] == "refused" and "still claimed" in outcome["reason"]


def stuck(layout) -> str:
    """A claimed change, while the policy log can't be read."""
    change = proposal(layout)
    path = pv._change_path(layout, change)
    path.rename(path.with_suffix(".claimed"))
    pv._log_file(layout).write_text("{cut off", encoding="utf-8")
    return change


def test_a_stuck_change_is_listed_and_blocks_adoption(layout):
    from click.testing import CliRunner

    from sandbox.cli.connector_cmds import policy_changes
    from sandbox.connector import worktree_adopt

    change = stuck(layout)
    assert pv.list_changes(layout) == [] and pv.unfinished_changes(layout) == [change]
    out = CliRunner().invoke(policy_changes, [str(layout.root)])
    assert out.exit_code == 0 and change in out.output and "not finished" in out.output
    with pytest.raises(worktree_adopt.Refused, match="policy change"):
        worktree_adopt._check_questions(layout.root, layout, layout)


@pytest.mark.parametrize("command", ["approve-change", "reject-change"])
def test_a_policy_decision_that_fails_gives_a_message(layout, monkeypatch, command):
    from click.testing import CliRunner

    from sandbox.cli.connector_cmds import policy_group

    change = proposal(layout)
    fail_in(monkeypatch, os, "replace", pv._change_path(layout, change).parent)
    out = CliRunner().invoke(policy_group, [command, change, str(layout.root), "--reviewer", "bob", "--reason", "no"])
    assert out.exit_code == 1 and isinstance(out.exception, SystemExit)
    assert "in use" in out.output and "policy changes" in out.output
