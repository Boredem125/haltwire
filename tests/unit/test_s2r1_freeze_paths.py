"""A freeze must hold everywhere: held commands, remote approvals, the watch screen, busy locks."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd
from sandbox.connector import approval, keyhome, tripwire, workspace, worktrees


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-c",
         "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
         "-C", str(root), *map(str, args)],
        input=data, capture_output=True, check=True, timeout=20,
    ).stdout


def repo(root):
    root.mkdir()
    git(root, "init", "-q")
    git(root, "fast-import", "--quiet", data=(
        b"commit refs/heads/main\ncommitter Test <t@local> 1000000000 +0000\n"
        b"data 4\ntest\n\ndone\n"))
    git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    return root


def init(root):
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        out = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp",
                                             "--no-canaries"])
    assert out.exit_code == 0, out.output


def start(root, sid="parent", source="startup"):
    from sandbox.connector.sessions import resolve_event
    return resolve_event("codex", {"hook_event_name": "SessionStart",
                                    "source": source, "cwd": str(root),
                                    "session_id": sid})


def _add(main, name):
    path = main.parent / name
    git(main, "worktree", "add", "--detach", path, "HEAD")
    return path


def _pin(layout, reviewer="bob"):
    from sandbox.connector.signing import ensure_signing_key
    keyhome.write_pin(layout, reviewer, ensure_signing_key(layout, reviewer))


@pytest.fixture
def family(tmp_path):
    """Main plus two worktrees, with sessions resolved to register the group."""
    main = repo(tmp_path / "main")
    left = _add(main, "left")
    right = _add(main, "right")
    workspace.resolve_session(main)
    workspace.resolve_session(left)
    workspace.resolve_session(right)
    return main, left, right


# ---------------------------------------------------------------------------
# A held command that writes a file when it runs. The project has no init, so
# the real shells are found and the command is held instead of refused.
# ---------------------------------------------------------------------------

def _hold_copy(root, sid):
    """Hold a curl command that copies a local file. Return (layout, id, output file)."""
    from sandbox.connector import sessions

    source, out = root / "source.txt", root / "copied.txt"
    source.write_text("it ran", encoding="utf-8")
    # In Windows PowerShell plain "curl" is an alias of another command.
    curl = "curl.exe" if os.name == "nt" else "curl"
    command = f"{curl} -s {source.as_uri()} -o copied.txt"

    async def go():
        event = {"hook_event_name": "PreToolUse", "cwd": str(root), "session_id": sid,
                 "tool_name": "Bash", "tool_input": {"command": command}}
        task = asyncio.create_task(sessions.pre_tool_use("codex", event))
        layout = workspace.existing(root)
        held = []
        for _ in range(100):
            await asyncio.sleep(0.1)
            held = list(layout.pending_dir.glob("*.json")) if layout.pending_dir.exists() else []
            if held or task.done():
                break
        assert held, f"the command was not held: {task.result() if task.done() else 'timeout'}"
        text = held[0].read_text(encoding="utf-8")
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        held[0].write_text(text, encoding="utf-8")  # cancelling may withdraw the request
        return layout, json.loads(text)["request_id"], out

    return asyncio.run(go())


def _make_unknown(main, worktree):
    """Freeze the group, then lose its folder: the worktree cannot know its state."""
    worktrees.freeze(workspace.existing(main), {"reason": "t"})
    shutil.rmtree(worktrees.family(workspace.existing(worktree)))


class TestHeldCommandAfterFreeze:
    """A command that was held before a freeze must not run after it."""

    @pytest.fixture
    def tmp_path(self, tmp_path_factory):
        # The default folder repeats the test name, and a path that contains
        # "approve" makes the hook refuse the command instead of holding it.
        return tmp_path_factory.mktemp("held")

    def _project(self, tmp_path):
        main = repo(tmp_path / "main")
        _pin(start(main, "m0"))
        return main

    def _worktree(self, tmp_path):
        main = repo(tmp_path / "main")
        start(main, "m0")
        worktree = _add(main, "tree")
        _pin(start(worktree, "w0"))
        return main, worktree

    def test_approve_runs_the_command_when_clear(self, tmp_path):
        layout, rid, out = _hold_copy(self._project(tmp_path), "m0")
        assert asyncio.run(approval.approve(layout, rid, "bob"))["status"] == "executed"
        assert out.read_text(encoding="utf-8") == "it ran"

    def test_approve_refuses_when_frozen(self, tmp_path):
        layout, rid, out = _hold_copy(self._project(tmp_path), "m0")
        worktrees.freeze(layout, {"reason": "t"})
        result = asyncio.run(approval.approve(layout, rid, "bob"))
        assert result == {"status": "refused",
                          "reason": "Workspace is frozen. Run haltwire unfreeze first."}
        assert not out.exists()

    def test_approve_refuses_when_unknown(self, tmp_path):
        main, worktree = self._worktree(tmp_path)
        layout, rid, out = _hold_copy(worktree, "w0")
        _make_unknown(main, worktree)
        assert worktrees.freeze_state(layout) == "unknown"
        # A layout opened before the group folder was lost has no Git problem.
        result = asyncio.run(approval.approve(layout, rid, "bob"))
        assert result == {"status": "refused",
                          "reason": "Cannot validate haltwire data for this project."}
        assert not out.exists()

    def _claim(self, layout, rid):
        from sandbox.connector.queue import EscalationQueue
        record = EscalationQueue(layout).claim(rid, "bob")
        assert record is not None
        return record

    def test_broker_runs_the_command_when_clear(self, tmp_path):
        from sandbox.connector.broker import FolderBroker
        layout, rid, out = _hold_copy(self._project(tmp_path), "m0")
        result = asyncio.run(FolderBroker(layout=layout).execute(self._claim(layout, rid), "bob"))
        assert result["exit_code"] == 0, result
        assert out.read_text(encoding="utf-8") == "it ran"

    def test_broker_refuses_when_frozen(self, tmp_path):
        from sandbox.connector.broker import FolderBroker
        layout, rid, out = _hold_copy(self._project(tmp_path), "m0")
        record = self._claim(layout, rid)
        worktrees.freeze(layout, {"reason": "t"})
        result = asyncio.run(FolderBroker(layout=layout).execute(record, "bob"))
        assert result["decision"] == "refused"
        assert result["reason"] == "Project frozen or approval session, worktree or policy changed."
        assert not out.exists()

    def test_broker_refuses_when_unknown(self, tmp_path):
        from sandbox.connector.broker import FolderBroker
        main, worktree = self._worktree(tmp_path)
        layout, rid, out = _hold_copy(worktree, "w0")
        record = self._claim(layout, rid)
        _make_unknown(main, worktree)
        result = asyncio.run(FolderBroker(layout=layout).execute(record, "bob"))
        assert result["decision"] == "refused"
        assert not out.exists()


# ===================================================================
# Remote approvals: a managed, joined worktree whose main project moved away
# ===================================================================

class TestRemoteApprovalAfterMainMoved:
    """The layout comes from workspace.existing; nothing sets git_problem by hand."""

    @pytest.fixture
    def managed(self, tmp_path, monkeypatch):
        from sandbox.connector import trust
        from tests.security import test_m2_t12_remote as remote

        main = tmp_path / "main"

        def joined_worktree(path):
            repo(main)
            git(main, "worktree", "add", "--detach", path, "HEAD")
            for root in (main, path):  # without the init() helper, which records no shells
                out = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp",
                                                    "--no-canaries"])
                assert out.exit_code == 0, out.output
            start(main, "m0")
            start(path, "w0")
            return workspace.existing(path)

        monkeypatch.setattr(remote, "_ws", joined_worktree)
        bob, carol = remote._keygen(), remote._keygen()
        ctx = remote._setup_managed_workspace(
            tmp_path, monkeypatch,
            approver_sks=[(*bob, "user-bob", "cli"), (*carol, "user-carol", "cli")])
        trust.record(ctx["lay"])  # the helper replaced workspace_id
        return ctx, main, ctx["lay"].root, bob, carol

    def _request(self, layout, rid):
        """A pending request, bound to its worktree as the queue does it."""
        from sandbox.connector.sessions import bind_request
        from tests.security.test_m2_t12_remote import _create_pending_request
        record = _create_pending_request(layout, rid)
        record["kind"] = "command"  # what a held command really has
        bind_request(layout, record)
        for folder in (layout.pending_dir, layout.root / ".sandbox" / "pending"):
            (folder / f"{rid}.json").write_text(json.dumps(record), encoding="utf-8")
        return record

    def _approve(self, managed, layout, record):
        from tests.security.test_m2_t12b_review import _approvals
        ctx, _main, _root, bob, carol = managed
        records = _approvals(ctx, record, record["request_id"],
                             (bob[0], "user-bob"), (carol[0], "user-carol"))
        return asyncio.run(approval.apply_external(
            layout, record["request_id"], records, clock=time.time))

    def _move_main(self, managed):
        _ctx, main, root, _bob, _carol = managed
        main.rename(main.with_name("moved"))
        layout = workspace.existing(root)
        assert layout.git_problem
        return layout

    def test_approval_is_accepted_before_the_move(self, managed):
        layout = workspace.existing(managed[2])
        assert not layout.git_problem
        assert worktrees.family(layout) is not None
        result = self._approve(managed, layout, self._request(layout, "r1"))
        assert result["status"] == "executed", result.get("result", result).get("reason")

    def test_approval_is_refused_after_the_move(self, managed):
        record = self._request(workspace.existing(managed[2]), "r2")
        result = self._approve(managed, self._move_main(managed), record)
        assert result["status"] == "refused"
        assert result["reason"] == ("Git worktree problem prevents approval. "
                                    "Resolve the Git problem before approving.")

    def test_deny_is_applied_after_the_move(self, managed):
        from tests.security.test_m2_t12_remote import _make_remote_deny
        ctx, _main, _root, _bob, carol = managed
        record = self._request(workspace.existing(managed[2]), "r3")
        layout = self._move_main(managed)
        deny = _make_remote_deny(carol[0], request_id="r3", command=record["command"],
                                 fingerprint=record["fingerprint"],
                                 policy_sequence=ctx["policy_sequence"], user_id="user-carol")
        result = asyncio.run(approval.apply_external(layout, "r3", [deny], clock=time.time))
        assert result["status"] == "denied", result


# ===================================================================
# The watch screen
# ===================================================================

class TestTuiUnfreeze:
    """Test the TUI's unfreeze dialog outcomes without a terminal."""

    @staticmethod
    def _get_unfreeze_method():
        """Get the raw _do_unfreeze method and the app class."""
        from sandbox.tui import app as A
        for v in vars(A).values():
            if isinstance(v, type) and "_do_unfreeze" in v.__dict__:
                raw = v.__dict__["_do_unfreeze"]
                return getattr(raw, "__wrapped__", raw), v
        raise RuntimeError("Cannot find _do_unfreeze in app module")

    @staticmethod
    def _make_fake(layout, raw_do_unfreeze=None):
        """Build a fake screen that records messages and push_screen calls."""
        _raw = raw_do_unfreeze

        class Fake:
            _layout = layout
            msgs = []
            _unfreeze_snap = None
            _pushed = []

            def notify(self, msg, **kw):
                Fake.msgs.append(msg)

            def _do_refresh(self):
                pass

            def push_screen(self, screen, callback=None):
                Fake._pushed.append((screen, callback))

            def _handle_unfreeze(self, reviewer):
                if not reviewer:
                    return
                if _raw:
                    _raw(self, reviewer, self._unfreeze_snap)

            app = type("X", (), {
                "call_from_thread": staticmethod(lambda f, *a, **k: f(*a, **k)),
            })()
        return Fake

    def test_solo_clear_unfreezes(self, tmp_path):
        """A solo project outside a group: unfreeze clears the freeze."""
        main = repo(tmp_path / "solo")
        init(main)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "test_solo"})

        raw, _cls = self._get_unfreeze_method()
        Fake = self._make_fake(la)
        Fake.msgs.clear()
        raw(Fake(), "bob")

        la2 = workspace.existing(main)
        assert worktrees.freeze_state(la2) == "clear"
        assert any("Unfrozen by bob" in m for m in Fake.msgs), (
            f"Expected 'Unfrozen by bob': {Fake.msgs}")

    def test_group_refused_with_terminal_message(self, tmp_path):
        """A group project: TUI refuses with a message about the terminal."""
        main = repo(tmp_path / "gmain")
        wt = _add(main, "gwt")
        workspace.resolve_session(main)
        workspace.resolve_session(wt)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "test_group"})

        raw, _cls = self._get_unfreeze_method()
        Fake = self._make_fake(la)
        Fake.msgs.clear()
        raw(Fake(), "bob")

        assert worktrees.freeze_state(workspace.existing(main)) != "clear"
        assert any("terminal" in m.lower() for m in Fake.msgs), (
            f"Expected 'terminal': {Fake.msgs}")

    def test_unknown_state_error_message(self, tmp_path):
        """Unknown freeze state: error message, nothing changed."""
        main = repo(tmp_path / "umain")
        wt = _add(main, "uwt")
        workspace.resolve_session(main)
        workspace.resolve_session(wt)
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        group = worktrees.family(workspace.existing(wt))
        shutil.rmtree(group)
        la = workspace.existing(wt)
        (la.state_dir / "quarantine.json").unlink(missing_ok=True)
        (la.base / "tripwire_stop").unlink(missing_ok=True)
        assert worktrees.freeze_state(la) == "unknown"

        raw, _cls = self._get_unfreeze_method()
        Fake = self._make_fake(la)
        Fake.msgs.clear()
        raw(Fake(), "bob")

        assert any("Freeze state unknown" in m for m in Fake.msgs), (
            f"Expected 'Freeze state unknown': {Fake.msgs}")

    def test_second_freeze_via_action_unfreeze(self, tmp_path):
        """Second freeze arrives after action_unfreeze opens the dialog,
        before the person confirms.

        Calls action_unfreeze on the fake (records push_screen), injects a
        new freeze, then calls the callback that push_screen received.
        """
        main = repo(tmp_path / "sf2")
        init(main)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "first"})

        raw, AppCls = self._get_unfreeze_method()
        Fake = self._make_fake(la, raw_do_unfreeze=raw)
        Fake.msgs.clear()
        Fake._pushed.clear()

        # action_unfreeze takes the snapshot and calls push_screen
        fake_inst = Fake()
        AppCls.action_unfreeze(fake_inst)
        assert Fake._pushed, "action_unfreeze must call push_screen"
        _screen, callback = Fake._pushed[0]

        # Inject a second freeze between dialog open and confirm
        worktrees.freeze(la, {"reason": "second_freeze_injected"})

        # Person confirms: the callback is _handle_unfreeze with the
        # snapshot from before the second freeze.
        callback("bob")

        assert worktrees.freeze_state(workspace.existing(main)) == "frozen", (
            "Second freeze must survive the unfreeze")
        assert not any("Unfrozen by bob" in m for m in Fake.msgs), (
            f"Must not say 'Unfrozen by bob': {Fake.msgs}")

    def test_second_freeze_during_audit_write(self, tmp_path):
        """Second freeze injected during the audit append (separate test)."""
        main = repo(tmp_path / "sfa")
        init(main)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "first"})

        from sandbox.connector.audit import FolderAudit
        orig = FolderAudit.append

        def inject_second_freeze(self_audit, record):
            orig(self_audit, record)
            if record.get("event") == "unfreeze":
                local = la.state_dir / "quarantine.json"
                local.parent.mkdir(parents=True, exist_ok=True)
                worktrees.write_json(local, {"reason": "second",
                                              "generation": "new_gen"})

        raw, _cls = self._get_unfreeze_method()
        Fake = self._make_fake(la)
        Fake.msgs.clear()

        with patch.object(FolderAudit, "append", inject_second_freeze):
            raw(Fake(), "bob")

        assert worktrees.freeze_state(workspace.existing(main)) == "frozen"
        assert not any("Unfrozen by bob" in m for m in Fake.msgs), (
            f"Must not say 'Unfrozen by bob': {Fake.msgs}")

    def test_lock_timeout(self, tmp_path):
        """A lock timeout: error message, stays frozen."""
        main = repo(tmp_path / "lt")
        init(main)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "test"})

        def no_lock(layout):
            raise OSError(36, "lock timeout")

        raw, _cls = self._get_unfreeze_method()
        Fake = self._make_fake(la)
        Fake.msgs.clear()

        with patch.object(worktrees, "freeze_lock", no_lock):
            raw(Fake(), "bob")

        assert worktrees.freeze_state(workspace.existing(main)) == "frozen"
        assert any("lock" in m.lower() for m in Fake.msgs), (
            f"Expected 'lock' in message: {Fake.msgs}")


# ===================================================================
# A real second process holds a lock
# ===================================================================

_LOCK_SCRIPT = """\
import sys, os
sys.path.insert(0, os.environ["_SRCP"])
from sandbox.connector.workspace import exclusive
with exclusive(__import__("pathlib").Path(sys.argv[1])):
    sys.stdout.write("LOCKED\\n")
    sys.stdout.flush()
    sys.stdin.readline()
"""


class TestRealProcessLockContention:
    """Real subprocess holding membership.lock or reviewers.lock."""

    @contextmanager
    def _subprocess_lock(self, lock_path, src_path):
        """Start a subprocess that holds *lock_path*, yield, then release."""
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("CLAUDE") and k != "_SRCP"}
        env["_SRCP"] = str(src_path)
        env["SANDBOX_KEY_HOME"] = os.environ.get("SANDBOX_KEY_HOME", "")
        proc = subprocess.Popen(
            [sys.executable, "-c", _LOCK_SCRIPT, str(lock_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, text=True)
        try:
            line = proc.stdout.readline().strip()
            assert line == "LOCKED", f"subprocess did not acquire lock: {line}"
            yield proc
        finally:
            proc.stdin.close()
            proc.wait(timeout=10)

    def test_decoy_hit_while_membership_locked(self, tmp_path):
        """A decoy-path access through the hook is denied and the project
        is frozen, all while a real subprocess holds membership.lock."""
        main = repo(tmp_path / "lm")
        init(main)
        la = start(main, "lm0")
        canaries = tripwire.mint("lm0")
        tripwire.plant(main, canaries)
        state = la.state_dir / "canaries.json"
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text(json.dumps(canaries), encoding="utf-8")

        from sandbox.connector.worktrees import _registry
        lock_path = _registry() / "membership.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        src_path = Path(workspace.__file__).parent.parent.parent

        with self._subprocess_lock(lock_path, src_path):
            from sandbox.connector import hook_eval
            payload = {"tool_name": "Read",
                       "tool_input": {"file_path": str(main / ".aws/credentials.bak")},
                       "cwd": str(main), "session_id": "lm0",
                       "hook_event_name": "PreToolUse"}
            r = asyncio.run(hook_eval.pre_tool_use(payload,
                                                    workspace.existing(main)))
            decision = r["hookSpecificOutput"]["permissionDecision"]
            assert decision == "deny"
            assert tripwire.is_quarantined(workspace.existing(main))

            payload2 = {"tool_name": "Bash",
                        "tool_input": {"command": "echo after"},
                        "cwd": str(main), "session_id": "lm0",
                        "hook_event_name": "PreToolUse"}
            r2 = asyncio.run(hook_eval.pre_tool_use(payload2,
                                                     workspace.existing(main)))
            assert r2["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_approve_refused_while_reviewers_locked(self, family):
        """approve() returns 'refused' when a real subprocess holds
        reviewers.lock, and the request is still pending."""
        main, left, right = family
        la = start(main, "rv0")
        _pin(la)

        pending = la.pending_dir / "req-rv.json"
        pending.parent.mkdir(parents=True, exist_ok=True)
        pending.write_text(json.dumps({
            "request_id": "req-rv", "command": "echo ok",
            "kind": "command", "trigger": ["shell"],
            "reason_code": "ESCALATED",
            "risk": {"score": 50, "band": "medium"},
        }), encoding="utf-8")

        from sandbox.connector.workspace import storage
        lock_path = storage(la.root) / "reviewers.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        src_path = Path(workspace.__file__).parent.parent.parent

        with self._subprocess_lock(lock_path, src_path):
            result = asyncio.run(approval.approve(la, "req-rv", "bob"))
            assert result["status"] == "refused"
            assert result["reason"].startswith("Cannot acquire reviewer lock:")
        assert pending.exists(), "pending file must still exist"
