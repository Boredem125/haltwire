"""Before, during and after the move: a refusal stays one, one question, one execution."""
import asyncio
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from sandbox.connector import approval, codex_adapter, hook_eval, machine_hook, machine_state, project_hooks
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt
from sandbox.connector.layout import FolderLayout
from sandbox.connector.queue import EscalationQueue

from .s3_fixture import machine_tree  # noqa: F401
from .s4_move_fixture import CODEX, LOCAL, SHARED, place  # noqa: F401
from .test_s3_machine_hook import event
from .test_s3_shared_hooks import command, pending, runs

REFUSED = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                  "permissionDecisionReason": "haltwire is damaged, run repair"}}


def project(agent, call, root):
    raw = json.dumps(call)
    if agent == "claude":
        return asyncio.run(hook_eval.pre_tool_use_raw(raw, FolderLayout(root)))
    shared = codex_adapter._machine_route() == "shared"
    return asyncio.run(codex_adapter._evaluate_shared(raw) if shared else codex_adapter.evaluate(raw))


def machine(agent, call, root):
    """The launcher refuses when it can't load the code (see test_s3_launcher)."""
    if machine_state.look(agent)[0] != "locked":
        return REFUSED
    return machine_hook.decide(agent, json.dumps(call).encode())


def handlers(place, agent):
    """The hooks the agent would find in its settings files now."""
    found = [project for events in project_hooks.own(place.root, agent)[0].values() if "PreToolUse" in events]
    return found + ([machine] if machine_state.look(agent)[0] != "absent" else [])


def ask_all(place, agent, call, meanwhile=lambda: None):
    hooks = handlers(place, agent)
    assert hooks, "no check at all"
    with ThreadPoolExecutor(len(hooks)) as pool:
        answers = [pool.submit(hook, agent, call, place.root) for hook in hooks]
        meanwhile()
        return [answer.result(timeout=40)["hookSpecificOutput"] for answer in answers]


def check(place, agent, session):
    """One refused call and one brokered command, seen by every hook that is installed."""
    sid = f"00000000-0000-4000-8000-00000000000{session}"
    if machine_state.look(agent)[0] == "locked":
        machine(agent, event(place.root, "SessionStart", session_id=sid), place.root)
    call = event(place.root, session_id=sid, tool_use_id="no", tool_input={"command": "haltwire init --yes ."})
    assert "deny" in [answer.get("permissionDecision") for answer in ask_all(place, agent, call)]
    layout, before = place.layout(), runs(place.root)
    assert not EscalationQueue(layout).list_pending()

    def approve():
        rec = pending(layout)
        done = asyncio.run(approval.approve(layout, rec["request_id"], approval.default_reviewer()))
        assert done["status"] == "executed"

    answers = ask_all(place, agent, command(place.root, session_id=sid, tool_use_id="yes"), approve)
    assert [a for a in answers if "exit_code: 0" in a.get("permissionDecisionReason", "")]
    assert all(a["permissionDecision"] == "deny" for a in answers)  # the output comes back in a "deny"
    assert runs(place.root) == before + 1 and not EscalationQueue(layout).list_pending()




@pytest.mark.parametrize("agent", ["claude", "codex"])
def test_before_and_after(place, agent):
    place.old()
    check(place, agent, 1)
    place.machine()
    assert handlers(place, agent) == [project, machine]
    check(place, agent, 2)
    place.init("--yes")
    assert handlers(place, agent) == [machine]
    check(place, agent, 3)


@pytest.mark.parametrize("agent", ["claude", "codex"])
@pytest.mark.parametrize("damage", ["launcher.saved", "active.json"])
def test_a_damaged_machine_hook(place, agent, damage):
    place.old()
    place.machine()
    next(rt.home().rglob(damage)).write_text("damaged")
    place.init()
    assert handlers(place, agent) == [project, machine]
    check(place, agent, 1)


@pytest.mark.parametrize("agent", ["claude", "codex"])
def test_without_an_answer_both_hooks_check(place, agent):
    place.old()
    place.machine()
    place.init()
    assert handlers(place, agent) == [project, machine]
    check(place, agent, 1)


@pytest.mark.parametrize("agent", ["claude", "codex"])
def test_interrupted_between_the_files(place, agent, monkeypatch):
    place.old()
    (place.root / SHARED).write_bytes((place.root / LOCAL).read_bytes())
    place.machine()
    real, done = project_hooks._swap, []
    stop = 1 if agent == "claude" else 2  # Claude has two files, then comes Codex's

    def crash(*args):
        if len(done) == stop:
            raise KeyboardInterrupt
        done.append(args[0])
        real(*args)

    with monkeypatch.context() as patch:
        patch.setattr(project_hooks, "_swap", crash)
        place.init("--yes", code=1)
    assert set(place.own()) == ({SHARED, CODEX} if agent == "claude" else {CODEX})
    assert handlers(place, agent) == [project, machine]
    check(place, agent, 1)
    place.init("--yes")
    assert handlers(place, agent) == [machine]
    check(place, agent, 2)


def test_a_machine_hook_that_breaks_later_refuses_until_init_brings_the_hook_back(place):
    place.old()
    place.machine()
    place.init("--yes")
    next(rt.home().rglob("active.json")).unlink()
    for agent in mi.AGENTS:
        assert handlers(place, agent) == [machine]
        call = event(place.root, tool_input={"command": "echo ok"})
        assert ask_all(place, agent, call)[0]["permissionDecision"] == "deny"
    place.init("--codex-hooks")
    assert set(place.own()) == {LOCAL, CODEX}
