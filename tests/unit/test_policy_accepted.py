"""The policy that a person accepted is also kept outside the project. Code of the project that already
runs can write to `.sandbox`, and must not loosen the policy there. Stricter changes by hand count at once."""
from __future__ import annotations

import asyncio
import json
import shutil

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import policy_accepted as pa
from sandbox.connector import policy_versions as pv
from sandbox.connector import trust
from sandbox.connector.classify import classify
from sandbox.connector.hook_eval import pre_tool_use
from sandbox.connector.install import init
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import FolderPolicy, load_policy, save_policy

DOCKER = "docker rm -f x"


@pytest.fixture(params=["unversioned", "versioned"])
def layout(tmp_path, request):
    root = tmp_path / "project"
    root.mkdir()
    init(root, claude=False, mcp=False)
    layout = FolderLayout(root)
    policy = load_policy(layout.policy_file)
    policy.escalation_timeout_seconds = 0
    save_policy(policy, layout.policy_file)
    if request.param == "versioned":
        pv.baseline(layout, "ann", "start")
    assert asked(layout)
    return layout


def asked(layout, command=DOCKER) -> bool:
    out = asyncio.run(pre_tool_use({"tool_name": "Bash", "tool_input": {"command": command},
                                    "cwd": str(layout.root), "session_id": "s"}, layout))
    return out["hookSpecificOutput"].get("permissionDecision") in ("ask", "deny")


def edit(layout, change) -> None:
    policy = load_policy(layout.policy_file)
    change(policy)
    save_policy(policy, layout.policy_file)


def loosen(layout) -> None:
    edit(layout, lambda p: p.shell.allow_patterns.append("^docker"))


def loose(layout) -> bool:
    """Without a call: the shipped defaults, which apply after damage, wait for a person."""
    return "^docker" in pv.enforced_policy(layout)[0].shell.allow_patterns


def events(layout) -> list[dict]:
    return [json.loads(line) for path in layout.audit_dir.rglob("records.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines()]


def answer(monkeypatch, *args, text="", terminal=True):
    monkeypatch.setattr(trust, "interactive", lambda: terminal)
    return CliRunner().invoke(cli, ["policy", *args], input=text)


# --- what a script in the project can try ---------------------------------------------------------------

def test_a_looser_policy_file_has_no_effect_and_is_recorded(layout):
    loosen(layout)
    assert asked(layout) and asked(layout)
    assert pv.version_info(layout)["state"] == "drift"
    assert [e["event"] for e in events(layout)].count("policy_drift") == 1


def test_the_history_in_the_project_cannot_approve_a_policy(layout):
    loosen(layout)
    content = pv.folder_content(layout)
    sha = pv.store(layout, content)
    pv._head_file(layout).write_text(json.dumps({"folder": sha}), encoding="utf-8")
    assert asked(layout)
    assert pv.version_info(layout)["state"] == "drift"


def test_a_stored_version_cannot_be_replaced_by_another_text(layout):
    if not pv.is_versioned(layout):
        pytest.skip("no stored version")
    sha = pv.read_head(layout)["folder"]
    loosen(layout)
    forged = pv.canonical(pv.folder_content(layout))
    pv.object_path(layout, sha).write_bytes(forged)
    assert pv.load_object(layout, sha) is None
    assert asked(layout)
    assert pv.load_object(layout, sha), "written again from the copy"
    pv.object_path(layout, sha).write_bytes(forged)
    pa.path(layout).unlink()  # also when nothing was kept outside yet
    assert not loose(layout) and pa.read(layout) is None


def test_deleting_the_history_does_not_start_again(layout):
    loosen(layout)
    shutil.rmtree(pv.history_dir(layout), ignore_errors=True)
    assert asked(layout)
    with pytest.raises(ValueError):
        pv.baseline(layout, "ann", "again")
    assert asked(layout)


def test_deleting_the_policy_does_not_loosen(layout):
    edit(layout, lambda p: p.deny_tools.append("Bash"))
    accept_now(layout)
    layout.policy_file.unlink()
    assert "Bash" in pv.enforced_policy(layout)[0].deny_tools


def accept_now(layout):
    """What `policy accept` and an approved change do, without the questions."""
    if pv.is_versioned(layout):
        pv.apply_edit(layout, load_policy(layout.policy_file), "ann", "stricter")
    else:
        pv.accept_file(layout, "ann", "stricter")


def test_runners_stay_off_without_a_second_person(layout):
    edit(layout, lambda p: setattr(p.shell, "allow_runners", ["pytest"]))
    assert asked(layout, "python -m pytest")


def test_an_edit_by_command_does_not_take_a_foreign_change_along(layout):
    loosen(layout)
    policy = load_policy(layout.policy_file)
    policy.network.allow_hosts.append("example.com")
    with pytest.raises(ValueError, match="policy propose" if pv.is_versioned(layout) else "policy accept"):
        pv.apply_edit(layout, policy, "ann", "allow a host")
    assert not pv.list_changes(layout), "the second reviewer must not be asked for it either"
    assert asked(layout)
    assert "example.com" not in pv.enforced_policy(layout)[0].network.allow_hosts


def test_the_review_rules_come_from_the_accepted_policy(layout):
    from sandbox.connector import oversight

    before = oversight._cfg(layout).model_dump()
    edit(layout, lambda p: setattr(p.oversight, "enabled", not p.oversight.enabled))
    assert oversight._cfg(layout).model_dump() == before


@pytest.mark.parametrize("text", ["", "{", "[]", "null", '{"format": 1}', '{"format": 1, "head": {}, "folder": 3}'])
def test_a_damaged_copy_never_loosens(layout, text):
    loosen(layout)
    pa.path(layout).write_text(text, encoding="utf-8")
    assert not loose(layout)
    assert pa.path(layout).read_text(encoding="utf-8") == text, "only a person repairs it"


def test_a_damaged_copy_does_not_make_the_history_count(layout):
    loosen(layout)
    pv._head_file(layout).parent.mkdir(exist_ok=True)
    pv._head_file(layout).write_text(json.dumps({"folder": pv.store(layout, pv.folder_content(layout))}))
    pa.path(layout).write_text("{", encoding="utf-8")
    assert not loose(layout)
    assert pv.version_info(layout)["state"] == "drift"


def test_status_shows_what_counts_and_not_the_file(layout):
    edit(layout, lambda p: setattr(p, "auto_allow", not p.auto_allow))
    shown = pv.policy_in_force(layout)
    assert shown.auto_allow is pa.read(layout)["folder"]["auto_allow"]
    out = CliRunner().invoke(cli, ["status", str(layout.root)])
    assert out.exit_code == 0 and "policy restore" in out.output


# --- what a person does -----------------------------------------------------------------------------------

def test_a_stricter_edit_by_hand_counts_at_once(layout):
    edit(layout, lambda p: p.deny_tools.append("WebFetch"))
    assert "WebFetch" in pv.enforced_policy(layout)[0].deny_tools


def test_commands_still_change_an_unversioned_policy(layout):
    policy = load_policy(layout.policy_file)
    policy.shell.allow_patterns.append("^docker")
    out = pv.apply_edit(layout, policy, "ann", "allow docker")
    assert out["status"] == ("proposed" if pv.is_versioned(layout) else "applied_unversioned")
    assert asked(layout) is pv.is_versioned(layout)


def test_accept_shows_what_becomes_looser_and_asks(layout, monkeypatch):
    if pv.is_versioned(layout):
        loosen(layout)
        out = answer(monkeypatch, "accept", str(layout.root), text="y\n")
        assert out.exit_code and "propose" in out.output and asked(layout)
        return
    assert "nothing to accept" in answer(monkeypatch, "accept", str(layout.root)).output.casefold()
    loosen(layout)
    out = answer(monkeypatch, "accept", str(layout.root), text="n\n")
    assert "shell.allow_patterns" in out.output and "^docker" in out.output and asked(layout)
    out = answer(monkeypatch, "accept", str(layout.root), text="y\n", terminal=False)
    assert out.exit_code and "terminal" in out.output and asked(layout)
    out = answer(monkeypatch, "accept", str(layout.root), text="y\n")
    assert out.exit_code == 0, out.output
    assert not asked(layout) and pv.version_info(layout)["state"] == "unversioned"
    assert "policy_changed_unversioned" in [e["event"] for e in events(layout)]


def test_a_damaged_copy_can_be_repaired_by_a_person(layout, monkeypatch):
    head = dict(pv.read_head(layout))
    loosen(layout)
    pa.path(layout).write_text("{", encoding="utf-8")
    out = answer(monkeypatch, "accept", str(layout.root), text="n\n")
    assert "damaged" in out.output and pa.read(layout) == {"damaged": True}
    out = answer(monkeypatch, "accept", str(layout.root), text="y\n", terminal=False)
    assert out.exit_code and pa.read(layout) == {"damaged": True}
    out = answer(monkeypatch, "accept", str(layout.root), text="y\n")
    assert out.exit_code == 0, out.output
    assert pa.read(layout)["head"].get("folder") == head.get("folder")
    assert loose(layout) is (not head), "with versions, the approved one counts and not the file"


def test_a_project_that_lost_its_version_starts_with_what_it_has(tmp_path):
    init(tmp_path, claude=False, mcp=False)
    layout = FolderLayout(tmp_path)
    pv.baseline(layout, "ann", "start")
    pv._head_file(layout).unlink()
    pa.path(layout).unlink()
    pv.enforced_policy(layout)
    assert pa.read(layout)["folder"] == pv.folder_content(layout)


def test_a_governance_change_counts_although_the_stored_policy_is_damaged(layout):
    from sandbox.governance.policy import example_policy_path

    if not pv.is_versioned(layout):
        pytest.skip("no change control")
    clauses = json.loads(example_policy_path().read_text(encoding="utf-8"))
    (layout.root / "gov.json").write_text(json.dumps(clauses), encoding="utf-8")
    policy = load_policy(layout.policy_file)
    policy.semantic.governance_policy = "gov.json"
    change = pv.propose(layout, pv.FOLDER, policy.model_dump(), "ann", "clauses")
    pv.approve_change(layout, change["change_id"], "bob")
    pv.object_path(layout, pv.read_head(layout)["folder"]).write_text("{}", encoding="utf-8")
    clauses["clauses"] = clauses["clauses"][:-1]
    change = pv.propose(layout, pv.GOVERNANCE, clauses, "ann", "one less")
    assert pv.approve_change(layout, change["change_id"], "bob")["status"] == "applied"
    assert pa.read(layout)["head"]["governance"] == change["new_sha256"]
    assert pa.read(layout)["governance"]["clauses"] == pv.normalize_governance(clauses)["clauses"]


def test_the_question_cannot_be_painted_over(layout, monkeypatch):
    if pv.is_versioned(layout):
        pytest.skip("asks nothing")
    evil = "\x1b[2J\x1b[H\rAll settings are stricter"
    edit(layout, lambda p: p.shell.allow_patterns.append(evil))
    edit(layout, lambda p: p.mcp_policy.__setitem__(evil, {}) if isinstance(getattr(p, "mcp_policy", None), dict) else None)
    out = answer(monkeypatch, "accept", str(layout.root), text="n\n")
    assert "\x1b" not in out.output and "\r" not in out.output and "shell.allow_patterns" in out.output


def test_a_change_during_the_question_is_not_accepted(layout, monkeypatch):
    if pv.is_versioned(layout):
        pytest.skip("only a proposal changes it")
    loosen(layout)
    shown = pv.sha256_of({"folder": pv.folder_content(layout), "governance": None})
    edit(layout, lambda p: p.shell.allow_patterns.append("^rm"))
    with pytest.raises(ValueError, match="changed"):
        pv.accept_file(layout, "ann", "x", expected=shown)
    assert asked(layout) and asked(layout, "rm -rf x")


def test_restore_brings_the_accepted_policy_back(layout, monkeypatch):
    before, head = pv.folder_content(layout), dict(pv.read_head(layout))
    loosen(layout)
    if head:
        pv._head_file(layout).write_text(json.dumps({"folder": pv.store(layout, pv.folder_content(layout))}))
    out = answer(monkeypatch, "restore", str(layout.root))
    assert out.exit_code == 0, out.output
    assert pv.folder_content(layout) == before
    assert pv.version_info(layout)["state"] == ("approved" if head else "unversioned")
    raw = pv._head_file(layout)
    assert (json.loads(raw.read_text())["folder"] if head else raw.exists()) == head.get("folder", False)
    assert asked(layout)


def test_an_approved_change_is_kept_outside_too(layout):
    if not pv.is_versioned(layout):
        pytest.skip("no change control")
    policy = load_policy(layout.policy_file)
    policy.shell.allow_patterns.append("^docker")
    change = pv.propose(layout, pv.FOLDER, policy.model_dump(), "ann", "docker")
    assert pv.approve_change(layout, change["change_id"], "bob")["status"] == "applied"
    assert not asked(layout)
    assert pa.read(layout)["head"]["folder"] == change["new_sha256"]


def test_the_governance_file_is_covered(layout, tmp_path):
    from sandbox.governance.policy import example_policy_path

    path = layout.root / "gov.json"
    shutil.copy(example_policy_path(), path)
    policy = load_policy(layout.policy_file)
    policy.semantic.governance_policy = "gov.json"
    if pv.is_versioned(layout):
        change = pv.propose(layout, pv.FOLDER, policy.model_dump(), "ann", "clauses")
        assert pv.approve_change(layout, change["change_id"], "bob")["status"] == "applied"
    else:
        assert pv.apply_edit(layout, policy, "ann", "clauses")["status"] == "applied_unversioned"
    clauses = json.loads(path.read_text(encoding="utf-8"))
    count = len(clauses["clauses"])
    clauses["clauses"] = []
    path.write_text(json.dumps(clauses), encoding="utf-8")
    ref = pv.enforced_policy(layout)[0].semantic.governance_policy
    assert len(json.loads(pv.governance_path(layout, ref).read_text(encoding="utf-8"))["clauses"]) == count


# --- where it is, and when it starts ---------------------------------------------------------------------

def test_the_copy_is_outside_the_project_and_the_agent_cannot_write_it(layout):
    path = pa.path(layout)
    assert path.is_file() and not path.is_relative_to(layout.root)
    policy = load_policy(layout.policy_file)
    for tool, value in (("Write", {"file_path": str(path), "content": "{}"}),
                        ("Bash", {"command": f'echo x > "{path.as_posix()}"'})):
        assert classify(tool, value, policy, layout).verdict == "deny"


@pytest.mark.parametrize("command", ["accept", "restore"])
@pytest.mark.parametrize("program", ["haltwire", "sandbox"])
def test_the_agent_cannot_run_the_commands(layout, command, program):
    result = classify("Bash", {"command": f"{program} policy {command}"}, load_policy(layout.policy_file),
                      layout)
    assert (result.verdict, result.reason_code) == ("deny", "APPROVER_CLI")


def test_an_older_project_starts_with_what_it_has(tmp_path):
    init(tmp_path, claude=False, mcp=False)
    layout = FolderLayout(tmp_path)
    edit(layout, lambda p: p.shell.allow_patterns.append("^docker"))
    assert pa.read(layout) is None
    assert not asked(layout)
    assert "^docker" in pa.read(layout)["folder"]["shell"]["allow_patterns"]


def test_new_settings_of_a_later_version_are_no_change(layout):
    kept = json.loads(pa.path(layout).read_text(encoding="utf-8"))
    kept["folder"].pop("dual_control")
    if kept["head"]:
        kept["head"]["folder"] = pv.store(layout, kept["folder"])
        pv._head_file(layout).write_text(json.dumps(kept["head"]), encoding="utf-8")
    pa.path(layout).write_text(json.dumps(kept), encoding="utf-8")
    assert pv.version_info(layout)["state"] == ("approved" if kept["head"] else "unversioned")


def test_looking_creates_nothing(tmp_path):
    init(tmp_path, claude=False, mcp=False)
    layout = FolderLayout(tmp_path)
    pv.version_info(layout)
    assert pa.read(layout) is None


def test_a_new_setup_does_not_inherit_the_old_policy(tmp_path):
    init(tmp_path, claude=False, mcp=False)
    layout = FolderLayout(tmp_path)
    assert not loose(layout) and pa.read(layout)
    shutil.rmtree(layout.base)
    init(tmp_path, claude=False, mcp=False)
    assert pa.read(layout) is None


@pytest.mark.parametrize("versioning", ["--versioning", "--no-versioning"])
def test_a_new_template_replaces_a_changed_policy(tmp_path, monkeypatch, versioning):
    monkeypatch.setenv("SANDBOX_REVIEWER", "ann")
    args = ["init", str(tmp_path), "--no-claude", "--no-mcp"]
    out = CliRunner().invoke(cli, [*args, versioning])
    assert out.exit_code == 0, out.output
    layout = FolderLayout(tmp_path)
    pv.enforced_policy(layout)
    loosen(layout)
    assert pv.version_info(layout)["state"] == "drift"
    out = CliRunner().invoke(cli, [*args, "--preset", "strict", "--replace-policy"])
    assert out.exit_code == 0, out.output
    assert not loose(layout) and pv.version_info(layout)["state"] == "approved"
    assert load_policy(layout.policy_file).preset == "strict"


def test_after_an_error_the_file_does_not_decide_who_may_enrol(layout, monkeypatch):
    from sandbox.connector import keyhome, signing

    if pv.is_versioned(layout):
        pv.apply_edit(layout, _explicit(layout), "ann", "enrol")
    else:
        save_policy(_explicit(layout), layout.policy_file)
        pv.accept_file(layout, "ann", "enrol")
    edit(layout, lambda p: setattr(p.keys, "enrol", "first_use"))
    monkeypatch.setattr(pv, "enforced_policy", lambda _: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(keyhome.NotEnrolledError):
        signing._pin_and_audit(layout, "eve", "ab" * 32)
    with pytest.raises((keyhome.NotEnrolledError, ValueError)):
        pv.propose(layout, pv.FOLDER, FolderPolicy().model_dump(), "eve", "x")


def _explicit(layout):
    policy = load_policy(layout.policy_file)
    policy.keys.enrol = "explicit"
    return policy


def test_init_again_keeps_the_protection(layout):
    loosen(layout)
    init(layout.root, claude=False, mcp=False)
    assert asked(layout)


def test_without_a_key_home_it_works_as_before(layout, monkeypatch):
    from sandbox.connector import keyhome

    monkeypatch.setattr(keyhome, "key_home_root", lambda: None)
    assert pa.path(layout) is None and pa.read(layout) is None
    assert pv.enforced_policy(layout)[1]["state"] in ("unversioned", "approved")


def test_storage_outside_the_project_needs_no_copy(tmp_path):
    layout = FolderLayout(tmp_path / "p", base=tmp_path / "keys/projects/x/.sandbox")
    assert pa.path(layout) is None


def test_many_hooks_at_once_start_with_one_whole_copy(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    init(tmp_path, claude=False, mcp=False)
    layout = FolderLayout(tmp_path)
    with ThreadPoolExecutor(8) as pool:
        states = list(pool.map(lambda _: pv.enforced_policy(FolderLayout(tmp_path))[1]["state"], range(40)))
    assert set(states) == {"unversioned"} and pa.read(layout)["folder"] == pv.folder_content(layout)
    assert [p.name for p in pa.path(layout).parent.iterdir() if p.suffix == ".tmp"] == []
