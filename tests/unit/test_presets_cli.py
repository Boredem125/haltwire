"""`haltwire init --preset` and `--replace-policy`."""
from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import keyhome
from sandbox.connector import policy_versions as pv
from sandbox.connector.audit import FolderAudit
from sandbox.connector.layout import FolderLayout
from sandbox.connector.memory import DecisionMemory
from sandbox.connector.policy import load_policy


@pytest.fixture(autouse=True)
def _me(monkeypatch):
    monkeypatch.setenv("SANDBOX_REVIEWER", "alice")


def _run(*args):
    return CliRunner().invoke(cli, [str(a) for a in args])


def _init(path, *args):
    return _run("init", path, "--no-mcp", "--no-canaries", *args)


def _events(layout):
    sid = json.loads(layout.session_file.read_text(encoding="utf-8"))["session_id"]
    return [r["event"] for r in FolderAudit(layout.audit_dir, sid).list_records()]


def test_a_new_folder_gets_solo(tmp_path):
    out = _init(tmp_path)
    assert out.exit_code == 0 and "template: solo" in out.output, out.output
    policy = load_policy(FolderLayout(tmp_path).policy_file)
    assert policy.preset == "solo" and policy.shell.session_tools and policy.native_prompt
    assert "Template: solo" in _run("status", tmp_path).output


def test_each_template_can_be_chosen(tmp_path):
    for name in ("team", "strict"):
        folder = tmp_path / name
        folder.mkdir()
        assert f"template: {name}" in _init(folder, "--preset", name).output
        assert load_policy(FolderLayout(folder).policy_file).native_prompt is False
    assert _init(tmp_path, "--preset", "loose").exit_code != 0
    assert "strict" in _run("policy", "templates").output


def test_running_init_again_never_changes_the_policy(tmp_path):
    _init(tmp_path, "--preset", "strict")
    before = FolderLayout(tmp_path).policy_file.read_bytes()
    assert _init(tmp_path).exit_code == 0
    refused = _init(tmp_path, "--preset", "solo")
    assert refused.exit_code != 0 and "--replace-policy" in refused.output
    assert FolderLayout(tmp_path).policy_file.read_bytes() == before


def test_an_older_folder_is_told_how_to_switch(tmp_path):
    from sandbox.connector.install import init

    init(tmp_path, claude=False, mcp=False)
    assert "--replace-policy" in _init(tmp_path).output


def test_replace_keeps_the_log_and_the_history_and_is_signed(tmp_path):
    _init(tmp_path, "--preset", "strict")
    layout = FolderLayout(tmp_path)
    old = pv.read_head(layout)["folder"]
    DecisionMemory(layout.remembered, "agent").remember("command", "docker ps")
    out = _init(tmp_path, "--preset", "solo", "--replace-policy")
    assert out.exit_code == 0 and "policy replaced" in out.output, out.output

    assert load_policy(layout.policy_file).preset == "solo"
    assert pv.version_info(layout)["state"] == "approved"
    assert pv.load_object(layout, old) is not None
    entry = pv.read_log(layout)[-1]
    assert entry["how"] == "replaced" and entry["previous"] == old and entry["by"] == "alice"
    assert pv.verify_entry(entry)
    assert not DecisionMemory(layout.remembered, "agent").entries()
    assert "policy_version_accepted" in _events(layout)
    assert "valid" in _run("verify", tmp_path).output


def test_replace_without_a_name_means_the_default(tmp_path):
    _init(tmp_path, "--preset", "strict")
    _init(tmp_path, "--replace-policy")
    assert load_policy(FolderLayout(tmp_path).policy_file).preset == "solo"


def test_a_second_reviewer_or_a_stranger_stops_it(tmp_path, monkeypatch):
    _init(tmp_path, "--preset", "strict")
    layout = FolderLayout(tmp_path)
    before = layout.policy_file.read_bytes()
    monkeypatch.setenv("SANDBOX_REVIEWER", "mallory")
    assert _init(tmp_path, "--preset", "solo", "--replace-policy").exit_code != 0
    monkeypatch.setenv("SANDBOX_REVIEWER", "alice")
    keyhome.write_pin(layout, "bob", "ab" * 32)
    out = _init(tmp_path, "--preset", "solo", "--replace-policy")
    assert out.exit_code != 0 and "another reviewer" in out.output
    assert layout.policy_file.read_bytes() == before


def test_a_managed_folder_refuses(tmp_path, monkeypatch):
    import sandbox.connector.sync.state as state

    _init(tmp_path, "--preset", "strict")
    layout = FolderLayout(tmp_path)
    monkeypatch.setattr(state, "is_managed", lambda _l: True)
    with pytest.raises(ValueError, match="managed"):
        pv.replace(layout, load_policy(layout.policy_file), "alice", "x")


def test_an_upgraded_folder_keeps_its_approved_state(tmp_path):
    """The new policy fields must not look like a hand edit."""
    from sandbox.connector import policy_accepted
    from sandbox.connector.install import init

    init(tmp_path, claude=False, mcp=False)
    layout = FolderLayout(tmp_path)
    pv.baseline(layout, "alice", "before 0.1.9")
    head = pv.read_head(layout)
    old = pv.load_object(layout, head["folder"])
    for key in ("preset", "dual_control"):
        old.pop(key)
    for key in ("quiet", "session_tools"):
        old["shell"].pop(key)
    head["folder"] = pv.store(layout, old)
    pv._head_file(layout).write_text(json.dumps(head), encoding="utf-8")
    layout.policy_file.write_text(json.dumps(old), encoding="utf-8")
    policy_accepted.forget(layout)  # such a folder has no copy outside the project yet
    info = pv.version_info(layout)
    assert info["state"] == "approved" and info["folder"] == pv.short(head["folder"])
