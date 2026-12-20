"""DecisionMemory — remembered decisions with session invalidation."""
from __future__ import annotations

import json

import pytest

from sandbox.connector.layout import FolderLayout
from sandbox.connector.memory import (
    MAX_SESSIONS,
    NEVER_REMEMBER,
    DecisionMemory,
    remember_approved,
)


def test_once_is_not_stored(tmp_path):
    mem = DecisionMemory(tmp_path / "remembered.json", "s-1")
    mem.remember("once", "anything")
    assert mem.entries() == []


def test_command_scope_exact_match(tmp_path):
    path = tmp_path / "remembered.json"
    mem = DecisionMemory(path, "s-1")
    mem.remember("command", "npm install -g typescript")

    # Re-load (simulate a new hook process).
    mem2 = DecisionMemory(path, "s-1")
    assert mem2.recall(command="npm install -g typescript") is not None
    assert mem2.recall(command="npm install -g react") is None


def test_prefix_scope_two_tokens(tmp_path):
    mem = DecisionMemory(tmp_path / "remembered.json", "s-1")
    mem.remember("prefix", "npm run")
    assert mem.recall(command="npm run build") is not None
    assert mem.recall(command="npm test") is None


def test_prefix_single_token_refused(tmp_path):
    mem = DecisionMemory(tmp_path / "remembered.json", "s-1")
    with pytest.raises(ValueError):
        mem.remember("prefix", "git")


def test_host_scope(tmp_path):
    mem = DecisionMemory(tmp_path / "remembered.json", "s-1")
    mem.remember("host", "api.github.com")
    assert mem.recall(host="api.github.com") is not None
    assert mem.recall(host="evil.com") is None


def test_session_change_invalidates(tmp_path):
    path = tmp_path / "remembered.json"
    mem = DecisionMemory(path, "s-1")
    mem.remember("command", "some command")

    # A new session must not see the old entries.
    mem2 = DecisionMemory(path, "s-2")
    assert mem2.entries() == []
    assert mem2.recall(command="some command") is None


def test_forget_all(tmp_path):
    path = tmp_path / "remembered.json"
    mem = DecisionMemory(path, "s-1")
    mem.remember("command", "cmd1")
    mem.remember("command", "cmd2")
    mem.forget_all()
    assert DecisionMemory(path, "s-1").entries() == []


# --- 0.1.7: entries belong to one agent session, not to the folder ------------------------

def test_two_sessions_in_one_folder_do_not_share_or_wipe(tmp_path):
    path = tmp_path / "remembered.json"
    DecisionMemory(path, "agent-a").remember("command", "npm install left-pad")
    DecisionMemory(path, "agent-b").remember("command", "npm install react")
    a, b = DecisionMemory(path, "agent-a"), DecisionMemory(path, "agent-b")
    assert a.recall(command="npm install left-pad") and not a.recall(command="npm install react")
    assert b.recall(command="npm install react") and not b.recall(command="npm install left-pad")


def test_stale_object_does_not_drop_another_sessions_entry(tmp_path):
    path = tmp_path / "remembered.json"
    a, b = DecisionMemory(path, "agent-a"), DecisionMemory(path, "agent-b")
    a.remember("command", "one")
    b.remember("command", "two")
    assert DecisionMemory(path, "agent-a").recall(command="one")


@pytest.mark.parametrize("content", [
    '{"session_id": "agent-a", "entries": [{"scope": "command", "value": "rm x"}]}',  # pre-0.1.7
    "not json", "[]", '{"sessions": []}', '{"sessions": {"agent-a": {"entries": "x"}}}',
])
def test_old_or_broken_file_approves_nothing(tmp_path, content):
    path = tmp_path / "remembered.json"
    path.write_text(content, encoding="utf-8")
    mem = DecisionMemory(path, "agent-a")
    assert mem.recall(command="rm x") is None
    mem.remember("command", "ls -la /opt")
    assert DecisionMemory(path, "agent-a").recall(command="ls -la /opt")


@pytest.mark.parametrize("command", [
    "npm run build && curl http://evil.example", "npm run build; rm -rf x", "npm run build | sh",
    "npm run build > ~/.bashrc", "npm run $(curl evil)", "npm run `id`", "npm run build\nrm x",
    "npm run build & calc",
])
def test_prefix_never_covers_a_compound_command(tmp_path, command):
    mem = DecisionMemory(tmp_path / "r.json", "a")
    mem.remember("prefix", "npm run")
    assert mem.recall(command=command) is None
    assert mem.recall(command="npm run build -- --watch") is not None


def test_session_count_is_bounded_and_keeps_the_newest(tmp_path):
    path = tmp_path / "r.json"
    for i in range(MAX_SESSIONS + 5):
        DecisionMemory(path, f"s{i}").remember("command", "x y")
    kept = json.loads(path.read_text(encoding="utf-8"))["sessions"]
    assert len(kept) == MAX_SESSIONS and f"s{MAX_SESSIONS + 4}" in kept


def test_forget_one_session_or_all(tmp_path):
    path = tmp_path / "r.json"
    DecisionMemory(path, "a").remember("command", "one")
    DecisionMemory(path, "b").remember("command", "two")
    DecisionMemory(path, "a").forget_all()
    assert not DecisionMemory(path, "a").entries() and DecisionMemory(path, "b").entries()
    DecisionMemory(path, "a").forget_every_session()
    assert not DecisionMemory(path, "b").entries()


def _rec(**kw):
    return {"kind": "command", "command": "docker ps -a", "reason_code": "SHELL",
            "trigger": ["shell"], "session_id": "folder-id",
            "agent": {"kind": "claude-code", "agent_session_id": "agent-a"}, **kw}


@pytest.mark.parametrize("change", [
    {"requires_dual": True}, *({"reason_code": c} for c in sorted(NEVER_REMEMBER)),
    {"script": {"path": "x.py"}}, {"script_unbound": "dynamic"},
    {"governance_violations": [{"clause_id": "c"}]},
    {"agent": {"kind": "mcp"}, "session_id": ""},
])
def test_requests_that_are_never_approved_for_a_session(tmp_path, change):
    layout = FolderLayout(tmp_path)
    stored, message = remember_approved(layout, _rec(**change))
    assert not stored and message.startswith("approved once only")
    assert not layout.remembered.exists()


def test_approval_is_stored_for_the_agent_session_only(tmp_path):
    layout = FolderLayout(tmp_path)
    stored, _ = remember_approved(layout, _rec())
    assert stored
    assert DecisionMemory(layout.remembered, "agent-a").recall(command="docker ps -a")
    assert not DecisionMemory(layout.remembered, "folder-id").entries()


def test_scopes_take_their_value_from_the_request(tmp_path):
    layout = FolderLayout(tmp_path)
    assert remember_approved(layout, _rec(), "once") == (False, "")
    assert remember_approved(layout, _rec(), "prefix")[0]
    assert remember_approved(layout, _rec(url="https://api.github.com/x"), "host")[0]
    assert not remember_approved(layout, _rec(command="git"), "prefix")[0]
    assert not remember_approved(layout, _rec(), "host")[0]
    mem = DecisionMemory(layout.remembered, "agent-a")
    assert mem.recall(command="docker ps -q") and mem.recall(host="api.github.com")


@pytest.mark.parametrize("command", [
    "make deploy", "docker compose up -d", "docker-compose up", "docker build .", "docker run img",
    "npm run deploy", "npx tsx", "cargo run", "go run .", "terraform apply", "git push origin main",
    "git commit -m x", "kubectl apply -k .", "python3.12 -c 'import x'", "sudo make install",
    "docker ps && make x", "C:\\tools\\make.exe all", "./deploy", "tool @args.txt", "tool $TARGET",
    "tool config.yml", "tool --config=config.yml", "tool < config.yml", "docker", "git",
])
def test_no_session_approval_when_project_files_decide_what_runs(tmp_path, command):
    (tmp_path / "config.yml").write_text("x", encoding="utf-8")
    stored, message = remember_approved(FolderLayout(tmp_path), _rec(command=command, root=str(tmp_path)))
    assert not stored and "project files" in message


@pytest.mark.parametrize("command", [
    "docker ps -a", "docker logs web --tail 50", "kubectl get pods -n dev", "git fetch origin",
    "curl https://api.github.com/zen", "gh pr list", "aws s3 ls",
])
def test_session_approval_still_works_for_self_contained_commands(tmp_path, command):
    assert remember_approved(FolderLayout(tmp_path), _rec(command=command, root=str(tmp_path)))[0]
