import gc
import time
from unittest.mock import patch

import pytest

from sandbox.connector import classify, keyhome, shellwords


@pytest.mark.parametrize("shell,cmd", [("bash", "git status"), ("pwsh", "Get-Location")])
def test_clock_pause_does_not_deny_simple_command(shell, cmd, monkeypatch):
    original = shellwords._Lexer.end_segment
    now = [0.0]

    def resume(self, *args):
        now[0] += 0.25
        return original(self, *args)

    monkeypatch.setattr(shellwords._Lexer, "end_segment", resume)
    with patch("time.monotonic", side_effect=lambda: now[0]), patch("time.thread_time", return_value=0.001):
        assert classify.analyse_shell(cmd, shell).deny is None
        assert shellwords.lex(cmd, shell).segments
        denied = classify.analyse_shell("cat .sandbox/state/task.txt", shell).deny
        assert denied and denied[0] == "SANDBOX_PROTECT"


def test_garbage_collection_does_not_deny_a_simple_command(monkeypatch):
    """A long-running process: one collection costs more than the limit, and one is always due."""
    analyse, armed, seen = classify._analyse, [], []

    def start(*args, **kwargs):  # the limit counts from here on
        armed.append(True)
        gc.set_threshold(1, 1, 1)
        return analyse(*args, **kwargs)

    def collect(phase, info):
        if phase == "start" and armed and not seen:
            seen.append(info)
            end = time.thread_time() + 0.12
            while time.thread_time() < end:
                pass

    monkeypatch.setattr(classify, "_analyse", start)
    old = gc.get_threshold()
    gc.callbacks.append(collect)
    try:
        answer = classify.analyse_shell("git status")
        [[] for _ in range(100)]
    finally:
        gc.set_threshold(*old)
        gc.callbacks.remove(collect)
    assert answer.deny is None
    assert seen  # it was only put off


@pytest.mark.parametrize("command", ["git status", "echo 'open", "cat .sandbox/state/task.txt"])
def test_garbage_collection_stays_as_it_was(command):
    try:
        for state in (gc.disable, gc.enable):
            state()
            before = gc.isenabled()
            classify.analyse_shell(command)
            assert gc.isenabled() is before
    finally:
        gc.enable()


def test_cpu_limit_still_enforced_at_end(monkeypatch):
    cpu = [0.0]

    def slow(seg):
        cpu[0] += 0.101

    monkeypatch.setattr(classify, "_seg_approver", slow)
    with patch("time.monotonic", return_value=0), patch("time.thread_time", side_effect=lambda: cpu[0]):
        result = classify.analyse_shell("git status")
    assert result.deny and result.deny[0] == "SHELL_DEADLINE"


def test_filesystem_wait_cannot_extend_total_deadline(monkeypatch):
    elapsed = [0.0]

    def slow(*args, **kwargs):
        elapsed[0] += 0.55
        return ""

    monkeypatch.setattr(keyhome, "warm", lambda cwd: None)
    monkeypatch.setattr(keyhome, "protected_roots", lambda: [["protected"]])
    monkeypatch.setattr(keyhome, "touches", slow)
    with patch("time.monotonic", side_effect=lambda: elapsed[0]), patch("time.thread_time", return_value=0):
        result = classify.analyse_shell("cat a b c d e f g h i j k l m n")
    assert result.deny and result.deny[0] == "SHELL_DEADLINE"
    assert elapsed[0] <= 2.1 + 0.55  # check at the end of the in-flight lookup


def test_recursive_shell_cannot_reset_cpu_budget(monkeypatch):
    cpu = [0.0]
    original = shellwords.lex

    def cost(*args, **kwargs):
        cpu[0] += 0.06
        return original(*args, **kwargs)

    monkeypatch.setattr(shellwords, "lex", cost)
    with patch("time.monotonic", return_value=0), patch("time.thread_time", side_effect=lambda: cpu[0]):
        result = classify.analyse_shell("bash -c 'echo hello; echo again'")
    assert result.deny and result.deny[0] == "SHELL_DEADLINE"


@pytest.fixture
def lookup_clock(monkeypatch):
    """Charge simulated CPU without replacing the real filesystem checks."""
    import time

    now = [0.0]
    monkeypatch.setattr(time, "thread_time", lambda: now[0])
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    return now


@pytest.fixture(scope="module")
def many_files(tmp_path_factory):
    from sandbox.connector.layout import FolderLayout

    layout = FolderLayout(tmp_path_factory.mktemp("many_files"))
    layout.ensure_dirs()
    (layout.root / "src").mkdir()
    paths = [f"src/file_{i}.py" for i in range(1200)]
    for path in paths:
        (layout.root / path).touch()
    return layout, " ".join(paths)


@pytest.mark.parametrize("prefix", ["python -m pytest", "git add"])
def test_many_real_files_reach_approval(prefix, many_files, lookup_clock, monkeypatch):
    from sandbox.connector.policy import default_policy

    layout, paths = many_files
    cmd = f"{prefix} {paths}"
    assert len(cmd.encode()) < shellwords.MAX_BYTES
    original = keyhome.touches

    def costly_lookup(*args, **kwargs):
        lookup_clock[0] += 0.00015
        return original(*args, **kwargs)

    monkeypatch.setattr(keyhome, "touches", costly_lookup)
    result = classify.classify("Bash", {"command": cmd}, default_policy(), layout)
    assert result.reason_code != "SHELL_DEADLINE"
    assert result.verdict == "escalate"
    if prefix == "python -m pytest":
        assert result.reason_code == "WORKSPACE_RUNNER"
    assert lookup_clock[0] > 0.1


def test_warm_only_spends_elapsed_budget(lookup_clock, monkeypatch):
    original = keyhome.warm

    def warm(cwd):
        lookup_clock[0] += cost
        original(cwd)

    monkeypatch.setattr(keyhome, "warm", warm)
    cost = 0.15
    assert classify.analyse_shell("git status").deny is None
    cost = 2.11
    assert classify.analyse_shell("git status").deny[0] == "SHELL_DEADLINE"


def test_nested_lookup_excluded_once(lookup_clock, monkeypatch):
    original = keyhome.touches

    def touches(cand, *args, **kwargs):
        if cand == "inside.py":
            lookup_clock[0] += 0.15
        return original(cand, *args, **kwargs)

    monkeypatch.setattr(keyhome, "touches", touches)
    assert classify.analyse_shell("bash -c 'cat inside.py; pwd'").deny is None
    assert lookup_clock[0] == 0.15


def test_expensive_analysis_after_lookups_is_denied(lookup_clock, monkeypatch):
    original = classify._seg_approver
    touches = keyhome.touches

    def slow_check(seg):
        lookup_clock[0] += 0.001
        return original(seg)

    def lookup(*args, **kwargs):
        lookup_clock[0] += 0.01
        return touches(*args, **kwargs)

    monkeypatch.setattr(classify, "_seg_approver", slow_check)
    monkeypatch.setattr(keyhome, "touches", lookup)
    attack = "; ".join(["echo hello"] * 120)
    result = classify.analyse_shell(attack)
    assert result.deny and result.deny[0] == "SHELL_DEADLINE"
    assert lookup_clock[0] < 2.1
