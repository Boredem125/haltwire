"""workspace.exclusive: a held lock is waited for, but not for ever, on every system."""
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from sandbox.connector import workspace

HOLD = ("import sys; from pathlib import Path; from sandbox.connector.workspace import exclusive\n"
        "with exclusive(Path(sys.argv[1])):\n    print('held', flush=True); sys.stdin.readline()")


@pytest.fixture
def held(tmp_path):
    """A lock in the hands of another process, and that process."""
    path = tmp_path / "a.lock"
    env = {**os.environ, "PYTHONPATH": str(Path(workspace.__file__).parents[2])}
    child = subprocess.Popen([sys.executable, "-c", HOLD, str(path)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env=env,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    assert child.stdout.readline().strip() == b"held"
    yield path, child
    child.kill()
    child.communicate()


def test_waiting_ends(held):
    started = time.monotonic()
    with pytest.raises(OSError), workspace.exclusive(held[0]):
        pytest.fail("two holders")
    assert 5 < time.monotonic() - started < 15


def test_without_waiting(held):
    started = time.monotonic()
    with pytest.raises(OSError), workspace.exclusive(held[0], blocking=False):
        pytest.fail("two holders")
    assert time.monotonic() - started < 2


def test_a_lock_that_becomes_free_is_taken(held):
    path, child = held
    timer = threading.Timer(1, child.kill)  # also frees the lock of a process that dies
    timer.start()
    with workspace.exclusive(path):
        assert not timer.is_alive()
