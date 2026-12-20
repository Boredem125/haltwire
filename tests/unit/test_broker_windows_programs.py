"""Approved commands must find ordinary programs on Windows."""
from __future__ import annotations

import shutil
import subprocess
import sys

import pytest

from sandbox.broker.privilege_broker import PrivilegeBroker


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")
@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_powershell_finds_git_in_the_environment_approved_commands_get():
    """Before 0.1.7 PATHEXT was dropped, so every approved `git ...` failed."""
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", "git --version"],
        env=PrivilegeBroker._clean_env(), capture_output=True, text=True, timeout=25)
    assert done.returncode == 0 and "git version" in done.stdout, done.stderr


def test_pathext_is_passed_on_and_secrets_are_not(monkeypatch):
    monkeypatch.setenv("PATHEXT", ".COM;.EXE")
    monkeypatch.setenv("GEMINI_API_KEY", "secret")
    env = PrivilegeBroker._clean_env()
    assert env["PATHEXT"] == ".COM;.EXE" and "GEMINI_API_KEY" not in env
