from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture
def tmp_audit_dir(tmp_path):
    audit_dir = tmp_path / "audit_logs"
    audit_dir.mkdir()
    return str(audit_dir)


@pytest.fixture(scope="session", autouse=True)
def _key_home_before_the_tests(tmp_path_factory):
    """Fixtures for a module or the whole session run before the one below."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("SANDBOX_KEY_HOME", str(tmp_path_factory.mktemp("keyhome-session")))
        yield


@pytest.fixture(scope="session", autouse=True)
def _local_servers_need_no_name():
    """HTTPServer looks up the name of 127.0.0.1. On a Mac that can take longer than a test may."""
    from http.server import HTTPServer
    from socketserver import TCPServer

    def server_bind(self):
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(HTTPServer, "server_bind", server_bind)
        yield


@pytest.fixture(autouse=True)
def _isolated_key_home(tmp_path_factory, monkeypatch):
    """M1 T2 (ADR 0007): signing keys live in a key home outside every workspace. Point it at a
    per-test directory so no test writes the real user directory. Sets only SANDBOX_KEY_HOME."""
    monkeypatch.setenv("SANDBOX_KEY_HOME", str(tmp_path_factory.mktemp("keyhome")))


@pytest.fixture(autouse=True)
def _notify_off(monkeypatch):
    """Suppress desktop notifications in every test so pop-ups never fire."""
    monkeypatch.setenv("HALTWIRE_NOTIFY", "off")


@pytest.fixture(autouse=True)
def _no_real_codex_machine_hook(tmp_path_factory, monkeypatch):
    """A machine-wide hook installed on this computer must not change a test: look for it
    in an empty place, and have hooks started as subprocesses judge every call themselves."""
    from sandbox.connector import codex_machine, machine_install

    nowhere = tmp_path_factory.mktemp("codexsys") / "absent"
    monkeypatch.setattr(machine_install, "managed", lambda: nowhere / "ClaudeCode")
    monkeypatch.setattr(codex_machine, "system_folders", lambda: [nowhere])
    monkeypatch.setenv("HALTWIRE_CODEX_PROJECT_HOOK", "always")


@pytest.fixture
def doctor_claude(tmp_path, monkeypatch):
    """A single installed Claude CLI, independent of the developer's real agents."""
    from pathlib import Path

    from sandbox.connector import doctor, install

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path.parent / "empty-claude-home"))
    monkeypatch.setattr(install, "_version_warnings", lambda: [])
    monkeypatch.setattr(doctor, "_managed", lambda: [])
    monkeypatch.setattr(doctor, "_version", lambda *args: (2, 1, 295))
    monkeypatch.setattr(doctor, "_program", lambda name, *_: (
        Path(sys.executable) if name == "claude" else None))
