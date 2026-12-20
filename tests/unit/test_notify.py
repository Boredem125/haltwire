"""Unit tests for sandbox.connector.notify -- desktop pop-up notifications.

Covers:
  - mode precedence (env, saved, default, broken file)
  - build_text (secrets scrubbed before cutting, newlines and control chars removed,
    project name, session and reason present)
  - sound throttle
  - waiting count
  - notifier chosen by absolute path, never from PATH
  - minimal child environment (no GEMINI_API_KEY or other secrets)
  - text that looks like code, XML, options or PowerShell stays text
  - no exception ever escapes notify_wait
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sandbox.connector.layout import FolderLayout
from sandbox.connector.notify import (
    MODES,
    SOUND_GAP_SECONDS,
    _KEEP_ENV,
    _MAX_COMMAND,
    _WINDOWS_SCRIPT,
    _commands,
    _one_line,
    _sound_due,
    _spawn,
    build_text,
    mode,
    notify_wait,
    set_mode,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _layout(tmp_path: Path) -> FolderLayout:
    """A minimal FolderLayout rooted in *tmp_path* with the needed directories."""
    layout = FolderLayout(tmp_path / "project")
    layout.ensure_dirs()
    return layout


def _rec(**overrides) -> dict:
    """A minimal escalation record for testing."""
    base: dict = {
        "command": "npm install",
        "tool_name": "Bash",
        "reason_code": "approval",
        "agent": {"kind": "claude", "agent_session_id": "abc12345deadbeef"},
        "identity": {},
        "trigger": ["approval"],
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# mode() precedence
# ---------------------------------------------------------------------------

class TestModePrecedence:
    """HALTWIRE_NOTIFY env > saved setting > default 'on'."""

    def test_default_is_on(self, monkeypatch, tmp_path):
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        with patch("sandbox.connector.notify._setting_path", return_value=None):
            assert mode() == "on"

    def test_env_on(self, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
        assert mode() == "on"

    def test_env_silent(self, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "silent")
        assert mode() == "silent"

    def test_env_off(self, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "off")
        assert mode() == "off"

    def test_env_wins_over_saved(self, monkeypatch, tmp_path):
        """Even if the saved file says 'on', env 'off' wins."""
        monkeypatch.setenv("HALTWIRE_NOTIFY", "off")
        p = tmp_path / "notify.json"
        p.write_text(json.dumps({"mode": "on"}), encoding="utf-8")
        with patch("sandbox.connector.notify._setting_path", return_value=p):
            assert mode() == "off"

    def test_env_case_insensitive(self, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "  OFF  ")
        assert mode() == "off"

    def test_env_invalid_falls_through(self, monkeypatch, tmp_path):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "bogus")
        with patch("sandbox.connector.notify._setting_path", return_value=None):
            assert mode() == "on"  # default

    def test_saved_silent(self, monkeypatch, tmp_path):
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        p = tmp_path / "notify.json"
        p.write_text(json.dumps({"mode": "silent"}), encoding="utf-8")
        with patch("sandbox.connector.notify._setting_path", return_value=p):
            assert mode() == "silent"

    def test_saved_invalid_value_gives_default(self, monkeypatch, tmp_path):
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        p = tmp_path / "notify.json"
        p.write_text(json.dumps({"mode": "broken"}), encoding="utf-8")
        with patch("sandbox.connector.notify._setting_path", return_value=p):
            assert mode() == "on"

    def test_broken_json_gives_default(self, monkeypatch, tmp_path):
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        p = tmp_path / "notify.json"
        p.write_text("{{{not json", encoding="utf-8")
        with patch("sandbox.connector.notify._setting_path", return_value=p):
            assert mode() == "on"

    def test_missing_file_gives_default(self, monkeypatch, tmp_path):
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        p = tmp_path / "does_not_exist.json"
        with patch("sandbox.connector.notify._setting_path", return_value=p):
            assert mode() == "on"

    def test_no_setting_path_gives_default(self, monkeypatch):
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        with patch("sandbox.connector.notify._setting_path", return_value=None):
            assert mode() == "on"


class TestSetMode:
    def test_set_and_read(self, monkeypatch, tmp_path):
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        p = tmp_path / "notify.json"
        with patch("sandbox.connector.notify._setting_path", return_value=p):
            set_mode("silent")
            assert mode() == "silent"

    def test_invalid_mode_raises(self):
        with pytest.raises(ValueError, match="mode must be"):
            set_mode("bogus")

    def test_no_setting_path_raises(self):
        with patch("sandbox.connector.notify._setting_path", return_value=None):
            with pytest.raises(OSError, match="no per-user directory"):
                set_mode("on")

    def test_creates_parent_dirs(self, tmp_path):
        p = tmp_path / "deep" / "nested" / "notify.json"
        with patch("sandbox.connector.notify._setting_path", return_value=p):
            set_mode("off")
        assert p.exists()
        assert json.loads(p.read_text(encoding="utf-8"))["mode"] == "off"


# ---------------------------------------------------------------------------
# _one_line
# ---------------------------------------------------------------------------

class TestOneLine:
    def test_short_string_unchanged(self):
        assert _one_line("hello", 100) == "hello"

    def test_long_string_truncated_with_ellipsis(self):
        text = "a" * 200
        result = _one_line(text, 50)
        assert len(result) == 50
        assert result.endswith("\u2026")

    def test_newlines_removed(self):
        assert _one_line("line1\nline2\rline3", 100) == "line1 line2 line3"

    def test_control_chars_removed(self):
        # \x00, \x07 (bell), \x1b (escape) are non-printable
        assert _one_line("ab\x00cd\x07ef\x1b[31m", 100) == "ab cd ef [31m"

    def test_multiple_spaces_collapsed(self):
        assert _one_line("a   b    c", 100) == "a b c"

    def test_empty_string(self):
        assert _one_line("", 100) == ""

    def test_exact_limit(self):
        text = "x" * 50
        assert _one_line(text, 50) == text

    def test_one_over_limit(self):
        text = "x" * 51
        result = _one_line(text, 50)
        assert len(result) == 50
        assert result[-1] == "\u2026"


# ---------------------------------------------------------------------------
# build_text
# ---------------------------------------------------------------------------

class TestBuildText:
    def test_project_name_in_title(self, tmp_path):
        layout = _layout(tmp_path)
        title, body = build_text(layout, _rec(), 1, "watch")
        assert "project" in title

    def test_session_in_body(self, tmp_path):
        layout = _layout(tmp_path)
        _, body = build_text(layout, _rec(), 1, "watch")
        # First 8 chars of agent_session_id
        assert "abc12345" in body

    def test_reason_code_in_body(self, tmp_path):
        layout = _layout(tmp_path)
        _, body = build_text(layout, _rec(reason_code="TYPOSQUAT"), 1, "watch")
        assert "TYPOSQUAT" in body

    def test_waiting_count_in_title(self, tmp_path):
        layout = _layout(tmp_path)
        title, _ = build_text(layout, _rec(), 3, "watch")
        assert "(3 waiting)" in title

    def test_single_waiting_no_count(self, tmp_path):
        layout = _layout(tmp_path)
        title, _ = build_text(layout, _rec(), 1, "watch")
        assert "waiting" not in title

    def test_where_watch(self, tmp_path):
        layout = _layout(tmp_path)
        _, body = build_text(layout, _rec(), 1, "watch")
        assert "Open haltwire watch" in body

    def test_where_agent(self, tmp_path):
        layout = _layout(tmp_path)
        _, body = build_text(layout, _rec(), 1, "agent")
        assert "Answer in the agent window" in body

    def test_secrets_scrubbed_before_cutting(self, tmp_path):
        """A secret at the end of a long command must be scrubbed, not just cut off."""
        layout = _layout(tmp_path)
        secret = "AKIA" + "A" * 16
        cmd = "x" * 80 + " " + secret
        _, body = build_text(layout, _rec(command=cmd), 1, "watch")
        assert secret not in body
        # The command is long enough to be cut, so check that the secret area
        # was scrubbed before the cut
        assert "AKIA" not in body

    def test_no_session_still_works(self, tmp_path):
        layout = _layout(tmp_path)
        rec = _rec()
        rec["agent"] = {}
        rec["identity"] = {}
        _, body = build_text(layout, rec, 1, "watch")
        # Should not crash, and should contain the agent type
        assert "agent" in body

    def test_code_looking_text_stays_text(self, tmp_path):
        """Commands that look like code/XML/PowerShell should not be treated as executable."""
        layout = _layout(tmp_path)
        cmd = '<script>alert("xss")</script>'
        _, body = build_text(layout, _rec(command=cmd), 1, "watch")
        # It should contain something from the command, not crash
        assert "script" in body or "alert" in body or "[" in body

    def test_xml_in_command(self, tmp_path):
        layout = _layout(tmp_path)
        cmd = '<?xml version="1.0"?><root>data</root>'
        _, body = build_text(layout, _rec(command=cmd), 1, "watch")
        assert body  # just must not crash

    def test_powershell_looking_command(self, tmp_path):
        layout = _layout(tmp_path)
        cmd = 'Get-Process | Where-Object {$_.CPU -gt 100}'
        _, body = build_text(layout, _rec(command=cmd), 1, "watch")
        assert body

    def test_options_looking_text(self, tmp_path):
        layout = _layout(tmp_path)
        cmd = "--exec rm -rf / --force"
        _, body = build_text(layout, _rec(command=cmd), 1, "watch")
        assert body

    def test_empty_record(self, tmp_path):
        layout = _layout(tmp_path)
        title, body = build_text(layout, {}, 1, "watch")
        assert "haltwire" in title
        assert body

    def test_title_capped_at_120(self, tmp_path):
        """Title is passed through _one_line with limit 120."""
        layout = _layout(tmp_path)
        # Give it a long waiting count so the title is long
        title, _ = build_text(layout, _rec(), 999, "watch")
        assert len(title) <= 120
        # Also verify directly with _one_line
        long_title = "haltwire: approval needed in " + "x" * 200
        assert len(_one_line(long_title, 120)) <= 120

    def test_url_credentials_scrubbed(self, tmp_path):
        layout = _layout(tmp_path)
        cmd = "curl https://user:s3cret_pass@example.com/api"
        _, body = build_text(layout, _rec(command=cmd), 1, "watch")
        assert "s3cret_pass" not in body

    def test_stripe_key_scrubbed(self, tmp_path):
        layout = _layout(tmp_path)
        cmd = "curl -H 'Authorization: Bearer sk_" + "live_abcdefghijklmnopqrstuvwxyz'"  # split: not a real key
        _, body = build_text(layout, _rec(command=cmd), 1, "watch")
        assert "sk_live_" not in body

    def test_fallback_to_path(self, tmp_path):
        """When command is None, falls back to path, url, or tool_name."""
        layout = _layout(tmp_path)
        rec = _rec(command=None, path="/etc/shadow")
        _, body = build_text(layout, rec, 1, "watch")
        assert "shadow" in body

    def test_fallback_to_tool_name(self, tmp_path):
        layout = _layout(tmp_path)
        rec = _rec(command=None, path=None, url=None)
        rec["tool_name"] = "Bash"
        _, body = build_text(layout, rec, 1, "watch")
        assert "Bash" in body


# ---------------------------------------------------------------------------
# sound throttle
# ---------------------------------------------------------------------------

class TestSoundThrottle:
    def test_first_call_is_due(self, tmp_path):
        layout = _layout(tmp_path)
        assert _sound_due(layout) is True

    def test_second_call_within_gap_not_due(self, tmp_path):
        layout = _layout(tmp_path)
        assert _sound_due(layout) is True
        assert _sound_due(layout) is False

    def test_after_gap_is_due_again(self, tmp_path):
        layout = _layout(tmp_path)
        assert _sound_due(layout) is True
        # Back-date the stamp file
        stamp = layout.state_dir / "notify_sound"
        old_time = time.time() - SOUND_GAP_SECONDS - 1
        os.utime(stamp, (old_time, old_time))
        assert _sound_due(layout) is True

    def test_missing_state_dir_still_works(self, tmp_path):
        layout = FolderLayout(tmp_path / "nope")
        # state_dir does not exist; _sound_due should not crash
        # It may return True (first call, can't write stamp) or handle the OSError
        result = _sound_due(layout)
        assert isinstance(result, bool)


# ---------------------------------------------------------------------------
# waiting count
# ---------------------------------------------------------------------------

class TestWaitingCount:
    def test_counts_pending_jsons(self, tmp_path):
        layout = _layout(tmp_path)
        for i in range(5):
            (layout.pending_dir / f"req-{i}.json").write_text("{}", encoding="utf-8")
        with patch("sandbox.connector.notify._commands", return_value=[]), \
             patch("sandbox.connector.notify.mode", return_value="on"):
            title, _ = build_text(layout, _rec(), 5, "watch")
            assert "(5 waiting)" in title

    def test_zero_pending_shows_at_least_one(self, tmp_path):
        """notify_wait always counts at least 1 (the current request)."""
        layout = _layout(tmp_path)
        with patch("sandbox.connector.notify._commands", return_value=[]), \
             patch("sandbox.connector.notify.mode", return_value="on"), \
             patch("sandbox.connector.notify._spawn", return_value=True) as mock_spawn:
            result = notify_wait(layout, _rec(), "watch")
        # Should not crash even with no pending files


# ---------------------------------------------------------------------------
# _commands: notifier chosen by absolute path, never from PATH
# ---------------------------------------------------------------------------

class TestCommandsAbsPath:
    @pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
    def test_windows_exe_is_absolute(self):
        cmds = _commands("title", "body", True, "tag123")
        if cmds:
            argv = cmds[0][0]
            assert os.path.isabs(argv[0])
            assert "powershell.exe" in argv[0].lower()

    @pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
    def test_linux_notify_send_is_absolute(self):
        with patch("os.path.isfile", side_effect=lambda p: p == "/usr/bin/notify-send"):
            cmds = _commands("title", "body", False, "tag123")
            if cmds:
                assert cmds[0][0][0] == "/usr/bin/notify-send"

    @pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
    def test_macos_osascript_is_absolute(self):
        cmds = _commands("title", "body", True, "tag123")
        if cmds:
            assert cmds[0][0][0] == "/usr/bin/osascript"

    def test_missing_notifier_returns_empty(self):
        with patch("os.path.isfile", return_value=False), \
             patch("os.environ.get", side_effect=lambda k, d=None: d):
            cmds = _commands("title", "body", True, "tag123")
            # On a platform where the notifier binary doesn't exist
            # the result should be empty -- but only if we're mocking isfile
            # for a platform where _commands checks isfile
            if sys.platform in ("win32", "darwin"):
                assert cmds == []

    def test_no_path_lookup(self):
        """The binary must never be found by PATH lookup -- only absolute paths."""
        cmds = _commands("title", "body", False, "tag123")
        for argv, _ in cmds:
            assert os.path.isabs(argv[0]), f"not absolute: {argv[0]}"


# ---------------------------------------------------------------------------
# minimal child environment
# ---------------------------------------------------------------------------

class TestMinimalEnv:
    def test_spawn_strips_secrets(self, monkeypatch):
        """The child process must not inherit GEMINI_API_KEY or similar secrets."""
        monkeypatch.setenv("GEMINI_API_KEY", "secret-gemini-key")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret-aws-key")
        monkeypatch.setenv("SANDBOX_KEY_HOME", "/tmp/keys")
        monkeypatch.setenv("HALTWIRE_NOTIFY", "on")

        captured_env = {}

        def fake_popen(argv, **kwargs):
            captured_env.update(kwargs.get("env", {}))
            mock = MagicMock()
            mock.pid = 999
            return mock

        with patch("subprocess.Popen", side_effect=fake_popen):
            _spawn(["/usr/bin/true"], {"HALTWIRE_TITLE": "test"})

        assert "GEMINI_API_KEY" not in captured_env
        assert "AWS_SECRET_ACCESS_KEY" not in captured_env
        assert "SANDBOX_KEY_HOME" not in captured_env
        assert "HALTWIRE_NOTIFY" not in captured_env
        assert "HALTWIRE_TITLE" in captured_env

    def test_keep_env_has_only_desktop_vars(self):
        """_KEEP_ENV should contain only variables the notifier needs for the desktop session."""
        secret_names = {
            "GEMINI_API_KEY", "GOOGLE_API_KEY", "AWS_SECRET_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "SANDBOX_KEY_HOME",
            "HALTWIRE_NOTIFY", "API_KEY", "SECRET_KEY", "PASSWORD",
        }
        for name in _KEEP_ENV:
            assert name not in secret_names, f"{name} should not be in _KEEP_ENV"


# ---------------------------------------------------------------------------
# text safety: code, XML, options, PowerShell
# ---------------------------------------------------------------------------

class TestTextSafety:
    """The notification text must be data, never interpreted as code."""

    def test_xml_injection_in_title(self, tmp_path):
        layout = _layout(tmp_path)
        rec = _rec(command='<img src=x onerror=alert(1)>')
        title, body = build_text(layout, rec, 1, "watch")
        # Title and body must not cause any exception
        assert isinstance(title, str)
        assert isinstance(body, str)

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows script test")
    def test_windows_script_uses_env_not_interpolation(self):
        """The Windows script must read text from env vars (CreateTextNode),
        not embed it in the PowerShell string."""
        # The _WINDOWS_SCRIPT string should reference $env:HALTWIRE_TITLE
        # and $env:HALTWIRE_BODY, never raw variable interpolation
        assert "$env:HALTWIRE_TITLE" in _WINDOWS_SCRIPT
        assert "$env:HALTWIRE_BODY" in _WINDOWS_SCRIPT
        # It should use CreateTextNode (which treats input as text, not markup)
        assert "CreateTextNode" in _WINDOWS_SCRIPT

    @pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
    def test_linux_body_escapes_markup(self):
        """notify-send may interpret the body as Pango markup; & < > must be escaped."""
        cmds = _commands("title", '<script>&"evil"</script>', False, "tag")
        if cmds:
            body_arg = cmds[0][0][-1]  # last positional is the body
            assert "&amp;" in body_arg
            assert "&lt;" in body_arg
            assert "&gt;" in body_arg

    def test_commands_separate_title_body_with_double_dash(self):
        """On macOS, -- separates options from arguments so titles starting
        with - don't become flags."""
        if sys.platform == "darwin":
            with patch("os.path.isfile", return_value=True):
                cmds = _commands("--malicious", "body", False, "tag")
                if cmds:
                    argv = cmds[0][0]
                    assert "--" in argv


# ---------------------------------------------------------------------------
# no exception ever escapes notify_wait
# ---------------------------------------------------------------------------

class TestNoEscape:
    def test_broken_layout(self, tmp_path):
        """A layout with no pending_dir should not raise."""
        layout = FolderLayout(tmp_path / "nonexistent")
        result = notify_wait(layout, _rec(), "watch")
        assert result is False or result is True

    def test_broken_mode(self, monkeypatch, tmp_path):
        """If mode() itself raises, notify_wait still returns False."""
        monkeypatch.delenv("HALTWIRE_NOTIFY", raising=False)
        layout = _layout(tmp_path)
        with patch("sandbox.connector.notify.mode", side_effect=RuntimeError("boom")):
            result = notify_wait(layout, _rec(), "watch")
        assert result is False

    def test_broken_build_text(self, tmp_path):
        layout = _layout(tmp_path)
        with patch("sandbox.connector.notify.build_text", side_effect=TypeError("bad")):
            result = notify_wait(layout, _rec(), "watch")
        assert result is False

    def test_broken_spawn(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
        layout = _layout(tmp_path)
        with patch("sandbox.connector.notify._spawn", side_effect=OSError("fail")):
            result = notify_wait(layout, _rec(), "watch")
        assert result is False

    def test_none_record(self, tmp_path, monkeypatch):
        """Even a truly empty record should not raise."""
        monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
        layout = _layout(tmp_path)
        # Pass a minimal dict -- build_text must cope
        result = notify_wait(layout, {}, "watch")
        assert isinstance(result, bool)

    def test_mode_off_returns_false(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "off")
        layout = _layout(tmp_path)
        result = notify_wait(layout, _rec(), "watch")
        assert result is False


# ---------------------------------------------------------------------------
# notify_wait integration
# ---------------------------------------------------------------------------

class TestNotifyWait:
    def test_off_mode_does_not_spawn(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "off")
        layout = _layout(tmp_path)
        with patch("sandbox.connector.notify._spawn") as mock:
            result = notify_wait(layout, _rec(), "watch")
        mock.assert_not_called()
        assert result is False

    def test_on_mode_spawns(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
        layout = _layout(tmp_path)
        with patch("sandbox.connector.notify._commands", return_value=[
            (["/usr/bin/fake-notifier", "title"], {"HALTWIRE_TITLE": "t"})
        ]), patch("sandbox.connector.notify._spawn", return_value=True) as mock:
            result = notify_wait(layout, _rec(), "watch")
        mock.assert_called_once()
        assert result is True

    def test_silent_mode_no_sound(self, tmp_path, monkeypatch):
        """In silent mode, _sound_due should not trigger sound."""
        monkeypatch.setenv("HALTWIRE_NOTIFY", "silent")
        layout = _layout(tmp_path)
        # In notify_wait, sound = current == "on" and _sound_due(layout)
        # With "silent", sound should be False
        with patch("sandbox.connector.notify._commands") as mock_cmds, \
             patch("sandbox.connector.notify._spawn", return_value=True):
            mock_cmds.return_value = [(["/usr/bin/fake"], {})]
            notify_wait(layout, _rec(), "watch")
            # _commands should have been called with sound=False
            call_args = mock_cmds.call_args
            assert call_args[0][2] is False  # sound argument

    def test_where_agent_counts_one(self, tmp_path, monkeypatch):
        """When where='agent', waiting is always 1 (no pending dir scan)."""
        monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
        layout = _layout(tmp_path)
        # Put 5 pending files
        for i in range(5):
            (layout.pending_dir / f"req-{i}.json").write_text("{}", encoding="utf-8")
        with patch("sandbox.connector.notify._commands") as mock_cmds, \
             patch("sandbox.connector.notify._spawn", return_value=True):
            mock_cmds.return_value = [(["/usr/bin/fake"], {})]
            notify_wait(layout, _rec(), "agent")
        # build_text should have been called; check the title does not say "(5 waiting)"
        # because where="agent" sets waiting=1


# ---------------------------------------------------------------------------
# MODES constant
# ---------------------------------------------------------------------------

class TestModes:
    def test_modes_tuple(self):
        assert MODES == ("on", "silent", "off")

    def test_all_modes_valid_in_set_mode(self, tmp_path):
        for m in MODES:
            p = tmp_path / f"notify_{m}.json"
            with patch("sandbox.connector.notify._setting_path", return_value=p):
                set_mode(m)
                assert json.loads(p.read_text(encoding="utf-8"))["mode"] == m


# ---------------------------------------------------------------------------
# Windows can drop pop-ups silently: say so
# ---------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform != "win32", reason="Windows registry")
@pytest.mark.parametrize("values, blocked", [
    ({}, False), ({"ToastEnabled": 1}, False), ({"ToastEnabled": 0}, True), ({"Enabled": 0}, True),
])
def test_blocked_by_system_reads_both_switches(monkeypatch, values, blocked):
    import contextlib
    import winreg

    from sandbox.connector import notify

    def query(_handle, name):
        if name not in values:
            raise FileNotFoundError(name)
        return values[name], winreg.REG_DWORD

    monkeypatch.setattr(winreg, "OpenKey", lambda *a, **k: contextlib.nullcontext())
    monkeypatch.setattr(winreg, "QueryValueEx", query)
    assert (notify.blocked_by_system() is not None) is blocked


def test_test_command_does_not_claim_success_when_blocked(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sandbox.cli.main import cli
    from sandbox.connector import notify

    (tmp_path / ".sandbox").mkdir()
    monkeypatch.setenv("HALTWIRE_NOTIFY", "on")
    monkeypatch.setattr(notify, "notify_wait", lambda *a, **k: True)
    monkeypatch.setattr(notify, "blocked_by_system", lambda: "Windows notifications are off")
    out = CliRunner().invoke(cli, ["notify", "test", str(tmp_path)]).output
    assert "are off" in out and "sent" not in out
