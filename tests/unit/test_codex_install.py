"""Tests for codex_install: write and remove .codex/hooks.json entries.

Covers issues #5 (no custom marker field), #9 (stub-based launch),
#11 (unparseable hooks.json must not be overwritten).
"""
from __future__ import annotations

import json

import pytest

from sandbox.connector import codex_install as ci


@pytest.fixture
def project(tmp_path):
    return tmp_path


# ---------------------------------------------------------------- #5: no custom marker

class TestNoCustomMarker:
    """Issue #5: the HookHandlerConfig enum does not use deny_unknown_fields
    (source: codex-rs/protocol/src/hooks.rs, tagged enum without the attr),
    but we recognise our entry by command string, not a custom field."""

    def test_no_marker_field_in_output(self, project):
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][-1]["hooks"][0]
        assert "_marker" not in hook

    def test_recognised_by_command_signature(self, project):
        ci.write_hooks_json(project)
        data = json.loads((project / ".codex" / "hooks.json").read_text(encoding="utf-8"))
        groups = data["hooks"]["PreToolUse"]
        assert any(ci._is_haltwire_group(g) for g in groups)

    def test_idempotent_without_marker(self, project):
        ci.write_hooks_json(project)
        ci.write_hooks_json(project)
        data = json.loads((project / ".codex" / "hooks.json").read_text(encoding="utf-8"))
        haltwire = [g for g in data["hooks"]["PreToolUse"] if ci._is_haltwire_group(g)]
        assert len(haltwire) == 1


# ---------------------------------------------------------------- #9: stub-based launch

class TestStubLaunch:
    """Issue #9: -I makes Python ignore PYTHONPATH, so the command must use
    a stub file that adds package_src from session.json. Source: existing
    stubs in hook_templates.py use the same pattern."""

    def test_command_uses_stub_file(self, project):
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][-1]["hooks"][0]
        # Must reference the stub file, not -m
        assert "codex_pretooluse.py" in hook["command"]
        assert "-m sandbox.connector.codex_adapter" not in hook["command"]

    def test_command_has_dash_I(self, project):
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][-1]["hooks"][0]
        assert "-I" in hook["command"]

    def test_stub_file_written(self, project):
        ci.write_hooks_json(project)
        stub = project / ".sandbox" / "hooks" / "codex_pretooluse.py"
        assert stub.exists()
        content = stub.read_text(encoding="utf-8")
        assert "package_src" in content
        assert "origin" in content.lower()

    def test_command_quotes_path(self, project):
        """Paths with spaces must be quoted."""
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][-1]["hooks"][0]
        # Both python path and stub path should be quoted
        assert '"' in hook["command"]


# ---------------------------------------------------------------- #11: corrupt file

class TestCorruptFile:
    """Issue #11: a hooks.json that cannot be parsed must not be overwritten."""

    def test_corrupt_raises_error(self, project):
        codex_dir = project / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        (codex_dir / "hooks.json").write_text("not json {{{", encoding="utf-8")
        with pytest.raises(ci.HooksJsonParseError):
            ci.write_hooks_json(project)

    def test_non_object_raises_error(self, project):
        codex_dir = project / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        (codex_dir / "hooks.json").write_text("[1, 2, 3]", encoding="utf-8")
        with pytest.raises(ci.HooksJsonParseError):
            ci.write_hooks_json(project)

    def test_original_preserved_on_error(self, project):
        codex_dir = project / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        original = "not json {{{"
        (codex_dir / "hooks.json").write_text(original, encoding="utf-8")
        with pytest.raises(ci.HooksJsonParseError):
            ci.write_hooks_json(project)
        # File must not have been overwritten
        assert (codex_dir / "hooks.json").read_text(encoding="utf-8") == original


# ---------------------------------------------------------------- write

class TestWriteHooksJson:
    def test_creates_codex_dir_and_file(self, project):
        path = ci.write_hooks_json(project)
        assert path.exists()
        assert path.name == "hooks.json"
        assert path.parent.name == ".codex"

    def test_file_is_valid_json(self, project):
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "hooks" in data
        assert "PreToolUse" in data["hooks"]

    def test_hook_has_command_type(self, project):
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][-1]["hooks"][0]
        assert hook["type"] == "command"

    def test_hook_has_timeout(self, project):
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][-1]["hooks"][0]
        assert hook["timeout"] == 120

    def test_hook_has_on_failure_block(self, project):
        path = ci.write_hooks_json(project)
        data = json.loads(path.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][-1]["hooks"][0]
        assert hook["onFailure"] == "block"

    def test_preserves_other_hooks(self, project):
        codex_dir = project / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        existing = {
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool"}]}
                ],
                "PostToolUse": [
                    {"hooks": [{"type": "command", "command": "post-hook"}]}
                ],
            }
        }
        (codex_dir / "hooks.json").write_text(json.dumps(existing), encoding="utf-8")
        ci.write_hooks_json(project)
        data = json.loads((codex_dir / "hooks.json").read_text(encoding="utf-8"))
        assert any("other-tool" in str(g) for g in data["hooks"]["PreToolUse"])
        assert "PostToolUse" in data["hooks"]


# ---------------------------------------------------------------- remove

class TestRemoveHooksJson:
    def test_removes_haltwire_entry(self, project):
        ci.write_hooks_json(project)
        assert ci.remove_hooks_json(project) is True

    def test_preserves_other_hooks_on_remove(self, project):
        codex_dir = project / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        existing = {
            "hooks": {"PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "other"}]},
            ]}
        }
        (codex_dir / "hooks.json").write_text(json.dumps(existing), encoding="utf-8")
        ci.write_hooks_json(project)
        ci.remove_hooks_json(project)
        data = json.loads((codex_dir / "hooks.json").read_text(encoding="utf-8"))
        assert any("other" in str(g) for g in data["hooks"]["PreToolUse"])

    def test_no_op_when_no_file(self, project):
        assert ci.remove_hooks_json(project) is False

    def test_no_op_when_no_haltwire(self, project):
        codex_dir = project / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        (codex_dir / "hooks.json").write_text(json.dumps({
            "hooks": {"PreToolUse": [
                {"hooks": [{"type": "command", "command": "other"}]}
            ]}
        }), encoding="utf-8")
        assert ci.remove_hooks_json(project) is False


# ---------------------------------------------------------------- origin check

class TestOriginCheck:
    def test_pass_when_outside(self, project):
        assert ci.origin_check(project) is None


# ---------------------------------------------------------------- init and uninstall

def test_init_and_uninstall_through_the_cli(tmp_path):
    from click.testing import CliRunner

    from sandbox.cli.main import cli

    (tmp_path / ".codex").mkdir()
    mine = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "echo mine"}]}]}}
    hooks = tmp_path / ".codex" / "hooks.json"
    hooks.write_text(json.dumps(mine), encoding="utf-8")

    out = CliRunner().invoke(cli, ["init", str(tmp_path), "--codex-hooks", "--no-mcp", "--no-canaries"])
    assert out.exit_code == 0, out.output
    assert "does NOT use these checks until" in out.output and "/hooks" in out.output
    assert "codex_pretooluse.py" in hooks.read_text(encoding="utf-8")
    assert (tmp_path / ".sandbox" / "hooks" / "codex_pretooluse.py").is_file()

    out = CliRunner().invoke(cli, ["uninstall", str(tmp_path)], input="y\n")
    assert out.exit_code == 0, out.output
    assert json.loads(hooks.read_text(encoding="utf-8")) == mine


def test_init_stops_on_a_broken_hooks_file_and_keeps_it(tmp_path):
    from click.testing import CliRunner

    from sandbox.cli.main import cli

    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{broken", encoding="utf-8")
    out = CliRunner().invoke(cli, ["init", str(tmp_path), "--codex-hooks", "--no-canaries"])
    assert out.exit_code != 0
    assert (tmp_path / ".codex" / "hooks.json").read_text(encoding="utf-8") == "{broken"
