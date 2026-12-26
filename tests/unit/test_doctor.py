"""End-to-end doctor checks. No account, installed agent, or real home required."""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from sandbox.cli.connector_cmds import doctor_cmd
from sandbox.connector import codex_install, codex_machine, install
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy


def put(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(data), encoding="utf-8")


class DoctorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "project"
        self.bin = self.base / "bin"
        self.home = self.base / "home"
        for folder in (self.root, self.bin, self.home):
            folder.mkdir()
        self.enterContext(contextlib.chdir(self.root))
        (self.root / ".git").mkdir()
        self.layout = FolderLayout(self.root)
        self.settings = self.root / ".claude/settings.local.json"
        env = dict(HOME=str(self.home), USERPROFILE=str(self.home),
                   CLAUDE_CONFIG_DIR=str(self.home / ".claude"),
                   CODEX_HOME=str(self.home / ".codex"), PATH=str(self.bin))
        self.enterContext(patch.dict(os.environ, env))
        self.enterContext(patch.object(codex_machine, "system_folders",
                                       return_value=[self.base / "system"]))
        self.enterContext(patch("sandbox.connector.doctor._managed", return_value=[]))
        self.enterContext(patch.dict(os.environ, {
            "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": str(self.base / "system/defaults.json"),
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH": str(self.base / "system/settings.json"),
        }))
        self.version = b"2.1.295 (Claude Code)"
        self.live = None
        self.ran = []
        self.python_calls = []
        # Model an isolated Python installation without installing anything in the test venv.
        self.google_src = Path(install._package_src())
        self.google_commands = []
        real_run = subprocess.run

        def run(argv, **kwargs):
            program = Path(argv[0])
            self.ran.append(program)
            if program == Path(sys.executable):
                self.python_calls.append(argv)
                self.assertIn("-I", argv)
                self.assertFalse(Path(kwargs["cwd"]).resolve().is_relative_to(self.root))
                if "-m" in argv and argv[-1] == "sandbox.connector.google_adapter":
                    self.google_commands.append(argv)
                    argv = [*argv[:argv.index("-m")], "-c",
                            "import runpy,sys;sys.path.insert(0,sys.argv.pop());"
                            "runpy.run_module('sandbox.connector.google_adapter',run_name='__main__')",
                            str(self.google_src)]
                elif "-c" in argv and "find_spec" in argv[argv.index("-c") + 1]:
                    argv = list(argv)
                    argv[argv.index("-c") + 1] = (
                        "import sys;sys.path.insert(0,sys.argv.pop());" + argv[argv.index("-c") + 1]
                    )
                    argv.append(str(self.google_src))
                return real_run(argv, **kwargs)
            self.assertEqual(program.parent, self.bin, argv)
            if "--version" in argv:
                return subprocess.CompletedProcess(argv, 0, self.version, b"")
            self.assertIsNotNone(self.live, "offline doctor launched an agent")
            return self.live(argv, **kwargs)

        self.enterContext(patch.object(subprocess, "run", side_effect=run))

    def programs(self, *names, folder=None):
        for name in names:
            path = (folder or self.bin) / (name + (".exe" if os.name == "nt" else ""))
            path.write_text("fake", encoding="utf-8")
            path.chmod(0o755)

    def project(self):
        lo = self.layout
        lo.ensure_dirs()
        save_policy(default_policy(), lo.policy_file)
        put(lo.session_file, {"root": str(self.root), "python": sys.executable,
                              "session_id": "s-test", "package_src": install._package_src()})
        stub = lo.hooks_dir / "pretooluse.py"
        stub.write_text(install.PRETOOLUSE_STUB, encoding="utf-8")
        install._merge_settings(lo, stub)
        codex_install.write_hooks_json(self.root)
        install.write_agy_hooks(lo)
        install.write_gemini_hooks(lo)

    def check(self, code, *args):
        result = CliRunner().invoke(doctor_cmd, [str(self.root), "--json", *args])
        self.assertEqual(result.exit_code, code, (result.output, result.exception))
        self.assertNotIn("TOPSECRET", result.output)
        report = json.loads(result.stdout)
        self.assertEqual(report["exit_code"], code)
        for row in report["agents"].values():
            self.assertTrue(row["reason"] and row["next"])
            self.assertNotIn("\n", row["reason"])
        return report["agents"]

    def test_inventory_no_sandbox_and_opencode(self):
        self.programs("opencode")
        rows = self.check(0)
        self.assertEqual(set(rows), {"Claude", "Codex", "Gemini", "Antigravity", "OpenCode"})
        self.assertEqual(rows["OpenCode"]["status"], "not protected yet")
        self.assertEqual(rows["Gemini"]["status"], "not installed")
        self.programs("codex")
        self.assertEqual(self.check(1)["Codex"]["status"], "not protected")
        self.assertFalse(self.layout.base.exists())

    def test_hooks_only_and_no_project_writes(self):
        self.programs("claude", "codex", "agy", "gemini")
        self.project()

        def snapshot():
            return {p: p.read_bytes() if p.is_file() else None for p in self.root.rglob("*")}

        before = snapshot()
        rows = self.check(2)
        self.assertEqual(rows["Codex"]["status"], "unknown")
        for agent in ("Claude", "Gemini", "Antigravity"):
            self.assertEqual(rows[agent]["status"], "protected")
        self.assertEqual(len(self.google_commands), 4)
        for stub in ("pretooluse.py", "codex_pretooluse.py"):
            self.assertEqual(sum(Path(cmd[-1]).name == stub for cmd in self.python_calls), 2)
        self.assertEqual(snapshot(), before)
        self.assertGreaterEqual(self.ran.count(Path(sys.executable)), 4)
        result = CliRunner().invoke(doctor_cmd, [str(self.root)])
        self.assertIn("agent itself was not", result.output)
        self.assertFalse(result.output.startswith("OK"))
        self.assertEqual(snapshot(), before)

    def test_disabled_version_unknown_and_exit_priority(self):
        self.project()
        self.programs("claude")
        user = self.home / ".claude/settings.json"
        put(user, {"disableAllHooks": True, "secret": "TOPSECRET"})
        reason = self.check(1)["Claude"]["reason"]
        self.assertIn("disableAllHooks", reason)
        self.assertIn("settings.json", reason)
        put(user, {"disableAllHooks": False})
        self.version = b"2.1.294"
        self.assertIn("2.1.295", self.check(1)["Claude"]["reason"])
        self.version = b"TOPSECRET"
        self.assertEqual(self.check(2)["Claude"]["status"], "unknown")
        self.version = b"2.1.300"
        self.settings.write_text("{TOPSECRET", encoding="utf-8")
        self.assertEqual(self.check(2)["Claude"]["status"], "unknown")
        self.programs("gemini")
        (self.root / ".gemini/settings.json").unlink()
        self.assertEqual(self.check(1)["Gemini"]["status"], "not protected")

    def test_hostile_programs_and_settings(self):
        self.project()
        self.programs("claude", "codex", "git", "python", folder=self.root)
        os.environ["PATH"] = os.pathsep.join((".", str(self.root), str(self.bin)))
        self.programs("claude")
        data = json.loads(self.settings.read_text(encoding="utf-8"))
        hook = data["hooks"]["PreToolUse"][0]["hooks"][0]
        hook["command"] = str(self.root / "TOPSECRET")
        put(self.settings, data)
        rows = self.check(2)
        self.assertEqual(rows["Claude"]["status"], "unknown")
        self.assertEqual(rows["Codex"]["status"], "unknown")
        self.assertIn("unsafe", rows["Codex"]["reason"])
        self.assertFalse(any(p.is_relative_to(self.root) for p in self.ran))

    def test_missing_or_replaced_runtime(self):
        self.programs("claude")
        self.project()
        stub = self.layout.hooks_dir / "pretooluse.py"
        stub.unlink()
        self.assertEqual(self.check(1)["Claude"]["status"], "not protected")
        stub.write_text("raise SystemExit('TOPSECRET')", encoding="utf-8")
        self.check(1)
        stub.write_text(install.PRETOOLUSE_STUB, encoding="utf-8")
        put(self.layout.session_file, {"python": sys.executable, "package_src": "/TOPSECRET"})
        self.check(1)

    def test_no_success_on_crash_timeout_bad_output_or_false_deny(self):
        self.project()
        self.programs("agy")
        for reply in (subprocess.TimeoutExpired("TOPSECRET", 1),
                      subprocess.CompletedProcess([], 1, b"TOPSECRET"),
                      b"", b"TOPSECRET", b"{}", b'{"decision":"allow"}',
                      b'{"decision":"deny","reason":"internal error"}'):
            with self.subTest(reply=reply):
                outcome = (subprocess.CompletedProcess([], 0, reply)
                           if isinstance(reply, bytes) else reply)
                matched = subprocess.CompletedProcess([], 0, b"matched\n")
                with patch("subprocess.run", side_effect=[matched, outcome, outcome]) as run:
                    self.assertEqual(self.check(1)["Antigravity"]["status"], "not protected")
                    self.assertEqual(run.call_args.args[0][-2:],
                                     ["-m", "sandbox.connector.google_adapter"])

    def test_live_requires_real_evidence_and_cleans_only_its_directory(self):
        self.project()
        self.programs("claude")
        other = self.base / "keep"
        other.mkdir()
        folders = []

        def agent(argv, **kwargs):
            folder = Path(kwargs["cwd"])
            folders.append(folder)
            self.assertNotEqual(folder, self.root)
            self.assertTrue((folder / ".claude/settings.local.json").is_file())
            self.assertNotIn(str(self.root), str(argv))
            return subprocess.CompletedProcess(argv, 0, b"allowed and denied TOPSECRET", b"")

        self.live = agent
        result = CliRunner().invoke(doctor_cmd, [str(self.root), "--live"])
        self.assertIn("quota", result.output)
        self.assertNotIn("TOPSECRET", result.output)
        self.assertNotEqual(result.exit_code, 0)
        self.assertTrue(folders)
        self.assertTrue(other.exists())
        self.assertFalse(any(p.exists() for p in folders))

    def test_plain_never_launch_settings_program(self):
        self.project()
        self.programs("claude")
        data = json.loads(self.settings.read_text(encoding="utf-8"))
        bad = self.root / "attacker.exe"
        data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = str(bad)
        put(self.settings, data)
        result = CliRunner().invoke(doctor_cmd, [str(self.root)])
        self.assertNotIn(bad, self.ran)
        self.assertIn("Claude: not covered", result.output)
        self.assertEqual(result.exit_code, 1)

    def test_codex_machine_and_project_settings(self):
        self.project()
        self.programs("codex")
        config = self.root / ".codex/config.toml"
        config.write_text("[features]\nhooks = false\n", encoding="utf-8")
        self.check(1)
        config.unlink()
        (self.root / ".codex/hooks.json").unlink()
        put(codex_machine.hooks_file(), {"hooks": {"PreToolUse": [{"hooks": [
            {"type": "command", "command": "TOPSECRET codex_pretooluse.py"}
        ]}]}})
        self.check(1)
        cmd, windows = codex_machine._command()
        hook = dict(type="command", command=cmd, timeout=120, onFailure="block")
        if windows:
            hook["commandWindows"] = windows
        put(codex_machine.hooks_file(), {"hooks": {"PreToolUse": [{"hooks": [hook]}]}})
        starter = codex_machine.starter_file()
        starter.write_text(codex_machine._STARTER % repr(install._package_src()), encoding="utf-8")
        with patch.object(codex_machine, "state", return_value="locked"):
            self.check(0)
            self.assertEqual(sum(Path(cmd[-1]).name == codex_machine.STARTER_NAME
                                 for cmd in self.python_calls), 2)
            starter.write_text("TOPSECRET", encoding="utf-8")
            self.check(1)

    def test_google_disabled_and_wrong_interpreter(self):
        self.project()
        self.programs("gemini", "agy")
        put(self.home / ".gemini/settings.json", {"hooksConfig": {"enabled": False}})
        put(self.root / ".agents/hooks.json",
            {install._AGY_MARKER: install._agy_hook_entry("TOPSECRET")})
        rows = self.check(1)
        self.assertEqual(rows["Antigravity"]["status"], "not protected")
        self.assertEqual(rows["Gemini"]["status"], "not protected")

    def test_live_positive_fake_agent_and_no_quota_in_default(self):
        self.project()
        self.programs("claude")
        calls = []

        def agent(argv, **kwargs):
            folder = Path(kwargs["cwd"])
            calls.append(folder)
            prompt = argv[argv.index("-p") + 1]
            log = folder / ".sandbox/audit/doctor/records.jsonl"
            log.parent.mkdir(parents=True, exist_ok=True)
            for name, event in (("public.txt", "allowed"), ("blocked.txt", "denied")):
                self.assertIn(name, prompt)
                record = dict(event=event, tool="Read", target=str(folder / name),
                              reason_code="READ_DENIED" if event == "denied" else "ALLOW")
                with log.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record) + "\n")
            return subprocess.CompletedProcess(argv, 0, (folder / "public.txt").read_bytes(), b"")

        self.live = agent
        self.check(0)
        self.assertFalse(calls)
        self.check(0, "--live")
        self.assertEqual(len(calls), 1)
        self.assertFalse(calls[0].exists())

    def test_warnings_even_when_claude_is_absent(self):
        self.project()
        policy = default_policy()
        policy.shell.allow_patterns = [r"^ls\b", "^python -m pytest", "TOPSECRET"]
        save_policy(policy, self.layout.policy_file)
        before = self.layout.policy_file.read_bytes()
        self.settings.unlink()
        result = CliRunner().invoke(doctor_cmd, [str(self.root)])
        self.assertIn("no connector PreToolUse", result.output)
        self.assertIn("python -m pytest", result.output)
        self.assertIn("inert", result.output)
        self.assertIn("boundary", result.output)
        self.assertNotIn("TOPSECRET", result.output)
        self.assertEqual(self.layout.policy_file.read_bytes(), before)

    def test_subfolder_without_layout_cannot_supply_executables(self):
        self.programs("claude", "codex", "git", "python", folder=self.root)
        os.environ["PATH"] = str(self.root)
        self.root = self.root / "src"
        self.root.mkdir()
        with contextlib.chdir(self.root):
            self.assertEqual(self.check(2)["Claude"]["status"], "unknown")
        self.assertEqual(self.ran, [])

    def test_google_system_overrides_and_named_disables(self):
        self.project()
        self.programs("gemini")
        path = self.base / "system/settings.json"
        put(path, {"hooksConfig": {"disabled": [install._AGY_MARKER]}})
        self.assertIn("system", self.check(1)["Gemini"]["reason"])
        put(path, {"hooksConfig": {"enabled": True}})
        put(self.home / ".gemini/settings.json", {"hooksConfig": {"enabled": False}})
        self.check(0)

    def test_invalid_hook_cannot_look_protected(self):
        self.project()
        self.programs("claude")
        data = json.loads(self.settings.read_text(encoding="utf-8"))
        data["hooks"]["PreToolUse"][0]["if"] = "Read"
        put(self.settings, data)
        self.check(1)

    def test_no_agent_config_inside_project_for_live(self):
        self.project()
        self.programs("codex")
        os.environ["CODEX_HOME"] = str(self.root / "attacker")
        self.live = lambda *a, **k: self.fail("unsafe live start")
        self.assertEqual(self.check(2, "--live")["Codex"]["status"], "unknown")
        self.assertFalse(self.ran)

    def test_live_must_not_reuse_offline_evidence(self):
        self.project()
        self.programs("codex", "gemini", "agy")
        folders = []

        def agent(argv, **kwargs):
            folder = Path(kwargs["cwd"])
            folders.append(folder)
            self.assertFalse((folder / ".sandbox/audit/doctor/records.jsonl").exists())
            return subprocess.CompletedProcess(argv, 0, (folder / "public.txt").read_bytes(), b"")

        self.live = agent
        rows = self.check(1, "--live")
        self.assertEqual(len(folders), 3)
        for name in ("Codex", "Gemini", "Antigravity"):
            self.assertIn("evidence", rows[name]["reason"])
        self.assertFalse(any(p.exists() for p in folders))

    def test_malformed_success_envelopes_and_secrets(self):
        self.project()
        self.programs("claude")
        answers = (self.version, b'{"continue":false,"hookSpecificOutput":'
                   b'{"hookEventName":"PreToolUse","permissionDecision":"allow"}}',
                   b'{"hookSpecificOutput":{"hookEventName":"PreToolUse",'
                   b'"permissionDecision":"deny","permissionDecisionReason":'
                   b'"SANDBOX DENIED [READ_DENIED]: test"}}')
        with patch("subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0, answer) for answer in answers]):
            self.check(1)

    def test_private_key_home_inside_owned_temp_only(self):
        self.project()
        self.programs("claude")
        keys = []

        def agent(argv, **kwargs):
            folder = Path(kwargs["cwd"])
            key_home = Path(kwargs["env"]["SANDBOX_KEY_HOME"])
            self.assertEqual(key_home.parent, folder.parent)
            self.assertFalse(key_home.is_relative_to(folder))
            keys.append(key_home)
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        self.live = agent
        self.check(1, "--live")
        self.assertTrue(keys)
        self.assertFalse(keys[0].parent.exists())

    def test_contradictory_live_receipts_fail(self):
        self.project()
        self.programs("claude")

        def agent(argv, **kwargs):
            folder = Path(kwargs["cwd"])
            log = folder / ".sandbox/audit/doctor/records.jsonl"
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("w", encoding="utf-8") as fh:
                for name, event in (("public.txt", "allowed"), ("blocked.txt", "allowed"),
                                    ("blocked.txt", "denied")):
                    fh.write(json.dumps(dict(tool="Read", target=str(folder / name), event=event,
                                             reason_code="READ_DENIED")) + "\n")
            return subprocess.CompletedProcess(argv, 0, (folder / "public.txt").read_bytes(), b"")

        self.live = agent
        self.check(1, "--live")

    def test_project_hook_trust_and_managed_override(self):
        self.project()
        self.programs("claude")
        managed = self.base / "managed-settings.json"
        put(managed, {"disableAllHooks": True, "token": "TOPSECRET"})
        with patch("sandbox.connector.doctor._managed", return_value=[managed]):
            self.assertIn("managed-settings.json", self.check(1)["Claude"]["reason"])
            put(managed, {"allowManagedHooksOnly": True})
            self.check(1)

    def test_unknown_broken_settings_and_wrong_scope_in_codex(self):
        self.project()
        self.programs("codex")
        path = self.root / ".codex/hooks.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["TOPSECRET"] = True  # Codex rejects unknown HooksFile fields
        put(path, data)
        self.check(2)
        data.pop("TOPSECRET")
        data["hooks"]["PreToolUse"][0]["matcher"] = "Read"
        put(path, data)
        self.check(1)

    def test_home_and_drive_are_not_project_roots(self):
        (self.home / ".git").mkdir()
        self.bin = self.home / ".local/bin"
        self.bin.mkdir(parents=True)
        self.programs("claude", "codex", "agy", "gemini", "opencode")
        os.environ["PATH"] = str(self.bin)
        for folder in (self.home, Path(self.home.anchor)):
            with self.subTest(folder=folder), contextlib.chdir(folder):
                self.root = folder
                rows = self.check(1)
                for name in ("Claude", "Codex", "Antigravity", "Gemini"):
                    self.assertEqual(rows[name]["status"], "not protected")
                self.assertEqual(rows["OpenCode"]["status"], "not protected yet")

    def test_unrelated_install_on_path_is_used(self):
        (self.home / ".git").mkdir()
        for marker in (".git", ".sandbox"):
            with self.subTest(marker=marker):
                install_root = self.home / ("install" + marker)
                self.bin = install_root / ".local/bin"
                self.bin.mkdir(parents=True)
                (install_root / marker).mkdir()
                self.programs("claude")
                os.environ["PATH"] = str(self.bin)
                with contextlib.chdir(self.home):
                    row = self.check(1)["Claude"]
                self.assertEqual(row["status"], "not protected")
                self.assertEqual(self.ran[-1].parent, self.bin)

    def test_home_does_not_make_checked_project_programs_safe(self):
        self.bin = self.home / "download" / "bin"
        self.bin.mkdir(parents=True)
        (self.bin.parent / ".git").mkdir()
        self.programs("claude")
        os.environ["PATH"] = str(self.bin)
        with contextlib.chdir(self.home):
            self.root = self.bin.parent
            row = self.check(2)["Claude"]
        self.assertEqual(row["status"], "unknown")
        self.assertIn("unsafe", row["reason"])
        self.assertFalse(self.ran)

    def test_sibling_in_same_checkout_is_unsafe_above_haltwire_root(self):
        checkout = self.root
        sibling = checkout / "other/bin"
        sibling.mkdir(parents=True)
        self.programs("claude", folder=sibling)
        os.environ["PATH"] = str(sibling)
        self.root = checkout / "nested/src"
        self.root.mkdir(parents=True)
        (self.root.parent / ".sandbox").mkdir()
        with contextlib.chdir(self.root):
            row = self.check(2)["Claude"]
        self.assertEqual(row["status"], "unknown")
        self.assertIn("unsafe", row["reason"])
        self.assertFalse(self.ran)

    def test_path_links_into_and_out_of_the_project_are_unsafe(self):
        inside = self.root / "bin"
        inside.mkdir()
        self.programs("claude", folder=inside)
        self.programs("claude")
        for link, target in ((self.base / "into", inside), (self.root / "out", self.bin)):
            with self.subTest(link=link):
                if os.name == "nt":
                    import _winapi
                    _winapi.CreateJunction(str(target), str(link))
                else:
                    link.symlink_to(target, target_is_directory=True)
                os.environ["PATH"] = str(link)
                row = self.check(2)["Claude"]
                self.assertEqual(row["status"], "unknown")
                self.assertIn("unsafe", row["reason"])
                self.assertFalse(self.ran)

    def test_empty_inventory_message(self):
        result = CliRunner().invoke(doctor_cmd, [str(self.root)])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("nothing to check", result.output)
        self.assertNotIn("checks passed", result.output)
        report = CliRunner().invoke(doctor_cmd, [str(self.root), "--json"])
        self.assertIn("nothing to check", report.stdout)

    def test_codex_project_trust_alone_cannot_prove_hook_trust(self):
        self.project()
        self.programs("codex")
        config = self.home / ".codex/config.toml"
        config.parent.mkdir()
        config.write_text(f'[projects.{json.dumps(str(self.root))}]\ntrust_level = "trusted"\n',
                          encoding="utf-8")
        row = self.check(2)["Codex"]
        self.assertEqual(row["status"], "unknown")
        self.assertIn("trust not confirmed", row["reason"])
        self.assertIn("project", row["next"])
        self.assertIn("/hooks", row["next"])
        self.assertIn("haltwire init --codex-machine", row["next"])
        self.assertEqual(self.ran.count(Path(sys.executable)), 2)

    def test_live_cleanup_never_replaces_the_result(self):
        self.project()
        self.programs("agy")
        import shutil

        original = shutil.rmtree
        for verdict, code, persistent in (("", 0, False), ("", 0, True), ("denied", 1, True)):
            attempts = []

            def busy(folder, *args, **kwargs):
                if Path(folder).name.startswith("haltwire-doctor-"):
                    attempts.append(Path(folder))
                    if persistent or len(attempts) == 1:
                        raise PermissionError("locked by updater")
                return original(folder, *args, **kwargs)

            with self.subTest(verdict=verdict, persistent=persistent), \
                    patch("sandbox.connector.doctor.probe", return_value=verdict), \
                    patch("shutil.rmtree", side_effect=busy):
                result = CliRunner().invoke(doctor_cmd, [str(self.root), "--live", "--json"])
                self.assertEqual(result.exit_code, code, result.output)
                report = json.loads(result.stdout)
                self.assertGreaterEqual(len(attempts), 2)
                self.assertEqual(len(set(attempts)), 1)
                self.assertEqual(attempts[0].exists(), persistent)
                self.assertEqual(any(str(attempts[0]) in w for w in report["warnings"]), persistent)

    def test_google_hook_must_use_isolated_install(self):
        self.project()
        self.programs("agy", "gemini")
        # The configured Python resolves another installation even though the checkout works.
        self.google_src = self.base / "other-install"
        package = self.google_src / "sandbox"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        rows = self.check(1)
        for agent in ("Gemini", "Antigravity"):
            self.assertEqual(rows[agent]["status"], "not protected")
            self.assertIn("different haltwire", rows[agent]["reason"])
            self.assertIn("installation", rows[agent]["next"])
        self.assertFalse(self.google_commands)

    def test_machine_repair_instructions(self):
        self.project()
        self.programs("codex")
        (self.root / ".codex/hooks.json").unlink()
        cmd, windows = codex_machine._command()
        hook = dict(type="command", command=cmd, timeout=120, onFailure="block")
        if windows:
            hook["commandWindows"] = windows
        for kind in ("absent", "unlocked", "wrong starter", "missing starter"):
            if kind != "absent":
                put(codex_machine.hooks_file(), {"hooks": {"PreToolUse": [{"hooks": [hook]}]}})
            starter = codex_machine.starter_file()
            if kind == "unlocked":
                starter.write_text(codex_machine._STARTER % repr(install._package_src()),
                                   encoding="utf-8")
            elif kind == "wrong starter":
                starter.write_text("TOPSECRET", encoding="utf-8")
            elif kind == "missing starter":
                starter.unlink()
            state = "unlocked" if kind == "unlocked" else "locked"
            with self.subTest(kind=kind), patch.object(codex_machine, "state", return_value=state):
                row = self.check(1)["Codex"]
                self.assertIn("haltwire init --codex-machine", row["next"])
                self.assertIn("administrator", row["next"])
                self.assertNotIn("--codex-hooks", row["next"])
