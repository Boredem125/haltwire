"""A project with old hooks and a throwaway machine-wide installation."""
import json
import shutil

import pytest
from click.testing import CliRunner

from sandbox.cli.main import cli
from sandbox.connector import machine_install as mi
from sandbox.connector import project_hooks
from sandbox.connector.workspace import existing

from .s3_fixture import machine_tree  # noqa: F401
from .test_s3_repair import clean_env, run_hidden

LOCAL, SHARED, CODEX = ".claude/settings.local.json", ".claude/settings.json", ".codex/hooks.json"


class Move:
    def __init__(self, base, monkeypatch):
        self.base, self.patch, self.root = base, monkeypatch, base / "work"
        (base / "home").mkdir()
        self.root.mkdir()
        for key in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(key, str(base / "home"))
        monkeypatch.setenv("SANDBOX_KEY_HOME", str(base / "keys"))
        monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(self.root))
        for key in ("CLAUDECODE", "SANDBOX_ENV"):
            monkeypatch.delenv(key, raising=False)
        monkeypatch.setattr("sandbox.connector.install._version_warnings", lambda: [])

    def cli(self, *args, code=0, **options):
        out = CliRunner().invoke(cli, [*args], **options)
        assert out.exception is None or isinstance(out.exception, SystemExit), out.exc_info
        assert out.exit_code == code, out.output
        return out.output

    def init(self, *args, root=None, code=0, **options):
        return self.cli("init", str(root or self.root), "--preset", "strict", "--no-canaries", *args,
                        *(["--replace-policy"] if (root or self.root).joinpath(".sandbox").exists() else []),
                        code=code, **options)

    def machine(self, *args, action="init"):
        return self.cli(action, "--global", *args)

    def old(self, *args, root=None):
        """What a project looks like before the machine-wide hook is installed."""
        return self.init("--codex-hooks", *args, root=root)

    def own(self, root=None):
        """{file: events with a haltwire entry}."""
        return {name: events for agent in mi.AGENTS
                for name, events in project_hooks.own(root or self.root, agent)[0].items()}

    def edit(self, name, change):
        file = self.root / name
        data = json.loads(file.read_text(encoding="utf-8"))
        change(data)
        file.write_text(json.dumps(data, indent=3), encoding="utf-8")

    def git(self, *args):
        git = shutil.which("git")
        out = run_hidden([git, "-C", str(self.root), *args], env=clean_env(HOME=str(self.base / "home")))
        assert out.returncode == 0, out.stderr
        return out.stdout

    def layout(self):
        return existing(self.root)


@pytest.fixture
def place(machine_tree, monkeypatch):  # noqa: F811
    return Move(machine_tree, monkeypatch)
