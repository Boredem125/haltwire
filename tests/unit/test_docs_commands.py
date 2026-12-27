"""docs/COMMANDS.md names every command, and nothing that does not exist."""
import re
from pathlib import Path

import click

from sandbox.cli.main import cli

DOC = Path(__file__).resolve().parents[2] / "docs/COMMANDS.md"


def commands(group, path=()):
    for name, command in group.commands.items():
        if command.hidden:
            continue
        if not isinstance(command, click.Group) or command.invoke_without_command:
            yield " ".join((*path, name))
        if isinstance(command, click.Group):
            yield from commands(command, (*path, name))


def documented():
    """The first cell of a table row starts with `haltwire <command>`."""
    names = set(commands(cli))
    for text in re.findall(r"^\| `haltwire ([^`]+)`", DOC.read_text(encoding="utf-8"), re.M):
        words = [w for w in re.split(r"[ \[<]", text) if w]
        yield next((" ".join(words[:n]) for n in (3, 2, 1) if " ".join(words[:n]) in names), text)


def test_every_command_is_documented_and_exists():
    assert set(documented()) == set(commands(cli))
