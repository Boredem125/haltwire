"""`haltwire badge`: show haltwire's state in the status line of Claude Code.

It changes only the settings of the person who runs it, without administrator rights.
"""
from __future__ import annotations

import json
from pathlib import Path

import click

from sandbox.connector import badge

_BOTH = """\
Claude Code shows only one status line. To see both, save this as a script and make it your
status line command yourself{shell}, with "refreshInterval": {seconds}.
Put your command from above in place of YOUR COMMAND:

    #!/bin/sh
    input=$(cat)
    printf '%s' "$input" | {ours}
    printf '%s' "$input" | YOUR COMMAND
"""


@click.group("badge", invoke_without_command=True)
@click.pass_context
def badge_group(ctx: click.Context) -> None:
    """Badge in Claude Code's status line: on / off. Alone: show the state."""
    if ctx.invoked_subcommand is None:
        _show()


def _show() -> None:
    state, reason = badge.status(Path.cwd())
    click.echo(f"Badge: {state}" + (f" ({reason})" if reason else ""))
    if state == "off" and not reason:
        click.echo("Turn it on with: haltwire badge on")
    elif state == "broken":
        click.echo("haltwire badge on repairs it or says what to do. haltwire badge off removes it.")


def _show_other(entry) -> None:
    click.echo(f"{badge.settings_file()} has another status line. Nothing was changed.")
    click.echo("  " + json.dumps(entry))


@badge_group.command("on")
def badge_on() -> None:
    """Add the badge to your own Claude settings."""
    try:
        changed = badge.turn_on()
    except badge.OtherStatusLine as exc:
        _show_other(exc.entry)
        ours = badge.entry()
        shell = " (it needs Git Bash)" if ours["command"].endswith('.ps1"') else ""
        click.echo(_BOTH.format(shell=shell, seconds=ours["refreshInterval"], ours=ours["command"]))
        raise SystemExit(1) from None
    except badge.BadgeError as exc:
        raise click.ClickException(str(exc)) from exc
    if not changed:
        click.echo("The badge is already on.")
        return
    click.echo(f"Badge added to {badge.settings_file()}.")
    state, reason = badge.status()
    if state != "on":
        click.echo(f"It won't show yet: {reason}.")


@badge_group.command("off")
def badge_off() -> None:
    """Remove the badge from your own Claude settings."""
    try:
        changed = badge.turn_off()
    except badge.OtherStatusLine as exc:
        _show_other(exc.entry)
        return
    except badge.BadgeError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Badge removed from {badge.settings_file()}." if changed
               else "The badge is already off.")


def register(cli: click.Group) -> None:
    """Attach the badge commands to *cli*."""
    cli.add_command(badge_group)
