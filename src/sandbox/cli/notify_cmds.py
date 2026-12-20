"""`haltwire notify`: manage desktop pop-up notifications.

Approver CLI: a human runs it, never the agent (classify denies it).
"""
from __future__ import annotations

import os

import click


@click.group("notify", invoke_without_command=True)
@click.pass_context
def notify_group(ctx: click.Context) -> None:
    """Desktop pop-up notifications: on / silent / off / status / test."""
    if ctx.invoked_subcommand is None:
        ctx.invoke(notify_status)


@notify_group.command("status")
def notify_status() -> None:
    """Show the current pop-up notification mode."""
    from sandbox.connector.notify import mode

    env = os.environ.get("HALTWIRE_NOTIFY", "").strip()
    current = mode()
    click.echo(f"Notification mode: {current}")
    if env:
        click.echo(f"  Set by HALTWIRE_NOTIFY={env} (environment variable takes precedence)")
    else:
        click.echo("  Saved per user. Change with: haltwire notify on|silent|off")
    _warn_if_blocked()


@notify_group.command("on")
def notify_on() -> None:
    """Turn pop-ups on (with sound)."""
    _set("on")


@notify_group.command("silent")
def notify_silent() -> None:
    """Turn pop-ups on without sound."""
    _set("silent")


@notify_group.command("off")
def notify_off() -> None:
    """Turn pop-ups off."""
    _set("off")


def _warn_if_blocked() -> bool:
    from sandbox.connector.notify import blocked_by_system

    why = blocked_by_system()
    if why:
        click.echo(f"  {why}")
    return why is not None


def _set(new_mode: str) -> None:
    from sandbox.connector.notify import set_mode

    env = os.environ.get("HALTWIRE_NOTIFY", "").strip()
    if env:
        click.echo(f"Warning: HALTWIRE_NOTIFY={env} overrides this setting at runtime.")
    try:
        set_mode(new_mode)
        click.echo(f"Notification mode set to: {new_mode}")
    except (ValueError, OSError) as exc:
        click.echo(f"Could not save: {exc}", err=True)
        raise SystemExit(1)


@notify_group.command("test")
@click.argument("path", default=".")
def notify_test(path: str) -> None:
    """Send a sample pop-up to verify notifications work."""
    import time

    from sandbox.connector.layout import FolderLayout
    from sandbox.connector.notify import mode, notify_wait

    layout = FolderLayout.discover(path)
    if layout is None:
        click.echo("No .sandbox/ found. Run `haltwire init` first.")
        raise SystemExit(1)

    current = mode()
    if current == "off":
        click.echo("Notifications are off. Turn them on first: haltwire notify on")
        return

    sample = {
        "request_id": "test-notification",
        "command": "echo 'haltwire notification test'",
        "tool_name": "Bash",
        "reason_code": "TEST",
        "trigger": ["test"],
        "created_at": time.time(),
        "identity": {"agent_type": "test"},
    }
    sent = notify_wait(layout, sample, where="watch")
    if sent:
        if not _warn_if_blocked():
            click.echo("Test notification sent. Check your desktop.")
    else:
        click.echo("Notification could not be sent (platform notifier not found or mode is off).")


def register(cli: click.Group) -> None:
    """Attach the notify commands to *cli*."""
    cli.add_command(notify_group)
