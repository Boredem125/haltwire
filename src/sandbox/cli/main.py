from __future__ import annotations

import os
import sys

import click
import uvicorn


def _fix_stdio_encoding() -> None:
    """Reconfigure stdout/stderr so non-ASCII chars (checkmarks etc.) never crash.

    On Windows consoles with cp1252 or similar codepages, characters like
    the checkmark (U+2713) raise UnicodeEncodeError. We switch to utf-8 when
    not a tty, or keep the encoding but add errors="replace" so the worst
    case is a ? instead of a traceback.
    """
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name)
        if stream is None or not hasattr(stream, "reconfigure"):
            continue
        try:
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
        except (AttributeError, OSError):
            pass


_fix_stdio_encoding()


def _get_version() -> str:
    try:
        from importlib.metadata import version
        return version("haltwire")
    except Exception:
        return "0.0.0-dev"


@click.group()
@click.version_option(version=_get_version(), prog_name="haltwire")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """AI Agent Sandbox Security System — CLI management."""
    from sandbox.connector import store_python

    try:
        store_python.settle()
    except store_python.StorePythonError as exc:
        if ctx.invoked_subcommand != "uninstall":  # the way out always works
            raise click.ClickException(str(exc)) from exc


# Folder-connector commands (init / watch / approve / deny / status).
from sandbox.cli.connector_cmds import register as _register_connector

_register_connector(cli)

# Sync commands (enroll / sync / unenroll / signer approve|deny).
from sandbox.cli.sync_cmds import register as _register_sync

_register_sync(cli)

# T3 change commands (issue-code, propose-bundle, approve-change, publish).
from sandbox.cli.change_cmds import register as _register_change

_register_change(cli)

# AI intent judge commands (ai on / off / status).
from sandbox.cli.ai_cmds import register as _register_ai

_register_ai(cli)

# Notification commands (notify on / off / silent / status / test).
from sandbox.cli.notify_cmds import register as _register_notify

_register_notify(cli)

# Native prompt commands (native-prompt on / off / status).
from sandbox.cli.native_cmds import register as _register_native

_register_native(cli)

# Status line badge (badge / badge on / badge off).
from sandbox.cli.badge_cmds import register as _register_badge

_register_badge(cli)


@cli.command()
@click.option("--host", default="127.0.0.1", help="Bind host (non-loopback needs both API tokens set)")
@click.option("--port", default=8000, type=int, help="Bind port")
@click.option("--reload", is_flag=True, help="Enable auto-reload")
@click.option("--workers", default=1, type=int, help="Number of workers")
@click.option("--root", "roots", multiple=True, type=click.Path(file_okay=False),
              help="A project folder the connector API may serve (repeatable; or "
                   "SANDBOX_CONNECTOR_ROOTS). With none, every connector call is refused (403).")
def serve(host: str, port: int, reload: bool, workers: int, roots: tuple[str, ...]) -> None:
    """Start the sandbox API server."""
    # Do not import sandbox.api.app here: it builds the app at import time and would
    # read the roots before they are set below (every connector call would be 403).
    ROOTS_ENV = "SANDBOX_CONNECTOR_ROOTS"  # same value as sandbox.api.app.ROOTS_ENV
    from sandbox.api.auth import APPROVER_ENV, check_bind, ensure_tokens

    # Through the environment, because uvicorn starts the app by import string
    # (and workers are separate processes).
    configured = [r for r in os.environ.get(ROOTS_ENV, "").split(os.pathsep) if r.strip()]
    configured += [os.path.realpath(r) for r in roots]
    if configured:
        os.environ[ROOTS_ENV] = os.pathsep.join(dict.fromkeys(configured))
    else:
        click.echo(f"Warning: no project folder is served; every connector call will be refused. "
                   f"Pass --root PATH or set {ROOTS_ENV}.", err=True)

    check_bind(host)
    generated = not os.environ.get(APPROVER_ENV)
    _, approver = ensure_tokens()
    if generated:
        # Shown once, on the operator's console (like Jupyter's token); never logged.
        click.echo(f"Approver token generated for this run. Dashboard: http://{host}:{port}/?token={approver}")
    uvicorn.run(
        "sandbox.api.app:app",
        host=host,
        port=port,
        reload=reload,
        workers=workers,
        log_level="info",
    )


if __name__ == "__main__":
    cli()
