"""`haltwire native-prompt`: toggle the native prompt policy field.

Approver CLI: a human runs it, never the agent (classify denies it).

The native_prompt field tells the hook to use the agent's own Yes/No prompt
(permissionDecision "ask") instead of escalating to haltwire watch. When
turned on in a versioned folder, this is a loosening change and needs a
second reviewer.
"""
from __future__ import annotations

import click


@click.group("native-prompt", invoke_without_command=True)
@click.pass_context
def native_prompt_group(ctx: click.Context) -> None:
    """Native agent prompt: on / off / status."""
    if ctx.invoked_subcommand is None:
        ctx.invoke(native_prompt_status)


def _layout(path: str):
    from sandbox.connector.layout import FolderLayout

    layout = FolderLayout.discover(path)
    if layout is None:
        click.echo("No .sandbox/ found. Run `haltwire init` first.")
        raise SystemExit(1)
    return layout


@native_prompt_group.command("status")
@click.argument("path", default=".")
def native_prompt_status(path: str) -> None:
    """Show whether native_prompt is enabled for this folder."""
    from sandbox.connector.native_prompt import effective_native_prompt
    from sandbox.connector.policy_versions import enforced_policy, under_change_control

    layout = _layout(path)
    # What the hook enforces, not just what the file says: a hand edit in a
    # versioned folder does not count until it is approved.
    policy, info = enforced_policy(layout)
    if effective_native_prompt(policy, under_change_control(info)):
        click.echo("Native prompt: on (ordinary holds are answered in the Claude window)")
    else:
        click.echo("Native prompt: off (every hold waits in haltwire watch)")


@native_prompt_group.command("on")
@click.argument("path", default=".")
def native_prompt_on(path: str) -> None:
    """Enable the native agent prompt for this folder.

    On a versioned folder this is a loosening change and becomes a change
    request that a second reviewer must approve.
    """
    from sandbox.connector.policy import load_policy

    layout = _layout(path)
    policy = load_policy(layout.policy_file)

    if policy.native_prompt is True:
        click.echo("Native prompt is already on.")
        return

    policy.native_prompt = True

    from sandbox.cli.connector_cmds import _save_edit

    ok = _save_edit(layout, policy, "native-prompt on")
    if ok:
        click.echo("Native prompt enabled.")
    else:
        click.echo(
            "This is a loosening change on a versioned folder. "
            "A second reviewer must approve the proposed change (see above)."
        )


@native_prompt_group.command("off")
@click.argument("path", default=".")
def native_prompt_off(path: str) -> None:
    """Disable the native agent prompt (tightening: one reviewer is enough)."""
    from sandbox.connector.policy import load_policy

    layout = _layout(path)
    policy = load_policy(layout.policy_file)

    # Unset is not the same as off: an unversioned folder treats unset as on.
    if policy.native_prompt is False:
        click.echo("Native prompt is already off.")
        return

    policy.native_prompt = False

    from sandbox.cli.connector_cmds import _save_edit

    ok = _save_edit(layout, policy, "native-prompt off")
    if ok:
        click.echo("Native prompt disabled. All risky actions go through haltwire watch.")


def register(cli: click.Group) -> None:
    """Attach the native-prompt commands to *cli*."""
    cli.add_command(native_prompt_group)
