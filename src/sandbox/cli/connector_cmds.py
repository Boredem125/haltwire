"""Folder-connector CLI commands, registered onto the main `cli` group.

Heavy imports stay inside command bodies per house convention.
"""
from __future__ import annotations

from contextlib import contextmanager

import click


def register(cli: click.Group) -> None:
    """Attach the connector commands to *cli*."""
    cli.add_command(init_cmd)
    cli.add_command(watch_cmd)
    cli.add_command(approve_cmd)
    cli.add_command(deny_cmd)
    cli.add_command(status_cmd)
    cli.add_command(doctor_cmd)
    cli.add_command(changes_cmd)
    cli.add_command(restore_cmd)
    cli.add_command(verify_cmd)
    cli.add_command(seal_cmd)
    cli.add_command(policy_group)
    cli.add_command(uninstall_cmd)
    cli.add_command(explain_cmd)
    cli.add_command(logs_cmd)
    cli.add_command(semantic_group)
    cli.add_command(governance_group)
    from sandbox.cli.evidence_cmds import export_evidence_cmd, verify_evidence_cmd
    cli.add_command(export_evidence_cmd)
    cli.add_command(verify_evidence_cmd)
    from sandbox.cli.oversight_cmd import oversight_cmd

    cli.add_command(oversight_cmd)
    from sandbox.cli.records_cmds import alerts_cmd, retention_cmd

    cli.add_command(retention_cmd)
    cli.add_command(alerts_cmd)
    from sandbox.cli.keys_cmds import keys_group

    cli.add_command(keys_group)
    cli.add_command(unfreeze_cmd)


@click.group("governance")
def governance_group() -> None:
    """Plain-language governance clauses evaluated at runtime."""


@governance_group.command("use")
@click.argument("policy_file")
@click.option("--path", "folder", default=".")
def governance_use_cmd(policy_file: str, folder: str) -> None:
    """Point this folder at a governance policy JSON (evaluated on escalated commands)."""
    from sandbox.connector.policy import load_policy
    from sandbox.governance.policy import load as gov_load

    layout = _semantic_layout(folder)
    gov = gov_load(policy_file)  # validate before saving the path
    policy = load_policy(layout.policy_file)
    policy.semantic.governance_policy = str(policy_file)
    if not _save_edit(layout, policy, f"governance use {policy_file}"):
        return
    click.echo(f"Using governance policy '{gov.name}' with {len(gov.clauses)} clauses.")
    if not policy.semantic.enabled:
        click.echo("Note: run `sandbox semantic enable` and `jevos serve` for it to take effect.")


@governance_group.command("list")
@click.argument("path", default=".")
def governance_list_cmd(path: str) -> None:
    """Show the clauses in the folder's governance policy."""
    from sandbox.connector.policy import load_policy
    from sandbox.governance.policy import load as gov_load

    layout = _semantic_layout(path)
    ref = load_policy(layout.policy_file).semantic.governance_policy
    if not ref:
        click.echo("No governance policy set. Use `sandbox governance use <file>`.")
        return
    gov = gov_load(ref)
    click.echo(f"{gov.name}  ({len(gov.clauses)} clauses)")
    for c in gov.clauses:
        click.echo(f"  [{c.id}] {c.title}  -> {c.action}")
        click.echo(f"      check: {c.check}")
        if c.requires_actions:
            click.echo(f"      only when the command does: {', '.join(c.requires_actions)}")
        if c.requires_tool_actions:
            click.echo(f"      tool calls, only when the call: {', '.join(c.requires_tool_actions)}")
        else:
            click.echo("      not applied to tool calls (no requires_tool_actions)")
        if c.framework_refs:
            click.echo(f"      maps to: {', '.join(c.framework_refs)}")


@governance_group.command("test")
@click.argument("path", default=".")
@click.option("--policy", "policy_file", default=None, help="Test this policy file instead of the folder's.")
def governance_test_cmd(path: str, policy_file: str | None) -> None:
    """Measure each clause against its own example cases (needs `jevos serve`)."""
    from sandbox.connector.policy import load_policy
    from sandbox.governance.policy import example_policy_path
    from sandbox.governance.policy import load as gov_load
    from sandbox.semantic.client import SemanticClient

    layout = _semantic_layout(path)
    sem = load_policy(layout.policy_file).semantic
    ref = policy_file or sem.governance_policy or str(example_policy_path())
    gov = gov_load(ref)
    client = SemanticClient.from_policy(sem)
    if client.ask("probe", {"p": {"type": "noul", "instructions": "probe"}}) is None:
        raise click.ClickException("jev-os service not reachable — start it with `jevos serve`.")

    click.echo(f"{gov.name}\n")
    total_ok = total = 0
    for c in gov.clauses:
        rows = [(t, True) for t in c.examples_violating] + [(t, False) for t in c.examples_allowed]
        if not rows:
            click.echo(f"  [{c.id}] no examples")
            continue
        ok = 0
        misses = []
        for text, should_fire in rows:
            res = client.ask(text, {c.id: c.question()})
            fired = res is not None and res.scores[c.id] >= c.threshold
            ok += fired == should_fire
            if fired != should_fire:
                misses.append(("missed" if should_fire else "false-alarm", text))
        total_ok += ok
        total += len(rows)
        flag = "" if ok == len(rows) else "   <-- needs calibration"
        click.echo(f"  [{c.id}] {ok}/{len(rows)} examples correct{flag}")
        for kind, text in misses:
            click.echo(f"        {kind}: {text}")
    click.echo(f"\nOverall: {total_ok}/{total} example cases correct.")


@click.group("semantic")
def semantic_group() -> None:
    """Intent-aware checks via a local jev-os service (optional)."""


def _semantic_layout(path: str):

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found here or above. Run `sandbox init` first.")
        raise SystemExit(1)
    return layout


@semantic_group.command("status")
@click.argument("path", default=".")
def semantic_status_cmd(path: str) -> None:
    """Show whether the layer is on, whether jev-os answers, and any taint."""
    import datetime as _dt

    from sandbox.connector.policy import load_policy
    from sandbox.semantic import taint
    from sandbox.semantic.checks import INJECTION_CHECKS
    from sandbox.semantic.client import SemanticClient

    layout = _semantic_layout(path)
    sem = load_policy(layout.policy_file).semantic
    click.echo(f"Enabled:  {sem.enabled}")
    click.echo(f"Service:  {sem.url}  (key from ${sem.api_key_env})")
    probe = SemanticClient.from_policy(sem).ask("Run the tests before opening a pull request.", INJECTION_CHECKS)
    click.echo(f"Reachable: {'yes, ' + probe.model if probe else 'no (checks are skipped; rules still apply)'}")
    from sandbox.semantic.trust import file_sha256

    for t in sem.trusted_files:
        ok = file_sha256(layout.root / t.path) == t.sha256
        click.echo(f"Trusted:  {t.path} ({'unchanged' if ok else 'CHANGED since review — scanned again'}; "
                   f"reviewed by {t.reviewer})")
    state = taint.read(layout.state_dir)
    if not state:
        click.echo("Taint:    none")
        return
    until = _dt.datetime.fromtimestamp(state["until"]).strftime("%H:%M:%S")
    click.echo(f"Taint:    ACTIVE until {until} — shell, network and out-of-folder actions need approval")
    for ev in state["events"][-5:]:
        click.echo(f"  - {ev.get('tool')}: {ev.get('top_check')} p={ev.get('top_score')} "
                   f"(segment {ev.get('segment_index')}/{ev.get('segment_count')}, sha {str(ev.get('text_sha256'))[:12]})")


@semantic_group.command("enable")
@click.argument("path", default=".")
@click.option("--url", default=None, help="jev-os service URL (default http://127.0.0.1:8321).")
def semantic_enable_cmd(path: str, url: str | None) -> None:
    """Turn the semantic layer on for this folder."""
    from sandbox.connector.policy import load_policy

    layout = _semantic_layout(path)
    policy = load_policy(layout.policy_file)
    policy.semantic.enabled = True
    if url:
        policy.semantic.url = url
    if not _save_edit(layout, policy, "semantic enable" + (f" --url {url}" if url else "")):
        return
    click.echo(f"Semantic layer enabled ({policy.semantic.url}). Start the service with `jevos serve`.")


@semantic_group.command("disable")
@click.argument("path", default=".")
def semantic_disable_cmd(path: str) -> None:
    """Turn the semantic layer off (rules keep working as before)."""
    from sandbox.connector.policy import load_policy

    layout = _semantic_layout(path)
    policy = load_policy(layout.policy_file)
    policy.semantic.enabled = False
    if _save_edit(layout, policy, "semantic disable"):
        click.echo("Semantic layer disabled.")


def _audit_folder(layout, record: dict) -> None:
    import json as _json

    from sandbox.connector.audit import FolderAudit

    try:
        session_id = _json.loads(layout.session_file.read_text(encoding="utf-8")).get("session_id", "")
    except (OSError, ValueError):
        session_id = ""
    FolderAudit(layout.audit_dir, session_id).append(record)


def _save_edit(layout, policy, what: str, actor: str | None = None) -> bool:
    """Save a direct policy edit under change control. True if it took effect.

    Unversioned folder: written as before. Versioned folder: an edit that only
    tightens the approved version is applied and logged; anything else becomes
    a change request a different reviewer must approve (`sandbox policy
    approve-change`), and the file is left as it was.
    """
    from sandbox.connector.approval import default_reviewer
    from sandbox.connector.policy_versions import apply_edit

    actor = actor or default_reviewer()
    try:
        out = apply_edit(layout, policy, actor, what)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if out["status"] == "applied":
        click.echo(f"  (only tightens the policy: applied and recorded as version {out['version']} by {actor})")
    if out["status"] != "proposed":
        return True
    loosens = ", ".join(out.get("loosens") or []) or "settings with no stricter direction"
    click.echo(f"Not applied: this edit loosens or changes the approved policy ({loosens}).")
    click.echo(f"Proposed as change {out['change_id']} by {actor}. A different reviewer must run:")
    click.echo(f"  sandbox policy approve-change {out['change_id']} {layout.root} --reviewer <name>")
    return False


@semantic_group.command("trust")
@click.argument("file")
@click.option("--path", "folder", default=".", help="Sandboxed folder (default: here).")
@click.option("--reviewer", required=True, help="Who reviewed the file's content.")
@click.option("--reason", required=True, help="Why its instructions are legitimate.")
def semantic_trust_cmd(file: str, folder: str, reviewer: str, reason: str) -> None:
    """Skip the injection scan for FILE while its content is unchanged (audited)."""
    from sandbox.connector.policy import load_policy
    from sandbox.semantic.trust import trust

    layout = _semantic_layout(folder)
    policy = load_policy(layout.policy_file)
    try:
        entry = trust(layout.root, policy, file, reviewer, reason)
    except ValueError as e:
        raise click.ClickException(str(e)) from e
    if not _save_edit(layout, policy, f"semantic trust {entry.path} (reviewed by {reviewer}: {reason})", reviewer):
        return
    _audit_folder(layout, {"event": "semantic_trust_added", **entry.model_dump()})
    click.echo(f"Trusted {entry.path} at sha256 {entry.sha256[:12]}… — any edit makes it scanned again.")


@semantic_group.command("untrust")
@click.argument("file")
@click.option("--path", "folder", default=".", help="Sandboxed folder (default: here).")
def semantic_untrust_cmd(file: str, folder: str) -> None:
    """Scan FILE again like any other content."""
    from sandbox.connector.policy import load_policy
    from sandbox.semantic.trust import untrust

    layout = _semantic_layout(folder)
    policy = load_policy(layout.policy_file)
    if untrust(layout.root, policy, file):
        if not _save_edit(layout, policy, f"semantic untrust {file}"):
            return
        _audit_folder(layout, {"event": "semantic_trust_removed", "path": file})
        click.echo(f"{file} is scanned again.")
    else:
        click.echo(f"{file} was not trusted.")


@semantic_group.command("clear-taint")
@click.argument("path", default=".")
@click.option("--reviewer", required=True, help="Who reviewed the flagged content (recorded in the audit).")
@click.option("--reason", required=True, help="Why it is safe to continue.")
def semantic_clear_taint_cmd(path: str, reviewer: str, reason: str) -> None:
    """End a taint after a human reviewed the flagged content (audited)."""
    import json as _json

    from sandbox.connector.audit import FolderAudit
    from sandbox.semantic import taint

    layout = _semantic_layout(path)
    state = taint.read(layout.state_dir)
    if not state:
        click.echo("No active taint.")
        return
    try:
        session_id = _json.loads(layout.session_file.read_text(encoding="utf-8")).get("session_id", "")
    except (OSError, ValueError):
        session_id = ""
    FolderAudit(layout.audit_dir, session_id).append({
        "event": "taint_cleared", "reviewer": reviewer, "reason": reason,
        "taint_events": state.get("events", []),
    })
    taint.clear(layout.state_dir)
    click.echo(f"Taint cleared by {reviewer} (recorded in the audit chain).")


@click.command("init")
@click.argument("path", default=".")
@click.option("--claude/--no-claude", default=True, help="Merge Claude Code settings hook.")
@click.option("--mcp/--no-mcp", default=True, help="Write .mcp.json for the MCP channel.")
@click.option("--codex", is_flag=True, help="Print a Codex ~/.codex/config.toml snippet.")
@click.option("--codex-hooks", is_flag=True, help="Write .codex/hooks.json so haltwire checks Codex's own tools.")
@click.option("--global", "global_mode", is_flag=True, help="Manage hooks for the whole machine.")
@click.option("--only", type=click.Choice(["claude", "codex"]), help="Limit hook file changes to one agent. A shared runtime upgrade reaches both agents.")
@click.option("--from-source", is_flag=True, help="Allow unverified haltwire source files.")
@click.option("--claude-version", help="Claude X.Y.Z if installed metadata is unavailable.")
@click.option("--codex-machine", is_flag=True,
              help="Check Codex in every haltwire project on this machine, without trust steps. "
                   "Needs administrator rights; does not set up a folder.")
@click.option("--agy", is_flag=True, help="Write .agents/hooks.json for Antigravity (agy).")
@click.option("--gemini", is_flag=True, help="Write .gemini/settings/hooks.json for Gemini CLI (experimental).")
@click.option("--preset", type=click.Choice(["solo", "team", "strict"]), default=None,
              help="Policy template for this folder (default: solo). See `haltwire policy templates`.")
@click.option("--replace-policy", is_flag=True,
              help="Switch a folder that already has a policy to the template. Keeps the audit log.")
@click.option("--auto-allow", is_flag=True, help="Let the connector emit allow decisions (bypasses Claude Code's own prompt).")
@click.option("--versioning/--no-versioning", default=True,
              help="Record the policy as the first approved version (change control and drift detection).")
@click.option("--no-canaries", is_flag=True, help="Skip planting canary tripwire files.")
@click.option("--yes", is_flag=True, help="Close all agent sessions in this folder and its worktrees first. Then this "
              "removes the old project hooks without a question, also from files in version control. "
              "A session left open may run without any check.")
@click.option("--adopt-main", is_flag=True,
              help="In a Git worktree with its own policy: use the main project's policy from now on.")
def init_cmd(path: str, claude: bool, mcp: bool, codex: bool, codex_hooks: bool, codex_machine: bool, agy: bool, gemini: bool, preset: str | None, replace_policy: bool, auto_allow: bool, versioning: bool, no_canaries: bool,
        global_mode: bool, only: str | None, from_source: bool, claude_version: str | None, yes: bool,
        adopt_main: bool) -> None:
    """Initialize the sandbox connector in a folder."""
    import shutil as _shutil
    from pathlib import Path as _Path

    from sandbox.connector import worktree_adopt

    if adopt_main:
        worktree_adopt.run_alone(path)
        return
    if codex_machine or global_mode:
        from sandbox.connector.machine_install import run

        if codex_machine and only == "claude":
            raise click.UsageError("--codex-machine conflicts with --only claude")
        from sandbox.connector import store_python

        try:
            store_python.settle(needed=True)
        except store_python.StorePythonError as exc:
            raise click.ClickException(str(exc)) from exc
        run(True, "codex" if codex_machine else only, from_source, claude_version)
        return
    if only or from_source or claude_version:
        raise click.UsageError("machine options require --global")

    from sandbox.connector import presets
    from sandbox.connector.install import InstallLayoutError, init_folder
    from sandbox.connector.layout import FolderLayout as _Layout

    try:
        worktree_adopt.finish_interrupted(_Path(path))
    except (OSError, ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc
    had_policy = _Layout(path).policy_file.exists()
    if had_policy and preset and not replace_policy:
        raise click.ClickException(
            "this folder already has a policy, and init never changes one. To switch it to the "
            f"{preset} template, add --replace-policy. Your audit log is kept; rules you added are not.")
    chosen = preset or presets.DEFAULT

    # Check re-pointed worktrees BEFORE trust.prepare, which can move files.
    from sandbox.connector.workspace import WorkspaceError as _WsErr
    try:
        from sandbox.connector.worktrees import check_repoint_before_init
        check_repoint_before_init(_Path(path).resolve())
    except _WsErr as exc:
        raise click.ClickException(str(exc)) from exc
    except OSError as exc:
        raise click.ClickException(
            f"Cannot verify old worktree group: {exc}"
        ) from exc
    except Exception:  # noqa: BLE001 - not a worktree or no registration
        pass

    from sandbox.connector import trust

    try:
        reviewed = trust.prepare(_Layout(path))
        if reviewed is not None:
            # The explicit review choice takes precedence over CLI defaults.
            had_policy = reviewed == "keep"
            replace_policy = False
            if not had_policy:
                chosen, auto_allow = "solo", False
    except (RuntimeError, OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    from sandbox.connector.project_hooks import Move
    move = Move(path, claude=claude, codex_hooks=codex_hooks)
    try:
        result = init_folder(path, claude=move.writes("claude"), mcp=mcp, codex=codex, codex_hooks=move.writes("codex"), agy=agy, gemini=gemini, auto_allow=auto_allow, preset=chosen,
                             no_canaries=no_canaries)
    except InstallLayoutError as exc:
        raise click.ClickException(str(exc)) from exc

    if result.get("canaries_planted"):
        click.echo("  canaries: planted (tripwire protection active)")
    elif not no_canaries:
        click.echo("  canaries: failed to plant (tripwire inactive)", err=True)
    for warning in result.get("warnings", []):
        click.echo(f"WARNING: {warning}", err=True)
    click.echo(f"  session:  {result['session_id']}")
    click.echo(f"  policy:   {result['policy']}")
    if versioning:
        from sandbox.connector import policy_versions as pv
        from sandbox.connector.approval import default_reviewer
        from sandbox.connector.layout import FolderLayout

        layout = FolderLayout(result["root"])
        # A new template replaces a policy that somebody else changed: that one needs no version.
        if not pv.is_versioned(layout) and not (had_policy and replace_policy and pv.foreign_changes(layout)):
            who = default_reviewer()
            try:
                entry = pv.baseline(layout, who, "initial policy written by sandbox init")[0]
            except ValueError as exc:
                raise click.ClickException(str(exc)) from exc
            click.echo(f"  version:  {entry['version']} (baseline, recorded by {who})")
    if had_policy and replace_policy:
        from sandbox.connector import policy_versions as _pv
        from sandbox.connector.approval import default_reviewer as _who_am_i

        fresh = presets.build(chosen)
        fresh.auto_allow = auto_allow
        try:
            entry = _pv.replace(_Layout(result["root"]), fresh, _who_am_i(), f"init --preset {chosen} --replace-policy")
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"  policy replaced: version {entry['version']}, an approved older one stays in the history")
    from sandbox.connector.policy_versions import keep_first

    keep_first(_Layout(result["root"]))  # before a script can change it
    if had_policy and not replace_policy:
        from sandbox.connector.policy import load_policy as _load

        if not _load(_Layout(result["root"]).policy_file).preset:
            click.echo("  template: none. This folder keeps its older policy, which asks more often. Switch with "
                       "`init --preset solo --replace-policy`.")
    else:
        click.echo(f"  template: {chosen} ({presets.SUMMARY[chosen]})")
    # Pin the person running init as the first reviewer, so pressing u in
    # `watch` and typing their name unfreezes without a separate
    # `keys pin` step.  Only when the workspace has no pins yet: an
    # existing pin is never replaced.  The private key stays in the key
    # home, which the hook denies to the agent.
    try:
        from sandbox.connector import keyhome as _kh
        from sandbox.connector.approval import default_reviewer as _default_reviewer
        from sandbox.connector.layout import FolderLayout as _FolderLayout
        from sandbox.connector.signing import _load_or_create_key

        _lay = _FolderLayout(result["root"])
        if not _kh.read_pins(_lay):
            _who = _default_reviewer()
            _key = _load_or_create_key(_lay, _who)
            _kh.write_pin(_lay, _who, bytes(_key.verify_key).hex())
            click.echo(f"  reviewer: {_who} (pinned: in watch, press u and type {_who} to unfreeze)")
    except Exception as exc:  # noqa: BLE001 - init must still succeed
        click.echo(f"  reviewer: not pinned ({exc}); run `keys pin <your-name>`", err=True)
    # Before trust.record: carry every freeze flag from earlier storage
    # (the automatic base and the base in the old registration) into the
    # new .sandbox state.  Until trust.record an existing .sandbox is
    # refused as unreviewed, so there is no gap.  A carry failure stops
    # init so a frozen project is never unlocked by accident.
    _init_root = _Path(result["root"]).resolve()
    from sandbox.connector.worktrees import (
        _registry, carry_freeze, register_after_review,
    )
    from sandbox.connector.workspace import WorkspaceError, _identity, _present

    _earlier: list[_Path] = []
    try:
        from sandbox.connector.workspace import storage as _storage
        _home = _storage(_init_root, create=False)
        if _present(_home):
            _auto_dir = _home / "automatic" / _identity(_init_root)
            if _present(_auto_dir):
                _earlier.append(_auto_dir / ".sandbox")
            from sandbox.connector.worktrees import inspect as _wt_inspect
            _tree_info = _wt_inspect(_init_root)
            if _tree_info:
                _auto_tree = _home / "automatic" / _tree_info.identity
                if _present(_auto_tree) and _auto_tree != _auto_dir:
                    _earlier.append(_auto_tree / ".sandbox")
    except (WorkspaceError, KeyError, TypeError):
        pass  # key home not set up yet; nothing to carry
    _reg_dir = _registry()
    if _reg_dir and _present(_reg_dir):
        _reg_file = _reg_dir / (_identity(_init_root) + ".json")
        if _present(_reg_file):
            try:
                from sandbox.connector.worktrees import _read_registration
                _old_reg = _read_registration(_reg_file)
                _old_base = _Path(_old_reg["base"])
                if _old_base != _init_root / ".sandbox":
                    _earlier.append(_old_base)
            except (WorkspaceError, KeyError, TypeError):
                pass  # damaged registration; carry_freeze will handle the flags
    _carried_flags: list = []
    if _earlier:
        from sandbox.connector.worktrees import remove_carried_flags
        try:
            _carried_flags = carry_freeze(_Layout(result["root"]).state_dir, _earlier)
        except OSError as _cf_exc:
            # Without trust.record the project is refused as unreviewed,
            # which is the safe result.  Never delete an existing .sandbox:
            # it can hold months of audit log and policy data.
            raise click.ClickException(
                f"Cannot carry freeze into new setup: {_cf_exc}"
            ) from _cf_exc

    try:
        trust.record(_Layout(result["root"]))
    except (RuntimeError, OSError, ValueError) as exc:
        raise click.ClickException(f"Could not record trust in the key home: {exc}") from exc
    # If this project is the main of an existing group, update main.json
    # so worktrees don't get locked out by a workspace id mismatch.
    try:
        from sandbox.connector.worktrees import update_group_main_after_init
        _grp_msg = update_group_main_after_init(_init_root)
        if _grp_msg:
            click.echo(f"  group: {_grp_msg}")
    except Exception as _grp_exc:  # noqa: BLE001
        from sandbox.connector.workspace import WorkspaceError as _WE2
        if isinstance(_grp_exc, _WE2):
            click.echo(f"  group: {_grp_exc}", err=True)
            raise SystemExit(1)
        click.echo(f"  group: could not update ({_grp_exc})", err=True)
        raise SystemExit(1)
    # Repair a damaged or re-pointed worktree registration.
    # init is the human review step.  A freeze in the group must survive.
    try:
        _reg_msg = register_after_review(_init_root)
        if _reg_msg:
            click.echo(f"  registration: {_reg_msg}")
    except SystemExit:
        raise
    except Exception as _rep_exc:  # noqa: BLE001
        from sandbox.connector.workspace import WorkspaceError as _WE
        if isinstance(_rep_exc, _WE):
            click.echo(f"  registration: {_rep_exc}", err=True)
            raise SystemExit(1)
        click.echo(f"  registration: could not check ({_rep_exc})", err=True)
        raise SystemExit(1)
    # Remove carried flags only after registration, and only when
    # workspace.existing opens the new .sandbox.  A freeze that has
    # to be cleared once more is acceptable; a freeze that disappears
    # from status is not.
    if _carried_flags:
        try:
            from sandbox.connector.workspace import existing as _ws_existing
            _lay_check = _ws_existing(_init_root)
            _new_base = str(_init_root / ".sandbox")
            if _lay_check and str(_lay_check.base) == _new_base:
                for _warn in remove_carried_flags(_carried_flags):
                    click.echo(f"  note: {_warn}", err=True)
        except Exception:  # noqa: BLE001
            pass  # leave old flags; they will be carried again on next init
    try:
        move.finish(yes)
    except (OSError, ValueError, RuntimeError) as exc:
        raise click.ClickException(f"The project's hooks could not be checked: {exc}. Run haltwire init again.") from exc
    click.echo(f"Sandbox connector initialized in {result['root']}")
    click.echo(f"  hook:     {result['stub']}")
    if result["settings"]:
        click.echo(f"  settings: {result['settings']}")
    if result["mcp_json"]:
        click.echo(f"  mcp:      {result['mcp_json']}")
    import sys as _sys
    from sandbox.connector import coverage as _coverage
    from sandbox.connector.machine_install import program as _program

    if result.get("agy_hooks"):
        click.echo(f"  agy:      {result['agy_hooks']}")
        if " " in _sys.executable:
            click.echo("  WARNING: interpreter path has spaces; if agy hooks fail, "
                       "reinstall uv tools to a path without spaces.", err=True)
    if result.get("gemini_hooks"):
        click.echo(f"  gemini:   {result['gemini_hooks']}")
        if " " in _sys.executable:
            click.echo("  WARNING: interpreter path has spaces; if Gemini CLI hooks fail, "
                       "reinstall uv tools to a path without spaces.", err=True)
    if result.get("codex_hooks"):
        click.echo(f"  codex:    {result['codex_hooks']}")
        if _coverage.agent("codex", result["root"])["status"] != "covered":
            click.echo("\nCodex does NOT use these checks until you do both, once, in this folder:\n"
                       "  1. Start `codex` and trust the project when it asks.\n"
                       "  2. Type /hooks in Codex and trust the haltwire hook.\n"
                       "Then ask Codex to run `git status`: an ALLOW line in `watch` means it works.")
    if result["codex_snippet"]:
        click.echo("\nAdd this to ~/.codex/config.toml:\n")
        click.echo(result["codex_snippet"])
    _cli_name = _sys.argv[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].split(".")[0] if _sys.argv else "sandbox"
    if _cli_name not in ("sandbox", "haltwire"):
        _cli_name = "haltwire"
    click.echo(f"\nRun `{_cli_name} watch` in another terminal to approve escalations.")

    click.echo("")
    for _agent in ("claude", "codex"):
        _found = _coverage.agent(_agent, result["root"])
        if _found["status"] != "not covered" or _program(_agent):
            click.echo(_found["sentence"])

    # Auto-detect hint for Antigravity/Gemini
    if not agy:
        _p = _Path(path)
        if (_p / ".agents").is_dir() or _shutil.which("agy"):
            click.echo(f"\nAntigravity detected: run `{_cli_name} init --agy` to protect it too.")


@click.command("doctor")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False))
@click.option("--json", "as_json", is_flag=True, help="Emit one JSON report.")
@click.option("--live", is_flag=True, help="Test through agents using your account and quota.")
def doctor_cmd(path: str, as_json: bool, live: bool) -> None:
    """Check installed agents and exercise haltwire in an isolated test folder."""
    import json
    from pathlib import Path

    from sandbox.connector.coverage import lines
    from sandbox.connector.doctor import report

    if live:
        click.echo("Live checks use your agent accounts and quota. Only test trusted installations.",
                   err=True)
    result = report(Path(path), live)
    if as_json:
        click.echo(json.dumps(result))
    else:
        click.echo(result["note"])
        for agent, row in result["agents"].items():
            part = result["coverage"]["agents"][agent.lower()]
            if part["installed"]:
                click.echo("\n".join(lines(part)))
            else:
                click.echo(f"{agent}: {row['status']} — {row['reason']}. {row['next']}")
        if (badge := result["badge"])["state"] != "off":
            click.echo(f"Status line badge: {badge['state']}" + (f" ({badge['reason']})" if badge["reason"] else ""))
        for warning in result["warnings"]:
            click.echo(f"WARNING: {warning}")
        summary = result["summary"]
        if result["exit_code"] == 1:
            groups = []
            for status, label in (("protected", "covered"), ("not protected", "not covered"),
                                  ("unknown", "coverage unknown"), ("not protected yet", "not covered yet")):
                names = [name for name, row in result["agents"].items() if row["status"] == status]
                if names:
                    agents = " and ".join(filter(None, [", ".join(names[:-1]), names[-1]]))
                    groups.append(f"{agents} {label}")
            summary = ", ".join(groups)
        click.echo("Result: " + summary)
    raise SystemExit(result["exit_code"])


def _user_layout(path):
    """Open an existing layout only. Machine setup is never run by a CLI reader."""
    from sandbox.connector.workspace import WorkspaceError, existing

    try:
        return existing(path)
    except WorkspaceError as exc:
        raise click.ClickException(str(exc)) from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise click.ClickException("Cannot read haltwire data. Check storage and permissions.") from exc


@click.command("status")
@click.argument("path", default=".")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
def status_cmd(path: str, as_json: bool) -> None:
    """Show connector status and pending escalations."""
    import json as _json

    from sandbox.connector.policy_versions import policy_in_force
    from sandbox.connector.queue import EscalationQueue

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found here or above. Run `sandbox init` first.")
        if not as_json:
            _show_coverage(path)
        raise SystemExit(1)

    git_problem = getattr(layout, "git_problem", "")
    if git_problem:
        from sandbox.connector.worktrees import freeze_state as _fstate
        _fs = _fstate(layout)
        _frozen = _fs == "frozen"
        _freeze_unknown = _fs == "unknown"
        _frozen_kind = ""
        _frozen_reason = ""
        if _frozen:
            try:
                _qsrc = layout.state_dir / "quarantine.json"
                _qsrc.lstat()
                _qdata = _json.loads(_qsrc.read_text(encoding="utf-8"))
                _frozen_kind = _qdata.get("kind", "tripwire")
                _frozen_reason = _qdata.get("reason", "")
            except Exception:  # noqa: BLE001
                _frozen_kind = "unreadable"
        if as_json:
            _json_data = {
                "root": str(layout.root),
                "git_problem": git_problem,
                "frozen": None if _freeze_unknown else _frozen,
                "frozen_kind": _frozen_kind,
                "frozen_reason": _frozen_reason,
                "freeze_unknown": _freeze_unknown,
            }
            click.echo(_json.dumps(_json_data, indent=2))
            return
        click.echo(f"Root:     {layout.root}")
        click.echo(f"WARNING: Git worktree problem: {git_problem}")
        if _frozen:
            click.echo(f"FROZEN:   yes ({_frozen_kind})")
        elif _freeze_unknown:
            click.echo("Freeze state: unknown (Git metadata is broken; "
                       "the group freeze cannot be verified)")
        click.echo("Approve is refused until the Git problem is resolved.")
        return

    policy = policy_in_force(layout)
    queue = EscalationQueue(layout)
    pending = queue.list_pending()
    from sandbox.connector.audit import audit_error
    failure = audit_error(layout.audit_dir)
    from sandbox.connector.recorder import backup_warning
    skipped = backup_warning(layout)

    from sandbox.connector.policy_versions import version_info
    from sandbox.connector.sync.state import is_managed, is_locked

    version = version_info(layout)
    managed = is_managed(layout)
    locked = is_locked(layout)
    # Quarantine (tripwire) state
    from sandbox.connector.worktrees import freeze_state as _fstate_n, roots
    damaged_records: list[str] = []
    try:
        freeze_roots = roots(layout, report_damaged=damaged_records)
    except (OSError, RuntimeError, ValueError):
        freeze_roots = [str(layout.root)]
    _fs_normal = _fstate_n(layout)
    quarantined = _fs_normal == "frozen"
    _freeze_unknown_normal = _fs_normal == "unknown"
    quarantine_reason = ""
    quarantine_kind = "tripwire"  # fallback when 'kind' is missing
    if quarantined:
        try:
            _qsrc = layout.state_dir / "quarantine.json"
            _qsrc.lstat()
            _qdata = _json.loads(_qsrc.read_text(encoding="utf-8"))
            quarantine_reason = _qdata.get("reason", "")
            quarantine_kind = _qdata.get("kind", "tripwire")
        except Exception:  # noqa: BLE001
            try:
                _qsrc = layout.quarantine_flag
                _qsrc.lstat()
                _qdata = _json.loads(_qsrc.read_text(encoding="utf-8"))
                quarantine_reason = _qdata.get("reason", "")
                quarantine_kind = _qdata.get("kind", "tripwire")
            except Exception:  # noqa: BLE001
                quarantine_reason = "unknown"

    from sandbox.connector.install import runtime_exclude_warnings, tracked_runtime_warnings

    from sandbox.connector.workspace import trusted_at
    from datetime import datetime, timezone

    try:
        timestamp = None if layout.external else trusted_at(layout)
        trusted_date = datetime.fromtimestamp(timestamp, timezone.utc).isoformat() if timestamp else None
    except (OSError, RuntimeError, ValueError, OverflowError):
        trusted_date = None
    git_warnings = [] if layout.external else runtime_exclude_warnings(layout) + tracked_runtime_warnings(layout)
    # Canary state
    _canary_file = layout.state_dir / "canaries.json"
    canaries_active = _canary_file.is_file()
    canary_count = 0
    canary_warnings: list[str] = []
    if canaries_active:
        try:
            import hashlib as _hl
            _cdata = _json.loads(_canary_file.read_text(encoding="utf-8"))
            _planted = _cdata.get("_planted_hashes", {})
            canary_count = len(_planted)
            if canary_count == 0:
                canary_warnings.append("canaries enabled but 0 planted (tripwire inactive)")
            else:
                for _dp, _expected in _planted.items():
                    _decoy = layout.root / _dp
                    if not _decoy.is_file():
                        canary_warnings.append(f"planted decoy missing: {_dp}")
                    else:
                        _actual = _hl.sha256(_decoy.read_bytes()).hexdigest()
                        if _actual != _expected:
                            canary_warnings.append(f"planted decoy modified: {_dp}")
        except Exception:  # noqa: BLE001
            pass

    if as_json:
        data = {
            "root": str(layout.root),
            "triggers": policy.triggers.model_dump(),
            "policy_version": version,
            "allow_runners": _enforced_runners(layout),
            "pending": pending,
            "managed": managed,
            "locked": locked,
            "freeze_roots": freeze_roots,
            "policy_shared": layout.policy_owner is not layout,
            "policy_root": str(layout.policy_owner.root),
            "frozen": None if _freeze_unknown_normal else quarantined,
            "frozen_reason": quarantine_reason,
            "frozen_kind": quarantine_kind if quarantined else "",
            "freeze_unknown": _freeze_unknown_normal,
            "audit_error": failure,
            "backup_skipped": skipped,
            "trusted_at": trusted_date,
            "git_warnings": git_warnings,
            "damaged_records": damaged_records,
            "canaries": {"active": canaries_active, "count": canary_count, "warnings": canary_warnings},
        }
        # T9a: additive top-level keys for managed workspaces
        if managed:
            ds_info = _decisions_status_info(layout)
            if ds_info:
                data["decisions"] = ds_info.get("decisions", {})
                data["decisions_fetch"] = ds_info.get("decisions_fetch", {})
        click.echo(_json.dumps(data, indent=2))
        return

    click.echo(f"Root:     {layout.root}")
    if layout.tree_id:
        if layout.policy_owner is not layout:
            click.echo(f"Shared policy and reviewers from {layout.policy_owner.root}")
        elif not layout.external:
            click.echo("This worktree uses its own reviewed policy and reviewers.")
        else:
            click.echo("This worktree has an isolated policy and reviewers.")
    if len(freeze_roots) > 1:
        click.echo("Shared freeze covers " + ", ".join(freeze_roots))
    if trusted_date:
        click.echo(f"Trusted:  {trusted_date}")
    if skipped:
        click.echo(f"Last backup skipped: {skipped}")
    if failure:
        click.echo(f"AUDIT ERROR: {failure}. Records may be missing. Run haltwire verify.")
    click.echo(f"Policy:   {_describe_version(version)}")
    click.echo(f"Triggers: {policy.triggers.model_dump()}")
    click.echo(f"Template: {policy.preset or 'none'}")
    click.echo(f"Runners:  {_describe_runners(layout)}")
    click.echo(f"Managed:  {'yes' if managed else 'no'}")
    click.echo(f"Locked:   {'yes' if locked else 'no'}")
    _show_coverage(path)
    if _freeze_unknown_normal:
        click.echo("Freeze state: unknown (cannot verify group freeze; all tools denied)")
    if quarantined:
        click.echo(f"FROZEN:   yes ({quarantine_kind})")
        # Show AI explanation: prefer explanation_id from quarantine.json,
        # fall back to latest by mtime
        _exp_dir = layout.state_dir / "explanations"
        _exp_text = ""
        if _exp_dir.is_dir():
            _exp_id = ""
            try:
                _qsrc_exp = layout.state_dir / "quarantine.json"
                _qsrc_exp.lstat()
                _qd = _json.loads(_qsrc_exp.read_text(encoding="utf-8"))
                _exp_id = _qd.get("explanation_id", "")
            except Exception:  # noqa: BLE001
                pass
            if _exp_id:
                _ef_target = _exp_dir / f"{_exp_id}.json"
                if _ef_target.is_file():
                    try:
                        _edata = _json.loads(_ef_target.read_text(encoding="utf-8"))
                        _exp_text = _edata.get("text", "")
                    except Exception:  # noqa: BLE001
                        pass
            # Fallback: latest by mtime
            if not _exp_text:
                _exp_files = sorted(_exp_dir.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
                for _ef in _exp_files:
                    if _ef.name.endswith(".req.json"):
                        continue
                    try:
                        _edata = _json.loads(_ef.read_text(encoding="utf-8"))
                        if _edata.get("text"):
                            _exp_text = _edata["text"]
                            break
                    except Exception:  # noqa: BLE001
                        pass
            if _exp_text:
                click.echo(f"Why (AI, advisory): {_exp_text[:200]}")
    if canaries_active:
        click.echo(f"Canaries: {canary_count} planted")
    else:
        click.echo("Canaries: disabled")
    for _cw in canary_warnings + git_warnings:
        click.echo(f"  WARNING: {_cw}")
    if damaged_records:
        click.echo(f"  WARNING: {len(damaged_records)} damaged worktree registration(s) skipped: "
                    + ", ".join(damaged_records))
        click.echo("  The list of affected folders may be incomplete.")
    from sandbox.connector import question_rate
    click.echo(f"Questions: {question_rate.line(layout, policy)}")
    click.echo(f"Pending:  {len(pending)}")
    # T9a: load decision state for per-request refusals
    ds_entries = {}
    if managed:
        ds_entries = _load_decision_state_entries(layout)
    from sandbox.connector.sync.decision_state import MAX_REASONS_PER_REQUEST as _MAX_R
    for rec in pending:
        rid = rec.get("request_id", "")
        # R2-12: use approvals count from decision_state outcome when available
        ds_approvals_count = 0
        outcome_key = f"sync_decision_applied:{rid}"
        outcome = ds_entries.get(outcome_key)
        if isinstance(outcome, dict):
            sig = outcome.get("outcome_sig", "")
            if "awaiting_second" in sig:
                parts_sig = sig.split(":")
                if len(parts_sig) > 1:
                    try:
                        ds_approvals_count = max(0, int(parts_sig[1]))
                    except (ValueError, TypeError):
                        pass
        local_approvals = len(rec.get("approvals") or [])
        dual_count = max(local_approvals, ds_approvals_count)
        dual = f"  [dual control {dual_count}/2]" if rec.get("requires_dual") else ""
        click.echo(f"  [{rec['request_id']}] {rec.get('command', '')}{dual}")
        # T9a: show per-request refusals from decision state
        # Show "N of 2 counted" from outcome when N > 0
        if ds_approvals_count > 0:
            click.echo(f"      awaiting_second: {ds_approvals_count} of 2 counted; a different approver must sign")
        rid_refusals = []
        for key, entry in ds_entries.items():
            if not isinstance(key, str) or not isinstance(entry, dict):
                continue
            if f":{rid}:" in key or key.endswith(f":{rid}"):
                parts_k = key.split(":")
                event = parts_k[0] if parts_k else ""
                code = parts_k[2] if len(parts_k) > 2 else (parts_k[-1] if len(parts_k) > 1 else "")
                if event == "decision_refused" and code:
                    rid_refusals.append((_sanitize_display(code), entry))
                elif event == "decision_apply_failed" and code:
                    click.echo(f"      apply failed: {_sanitize_display(code)}")
        # T9A-6: cap at MAX_REASONS_PER_REQUEST, verified first
        rid_refusals.sort(key=lambda x: (0 if x[1].get("verified") else 1, x[0]))
        shown_r = 0
        for code, entry in rid_refusals:
            if shown_r >= _MAX_R:
                remaining = len(rid_refusals) - _MAX_R
                click.echo(f"      +{remaining} more")
                break
            reason = _sanitize_display(entry.get("reason", ""))
            click.echo(f"      awaiting_second: {code}: {reason}")
            shown_r += 1

    # T9a: decisions fetch status (managed only)
    if managed:
        _show_decisions_status(layout, pending)


def _enforced_runners(layout) -> list[str]:
    """The `shell.allow_runners` entries in force (the approved version's), else []."""
    try:
        from sandbox.connector.policy_versions import policy_in_force, version_info

        policy, info = policy_in_force(layout), version_info(layout)
        return list(policy.shell.allow_runners) if info.get("state") in ("approved", "drift") else []
    except Exception:  # noqa: BLE001
        return []


def _sanitize_display(text: str) -> str:
    """Strip C0, C1, DEL and bidi controls from untrusted text for display (H1)."""
    if not isinstance(text, str):
        return "" if text is None else str(text)
    return "".join(c for c in text if ord(c) not in _LOCAL_CTRL)


def _load_decision_state_safe(layout) -> dict:
    """Load decision_state.json once, with type validation (T9A-5, T9A-6).

    Returns ``{"entries": dict, "net_consecutive": int, ...}`` or empty
    defaults on any error.  This is the single reader for all display paths.

    R3-3: shares the validated loader with DecisionState._load() -- any
    corrupt value (NaN, Inf, non-string outcome_sig, etc.) is coerced or
    dropped before display code touches it.
    """
    from sandbox.connector.sync.decision_state import DecisionState
    logs_dir = layout.logs_dir
    try:
        ds = DecisionState(logs_dir)
    except Exception:  # noqa: BLE001 -- never crash the CLI
        return {"entries": {}, "net_consecutive": 0}
    return {
        "entries": dict(ds._entries),
        "net_consecutive": ds._net_consecutive,
        "net_stage": ds._net_stage,
        "alerts_this_hour": ds._alerts_this_hour,
        "hour_start": ds._hour_start,
        "suppressed_this_hour": ds._suppressed_this_hour,
    }


def _load_decision_state_entries(layout) -> dict:
    """Load entries from decision_state.json."""
    return _load_decision_state_safe(layout).get("entries", {})


def _decisions_status_info(layout) -> dict:
    """Read decision_state.json for the status display."""
    state = _load_decision_state_safe(layout)
    entries = state.get("entries", {})
    net = state.get("net_consecutive", 0)
    result = {"decisions": {}, "decisions_fetch": {}}
    if net > 0:
        net_stage = state.get("net_stage", "")
        stage_suffix = f" at {net_stage}" if net_stage else ""
        result["decisions_fetch"]["status"] = f"fetch failed: network_error{stage_suffix}, {net} in a row"
    # Collect per-request refusals by reading the reason field
    for key, entry in entries.items():
        if not isinstance(key, str) or not isinstance(entry, dict):
            continue
        parts = key.split(":")
        if len(parts) >= 3 and parts[0] in ("decision_refused", "decision_apply_failed"):
            rid = parts[1] if len(parts) > 1 else ""
            code = parts[2] if len(parts) > 2 else parts[1]
            if rid:
                result["decisions"].setdefault(rid, []).append({
                    "code": _sanitize_display(code),
                    "count": entry.get("count", 1),
                })
    return result


def _show_decisions_status(layout, pending: list) -> None:
    """Display decisions status lines for managed workspaces (T9a).

    Single reader: uses ``_load_decision_state_safe`` and stores fields
    (code, rid, key_id, verified, reason) in entries.  Never parses a key.
    """
    from sandbox.connector.sync.decision_state import MAX_REASONS_PER_REQUEST

    state = _load_decision_state_safe(layout)
    entries = state.get("entries", {})
    net = state.get("net_consecutive", 0)
    if net > 0:
        # R4-10: use the persisted net_stage (not a scan of entries)
        net_stage = _sanitize_display(str(state.get("net_stage", "")))
        stage_suffix = f" at {net_stage}" if net_stage else ""
        click.echo(f"  Decisions: fetch failed: network_error{stage_suffix}, {net} in a row")
    # Show fetch-level and malformed entries
    # R3-7: read code/stage from entry fields, never split the key.
    shown = set()
    for key, entry in sorted(entries.items()):
        if not isinstance(key, str) or not isinstance(entry, dict):
            continue
        parts = key.split(":")
        if len(parts) < 2:
            continue
        event = parts[0]
        if event == "decisions_fetch_failed":
            # R3-7: prefer entry fields over key splitting
            stage = _sanitize_display(str(entry.get("stage", ""))) if entry.get("stage") else (parts[1] if len(parts) > 1 else "")
            code = _sanitize_display(str(entry.get("code", ""))) if entry.get("code") else (parts[-1] if len(parts) > 2 else stage)
            # R4-10: the network_error summary line is already printed
            # above from the persisted net_consecutive / net_stage.
            # Do not print a second line for network_error entries.
            if code == "network_error":
                continue
            line_key = f"fetch:{stage}:{code}"
            if line_key not in shown:
                status_val = entry.get("status")
                if isinstance(status_val, int) and 100 <= status_val < 600:
                    # R3-7: HTTP line printed once, no double "at <stage>"
                    click.echo(f"  Decisions: fetch failed: HTTP {status_val} at {stage}: {code}")
                else:
                    click.echo(f"  Decisions: fetch failed: {code} at {stage}")
                shown.add(line_key)
        elif event == "decisions_malformed":
            code = entry.get("code", parts[-1])
            line_key = f"malformed:{code}"
            if line_key not in shown:
                click.echo(f"  Decisions: last response malformed: {_sanitize_display(code)}")
                shown.add(line_key)
    # Show claimed records (T9A-6: E10 fix)
    from sandbox.connector.queue import open_claims

    for f in open_claims(layout):
        rid = f.stem
        reason_text = ""
        for key, entry in entries.items():
            if isinstance(entry, dict) and f":{rid}:" in key and "apply_raised" in key:
                reason_text = _sanitize_display(entry.get("reason", ""))
                break
        if reason_text and "inspect by hand" in reason_text.lower():
            click.echo(f"  Decisions: {_sanitize_display(rid)} apply failed, "
                       f"record is claimed; it will not run again, inspect by hand")
        elif reason_text and "apply_raised" in reason_text.lower():
            click.echo(f"  Decisions: {_sanitize_display(rid)} apply failed, "
                       f"record is claimed; it will not run again, inspect by hand")
        else:
            # R2-12: a merely claimed record is in progress, not failed
            click.echo(f"  Decisions: {_sanitize_display(rid)} is claimed, "
                       f"approval in progress")
    # Per-request refusals for pending requests are shown in the pending
    # section above; do not duplicate them here (T9A-6).


def _describe_runners(layout) -> str:
    runners = _enforced_runners(layout)
    if not runners:
        from sandbox.connector.policy_versions import policy_in_force

        if policy_in_force(layout).shell.session_tools:
            return "test and build tools ask once per agent session"
        return "none opted in (pytest, npm run/test and similar escalate)"
    return "opted in (approved): " + ", ".join(runners) + " run without a human"


_LOCAL_CTRL = frozenset(
    set(range(0x00, 0x20))          # C0
    | set(range(0x80, 0xA0))        # C1
    | {0x7F}                        # DEL
    | {0x202A, 0x202B, 0x202C, 0x202D, 0x202E}     # bidi
    | {0x2066, 0x2067, 0x2068, 0x2069}              # bidi isolates
    | {0x200E, 0x200F}              # LRM / RLM
    | {0x061C}                      # ALM
)
# Body-specific: TAB (0x09), LF (0x0A), CR (0x0D) are layout, not dangerous
_LOCAL_BODY_CTRL = _LOCAL_CTRL - {0x09, 0x0A, 0x0D}


def _has_control_chars_local(s: str) -> bool:
    """Return True if *s* contains any dangerous control character.

    R2 fix (c3 security review): same rule as sync_cmds._has_control_chars
    (C0, C1, DEL, bidi controls).  Duplicated to avoid a cross-module
    import from the CLI layer.
    """
    return any(ord(c) in _LOCAL_CTRL for c in s)


def _has_body_control_chars_local(s: str) -> bool:
    """Body-specific: allows TAB, LF, CR; refuses all other controls."""
    return any(ord(c) in _LOCAL_BODY_CTRL for c in s)


def _display_local_script_panel(rec: dict) -> None:
    """Display the script content panel for local approve (ADR 0010 s9 9.5).

    Shows script.rel, sha256, size and the preview body with line numbers.
    For unbound records, shows "content NOT bound: <reason>".
    Same display as ``signer approve`` (T12c c3).

    R2 fix (c3 security review): refuses with exit 1 if script.rel or
    preview body text contains control characters (ADR 0010 s7).  The
    pending record is left untouched on disk.
    """
    _script = rec.get("script")
    _preview = rec.get("script_preview")
    _unbound = rec.get("script_unbound", "")

    if _unbound:
        click.echo(f"  content NOT bound: {_unbound}")
        return

    if _script is None:
        return

    rel = _script.get("rel", "")
    sha = _script.get("sha256", "")
    size = _script.get("size", 0)

    # R2: control-char check on script.rel and preview body (ADR 0010 s7)
    if rel and _has_control_chars_local(rel):
        click.echo(
            f"REFUSED: script file name contains control characters: {repr(rel)}"
        )
        raise SystemExit(1)

    body_text = ""
    if _preview is not None and _preview.get("shown", False):
        body_text = _preview.get("text", "")
        if body_text and _has_body_control_chars_local(body_text):
            click.echo(
                "REFUSED: script body contains control characters"
            )
            raise SystemExit(1)

    click.echo(f"Script file:     {rel}")
    click.echo(f"Script sha256:   {sha}")
    click.echo(f"Script size:     {size}")
    click.echo(f"  Only {rel} is bound. Files it loads are not.")

    if body_text:
        click.echo("--- script body ---")
        for i, line in enumerate(body_text.splitlines(), 1):
            click.echo(f"  {i:4d} | {line}")
        click.echo("--- end ---")


def _check_local_body_hash(rec: dict) -> None:
    """Recompute sha256 of the preview body and refuse on mismatch.

    Same check as ``signer approve``'s body-hash check (T12c c3,
    ADR 0010 s9 9.5).  A mismatch means the record's script_preview
    was tampered with after the hook wrote it.
    """
    import hashlib as _hl

    _preview = rec.get("script_preview")
    if _preview is None:
        return
    if not _preview.get("shown", False):
        return

    body_text = _preview.get("text", "")
    expected_sha = _preview.get("sha256", "")
    if not expected_sha:
        return

    computed_sha = _hl.sha256(body_text.encode("utf-8")).hexdigest()
    if computed_sha != expected_sha:
        click.echo(
            f"REFUSED: body hash mismatch: computed {computed_sha[:16]}... "
            f"vs record {expected_sha[:16]}...; the preview may have been "
            "tampered with"
        )
        raise SystemExit(1)


@click.command("approve")
@click.argument("request_id")
@click.argument("path", default=".")
@click.option("--reason", default="", help="Note recorded with the approval.")
@click.option(
    "--remember",
    type=click.Choice(["once", "command", "prefix", "host", "dir"]),
    default="once",
    help="Remember this decision for the rest of the session.",
)
@click.option("--reviewer", default=None,
              help="Reviewer id (default: $SANDBOX_REVIEWER or your OS user). Dual-control "
                   "requests need two different reviewers.")
def approve_cmd(request_id: str, path: str, reason: str, remember: str, reviewer: str | None) -> None:
    """Approve a pending escalation and run it (dual control: the second approval runs it)."""
    import asyncio

    from sandbox.connector.approval import approve, default_reviewer
    from sandbox.connector.queue import EscalationQueue

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)
    if getattr(layout, "git_problem", ""):
        raise click.ClickException(
            "Git worktree problem prevents approval. "
            "Resolve the Git problem before approving."
        )

    from sandbox.connector.queue import valid_request_id

    if not valid_request_id(request_id):
        click.echo("Malformed request id.")
        raise SystemExit(1)

    reviewer = reviewer or default_reviewer()
    rec = EscalationQueue(layout).get(request_id) or {}

    # T12c c3: display the script panel and run the body-hash check
    # before approving (ADR 0010 s9 9.5, same checks as signer approve).
    _display_local_script_panel(rec)
    _check_local_body_hash(rec)

    from sandbox.connector import open_questions as oq

    outcome = asyncio.run(approve(layout, request_id, reviewer, reason, check=oq.same_as(rec)))
    status = outcome["status"]
    if status == "refused":
        raise click.ClickException(outcome.get("reason") or outcome.get("result", {}).get("reason", "Refused"))
    if status == "not_pending":
        click.echo(f"Could not claim {request_id} (already taken or not pending).")
        raise SystemExit(1)
    if status == "key_unavailable":
        click.echo(f"Refused: no signing key available, so nothing was approved or run: {outcome['reason']}")
        raise SystemExit(1)
    if status == "same_reviewer":
        click.echo(f"Refused: {request_id} needs dual control and {reviewer} already approved it. "
                   "A different reviewer must give the second approval.")
        raise SystemExit(1)
    oversight = outcome.get("oversight")
    if oversight:
        click.echo(f"Approval fatigue flagged for {reviewer}: " + "; ".join(oversight["fatigue"]["reasons"]))
    if status == "reason_required":
        click.echo(f"Refused: while flagged, approvals need --reason with at least "
                   f"{oversight['min_reason_chars']} characters saying why {request_id} is safe.")
        raise SystemExit(1)
    if status == "awaiting_second":
        why = ", required because of approval fatigue" if oversight and oversight["second_reviewer"] else ""
        click.echo(f"Approval 1 of 2 recorded for {request_id} by {reviewer} (dual control{why}). "
                   "Nothing has run; a different reviewer must approve it too.")
        return
    if status != "executed":
        raise click.ClickException(oq.sentence(outcome)[0])
    if rec.get("reason_code") == "WORKSPACE_RUNNER" and remember != "once" and not rec.get("session_keys"):
        click.echo("Note: --remember does not apply to workspace code runners (ADR 0009); "
                   "this approval covers this one call only.")
    elif not rec.get("requires_dual") and not oversight:
        from sandbox.connector.memory import remember_approved
        stored, msg = remember_approved(layout, rec, remember)
        if msg:
            click.echo(f"  ({msg})")
    result = outcome["result"]
    if rec.get("kind") == "tool_call":
        click.echo(f"Approved {request_id}: the agent may retry this exact call once.")
    else:
        click.echo(f"Approved and executed {request_id} (exit {result.get('exit_code')}).")


@click.command("deny")
@click.argument("request_id")
@click.argument("path", default=".")
@click.option("--reason", default="", help="Why it was denied (goes back to the model).")
def deny_cmd(request_id: str, path: str, reason: str) -> None:
    """Deny a pending escalation."""
    from sandbox.connector.broker import FolderBroker
    from sandbox.connector.queue import EscalationQueue

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)

    from sandbox.connector.queue import valid_request_id

    if not valid_request_id(request_id):
        click.echo("Malformed request id.")
        raise SystemExit(1)

    queue = EscalationQueue(layout)
    rec = queue.claim(request_id, "cli")
    if rec is None:
        click.echo(f"Could not claim {request_id}.")
        raise SystemExit(1)

    queue.finish(request_id, FolderBroker.denial(rec, "cli", reason))
    click.echo(f"Denied {request_id}.")


@click.command("watch")
@click.argument("path", default=".")
@click.option("--reviewer", default=None,
              help="Reviewer id recorded on decisions (default: $SANDBOX_REVIEWER or your OS user).")
@click.option("--once", is_flag=True, help="Drain the current queue and exit (plain mode only).")
@click.option("--plain", is_flag=True, help="Use the original text-only loop instead of the TUI dashboard.")
@click.option("--all", "all_projects", is_flag=True, help="Show the open questions of every project you use.")
def watch_cmd(path: str, reviewer: str | None, once: bool, plain: bool, all_projects: bool) -> None:
    """Interactively approve/deny escalations as they arrive.

    By default launches a Textual terminal dashboard.
    Use --plain for the original text loop (or when stdin is not a TTY).
    """
    if all_projects:
        from sandbox.cli.watch_all import run
        return run(path, reviewer, once, plain)
    import sys

    # Auto-fallback to plain mode when not a TTY
    if not plain and not (hasattr(sys.stdout, "isatty") and sys.stdout.isatty()):
        plain = True

    if not plain:
        try:
            # Detect and set the colour system BEFORE textual caches it.
            from sandbox.tui.app import ensure_color_system
            ensure_color_system()
            from sandbox.tui.app import HaltwireApp
        except ImportError:
            click.echo("textual is not installed; falling back to --plain mode.")
            plain = True

    if plain:
        _watch_plain(path, reviewer, once)
    else:
        app = HaltwireApp(watch_path=path, reviewer=reviewer)
        app.run()


def _watch_plain(path: str, reviewer: str | None, once: bool) -> None:
    """The original text-only watch loop (kept for --plain)."""
    import time

    from sandbox.cli.watch_all import _drop_typed_ahead
    from sandbox.connector import open_questions as oq

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found. Run `sandbox init` first.")
        raise SystemExit(1)

    from sandbox.connector.approval import default_reviewer
    from sandbox.connector.oversight import assess_fatigue, response_text
    from sandbox.connector.policy_versions import policy_in_force

    reviewer = reviewer or default_reviewer()
    project = oq.one_project(layout)
    seen_awaiting: set[str] = set()
    damaged: set[str] = set()
    click.echo(f"Watching {layout.root} for escalations as {reviewer} (Ctrl-C to stop)...")

    def show(text: str) -> None:
        click.echo(oq.clean(text))  # a request must not move the cursor or start a line

    def handle(question: oq.Question) -> None:
        rec, rid = question.record, question.request_id
        ident = rec.get("identity", {})
        risk = rec.get("risk", {})
        click.echo("\n" + "=" * 60)
        show(f"Request : {rid}")
        if ident:
            show(f"Agent   : {ident.get('agent_type','?')}"
                       f"({ident.get('model') or '?'})/{ident.get('user') or '?'}"
                       f"  trust={ident.get('trust_level','?')}")
        show(f"Trigger : {', '.join(rec.get('trigger', []))}"
                   f"  [{rec.get('reason_code','')}]")
        if risk:
            band = risk.get("band", "?").upper()
            approvals = rec.get("approvals") or []
            dual = (f"  *** DUAL CONTROL: {len(approvals)}/2 approvals"
                    + (f" (by {', '.join(a['reviewer_id'] for a in approvals)})" if approvals else "")
                    + " ***") if rec.get("requires_dual") else ""
            show(f"Risk    : {risk.get('score','?')}/100 -> {band}{dual}")
        if rec.get("kind", "command") == "command":
            show(f"Command : {rec.get('command', '')}")
        else:
            show(f"Wants to: {oq.wants(rec)}: {oq.subject(rec)}")
            if rec.get("mode") == "write":
                show(f"Content : {oq.content(rec)}")
        if rec.get("exec_cwd"):
            show(f"Folder  : {rec['exec_cwd']}")
        show(f"Agent says: {rec.get('described_as') or '(no description)'}")
        actions = rec.get("actual_actions") or []
        if actions:
            show("Actually: " + "; ".join(a["label"] for a in actions))
        click.echo(f"          (use `haltwire explain {rid}` for the full breakdown)")
        fatigue = assess_fatigue(layout, reviewer)
        if fatigue.fatigued:
            cfg = policy_in_force(layout).oversight
            click.echo(f"WARNING : approval fatigue: {'; '.join(fatigue.reasons)}. "
                       f"Your approvals now need {response_text(cfg)}.")
        _drop_typed_ahead()
        choice = click.prompt("[a]pprove / [d]eny / [s]kip", default="s").strip().lower()
        if choice == "a":
            outcome = oq.approve(question, reviewer)
            if outcome["status"] == "reason_required":
                note = click.prompt(f"  reason (at least {outcome['oversight']['min_reason_chars']} characters)",
                                    default="", show_default=False)
                outcome = oq.approve(question, reviewer, note)
            status = outcome["status"]
            if status == "reason_required":
                click.echo("  refused: reason too short; left pending")
            elif status == "not_pending":
                click.echo("  (already taken)")
            elif status == "key_unavailable":
                click.echo(f"  refused: no signing key available ({outcome['reason']}); left pending")
            elif status == "same_reviewer":
                click.echo("  refused: you gave the first approval; a different reviewer must give the second")
                seen_awaiting.add(rid)
            elif status == "awaiting_second":
                click.echo("  approval 1 of 2 recorded (dual control); waiting for a different reviewer")
                seen_awaiting.add(rid)
            elif oq.ran(outcome):
                click.echo(f"  approved — exit {outcome['result'].get('exit_code')}")
            else:
                show(f"  {oq.sentence(outcome)[0]}")
        elif choice == "d":
            note = click.prompt("  reason", default="denied by reviewer")
            outcome = oq.deny(question, reviewer, note)
            show("  denied" if outcome["status"] == "denied" else f"  {oq.sentence(outcome)[0]}")
        else:
            click.echo("  skipped (left pending)")

    from sandbox.connector.audit import audit_error
    from sandbox.connector.recorder import backup_warning
    last_failure = last_skip = ""
    try:
        while True:
            skipped = backup_warning(layout)
            if skipped and skipped != last_skip:
                click.echo(f"Last backup skipped: {skipped}")
            last_skip = skipped
            failure = audit_error(layout.audit_dir)
            if failure and failure != last_failure:
                click.echo(f"AUDIT ERROR: {failure}. Records may be missing. Run haltwire verify.")
            last_failure = failure
            for item in oq.waiting(project):
                if isinstance(item, str):
                    if item not in damaged:
                        show(item)
                    damaged.add(item)
                # Don't re-prompt this reviewer for a request only someone else can finish, nor for
                # one that was answered while the question before it was on screen.
                elif item.request_id not in seen_awaiting and item.path.exists():
                    handle(item)
            if once:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        click.echo("\nStopped.")


@click.command("changes")
@click.argument("path", default=".")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
def changes_cmd(path: str, as_json: bool) -> None:
    """List modified and deleted files in the sandbox."""
    import json as _json


    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)

    changes = []
    index_file = layout.originals_dir / "index.jsonl"
    if index_file.exists():
        try:
            with open(index_file, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        try:
                            changes.append(_json.loads(line))
                        except _json.JSONDecodeError:
                            pass
        except OSError:
            pass

    # The human-readable change journal (one file per modification).
    journal = sorted(layout.changes_dir.glob("*.txt")) if layout.changes_dir.exists() else []

    if as_json:
        click.echo(_json.dumps({
            "root": str(layout.root),
            "changes": changes,
            "journal": [p.name for p in journal],
        }, indent=2))
        return

    click.echo(f"Changes in {layout.root}:")
    if journal:
        click.echo(f"\nReadable change journal ({len(journal)} entries) "
                   f"at {layout.changes_dir}:")
        for p in journal:
            # Show the header lines (File / Action) from each entry.
            try:
                head = p.read_text(encoding="utf-8").splitlines()
                summary = next((l for l in head if l.startswith("File")), p.name)
                action = next((l for l in head if l.startswith("Action")), "")
                click.echo(f"  {p.name}: {summary.replace('File    : ', '')}"
                           f"  ({action.replace('Action  : ', '')})")
            except OSError:
                click.echo(f"  {p.name}")
        click.echo("\n  Open a journal entry to check its backup status.")
        click.echo("  Follow the restore instructions only where an old copy was saved.")
    elif changes:
        for rec in changes:
            click.echo(f"  [{rec.get('verdict','?')}] {rec.get('rel_path','?')} "
                       f"({rec.get('timestamp','')})")
    else:
        click.echo("  (no file modifications recorded yet)")


@click.command("restore")
@click.argument("rel_path")
@click.argument("path", default=".")
@click.option("--sha", default="", help="Restore to specific hash (default: latest).")
@click.option("--dry-run", is_flag=True, help="Show what would be restored, don't do it.")
def restore_cmd(rel_path: str, path: str, sha: str, dry_run: bool) -> None:
    """Restore a file from the originals store."""
    from pathlib import Path

    from sandbox.connector.recorder import restore_snapshot
    from sandbox.connector.worktrees import check_restore, restore_target

    def warn(message):
        click.echo(f"Warning: {message}", err=True)

    try:
        layout, root, tree_id, target = restore_target(_user_layout(path), Path(path).resolve(), rel_path)
        digest, data = restore_snapshot(layout, root, tree_id, target, sha, warn)
        if data is None:
            raise click.ClickException(f"No snapshot found for {rel_path}")

        if dry_run:
            click.echo(f"Would restore {rel_path} from {digest}")
            return

        if not target.parent.is_dir():
            check_restore(layout, target, root=root, tree_id=tree_id)
            target.parent.mkdir(parents=True, exist_ok=True)
        check_restore(layout, target, root=root, tree_id=tree_id)
        target.write_bytes(data)
        click.echo(f"Restored {rel_path} from {digest}")
    except (OSError, RuntimeError, ValueError) as exc:
        raise click.ClickException(f"Restore failed: {exc}") from exc


@click.command("verify")
@click.argument("path", default=".")
@click.option("--session", "only", default="", help="Verify only this session's chain.")
@click.option("--expect-head", "expect", multiple=True, metavar="SESSION=HASH",
              help="Head hash recorded earlier (repeatable); catches records deleted from the end.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
def verify_cmd(path: str, only: str, expect: tuple[str, ...], as_json: bool) -> None:
    """Verify every session's audit chain: links and each record's content."""
    import json

    from sandbox.connector.audit import session_ids, verify_records_bytes

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)

    expected = {}
    for item in expect:
        sid, sep, head = item.partition("=")
        if not sep or not head:
            click.echo(f"--expect-head takes SESSION=HASH, got {item!r}")
            raise SystemExit(2)
        expected[sid] = head
    sessions = [only] if only else session_ids(layout.audit_dir)
    results = {}
    for sid in sessions:
        path_ = layout.audit_dir / sid / "records.jsonl"
        if not path_.is_file():
            results[sid] = {"ok": False, "message": "no audit chain for this session", "records": 0, "head_hash": ""}
            continue
        r = verify_records_bytes(path_.read_bytes())
        if r["ok"] and sid in expected and not r["head_hash"].startswith(expected[sid]):
            r = {**r, "ok": False, "message": f"head hash {r['head_hash'][:16]} is not the expected "
                                                f"{expected[sid][:16]} (records removed or rewritten at the end)"}
        results[sid] = r
    for sid in expected:
        if sid not in results:
            results[sid] = {"ok": False, "message": "expected head given, but no chain found", "records": 0,
                            "head_hash": ""}

    failed = [sid for sid, r in results.items() if not r["ok"]]
    if as_json:
        click.echo(json.dumps({"ok": not failed and bool(results), "sessions": results}, indent=2))
    else:
        if not results:
            click.echo("No audit chains found.")
        for sid, r in sorted(results.items()):
            mark = "✓" if r["ok"] else "✗"
            click.echo(f"{mark} {sid}: {r['message']}" + (f"  head {r['head_hash'][:16]}" if r["head_hash"] else ""))
        if results:
            click.echo(f"{len(results) - len(failed)}/{len(results)} chains valid. Links and record contents "
                       "checked; record the head hashes elsewhere to detect records removed from the end.")
    if failed:
        raise SystemExit(1)


@click.command("seal")
@click.argument("path", default=".")
def seal_cmd(path: str) -> None:
    """Seal the current session's audit log."""
    import json


    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)

    session = {}
    try:
        session = json.loads(layout.session_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass

    session_id = session.get("session_id", "")
    if not session_id:
        click.echo("No session to seal.")
        raise SystemExit(1)

    from sandbox.connector.audit import FolderAudit

    audit = FolderAudit(layout.audit_dir, session_id)
    seal_record = {
        "timestamp": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()),
        "session_id": session_id,
        "event": "session_sealed",
        "reason": "User-initiated seal",
    }
    audit.append(seal_record)
    click.echo(f"Sealed session {session_id}")


# ---------------------------------------------------------------------------
# sandbox policy * — view and tune the folder policy
# ---------------------------------------------------------------------------

@click.command("logs")
@click.argument("path", default=".")
@click.option("-n", "--lines", default=40, help="How many recent lines to show.")
def logs_cmd(path: str, lines: int) -> None:
    """Show the human-readable activity log (every escalation + decision)."""

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)

    log_file = layout.logs_dir / "activity.log"
    if not log_file.exists():
        click.echo(f"No activity yet. (log will appear at {log_file})")
        return

    try:
        content = log_file.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        click.echo(f"Could not read log: {e}")
        raise SystemExit(1)

    for line in content[-lines:]:
        click.echo(line)
    click.echo(f"\n({len(content)} total lines — full log at {log_file})")
    click.echo("For the signed, tamper-evident record use `haltwire verify` / "
               "`haltwire explain <id>`.")


@click.command("explain")
@click.argument("request_id")
@click.argument("path", default=".")
@click.option("--json", "as_json", is_flag=True, help="Emit the raw record as JSON.")
def explain_cmd(request_id: str, path: str, as_json: bool) -> None:
    """Explain a decision: identity, risk factors, verdict, approver, outcome."""
    import json as _json

    from sandbox.connector.queue import EscalationQueue

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)

    from sandbox.connector.queue import valid_request_id

    if not valid_request_id(request_id):
        click.echo("Malformed request id.")
        raise SystemExit(1)

    queue = EscalationQueue(layout)
    rec = queue.get(request_id)
    if rec is None:
        click.echo(f"No record for {request_id}.")
        raise SystemExit(1)

    if as_json:
        click.echo(_json.dumps(rec, indent=2))
        return

    ident = rec.get("identity", {})
    risk = rec.get("risk", {})
    status = queue.status(request_id)

    click.echo(f"REQUEST: {request_id}   [{status}]")
    click.echo(f"Agent:     {ident.get('agent_type','?')} "
               f"(model {ident.get('model') or '?'}, trust {ident.get('trust_level','?')})")
    click.echo(f"Operator:  {ident.get('user') or '?'}   project {ident.get('project') or '?'}")
    click.echo(f"Action:    {rec.get('command') or rec.get('path') or rec.get('url') or '?'}")
    if rec.get("described_as"):
        click.echo(f"Agent says: {rec['described_as']}")
    actions = rec.get("actual_actions") or []
    if actions:
        click.echo("Actually:  " + "; ".join(a["label"] for a in actions)
                   + "  (compare with what the agent says above)")
    click.echo(f"Trigger:   {', '.join(rec.get('trigger', []))}   "
               f"reason_code {rec.get('reason_code','?')}")
    if risk:
        click.echo(f"Risk:      {risk.get('score','?')}/100 -> {risk.get('band','?').upper()}"
                   + ("   [DUAL CONTROL]" if rec.get("requires_dual") else ""))
        for f in sorted(risk.get("factors", []), key=lambda x: -abs(x.get("points", 0))):
            sign = "+" if f.get("points", 0) >= 0 else ""
            click.echo(f"           {sign}{f.get('points'):>3}  {f.get('name')}"
                       + (f" - {f.get('detail')}" if f.get("detail") else ""))
    decision = rec.get("decision") or rec.get("state")
    if decision:
        click.echo(f"Decision:  {decision}   by {rec.get('reviewer_id') or '(pending)'}")
    if rec.get("exit_code") is not None:
        click.echo(f"Outcome:   exit {rec.get('exit_code')}")
    if rec.get("signature"):
        click.echo(f"Signature: {rec['signature'][:32]}... (Ed25519, verifiable)")


def _show_coverage(folder) -> None:
    """The same sentences as init and doctor print. Reads files only."""
    from sandbox.connector import coverage

    found = [coverage.agent(name, folder) for name in ("claude", "codex")]
    for one in found:
        click.echo(one["sentence"])
    click.echo(coverage.summary(found))


@click.command("uninstall")
@click.argument("path", default=".")
@click.option("--keep-data", is_flag=True, help="Leave .sandbox/ data in place (only remove hooks).")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
@click.option("--global", "global_mode", is_flag=True, help="Manage hooks for the whole machine.")
@click.option("--only", type=click.Choice(["claude", "codex"]), help="Limit hook file changes to one agent. A shared runtime upgrade reaches both agents.")
@click.option("--codex-machine", is_flag=True,
              help="Remove only the machine-wide Codex hook. Needs administrator rights.")
def uninstall_cmd(path: str, keep_data: bool, yes: bool, codex_machine: bool,
        global_mode: bool, only: str | None) -> None:
    """Remove the connector from a folder (hooks + optionally data)."""
    if codex_machine or global_mode:
        from sandbox.connector.machine_install import run

        if codex_machine and only == "claude":
            raise click.UsageError("--codex-machine conflicts with --only claude")
        run(False, "codex" if codex_machine else only)
        return
    if only:
        raise click.UsageError("machine options require --global")
    from sandbox.connector.install import uninstall_folder

    if not keep_data and not yes:
        click.confirm(
            f"This removes the connector hooks AND all .sandbox/ data in {path}. Continue?",
            abort=True,
        )

    result = uninstall_folder(path, keep_data=keep_data, warn_fn=lambda m: click.echo(f"  WARNING: {m}", err=True))
    click.echo(f"Uninstalled connector from {result['root']}")
    click.echo(f"  settings entry removed: {result['settings_entry_removed']}")
    click.echo(f"  data removed:           {result['data_removed']}")
    if keep_data:
        click.echo("  (.sandbox/ data kept - remove manually if desired)")


@click.command("unfreeze")
@click.argument("path", default=None, required=False)
@click.option("--path", "opt_path", default=".", help="Project folder (or any parent).")
@click.option("--reviewer", required=True, help="Reviewer id with a signing key.")
def unfreeze_cmd(path: str | None, opt_path: str, reviewer: str) -> None:
    """Clear the quarantine flag after a tripwire violation.

    Requires the approver signing key; writes a signed audit record.
    PATH can be given as a positional argument or via --path.
    """
    import json as _json

    from sandbox.connector.audit import FolderAudit
    from sandbox.connector.signing import sign_record

    # Positional argument takes precedence over --path option
    effective_path = path if path is not None else opt_path
    layout = _user_layout(effective_path)
    if layout is None:
        click.echo("No .sandbox/ found here or above. Run `sandbox init` first.")
        raise SystemExit(1)

    from sandbox.connector.worktrees import (
        FreezeClearResult, freeze_clear, freeze_snapshot, freeze_state,
    )

    _fs = freeze_state(layout)
    if _fs == "unknown":
        click.echo("Freeze state is unknown: the group storage cannot be read.\n"
                    "Check that the key home and families directory are accessible,\n"
                    "then run unfreeze again.")
        raise SystemExit(1)

    # Snapshot all flags before the person confirms.
    try:
        snap = freeze_snapshot(layout)
    except (OSError, RuntimeError, ValueError) as exc:
        raise click.ClickException(f"The freeze state can't be read. Nothing was changed. {exc}") from exc

    if snap.taint is not None:
        click.echo(f"Reviewing canary taint {snap.taint_id} in {layout.root}")
    elif not snap.flags:
        click.echo("Workspace is not frozen / not quarantined, and has no canary taint.")
        return

    if snap.flags and snap.group:
        for root in snap.affected:
            click.echo(f"  {root}")
        if snap.damaged_records:
            click.echo(f"  WARNING: {len(snap.damaged_records)} damaged worktree registration(s) skipped: "
                        + ", ".join(snap.damaged_records))
            click.echo("  The list of affected folders may be incomplete.")
        click.confirm("Clear the freeze for this entire group?", default=False, abort=True)

    # Load the quarantine reason from the first snapshot flag.
    qdata: dict = {}
    for _sp, _sb in snap.flags:
        try:
            qdata = _json.loads(_sb.decode("utf-8"))
            break
        except Exception:  # noqa: BLE001
            pass

    # Bind to pinned key (same pattern as approval.approve): reject when
    # there is no pinned key or the key doesn't match.  Fail closed.
    from sandbox.connector import keyhome

    try:
        pinned = keyhome.get_pinned_key(layout, reviewer)
    except keyhome.KeyHomeError as exc:
        click.echo(f"Key home unavailable: {exc}", err=True)
        click.echo("Run `sandbox keys pin <reviewer>` first, or `sandbox init` to set up.")
        raise SystemExit(1)
    if pinned is None:
        click.echo(
            f"Reviewer {reviewer!r} has no pinned key in this workspace.\n"
            "Pin a key first with `sandbox keys pin <reviewer>`, "
            "or run `sandbox init` to set up the workspace.",
            err=True,
        )
        raise SystemExit(1)

    # Write a signed audit record
    record = {
        "event": "unfreeze",
        "freeze_roots": snap.affected,
        "reviewer_id": reviewer,
        "quarantine_reason": qdata.get("reason", ""),
        "quarantine_trip_kind": qdata.get("trip_kind", ""),
        "was_frozen": bool(snap.flags),
        "cleared_canary_taint": False,
        "state": "unfreeze_review",
        "fingerprint": snap.taint_id,
        "unfrozen_at": __import__("time").time(),
    }
    try:
        sign_record(layout, reviewer, record)
    except Exception as exc:
        click.echo(f"Cannot sign unfreeze record for reviewer {reviewer!r}: {exc}", err=True)
        raise SystemExit(1)

    # Verify the signed key matches the pinned key
    if record.get("signer_public_key") != pinned:
        click.echo(
            f"Key mismatch: the signing key for {reviewer!r} does not match the pinned key.\n"
            "Re-pin with `sandbox keys pin <reviewer>` if the key was rotated.",
            err=True,
        )
        raise SystemExit(1)

    # Read session id
    session_id = ""
    try:
        session = _json.loads(layout.session_file.read_text(encoding="utf-8"))
        session_id = session.get("session_id", "")
    except Exception:  # noqa: BLE001
        pass

    audit = FolderAudit(layout.audit_dir, session_id or "unfreeze")

    def _write_audit():
        audit.append(record)

    from sandbox.connector.signing import audit_taint_clear
    result = freeze_clear(layout, snap, audit_fn=_write_audit,
                          taint_audit=lambda: audit_taint_clear(layout, reviewer, pinned, record, audit))
    if result.outcome == FreezeClearResult.TAINT_CHANGED:
        raise click.ClickException("Canary taint changed during review. It was not cleared. Review again.")

    if result.outcome == FreezeClearResult.MEMBERSHIP_CHANGED:
        raise click.ClickException("Group membership changed during review. Run unfreeze again.")
    if result.outcome == FreezeClearResult.LOCK_TIMEOUT:
        raise click.ClickException("Could not acquire the freeze lock. Try again.")
    if result.outcome == FreezeClearResult.NEW_FREEZE:
        audit.append({**record, "event": "unfreeze_failed", "outcome": "new_freeze"})
        raise click.ClickException("A new freeze arrived during the clear. Run unfreeze again. "
                                   + ", ".join(result.failed_paths))
    if result.outcome == FreezeClearResult.FAILED:
        try:
            audit.append({**record, "event": "unfreeze_failed", "outcome": "could_not_clear",
                          "failed_paths": result.failed_paths})
        except OSError:
            pass  # the audit failure itself may be what we are reporting
        click.echo(f"WARNING: could not clear flags at: {', '.join(result.failed_paths)}", err=True)
        raise SystemExit(1)
    click.echo(f"Unfrozen. Signed by {reviewer}. Audit record written.")


@click.group("policy")
def policy_group() -> None:
    """View and tune the folder policy (versioned; loosening edits need a second reviewer)."""


def _load_layout_policy(path: str):
    from sandbox.connector.policy import load_policy

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found. Run `sandbox init` first.")
        raise SystemExit(1)
    return layout, load_policy(layout.policy_file)


@policy_group.command("show")
@click.argument("path", default=".")
def policy_show(path: str) -> None:
    """Print the current policy as JSON."""
    import json as _json

    _layout, policy = _load_layout_policy(path)
    click.echo(_json.dumps(policy.model_dump(), indent=2))


@policy_group.command("templates")
def policy_templates() -> None:
    """List the templates for `haltwire init --preset`."""
    from sandbox.connector import presets

    for name, text in presets.SUMMARY.items():
        click.echo(f"{name:<7} {text}{' (default)' if name == presets.DEFAULT else ''}")


@policy_group.command("allow-shell")
@click.argument("pattern")
@click.argument("path", default=".")
def policy_allow_shell(pattern: str, path: str) -> None:
    """Add a shell allow-pattern (regex) so matching commands run silently."""
    layout, policy = _load_layout_policy(path)
    if pattern not in policy.shell.allow_patterns:
        policy.shell.allow_patterns.append(pattern)
        if _save_edit(layout, policy, f"policy allow-shell {pattern}"):
            click.echo(f"Added shell allow-pattern: {pattern}")
    else:
        click.echo("Pattern already present.")


@policy_group.command("allow-host")
@click.argument("host")
@click.argument("path", default=".")
def policy_allow_host(host: str, path: str) -> None:
    """Add a network host to the allowlist (WebFetch to it runs silently)."""
    layout, policy = _load_layout_policy(path)
    if host not in policy.network.allow_hosts:
        policy.network.allow_hosts.append(host)
        if _save_edit(layout, policy, f"policy allow-host {host}"):
            click.echo(f"Added allowed host: {host}")
    else:
        click.echo("Host already allowed.")


@policy_group.command("set-trigger")
@click.argument("trigger", type=click.Choice(["shell", "write_outside", "network", "read_outside"]))
@click.argument("verdict", type=click.Choice(["allow", "observe", "escalate", "deny"]))
@click.argument("path", default=".")
def policy_set_trigger(trigger: str, verdict: str, path: str) -> None:
    """Set a trigger's verdict (e.g. `policy set-trigger read_outside escalate`)."""
    layout, policy = _load_layout_policy(path)
    setattr(policy.triggers, trigger, verdict)
    if _save_edit(layout, policy, f"policy set-trigger {trigger} {verdict}"):
        click.echo(f"Set trigger {trigger} = {verdict}")


@policy_group.command("forget")
@click.argument("path", default=".")
def policy_forget(path: str) -> None:
    """Clear all remembered (session-scoped) decisions for every agent session."""
    from sandbox.connector.memory import forget_folder

    layout = _user_layout(path)
    if layout is None:
        click.echo("No .sandbox/ found.")
        raise SystemExit(1)

    # Clear every agent session, not just the current one.
    forget_folder(layout)
    click.echo("Cleared remembered decisions for every agent session.")


# ---------------------------------------------------------------------------
# sandbox policy * — versions and change control (connector/policy_versions.py)
# ---------------------------------------------------------------------------

def _describe_version(v: dict) -> str:
    state = v.get("state")
    gov = f", governance {v['governance']}" if v.get("governance") else ""
    if state == "approved":
        return f"version {v.get('folder')}{gov} (approved)"
    if state == "unversioned":
        return (f"{v.get('folder')}{gov} (unversioned: no approved version yet; "
                "run `sandbox policy baseline` to start change control)")
    if state == "drift" and v.get("versioned") is False:
        return (f"CHANGED OUTSIDE HALTWIRE ({', '.join(v.get('drift') or [])}). Enforcing {v.get('folder')}: the "
                "policy you accepted, tightened by any stricter on-disk settings. Look at the change with "
                "`haltwire policy accept`, or undo it with `haltwire policy restore`.")
    if state == "drift":
        return (f"DRIFT in {', '.join(v.get('drift') or [])}: on disk {v.get('on_disk')} is not the approved "
                f"{v.get('approved')}. Enforcing {v.get('folder')}: the approved version, tightened by any "
                "stricter on-disk settings. See `sandbox policy diff approved current`, undo with "
                "`haltwire policy restore`.")
    return str(v)


def _pv_ref(layout, ref: str, governance: bool):
    """(label, content) for a version id/prefix, `approved`, `current`, or a JSON file."""
    import json as _json
    from pathlib import Path as _Path

    from sandbox.connector import policy_versions as pv

    kind = pv.GOVERNANCE if governance else pv.FOLDER
    if ref == "approved":
        content = pv.accepted_content(layout, kind)
        if content is None:
            raise click.ClickException(f"no approved {kind} version yet")
        return f"approved ({pv.short(pv.sha256_of(content))})", content
    if ref == "current":
        disk = pv.folder_content(layout)
        if kind == pv.FOLDER:
            return f"current ({pv.short(pv.sha256_of(disk))})", disk
        gov = pv.read_governance(layout, disk.get("semantic", {}).get("governance_policy", ""))
        return f"current ({pv.short(pv.sha256_of(gov))})", gov
    sha = pv.resolve(layout, ref)
    if sha:
        return pv.short(sha), pv.load_object(layout, sha)
    path = _Path(ref)
    if path.is_file():
        try:
            data = _json.loads(path.read_text(encoding="utf-8"))
            content = pv.normalize_governance(data) if governance else pv.normalize_folder(data)
        except (OSError, ValueError) as e:
            raise click.ClickException(f"cannot read {ref}: {e}") from e
        return ref, content
    raise click.ClickException(f"unknown version {ref!r} (use a version id, `approved`, `current`, or a file)")


@policy_group.command("propose")
@click.argument("file")
@click.argument("path", default=".")
@click.option("--reason", required=True, help="Why the policy should change (recorded and signed).")
@click.option("--proposer", default=None, help="Who proposes it (default: $SANDBOX_REVIEWER or your OS user).")
@click.option("--governance", "is_gov", is_flag=True, help="FILE is a governance policy (clauses), not a folder policy.")
def policy_propose(file: str, path: str, reason: str, proposer: str | None, is_gov: bool) -> None:
    """Propose FILE as the next policy version. A different reviewer must approve it."""
    import json as _json
    from pathlib import Path as _Path

    from sandbox.connector import policy_versions as pv
    from sandbox.connector.approval import default_reviewer

    layout = _semantic_layout(path)
    proposer = proposer or default_reviewer()
    kind = pv.GOVERNANCE if is_gov else pv.FOLDER
    try:
        data = _json.loads(_Path(file).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise click.ClickException(f"cannot read {file}: {e}") from e
    try:
        change = pv.propose(layout, kind, data, proposer, reason)
    except ValueError as e:
        raise click.ClickException(str(e)) from e
    old = pv.load_object(layout, change["base"]) if change.get("base") else None
    new = pv.load_object(layout, change["new_sha256"])
    click.echo(f"Proposed change {change['change_id']} ({kind} "
               f"{pv.short(change.get('base')) or 'none'} -> {pv.short(change['new_sha256'])}) by {proposer}")
    for line in pv.summarize(old, new) if old is not None else []:
        click.echo(f"  {line}")
    if change.get("governance_sha256"):
        click.echo(f"  binds governance content {pv.short(change['governance_sha256'])} (the file it points at now)")
    click.echo(change["diff"] or "(no textual diff)")
    click.echo(f"A reviewer other than {proposer} must run: "
               f"sandbox policy approve-change {change['change_id']} {layout.root} --reviewer <name>")


@policy_group.command("approve-change")
@click.argument("change_id")
@click.argument("path", default=".")
@click.option("--reviewer", default=None, help="Approver id (default: $SANDBOX_REVIEWER or your OS user). "
                                               "Must differ from the proposer.")
@click.option("--reason", default="", help="Note recorded with the approval.")
def policy_approve_change(change_id: str, path: str, reviewer: str | None, reason: str) -> None:
    """Apply a proposed change with your signed approval (not the proposer's)."""
    from sandbox.connector import policy_versions as pv
    from sandbox.connector.approval import default_reviewer

    layout = _semantic_layout(path)
    reviewer = reviewer or default_reviewer()
    with _policy_faults(layout, change_id):
        out = pv.approve_change(layout, change_id, reviewer, reason)
    status = out["status"]
    if status == "applied":
        ch = out["change"]
        click.echo(f"Approved {change_id} by {reviewer} (proposed by {ch['proposer']}): "
                   f"{ch['kind']} policy is now version {out['version']}. Signed approval recorded.")
        return
    messages = {
        "same_reviewer": f"Refused: {reviewer} proposed {change_id} (or holds the proposer's key). "
                         "A different reviewer must approve it.",
        "stale": f"Refused: the approved policy changed since {change_id} was proposed. Propose it again.",
        "changed": f"Refused: the content no longer matches what was proposed in {change_id}.",
        "busy": "Another policy change is being applied. Nothing was changed. Try again.",
        "not_open": f"No open change {change_id} (unknown, already decided, or its signature does not verify)."
                    + _did_you_mean(pv, layout, change_id),
    }
    click.echo(messages.get(status, status))
    raise SystemExit(1)


@contextmanager
def _policy_faults(layout, change_id: str):
    try:
        yield
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"The decision on {change_id} could not be recorded completely: {exc}\n"
                                   f'See where it stands with: haltwire policy changes "{layout.root}" --all') from exc


def _did_you_mean(pv, layout, change_id: str) -> str:
    real = pv.similar_change_id(layout, change_id)
    return f" Did you mean {real}?" if real else ""


@policy_group.command("reject-change")
@click.argument("change_id")
@click.argument("path", default=".")
@click.option("--reviewer", default=None, help="Who rejects it (default: $SANDBOX_REVIEWER or your OS user).")
@click.option("--reason", required=True, help="Why (recorded in the audit chain).")
def policy_reject_change(change_id: str, path: str, reviewer: str | None, reason: str) -> None:
    """Close a proposed change without applying it."""
    from sandbox.connector import policy_versions as pv
    from sandbox.connector.approval import default_reviewer

    layout = _semantic_layout(path)
    with _policy_faults(layout, change_id):
        rejected = pv.reject_change(layout, change_id, reviewer or default_reviewer(), reason)
    if not rejected:
        click.echo(f"No open change {change_id}.{_did_you_mean(pv, layout, change_id)}")
        raise SystemExit(1)
    click.echo(f"Rejected {change_id}.")


@policy_group.command("changes")
@click.argument("path", default=".")
@click.option("--all", "show_all", is_flag=True, help="Include approved and rejected changes.")
def policy_changes(path: str, show_all: bool) -> None:
    """List proposed policy changes (open ones by default)."""
    import datetime as _dt

    from sandbox.connector import policy_versions as pv

    layout = _semantic_layout(path)
    changes = pv.list_changes(layout, None if show_all else "open")
    unfinished = pv.unfinished_changes(layout)
    for name in unfinished:
        click.echo(f"[{name}] is not finished: a reviewer decides on it now, or its files are damaged. "
                   "See haltwire policy history.")
    if not changes:
        if unfinished:
            return
        click.echo("No open policy changes." if not show_all else "No policy changes.")
        return
    for c in changes:
        when = _dt.datetime.fromtimestamp(c.get("proposed_at", 0)).strftime("%Y-%m-%d %H:%M")
        loosens = f"  loosens: {', '.join(c['loosens'])}" if c.get("loosens") else ""
        click.echo(f"[{c['change_id']}] {c.get('status'):<8} {when}  {c['kind']} "
                   f"{pv.short(c.get('base')) or 'none'} -> {pv.short(c['new_sha256'])}  by {c['proposer']}: "
                   f"{c.get('reason', '')}{loosens}")


@policy_group.command("history")
@click.argument("path", default=".")
@click.option("--json", "as_json", is_flag=True, help="Emit the raw log as JSON.")
def policy_history(path: str, as_json: bool) -> None:
    """Every approved version, who approved it and why, with signature checks."""
    import datetime as _dt
    import json as _json

    from sandbox.connector import policy_versions as pv

    layout = _semantic_layout(path)
    log = pv.read_log(layout)
    if as_json:
        click.echo(_json.dumps(log, indent=2))
        return
    if not log:
        click.echo("No policy history (unversioned). Run `sandbox policy baseline` to start it.")
    for kind in pv.KINDS:
        entries = [e for e in log if e.get("kind") == kind]
        if not entries:
            continue
        click.echo(f"{kind} policy:")
        for e in entries:
            when = _dt.datetime.fromtimestamp(e.get("at", 0)).strftime("%Y-%m-%d %H:%M:%S")
            sig = "signature ok" if pv.verify_entry(e) else "SIGNATURE INVALID"
            who = f"by {e.get('by')}"
            if e.get("how") == "change":
                ch = pv.load_change(layout, e.get("change_id", ""))
                if ch is not None:
                    _ok, _lbl = pv.verify_change_history(ch)
                    if _ok and _lbl == "legacy":
                        two = "two reviewers verified (legacy)"
                    elif _ok:
                        two = "two reviewers verified"
                    else:
                        two = "CHANGE RECORD DOES NOT VERIFY"
                    who = f"proposed by {ch.get('proposer')}, approved by {e.get('by')} ({two})"
            click.echo(f"  {when}  {e.get('version')}  <- {pv.short(e.get('previous')) or 'none':<12}  "
                       f"{e.get('how'):<10} {who}  [{sig}]  {e.get('reason', '')}")
    click.echo(f"Now: {_describe_version(pv.version_info(layout))}")


@policy_group.command("diff")
@click.argument("a")
@click.argument("b")
@click.argument("path", default=".")
@click.option("--governance", "is_gov", is_flag=True, help="Compare governance policies.")
def policy_diff(a: str, b: str, path: str, is_gov: bool) -> None:
    """Show what changes from version A to version B.

    A and B: a version id (or a 4+ character prefix), `approved`, `current`
    (the file on disk), or a path to a policy JSON file.
    """
    from sandbox.connector import policy_versions as pv

    layout = _semantic_layout(path)
    a_name, a_content = _pv_ref(layout, a, is_gov)
    b_name, b_content = _pv_ref(layout, b, is_gov)
    text = pv.render_diff(a_content, b_content, a_name, b_name)
    click.echo(text or "No differences.")
    for line in pv.summarize(a_content, b_content) if text else []:
        click.echo(f"# {line}")


def _repair_accepted(layout, head: dict) -> None:
    """The accepted copy in the key home is damaged: a person confirms the version in the project."""
    from sandbox.connector import policy_versions as pv
    from sandbox.connector import presets, trust
    from sandbox.connector.approval import default_reviewer

    if not trust.interactive():
        raise ValueError("run this in a terminal, so that you can read the policy first")
    solo, approved = presets.build("solo").model_dump(), pv.load_object(layout, head[pv.FOLDER])
    click.echo("The copy of your policy outside the project is damaged. The approved version in the project, "
               "compared with solo (looser or without a stricter direction):")
    if approved is not None:
        approved = pv.normalize_folder(approved)
        trust.show_fields(solo, approved, pv.loosened_fields(solo, approved))
    if not click.confirm(f"Is {pv.short(head[pv.FOLDER])} the version that was approved, and should it be used?"):
        click.echo("Not changed. The shipped defaults stay in force.")
        return
    click.echo(f"Repaired: {pv.repair_copy(layout, default_reviewer(), head)} is in force now.")


@policy_group.command("accept")
@click.argument("path", default=".")
def policy_accept(path: str) -> None:
    """Look at a policy.json that was changed outside haltwire, and use it if you agree."""
    from sandbox.connector import policy_accepted, trust
    from sandbox.connector import policy_versions as pv
    from sandbox.connector.approval import default_reviewer

    layout = _semantic_layout(path)
    try:
        head = dict(pv.read_head(layout))
        damaged = bool((policy_accepted.read(layout) or {}).get("damaged"))
        if head.get(pv.FOLDER) and not damaged:
            pv.accept_file(layout, "", "")  # says what to do instead
        if head.get(pv.FOLDER):
            _repair_accepted(layout, head)
            return
        new = pv.folder_content(layout)
        gov = pv.read_governance(layout, new.get("semantic", {}).get("governance_policy", ""))
        shown = pv.sha256_of({"folder": new, "governance": gov})
        found = pv.foreign_changes(layout)
        if not found:
            click.echo("Nothing to accept: policy.json is not looser than the policy in force.")
            return
        if not trust.interactive():
            raise ValueError("run this in a terminal, so that you can read the change first")
        old = pv.accepted_content(layout, pv.FOLDER)
        click.echo("Changed outside haltwire, looser or without a stricter direction:")
        trust.show_fields(pv.normalize_folder(old) if old else {}, new, [f for f in found if f.split(".")[0] in new])
        for name in found:
            if name.split(".")[0] not in new:
                click.echo(f"  {ascii(name)[1:-1]}")
        for line in pv.summarize(pv.accepted_content(layout, pv.GOVERNANCE), gov):
            click.echo(f"  {ascii(line)[1:-1]}")
        if not click.confirm("Did you, or somebody you trust, make this change, and should it be used?"):
            click.echo("Not accepted. Undo it with `haltwire policy restore`.")
            return
        version = pv.accept_file(layout, default_reviewer(), "accepted a change made outside haltwire", shown)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Accepted: {version} is in force now.")


@policy_group.command("restore")
@click.argument("path", default=".")
def policy_restore(path: str) -> None:
    """Undo changes to policy.json that were made outside haltwire."""
    from sandbox.connector import policy_versions as pv
    from sandbox.connector.approval import default_reviewer

    try:
        changed = pv.restore(_semantic_layout(path), default_reviewer())
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Restored: {', '.join(changed)}" if changed else "Nothing to restore.")


@policy_group.command("baseline")
@click.argument("path", default=".")
@click.option("--reviewer", default=None, help="Who adopts it (default: $SANDBOX_REVIEWER or your OS user).")
@click.option("--reason", default="adopted the existing policy as the first approved version")
def policy_baseline(path: str, reviewer: str | None, reason: str) -> None:
    """Start change control in a folder that has no policy history yet."""
    from sandbox.connector import policy_versions as pv
    from sandbox.connector.approval import default_reviewer

    layout = _semantic_layout(path)
    who = reviewer or default_reviewer()
    try:
        entries = pv.baseline(layout, who, reason)
    except ValueError as e:
        raise click.ClickException(str(e)) from e
    for e in entries:
        click.echo(f"Recorded {e['kind']} policy version {e['version']} as approved (by {who}).")
