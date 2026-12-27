"""The policy a person accepted last, kept in the key home.

`.sandbox` is a folder of the project. The hooks refuse every tool of the agent there, but code of the
project that already runs (a test, a build step) can write to it: to `policy.json`, and to the history
that says which version is approved. This copy is outside the project. ``policy_versions`` enforces it,
tightened by whatever is stricter in the project. Like the signing keys, it does not stop a program that
looks for the key home of the same user on purpose.

Only a person's command writes it, with one exception: a project that has none yet starts with the
policy it has (:func:`write` with ``first=True``).
"""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

KINDS = ("folder", "governance")


def path(layout: Any) -> Path | None:
    """None: storage outside the project already, or no usable key home."""
    owner = layout.policy_owner
    folder = None if owner.external else owner.consent_home
    return folder / "policy.json" if folder else None


def read(layout: Any) -> dict[str, Any] | None:
    """None: nothing kept yet. ``{"damaged": True}``: something is there that can't be used."""
    file = path(layout)
    if file is None:
        return None
    for last in (False, False, False, False, True):
        try:
            data = json.loads(file.read_bytes())
            break
        except FileNotFoundError:
            return None
        except ValueError:
            return {"damaged": True}
        except OSError:  # Windows: it is being replaced at this moment
            if last:
                return {"damaged": True}
            time.sleep(0.02)
    if not (isinstance(data, dict) and data.get("format") == 1 and isinstance(data.get("head"), dict)
            and isinstance(data.get("folder"), dict) and set(data["head"]) <= set(KINDS)
            and isinstance(data.get("governance"), (dict, type(None)))):
        return {"damaged": True}
    return data


def write(layout: Any, head: dict[str, Any], folder: dict[str, Any], governance: dict[str, Any] | None,
          *, first: bool = False) -> None:
    """Keep this policy. With *first* only if there is none: another process may have been faster."""
    file = path(layout)
    if file is None:
        return
    data = {"format": 1, "project": str(layout.policy_owner.base), "at": time.time(),
            "head": {kind: head[kind] for kind in KINDS if head.get(kind)},
            "folder": folder, "governance": governance}
    put(file, json.dumps(data, ensure_ascii=False).encode("utf-8"), first=first)


def put(file: Path, raw: bytes, *, first: bool = False) -> None:
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = file.with_name(uuid.uuid4().hex + ".tmp")
    try:
        with tmp.open("xb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        if first:
            try:
                os.link(tmp, file)
                return
            except FileExistsError:
                return
            except OSError:  # a file system without hard links
                if file.exists():
                    return
        for last in (False,) * 19 + (True,):
            try:
                os.replace(tmp, file)
                return
            except PermissionError:  # Windows: somebody reads it at this moment
                if last:
                    raise
                time.sleep(0.02)
    finally:
        tmp.unlink(missing_ok=True)


def forget(layout: Any) -> None:
    """For a new setup: what was accepted here before does not apply to it."""
    file = path(layout)
    if file is not None:
        file.unlink(missing_ok=True)
