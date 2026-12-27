"""Policy versioning, change control and drift detection.

Two policies decide what an agent may do in a folder: the folder policy
(``.sandbox/policy.json``) and, optionally, the governance policy that
``semantic.governance_policy`` points at. This module gives both a history:

* **Content-addressed store.** Every version that was ever proposed or
  accepted is kept as ``.sandbox/policy_history/<sha256>.json``. The file holds
  the canonical JSON (sorted keys, no whitespace), so ``sha256(file) == name``.
  A version id is the first 12 hex characters of that hash.
* **Log.** ``policy_history/log.jsonl`` lists accepted versions in order, each
  with who accepted it, when, why, the previous version, and an Ed25519
  approval signed with that reviewer's key (``signing.sign_approval``).
  ``policy_history/head.json`` names the current approved version of each.
* **Change requests.** ``policy_history/changes/<id>.json``: a proposed version,
  signed by its proposer, that only a *different* reviewer (different id and
  different key) can approve. Approval writes the file and advances the head.
* **Drift.** When the policy on disk (or the governance file) is not the
  approved version, the gateway enforces the *meet*: the approved version,
  tightened by anything stricter in the file on disk. An out-of-band edit can
  add scrutiny but cannot remove it. Each new drift is written to the audit
  chain as a ``policy_drift`` event, and every decision records which version
  made it (``policy_version``).

* **Accepted copy.** What a person accepted last is also kept in the key home
  (``policy_accepted``), because code of the project can write to
  ``.sandbox``. It decides what is approved; the history in the project is the
  record of it. ``policy restore`` writes the project's files again from it.

A folder with no history yet ("unversioned"): the file on disk is enforced, but
a looser one than the accepted copy only after ``policy accept``. ``sandbox
init`` records the first version; older folders adopt one with ``sandbox policy
baseline``.

Limits, stated plainly: reviewer identity is a reviewer id plus a key stored
under ``.sandbox/state/keys`` (docs/TCB.md). "Proposer is not the approver"
means two different ids with two different keys, not proven different people.
Anyone who can write the key home of the user can also change the accepted
copy; the audit chain records each acceptance, which makes a rewrite
detectable, not impossible.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

from sandbox.connector import policy_accepted
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import VERDICTS, FolderPolicy, load_policy, save_policy

FOLDER = "folder"
GOVERNANCE = "governance"
KINDS = (FOLDER, GOVERNANCE)
SHORT = 12


# ---------------------------------------------------------------------------
# hashing and the content-addressed store
# ---------------------------------------------------------------------------

def canonical(content: dict[str, Any]) -> bytes:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_of(content: dict[str, Any] | None) -> str | None:
    if content is None:
        return None
    return hashlib.sha256(canonical(content)).hexdigest()


def short(sha: str | None) -> str | None:
    return sha[:SHORT] if sha else None


def history_dir(layout: FolderLayout) -> Path:
    return layout.policy_owner.base / "policy_history"


def _changes_dir(layout: FolderLayout) -> Path:
    return history_dir(layout) / "changes"


def _head_file(layout: FolderLayout) -> Path:
    return history_dir(layout) / "head.json"


def _log_file(layout: FolderLayout) -> Path:
    return history_dir(layout) / "log.jsonl"


def object_path(layout: FolderLayout, sha: str) -> Path:
    return history_dir(layout) / f"{sha}.json"


def _atomic_write(layout: FolderLayout, dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    layout.tmp_dir.mkdir(parents=True, exist_ok=True)
    tmp = layout.tmp_dir / f"{uuid.uuid4().hex}.tmp"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, dest)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


def store(layout: FolderLayout, content: dict[str, Any]) -> str:
    """Write *content* to the store (once); return its full sha256."""
    sha = sha256_of(content)
    path = object_path(layout, sha)
    if load_object(layout, sha) is None:
        _atomic_write(layout, path, canonical(content))
    return sha


def load_object(layout: FolderLayout, sha: str) -> dict[str, Any] | None:
    """None also if the text is not the one that the name stands for."""
    try:
        raw = object_path(layout, sha).read_bytes()
        return json.loads(raw.decode("utf-8")) if hashlib.sha256(raw).hexdigest() == sha else None
    except (OSError, ValueError):
        return None


def resolve(layout: FolderLayout, ref: str) -> str | None:
    """Full sha256 for a version id or prefix (at least 4 hex chars), if unique."""
    ref = ref.strip().lower()
    if len(ref) < 4 or any(c not in "0123456789abcdef" for c in ref):
        return None
    d = history_dir(layout)
    if not d.is_dir():
        return None
    hits = [p.stem for p in d.glob(f"{ref}*.json") if len(p.stem) == 64]
    return hits[0] if len(hits) == 1 else None


# ---------------------------------------------------------------------------
# reading the policies on disk
# ---------------------------------------------------------------------------

def folder_content(layout: FolderLayout) -> dict[str, Any]:
    """The folder policy as the gateway loads it (protections re-injected)."""
    return load_policy(layout.policy_file).model_dump()


def normalize_folder(data: dict[str, Any]) -> dict[str, Any]:
    p = FolderPolicy.model_validate(data)
    p._inject_protections()
    return p.model_dump()


def normalize_governance(data: dict[str, Any]) -> dict[str, Any]:
    from sandbox.governance.policy import GovernancePolicy

    return GovernancePolicy.model_validate(data).model_dump()


def governance_path(layout: FolderLayout, ref: str) -> Path | None:
    """Where a governance pointer leads. Relative paths are tried against the
    folder root first, then the process working directory (as the hook does)."""
    if not ref:
        return None
    p = Path(ref)
    if p.is_absolute():
        return p
    under_root = layout.policy_owner.root / p
    return under_root if under_root.exists() else p


def read_governance(layout: FolderLayout, ref: str) -> dict[str, Any] | None:
    path = governance_path(layout, ref)
    if path is None:
        return None
    try:
        return normalize_governance(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def _project_head(layout: FolderLayout) -> dict[str, Any]:
    try:
        head = json.loads(_head_file(layout).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return head if isinstance(head, dict) else {}


def read_head(layout: FolderLayout) -> dict[str, Any]:
    """The approved versions. The accepted copy decides, not the file in the project."""
    head, kept = _project_head(layout), policy_accepted.read(layout)
    if kept is None or kept.get("damaged"):
        return head
    return {**{k: v for k, v in head.items() if k not in KINDS}, **kept["head"]}


def accepted_content(layout: FolderLayout, kind: str) -> dict[str, Any] | None:
    """The accepted policy, versioned or not. None if there is none (or it can't be read)."""
    kept = policy_accepted.read(layout)
    if kept is not None and not kept.get("damaged"):
        return kept[kind]
    sha = _project_head(layout).get(kind)
    return load_object(layout, sha) if sha else None


def keep_first(layout: FolderLayout) -> None:
    """Start the accepted copy with the policy the project has: at the end of `init`, or at the first
    call in a project from before 0.2.0."""
    file = policy_accepted.path(layout)
    if file is None or file.exists():
        return
    head = _project_head(layout)
    try:
        if head.get(FOLDER):
            folder = load_object(layout, head[FOLDER])
            governance = load_object(layout, head[GOVERNANCE]) if head.get(GOVERNANCE) else None
            if folder is None or (head.get(GOVERNANCE) and governance is None):
                return  # damaged: _evaluate reports it, and a person decides
        else:
            FolderPolicy.model_validate_json(layout.policy_file.read_bytes())
            folder = folder_content(layout)
            governance = read_governance(layout, folder.get("semantic", {}).get("governance_policy", ""))
        policy_accepted.write(layout, head, folder, governance, first=True)
    except (OSError, ValueError):
        pass


def is_versioned(layout: FolderLayout) -> bool:
    return bool(read_head(layout).get(FOLDER))


def read_log(layout: FolderLayout) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        with open(_log_file(layout), encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


# ---------------------------------------------------------------------------
# the meet: approved policy, tightened by anything stricter on disk
# ---------------------------------------------------------------------------

_RANK = {v: i for i, v in enumerate(VERDICTS)}  # allow < observe < escalate < deny

_VERDICT_FIELDS = (
    ("triggers", "shell"), ("triggers", "write_outside"), ("triggers", "network"),
    ("triggers", "read_outside"), ("unknown_tool_action",), ("shell", "blocklist_action"),
)
# More entries = more scrutiny: keep everything from both.
_UNION_FIELDS = (
    ("deny_tools",), ("shell", "deny_patterns"), ("read", "deny_globs"), ("write", "deny_globs"),
    ("semantic", "taint_escalates"), ("semantic", "scan_tools"), ("dual_control",),
)
# More entries = less scrutiny: keep only what both contain.
_INTERSECT_FIELDS = (
    ("shell", "allow_patterns"), ("shell", "allow_runners"), ("read", "allow_prefixes"), ("write", "allow_prefixes"),
    ("network", "allow_hosts"), ("network", "allow_mcp_servers"), ("shell", "quiet"),
)
_AND_FIELDS = (("auto_allow",), ("network", "allow_search"),            # True only if both say so
               ("native_prompt",), ("shell", "session_tools"))
_OR_FIELDS = (("semantic", "enabled"), ("semantic", "student"),        # True if either says so
              ("output", "scrub_secrets"), ("scan", "preserve_originals"),
              ("audit", "log_allowed"), ("alerts", "enabled"), ("limits", "enabled"),
              ("governance", "money_floor"), ("intent", "enabled"))
_MIN_FIELDS = (("semantic", "threshold"), ("semantic", "screen_threshold"),
               ("limits", "shell"), ("limits", "write"), ("limits", "network"), ("limits", "total"))
_MAX_FIELDS = (("semantic", "taint_ttl_seconds"), ("semantic", "max_scan_chars"),
               ("audit", "retention_days"), ("audit", "retention_days_reviewed"),
               ("audit", "retention_days_incident"), ("limits", "window_seconds"),
               ("intent", "timeout_seconds"))
# Every other field (URLs, timeouts, the governance pointer, ...) has no
# "stricter" direction, so the approved value is kept.


def _get(d: dict[str, Any], path: tuple[str, ...]) -> Any:
    for k in path:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def _set(d: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    for k in path[:-1]:
        d = d.setdefault(k, {})
    d[path[-1]] = value


def _stricter(a: Any, b: Any) -> Any:
    if b not in _RANK:
        return a
    if a not in _RANK:
        return b
    return a if _RANK[a] >= _RANK[b] else b


def meet(approved: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    """The approved folder policy, tightened by anything stricter in *other*.

    Never looser than *approved*. Equal to *other* exactly when *other* only
    tightens *approved* (see :func:`only_tightens`).
    """
    out = json.loads(json.dumps(approved))

    def both(path: tuple[str, ...]) -> tuple[Any, Any, bool]:
        a, b = _get(approved, path), _get(other, path)
        return a, b, a is not None and b is not None

    for path in _VERDICT_FIELDS:
        a, b, ok = both(path)
        if ok:
            _set(out, path, _stricter(a, b))
    for path in _UNION_FIELDS:
        a, b, ok = both(path)
        if ok:
            _set(out, path, list(b) + [x for x in a if x not in b])
    for path in _INTERSECT_FIELDS:
        a, b, ok = both(path)
        if ok:
            _set(out, path, [x for x in b if x in a])
    for path in _AND_FIELDS:
        a, b, ok = both(path)
        if ok:
            _set(out, path, bool(a) and bool(b))
    for path in _OR_FIELDS:
        a, b, ok = both(path)
        if ok:
            _set(out, path, bool(a) or bool(b))
    for path in _MIN_FIELDS:
        a, b, ok = both(path)
        if ok:
            _set(out, path, min(a, b))
    for path in _MAX_FIELDS:
        a, b, ok = both(path)
        if ok:
            _set(out, path, max(a, b))
    # A reviewed file stays trusted (unscanned) only if both versions trust it
    # at the same content hash.
    a, b, ok = both(("semantic", "trusted_files"))
    if ok:
        keys = {(t.get("path"), t.get("sha256")) for t in a}
        _set(out, ("semantic", "trusted_files"), [t for t in b if (t.get("path"), t.get("sha256")) in keys])
    # ADR 0007 2.4: keys.enrol "explicit" is stricter than "first_use".
    a_e, b_e, ok_e = both(("keys", "enrol"))
    if ok_e:
        _set(out, ("keys", "enrol"), "explicit" if a_e == "explicit" or b_e == "explicit" else a_e)
    return normalize_folder(out)


def only_tightens(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """True if *new* is *old* with only stricter settings (or no change)."""
    return canonical(meet(old, new)) == canonical(normalize_folder(new))


def loosened_fields(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Dotted paths where *new* is looser than *old*, or changed with no stricter direction."""
    m, n = meet(old, new), normalize_folder(new)
    out: list[str] = []

    def walk(a: Any, b: Any, prefix: str) -> None:
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(set(a) | set(b)):
                walk(a.get(k), b.get(k), f"{prefix}.{k}" if prefix else k)
        elif a != b:
            out.append(prefix)

    walk(m, n, "")
    return out


def union_governance(sources: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Every clause from every source (clauses only add scrutiny). A clause id
    used with different content in two sources is kept twice, renamed."""
    sources = [s for s in sources if s]
    if not sources:
        return None
    clauses: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    ids: set[str] = set()
    for src in sources:
        for c in src.get("clauses", []):
            key = canonical(c)
            if key in seen:
                continue
            seen.add(key)
            c = dict(c)
            if c.get("id") in ids:
                c["id"] = f"{c.get('id')}~{hashlib.sha256(key).hexdigest()[:6]}"
            ids.add(c["id"])
            clauses.append(c)
    return normalize_governance({"name": sources[0].get("name", "governance policy"), "clauses": clauses})


# ---------------------------------------------------------------------------
# what the gateway enforces, and which version that is
# ---------------------------------------------------------------------------

def _evaluate(layout: FolderLayout) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None, bool]:
    """(effective folder content, version info, governance union to materialize or None, drifted)."""
    disk = folder_content(layout)
    disk_ref = disk.get("semantic", {}).get("governance_policy", "")
    disk_gov = read_governance(layout, disk_ref)
    disk_ids = {FOLDER: short(sha256_of(disk)), GOVERNANCE: short(sha256_of(disk_gov))}

    kept = policy_accepted.read(layout)
    head = read_head(layout)
    versioned = bool(head.get(FOLDER))
    if kept is None and not versioned:
        return disk, {**disk_ids, "state": "unversioned"}, None, False

    # With a damaged copy nobody knows what was accepted, and the history in the project can't say it.
    damaged = bool(kept and kept.get("damaged"))
    approved = None if damaged else accepted_content(layout, FOLDER)
    if not versioned:
        accepted_gov = accepted_content(layout, GOVERNANCE)
        head = {FOLDER: sha256_of(approved) if approved is not None else "", GOVERNANCE: sha256_of(accepted_gov)}
    if approved is None:
        # The approved version is missing from the store: fall back to the
        # shipped defaults as the baseline, and report drift.
        from sandbox.connector.policy import default_policy

        approved = default_policy().model_dump()
    # The approved governance version counts only while the approved folder
    # policy still points at a governance file (an approved change can remove it).
    approved_gov_sha = head.get(GOVERNANCE) if approved.get("semantic", {}).get("governance_policy") else None
    approved_gov = accepted_content(layout, GOVERNANCE) if approved_gov_sha else None
    approved_ids = {FOLDER: short(head[FOLDER]), GOVERNANCE: short(approved_gov_sha)}

    folder_drift = damaged or sha256_of(disk) != head[FOLDER]
    # Upgrade without drift: when a new connector release adds non-removable
    # protections (e.g. .codex/**) or new fields with safe defaults, the disk
    # policy (which re-injects protections on load) differs from the stored
    # approved hash.  Normalising the approved version applies the same
    # re-injection, so if disk == normalize(approved) the difference is benign
    # and the folder keeps its "approved" state.  A real hand edit (loosening
    # or any other change) will still differ after normalisation.
    if folder_drift:
        approved_normalised = normalize_folder(approved)
        if sha256_of(disk) == sha256_of(approved_normalised):
            folder_drift = False
    gov_drift = sha256_of(disk_gov) != approved_gov_sha
    project = _project_head(layout)
    history_drift = bool(kept) and not damaged and (
        {k: project[k] for k in KINDS if project.get(k)} != kept["head"])
    if not folder_drift and not gov_drift and not history_drift:
        if not versioned:
            return disk, {**disk_ids, "state": "unversioned"}, None, False
        # approved_ids, not disk_ids: after an upgrade the two hashes differ, and
        # records must name the version a reviewer actually approved.
        return disk, {**approved_ids, "state": "approved"}, None, False

    effective = meet(approved, disk) if folder_drift else disk
    eff_ref = effective.get("semantic", {}).get("governance_policy", "")
    eff_gov_at_ref = read_governance(layout, eff_ref)
    gov_union = union_governance([approved_gov, eff_gov_at_ref, disk_gov])
    materialize = None
    if gov_union is not None and canonical(gov_union) != canonical(eff_gov_at_ref or {}):
        # Point the enforced policy at the union, stored in the history.
        materialize = gov_union
        effective = json.loads(json.dumps(effective))
        effective["semantic"]["governance_policy"] = str(object_path(layout, sha256_of(gov_union)))
    info = {
        FOLDER: short(sha256_of(effective)),
        GOVERNANCE: short(sha256_of(gov_union)),
        "state": "drift",
        "approved": approved_ids,
        "on_disk": disk_ids,
        "drift": [k for k, d in ((FOLDER, folder_drift), (GOVERNANCE, gov_drift), ("history", history_drift)) if d],
    }
    if not versioned:
        info["versioned"] = False  # nothing here was agreed by two people
    return effective, info, materialize, True


def under_change_control(info: dict[str, Any]) -> bool:
    """From a version info: False only for a folder that is known to have no approved version."""
    return info.get("state") != "unversioned" and info.get("versioned", True)


def policy_in_force(layout: FolderLayout) -> FolderPolicy:
    """What counts now, to show it. Records and stores nothing, unlike :func:`enforced_policy`."""
    return FolderPolicy.model_validate(_evaluate(layout.policy_owner)[0])


def version_info(layout: FolderLayout) -> dict[str, Any]:
    """Which policy versions are in force now (no side effects)."""
    try:
        return _evaluate(layout.policy_owner)[1]
    except Exception as exc:  # noqa: BLE001 — never break a caller over bookkeeping
        return {"state": "unknown", "error": type(exc).__name__}


def current_version(layout: FolderLayout) -> dict[str, Any]:
    """The version stamped on a record being written now (audit, escalation).

    Recomputed from disk each time (a few small file reads) rather than cached,
    so a long-running process (the MCP server) never stamps a stale version.
    """
    return version_info(layout)


def _deny_all_folder() -> dict[str, Any]:
    """A deny-all folder policy dict for fail-closed enforcement."""
    return {
        "shell": {"blocklist_action": "deny"},
        "triggers": {"shell": "deny", "write_outside": "deny",
                     "network": "deny", "read_outside": "deny"},
        "unknown_tool_action": "deny",
    }


def _bundle_was_expected(layout: FolderLayout) -> bool:
    """True if a bundle was previously applied (history or bundle.json present)."""
    sync_dir = layout.base / "state" / "sync"
    try:
        if (sync_dir / "bundle.json").exists():
            return True
    except OSError:
        pass
    hist = layout.base / "policy_history"
    try:
        if hist.is_dir():
            for f in hist.iterdir():
                if f.name.startswith("bundle_") and f.name.endswith(".json"):
                    return True
    except OSError:
        pass
    return False


def _verified_bundle_payload(layout: FolderLayout) -> dict[str, Any] | None:
    """Return the verified approved payload from the signed bundle envelope.

    The stored envelope (from ``policy_history/`` or ``bundle.json``) is
    re-verified against the locally pinned registry's bundle_signer every
    time.  No hash-file fallback: verification requires the pinned
    registry (``registry.json`` + ``pinned_root.json``).

    Returns the verified payload dict, or None if no bundle, the bundle
    is corrupt, or verification fails.
    """
    import hashlib as _hl

    sync_dir = layout.base / "state" / "sync"
    hist_dir = layout.base / "policy_history"

    # Find the latest bundle envelope from policy_history (immutable copy).
    # Fall back to bundle.json in sync dir if history is empty.
    envelope = _read_latest_history_bundle(hist_dir)
    if envelope is None:
        try:
            bf = sync_dir / "bundle.json"
            if not bf.exists():
                return None
            envelope = json.loads(bf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        return None

    # Re-verify the envelope against the pinned registry (the only path).
    registry_file = sync_dir / "registry.json"
    pinned_file = sync_dir / "pinned_root.json"
    try:
        if pinned_file.exists() and registry_file.exists():
            root_fp = json.loads(
                pinned_file.read_text(encoding="utf-8")
            ).get("fingerprint")
            if root_fp:
                reg_data = json.loads(
                    registry_file.read_text(encoding="utf-8")
                )
                from sandbox.protocol.registry import verify_chain
                chain = reg_data if isinstance(reg_data, list) else [reg_data]
                registry = verify_chain(chain, root_fp)
                from sandbox.protocol.domains import BUNDLE as _BUNDLE
                latest_bs = chain[-1].get("payload", {}).get(
                    "bundle_signer", {}
                )
                bs_pub_hex = latest_bs.get("public_key", "")
                if bs_pub_hex:
                    bs_pub = bytes.fromhex(bs_pub_hex)
                    bs_kid = _hl.sha256(bs_pub).hexdigest()
                    if registry.may_sign(bs_kid, _BUNDLE, "prod"):
                        from sandbox.connector.sync.bundles import (
                            _verify_envelope_structure,
                            _verify_signature,
                        )
                        _verify_envelope_structure(envelope)
                        _verify_signature(envelope, bs_pub)
                        return payload
    except Exception:  # noqa: BLE001 -- verification failed; return None
        pass

    return None


def _read_latest_history_bundle(hist_dir: Path) -> dict[str, Any] | None:
    """Read the latest bundle envelope from policy_history/.

    Returns the parsed envelope dict, or None.  These files are the
    immutable copies written by verify_and_apply; they survive a hand
    edit to bundle.json in the sync dir.
    """
    try:
        if not hist_dir.is_dir():
            return None
        bundles = sorted(
            (f for f in hist_dir.iterdir()
             if f.name.startswith("bundle_") and f.name.endswith(".json")),
            key=lambda f: f.name,
            reverse=True,
        )
        for b in bundles:
            try:
                data = json.loads(b.read_text(encoding="utf-8"))
                # Must be a signed envelope (has kind, sig_v, payload, signatures)
                if isinstance(data, dict) and "payload" in data and "signatures" in data:
                    return data
            except (OSError, ValueError):
                continue
    except OSError:
        pass
    return None


def enforced_policy(layout: FolderLayout) -> tuple[FolderPolicy, dict[str, Any]]:
    """The policy the gateway must enforce now, and its version info.

    Approved, or unversioned: the file on disk. Drifted: the meet of the
    approved version and the file (see module docstring), with the governance
    pointer moved to the union of approved and on-disk clauses. The first time
    a given drift is seen it is written to the audit chain.
    """
    checkout = layout
    layout = layout.policy_owner
    keep_first(layout)
    effective, info, materialize, drifted = _evaluate(layout)
    if drifted:
        store(layout, effective)
        if materialize is not None:
            store(layout, materialize)

    # F1 (N5): in a managed workspace, ALWAYS enforce
    # meet(verified_approved_bundle, local_disk_policy).  The on-disk side
    # reads each section from the operator's local files -- never from
    # bundle.json (which is re-verified or ignored).  If there is no verified
    # bundle the approved side is deny-all (N3).
    try:
        from sandbox.connector.sync.state import is_managed as _is_managed

        approved = _verified_bundle_payload(layout)
        if approved is not None:
            # Verified baseline: build on-disk overlay from local files.
            disk = folder_content(layout)
            on_disk: dict[str, Any] = {"folder_policy": effective}
            gov_ref = disk.get("semantic", {}).get("governance_policy", "")
            disk_gov = read_governance(layout, gov_ref)
            on_disk["governance_policy"] = disk_gov if disk_gov is not None else {"clauses": []}
            disk_env = disk.get("environment")
            if disk_env is not None:
                on_disk["environment"] = disk_env
            # mcp_policy / approval: no separate local file; use approved
            # so the meet is identity (operator cannot loosen via bundle.json).
            on_disk["mcp_policy"] = approved.get("mcp_policy", {"servers": []})
            on_disk["approval"] = approved.get("approval", {})

            from sandbox.connector.sync.bundles import meet_bundle

            enforced_all = meet_bundle(approved, on_disk)
            effective = enforced_all.get("folder_policy", effective)
            info["bundle_enforced"] = enforced_all
        elif _is_managed(layout):
            # Managed workspace without a verified bundle: approved side
            # is deny-all (N3).  Set bundle_corrupt when a bundle was
            # expected (history files or bundle.json present).
            if _bundle_was_expected(layout):
                info["bundle_corrupt"] = True
                audit(layout, {
                    "event": "bundle_corrupt", "ts": time.time(),
                    "reason_code": "BUNDLE_CORRUPT",
                    "reason": "approved bundle missing, unreadable, corrupt "
                              "or failed verification; enforcing deny-all",
                })
            deny_all = _deny_all_folder()
            deny_all_approved: dict[str, Any] = {
                "folder_policy": deny_all,
                "governance_policy": {"clauses": []},
                "mcp_policy": {"servers": []},
                "approval": {"local_fallback": False,
                             "allow_requester": False},
                "environment": "prod",
            }
            # On-disk overlay from local files for the meet.
            disk = folder_content(layout)
            on_disk_m: dict[str, Any] = {"folder_policy": effective}
            gov_ref = disk.get("semantic", {}).get("governance_policy", "")
            disk_gov = read_governance(layout, gov_ref)
            on_disk_m["governance_policy"] = disk_gov if disk_gov is not None else {"clauses": []}
            disk_env = disk.get("environment")
            if disk_env is not None:
                on_disk_m["environment"] = disk_env
            on_disk_m["mcp_policy"] = deny_all_approved["mcp_policy"]
            on_disk_m["approval"] = deny_all_approved["approval"]

            from sandbox.connector.sync.bundles import meet_bundle

            enforced_all = meet_bundle(deny_all_approved, on_disk_m)
            effective = enforced_all.get("folder_policy", deny_all)
            info["bundle_enforced"] = enforced_all
    except ImportError:
        pass  # sync module not available; standalone workspace

    policy = FolderPolicy.model_validate(effective)
    policy._inject_protections()
    if (checkout is not layout or checkout.pin) and policy.semantic.governance_policy:
        policy.semantic.governance_policy = str(layout.root / policy.semantic.governance_policy)
    if drifted:
        _report_drift(checkout, info, policy)
    return policy, info


def _report_drift(layout: FolderLayout, info: dict[str, Any], policy: FolderPolicy) -> None:
    """Record a newly seen drift once: audit chain, activity log and an alert.

    The marker is written first, and the alert gets the enforced policy's
    alert settings passed in, so raising it can never re-enter this check.
    """
    marker = layout.state_dir / "policy_drift_seen.json"
    key = json.dumps(info.get("on_disk"), sort_keys=True)
    try:
        if json.loads(marker.read_text(encoding="utf-8")).get("key") == key:
            return
    except (OSError, ValueError):
        pass
    try:
        _atomic_write(layout, marker, json.dumps({"key": key, "at": time.time()}).encode("utf-8"))
    except OSError:
        pass
    record = {
        "event": "policy_drift",
        "ts": time.time(),
        "reason_code": "POLICY_DRIFT",
        "reason": (f"policy.json on disk ({info.get('on_disk')}) differs from the approved version "
                   f"({info.get('approved')}); loosening ignored"),
        "policy_version": info,
        "handling": "enforcing the approved version, tightened by stricter settings on disk",
    }
    audit(layout, record)
    _activity(layout, f"POLICY DRIFT  on disk {info.get('on_disk')} != approved {info.get('approved')}; "
                      "enforcing the stricter of the two. Review with `sandbox policy diff approved current`"
                      ", undo with `sandbox policy restore`.")
    try:
        from sandbox.connector import alerts

        alerts.emit(layout, _session_id(layout), record, alert_policy=policy.alerts)
    except Exception:  # noqa: BLE001 — alerting never breaks enforcement
        pass


def _session_id(layout: FolderLayout) -> str:
    try:
        return json.loads(layout.session_file.read_text(encoding="utf-8")).get("session_id", "")
    except (OSError, ValueError):
        return ""


# ---------------------------------------------------------------------------
# audit helpers
# ---------------------------------------------------------------------------

def audit(layout: FolderLayout, record: dict[str, Any]) -> None:
    """Best-effort append to the folder's audit chain."""
    try:
        from sandbox.connector.audit import FolderAudit

        try:
            session_id = json.loads(layout.session_file.read_text(encoding="utf-8")).get("session_id", "")
        except (OSError, ValueError):
            session_id = ""
        FolderAudit(layout.audit_dir, session_id).append(record)
    except Exception:  # noqa: BLE001
        pass


def _activity(layout: FolderLayout, line: str) -> None:
    try:
        layout.logs_dir.mkdir(parents=True, exist_ok=True)
        with open(layout.logs_dir / "activity.log", "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {line}\n")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# signatures
# ---------------------------------------------------------------------------

_PROPOSAL_FIELDS = ("change_id", "kind", "base", "new_sha256", "governance_sha256",
                    "proposer", "reason", "proposed_at")


def _approval_subject(change_id: str, kind: str, base: str | None, new: str, gov: str | None = None) -> dict[str, Any]:
    """What an acceptance signature binds: the change id, the exact content hash(es) and the base."""
    fingerprint = new if not gov else f"{new}+{gov}"
    return {"request_id": change_id, "command": f"policy {kind} {short(base) or 'none'} -> {short(new)}",
            "fingerprint": fingerprint}


def _sign_proposal(layout: FolderLayout, change: dict[str, Any]) -> None:
    from sandbox.connector.signing import _canonical, _load_or_create_key, _tag_bytes
    from sandbox.crypto.signing import sign_message
    from sandbox.protocol.domains import POLICY_CHANGE

    key = _load_or_create_key(layout, change["proposer"])
    change["proposer_public_key"] = bytes(key.verify_key).hex()
    change["sig_v"] = 1
    data = _tag_bytes(POLICY_CHANGE) + b"\x00" + _canonical(change, _PROPOSAL_FIELDS)
    change["proposal_signature"] = sign_message(data, key)


def verify_proposal(change: dict[str, Any], layout: FolderLayout | None = None) -> bool:
    """Verify a proposal's crypto signature, and (ADR 0007 2.5) check that the
    proposer's key is pinned when *layout* is given or derivable from the change."""
    from nacl.signing import VerifyKey

    from sandbox.connector.signing import _canonical, _tag_bytes
    from sandbox.crypto.signing import verify_signature

    try:
        vk = VerifyKey(bytes.fromhex(change.get("proposer_public_key", "")))
    except (ValueError, TypeError):
        return False
    # SEC-30: live paths (acceptance, verify_change) require domain-tagged
    # proposals (sig_v: 1).  History paths use verify_entry, not this function.
    if change.get("sig_v") != 1:
        return False
    from sandbox.protocol.domains import POLICY_CHANGE

    data = _tag_bytes(POLICY_CHANGE) + b"\x00" + _canonical(change, _PROPOSAL_FIELDS)
    if not verify_signature(data, change.get("proposal_signature", ""), vk):
        return False
    # SEC-25: the proposer's key must be pinned
    from sandbox.connector import keyhome
    from sandbox.connector.signing import _is_pinned

    proposer = change.get("proposer")
    pub = change.get("proposer_public_key")
    if not proposer or not pub:
        return False
    fake_approval = {"reviewer_id": proposer, "signer_public_key": pub}
    if not _is_pinned(fake_approval, layout):
        return False
    return True


def verify_proposal_history(change: dict[str, Any], layout: FolderLayout | None = None) -> tuple[bool, str]:
    """Verify a proposal for display / history paths.  Returns ``(ok, label)``.

    ``label`` is ``"tagged"`` for ``sig_v: 1`` proposals that verify on the
    domain-tagged path, ``"legacy"`` for untagged proposals that verify on
    the legacy (untagged) path, or ``"invalid"`` when neither succeeds.
    Unlike :func:`verify_proposal` this never rejects a proposal just because
    it lacks ``sig_v: 1``; that rejection is for live (acceptance) paths only.
    """
    from nacl.signing import VerifyKey

    from sandbox.connector.signing import _canonical, _tag_bytes
    from sandbox.crypto.signing import verify_signature

    try:
        vk = VerifyKey(bytes.fromhex(change.get("proposer_public_key", "")))
    except (ValueError, TypeError):
        return False, "invalid"
    sig_v = change.get("sig_v")
    if sig_v == 1:
        from sandbox.protocol.domains import POLICY_CHANGE

        data = _tag_bytes(POLICY_CHANGE) + b"\x00" + _canonical(change, _PROPOSAL_FIELDS)
        if verify_signature(data, change.get("proposal_signature", ""), vk):
            return True, "tagged"
        return False, "invalid"
    # Legacy: no tag prefix.
    data = _canonical(change, _PROPOSAL_FIELDS)
    if verify_signature(data, change.get("proposal_signature", ""), vk):
        return True, "legacy"
    return False, "invalid"


def verify_change_history(change: dict[str, Any]) -> tuple[bool, str]:
    """Verify an approved change for display / history paths.  Returns ``(ok, label)``.

    ``label`` is ``"tagged"`` when both proposal and approval carry ``sig_v: 1``
    and verify on their tagged paths, ``"legacy"`` when both verify on the
    legacy (untagged) path, or ``"invalid"`` when either fails.

    Unlike :func:`verify_change` this accepts legacy (untagged) changes, so
    that ``policy log`` and other display paths keep showing old changes as
    verified.  :func:`verify_change` is the live (acceptance) check.
    """
    from sandbox.connector.signing import verify_approval
    from sandbox.protocol.domains import POLICY_CHANGE

    proposal_ok, proposal_label = verify_proposal_history(change)
    if not proposal_ok:
        return False, "invalid"
    approval = change.get("approval") or {}
    subject = _approval_subject(change["change_id"], change["kind"], change.get("base"),
                                change["new_sha256"], change.get("governance_sha256"))
    if not (verify_approval(approval, expected_tag=POLICY_CHANGE)
            and all(approval.get(k) == v for k, v in subject.items())
            and approval.get("reviewer_id") != change.get("proposer")
            and approval.get("signer_public_key") != change.get("proposer_public_key")):
        return False, "invalid"
    # Derive label from proposal (approval label follows the same pattern).
    approval_label = "tagged" if approval.get("sig_v") == 1 else "legacy"
    if proposal_label == "tagged" and approval_label == "tagged":
        return True, "tagged"
    if proposal_label == "legacy" and approval_label == "legacy":
        return True, "legacy"
    # Mixed: one tagged, one legacy.  Accept but mark legacy (the weaker label).
    return True, "legacy"


def verify_entry(entry: dict[str, Any]) -> bool:
    """A log entry's approval verifies and binds exactly this version.

    ADR 0007 3.1: policy-change acceptances use the ``POLICY_CHANGE`` domain
    tag, so a regular command approval cannot replay as a policy acceptance.
    """
    from sandbox.connector.signing import verify_approval
    from sandbox.protocol.domains import POLICY_CHANGE

    approval = entry.get("approval") or {}
    subject = _approval_subject(entry.get("change_id", ""), entry.get("kind", ""), entry.get("previous"),
                                entry.get("sha256", ""), entry.get("governance_sha256"))
    return (verify_approval(approval, expected_tag=POLICY_CHANGE)
            and approval.get("reviewer_id") == entry.get("by")
            and all(approval.get(k) == v for k, v in subject.items()))


def verify_change(change: dict[str, Any]) -> bool:
    """An approved change: valid proposal, valid approval of exactly it, two different reviewers."""
    from sandbox.connector.signing import verify_approval
    from sandbox.protocol.domains import POLICY_CHANGE

    approval = change.get("approval") or {}
    # SEC-30: live paths require domain-tagged signatures on both proposal and approval.
    if approval.get("sig_v") != 1:
        return False
    subject = _approval_subject(change["change_id"], change["kind"], change.get("base"),
                                change["new_sha256"], change.get("governance_sha256"))
    return (verify_proposal(change) and verify_approval(approval, expected_tag=POLICY_CHANGE)
            and all(approval.get(k) == v for k, v in subject.items())
            and approval.get("reviewer_id") != change.get("proposer")
            and approval.get("signer_public_key") != change.get("proposer_public_key"))


# ---------------------------------------------------------------------------
# accepting versions
# ---------------------------------------------------------------------------

def _accept(layout: FolderLayout, kind: str, content: dict[str, Any], *, by: str, reason: str, how: str,
            change_id: str = "", approval: dict[str, Any] | None = None,
            governance_sha: str | None = None, batch: list | None = None) -> dict[str, Any]:
    """Store *content* as the approved version of *kind* and log it."""
    from sandbox.connector.signing import sign_approval
    from sandbox.protocol.domains import POLICY_CHANGE

    head = read_head(layout)
    previous = head.get(kind)
    sha = store(layout, content)
    change_id = change_id or f"{how}-{uuid.uuid4().hex[:8]}"
    now = time.time()
    if approval is None:
        approval = sign_approval(layout, by, _approval_subject(change_id, kind, previous, sha, governance_sha), now,
                                 tag=POLICY_CHANGE)
    entry = {"kind": kind, "sha256": sha, "version": short(sha), "previous": previous, "by": by,
             "at": now, "reason": reason, "how": how, "change_id": change_id, "approval": approval}
    if governance_sha:
        entry["governance_sha256"] = governance_sha
    if batch is not None:
        batch.append(entry)
    else:
        _commit_versions(layout, [entry])
    return entry


def _content_of(layout: FolderLayout, kind: str, sha: str | None) -> dict[str, Any] | None:
    """A version by its hash, also if only the accepted copy still has it."""
    if not sha:
        return None
    found = load_object(layout, sha)
    if found is None and read_head(layout).get(kind) == sha:
        found = accepted_content(layout, kind)
    return found


def _commit_versions(layout: FolderLayout, entries: list[dict]) -> None:
    # Publish a policy and its attached governance version in one head update.
    head = read_head(layout)
    for entry in entries:
        head[entry["kind"]] = entry["sha256"]
    head["updated_at"] = entries[-1]["at"]
    log = _log_file(layout)
    offset = log.stat().st_size if log.exists() else 0
    kept = policy_accepted.path(layout)
    before = kept.read_bytes() if kept is not None and kept.exists() else None
    try:
        with log.open("a", encoding="utf-8") as f:
            for entry in entries:
                f.write(json.dumps(entry) + "\n")
        # The copy first: if the project's file can't follow, `policy restore` completes it.
        folder, governance = (_content_of(layout, kind, head.get(kind)) for kind in KINDS)
        if folder is not None:
            policy_accepted.write(layout, head, folder, governance)
        _atomic_write(layout, _head_file(layout), json.dumps(head, indent=2).encode("utf-8"))
    except OSError:
        if _project_head(layout) != head and kept is not None:
            if before is not None:
                policy_accepted.put(kept, before)
            else:
                kept.unlink(missing_ok=True)
        if log.exists() and _project_head(layout) != head:
            with log.open("r+b") as f:
                f.truncate(offset)
        raise
    for entry in entries:
        kind, sha, previous = entry["kind"], entry["sha256"], entry["previous"]
        by, how, reason = entry["by"], entry["how"], entry["reason"]
        audit(layout, {"event": "policy_version_accepted", "kind": kind, "version": short(sha), "sha256": sha,
                       "previous": short(previous), "by": by, "how": how, "change_id": entry["change_id"],
                       "reason": reason})
        _activity(layout, f"POLICY {kind} {short(previous) or 'none'} -> {short(sha)}  by {by} ({how})  {reason}")


def baseline(layout: FolderLayout, reviewer: str, reason: str) -> list[dict[str, Any]]:
    """Adopt the policies on disk as the first approved versions (unversioned folders only)."""
    if is_versioned(layout):
        raise ValueError("this folder already has an approved policy version; use `sandbox policy propose`")
    disk = folder_content(layout)
    _refuse_foreign(layout)
    if not disk.get("governance", {}).get("money_floor", True):
        # ADR 0008: turning the money floor off needs a change approved by a
        # second reviewer; a one-person baseline must not adopt it.
        raise ValueError("policy.json has governance.money_floor: false; baseline with true, "
                         "then `sandbox policy propose` the change for a second reviewer")
    if disk.get("shell", {}).get("allow_runners"):
        # ADR 0009: opting in to workspace code runners needs a change approved by a second
        # reviewer, like money_floor: false; a one-person baseline must not adopt it.
        raise ValueError("policy.json has shell.allow_runners entries; baseline without them, "
                         "then `sandbox policy propose` the change for a second reviewer")
    history_dir(layout).mkdir(parents=True, exist_ok=True)
    entries = [_accept(layout, FOLDER, disk, by=reviewer, reason=reason, how="baseline")]
    gov = read_governance(layout, disk.get("semantic", {}).get("governance_policy", ""))
    if gov is not None:
        entries.append(_accept(layout, GOVERNANCE, gov, by=reviewer, reason=reason, how="baseline"))
    return entries


def foreign_changes(layout: FolderLayout) -> list[str]:
    """What is looser on disk than what a person accepted."""
    old = accepted_content(layout, FOLDER)
    if old is None:
        damaged = (policy_accepted.read(layout) or {}).get("damaged")
        return ["the accepted copy is damaged"] if damaged else []
    new = folder_content(layout)
    found = loosened_fields(normalize_folder(old), new)
    before = accepted_content(layout, GOVERNANCE)
    after = read_governance(layout, new.get("semantic", {}).get("governance_policy", ""))
    kept = {canonical(clause) for clause in (after or {}).get("clauses", [])}
    if before and any(canonical(clause) not in kept for clause in before.get("clauses", [])):
        found.append("governance clauses")
    return found


def _refuse_foreign(layout: FolderLayout) -> None:
    if found := foreign_changes(layout):
        way = ("If you want it, use `haltwire policy propose`" if is_versioned(layout)
               else "Look at it with `haltwire policy accept`")
        raise ValueError(f"policy.json was changed outside haltwire ({ascii(', '.join(found))[1:-1]}). {way}, or undo "
                         "it with `haltwire policy restore`")


def accept_file(layout: FolderLayout, by: str, reason: str, expected: str | None = None) -> str:
    """A person read the changed policy.json of a folder without versions and agrees to it.

    *expected* is the hash of what was shown to them."""
    if is_versioned(layout):
        raise ValueError("this folder has an approved version; use `haltwire policy propose`, so that a second "
                         "reviewer agrees, or undo the change with `haltwire policy restore`")
    try:
        FolderPolicy.model_validate_json(layout.policy_file.read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError("policy.json can't be read; `haltwire policy restore` brings the accepted one back") from exc
    content = folder_content(layout)
    governance = read_governance(layout, content.get("semantic", {}).get("governance_policy", ""))
    if expected is not None and expected != sha256_of({"folder": content, "governance": governance}):
        raise ValueError("policy.json changed while you were looking at it. Nothing was accepted")
    if not content.get("governance", {}).get("money_floor", True):
        raise ValueError("governance.money_floor: false needs a second reviewer: `haltwire policy baseline` without "
                         "it, then `haltwire policy propose`")
    old = accepted_content(layout, FOLDER)
    policy_accepted.write(layout, {}, content, governance)
    sha = sha256_of(content)
    audit(layout, {"event": "policy_changed_unversioned", "from": short(sha256_of(old)), "to": short(sha),
                   "by": by, "reason": reason})
    return short(sha)


def repair_copy(layout: FolderLayout, by: str, head: dict[str, Any]) -> str:
    """The accepted copy is damaged, and a person looked at *head*, the approved version in the project."""
    folder = load_object(layout, head[FOLDER])
    governance = load_object(layout, head[GOVERNANCE]) if head.get(GOVERNANCE) else None
    if folder is None or (head.get(GOVERNANCE) and governance is None):
        raise ValueError("the approved version in .sandbox/policy_history is damaged too. Start again with "
                         "`haltwire init --replace-policy`")
    policy_accepted.write(layout, head, folder, governance)
    audit(layout, {"event": "policy_copy_repaired", "by": by, "version": short(head[FOLDER])})
    return short(head[FOLDER])


def restore(layout: FolderLayout, by: str) -> list[str]:
    """Write the project's files again from the accepted copy. Returns the changed ones."""
    kept = policy_accepted.read(layout)
    if kept is None:
        raise ValueError("there is no accepted copy of this policy yet")
    if kept.get("damaged"):
        raise ValueError(f"the accepted copy {policy_accepted.path(layout)} is damaged. Repair it with "
                         "`haltwire policy accept`")
    changed = []
    if folder_content(layout) != normalize_folder(kept["folder"]) or not layout.policy_file.exists():
        save_policy(FolderPolicy.model_validate(kept["folder"]), layout.policy_file)
        changed.append("policy.json")
    ref = kept["folder"].get("semantic", {}).get("governance_policy", "")
    if ref and kept["governance"] is not None and read_governance(layout, ref) != kept["governance"]:
        target = governance_path(layout, ref)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(kept["governance"], indent=2, ensure_ascii=False), encoding="utf-8")
        changed.append(ref)
    project = _project_head(layout)
    if {k: project[k] for k in KINDS if project.get(k)} != kept["head"]:
        for kind in kept["head"]:
            store(layout, kept[kind])
        if kept["head"]:
            _atomic_write(layout, _head_file(layout), json.dumps(read_head(layout), indent=2).encode("utf-8"))
        else:
            _head_file(layout).unlink(missing_ok=True)
        changed.append("policy_history/head.json")
    audit(layout, {"event": "policy_restored", "by": by, "files": changed,
                   "version": short(sha256_of(kept["folder"]))})
    return changed


def replace(layout: FolderLayout, new_policy: FolderPolicy, reviewer: str, reason: str) -> dict[str, Any]:
    """Start again from a new policy, as one person (`haltwire init --replace-policy`).

    The same person could already do this with uninstall and init, which deletes the audit
    log and the history. This keeps both and records a signed entry. Refused where a second
    person has a say: a managed folder, or one with more than one pinned reviewer.
    """
    from sandbox.connector import keyhome
    from sandbox.connector.memory import forget_folder

    try:
        from sandbox.connector.sync.state import is_managed

        managed = is_managed(layout)
    except ImportError:
        managed = False
    if managed:
        raise ValueError("this folder is managed; its policy comes from the control plane")
    pins = keyhome.read_pins(layout)
    if len(pins) > 1 or (pins and reviewer not in pins):
        raise ValueError("this folder has another reviewer; use `haltwire policy propose`, so that they agree too")
    new_policy._inject_protections()
    history_dir(layout).mkdir(parents=True, exist_ok=True)
    # Signed and logged first: if that fails, the old policy stays in force.
    entry = _accept(layout, FOLDER, new_policy.model_dump(), by=reviewer, reason=reason, how="replaced")
    save_policy(new_policy, layout.policy_file)
    forget_folder(layout)
    return entry


def apply_edit(layout: FolderLayout, new_policy: FolderPolicy, actor: str, reason: str) -> dict[str, Any]:
    """How the CLI's direct-edit commands change the folder policy.

    Unversioned folder: written directly (as before), and audited.
    Versioned folder: an edit that only tightens the approved version is
    written at once and logged as a self-approved version (safety only ratchets
    up). Any other edit becomes a change request that a different reviewer must
    approve; the file is not touched.
    """
    new_policy._inject_protections()
    new = new_policy.model_dump()
    if not is_versioned(layout):
        # The caller started from the file: what somebody else loosened there must not come along.
        _refuse_foreign(layout)
        old_sha = sha256_of(folder_content(layout))
        save_policy(new_policy, layout.policy_file)
        policy_accepted.write(layout, {}, new, read_governance(
            layout, new.get("semantic", {}).get("governance_policy", "")))
        audit(layout, {"event": "policy_changed_unversioned", "from": short(old_sha),
                       "to": short(sha256_of(new)), "by": actor, "reason": reason})
        return {"status": "applied_unversioned", "version": short(sha256_of(new))}
    head = read_head(layout)
    approved = accepted_content(layout, FOLDER) or {}
    if canonical(new) == canonical(approved):
        save_policy(new_policy, layout.policy_file)
        return {"status": "unchanged", "version": short(head[FOLDER])}
    _refuse_foreign(layout)
    if approved and only_tightens(approved, new):
        save_policy(new_policy, layout.policy_file)
        entry = _accept(layout, FOLDER, new, by=actor, reason=reason, how="tightening")
        return {"status": "applied", "version": entry["version"]}
    change = propose(layout, FOLDER, new, actor, reason)
    return {"status": "proposed", "change_id": change["change_id"], "loosens": change.get("loosens", [])}


# ---------------------------------------------------------------------------
# change requests
# ---------------------------------------------------------------------------

def _change_path(layout: FolderLayout, change_id: str) -> Path:
    safe = "".join(c for c in change_id if c.isalnum() or c in "-_")
    return _changes_dir(layout) / f"{safe}.json"


def _committed(layout: FolderLayout, change: dict) -> dict | None:
    # Follow the published history backwards. An append alone is not a commit.
    from sandbox.connector.workspace import _present, _read

    head = _head_file(layout)
    current = json.loads(_read(head)).get(change["kind"]) if _present(head) else None
    if not current:
        return None
    entries = [json.loads(line) for line in _read(_log_file(layout)).splitlines() if line.strip()]
    for entry in reversed(entries):
        if entry["kind"] != change["kind"] or entry["sha256"] != current:
            continue
        if entry["change_id"] == change["change_id"]:
            if (entry["previous"] != change["base"] or current != change["new_sha256"]
                    or entry.get("governance_sha256") != change.get("governance_sha256")
                    or not verify_entry(entry)):
                raise ValueError("Cannot verify the committed policy change")
            return entry
        current = entry["previous"]
    return None


def _recover_changes(layout: FolderLayout, claims: list[Path]) -> None:
    from sandbox.connector.workspace import _present, _read, exclusive, put_back

    if not claims:
        return
    locked = False
    try:
        with exclusive(_changes_dir(layout) / "apply.lock", blocking=False):
            locked = True
            for claimed in claims:
                path = claimed.with_suffix(".json")
                if not _present(claimed) or _present(path):
                    continue
                try:
                    change = json.loads(_read(claimed))
                    if change.get("change_id") != claimed.stem or change.get("status") != "open":
                        continue
                    entry = _committed(layout, change)
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue  # damaged: unfinished_changes() names it
                if entry is None:
                    put_back(claimed, path)
                else:
                    _finish_change(layout, change, claimed, entry)
    except OSError:
        if locked:
            raise
        # A reviewer is still working on it.


def unfinished_changes(layout: FolderLayout) -> list[str]:
    """Claimed changes without a result: a reviewer decides now, or their files are damaged."""
    return sorted(p.stem for p in _changes_dir(layout).glob("*.claimed") if not p.with_suffix(".json").exists())


def _read_change_file(layout: FolderLayout, change_id: str) -> dict[str, Any] | None:
    path = _change_path(layout, change_id)
    claimed = path.with_suffix(".claimed")
    if claimed.exists():
        _recover_changes(layout, [claimed])
    try:
        change = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return change if isinstance(change, dict) else None


def load_change(layout: FolderLayout, change_id: str) -> dict[str, Any] | None:
    """The change with exactly this id, or None.

    The file name is a sanitised form of the id, so ``chg-abc:`` and
    ``chg-abc`` map to the same file. Only an exact match counts: a near
    miss must not be approved and then signed under the wrong id.
    """
    change = _read_change_file(layout, change_id)
    return change if change is not None and change.get("change_id") == change_id else None


def similar_change_id(layout: FolderLayout, change_id: str) -> str | None:
    """The real id that a mistyped one (e.g. with a pasted ``:``) points at, if any."""
    change = _read_change_file(layout, change_id)
    real = change.get("change_id") if change is not None else None
    return real if isinstance(real, str) and real != change_id else None


def list_changes(layout: FolderLayout, status: str | None = None) -> list[dict[str, Any]]:
    d = _changes_dir(layout)
    _recover_changes(layout, list(d.glob("*.claimed")))
    out = []
    for p in sorted(d.glob("*.json")) if d.is_dir() else []:
        try:
            c = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if status is None or c.get("status") == status:
            out.append(c)
    out.sort(key=lambda c: c.get("proposed_at", 0))
    return out


def _approved_content(layout: FolderLayout, kind: str) -> dict[str, Any] | None:
    return accepted_content(layout, kind) if read_head(layout).get(kind) else None


def _approved_governance_ref(layout: FolderLayout) -> str:
    approved = _approved_content(layout, FOLDER) or folder_content(layout)
    return approved.get("semantic", {}).get("governance_policy", "")


def propose(layout: FolderLayout, kind: str, content: dict[str, Any], proposer: str, reason: str) -> dict[str, Any]:
    """Create a signed change request for a new version of *kind*.

    Raises :class:`~sandbox.connector.keyhome.NotEnrolledError` when
    ``keys.enrol`` is ``"explicit"`` and the proposer is not pinned.
    """
    if kind not in KINDS:
        raise ValueError(f"unknown policy kind {kind!r}")
    if not reason.strip():
        raise ValueError("a reason is required")

    # ADR 0007 2.4: under explicit enrol, an unpinned proposer is refused early
    # (the proposal would never verify anyway since verify_proposal checks pins).
    from sandbox.connector import keyhome

    if keyhome.get_pinned_key(layout, proposer) is None:
        try:
            _pol, _ = enforced_policy(layout)
        except Exception:  # noqa: BLE001 - fall back to file on disk
            _pol = policy_in_force(layout)
        if getattr(getattr(_pol, "keys", None), "enrol", "first_use") == "explicit":
            raise keyhome.NotEnrolledError(
                f"proposer {proposer!r} is not enrolled; "
                "keys.enrol is set to explicit (ADR 0007 2.4)"
            )
    content = normalize_folder(content) if kind == FOLDER else normalize_governance(content)
    head = read_head(layout)
    base = head.get(kind)
    old = accepted_content(layout, kind) if base else (
        folder_content(layout) if kind == FOLDER else read_governance(layout, _approved_governance_ref(layout)))
    if old is not None and canonical(old) == canonical(content):
        raise ValueError("the proposed version is identical to the approved one")
    gov_ref = ""
    if kind == GOVERNANCE:
        gov_ref = _approved_governance_ref(layout)
        if not gov_ref:
            raise ValueError("no governance policy is set for this folder (`sandbox governance use FILE`)")
    new_sha = store(layout, content)
    change: dict[str, Any] = {
        "change_id": f"chg-{uuid.uuid4().hex[:10]}",
        "kind": kind,
        "status": "open",
        "base": base,
        "new_sha256": new_sha,
        "governance_sha256": None,
        "proposer": proposer,
        "reason": reason,
        "proposed_at": time.time(),
        "diff": render_diff(old, content, short(base) or "current", short(new_sha)),
    }
    if kind == FOLDER:
        change["loosens"] = loosened_fields(old, content) if old is not None else []
        new_ref = content.get("semantic", {}).get("governance_policy", "")
        old_ref = (old or {}).get("semantic", {}).get("governance_policy", "")
        if new_ref and (new_ref != old_ref or not head.get(GOVERNANCE)):
            # A new governance pointer (or none approved yet): bind the
            # governance content it points at now, so it is approved with it.
            gov = read_governance(layout, new_ref)
            if gov is None:
                raise ValueError(f"governance policy {new_ref} could not be read")
            change["governance_sha256"] = store(layout, gov)
    else:
        change["governance_path"] = gov_ref
    _sign_proposal(layout, change)
    _atomic_write(layout, _change_path(layout, change["change_id"]),
                  json.dumps(change, indent=2).encode("utf-8"))
    audit(layout, {"event": "policy_change_proposed", "change_id": change["change_id"], "kind": kind,
                   "base": short(base), "new": short(new_sha), "proposer": proposer, "reason": reason,
                   "loosens": change.get("loosens", [])})
    _activity(layout, f"POLICY CHANGE PROPOSED  {change['change_id']}  {kind} {short(base) or 'none'} -> "
                      f"{short(new_sha)}  by {proposer}  {reason}")
    return change


def _take_change(layout: FolderLayout, change: dict[str, Any]) -> Path | None:
    """Claim *change* for one reviewer. None if another one has it, or decided it after it was read."""
    from sandbox.connector.workspace import put_back, take

    path = _change_path(layout, change["change_id"])
    claimed = path.with_suffix(".claimed")
    if not take(path, claimed, path.with_name("claim.lock")):
        return None
    try:
        if json.loads(claimed.read_text(encoding="utf-8")) == change:
            return claimed
    except (OSError, ValueError):
        pass
    put_back(claimed, path)
    return None


def approve_change(layout: FolderLayout, change_id: str, reviewer: str, reason: str = "") -> dict[str, Any]:
    """Apply a change request with a reviewer's signed approval.

    Returns {"status": ...}: applied | not_open | same_reviewer | stale | changed | not_enrolled | busy.
    """
    from sandbox.connector.signing import reviewer_public_key
    from sandbox.connector.workspace import exclusive, put_back

    path = _change_path(layout, change_id)
    change = load_change(layout, change_id)
    if change is None or change.get("status") != "open" or not verify_proposal(change, layout):
        return {"status": "not_open"}
    change_id = change["change_id"]  # sign and record only the stored id
    if reviewer == change["proposer"] or reviewer_public_key(layout, reviewer) == change["proposer_public_key"]:
        return {"status": "same_reviewer"}
    kind = change["kind"]
    if read_head(layout).get(kind) != change.get("base"):
        return {"status": "stale"}  # the approved version moved since this was proposed
    content = load_object(layout, change["new_sha256"])
    if content is None or sha256_of(content) != change["new_sha256"]:
        return {"status": "changed"}
    gov_sha = change.get("governance_sha256")
    gov_content = None
    if gov_sha:
        ref = content.get("semantic", {}).get("governance_policy", "")
        gov_content = read_governance(layout, ref)
        if sha256_of(gov_content) != gov_sha:
            return {"status": "changed"}  # the governance file changed after the proposal

    # Readers may recover an abandoned claim only while holding this same lock.
    locked = False
    try:
        with exclusive(path.with_name("apply.lock")):
            locked = True
            claimed = _take_change(layout, change)
            if claimed is None:
                return {"status": "not_open"}
            try:
                if read_head(layout).get(kind) != change.get("base"):
                    return {"status": "stale"}
                return _apply_change(layout, change, claimed, content, gov_content, reviewer, reason)
            finally:
                if claimed.exists() and not path.exists() and _committed(layout, change) is None:
                    put_back(claimed, path)
    except OSError:
        if locked:
            raise
        return {"status": "busy"}


def _apply_change(layout: FolderLayout, change: dict[str, Any], claimed: Path, content: dict[str, Any],
                  gov_content: dict[str, Any] | None, reviewer: str, reason: str) -> dict[str, Any]:
    """Sign, apply and record a claimed change, one at a time per folder."""
    from sandbox.connector.keyhome import NotEnrolledError
    from sandbox.connector.signing import sign_approval

    change_id, kind, gov_sha = change["change_id"], change["kind"], change.get("governance_sha256")
    now = time.time()
    # ADR 0007 2.4: sign_approval -> _pin_and_audit raises NotEnrolledError under
    # keys.enrol: explicit for an unpinned reviewer.  Release the claim on failure.
    from sandbox.protocol.domains import POLICY_CHANGE as _PC_TAG

    try:
        approval = sign_approval(layout, reviewer,
                                 _approval_subject(change_id, kind, change.get("base"), change["new_sha256"], gov_sha), now,
                                 tag=_PC_TAG)
    except NotEnrolledError as exc:
        return {"status": "not_enrolled", "reason": str(exc)}
    why = reason or change["reason"]
    batch = []
    entry = _accept(layout, kind, content, by=reviewer, reason=why, how="change", change_id=change_id,
                    approval=approval, governance_sha=gov_sha, batch=batch)
    entry["approval_reason"] = reason
    if gov_content is not None:
        _accept(layout, GOVERNANCE, gov_content, by=reviewer, reason=why, how="change",
                change_id=f"{change_id}-governance", batch=batch)
    target = (layout.policy_file if kind == FOLDER else
              governance_path(layout, change.get("governance_path") or _approved_governance_ref(layout)))
    before = target.read_bytes() if target.exists() else None
    try:
        if kind == FOLDER:
            save_policy(FolderPolicy.model_validate(content), target)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(content, indent=2, ensure_ascii=False), encoding="utf-8")
        _commit_versions(layout, batch)
    except Exception:
        if _committed(layout, change) is None:
            if before is None:
                target.unlink(missing_ok=True)
            else:
                target.write_bytes(before)
        raise
    return _finish_change(layout, change, claimed, entry)


def _finish_change(layout: FolderLayout, change: dict, claimed: Path, entry: dict) -> dict:
    """Publish the receipt, including when a reader finishes an interrupted approval."""
    change_id, kind = change["change_id"], change["kind"]
    approval, reviewer = entry["approval"], entry["by"]
    change.update(status="approved", approval=approval, approved_by=reviewer,
                  approved_at=approval["approved_at"], approval_reason=entry.get("approval_reason", entry["reason"]))
    _atomic_write(layout, claimed.with_suffix(".json"), json.dumps(change, indent=2).encode("utf-8"))
    try:
        claimed.unlink()
    except OSError:
        pass
    audit(layout, {"event": "policy_change_approved", "change_id": change_id, "kind": kind,
                   "version": entry["version"], "proposer": change["proposer"], "reviewer": reviewer})
    if kind == FOLDER and "governance.money_floor" in (change.get("loosens") or []):
        # ADR 0008: switching the money floor off is always an alert.
        record = {"event": "money_floor_disabled", "change_id": change_id, "version": entry["version"],
                  "proposer": change["proposer"], "reviewer": reviewer, "reason_code": "MONEY_FLOOR",
                  "reason": "governance.money_floor set to false by an approved change"}
        audit(layout, record)
        try:
            from sandbox.connector import alerts

            alerts.emit(layout, _session_id(layout), record)
        except Exception:  # noqa: BLE001 — alerting never breaks the change
            pass
    if kind == FOLDER and "shell.allow_runners" in (change.get("loosens") or []):
        # ADR 0009: opting in to workspace code runners is always an alert.
        content = load_object(layout, entry["sha256"]) or {}
        record = {"event": "runners_allowed", "change_id": change_id, "version": entry["version"],
                  "proposer": change["proposer"], "reviewer": reviewer, "reason_code": "WORKSPACE_RUNNER",
                  "runners": list((content.get("shell") or {}).get("allow_runners") or []),
                  "reason": "shell.allow_runners set by an approved change: these runners run "
                            "workspace code without a human"}
        audit(layout, record)
        try:
            from sandbox.connector import alerts

            alerts.emit(layout, _session_id(layout), record)
        except Exception:  # noqa: BLE001 — alerting never breaks the change
            pass
    return {"status": "applied", "version": entry["version"], "change": change}


def reject_change(layout: FolderLayout, change_id: str, reviewer: str, reason: str) -> bool:
    """Close a change request without applying it (anyone may; it is the safe direction)."""
    change = load_change(layout, change_id)
    if change is None or change.get("status") != "open":
        return False
    from sandbox.connector.workspace import exclusive, put_back

    change_id = change["change_id"]
    path = _change_path(layout, change_id)
    with exclusive(path.with_name("apply.lock")):
        claimed = _take_change(layout, change)
        if claimed is None:
            return False
        change.update({"status": "rejected", "rejected_by": reviewer, "rejected_at": time.time(),
                       "rejection_reason": reason})
        try:
            _atomic_write(layout, path, json.dumps(change, indent=2).encode("utf-8"))
        except Exception:
            put_back(claimed, path)
            raise
        try:
            claimed.unlink()
        except OSError:
            pass
    audit(layout, {"event": "policy_change_rejected", "change_id": change_id, "reviewer": reviewer,
                   "reason": reason})
    return True


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------

def _pretty(content: dict[str, Any] | None) -> list[str]:
    if content is None:
        return []
    return json.dumps(content, indent=2, sort_keys=True, ensure_ascii=False).splitlines()


def render_diff(a: dict[str, Any] | None, b: dict[str, Any] | None, a_name: str, b_name: str) -> str:
    return "\n".join(difflib.unified_diff(_pretty(a), _pretty(b), fromfile=a_name, tofile=b_name, lineterm=""))


def summarize(a: dict[str, Any] | None, b: dict[str, Any] | None) -> list[str]:
    """One-line verdicts about going from *a* to *b*."""
    if a is None or b is None:
        return []
    if "clauses" in a or "clauses" in b:
        ca = {c["id"]: c for c in a.get("clauses", [])}
        cb = {c["id"]: c for c in b.get("clauses", [])}
        lines = []
        for cid in sorted(set(ca) - set(cb)):
            lines.append(f"clause removed (less scrutiny): {cid}")
        for cid in sorted(set(cb) - set(ca)):
            lines.append(f"clause added: {cid}")
        for cid in sorted(set(ca) & set(cb)):
            if ca[cid] != cb[cid]:
                lines.append(f"clause changed: {cid}")
        return lines
    loose = loosened_fields(a, b)
    if not loose:
        return ["only tightens (or no change)"]
    return [f"looser or changed without a stricter direction: {', '.join(loose)}"]
