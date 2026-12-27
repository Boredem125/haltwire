"""Per-folder policy model, load/save, and the shipped defaults.

``FolderPolicy`` is a plain pydantic ``BaseModel`` (file-driven), distinct
from the process-level ``BaseSettings`` classes in ``sandbox.config``.

The load-bearing security property lives in :func:`load_policy`: the entries
that protect ``.sandbox/`` from the agent are re-injected on every load, so
an agent that gets denied cannot simply edit ``policy.json`` to allow itself.
"""
from __future__ import annotations

import json
from pathlib import Path

from typing import Any

from pydantic import BaseModel, Field, field_validator

# Verdicts a trigger can carry — a four-state enum, not a boolean. `observe`
# (audit-but-allow) is what makes the noisy triggers shippable.
VERDICTS = ("allow", "observe", "escalate", "deny")

# Non-removable protections re-injected on every load.
_PROTECT_WRITE_GLOBS = (".sandbox/**", ".git/**", ".mcp.json", ".claude/settings*.json",
                        "**/.mcp.json", "**/.claude/settings*.json",
                        ".agents/**", ".gemini/**", ".codex/**")
_PROTECT_SHELL_PATTERNS = (r"\.sandbox",)


# A single literal ACL path. Only PowerShell has this cmdlet.
_PWSH_ACL = (
    r"""^(?ai:get-acl)[ \t]+(?:(?ai:-literalpath|-path)[ \t]+)?"""
    r"""(?:[A-Za-z0-9_./\\][A-Za-z0-9_./\\-]*|'[A-Za-z0-9_./\\ -]+'|"[A-Za-z0-9_./\\ -]+")$"""
)


class ShellPolicy(BaseModel):
    allow_patterns: list[str] = Field(
        default_factory=lambda: [
            r"^git (status|diff|log|show|branch|rev-parse)(\s|$)",
            r"^(ls|dir|pwd|cd|cat|type|echo|which|where)(\s|$)",
            # PowerShell names of the same read-only commands (agy and Claude Code on
            # Windows use them): ls/dir = Get-ChildItem, cat/type = Get-Content,
            # pwd = Get-Location, echo = Write-Output.  Same checks apply: no
            # redirect, every chained segment allowlisted, paths outside the folder held.
            r"^(?i:get-childitem|gci|get-content|gc|get-location|gl|get-item|gi|"
            r"test-path|resolve-path|write-output|where\.exe)(\s|$)",
            _PWSH_ACL,
            # Version and installed-package queries; nothing is installed, run or fetched.
            r"^(?i:python3?|py|node|pip3?|uv)\s+(--version|-V)$",
            # `pip` only (its console script does not import from the folder; `python -m pip`
            # would run a pip.py the agent wrote).  No options: --outdated/--index-url
            # would contact a server.  npm is left out: it reads the folder's .npmrc.
            r"^(?i:pip3?)\s+(list|freeze)$",
            r"^(?i:pip3?)\s+show\s+[A-Za-z0-9._-]+$",
        ]
    )
    deny_patterns: list[str] = Field(default_factory=list)
    # ADR 0009: workspace code runners (pytest, npm/pnpm/yarn run|test|ci) escalate unless
    # named here. Honoured only in the approved version of a versioned folder (hook_eval),
    # kept to the common entries on drift (policy_versions.meet) and refused by `baseline`.
    allow_runners: list[str] = Field(default_factory=list)
    # 0.1.9: groups of everyday commands that run without a question (connector/quiet.py):
    # inspect, git_local, files. Decided in code on the parsed words, not by a pattern.
    quiet: list[str] = Field(default_factory=list)
    # 0.1.9: one yes covers the same test, build or lint tool for the rest of the agent
    # session. Never on its own: a human agrees once in every session.
    session_tools: bool = False
    blocklist_action: str = "deny"
    exec_timeout_seconds: int = 120

    @field_validator("quiet", mode="before")
    @classmethod
    def _quiet(cls, v: object) -> list[str]:
        from sandbox.connector.quiet import GROUPS

        wanted = {str(x).strip().lower() for x in v} if isinstance(v, (list, tuple)) else set()
        return [g for g in GROUPS if g in wanted]

    @field_validator("allow_runners", mode="before")
    @classmethod
    def _runners(cls, v: object) -> list[str]:
        from sandbox.connector.runners import OPT_IN_NAMES

        out: list[str] = []
        for x in v if isinstance(v, (list, tuple)) else []:
            name = str(x).strip().lower()
            if name in OPT_IN_NAMES and name not in out:
                out.append(name)
        return out


class ReadPolicy(BaseModel):
    allow_prefixes: list[str] = Field(default_factory=list)
    deny_globs: list[str] = Field(default_factory=list)


class WritePolicy(BaseModel):
    allow_prefixes: list[str] = Field(default_factory=list)
    deny_globs: list[str] = Field(default_factory=list)


class NetworkPolicy(BaseModel):
    allow_hosts: list[str] = Field(
        default_factory=lambda: [
            "registry.npmjs.org",
            "pypi.org",
            "files.pythonhosted.org",
        ]
    )
    allow_search: bool = False
    allow_mcp_servers: list[str] = Field(default_factory=list)


class ScanPolicy(BaseModel):
    ignore_dirs: list[str] = Field(
        default_factory=lambda: [
            ".git", "node_modules", ".venv", "venv", "__pycache__",
            ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build",
            "target", ".next", ".sandbox", ".sandbox_logs", ".trash",
            "broker_out",
        ]
    )
    max_file_bytes: int = 10 * 1024 * 1024
    preserve_originals: bool = True


class OutputPolicy(BaseModel):
    max_chars: int = 20000
    scrub_secrets: bool = True


class TrustedFile(BaseModel):
    """A file a human reviewed; trusted only while its content hash still matches."""

    path: str  # relative to the folder root, forward slashes
    sha256: str
    reviewer: str
    reason: str
    approved_at: float


class SemanticPolicy(BaseModel):
    """Intent-aware checks via a local jev-os service (``jevos serve``).

    Off by default. The layer can only add scrutiny: if the service is down or
    slow, the gateway behaves exactly as it does without it.
    """

    enabled: bool = False
    url: str = "http://127.0.0.1:8321"
    # Name of the env var holding the jev-os API key — never the key itself,
    # since policy.json lives in the workspace.
    api_key_env: str = "JEVOS_API_KEY"
    # Whole-call budget. Output is scored sentence by sentence, which took
    # ~2 s for a short README on a laptop CPU, so this is generous.
    timeout_seconds: float = 8.0
    threshold: float = 0.5
    # Optional fast screen: a second service (e.g. the xsmall model) scores
    # every sentence first, and only those at or above screen_threshold are
    # re-scored by the main service. Empty = off. If the screen fails, the
    # main service scores everything, as without it.
    screen_url: str = ""
    # Recall-oriented: a sentence dropped here never reaches the main model.
    screen_threshold: float = 0.2
    # Tools whose *output* is untrusted content to scan (fnmatch patterns).
    scan_tools: list[str] = Field(
        default_factory=lambda: ["WebFetch", "WebSearch", "Read", "Bash", "PowerShell", "mcp__*"]
    )
    max_scan_chars: int = 6000
    # After an injection is seen, these triggers need a human even if allowlisted.
    taint_ttl_seconds: int = 900
    taint_escalates: list[str] = Field(default_factory=lambda: ["shell", "network", "write_outside"])
    # Reviewed instruction files (e.g. AGENTS.md) that are not scanned while
    # their content is byte-for-byte what the reviewer approved.
    trusted_files: list[TrustedFile] = Field(default_factory=list)
    # Path to a governance policy (plain-language clauses); empty = none.
    # Evaluated on escalated shell commands; clauses only raise scrutiny.
    governance_policy: str = ""
    # The phase-2 distilled student (sandbox/semantic/student.py): runs in the
    # hook itself, in about a millisecond per sentence, alongside the service.
    # A sentence is flagged if the service OR the student flags it, so it only
    # adds scrutiny, and it still scans when the service is down. On by default
    # since it passed the round-2 rule (benchmarks/distill/README.md).
    student: bool = True


class OversightPolicy(BaseModel):
    """Approval-fatigue detection (sandbox/connector/oversight.py).

    When a reviewer's recent approvals cross a threshold, their next approvals
    get more scrutiny; it never lowers any. The defaults are untested starting
    points, not values validated on real reviewer data (docs/DETAILS.md).
    """

    enabled: bool = True
    window_minutes: float = Field(10.0, gt=0)
    # Flag a reviewer with this many approvals inside the window.
    burst_approvals: int = Field(20, ge=1)
    # An approval this soon after the request was created counts as "fast".
    fast_seconds: float = Field(5.0, ge=0)
    # Flag a reviewer when this share of their approvals in the window was fast,
    fast_share: float = Field(0.8, gt=0, le=1)
    # ...once they have at least this many approvals in the window.
    fast_min_approvals: int = Field(8, ge=1)
    # Responses while flagged.
    require_reason: bool = True
    min_reason_chars: int = Field(10, ge=1)
    require_second_reviewer: bool = True


class AuditPolicy(BaseModel):
    """What the audit chain records, and how long it is kept.

    ``log_allowed`` records plain allowed calls too (tool, command or target,
    never file contents), so the chain covers every tool call (AIUC-1 D003.3).
    Retention is applied by ``sandbox retention``, never automatically; a
    session is kept for the longest tier any of its records reaches.
    """

    log_allowed: bool = True
    retention_days: int = Field(90, ge=1)
    # A human decided something, or a critical-risk action was seen.
    retention_days_reviewed: int = Field(365, ge=1)
    # A denial, an injection hit or a governance violation.
    retention_days_incident: int = Field(2555, ge=1)


class AlertPolicy(BaseModel):
    """Alerts on denials, critical escalations, injection hits and rate limits.

    Always appended to ``.sandbox/logs/alerts.jsonl``; also POSTed as JSON to
    the URL in the env var named here, if it is set. The URL itself never
    goes in policy.json (it is often a secret, e.g. a Slack webhook).
    """

    enabled: bool = True
    webhook_url_env: str = "SANDBOX_ALERT_WEBHOOK"
    timeout_seconds: float = Field(2.0, gt=0, le=10)


class LimitPolicy(BaseModel):
    """Rate limits on tool calls: at most N calls of a class per window.

    A call over the limit is denied (a circuit breaker for a looping or
    hijacked agent) and raises an alert. The defaults are untested starting
    points meant to stay out of the way of normal work.
    """

    enabled: bool = True
    window_seconds: int = Field(60, ge=1)
    shell: int = Field(30, ge=1)
    write: int = Field(60, ge=1)
    network: int = Field(20, ge=1)
    total: int = Field(600, ge=1)


class TriggerPolicy(BaseModel):
    shell: str = "escalate"
    write_outside: str = "deny"
    network: str = "escalate"
    read_outside: str = "observe"


ENVIRONMENTS = ("dev", "staging", "prod")
_ENV_ALIASES = {"development": "dev", "stage": "staging", "production": "prod"}
DATA_LEVELS = ("public", "internal", "confidential", "restricted")


class ClassificationRule(BaseModel):
    """One data-classification rule (see sandbox/safety/classification.py).

    Rules are ordered and the first match wins. An unrecognised level is read
    as ``restricted`` (the strictest) rather than discarding the policy.
    """

    pattern: str
    level: str

    @field_validator("level", mode="before")
    @classmethod
    def _level(cls, v: object) -> str:
        level = str(v or "").strip().lower()
        return level if level in DATA_LEVELS else "restricted"


class GovernanceControls(BaseModel):
    # ADR 0008 (SEC-23): a call that describe_call tags moves_money escalates
    # (at least), whatever the allowlist, auto_allow, environment rules,
    # governance clauses or the model say. false is honoured only in the
    # approved version of a versioned folder; meet() keeps true on drift.
    money_floor: bool = True


_ENROL_VALUES = ("first_use", "explicit")


class CanaryTaintPolicy(BaseModel):
    """Controls how canary taint (a canary seen in tool output) affects network calls.

    Default: network calls ESCALATE (single human approval per call).
    ``hard_deny_payload``: payload-carrying calls to non-allowlisted hosts are
    hard-denied (curl -d, POST, scp, rsync, nc, ssh outbound, pip --index-url,
    git push to non-origin).
    ``strict``: when true, ALL tainted network calls are hard-denied (opt-in).
    """

    hard_deny_payload: bool = True
    strict: bool = False


class IntentPolicy(BaseModel):
    """AI intent judge settings (Gemini-based, raise-only).

    Off by default.  When enabled and a GEMINI_API_KEY is present, the judge
    can ESCALATE suspicious tool calls but never allow.  On timeout or error
    it adds nothing (fail-open: the rules still protect).
    """

    enabled: bool = False
    timeout_seconds: int = Field(12, ge=10, le=20)

    @field_validator("timeout_seconds", mode="before")
    @classmethod
    def _clamp_timeout(cls, v: object) -> int:
        try:
            val = int(v)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 12
        return max(10, min(20, val))


class KeysPolicy(BaseModel):
    # ADR 0007 2.4: when "explicit", only already-pinned reviewers can approve.
    # Tighten-only: setting it back to "first_use" is a loosening change under
    # change control. Default "first_use" preserves the pin-on-first-use behaviour.
    enrol: str = "first_use"

    @field_validator("enrol", mode="before")
    @classmethod
    def _enrol(cls, v: object) -> str:
        val = str(v or "").strip().lower()
        return val if val in _ENROL_VALUES else "first_use"


class FolderPolicy(BaseModel):
    version: int = 1
    mode: str = "enforce"
    auto_allow: bool = False
    # The template this policy started from (connector/presets.py). A label: nothing reads
    # it to decide a call.
    preset: str = ""
    # Action tags (safety/command_actions.py) that need two different reviewers.
    dual_control: list[str] = Field(default_factory=list)
    # Only "closed" is accepted (ADR 0008); any other value reads as closed.
    # It is what hook_eval applies when governance clauses can't be evaluated:
    # escalate, or deny if a gated clause says deny, and audit it.
    fail_mode: str = "closed"
    escalation_timeout_seconds: int = 300
    unknown_tool_action: str = "allow"
    deny_tools: list[str] = Field(default_factory=list)

    triggers: TriggerPolicy = Field(default_factory=TriggerPolicy)
    shell: ShellPolicy = Field(default_factory=ShellPolicy)
    read: ReadPolicy = Field(default_factory=ReadPolicy)
    write: WritePolicy = Field(default_factory=WritePolicy)
    network: NetworkPolicy = Field(default_factory=NetworkPolicy)
    scan: ScanPolicy = Field(default_factory=ScanPolicy)
    output: OutputPolicy = Field(default_factory=OutputPolicy)
    semantic: SemanticPolicy = Field(default_factory=SemanticPolicy)
    oversight: OversightPolicy = Field(default_factory=OversightPolicy)
    audit: AuditPolicy = Field(default_factory=AuditPolicy)
    alerts: AlertPolicy = Field(default_factory=AlertPolicy)
    limits: LimitPolicy = Field(default_factory=LimitPolicy)
    governance: GovernanceControls = Field(default_factory=GovernanceControls)
    keys: KeysPolicy = Field(default_factory=KeysPolicy)
    intent: IntentPolicy = Field(default_factory=IntentPolicy)
    canary_taint: CanaryTaintPolicy = Field(default_factory=CanaryTaintPolicy)
    # dev | staging | prod, or None (unset: today's behaviour, SANDBOX_ENV still
    # read by the risk score). See docs/DATA_AND_ENVIRONMENT.md.
    environment: str | None = None
    # Ordered glob -> level rules; empty = no classification (today's behaviour).
    classification: list[ClassificationRule] = Field(default_factory=list)
    # 0.1.7: when true, escalated calls that meet the native-prompt criteria are
    # returned as permissionDecision "ask" so Claude shows its own Yes/No prompt.
    # None means the key is omitted from model_dump() so the hash of policies
    # approved before 0.1.7 does not change. Effective value: on only when the
    # folder is unversioned; off when versioned.
    native_prompt: bool | None = Field(default=None, exclude=True)

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:
        """Override to include native_prompt only when it is not None."""
        data = super().model_dump(**kwargs)
        if self.native_prompt is not None:
            data["native_prompt"] = self.native_prompt
        return data

    @field_validator("fail_mode", mode="before")
    @classmethod
    def _fail_mode(cls, v: object) -> str:
        return "closed"  # no fail-open mode is offered (ADR 0008)

    @field_validator("environment", mode="before")
    @classmethod
    def _environment(cls, v: object) -> str | None:
        if v is None or not str(v).strip():
            return None
        env = str(v).strip().lower()
        env = _ENV_ALIASES.get(env, env)
        # A typo must not silently relax the policy: unknown names read as prod.
        return env if env in ENVIRONMENTS else "prod"

    def _inject_protections(self) -> None:
        """Ensure the self-protection rules are present (non-removable)."""
        for g in _PROTECT_WRITE_GLOBS:
            if g not in self.write.deny_globs:
                self.write.deny_globs.append(g)
        for p in _PROTECT_SHELL_PATTERNS:
            if p not in self.shell.deny_patterns:
                self.shell.deny_patterns.append(p)


# The hook waits at most this long for an answer, whatever the policy says.
HOOK_WAIT_CAP = 55


def hook_wait_seconds(policy: dict) -> int:
    seconds = policy.get("escalation_timeout_seconds", HOOK_WAIT_CAP)
    return max(0, min(int(seconds), HOOK_WAIT_CAP))


def default_policy() -> FolderPolicy:
    p = FolderPolicy()
    p._inject_protections()
    return p


def load_policy(path: str | Path) -> FolderPolicy:
    """Load policy from *path*, re-injecting the non-removable protections.

    A missing or malformed file yields the safe defaults rather than raising —
    the hook's fail-closed behavior is a separate, later gate.
    """
    p = Path(path)
    if not p.exists():
        return default_policy()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        policy = FolderPolicy.model_validate(data)
    except (json.JSONDecodeError, ValueError):
        return default_policy()
    policy._inject_protections()
    return policy


def save_policy(policy: FolderPolicy, path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    policy._inject_protections()
    p.write_text(
        json.dumps(policy.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
