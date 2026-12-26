# Coverage report

A hook only sees what each vendor sends it. `haltwire doctor` therefore says what is
covered, what is not, and what nobody has checked. There are three values: `covered`,
`not covered` and `unknown`. What no check proved is `unknown`.

## Shared machine upgrades

Claude and Codex can share a runtime. With `haltwire init --global --only claude`
or `--only codex`, only the selected agent's hook file changes. When a release
updates their shared runtime, both agents use the new release on the next hook
call. The installer tests both agents before switching. If either test fails,
the current release stays active.

When an agent command is missing from PATH, doctor can still inspect the hook
files. It reports any inspection failure and leaves terminal coverage unknown.

## Exit codes

They follow the agents found on this computer, one status each: 0 when all are covered,
1 when one is not covered, 2 when one is unknown. A single environment or action that is
unknown is shown, but does not change the exit code: some can never be checked from here,
such as sessions on the vendor's machines. OpenCode is information only.

## `coverage` in `haltwire doctor --json`

These names are fixed for `format` 1. New names can be added. Sentences and reasons are
text for people and can change.

    coverage.format                 1
    coverage.agents                 claude, codex, gemini, antigravity, opencode

For each agent:

| Name | Meaning |
|---|---|
| `installed` | the command was found on PATH |
| `status` | one of the three values |
| `hook` | `machine`, `old machine` (written by 0.1.8 to 0.1.12), `project` or `none` |
| `owner` | the haltwire installation that the hook starts |
| `sentence` | the line that `init`, `status` and `doctor` print |
| `environments` | `terminal`, `desktop_app`, `ide_extension`, `unattended`, `subagents`, `worktrees`, `vendor_cloud`, each with `status`, `reason`, `source` |
| `actions` | `shell`, `file_read`, `file_write`, `search`, `web`, `mcp`, `subagent_start`, each with `status`, `reason`, `source` |
| `gaps` | known gaps, each with `name` and `source` |
| `switched_off_by` | what switches the hook off, empty if nothing was found |
| `chain` | the files the hook starts with: `link`, `path` and `state` (`locked`, `not locked`, `unknown`) |
| `last_verified` | `settings` (files read, hook tried) and `agent_run` (`--live`), each with `status`, `reason`, `time`, `agent_version`, `haltwire_version` |
| `last_call` | the last call in haltwire's own log: `time`, `environment`, `reason` |

`source` is `tested here`, `vendor documentation`, `haltwire documentation` or `not known`.

A verification is kept in the key home, which agent tools are refused. It counts for 7 days,
and only for the same agent version, haltwire version, hook files and computer.
