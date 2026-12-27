# haltwire for OpenAI Codex CLI

haltwire checks Codex's tool calls (shell commands, file patches, MCP tools)
with the same policy, approvals and audit log as Claude Code. Both agents can
work in one folder at the same time.

Tested on Codex CLI 0.179.0 on Windows 11. Linux and macOS have unit tests only.

## Setup

Set up each project as usual:

    cd your-project
    haltwire init

Then choose one way to connect Codex.

### A. Once for the whole machine (recommended)

In a terminal opened as administrator (Linux and macOS: with `sudo`):

    haltwire init --global

This covers Claude Code too. Add `--only codex` to leave Claude Code alone. Codex treats hooks in its system folder as managed, so there is no trust step.
Folders where you never ran `haltwire init` are checked with the `solo` rules.

- The files can be changed by administrators only:
  `C:\ProgramData\OpenAI\Codex\` or `/etc/codex/`.
- haltwire runs from its own copy in a protected folder, for every user of the
  computer.
- If haltwire can't start, Codex stops every tool call, in every folder. So
  remove the hook before you remove haltwire. Is it damaged? See
  [Repair](GUIDE.md#repair).

Versions 0.1.8 to 0.1.12 used `haltwire init --codex-machine`. That hook keeps
working. `haltwire init --global` replaces it.

### B. One project

    haltwire init --codex-hooks

Codex ignores this hook, **without a warning**, until you do both of these once:

1. Start `codex` in the folder and trust the project.
2. Type `/hooks` in Codex and trust the haltwire hook.

Codex asks again if the hook's command changes.

### Check that it works

`haltwire status .` shows how Codex is connected. It can't see whether you
trusted a project hook, so also ask Codex to run `git status` and look for an
`ALLOW` line in `haltwire watch`.

Approvals for Codex happen in `haltwire watch`. Codex can't show haltwire's
question in its own window.

## What is covered

| Codex tool        | What haltwire does                                   |
|-------------------|------------------------------------------------------|
| Bash              | Classified as a shell command. Allowlisted commands   |
|                   | pass; privileged ones are escalated to `haltwire      |
|                   | watch`. Codex sends exec_command as tool_name "Bash"  |
|                   | with tool_input.command (exec_command.rs:415-425).    |
| Bash with         | Always denied, with a message to use the apply_patch  |
| apply_patch       | tool. Codex would apply the patch without showing     |
|                   | haltwire each file (exec_command.rs:234).             |
| apply_patch       | Each file in the patch is judged individually by the  |
|                   | write rules. Adds, deletes, updates and moves (both   |
|                   | ends) are all checked. If any file is denied, the     |
|                   | whole patch is denied. Malformed patches are denied.   |
|                   | So are patches for another environment                |
|                   | ("*** Environment ID:").                              |
| MCP tools         | MCP server/tool name is passed through to the         |
|                   | classifier. Governance and mcp_policy apply.          |
| Other tools       | Passed through to the classifier with their original  |
|                   | name and arguments.                                   |

## What is NOT covered

- Codex's hosted web search: it does not call hooks.
- Input sent to a program that is already running (`write_stdin`).
- Codex cloud: it does not run command hooks.
- Tools that use Codex's models but run their own tools, such as OpenCode.

## If something goes wrong

Every doubt ends in a refusal: unreadable input, an unknown answer, an error, or
no answer within 90 seconds (a person gets 55 seconds). The hook is registered
with `onFailure: "block"`, so Codex also stops the call if the hook crashes or
takes more than 120 seconds. haltwire never answers "ask", because Codex would
then run the call.

On Windows, haltwire must be installed under a path that works without quotes.
If the path has spaces and the drive has no short names, `init` says so.

## Remove

    haltwire uninstall --global --only codex    # as administrator
    haltwire uninstall .                  # a project, including its Codex hook

Other hooks in the same files are kept.
