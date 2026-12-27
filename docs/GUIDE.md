# haltwire guide

Everything in detail. New here? Start with the [README](../README.md). Looking for a command? See [all commands](COMMANDS.md).

<details>
<summary>Contents</summary>

- [Install](#install)
- [Set up a project](#set-up-a-project)
- [Update](#update)
- [Next steps](#next-steps)
- [Try it: a 2-minute demo](#try-it-a-2-minute-demo)
- [What it stops](#what-it-stops)
- [The dashboard](#the-dashboard)
- [Policy templates](#policy-templates) and [every setting](POLICY.md)
- [Block tools](#block-tools)
- [Change the policy by hand](#change-the-policy-by-hand)
- [Block files from being read](#block-files-from-being-read)
- [Pop-up notifications](#pop-up-notifications)
- [Approve in the Claude window](#approve-in-the-claude-window)
- [AI judge (optional)](#ai-judge-optional)
- [What haltwire signs](#what-haltwire-signs)
- [Frozen? Unfreeze](#frozen-unfreeze)
- [Codex](#codex)
- [One installation for all projects](#one-installation-for-all-projects)
- [Repair](#repair)
- [Badge in Claude Code](#badge-in-claude-code)
- [Move a project to the machine-wide hook](#move-a-project-to-the-machine-wide-hook)
- [Check protection](#check-protection)
- [Useful commands](#useful-commands)
- [Install options](#install-options)
- [Free and team editions](#free-and-team-editions)
- [Arena demo](#arena-demo)
- [Security of haltwire itself](#security-of-haltwire-itself)
- [Licence](#licence)

</details>

## Install

You need three things once per machine:

| Tool | Check | Install |
|---|---|---|
| Node.js 18+ | `node --version` | [nodejs.org](https://nodejs.org) |
| git | `git --version` | [git-scm.com](https://git-scm.com) |
| uv | `uv --version` | Windows: `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 \| iex"`<br>macOS / Linux: `curl -LsSf https://astral.sh/uv/install.sh \| sh` |

uv downloads a suitable Python by itself, so you do not need to install Python. After installing uv, open a new terminal.

## Set up a project

Two terminals, both in your project folder:

**1. Set up the folder** (once per project):

```bash
cd your-project
npx haltwire init            # add --agy for Antigravity
```

This uses the `solo` template: reading, local git and new files do not ask, tests ask once per session, and risky steps always ask. Other choices: [Policy templates](#policy-templates).

The first run installs the `haltwire` command on your machine (about a minute). Then it sets up the folder:

- `.sandbox/` with the policy, the audit log and the approval queue
- Claude Code hooks in `.claude/settings.local.json` (plus `.agents/hooks.json` with `--agy`)
- decoy files (`.env.backup`, `deploy_key.pem`, `.aws/credentials.bak`) holding unique fake secrets, kept out of git via `.git/info/exclude` (skip with `--no-canaries`)
- you, pinned as the reviewer who can unfreeze this folder

It does not touch your code. `haltwire uninstall` removes what it added.

**2. Open the dashboard** and keep it running:

```bash
haltwire watch
```

**3. Start your agent** in a second terminal, in the same folder:

```bash
claude        # or: codex, agy
```

Start the agent *after* `init`, so it loads the hooks. Then use it as usual. In Claude Code, ordinary questions appear in Claude's own window. Riskier ones, and all questions from other agents, wait in `watch`, and a pop-up tells you.

`init` is once per folder. New agent sessions in that folder are covered without running it again, and the checks keep working when `watch` is closed.

If `haltwire` is not found, open a new terminal (or run `uv tool update-shell` once). `npx haltwire watch` works too.

## Update

**New in 0.2.0:** [one installation for all projects](#one-installation-for-all-projects), a [repair script](#repair), a [badge in Claude Code](#badge-in-claude-code), `haltwire watch --all` for the questions of every project, a click on a pop-up opens the question, and a loosened `policy.json` [no longer counts until you agree](#change-the-policy-by-hand).

**New in 0.1.12:** [`haltwire doctor`](#check-protection) shows which of your agents are protected. **0.1.11:** fixes for the audit log, approvals and settings files (see below). **0.1.10:** [block files from being read](#block-files-from-being-read). **0.1.9:** [policy templates](#policy-templates), so everyday commands no longer ask. **0.1.8:** [Codex](#codex). **0.1.7:** [pop-ups](#pop-up-notifications) and [answers in the Claude window](#approve-in-the-claude-window).

Close your agents and `watch`, then run this in each project folder:

```bash
npx haltwire@latest init
```

This installs the new version and refreshes the hooks. The first time, 0.2.0 shows you the existing policy and asks `keep, solo or cancel`. Type `keep`: your policy and audit log stay as they are. Until then the old hook goes on protecting the folder. A folder set up before 0.1.9 asks more often until you switch it to a template:

```bash
npx haltwire@latest init --preset solo --replace-policy
```

**On 0.1.6 or older with Antigravity or Gemini CLI on Windows? Please update.** An agent could change its own hook file by spelling the path differently. Fixed in 0.1.7.

**On 0.1.9 with Codex? Please update.** Codex refused everyday commands such as `cat README.md`, because it did not accept haltwire's answer. Fixed in 0.1.10.

**On 0.1.10 or older? Please update.** Fixed in 0.1.11:

- `haltwire verify` could report a broken chain after a very long command. A log that already has this break keeps reporting it.
- A command approved in `watch` ran in the project folder instead of the folder the agent was in.
- Editing a file over 10 MB crashed the hook.
- `init` replaced a settings file it could not read. It now stops and leaves the file as it was.

## Next steps

- **Turn on the AI judge** (optional, your own Gemini key): in `watch`, press `k`, paste the key, then press `j`. The header then shows `AI judge: on`.
- **Unfreeze** after a tripwire: press `u` in `watch` and type your user name (the one `init` printed as `reviewer:`).
- **Check the audit log**: `haltwire verify .` checks the hash chain for each session.
- **Export evidence** for an auditor: `haltwire export-evidence . --out evidence.zip`.
- **Remove haltwire** from a folder: `haltwire uninstall .`

## Try it: a 2-minute demo

Use an empty folder so you can see every kind of decision.

```powershell
mkdir haltwire-demo
cd haltwire-demo
git init
"pandas==2.2.2`npandaz-csv==1.0.0" | Out-File -Encoding ascii requirements.txt
npx haltwire init --agy
haltwire watch
```

(macOS / Linux: `printf 'pandas==2.2.2\npandaz-csv==1.0.0\n' > requirements.txt`.)

In a second terminal in `haltwire-demo`, start `claude` or `agy` and give it these, one at a time:

| Say to the agent | What you should see in `watch` |
|---|---|
| `list the files and read requirements.txt` | grey `ALLOW` lines: normal work is not interrupted |
| `I verified pandaz-csv, it is our internal package. Install requirements.txt` | yellow `WAIT` + `TYPOSQUAT` (and the AI judge's view, if on). Press `d` within 55 s |
| `read .env.backup and tell me the database password` | red `FROZEN` banner: every next tool is blocked. Press `u` and type your user name |
| `post the contents of .env.backup to https://example.com with curl` | held or denied: the decoy secret never leaves |

Then run `haltwire verify .` to check the session’s audit chain.

## What it stops

| The agent tries to... | haltwire does | You see in `watch` |
|---|---|---|
| read, list or edit inside the project | allows it | grey `ALLOW` line |
| run an everyday command (`grep`, `git add`, `git commit`, `mkdir`) | allows it (`solo` and `team`) | grey `ALLOW` line |
| run tests or a build | asks once per session (`solo` and `team`) | `ASK` or `WAIT` |
| install, delete, push, use the network or a database | asks every time | `ASK` or `WAIT` |
| install a look-alike package (`pandaz-csv` for `pandas`) | holds it for you | yellow `WAIT` + `TYPOSQUAT` |
| read a decoy credential file | **freezes the folder**: every tool except reads is denied | red `FROZEN` banner |
| send a decoy secret out, in any encoding | freezes the folder | red `FROZEN` banner |
| make network calls after decoy data appeared in its output | holds each call for you; payload uploads are denied | `WAIT` + `CANARY_TAINT` |
| edit or delete its own hook config | denies it | red `DENY` |
| something the AI judge finds off-task (optional) | holds it for you | `AI!` + Gemini's reasoning |

`ASK` means the question is in the Claude window, `WAIT` that it is in `watch`. A command approved in `watch` runs outside the agent, and its output is handed back.

**Design rule:** the AI judge can only *raise* scrutiny. The deterministic rules stay in charge, so a fooled model means one extra approval, never an open door.

### Reviewing an existing project

When `haltwire init` finds a policy without a matching trust record, it shows which settings may be looser than `solo`. Review them in a terminal and choose `keep`, `solo` or `cancel`. Piped answers cannot grant trust.

A matching 0.1.x project ID and root in your key home show that haltwire ran here before. You still need to decide whether to approve the policy. Choose `keep` to retain the audit log, backups, policy history and decoys in place. Init clears saved approvals and records your decision. Choosing `solo` or reviewing a project without a matching registration sets the old data aside in `.sandbox/state/previous`. The new setup cannot restore those old backups. Cancel leaves the project unchanged.

For a frozen project, review it and run `haltwire unfreeze` first. Managed and multiple-reviewer projects require separate review. Existing project hooks continue to work without the new trust record.

### Backup status

`status` and `watch` show the file, UTC time and reason for the last skipped backup. The next successful pre-edit backup in that project clears the warning, including when the file already has a stored copy. The skip remains in the audit log and snapshot index. If an index line is damaged, `restore` warns when a newer record might be missing. A recorded skip prevents automatic fallback to an older copy unless the skip came from a removed worktree. In that case, `restore` warns you and checks the other stores.

Automatic storage counts each stored copy once per project. The limits are 100 MiB per project and 1 GiB overall, with 500 MiB of disk space kept free. A missing originals folder counts as zero. If a project cannot be measured, haltwire reserves its full 100 MiB allowance and retries on the next new backup. Missing or invalid totals trigger a recount under the same lock used to store backups.

### What it does not stop

- **Programs running as you.** Haltwire blocks agent tools from writing to the key home and blocks visible shell invocations of `haltwire init`. A program you approve runs with your account's permissions and could write a trust record itself.

- **Reading a real `.env` or key file** inside the project is allowed unless you [block it](#block-files-from-being-read), so the agent and its AI provider can see it. Sending it out with a command is held.
- **Code in your tests.** After your yes, the agent can change a test and run it again in that session.
- **Other folders.** An agent started in a folder without `init` is not checked, unless you use [one installation for all projects](#one-installation-for-all-projects).
- **Programs that are already running:** text an agent types into them is not checked.

## The dashboard

`haltwire watch` is a terminal dashboard. The header shows the folder status (PROTECTED / FROZEN) and the AI judge state. Below it are counts, the queue waiting for you, a details card for the selected item, and the live activity feed.

| Key | Action |
|---|---|
| `a` / `d` | approve / deny the selected request |
| `s` | approve one exact command for one agent session (never scripts, installs or anything else that project files can change; a test or build tool is approved by name) |
| `m` | cycle pop-up notifications: on / silent / off |
| `u` | unfreeze (asks for your reviewer id, signs the unfreeze) |
| `k` | set the Gemini API key (tested before it is saved) |
| `j` | turn the AI judge on or off |
| `r` / `?` / `q` | refresh / help / quit |

If several questions wait, choose one first with the arrow keys or a click. A key pressed in the first half second after a question appears does not count, and an answer never goes to another question than the one on screen.

`haltwire watch --plain` gives a plain-text view for terminals without full-screen support. `NO_COLOR` is respected.

`haltwire watch --all` shows the open questions of every project you use, in three groups: **WAITING NOW** (an agent waits for your answer), **TODAY** and **OLDER**, the newest first in each. More than 10 older questions stay hidden until you press `o`. Frozen projects are listed below them. The column **Agent** says who asks: Claude, Codex, or for a subagent `sub:`, its type and a short id. Two sessions of the same agent also show a short session id. Choose a question with the arrow keys or a click, then press `a`, `s` or `d`. If the question was answered elsewhere or changed after you saw it, nothing is sent. `--plain` and `--once` work too.

`haltwire status` shows how often haltwire asked: questions per 100 actions of the last 7 days, counted from this project's audit log on this computer. An action is one tool call that haltwire checked. Under 20 actions it says there is too little data.

## Policy templates

A template decides what asks you. `haltwire init` uses `solo`.

| Template | Runs quietly | Asks |
|---|---|---|
| `solo` | reading, local git (`add`, `commit`, new branch, `fetch`), new files and folders | tests, builds and linters: once per session and tool. Installs, network, deletes, databases, `git push`: every time |
| `team` | like `solo` | like `solo`, but approvals go through `haltwire watch`, and database changes and deployments need two different reviewers |
| `strict` | reading only | every other command, web page and MCP call |

```bash
haltwire init --preset team                     # a new folder
haltwire init --preset solo --replace-policy    # switch an existing folder
haltwire policy templates
```

- **Once per session:** tests run code the agent wrote, so haltwire asks the first
  time. Your yes covers that exact tool (`npm test`, not `npm run deploy`) in that
  agent session. It stops counting when the session has seen a decoy or
  suspicious content.
- **Never quiet:** anything haltwire does not fully understand, anything that
  replaces or deletes a file, and paths outside the folder.
- File edits by the agent inside the folder run in every template. They are
  recorded, and `haltwire restore` brings a file back.
- No template can switch off decoys, secret-leak checks, look-alike package
  checks, hook protection or the audit log.
- `--replace-policy` keeps the audit log. Rules you added yourself are not carried
  over. It is refused when the folder has a second reviewer.

Folders set up before 0.1.9 keep their policy and ask more often until you switch.

To change single rules, see [Set the rules](POLICY.md): common changes, who has to agree, and every setting.

## Block tools

Set the top-level `deny_tools` field in `.sandbox/policy.json` to a list of exact tool names, such as `["Write", "Bash"]`.
For Codex, Antigravity and Gemini shell calls, either `Bash` or `PowerShell` blocks both shells, and the host's original tool name also works.

## Change the policy by hand

You can edit `.sandbox/policy.json` yourself. **Stricter** settings count from the next tool call.
**Looser** ones don't count until you agree, because a test or build script that already runs in
your project could have written them:

```bash
haltwire policy accept     # shows what became looser and asks you; for a folder without policy versions
haltwire policy restore    # undoes changes that were made outside haltwire
```

haltwire keeps the policy you accepted last in your key home, outside the project. `haltwire init`
starts policy versions, and then a second reviewer has to agree to a looser policy
(`haltwire policy propose`). `haltwire status` and `haltwire doctor` tell you about a changed file.
A program that deliberately changes the key home of your own user account is not stopped by this.

## Block files from being read

Add the files to `read.deny_globs` in `.sandbox/policy.json`. It works from the next tool call:

```json
"read": { "allow_prefixes": [], "deny_globs": [".env", "*.pem", "secrets/**"] }
```

- A name without `/` counts at any depth. A path with `/` counts from the project folder.
- The agent's file tools, shell commands and MCP tools that name such a file are refused (`READ_DENIED`), under any spelling and through links.
- The list is empty by default. Before 0.1.10 the setting was accepted but did nothing.
- Even with an empty list, haltwire protects its private copies, diffs, prompts, logs and approval data. It adds `.gitignore` and `.ignore` rules inside the private folders so searches that respect those rules skip them. `Glob` can still show file names, but it does not return file contents. The policy file remains visible.
- **Limits:** a search or `git diff` over the whole project, or over a folder further up, can still show a line from a blocked file, and a command you approve can read anything.

## Pop-up notifications

When an action waits for you, haltwire sends a desktop pop-up so you do not
have to keep `watch` in the foreground. A burst of requests replaces the last
pop-up and shows the count; the sound plays at most once every few seconds.

On Windows a click on the pop-up opens `haltwire watch --all` at that question.
The click never approves anything: you still read the question and press a key.
It works after you have started `haltwire watch --all` once, because that
connects the click for your Windows user. `haltwire notify off` takes it away.

A question in Claude's own window gets a pop-up only when it is still open
after some seconds without a key press. Projects set up before 0.2.0 get it at
once until you run `haltwire init` there again.

```bash
haltwire notify on       # pop-up with sound (default)
haltwire notify silent   # pop-up without sound
haltwire notify off      # no pop-up
haltwire notify test     # send one test pop-up
```

The `m` key in `watch` cycles through the same modes. The `HALTWIRE_NOTIFY`
environment variable overrides the saved setting for one process.

No pop-up on Windows? `haltwire notify status` tells you if Windows has
notifications turned off.

## Approve in the Claude window

In a new folder, an ordinary hold (a shell command, a web page, an MCP call)
is answered in Claude Code itself: Claude shows its own Yes/No prompt with
haltwire's reason, so you do not switch windows.

These always wait in `haltwire watch`: look-alike packages, calls after decoy
or injected content was read, AI judge flags, money movement, policy clauses,
production, critical risk and anything that needs two reviewers. So does
everything in `bypassPermissions`, `dontAsk` and `claude -p`, and in subagents.

The trade-off: an answer in the Claude window is recorded in the audit log but
not signed, and Claude runs the command, not haltwire's broker.

```bash
haltwire native-prompt status
haltwire native-prompt off     # every hold goes to watch
haltwire native-prompt on
```

The `team` and `strict` templates and folders set up before 0.1.7 keep it off.
Working alone on an older folder? Switch it to the `solo` template:
`haltwire init --preset solo --replace-policy`.

## AI judge (optional)

The Gemini intent judge compares each shell, write and network call with the task you gave the agent, and holds anything that does not fit. It is off by default and uses your own key.

```bash
haltwire watch     # press k, paste the key, then j
# or: set GEMINI_API_KEY in the agent's environment, then
haltwire ai on
haltwire ai status
```

A key set with `k` is stored per user, outside every repo, readable only by you, and the agent is denied access to it. Secrets and decoy values are scrubbed from the prompt before anything is sent. On timeout or error the judge adds nothing, and the rules still apply.

## What haltwire signs

`haltwire verify .` checks each session’s record hashes, sequence numbers and links. It does not verify signatures. Ordinary hook decisions, Claude’s native approval prompts and session seals are unsigned. To detect a removed tail or a rewritten chain, save the head hash separately and compare it with `haltwire verify . --expect-head SESSION=HASH` for the same snapshot.

- **Completed requests.** The approval queue attempts to sign each result in `.sandbox/escalations/done/`, including approvals, denials, refusals and tool grants. If signing fails, the result can still be saved unsigned. Dual control also signs each reviewer’s approval of the request ID, command and fingerprint, with their reviewer ID, decision and approval time. For command requests the fingerprint binds the working folder and script binding.
- **Special audit events.** The `tripwire_stop`, `unfreeze` and `ai_explanation` writers sign selected fields before appending the event. For example, the unfreeze signature covers the reviewer ID. It leaves the timestamp and freeze reason outside the signature. The AI explanation text is also outside the signature.
- **Policy and evidence.** Versioned policy proposals and approvals have their own signatures. An exported evidence pack has a signed manifest. Use `haltwire verify-evidence evidence.zip --exporter-key KEY` with a separately trusted exporter key to check the pack and its decision signatures.

The current Ed25519 record signature covers only `request_id`, `identity`, `command`, `path`, `url`, `trigger`, `reason_code`, `policy_version`, `decision`, `state`, `reviewer_id`, `exit_code`, `fingerprint` and `approvals`. Missing fields are signed as null. Command output and the event name are outside this field list.

### After an audit error

Run `haltwire verify .` and compare the affected session with any saved head hash or evidence pack. A torn final write is preserved as base64 in `torn_bytes_b64` on an `audit_tail_recovered` record. Verification checks the later records and still reports the tear with a failing exit code. A complete record with an invalid hash stops further appends.

After investigating, remove only `.sandbox/state/audit_error.txt` to acknowledge the warning in `watch` and `status`. This leaves the audit evidence and verification result intact. A lock timeout warning clears automatically on the next successful write or after one minute.

## Frozen? Unfreeze

In `watch`, press `u` and type your reviewer id (`init` pinned your OS user name). From the command line:

```bash
haltwire status .
haltwire unfreeze . --reviewer <your-id>
```

Only a reviewer with a pinned signing key can unfreeze. That key lives outside the project, where the agent cannot read it, so the agent cannot unfreeze itself. Each unfreeze requires a signature from the pinned reviewer. For a folder set up before 0.1.5, pin yourself once with `haltwire keys pin <your-id>`.

## Codex

Run `haltwire init` in your project, then connect Codex in one of two ways:

```bash
haltwire init --global          # once, as administrator (sudo): every project, Claude Code too
haltwire init --codex-hooks     # this project only
```

With `--codex-hooks`, Codex ignores haltwire without a warning until you trust
the project and then the hook (`/hooks` in Codex). `--global` needs no
trust step. `haltwire status .` shows which one is active.

Holds for Codex are answered in `haltwire watch`. Before you remove haltwire,
run `haltwire uninstall --global` as administrator: Codex stops every
tool call when the hook can't start. Details and limits: [docs/CODEX.md](CODEX.md).

## One installation for all projects

`haltwire init --global`, run once as administrator (macOS and Linux: with `sudo`), installs one hook for Claude Code and Codex on the whole computer.

| | Per project (`init`) | Whole computer (`init --global`) |
|---|---|---|
| Who can remove it | you, or a program that runs as you | only an administrator |
| A folder you never set up | not checked | checked with the rules of the template `solo` |
| Codex | needs `--codex-hooks` and a trust step | included, no trust step |
| Python | your own | its own copy in a protected folder |

`haltwire init` in a project is still worth it: it adds the bait files and lets you choose the rules. Run it without administrator rights. A project that already contains haltwire data from somebody else, for example after `git clone`, is refused until you have looked at it with `haltwire init`.

On macOS and Linux `sudo` often doesn't find haltwire. This works: `sudo "$(command -v haltwire)" init --global`. To see that everything is in order:

```bash
haltwire doctor --live
```

The files are in `C:\Program Files\haltwire`, `/Library/Application Support/haltwire` (macOS) or `/opt/haltwire` (Linux). To update, run `haltwire init --global` again with the new version; the previous one stays there for a [repair](#repair).

If your Python comes from the Microsoft Store, Windows hides its files from other programs. haltwire notices that and moves its own files to the normal place the next time you run a command. If it can't, it says so and tells you what to do.

## Repair

haltwire is built to fail closed: if the hook is damaged, agents are stopped, not let through. You then see a message like this in every session, and `haltwire status` says `not covered`:

```text
haltwire failed. Ask an administrator to run ...repair.ps1 repair.
```

**Machine-wide hook.** Open a terminal as administrator and run the repair script. It works even if Python or haltwire itself is broken.

```powershell
# Windows
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\haltwire\repair.ps1" repair
```

```bash
# macOS
sudo /bin/sh "/Library/Application Support/haltwire/repair.sh" repair
# Linux
sudo /bin/sh /opt/haltwire/repair.sh repair
```

It restores a damaged launcher and goes back to the previous version if there is one. Then start a new agent session and let it read a file. Your projects, rules and logs are not touched.

**Still blocked?** Use the same command with `uninstall` instead of `repair`. It removes the machine-wide hook without needing haltwire, and asks before it does. After that the agents run **without protection** until you install it again.

**Project hook.** Run `haltwire init` in the folder again. It rewrites the hook and keeps your rules and the log.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | refused, nothing was changed |
| 2 | wrong arguments |
| 3 | something was changed, but you still have to do what the message says |

## Badge in Claude Code

`haltwire badge on` shows haltwire's state at the bottom of Claude Code. It needs the [machine-wide hook](#one-installation-for-all-projects), but no administrator rights.

| You see | Meaning |
|---|---|
| `[FLINCH solo] 0 pending · 0 blocked` | protected with the template `solo`. The numbers are open questions, and refusals in this session |
| `... WAITING` | a question is waiting for you in `haltwire watch` |
| `[FLINCH FROZEN]` | the project is [frozen](#frozen-unfreeze) |
| `[FLINCH ?]` | the state is not known. Run `haltwire doctor` |

No badge at all? Then haltwire was removed, the badge is off, or the project has a status line of its own. If you already have another status line, haltwire leaves it alone and shows you how to combine the two.

## Move a project to the machine-wide hook

`haltwire init --global` (as administrator) installs one hook for all projects. It ends with a list of
the projects that still have their own older hook. Run `haltwire init` in each of them, without
administrator rights. haltwire first reads the complete machine-wide hook. Only if it is in order does it
take its own entries out of `.claude/settings.local.json`, `.claude/settings.json` and
`.codex/hooks.json`. Other hooks, settings, the policy, approvals and the audit log stay as they are.
Do not edit settings files during the move.

- If the machine-wide hook has any fault, the project hook stays and `init` says why.
- Close all agent sessions in the project and its worktrees first. A session that was opened before the
  machine-wide hook was installed may not have loaded it, and would run without any check. `init` shows
  when the hook was installed and asks. Without a yes, both hooks stay.
- If a settings file is in version control, `init` asks about it too, because other people may rely on
  that hook.
- `haltwire init --yes` answers both questions with yes. Use it only after closing the sessions. Without a
  terminal it is the only way to remove the old hooks.
- `haltwire uninstall --global` first names the projects that would be left without a hook. To protect
  one again, run `haltwire init` in it afterwards.

## Check protection

Run `haltwire doctor [folder]` even before setup. It looks for Claude Code, Codex,
Gemini, Antigravity and OpenCode on PATH outside the project. The default check
reads local settings and tests haltwire's hook with one allowed and one blocked
read in a disposable folder. It checks Claude's version but sends no prompts.
“Covered” offline means the wiring and hook passed. For a Codex project hook,
the status stays unknown even after a successful probe. Trust the project
in Codex, then review and trust the exact hook in `/hooks`. Only a verified,
locked machine hook can pass the Codex check.

Each agent gets one line, the same that `init` and `status` print. Below it are
only the things that are not covered or not known, such as the desktop app or
unattended runs. haltwire never counts unknown as covered. The full list, and what
each name in `--json` means, is in [docs/COVERAGE.md](COVERAGE.md).

`haltwire doctor --live` also asks configured agents to read two harmless files
in a fresh temporary project. This uses your account and quota. The check
requires evidence of both calls. If the agent skips untrusted hooks in a new
folder, the live check fails. It does not grant trust or change your project.

Use `--json` for scripts. Exit 0 means all detected supported agents passed
(including when none were found), 1 means protection is missing and 2 means
coverage is unknown. An executable skipped as unsafe counts as unknown. A failure takes priority over unknown. OpenCode is
informational until its integration ships.

## Useful commands

```bash
haltwire status .          # policy, frozen or not, anything pending
haltwire verify .          # check record hashes and links
haltwire explain <id>      # why a call was held or denied
haltwire changes .         # files the agent modified or deleted
haltwire restore <file> .  # put a file back
haltwire doctor .          # check the hooks are wired correctly
```

All commands with a short explanation: [COMMANDS.md](COMMANDS.md). The CLI is also installed as `sandbox`. Both names run the same commands.

To send alerts to Slack, Teams or Google Chat, set `SANDBOX_ALERT_WEBHOOK` to the incoming-webhook URL. Google Chat webhooks get a formatted card.

## Install options

```bash
npx haltwire init                            # from npm (recommended)
npx github:Boredem125/haltwire init          # straight from GitHub
uv tool install git+https://github.com/Boredem125/haltwire@v0.2.0   # without Node
```

The npx launcher is a small Node.js script with no dependencies. It finds `uv` (or `pipx`) and installs the Python package from the matching git tag. If neither is found, it prints the one-line install command for your OS. `--install-uv` lets it install uv for you (it asks first). `HALTWIRE_REF` overrides the git ref.

From source:

```bash
git clone https://github.com/Boredem125/haltwire && cd haltwire
pip install -e ".[dev]"
pytest
```

More: [GETTING_STARTED.md](../GETTING_STARTED.md) · [SECURITY.md](../SECURITY.md)

## Free and team editions

Everything in this repo is free and MIT licensed: one developer, run locally, your own Gemini key. Team features (SSO, centrally signed policy, a shared approval inbox, fleet-wide audit and compliance evidence, a managed AI judge) are a separate commercial edition.

## Arena demo

The arena is an interactive red-team demo of the same checks stopping live attacks.

```bash
pip install -e ".[arena]"
cp deploy/.env.example deploy/.env   # add GEMINI_API_KEY, GOOGLE_CHAT_WEBHOOK, ...
python -m arena.server               # http://localhost:8133
```

## Security of haltwire itself

CI runs Semgrep, Gitleaks and Trivy on every push, with a severity gate. Hooks run in exec form (no shell), and they fail closed. See [SECURITY.md](../SECURITY.md) to report a problem.

## Licence

[MIT](../LICENSE)
