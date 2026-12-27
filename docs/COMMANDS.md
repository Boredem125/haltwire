# All commands

Every haltwire command on one page. `haltwire <command> --help` shows all options. `FOLDER` is your project folder; leave it out if you are already in it.

An agent can't run the commands that decide something, such as `approve`, `unfreeze`, `policy accept` or `uninstall`. They are for a person in their own terminal.

**Just starting?** You need four: `init`, `watch`, `status` and `doctor`.

## Set up and remove

| Command | What it does |
|---|---|
| `haltwire init [FOLDER]` | Sets up a project. Run it once per folder, and again after an update |
| `haltwire uninstall [FOLDER]` | Removes haltwire from a project. `--keep-data` leaves the log and the policy in place |

Useful options of `init`:

| Option | Use it for |
|---|---|
| `--preset solo`, `team` or `strict` | how often haltwire asks: [templates](GUIDE.md#policy-templates) |
| `--replace-policy` | switching a folder that already has a policy to a template |
| `--agy`, `--gemini`, `--codex-hooks` | Antigravity, Gemini CLI, or Codex in this project only |
| `--global` | one installation for all projects, as administrator: [machine-wide hook](GUIDE.md#one-installation-for-all-projects). `--only claude` or `--only codex` limits it to one agent |
| `--no-canaries` | leaving out the bait files |
| `--adopt-main` | a Git worktree that should use the policy of its main project |

`haltwire uninstall --global` removes the machine-wide hook again.

## Every day

| Command | What it does |
|---|---|
| `haltwire watch [FOLDER]` | The window where questions wait for you. `--all` shows all your projects, `--plain` works in simple terminals |
| `haltwire status [FOLDER]` | Is this folder protected, frozen, or waiting for you? |
| `haltwire approve ID` | Says yes to one question, without `watch` |
| `haltwire deny ID` | Says no. `--reason "..."` tells the agent why |
| `haltwire unfreeze [FOLDER]` | Releases a frozen project. Needs `--reviewer <your-id>` |
| `haltwire notify` | Shows the state of the pop-ups |
| `haltwire notify on` | Pop-ups with sound |
| `haltwire notify silent` | Pop-ups without sound |
| `haltwire notify off` | No pop-ups |
| `haltwire notify status` | Also says if Windows itself has notifications switched off |
| `haltwire notify test` | Sends one pop-up to try it |
| `haltwire badge` | Shows the state of the [badge](GUIDE.md#badge-in-claude-code) in Claude Code's status line |
| `haltwire badge on` | Shows the badge |
| `haltwire badge off` | Removes the badge |
| `haltwire native-prompt` | Shows where ordinary questions appear |
| `haltwire native-prompt on` | Ordinary questions appear in Claude's own window |
| `haltwire native-prompt off` | All questions wait in `watch` |
| `haltwire native-prompt status` | Same as `haltwire native-prompt` |

## Something is wrong

| Command | What it does |
|---|---|
| `haltwire doctor [FOLDER]` | Checks which agents are really protected. `--live` also asks the agents themselves and uses your quota: [more](GUIDE.md#check-protection) |
| `haltwire explain ID` | Why a step was held or refused |
| `haltwire changes [FOLDER]` | Files the agent changed or deleted |
| `haltwire restore FILE` | Brings a file back. `--dry-run` only shows what would happen |

An agent refuses every step and names `repair.ps1` or `repair.sh`? See [Repair](GUIDE.md#repair).

## The rules

With examples and every setting: [Set the rules](POLICY.md). After a normal `init`, a looser rule becomes a proposal that a second reviewer must approve.

| Command | What it does |
|---|---|
| `haltwire policy show` | The rules of this folder |
| `haltwire policy templates` | The ready-made templates |
| `haltwire policy set-trigger TRIGGER VERDICT` | Changes what happens for one kind of step, for example `read_outside escalate` |
| `haltwire policy allow-shell PATTERN` | Lets commands that match a pattern run without a question, always |
| `haltwire policy allow-host HOST` | Lets the agent read one website without a question |
| `haltwire policy forget` | Forgets every "yes for this session" |
| `haltwire policy accept` | Shows what became looser in a changed `policy.json`, and uses it if you agree |
| `haltwire policy restore` | Undoes changes that were made outside haltwire |
| `haltwire ai on` | Turns on the [AI judge](GUIDE.md#ai-judge-optional), with your own Gemini key |
| `haltwire ai off` | Turns it off |
| `haltwire ai status` | Is it on, and is there a key? |

Two people can share the responsibility for the rules. Then every change is proposed by one and approved by the other:

| Command | What it does |
|---|---|
| `haltwire policy baseline` | Starts change control in a folder without versions |
| `haltwire policy propose FILE` | Proposes a new version. Needs `--reason` |
| `haltwire policy changes` | Open proposals |
| `haltwire policy approve-change ID` | Applies a proposal. Not for the person who made it |
| `haltwire policy reject-change ID` | Closes a proposal without applying it. Needs `--reason` |
| `haltwire policy history` | Every version, who approved it and why |
| `haltwire policy diff A B` | The difference between two versions |

## Log and evidence

| Command | What it does |
|---|---|
| `haltwire logs [FOLDER]` | Recent decisions in plain text |
| `haltwire alerts [FOLDER]` | Recent refusals and warnings |
| `haltwire verify [FOLDER]` | Checks if a saved record was changed later: [what this proves](GUIDE.md#what-haltwire-signs) |
| `haltwire seal [FOLDER]` | Closes the log of the current session |
| `haltwire export-evidence [FOLDER]` | Packs decisions, approvals, logs and rules into one signed file for an auditor. Needs `--out` |
| `haltwire verify-evidence FILE` | Checks such a file, also on another computer |
| `haltwire oversight [FOLDER]` | How each reviewer decides: how many approvals, how fast |
| `haltwire retention [FOLDER]` | Lists logs that are past their storage period. `--apply` deletes them |
| `haltwire keys status` | Where your signing keys are |
| `haltwire keys pin ID` | Adds a reviewer who may unfreeze this folder |
| `haltwire keys purge-legacy` | Deletes old keys of early versions from the project folder |

## Experimental

These need an extra service (jev-os) that isn't part of haltwire. Leave them alone unless you run it.

| Command | What it does |
|---|---|
| `haltwire semantic enable` | Also scans text for hidden instructions |
| `haltwire semantic disable` | Turns that off |
| `haltwire semantic status` | Is it on, and does the service answer? |
| `haltwire semantic clear-taint` | Ends a warning after a person looked at the text |
| `haltwire semantic trust FILE` | Doesn't scan this file while it stays the same |
| `haltwire semantic untrust FILE` | Scans it again |
| `haltwire governance use FILE` | Applies written company rules to held commands |
| `haltwire governance list` | Shows these rules |
| `haltwire governance test` | Tries the rules on their own examples |

## Central server for teams (in development)

These commands talk to a central server for companies. It is not released, so they are of no use on a single computer yet.

| Command | What it does |
|---|---|
| `haltwire enroll` | Connects this computer to the server |
| `haltwire unenroll` | Disconnects it |
| `haltwire sync` | Exchanges questions and answers with the server |
| `haltwire serve` | Starts the local programming interface (API) |
| `haltwire signer link` | Connects your signing key to the server |
| `haltwire signer issue-code` | Creates a code for a new computer |
| `haltwire signer approve ID` | Approves a question from the server |
| `haltwire signer deny ID` | Refuses it |
| `haltwire signer propose-bundle` | Proposes rules for a project |
| `haltwire signer approve-change ID` | Approves such a proposal |
| `haltwire signer publish ID` | Publishes it |
| `haltwire signer genesis` | Creates the first list of trusted signers |
| `haltwire signer sign-registry` | Signs a new version of that list |

The CLI is also installed under the name `sandbox`. Both names do the same.
