# Worktrees and session pins in 0.2.0

Step 2 exposes an opt-in Python interface in `sandbox.connector.sessions`.
No installed hook switches to this interface in this step. Pass trusted host
events to `resolve_event(agent, payload)`. Use `await pre_tool_use(agent, payload)`
for a tool check. This returns the existing normalized hook decision.
`workspace.resolve_session(path)` is the lower-level project resolver. Calling
it with a tool's working directory would discard the launch binding.

| Host | Session key | Source of the launch directory |
| --- | --- | --- |
| Claude | `session_id` | `CLAUDE_PROJECT_DIR` on the first parent event, checked on later events |
| Codex | `session_id` | `cwd` on a parent `SessionStart` only |

Both hosts must supply a valid absolute `cwd`. A tool's `cwd` can change.
A missing or contradictory launch, replaced folder, missing session ID or
invalid pin causes refusal. A parent start with `startup`, `resume`, `clear`
or `fork` starts a fresh generation without remembered approvals or a task.
`compact` requires a pin and preserves that generation. A host reusing the
same ID and folder without reporting a restart is indistinguishable from
a continuing session. Codex child calls use the parent session ID, including
internal calls that have no start event. An agent ID identifies a child and
cannot establish a pin.

The launch policy stays in force. The resolver also checks the working
directory and named file targets. A destination requiring independent
review can refuse the call. The broker checks the approved directory and
its filesystem identity before execution. These checks can use only paths
visible in hook input. They cannot predict every effect of an arbitrary program.

## Project state

A linked checkout must pass local ownership, directory, common repository
and backlink checks. The resolver runs no Git commands. A valid checkout
whose main project has no haltwire data gets isolated automatic `solo`
state. A later session joins once the main project is known. An existing
session retains its original policy source. A checkout with its own
`.sandbox` requires review via `haltwire init`. After review it retains
its own policy and reviewer keys, until a person runs
`haltwire init --adopt-main` there.

A `.sandbox` directory covers nested repositories and submodules below it.
Only a verified linked worktree is a project boundary. A bare-repository
worktree, submodule worktree or `--separate-git-dir` worktree whose
existing links are consistent (the `gitdir` file in the administration
directory points back to the worktree's `.git` file; any `commondir`
resolves to an existing plain directory) is treated as a separate project.
When the links are inconsistent (the `.git` file was copied from one
worktree to another folder, or the target was removed), `inspect` raises
to prevent session creation from a forged or stale layout.

A reviewed project that never joined a worktree group keeps working when
its Git metadata is broken (main repository moved, bare or inaccessible).
CLI commands such as `status`, `watch` and `unfreeze` use the local
`.sandbox` data. A project that did join a group still opens in `status`,
which shows the Git problem and the freeze state (or says the freeze
state is unknown when the group cannot be read). Approve is refused until
the Git problem is resolved. The same applies to a joined automatic
worktree: `status` shows the problem instead of "No .sandbox/ found".

A joined worktree whose `.git` file is retargeted to a non-standard
layout (such as a submodule directory) is refused for new sessions and
shows the problem in `status`. This prevents a joined checkout from
escaping to a fresh solo session with a looser policy.

Own damaged registration records (the project's own `.json` file in the
worktree registry, or `main.json` in the family group) raise a clear
`WorkspaceError` naming the damaged file and the repair action, not a
bare `JSONDecodeError`. Damaged records belonging to other projects are
skipped when listing group members. The count and file names of skipped
records are reported in `status`. When skipped records could belong to
the current group, `status` and the unfreeze confirmation say the list
of affected folders may be incomplete.

`haltwire init` on a damaged registration writes the new record atomically
under the membership lock in the same run. The worktree never reads as
not frozen between the old record being removed and the new one being
written.

`haltwire init` on a worktree that now points to a different main project
re-registers the worktree under the new main, under the lock. If the old
group is frozen or its freeze state is unknown, init refuses with a
message to unfreeze there first. This prevents using re-pointing as a
way out of a freeze.

On Windows, the ownership check accepts the Administrators group
(S-1-5-32-544) as owner when the current process token is a member of
that group, matching Git's own behaviour. When ownership still fails, the
error message names the cause and the fix (`takeown`).

When `inspect` fails for a `.git` file and no `.sandbox` above covers
the folder, `resolve_session` calls `inspect` again in the automatic
flow; the resulting `WorkspaceError` prevents a solo session from being
created.

Joined automatic checkouts share the main policy and reviewer rules. All
joined checkouts share a freeze. Use `haltwire status` to check the policy
source and affected paths. Clearing a group freeze requires confirmation
of the listed paths and a signed review. A change during confirmation
requires a new review. Unfreeze clears the local flag in each member's
state directory as well as the shared group flag and the legacy base flag.
The review includes the initiating checkout's canary taint. A new or changed
taint stays for another review. A signed receipt records a successful taint
removal after every member has been checked.

Freeze-generation files are never deleted by unfreeze, so scope() always
detects that a freeze happened and old approvals never become valid again.

## Freeze resilience

A freeze writes the local flag first (state_dir/quarantine.json), then
the freeze-generation file (state_dir/freeze-generation, so scope()
detects the change even for a solo project), then the legacy flag
(base/tripwire_stop), then the group flag without the lock (for immediate
sibling visibility), then the group flag again under the lock (so a
concurrent join or unfreeze cannot drop it). If the lock is contended,
the local flag is enough. If the registry or group folder is damaged, the
local flag is still written. The process raises only when no flag at all
could be written. The hook still denies the call in that case.

One function, freeze_state(layout), returns "frozen", "clear" or
"unknown". It checks the local flag, the group flag, the legacy flag
and the aside files left by an interrupted unfreeze. It uses lstat, not
is_file() or exists(), so permission errors are not hidden as absent.
Each location is checked as: flag, then aside, then flag again, so a
concurrent unfreeze that puts a flag back between the first two checks
cannot hide it from the reader.
Any flag present means "frozen". Any location that cannot be checked
with no flag found means "unknown". A project with a registration whose
group directory is missing is "unknown". is_quarantined(layout) returns
freeze_state(layout) != "clear", so every caller fails closed.

Every reader in src uses freeze_state or is_quarantined. No code in src
decides "not frozen" from quarantine_flag alone. In hook_eval, an unknown
state denies the same tools as frozen, with a reason that says the state
cannot be checked. approve() checks freeze_state before claiming anything
and returns refused for frozen or unknown.

Unfreeze works on a snapshot: before the person confirms, it records the
exact bytes of every flag (group flag, local flags of all members, legacy
flags). Under the lock, for each flag it renames it aside, compares the
bytes and deletes it only if they match. If a new freeze wrote different
bytes, the aside file is put back and unfreeze stops with a non-zero exit
saying a new freeze arrived. The group flag is cleared last, so an
interrupted unfreeze leaves the group frozen. If a process dies between
rename and delete, freeze_state recognises the aside name (.clearing
suffix) and returns "frozen".

The TUI unfreeze handles solo projects only. For a group it tells the
person to use the CLI. For an unknown state it refuses with a message.
Both the CLI and TUI use freeze_snapshot() and freeze_clear() in
worktrees.py and have no clearing code of their own.

scope() includes both the state_dir and group freeze-generation files,
so a worktree with its own old generation cannot ignore a freeze of the
group.

Init carries every freeze flag from earlier storage (the automatic base
and the base in the old registration) into the new .sandbox state before
recording trust. A re-pointed worktree with its own flag is allowed to
move and its freeze goes with it. A re-pointed worktree is refused if
the old group is frozen, unknown or missing. A damaged record is
replaced atomically under the lock; nothing is ever deleted first. Any
failure leaves the old record as it was and init exits non-zero.

Carried flags are removed as the last step of init, after trust.record
succeeds and the new .sandbox copy is in place. Init in a main project
updates the group main.json so the workspace identity stays current.

When a worktree has a healthy, joined record and its main project is
unreviewed or cannot be read, init leaves the record as it is, prints a
note with the real reason and exits zero. The freeze is preserved.

In status --json, when the freeze state is unknown, "frozen" is null and
"freeze_unknown" is true. When the state is known, "frozen" is true or
false and "freeze_unknown" is false.

approve() catches OSError from reviewers.lock and returns refused with a
clear message instead of letting the error escape.

State for each checkout includes its queue, audit, backup files and change
journal. Tasks, remembered decisions and prompt markers are scoped to the
session generation. Pending approvals are checked against the session,
checkout, policy revision, freeze generation and destination policies.
Recreating a linked checkout at an old path gives it a different data store.

Pins, request digests and membership records live under the protected key
home. Hook-mediated file and shell operations targeting that location are
denied. This is a hook boundary. An unrestricted process running with the
same OS credentials can still modify user-owned files.

## Calls in a worktree of the pinned session

An agent that starts in a project and creates a Git worktree can work in
it under the pinned policy. The destination check recognises a verified
linked worktree whose main project is the same as the pinned session's
policy owner. Such a worktree is a sibling: it uses the pinned policy,
the shared freeze and the pinned session's queue and audit. Classify
judges files and commands against the worktree root, so a file inside the
worktree is inside the project. A shell command whose working folder is
inside a sibling worktree is not refused as INVALID_CWD; it is classified
and, if it escalates, submitted to the pinned project's queue.

A registered worktree in the same group is also treated as a sibling.
An escalated call is held for a person instead of refused.

A worktree of a different known main project applies that project's
policy. If that policy denies the call or requires approval, the call is refused.

A worktree with its own reviewed .sandbox uses its own policy. An
unreviewed .sandbox is refused. These cases are unchanged.

The scope includes sibling worktree destinations with their tree
identity. An approval given in the main project does not carry to a
worktree call, and the reverse. A replaced worktree has a different
identity and invalidates old approvals.

Folders that are not verified worktrees stay outside the project. A call
that touches several destinations needs every one of them to allow it.

Protected files (.sandbox, .git/hooks, hook config) stay protected in
every worktree.

## Backups and restore in worktrees

Pre-edit snapshots of files in a sibling worktree are stored in the
pinned project's originals directory. The snapshot record includes the
worktree root and tree identity. When a backup is too large, the skipped
backup status names the worktree so a person can tell which checkout it
belongs to.

Run `haltwire restore <file> <worktree>` or `haltwire restore <file> <main>`
in your terminal. From the main project you can also give the full path
to a file in one of its verified worktrees.

Restore searches the group's backup stores for the newest intact snapshot
of that file in that checkout. Older snapshots without a checkout identity
can restore files only in the checkout that stored them.

Restore also checks the external stores of removed worktrees. Reusing a
worktree path keeps those stores searchable for backups of unchanged
checkouts. They still count toward the automatic backup limit. If a store
cannot be verified or read, or the removed worktree skipped the backup,
restore names the worktree and warns that a newer backup may be missing.
It continues with the other stores. An unreadable store or a skipped
latest backup in a live member still stops restore.

Use `--sha` to choose an indexed version of the same file. Restore checks
the Git links and checkout identity again before writing. Replacing the
worktree at the same path invalidates its old backups, even with `--sha`.
Restore refuses linked targets and redirected parent folders.

The broker refuses a record whose root does not match the pinned project.
Worktree commands set their root to the pinned project, so this check
holds. A record with a forged or stale root is refused with INVALID_CWD.

## Main project of a worktree session

A session that started in a worktree can work in the main project. The
scope stores both the main project identity (from main.json) and its
root. When checking an approval, the main project as it is now must
match the recorded identity and root. A replaced main project (different
workspace ID or different root) refuses the approval.

## A reviewed worktree adopts the main policy

Close the agents in the worktree and run `haltwire init --adopt-main` there.
The command lists what changes, marks settings that get less strict and asks
you to type `adopt`. From then on the worktree uses the policy and reviewers
of the main project, also when they change later.

- Approvals and remembered answers of the worktree end. Its old data is set
  aside in the key home. `restore` still finds old file versions there. This
  data doesn't count towards the 1 GiB limit for backups. Nothing deletes it.
- A freeze or a taint of the worktree stays.
- A session that was still open in the worktree is refused. Start a new one.
- If the computer stops halfway, the worktree has its old policy or the main
  one. The next session start or a second `haltwire init --adopt-main`
  completes it.

It is refused when the main project isn't reviewed, a registration is
damaged, something is frozen, a question or policy change is open, an agent
worked there in the past 10 minutes, or another reviewer would lose a say in
a less strict policy. The message names the next command.

It needs the machine-wide hook (`haltwire init --global`), because hooks in
the worktree's own agent settings need the worktree's own `.sandbox`. Remove
those with `haltwire uninstall --keep-data` first. Gemini and Antigravity
have no machine-wide hook, so a worktree that uses them keeps its own policy.

## Not tested with real agents yet

The machine-wide hook delivers `SessionStart` for Claude Code and Codex. Users of
the older Codex machine hook (0.1.8 to 0.1.12) need to run `haltwire init --global`
as administrator once. Startup, resume, clear, compact, fork, `codex exec`,
subagents and the desktop app still have to be checked live, and so do Claude's
launch, restart and directory changes.
