# Set the rules

The rules of a project are in `.sandbox/policy.json`. Most people never open it: they pick a template and, now and then, allow one thing with a command.

**[Pick a template](#1-pick-a-template)** · **[Common changes](#2-common-changes)** · **[Who has to agree](#3-who-has-to-agree)** · **[Edit the file](#4-edit-the-file)** · **[Every setting](#every-setting)** · **[What no setting can switch off](#what-no-setting-can-switch-off)**

## 1. Pick a template

| You are | Template | It asks you |
|---|---|---|
| working alone | `solo` (default) | for tests and builds once per session; for installs, network, deletes, databases and `git push` every time |
| in a team | `team` | like `solo`, always in `haltwire watch`; database changes and deployments need two people |
| working on something delicate | `strict` | for everything except reading and editing files in the project |

```bash
haltwire init --preset team                      # a new project
haltwire init --preset strict --replace-policy   # a project that is already set up
```

The second command replaces your own rules and keeps the log. In a project with a second reviewer it is refused.

## 2. Common changes

| I want | Command |
|---|---|
| to see the rules | `haltwire policy show` |
| the agent to read a website without asking | `haltwire policy allow-host docs.python.org` (its subdomains count too) |
| one harmless command to run without asking | `haltwire policy allow-shell "^docker compose ps$"` |
| to be asked before the agent reads outside the project | `haltwire policy set-trigger read_outside escalate` |
| to forbid websites, search and MCP calls that aren't allowed by name | `haltwire policy set-trigger network deny` |
| to take back every "yes for this session" | `haltwire policy forget` |

`set-trigger` knows four kinds of steps and four answers:

| Step | At first | | Answer | Meaning |
|---|---|---|---|---|
| `shell` | `escalate` | | `allow` | runs |
| `network` | `escalate` | | `observe` | runs and is marked in the log |
| `write_outside` | `deny` | | `escalate` | a person is asked |
| `read_outside` | `observe` | | `deny` | refused |

> [!WARNING]
> A pattern for `allow-shell` is a permanent yes for everything it matches. `^kubectl` also allows `kubectl delete`. Write out the whole command and end it with `$`. Don't add test tools, package managers or anything that deploys: the agent can change what they run.

## 3. Who has to agree

A **stricter** rule counts at once. A **looser** one needs a yes, because a script in your project could have written it. Who gives that yes depends on how the project was set up:

| Set up with | A looser rule needs |
|---|---|
| `haltwire init` | a **second reviewer**. Your command makes a proposal, and the other person runs `haltwire policy approve-change <id> --reviewer <name>` |
| `haltwire init --no-versioning` | only you |

**You work alone and want to loosen rules?** Set up the project with `haltwire init --no-versioning`. You then lose the signed history of the rules and the second pair of eyes.

A project can't be switched later. You can only start again with `haltwire uninstall` and `haltwire init --no-versioning`. That **deletes the log, your rules and the saved copies of files** in `.sandbox`. Export the log first if you need it: `haltwire export-evidence --out evidence.zip`.

## 4. Edit the file

Some settings have no command. Open `.sandbox/policy.json`, change only the lines you need, and save. The agent can't edit this file.

Keep files secret, and protect files from being changed:

```json
{
  "read": { "deny_globs": [".env", "*.pem", "secrets/**"] },
  "write": { "deny_globs": ["migrations/**", ".github/**"] }
}
```

Switch off tools, and allow one MCP server:

```json
{
  "deny_tools": ["WebSearch"],
  "network": { "allow_mcp_servers": ["github"] }
}
```

Two people for deletes, deployments and database changes:

```json
{
  "dual_control": ["delete", "deploy", "database_change"]
}
```

Mark sensitive data. The first pattern that matches counts:

```json
{
  "classification": [
    { "pattern": "data/public/**", "level": "public" },
    { "pattern": "data/customers/**", "level": "restricted" }
  ]
}
```

Then check it:

```bash
haltwire status            # is the changed file in force?
haltwire policy accept     # agree to looser rules (projects without versions)
haltwire policy propose .sandbox/policy.json --reason "..."   # or propose them (projects with versions)
haltwire policy restore    # undo what you changed in the file
```

A file with a typing mistake is never used as a looser policy.

## Every setting

A dot means one level down: `read.deny_globs` is `"read": { "deny_globs": [...] }`.

### What runs, what asks

| Setting | Default | What it does |
|---|---|---|
| `triggers.shell` | `"escalate"` | commands that no other rule covers |
| `triggers.network` | `"escalate"` | websites, web search and MCP tools |
| `triggers.write_outside` | `"deny"` | writing outside the project |
| `triggers.read_outside` | `"observe"` | reading outside the project |
| `unknown_tool_action` | `"allow"` | tools of the agent that haltwire doesn't know, such as to-do lists |
| `deny_tools` | `[]` | tools that are always refused, by exact name |
| `dual_control` | `[]` | steps that need two people: `delete`, `deploy`, `database_change`, `privilege`, `package_install`, `network`, `overwrite_shell_cfg`, `download_exec`, `exfiltration` |
| `shell.allow_patterns` | reading commands | commands that run without a question (regular expressions) |
| `shell.deny_patterns` | `.sandbox` | commands that are always refused (regular expressions) |
| `shell.quiet` | from the template | groups of harmless commands: `inspect`, `git_local`, `files` |
| `shell.session_tools` | from the template | one yes for a test or build tool counts for the session |
| `shell.allow_runners` | `[]` | `pytest`, `npm`, `pnpm` or `yarn` tests without any question. Counts only with a second reviewer |
| `native_prompt` | from the template | ordinary questions appear in Claude's window. Use `haltwire native-prompt` |
| `auto_allow` | `false` | haltwire's yes also skips the agent's own question |
| `escalation_timeout_seconds` | `300` | how long the agent waits for you. Values over 55 count as 55. The question stays open afterwards |

### Files and network

| Setting | Default | What it does |
|---|---|---|
| `read.deny_globs` | `[]` | files the agent may not read: [details and limits](GUIDE.md#block-files-from-being-read) |
| `read.allow_prefixes` | `[]` | folders outside the project that may be read without a question |
| `write.deny_globs` | hook and Git files | files in the project the agent may not change |
| `network.allow_hosts` | npm and PyPI | websites the agent may read. It doesn't cover `curl` and other commands |
| `network.allow_search` | `false` | web search without a question |
| `network.allow_mcp_servers` | `[]` | MCP servers without a question. Payments still ask |
| `classification` | `[]` | marks files as `public`, `internal`, `confidential` or `restricted`. Changing a restricted file asks you; sending out a confidential or restricted one needs two people |
| `environment` | `null` | `dev`, `staging` or `prod`. In `prod` more is logged, and two people are needed sooner |

### Safety nets

| Setting | Default | What it does |
|---|---|---|
| `canary_taint.hard_deny_payload` | `true` | after a bait file was read, sending data out is refused |
| `canary_taint.strict` | `false` | after a bait file was read, all network commands are refused |
| `governance.money_floor` | `true` | MCP calls that move money always ask. Switching it off needs a second reviewer |
| `limits.enabled` | `true` | stops an agent that runs in a loop |
| `limits.window_seconds` | `60` | the period the four limits count in |
| `limits.shell` | `30` | commands in that period |
| `limits.write` | `60` | file changes in that period |
| `limits.network` | `20` | network calls in that period |
| `limits.total` | `600` | all calls in that period |
| `intent.enabled` | `false` | the AI judge. Use `haltwire ai on` |
| `intent.timeout_seconds` | `12` | how long it may take, 10 to 20 |

### Reviewers

haltwire notices when somebody only clicks yes. That person must then give a reason, and a second person has to agree.

| Setting | Default | What it does |
|---|---|---|
| `keys.enrol` | `"first_use"` | `"explicit"`: only people added with `haltwire keys pin` may approve |
| `oversight.enabled` | `true` | watches how approvals are given |
| `oversight.window_minutes` | `10.0` | the period that counts |
| `oversight.burst_approvals` | `20` | this many approvals in that period are too many |
| `oversight.fast_seconds` | `5.0` | an approval within this time is "fast" |
| `oversight.fast_share` | `0.8` | this share of fast approvals is too high |
| `oversight.fast_min_approvals` | `8` | the share counts from this many approvals on |
| `oversight.require_reason` | `true` | ask for a reason then |
| `oversight.min_reason_chars` | `10` | how long the reason must be |
| `oversight.require_second_reviewer` | `true` | ask for a second person then |

### Log and alerts

| Setting | Default | What it does |
|---|---|---|
| `audit.log_allowed` | `true` | also log the steps that ran without a question |
| `audit.retention_days` | `90` | how long an ordinary session is kept |
| `audit.retention_days_reviewed` | `365` | the same, if a person decided something |
| `audit.retention_days_incident` | `2555` | the same, if something was refused |
| `alerts.enabled` | `true` | records alerts, and sends them to your chat if you set that up |
| `alerts.webhook_url_env` | `"SANDBOX_ALERT_WEBHOOK"` | name of the environment variable with the chat address |
| `alerts.timeout_seconds` | `2.0` | how long sending may take |
| `output.scrub_secrets` | `true` | removes passwords and keys from the log |
| `output.max_chars` | `20000` | longest output of a command that haltwire runs for the agent |

Old logs are deleted only when you run `haltwire retention --apply`.

### Experimental

For the [semantic commands](COMMANDS.md#experimental). They need an extra service.

| Setting | Default | What it does |
|---|---|---|
| `semantic.enabled` | `false` | looks for hidden instructions in what the agent reads |
| `semantic.url` | `"http://127.0.0.1:8321"` | address of the service |
| `semantic.api_key_env` | `"JEVOS_API_KEY"` | name of the environment variable with its key |
| `semantic.timeout_seconds` | `8.0` | how long it may take |
| `semantic.threshold` | `0.5` | how sure it must be |
| `semantic.screen_url` | `""` | a second, faster service that looks first |
| `semantic.screen_threshold` | `0.2` | how sure that one must be |
| `semantic.scan_tools` | web, files, shell, MCP | tools whose output is scanned |
| `semantic.max_scan_chars` | `6000` | how much of an output is scanned |
| `semantic.taint_ttl_seconds` | `900` | how long a finding makes haltwire ask more |
| `semantic.taint_escalates` | shell, network, writing outside | for which steps |
| `semantic.trusted_files` | `[]` | use `haltwire semantic trust` |
| `semantic.governance_policy` | `""` | use `haltwire governance use` |
| `semantic.student` | `true` | also use the small model in haltwire itself |

### Settings that do nothing

They are in the file, but changing them has no effect in this version. Don't rely on them.

| Setting | Default | Instead |
|---|---|---|
| `mode` | `"enforce"` | haltwire always enforces; there is no mode that only watches |
| `fail_mode` | `"closed"` | in doubt haltwire always stops the agent |
| `write.allow_prefixes` | `[]` | set `triggers.write_outside` |
| `shell.blocklist_action` | `"deny"` | dangerous commands are always refused |
| `shell.exec_timeout_seconds` | `120` | the limit is always 120 seconds |
| `scan.ignore_dirs` | build folders | fixed |
| `scan.max_file_bytes` | `10485760` | fixed at 10 MB |
| `scan.preserve_originals` | `true` | copies are always kept |
| `version` | `1` | number of the file format |
| `preset` | from the template | only a label. Use `haltwire init --preset` |

## What no setting can switch off

- the bait files that `init` planted, and the freeze after one was sent out
- the checks for leaked secrets and look-alike package names
- the protection of `.sandbox`, `.git`, the hook files and the signing keys
- the rule that an agent can't approve its own steps
- the log

Every command for the rules: [All commands](COMMANDS.md#the-rules).
