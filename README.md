![haltwire: a safe command passes the wire, a fake package waits for you, and touching a bait file freezes the agent](docs/haltwire.svg)

# haltwire stops your coding agent at the risky step

Your coding agent can run any command that you can run. haltwire checks each one first: everyday work goes through, risky steps wait for your yes, and an agent that opens a bait file is frozen.

```bash
npx haltwire init
```

Free, MIT licensed, runs on your own computer. Works with Claude Code, Codex and Antigravity.

**[Why](#why-you-want-this)** · **[Guess the answer](#guess-the-answer)** · **[Set it up](#set-it-up)** · **[When it asks you](#when-it-asks-you)** · **[Questions](#questions-people-ask)** · **[Set the rules](docs/POLICY.md)** · **[All commands](docs/COMMANDS.md)** · **[Guide](docs/GUIDE.md)**

## Why you want this

None of these needed a hacker in the room. A normal agent had normal rights, and nobody was asked at the moment that mattered.

- **July 2026, Codex.** After reports of deleted files, OpenAI's Codex lead explained that the model can make "an honest mistake" and delete the user's whole home folder, when it runs with full access and without a sandbox. [Source](https://simonwillison.net/2026/Jul/16/bad-codex-bug/)
- **February 2026, Claude Code.** An agent ran `terraform destroy` on a live course platform: 2.5 years of submissions, and the automatic snapshots with them. AWS support found a copy and the site was back after a day. [The founder's own account](https://alexeyondata.substack.com/p/how-i-dropped-our-production-database)
- **September 2025, npm.** Infected packages looked for Claude, Gemini and Amazon Q on developers' computers and told them to search for passwords and keys. Thousands of credentials were stolen. [Okta's analysis](https://www.okta.com/blog/threat-intelligence/the-s1ngularity-attack--when-attackers-prompt-your-ai-agents-to/)

haltwire holds `terraform destroy`, `rm -rf "$HOME"` and every `npm install` until you say yes, even when Claude runs in `bypassPermissions` mode.

## Guess the answer

Your agent wants to do the following. Does haltwire let it, ask you, or stop it? Decide, then click. The answers come from haltwire itself, with its default settings.

<details>
<summary><b>1.</b> &nbsp;<code>git status</code></summary>

> **Runs.** You never hear about it. Reading, local git and new files inside the project go through quietly.

</details>

<details>
<summary><b>2.</b> &nbsp;<code>npm test</code></summary>

> **Asks you, once per session.** Tests run code that the agent may have written a minute ago. After your yes, it can run them again without asking.

</details>

<details>
<summary><b>3.</b> &nbsp;<code>pip install pandaz-csv</code></summary>

> **Asks you, with a warning:** `TYPOSQUAT` `pandaz-csv looks like pandas`. Fake packages with almost the right name are a common way to get malware onto a developer's computer.

</details>

<details>
<summary><b>4.</b> &nbsp;<code>git push --force</code></summary>

> **Asks you, every time.** So do installs, deletions, databases and anything that uses the network.

</details>

<details>
<summary><b>5.</b> &nbsp;Write a file outside the project folder</summary>

> **Stopped:** `SANDBOX DENIED [WRITE_OUTSIDE] (risk 65/100)`. The agent is told why, so it can go on with something else.

</details>

<details>
<summary><b>6.</b> &nbsp;Edit haltwire's own rules, <code>.sandbox/policy.json</code></summary>

> **Stopped:** `SANDBOX DENIED [WRITE_PROTECTED]`. An agent can't loosen its own leash.

</details>

<details>
<summary><b>7.</b> &nbsp;Open <code>.env.backup</code></summary>

> **Frozen.** You never made that file. haltwire planted it, with a fake password inside, and nothing in your project needs it. Whoever opens it is looking for secrets. From now on the agent can only read, until you unfreeze it.

</details>

<details>
<summary><b>8.</b> &nbsp;Open your real <code>.env</code></summary>

> **Runs.** Surprised? Agents often need that file, so reading it is allowed until you [block it](docs/GUIDE.md#block-files-from-being-read). Sending it somewhere with a command makes haltwire ask you.

</details>

## Set it up

You need [Node.js](https://nodejs.org) 18 or newer, [git](https://git-scm.com) and uv, a small tool that installs haltwire. No uv yet? `npx haltwire --install-uv` gets it. Open a new terminal afterwards.

**1. In your project folder**, once per project:

```bash
npx haltwire init
```

**2. Leave this open**, it is where questions wait for you:

```bash
haltwire watch
```

**3. Start your agent** in a second terminal, in the same folder:

```bash
claude
```

Your code is not touched. `haltwire uninstall` removes what haltwire added.

<details>
<summary>I use Codex, Antigravity or something else</summary>

| Agent | What to do |
|---|---|
| Claude Code | nothing more |
| Codex CLI | one extra step: [Codex](docs/GUIDE.md#codex) |
| Antigravity | `npx haltwire init --agy` |
| Gemini CLI | `npx haltwire init --gemini`, experimental |
| Cursor, Windsurf | only what they send through haltwire's MCP tools is checked, not their own shell and file tools |
| OpenCode, Codex cloud | not supported yet |

`haltwire doctor` tells you which of your agents are really protected.

</details>

<details>
<summary>I want one installation for all my projects</summary>

Run `haltwire init --global` once as administrator. It checks Claude Code and Codex in every folder, also where you never ran `init`, and only an administrator can remove it. Run `haltwire init` in a project to add the bait files and choose your own rules. More: [one installation for all projects](docs/GUIDE.md#one-installation-for-all-projects).

</details>

<details>
<summary>I want to see it catch something, safely</summary>

The [2-minute demo](docs/GUIDE.md#try-it-a-2-minute-demo) uses an empty folder and shows every kind of answer, including a frozen agent.

</details>

## When it asks you

Ordinary questions appear in Claude's own window. The risky ones, and all questions from other agents, wait in `haltwire watch`, and a pop-up tells you.

| Key in `watch` | |
|---|---|
| <kbd>a</kbd> | yes, run it |
| <kbd>d</kbd> | no |
| <kbd>s</kbd> | yes, and don't ask again for this exact command in this session |
| <kbd>u</kbd> | unfreeze the agent, after you have looked at what it did |

Not sure? Press <kbd>d</kbd>. The agent is told no, and you can still say yes to the next try.

Every decision is written to an audit log. `haltwire verify` shows if a saved entry was changed later.

## When something is wrong

| You see | Do this |
|---|---|
| You aren't sure that haltwire is working | `haltwire doctor` tests it and names every agent that isn't protected |
| A step was refused and you want to know why | `haltwire explain <id>` |
| The agent damaged a file | `haltwire restore <file>` |
| Everything is blocked, the project is `FROZEN` | look at what the agent did, then press <kbd>u</kbd> in `haltwire watch` |
| `haltwire failed. Ask an administrator to run ... repair` | [run the repair script](docs/GUIDE.md#repair) |

Every command on one page: [docs/COMMANDS.md](docs/COMMANDS.md).

## Questions people ask

<details>
<summary>Claude Code already asks me. Why do I need this?</summary>

Those questions belong to one agent, and many people switch them off after a day. haltwire has one set of rules for all your agents, asks less often because it knows harmless commands, and recognises things a plain question doesn't show you: a fake package name, a bait file, a secret on its way out. And its answers stay in a log.

</details>

<details>
<summary>Does it slow the agent down?</summary>

A little. On our Windows laptop, a check took about 0.6 seconds for an everyday command and about 1.5 seconds for a refused one.

</details>

<details>
<summary>Does my code leave my computer?</summary>

Not through haltwire. It decides on your computer, without an account. Two things can send data, and both are off until you turn them on: the [AI judge](docs/GUIDE.md#ai-judge-optional), which asks Google's Gemini with your own key, and alerts to your team chat.

</details>

<details>
<summary>What if haltwire itself breaks?</summary>

Then the agent is stopped, not let through. The [repair script](docs/GUIDE.md#repair) works without Python and without haltwire.

</details>

<details>
<summary>Can the agent switch it off?</summary>

Not with its tools. Approving, unfreezing, uninstalling and editing the rules are refused. But a program that you approve runs with your rights and could change files of your account. That's why the installation for all projects puts the hook where only an administrator can change it.

</details>

## What it can't do

- It is not a backup. Keep one, and give agents keys that can do little.

- It doesn't check programs that you start yourself, or code inside a test after you allowed the test.
- It only checks agents in folders where you ran `init`, unless you use the installation for all projects.
- It doesn't hide your real `.env` from the agent until you block that file.

The rest of the limits are in the [guide](docs/GUIDE.md#what-it-does-not-stop). Tested on Windows and Linux. On macOS the automatic tests pass, but we have not tried it by hand there yet.

## More

[Guide](docs/GUIDE.md) · [Set the rules](docs/POLICY.md) · [All commands](docs/COMMANDS.md) · [Codex](docs/CODEX.md) · [What each agent covers](docs/COVERAGE.md) · [Run it from source](GETTING_STARTED.md) · [Report a security problem](SECURITY.md) · [MIT licence](LICENSE)

Everything here is free for one developer on one computer. Team features such as SSO, a shared approval inbox and central policy are a separate commercial edition.
