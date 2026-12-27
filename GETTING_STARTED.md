# Getting Started

How to run haltwire from its source code. To just use it, follow the [README](README.md): `npx haltwire init` is all you need. Every command is explained in [docs/COMMANDS.md](docs/COMMANDS.md).

## What you need first

- **Python 3.12 or newer** — check with `python --version`
  (Windows: install from [python.org](https://www.python.org/downloads/) and tick "Add Python to PATH")
- **Git** — to clone the repo
- An AI agent you already use -- **Claude Code** is the smoothest fit (full hooks). Codex CLI has hooks too (see docs/CODEX.md). Cursor and Windsurf are covered only through haltwire's MCP tools; their built-in shell and file tools are not intercepted by MCP alone

## 1. Get the code

```bash
git clone https://github.com/Boredem125/haltwire.git
cd haltwire
```

## 2. Create a virtual environment (recommended)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python -m venv .venv
source .venv/bin/activate
```

## 3. Install it

```bash
python -m pip install -e ".[dev]"
```

This installs the package and gives you three commands: `haltwire`, `sandbox` and `sandbox-mcp`. Both `haltwire` and `sandbox` work identically.

## 4. Check it works

```bash
sandbox --help
python -m pytest -q
```

You should see the command help and the test suite passing.

---

## Using the connector on a real project

The connector plugs into **any folder** where you run an AI agent. Say your
project is at `C:\Users\you\myproject`:

### Step 1 — initialize the sandbox in that folder

```bash
cd C:\Users\you\myproject
sandbox init .
```

This creates a `.sandbox/` folder, installs the Claude Code hooks, and writes
an `.mcp.json`. It does **not** touch your code.

### Step 2 — open a terminal to approve requests

Keep this running in its own terminal window:

```bash
sandbox watch .
```

This is where you (the human) approve or deny anything the agent tries that
needs privilege.

### Step 3 — run your agent as normal

In a **different** terminal, in the same folder:

```bash
claude
```

Now use Claude Code however you normally would. The difference:

- Everyday commands (`ls`, `grep`, `git add`, `git commit`) run without a question
- Tests and builds ask once per session
- Anything else (installing packages, running arbitrary shell) **asks first**: in
  the Claude window, or in your `sandbox watch` terminal for riskier steps
- In `watch` you press **`a`** to approve or **`d`** to deny — the command runs
  *outside* the agent, and its output is handed back so the agent keeps going
- Every file the agent modifies or deletes is saved and restorable

### Try it

Ask Claude: *"Run `whoami` and tell me who I am."*
→ Claude shows its own Yes/No question with haltwire's reason → say yes → Claude reports the result.

That's the whole loop.

---

## Handy commands

```bash
sandbox status .          # what's the policy, anything pending?
sandbox changes .         # what files did the agent modify/delete?
sandbox restore app.py .  # undo a change — restore the original
sandbox verify .          # check the audit log hasn't been tampered with
sandbox policy show .      # see the current rules
sandbox uninstall .       # remove the connector (your code is untouched)
```

## Tuning what needs approval

Use the CLI or edit `.sandbox/policy.json`. A looser rule needs a second reviewer, unless you ran
`sandbox init --no-versioning`. All settings: [docs/POLICY.md](docs/POLICY.md).

```bash
# let a specific command run without asking
sandbox policy allow-shell "^docker compose ps$" .

# allow a website for fetches
sandbox policy allow-host api.github.com .

# make reads outside the folder require approval too (stricter)
sandbox policy set-trigger read_outside escalate .
```

---

## Using it with Cursor / Windsurf (instead of Claude Code)

Those speak **MCP**. When you run `sandbox init .` it writes an `.mcp.json`
already. In the agent, use the sandbox tools:

- `run_privileged("<command>", "<why>")` — run a privileged command, get output
- `request_path_access("<path>", "write", "<why>", "<content>")` — file ops outside the folder
- `fetch_url("<url>", "<why>")` — fetch a web page through the sandbox

You still keep `sandbox watch .` open to approve them.

**Important limitation:** MCP tools alone do not enforce checks on
everything the agent does. Each agent also has its own built-in shell and
file tools (Cursor's terminal, Windsurf's actions) that
are not intercepted by MCP. The MCP tools only govern work the agent
routes through them. For full coverage, the agent needs hooks that check
every tool call before it runs: today Claude Code, Antigravity (`--agy`) and
Codex CLI (docs/CODEX.md).

---

## Troubleshooting

- **`sandbox: command not found`** — your virtual environment isn't active.
  Re-run the activate command from step 2, or use `python -m sandbox.cli.main` instead.
- **`python` opens the Microsoft Store (Windows)** — Python isn't on PATH.
  Reinstall from python.org with "Add to PATH" ticked, or use the full path.
- **The agent's command just hangs** — it is waiting for you. Look for a question in
  the Claude window, or open `sandbox watch .` in another terminal.
- **Nothing gets intercepted** — make sure you ran `sandbox init .` *in the same
  folder* where the agent is running, and that you started the agent *after* init.

More: [README](README.md) · [Codex](docs/CODEX.md) · [SECURITY.md](SECURITY.md)

---

## Turn on the Gemini judge

The AI intent judge uses Gemini to flag suspicious tool calls. It only ever
**adds scrutiny** (escalate), never allows. It is off by default.

1. Set your Gemini API key before starting the agent:

   **PowerShell:**
   ```powershell
   $env:GEMINI_API_KEY="your-key-here"
   ```

   **Bash:**
   ```bash
   export GEMINI_API_KEY="your-key-here"
   ```

   Or press `k` in `haltwire watch` to set the key interactively.

2. Enable the judge:

   ```bash
   haltwire ai on
   ```

3. Check the status:

   ```bash
   haltwire ai status
   ```

**What it does:** When enabled, the judge reviews shell, write, and network
tool calls. If it flags one, the call is escalated to a human. On timeout or
error, the judge adds nothing (the deterministic rules still protect).

**Privacy:** Secrets (API keys, passwords, private keys) are scrubbed from the
prompt before anything is sent to Google. Canary values are masked. The judge
never sees raw credentials.

---

## Frozen? How to unfreeze

If the sandbox detects a tripwire violation (the agent accessed a planted canary
file or leaked a canary value), it quarantines the workspace. Every tool call
except reads is denied until a human unfreezes it.

> The CLI is installed as both `haltwire` and `sandbox`. All examples below
> work with either name.

**Check the status:**

```bash
haltwire status .
```

If you see `FROZEN: yes (tripwire)`, the workspace is quarantined.

**To unfreeze:**

1. You need a pinned reviewer key. Since 0.1.5, `haltwire init` pins the
   user who ran it (your OS user name; `init` prints it as `reviewer:`), so
   in `haltwire watch` you can press `u` and type that name. For a folder
   set up with an older version, or to add another reviewer, pin once:

   ```bash
   haltwire keys pin <your-reviewer-id>
   ```

   (Replace `<your-reviewer-id>` with your name or a short identifier,
   for example `haltwire keys pin alice`.)

2. Then unfreeze:

   ```bash
   haltwire unfreeze . --reviewer <your-reviewer-id>
   ```

   This writes a signed audit record proving who unfroze the workspace, then
   clears the quarantine flag and any canary taint.

   **Network calls asking for approval (`[CANARY_TAINT]`)?** A canary value
   appeared in earlier tool output. The sandbox escalates network calls to a
   human (one approval per call) until taint is cleared. Payload-carrying
   calls (curl -d, POST, scp, git push to non-origin) are hard-denied.
   Clear the taint:

   ```bash
   haltwire unfreeze . --reviewer <your-reviewer-id>
   ```

3. Verify the workspace is restored:

   ```bash
   haltwire status .
   ```

   The `FROZEN` line should no longer appear.

**Why does this need a pinned key?** The unfreeze is a privileged action that
clears a security hold. Requiring a pinned key means only a known human
reviewer (not the agent) can do it, and the action is non-repudiable.
