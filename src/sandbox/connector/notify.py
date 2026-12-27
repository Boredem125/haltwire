"""Desktop pop-up and sound when an action waits for a human.

Raised by whatever process creates the wait (hook or MCP server), so it works
with ``haltwire watch`` closed. Best effort: a missing notifier, a locked
screen or a mute never changes or delays the decision.

One pop-up per folder: a new one replaces the last and says how many requests
wait, so a burst does not stack up and no wait is silently skipped. The sound
is limited to one every few seconds.

Safety: the notifier is started by absolute path from a system directory (never
looked up on PATH, which the agent could influence), with a small environment.
The text is passed as data, never as code. It is scrubbed of secrets first,
because a desktop pop-up can be seen on a shared or recorded screen.

The setting is per user, not per folder: ``haltwire notify on|silent|off``, or
``HALTWIRE_NOTIFY`` for one process.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from sandbox.connector.layout import FolderLayout

MODES = ("on", "silent", "off")  # silent = pop-up without sound
SOUND_GAP_SECONDS = 3.0
_MAX_COMMAND = 110
_SETTING_FILE = "notify.json"

# What the notifier process needs to reach the desktop session; nothing else.
_KEEP_ENV = (
    "SystemRoot", "windir", "SystemDrive", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA",
    "APPDATA", "HOME", "USER", "LOGNAME", "LANG", "DISPLAY", "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
)

# Windows PowerShell's registered app id: a pop-up needs one, and haltwire has none.
_WINDOWS_APP = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"

# Single quotes only: the script goes through a Windows command line. The text
# comes from the environment and is added as XML text nodes, so it can't be code.
_WINDOWS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
$null = $t.Item(0).AppendChild($x.CreateTextNode($env:HALTWIRE_TITLE))
$null = $t.Item(1).AppendChild($x.CreateTextNode($env:HALTWIRE_BODY))
$a = $x.CreateElement('audio'); $a.SetAttribute('silent', 'true')
$null = $x.SelectSingleNode('/toast').AppendChild($a)
if ($env:HALTWIRE_LINK) {
  $x.DocumentElement.SetAttribute('activationType', 'protocol')
  $x.DocumentElement.SetAttribute('launch', $env:HALTWIRE_LINK)
}
$n = [Windows.UI.Notifications.ToastNotification]::new($x)
$n.Tag = $env:HALTWIRE_TAG; $n.Group = 'haltwire'
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show($n)
if ($env:HALTWIRE_SOUND -eq '1') {
  $w = Join-Path $env:SystemRoot 'Media\Windows Notify System Generic.wav'
  if (Test-Path $w) { (New-Object System.Media.SoundPlayer $w).PlaySync() }
  else { [System.Media.SystemSounds]::Exclamation.Play(); Start-Sleep -Milliseconds 900 }
}
"""

_MACOS_SCRIPT = (
    "on run argv",
    'if item 3 of argv is "1" then',
    'display notification (item 2 of argv) with title (item 1 of argv) sound name "Glass"',
    "else",
    "display notification (item 2 of argv) with title (item 1 of argv)",
    "end if",
    "end run",
)
_LINUX_SOUND = "/usr/share/sounds/freedesktop/stereo/message-new-instant.oga"


# ---------------------------------------------------------------------------
# the per-user setting
# ---------------------------------------------------------------------------

def _setting_path() -> Path | None:
    from sandbox.connector.keyhome import key_home_root

    root = key_home_root()
    return root / _SETTING_FILE if root is not None else None


def mode() -> str:
    """"on", "silent" or "off". ``HALTWIRE_NOTIFY`` wins over the saved setting."""
    env = os.environ.get("HALTWIRE_NOTIFY", "").strip().lower()
    if env in MODES:
        return env
    path = _setting_path()
    try:
        saved = json.loads(path.read_text(encoding="utf-8")).get("mode") if path else None
    except (OSError, ValueError, AttributeError):
        saved = None
    return saved if saved in MODES else "on"


def set_mode(new_mode: str) -> None:
    if new_mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    path = _setting_path()
    if path is None:
        raise OSError("no per-user directory to save the setting in")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mode": new_mode}), encoding="utf-8")


def blocked_by_system() -> str | None:
    """Why the desktop will not show our pop-up, or None if nothing known blocks it.

    Windows drops a pop-up without an error when notifications are off, so the
    human must be told somewhere else. The sound does not depend on this.
    """
    if sys.platform != "win32":
        return None
    import winreg

    base = r"Software\Microsoft\Windows\CurrentVersion"
    for key, name in ((rf"{base}\PushNotifications", "ToastEnabled"),
                      (rf"{base}\Notifications\Settings\{_WINDOWS_APP}", "Enabled")):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
                value = winreg.QueryValueEx(handle, name)[0]
        except OSError:
            continue  # not set: Windows shows notifications by default
        if value == 0:
            return ("Windows notifications are off, so no pop-up will show (the sound still plays). "
                    "Turn them on in Settings > System > Notifications.")
    return None


# ---------------------------------------------------------------------------
# the text
# ---------------------------------------------------------------------------

def _one_line(text: str, limit: int) -> str:
    flat = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def build_text(layout: FolderLayout, rec: dict[str, Any], waiting: int, where: str,
               click: bool = False) -> tuple[str, str]:
    """(title, body). *where* is "watch" or "agent": where the human decides. *click*: a click opens it."""
    from sandbox.connector.alerts import _mask_secrets
    from sandbox.connector.memory import agent_session_of
    from sandbox.connector.scrub import scrub_text

    title = f"haltwire: approval needed in {layout.root.name}"
    if waiting > 1:
        title += f" ({waiting} waiting)"
    what = str(rec.get("command") or rec.get("path") or rec.get("url") or rec.get("tool_name") or "")
    # Scrub the whole text before cutting it, so a cut can't hide half a secret
    # from the patterns. Always on, whatever output.scrub_secrets says.
    what = _mask_secrets(scrub_text(what))
    agent = rec.get("agent") or {}
    ident = rec.get("identity") or {}
    who = str(ident.get("agent_type") or agent.get("kind") or "agent")
    session = agent_session_of(rec)
    if session:
        who += f" session {session[:8]}"
    code = str(rec.get("reason_code") or (rec.get("trigger") or ["approval"])[0] or "approval")
    place = "Answer in the agent window, not in haltwire watch" if where == "agent" else (
        "Click to read it, or open haltwire watch --all" if click else "Open haltwire watch --all")
    body = f"[{code}] {_one_line(what, _MAX_COMMAND)}\n{_one_line(who, 60)}. {place}."
    return _one_line(title, 120), body


# ---------------------------------------------------------------------------
# sending
# ---------------------------------------------------------------------------

def _sound_due(layout: FolderLayout) -> bool:
    """True at most once every SOUND_GAP_SECONDS per folder (two processes can
    race here; the worst case is one extra sound)."""
    stamp = layout.state_dir / "notify_sound"
    try:
        # abs: the file clock can run slightly ahead of time.time()
        if abs(time.time() - stamp.stat().st_mtime) < SOUND_GAP_SECONDS:
            return False
    except OSError:
        pass
    try:
        stamp.write_text("", encoding="utf-8")
        os.utime(stamp)
    except OSError:
        pass
    return True


def _commands(title: str, body: str, sound: bool, tag: str,
              link: str = "") -> list[tuple[list[str], dict[str, str]]]:
    """[(argv, extra environment)] for this platform; empty if it has no notifier."""
    flag = "1" if sound else "0"
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        exe = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        if not os.path.isabs(exe) or not os.path.isfile(exe):
            return []
        return [([exe, "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_SCRIPT],
                 {"HALTWIRE_TITLE": title, "HALTWIRE_BODY": body,
                  "HALTWIRE_SOUND": flag, "HALTWIRE_TAG": tag, "HALTWIRE_LINK": link})]
    if sys.platform == "darwin":
        exe = "/usr/bin/osascript"
        if not os.path.isfile(exe):
            return []
        lines = [part for line in _MACOS_SCRIPT for part in ("-e", line)]
        # "--" ends the options, so text that starts with "-" stays text.
        return [([exe, *lines, "--", title, body, flag], {})]
    out: list[tuple[list[str], dict[str, str]]] = []
    if os.path.isfile("/usr/bin/notify-send"):
        out.append((["/usr/bin/notify-send", "--app-name=haltwire", "--urgency=critical",
                     f"--hint=string:x-canonical-private-synchronous:{tag}", "--", title,
                     # The body may be read as markup by some desktops.
                     body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")], {}))
        if sound and os.path.isfile("/usr/bin/paplay") and os.path.isfile(_LINUX_SOUND):
            out.append((["/usr/bin/paplay", _LINUX_SOUND], {}))
    return out


def _spawn(argv: list[str], extra_env: dict[str, str]) -> bool:
    """Start the notifier detached: the hook returns at once and the pop-up
    still shows after the hook process has gone."""
    env = {k: os.environ[k] for k in _KEEP_ENV if k in os.environ}
    env.update(extra_env)
    options: dict[str, Any] = {
        "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
        "env": env, "cwd": os.path.dirname(argv[0]), "close_fds": True,
    }
    if sys.platform != "win32":
        subprocess.Popen(argv, start_new_session=True, **options)  # noqa: S603
        return True
    flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    try:
        # Leave the agent's job object, which may be closed when the hook ends.
        subprocess.Popen(argv, creationflags=flags | subprocess.CREATE_BREAKAWAY_FROM_JOB,  # noqa: S603
                         **options)
    except OSError:
        subprocess.Popen(argv, creationflags=flags, **options)  # noqa: S603
    return True


def notify_wait(layout: FolderLayout, rec: dict[str, Any], where: str = "watch", waiting: int = 1) -> bool:
    """Tell the human that *rec* waits for them. Never raises; True if sent."""
    try:
        current = mode()
        if current == "off":
            return False
        if where == "watch":
            waiting = max(1, sum(1 for _ in layout.pending_dir.glob("*.json")))
        from sandbox.connector import open_link

        # Claude's own window can't be opened from here, so only the other questions get a link.
        link = open_link.link(rec.get("request_id")) if where == "watch" and open_link.ready() else ""
        title, body = build_text(layout, rec, waiting, where, bool(link))
        # A pop-up replaces only an older one that is answered in the same place.
        place = "" if where == "watch" else f"\0{where}\0{rec.get('asked_in', '')}"
        tag = hashlib.sha256(f"{layout.root}{place}".encode("utf-8")).hexdigest()[:16]
        sound = current == "on" and _sound_due(layout)
        sent = False
        for argv, extra_env in _commands(title, body, sound, tag, link):
            sent = _spawn(argv, extra_env) or sent
        return sent
    except Exception:  # noqa: BLE001 — a pop-up must never affect the decision
        return False
