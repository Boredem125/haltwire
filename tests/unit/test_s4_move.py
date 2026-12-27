"""haltwire init takes a project's own hooks out once the machine-wide hook checks it."""
import json
import os
import time
from pathlib import Path

import pytest

from sandbox.connector import codex_machine as cm
from sandbox.connector import install, machine_state, project_hooks, trust
from sandbox.connector import machine_install as mi
from sandbox.connector import machine_runtime as rt

from .s3_fixture import machine_tree  # noqa: F401
from .s4_move_fixture import CODEX, LOCAL, SHARED, place  # noqa: F401
from .test_s3_coverage import Place

CLOSED = "Are all agent sessions in this folder and its worktrees closed?"
EVENTS = {"PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart", "UserPromptSubmit", "Notification"}


def files(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_a_new_project_gets_no_hook_of_its_own(place):
    place.machine()
    out = place.init("--codex-hooks")
    assert not place.own() and not (place.root / LOCAL).exists() and not (place.root / CODEX).exists()
    assert out.count("no project hook is needed") == 2
    assert "Claude: covered. The machine-wide hook" in out and "Codex: covered. The machine-wide hook" in out
    assert (place.root / ".mcp.json").is_file()


def test_the_old_hooks_go_and_nothing_else(place):
    place.old("--gemini", "--agy")
    place.old(root=place.base / "other")
    assert place.own() == {LOCAL: EVENTS, CODEX: {"PreToolUse"}}
    (place.root / ".sandbox/state/note").write_text("mine")
    audit = place.layout().audit_dir
    before = files(place.root)
    log = {name: data for name, data in before.items() if (place.root / name).is_relative_to(audit)}
    place.machine()
    assert files(place.root) == before
    out = place.init("--yes")
    assert not place.own() and out.count("removed haltwire's old project hook") == 2
    after = files(place.root)
    kept = [".mcp.json", ".agents/hooks.json", ".gemini/settings.json", ".sandbox/workspace_id",
            ".sandbox/state/note", *(f".sandbox/hooks/{p}" for p in os.listdir(place.root / ".sandbox/hooks"))]
    assert ".sandbox/hooks/codex_pretooluse.py" in kept
    for name in map(str, map(Path, kept)):
        assert after[name] == before[name], name
    assert log and all(after[name].startswith(data) for name, data in log.items())
    assert place.own(place.base / "other")


def test_foreign_hooks_and_bytes_stay(place):
    """Two settings files, a foreign handler inside our group, odd spacing, and a BOM."""
    place.old()
    entry = json.loads((place.root / LOCAL).read_text())["hooks"]["PreToolUse"][0]
    ours = json.dumps(entry["hooks"][0])
    marker = f'"{install._MARKER}"'
    corp = '{"type":"command",  "command":"corp --log .sandbox/hooks/pretooluse.py now"}'
    text = ('\ufeff{\r\n\t"model" : "opus\\u00e9",\r\n "hooks":{ "PreToolUse":[%s{"matcher":"Bash","hooks":[ '
            + corp + ' ]}],\r\n"Stop":[ ],"PostToolUse":[{%s"matcher":"*", "hooks":[%s' + corp + ']}]%s} ,"z":[1 ,2]}\r\n')
    (place.root / SHARED).write_bytes((text % (
        "{%s:true,\"hooks\":[%s]},  " % (marker, ours), marker + ": true, ", ours + ", ",
        ', "SessionStart":[{"hooks":[%s]}]' % ours)).encode())
    codex = json.loads((place.root / CODEX).read_text())["hooks"]["PreToolUse"][0]["hooks"][0]
    codex_text = '{"description":"team",\n\n"hooks": {"PreToolUse": [{"hooks": [%s{"type":"command","command":"lint"}]}]}}'
    (place.root / CODEX).write_text(codex_text % (json.dumps(codex) + ","), encoding="utf-8")
    assert set(place.own()) == {LOCAL, SHARED, CODEX}
    place.machine()
    place.init("--yes")
    assert not (place.root / LOCAL).exists()
    assert (place.root / SHARED).read_bytes().decode() == text % ("", "", "", "")
    assert (place.root / CODEX).read_text(encoding="utf-8") == codex_text % ""
    assert not place.own()


@pytest.mark.parametrize("command, ours", [
    ('"C:\\\\Py thon\\\\python.exe" -I "D:\\\\a b\\\\.sandbox\\\\hooks\\\\pretooluse.py"', True),
    ("/usr/bin/python3 -I '/w/.sandbox/hooks/posttooluse.py'", True),
    ("python .sandbox/hooks/pretooluse.py", False),
    ("corp python .sandbox/hooks/pretooluse.py", False),
    ("python -I /w/.sandbox/hooks/pretooluse.py.bak", False),
    ("python -I /w/my.sandbox/hooks/pretooluse.py", False),
    ("python -m sandbox.sandbox_hook", False)])
def test_entries_without_our_marker(command, ours):
    """Claude Code or a person may have dropped the marker."""
    data = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": command.replace("\\\\", "\\")}]}]}}
    assert bool(project_hooks._entries("claude", data)) == ours


# --- when the machine-wide hook is not in order ----------------------------------------------

def damage(place, kind):
    root = rt.home() / "runtime"
    if kind == "saved launcher":  # only the complete check sees it
        next(root.iterdir()).joinpath("launcher.saved").write_text("changed")
        assert machine_state.claude() == machine_state.codex() == "locked"
    elif kind == "code":
        next(root.rglob("active.json")).unlink()
        assert machine_state.claude() == machine_state.codex() == "unlocked"
    elif kind == "rights":
        place.patch.setattr(cm, "_user_can_change", lambda p: p.name == "launcher.py")
    elif kind == "old version":
        place.patch.setattr(mi, "version", lambda p: "2.1.294")
        (place.root / ".codex/config.toml").write_text("[features]\nhooks = false\n")
    elif kind == "unknown version":
        place.patch.setattr(mi, "program", lambda name: None)
        (place.root / ".codex/config.toml").write_text("[features\n")


@pytest.mark.parametrize("kind", ["saved launcher", "code", "rights", "old version", "unknown version"])
def test_any_fault_keeps_the_project_hook(place, kind):
    place.old()
    place.machine()
    damage(place, kind)
    before = place.own()
    out = place.init()
    assert place.own() == before and set(before) == {LOCAL, CODEX}
    assert out.count("the project hook stays. The machine-wide hook can't replace it: ") == 2
    (place.root / LOCAL).unlink()
    (place.root / CODEX).unlink()
    place.old()
    assert place.own() == before


def test_an_old_codex_machine_hook_removes_nothing(place, monkeypatch):
    place.old()
    Place.old_hook(place)
    assert machine_state.codex() == "locked" and machine_state.verify("codex") == []
    out = place.init()
    assert set(place.own()) == {LOCAL, CODEX} and "0.1.8 to 0.1.12" in out and "init --global" in out
    (place.root / CODEX).unlink()
    place.old()
    assert CODEX in place.own()


def test_without_a_machine_hook_nothing_changes(place):
    place.old()
    before = place.own()
    out = place.init()
    assert place.own() == before and "project hook" not in out


def test_verify_runs_again_right_before_the_change(place, monkeypatch):
    place.old()
    place.machine()
    asked = []

    def verify(agent):
        asked.append(agent)
        return ["damaged since"] if asked.count(agent) > 1 else []

    monkeypatch.setattr(machine_state, "verify", verify)
    out = place.init("--yes")
    assert sorted(asked) == ["claude"] * 2 + ["codex"] * 2
    assert set(place.own()) == {LOCAL, CODEX} and out.count("damaged since") == 2


def test_a_hook_that_breaks_during_the_change_is_replaced(place, monkeypatch):
    place.old()
    place.machine()
    real = project_hooks.remove

    def remove(root, agent, name):
        real(root, agent, name)
        if agent == "codex":
            next(rt.home().rglob("active.json")).unlink()

    monkeypatch.setattr(project_hooks, "remove", remove)
    place.init("--yes")
    assert set(place.own()) == {CODEX}
    place.init()
    assert set(place.own()) == {LOCAL, CODEX}


# --- interrupted -----------------------------------------------------------------------------

@pytest.mark.parametrize("step", ["init_folder", "trust", "first", "second", "third"])
def test_a_crash_leaves_a_check_and_init_finishes_later(place, monkeypatch, step):
    place.old()
    (place.root / SHARED).write_bytes((place.root / LOCAL).read_bytes())
    place.machine()
    count = ["first", "second", "third"].index(step) if step in ("first", "second", "third") else 0
    real, done = project_hooks._swap, []

    def crash(*args, **kwargs):
        if step in ("init_folder", "trust") or len(done) == count:
            raise KeyboardInterrupt
        done.append(args[0])
        return real(*args)

    target = {"init_folder": (install, "init_folder"), "trust": (trust, "record")}.get(
        step, (project_hooks, "_swap"))
    with monkeypatch.context() as patch:
        patch.setattr(*target, crash)
        place.init("--yes", code=1)
    left = [LOCAL, SHARED, CODEX][count:]
    assert set(place.own()) == set(left)
    assert machine_state.verify("claude") == machine_state.verify("codex") == []
    assert not list(place.root.rglob(".haltwire-*"))
    place.init("--yes")
    assert not place.own()


def test_a_file_changed_at_the_same_moment_is_not_overwritten(place, monkeypatch):
    place.old()
    place.machine()
    real = project_hooks.cut

    def slow(text, paths):
        place.edit(LOCAL, lambda data: data.update(permissions={"allow": ["Read"]}))
        return real(text, paths)

    with monkeypatch.context() as patch:
        patch.setattr(project_hooks, "cut", slow)
        out = place.init("--no-mcp", "--yes")
    assert "changed at the same moment" in out and place.own()[LOCAL] == EVENTS
    place.init("--yes")
    assert json.loads((place.root / LOCAL).read_text()) == {"permissions": {"allow": ["Read"]}}


# --- sessions that are already open ------------------------------------------------------------

@pytest.mark.parametrize("terminal, answer", [(False, ""), (False, "y\ny\ny\n"), (True, "n\n"), (True, "\n"), (True, "")])
def test_open_sessions_keep_every_hook(place, monkeypatch, terminal, answer):
    """A session older than the machine-wide hook would lose its only check."""
    place.old()
    (place.root / SHARED).write_bytes((place.root / LOCAL).read_bytes())
    place.machine()
    for file in (mi.dropin(), cm.hooks_file()):
        os.utime(file, (1_700_000_000, 1_700_000_000))
    before = {name: (place.root / name).read_bytes() for name in (LOCAL, SHARED, CODEX)}
    monkeypatch.setattr(trust, "interactive", lambda: terminal)
    out = place.init(input=answer)
    assert before == {name: (place.root / name).read_bytes() for name in before}
    assert out.count(CLOSED) == terminal and "without any check" in out
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(1_700_000_000))
    assert f"Claude: {when}, Codex: {when}" in out
    assert "The project hooks stay" in out and "haltwire init again" in out and "haltwire init --yes" in out
    assert "removed" not in out


def test_one_yes_is_enough_for_both_agents(place, monkeypatch):
    place.old()
    place.machine()
    monkeypatch.setattr(trust, "interactive", lambda: True)
    out = place.init(input="y\n")
    assert out.count(CLOSED) == 1 and not place.own() and "restart sessions" not in out


@pytest.mark.parametrize("case", ["new project", "already moved", "no machine hook", "damaged"])
def test_no_question_where_nothing_is_removed(place, monkeypatch, case):
    if case != "new project":
        place.old()
    if case != "no machine hook":
        place.machine()
    if case == "already moved":
        place.init("--yes")
    if case == "damaged":
        damage(place, "saved launcher")
    monkeypatch.setattr(trust, "interactive", lambda: True)
    monkeypatch.setattr(project_hooks.click, "confirm", lambda *a, **k: pytest.fail("asked"))
    assert "without any check" not in place.init()


# --- version control -------------------------------------------------------------------------

@pytest.fixture
def shared(place):
    """The team's settings.json and hooks.json hold the hooks and are in Git."""
    place.git("init", "-q")
    (place.root / ".claude").mkdir()
    (place.root / SHARED).write_text('{"model": "opus"}')
    place.old()
    assert set(place.own()) == {SHARED, CODEX}
    place.git("add", "-f", SHARED, CODEX)
    place.machine()
    return place


def test_a_tracked_file_is_not_changed_without_a_yes(shared, monkeypatch):
    monkeypatch.setattr(trust, "interactive", lambda: True)
    before = files(shared.root)
    out = shared.init(input="y\nn\nn\n")
    assert out.index(CLOSED) < out.index(f"{SHARED} is in version control")
    for name in (SHARED, CODEX):
        assert f"{name} is in version control" in out and f"Remove the hook from {name}?" in out
        assert (shared.root / name).read_bytes() == before[str(Path(name))]
    assert "Other people" in out and "haltwire init --yes" in out
    out = shared.init("--yes")
    assert CLOSED not in out and "Remove the hook" not in out
    assert not shared.own() and json.loads((shared.root / SHARED).read_text()) == {"model": "opus"}


@pytest.mark.parametrize("answers, left", [
    ("y\ny\nn\n", {CODEX}), ("y\n\ny\n", {SHARED}), ("y\n", {SHARED, CODEX})])
def test_the_answer_applies_to_one_file(shared, monkeypatch, answers, left):
    monkeypatch.setattr(trust, "interactive", lambda: True)
    out = shared.init(input=answers)
    assert set(shared.own()) == left and "Remove the hook from .claude/settings.json?" in out


@pytest.mark.parametrize("breaks_at", [1, 2, 3])
def test_the_hook_is_checked_again_after_a_long_answer(shared, monkeypatch, breaks_at):
    monkeypatch.setattr(trust, "interactive", lambda: True)
    asked = []

    def answer(question, **kwargs):
        asked.append(question)
        if len(asked) == breaks_at:
            next(rt.home().rglob("launcher.saved")).write_text("damaged")
        return True

    monkeypatch.setattr(project_hooks.click, "confirm", answer)
    shared.init()
    assert len(asked) == 3 and set(shared.own()) == {SHARED, CODEX}


def test_a_personal_file_needs_no_question_about_version_control(place, monkeypatch):
    place.git("init", "-q")
    place.old()
    (place.root / SHARED).write_bytes((place.root / LOCAL).read_bytes())  # not in Git
    place.machine()
    monkeypatch.setattr(trust, "interactive", lambda: True)
    out = place.init(input="y\n")
    assert not place.own() and CLOSED in out and "version control" not in out


def test_git_variables_do_not_hide_a_tracked_file(shared, monkeypatch):
    monkeypatch.setenv("GIT_DIR", str(shared.base / "nowhere"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(shared.base / "empty"))
    assert project_hooks._tracked(shared.root, SHARED) is True


def test_unknown_version_control_asks(place, monkeypatch):
    place.old()
    (place.root / SHARED).write_bytes((place.root / LOCAL).read_bytes())
    (place.root / ".hg").mkdir()
    place.machine()
    monkeypatch.setattr(trust, "interactive", lambda: True)
    out = place.init(input="y\nn\nn\n")
    assert set(place.own()) == {SHARED, CODEX} and "may be in version control" in out


@pytest.mark.parametrize("fault", ["broken", "twice", "link"])
def test_an_unusual_file_is_left_alone_and_named(place, fault):
    place.old()
    place.machine()
    file = place.root / LOCAL
    if fault == "broken":
        file.write_text("{")
    elif fault == "twice":
        file.write_text(file.read_text()[:-1] + ', "hooks": %s}' % json.dumps(
            json.loads(file.read_text())["hooks"]))
    else:
        try:
            os.link(file, place.base / "elsewhere.json")
        except OSError:
            pytest.skip("no hard links here")
        assert LOCAL in project_hooks.own(place.root, "claude")[1]  # also not read
    before = file.read_bytes()
    out = place.init("--yes")
    assert file.read_bytes() == before and LOCAL in out and "Claude" in out
    assert CODEX not in place.own()


# --- all projects ------------------------------------------------------------------------------

def test_global_init_lists_the_projects_with_old_hooks(place):
    names = ["b", "a", "c", "gone"]
    for name in names:
        place.old(root=place.base / name)
    place.init("--no-claude", root=place.base / "none")
    (place.base / "c" / CODEX).write_text("{")
    (place.base / "gone").rename(place.base / "moved away")
    before = {name: files(place.base / name) for name in "abc"}
    out = place.machine()
    tail = out[out.index("These projects still have"):]
    assert "haltwire init" in tail and "without administrator rights" in tail
    rows = [line.strip() for line in tail.splitlines() if str(place.base) in line]
    assert rows == [f"{place.base / 'a'} (Claude, Codex)", f"{place.base / 'b'} (Claude, Codex)",
                    f"{place.base / 'c'} (Claude, Codex can't be read)"]
    assert tail.strip().endswith("listed.")
    assert before == {name: files(place.base / name) for name in "abc"}
    place.init("--yes", root=place.base / "a")
    assert str(place.base / "a") not in place.machine()
    assert str(place.base / "b") in place.machine("--only", "claude")


def test_only_agents_with_a_working_machine_hook_are_listed(place):
    place.old()
    out = place.machine("--only", "codex")
    assert f"{place.root} (Codex)" in out


def test_global_uninstall_names_unprotected_projects_first(place, monkeypatch):
    place.old(root=place.base / "own")
    place.machine()
    place.init("--yes")
    automatic = place.base / "automatic"
    automatic.mkdir()
    from sandbox.connector.workspace import resolve_session
    resolve_session(automatic)
    seen = []
    real = mi._remove_agent
    monkeypatch.setattr(mi, "_remove_agent", lambda agent: seen.append(machine_state.look(agent)[0]) or real(agent))
    monkeypatch.setattr(project_hooks, "warn_unprotected", lambda agents, call=project_hooks.warn_unprotected: (
        call(agents), seen.append("warned")))
    out = place.machine(action="uninstall")
    assert seen == ["warned", "locked", "locked"]
    rows = [line.strip() for line in out.splitlines() if line.startswith("  ") and str(place.base) in line]
    assert rows == [f"{place.root} (Claude, Codex)", f"{automatic} (Claude, Codex)"]
    assert out.index(rows[0]) < out.index("claude: removed")
    assert "unprotected" not in place.machine(action="uninstall")


def test_a_network_project_is_named_but_never_opened(place, monkeypatch):
    place.old()
    monkeypatch.setattr(project_hooks.workspace, "network_drive", lambda path: True)
    monkeypatch.setattr(project_hooks, "own", lambda *a: pytest.fail("opened"))
    assert f"{place.root} (Claude can't be read, Codex can't be read)" in place.machine()


def test_names_are_shown_without_control_characters(place):
    folder = place.base / "keys" / ("0" * 32)
    folder.mkdir(parents=True)
    (folder / "workspace_root").write_text(str(place.base / "x\x1b[2Jy"))
    (place.base / "keys" / ("1" * 32)).write_text("not a folder")
    place.patch.setattr(project_hooks, "_present", lambda path: True)
    assert "\x1b" not in place.machine() and "x?[2Jy" in "\n".join(
        project_hooks._rows(["claude"], lambda events: True))


def test_review_only_complete_launchers_are_removed(place):
    place.old()
    custom = "corp --log ./.sandbox/hooks/pretooluse.py now"
    codex = "pylint .sandbox/hooks/codex_pretooluse.py"
    for file, command in ((LOCAL, custom), (CODEX, codex)):
        place.edit(file, lambda data: data["hooks"]["PreToolUse"][0]["hooks"].append(
            {"type": "command", "command": command}))
    place.machine()
    out = place.init("--yes")
    for file, command in ((LOCAL, custom), (CODEX, codex)):
        assert (place.root / file).exists()
        assert command in (place.root / file).read_text() and command in out
    assert not place.own()


def test_review_refresh_keeps_custom_handlers(place):
    place.old()
    place.edit(LOCAL, lambda data: data["hooks"]["PreToolUse"][0]["hooks"].append(
        {"type": "command", "command": "lint"}))
    place.init()
    assert '"lint"' in (place.root / LOCAL).read_text()


def test_review_settings_edit_warning():
    readme = (Path(__file__).parents[2] / "docs/GUIDE.md").read_text(encoding="utf-8")
    section = readme.split("## Move a project")[1].split("## ")[0]
    assert "Do not edit settings files during the move." in section


@pytest.mark.parametrize("file", [LOCAL, CODEX])
def test_review_duplicate_event_is_named_and_untouched(place, file):
    place.old()
    place.machine()
    path = place.root / file
    groups = json.loads(path.read_text())["hooks"]["PreToolUse"]
    raw = ('{"hooks":{"PreToolUse":[{"hooks":[{"command":"lint"}]}],"PreToolUse":'
           + json.dumps(groups) + '}}').encode()
    path.write_bytes(raw)
    out = place.init("--yes")
    assert path.exists() and path.read_bytes() == raw
    assert file in out and "twice" in out


@pytest.mark.parametrize("command,args", [
    ("pylint", ["-I", "/w/.sandbox/hooks/pretooluse.py"]),
    ("python", ["-I", "/w/.sandbox/hooks/pretooluse.py", "extra"]),
    ("python", ["/w/.sandbox/hooks/pretooluse.py"]),
    ("python", ["-I", "/w/.sandbox/hooks/pretooluse.py.bak"]),
])
def test_review_marked_custom_handler_stays(command, args):
    handler = {"type": "command", "command": command, "args": args}
    group = {install._MARKER: True, "hooks": [handler]}
    assert project_hooks._group("claude", group) != [()]


@pytest.mark.parametrize("python", ["C:/Python/python.exe", "/usr/bin/python3.12", "/opt/a b/python"])
def test_review_released_launchers(python):
    path = "/a b/.sandbox/hooks/"
    for stub in ("pretooluse", "posttooluse", "sessionstart", "userpromptsubmit"):
        entry = {"type": "command", "command": python, "args": ["-I", path + stub + ".py"]}
        assert project_hooks._group("claude", {"hooks": [entry]}) == [()]
    codex = {"type": "command", "command": f'"{python}" -I "{path}codex_pretooluse.py"'}
    assert project_hooks._group("codex", {"hooks": [codex]}) == [()]
    codex["commandWindows"] = "custom"
    assert not project_hooks._group("codex", {"hooks": [codex]})
