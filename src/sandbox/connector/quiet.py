"""Which everyday commands may run without a question (0.1.9 policy templates).

Two answers for one command line:

* **quiet**: every part is an inspection, a local git step or a new file inside the
  folder, in a form this module knows completely. The hook allows it.
* **session keys**: every part is quiet or a test, build or lint tool. Those run code
  the agent can write (ADR 0009), so a human says yes once per agent session and per
  exact tool: the key ``npm run build`` never covers ``npm run deploy``.

Everything else gets neither and is held as before.

The rules are one-sided. A command passes only if each word is understood: an unknown
option, an expansion, a path outside the folder or a glob that could turn into an option
ends in "not quiet", which costs one question. Deny rules run before this module, so
it can't open a protected path.

Not quiet on purpose, although they look harmless:

* ``git stash``, ``git switch <branch>``, ``git checkout <branch>``, ``git pull``: they can
  replace or remove ``.claude/settings*.json`` and so switch haltwire off.
* ``git commit`` in a repository with hooks: it runs them, so it is a session key.
* ``cp`` and ``mv`` onto an existing file, ``rm``, ``git restore``, ``git reset``: they lose work
  that the change journal does not hold.
"""
from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from sandbox.connector import keyhome, runners, shellwords
from sandbox.connector.shellwords import Segment, Word

GROUPS = ("inspect", "git_local", "files")  # what `shell.quiet` may hold
_MAX_PATHS = 64
_PROVIDER = re.compile(r"[A-Za-z][A-Za-z0-9_]+:")  # PowerShell env:, HKLM:


@dataclass(frozen=True)
class Verdict:
    keys: tuple[str, ...] = ()  # empty: quiet. Else what a human must have agreed to.


class _No(Exception):
    """This command is not quiet."""


@dataclass
class _Place:
    root: str
    cwd: str
    read_prefixes: tuple[str, ...]
    writable: Callable[[str, str], bool]  # (path, base) -> no deny rule covers it
    paths: int = 0

    def _inside(self, path: str, roots: Iterable[str]) -> bool:
        from sandbox.fs.containment import is_contained

        self.paths += 1
        if self.paths > _MAX_PATHS or len(path) > 1024 or keyhome.is_network_path(path):
            return False
        return any(is_contained(r, path, base=self.cwd) for r in roots)

    def check(self, word: Word, *, bash: bool, write: bool = False) -> str:
        """The path in *word* if it is plain and inside the folder; raises otherwise."""
        raw = word.raw
        if not raw or word.dyn or word.tilde or raw.startswith("~") or _PROVIDER.match(raw):
            raise _No
        if bash and "\\" in raw:
            raise _No
        if os.name != "nt" and re.match(r"[A-Za-z]:", raw):
            raise _No  # a Windows path; here it would read as a name inside the folder
        if word.glob and (write or raw[0] in "*?[{-"):
            raise _No  # `*` can become a file called `-o`; the agent picks file names
        # A glob stays in the folder its fixed start names, unless it also climbs.
        path = re.split(r"[*?\[{]", raw, maxsplit=1)[0] or "." if word.glob else raw
        if word.glob and ".." in raw:
            raise _No
        if not self._inside(path, (self.root,) if write else (self.root, *self.read_prefixes)):
            raise _No
        if write and not self.writable(raw, self.cwd):
            raise _No
        return raw


# ---------------------------------------------------------------------------
# options
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _Spec:
    """The options of one command that only change what it prints.

    Left out on purpose: options that write a file, start a program, read a list of files
    or follow links out of the folder (`sort -o`, `rg --pre`, `grep -f`, `grep -R`)."""

    flags: str = ""  # short options without a value
    values: str = ""  # short options with a value, attached or as the next word
    longs: str = ""  # long options; a value must be attached with "="
    digits: bool = False  # -20
    skip: int = 0  # leading arguments that are not paths (a pattern)
    most: int = 99  # positional arguments at most
    paths: bool = True  # False: the positional arguments are not paths


_INSPECT = {
    "grep": _Spec("abcEFGHhiIlLnoPqrsTuUvVwxz", "ABCDdem",
                  "include exclude exclude-dir color colour count ignore-case line-number recursive "
                  "files-with-matches files-without-match word-regexp fixed-strings extended-regexp "
                  "perl-regexp max-count after-context before-context context only-matching "
                  "invert-match quiet silent no-messages null text with-filename no-filename "
                  "line-regexp regexp", digits=True, skip=1),
    "rg": _Spec("abcFHhiIlNnopPqsSuUvVwx0", "ABCegmMtTrj",
                "type type-not glob iglob hidden no-ignore count count-matches files "
                "files-with-matches files-without-match line-number no-line-number heading no-heading "
                "ignore-case smart-case case-sensitive word-regexp fixed-strings pcre2 multiline "
                "max-count max-depth after-context before-context context only-matching invert-match "
                "json stats sort sortr color column trim regexp", skip=1),
    "head": _Spec("qvz", "nc", "lines bytes quiet verbose", digits=True),
    "tail": _Spec("qvz", "nc", "lines bytes quiet verbose", digits=True),
    "wc": _Spec("lwcmL", "", "lines words bytes chars max-line-length"),
    "sort": _Spec("bdfghiMnRrVcCmsuz", "kt",
                  "reverse unique numeric-sort human-numeric-sort version-sort key "
                  "field-separator ignore-case stable check"),
    "uniq": _Spec("cdDiuz", "fsw", "count repeated unique ignore-case", most=1),
    "cut": _Spec("sn", "bcdf", "delimiter fields characters only-delimited output-delimiter"),
    "nl": _Spec("p", "bwsnv"),
    "tr": _Spec("cCdst", paths=False),
    "tree": _Spec("adfipsugDFvrtCn", "LPI", "dirsfirst noreport gitignore prune"),
    "file": _Spec("bi", "", "brief mime mime-type"),
    "stat": _Spec("Lt", "cf", "format printf terse"),
    "du": _Spec("hsackmx", "d", "max-depth summarize human-readable"),
    "diff": _Spec("abBcdeiNpqstuwy", "CU", "unified context brief color side-by-side "
                  "ignore-space-change ignore-all-space ignore-blank-lines stat"),
    "cmp": _Spec("bls", "n"),
    "basename": _Spec("az", "s", paths=False),
    "dirname": _Spec("z", paths=False),
    "realpath": _Spec("eqsz"),
    "true": _Spec(most=0),
}
_INSPECT["egrep"] = _INSPECT["fgrep"] = _INSPECT["grep"]

# PowerShell: cmdlets expand wildcards themselves, so a file name can't become an option.
_PWSH = {
    "select-string": "pattern path literalpath simplematch casesensitive context list notmatch "
                     "allmatches include exclude raw quiet",
    "measure-object": "line word character sum average maximum minimum property",
    "select-object": "first last skip unique property expandproperty index",
    "sort-object": "property descending unique",
    "get-childitem": "path literalpath recurse filter include exclude file directory name depth force hidden",
    "gci": "path literalpath recurse filter include exclude file directory name depth force hidden",
    "get-content": "path literalpath tail totalcount head first last raw encoding",
    "out-string": "width stream",
    "format-table": "autosize wrap property",
    "format-list": "property",
}
_PWSH_NOT_PATHS = {"measure-object", "select-object", "sort-object", "out-string", "format-table",
                   "format-list"}
_PWSH_PATH_PARAMS = {"path", "literalpath"}
_PWSH_SWITCHES = frozenset("simplematch casesensitive list notmatch allmatches raw quiet line word "
                           "character sum average maximum minimum unique descending recurse file "
                           "directory name force hidden stream autosize wrap".split())
# In PowerShell these names are the real programs, not aliases of cmdlets.
_PWSH_PROGRAMS = {"grep", "egrep", "fgrep", "rg", "head", "tail", "wc", "cut", "uniq", "nl", "tr",
                  "basename", "dirname", "realpath", "file", "stat", "du"}


def _options(args: list[Word], spec: _Spec) -> list[Word]:
    """The positional words; raises on any option *spec* does not know."""
    out: list[Word] = []
    i, only = 0, False
    while i < len(args):
        w = args[i]
        a = w.raw
        i += 1
        if w.dyn:
            raise _No
        if only or a == "-" or not a.startswith("-"):
            if a != "-":
                out.append(w)
            continue
        if w.glob and "=" not in a:
            raise _No
        if a == "--":
            only = True
        elif a.startswith("--"):
            if a[2:].split("=", 1)[0] not in spec.longs.split():
                raise _No
        elif spec.digits and a[1:].isdigit():
            continue
        else:
            for k, c in enumerate(a[1:], 1):
                if c in spec.flags:
                    continue
                if c not in spec.values:
                    raise _No
                if k == len(a) - 1:
                    i += 1  # the value is the next word
                break
    return out


# ---------------------------------------------------------------------------
# one part of a command line
# ---------------------------------------------------------------------------

_FIND_PLAIN = frozenset("-print -print0 -prune -empty -not -o -or -a -and -ls ! ( )".split())
_FIND_VALUE = frozenset("-name -iname -path -ipath -wholename -regex -iregex -type -maxdepth -mindepth "
                        "-size -mtime -mmin -ctime -atime -perm".split())


def _find(args: list[Word], place: _Place) -> None:
    i = 0
    while i < len(args) and args[i].raw[:1] not in ("-", "!", "(", "\\"):
        place.check(args[i], bash=True)
        i += 1
    while i < len(args):
        w = args[i]
        token = w.raw.replace("\\", "")
        if w.dyn or w.glob:
            raise _No
        if token in _FIND_VALUE:
            i += 1  # its value is a test, never an action
            if i >= len(args) or args[i].dyn or args[i].glob:
                raise _No
        elif token not in _FIND_PLAIN:
            raise _No
        i += 1


def _inspect(name: str, args: list[Word], place: _Place, bash: bool) -> None:
    if name == "find":
        if not bash:
            raise _No
        return _find(args, place)
    if name == "date":
        if any(a.raw[:1] != "+" and a.raw not in ("-u", "-I", "-Is") or a.dyn for a in args):
            raise _No
        return None
    if not bash and name in _PWSH:
        return _cmdlet(name, args, place)
    if name not in _INSPECT or (not bash and name not in _PWSH_PROGRAMS):
        raise _No
    spec = _INSPECT[name]
    words = _options(args, spec)
    # A glob can become several words: `uniq src/*` writes the first file into the second.
    if len(words) > spec.most or (spec.most < 99 and any(w.glob for w in words)):
        raise _No
    skip = spec.skip
    if skip and any(a.raw.startswith(("-e", "--regexp")) or a.raw == "--files" for a in args):
        skip = 0  # the pattern was an option, so every word is a path
    if any(w.dyn or w.glob for w in words[:skip]):
        raise _No
    if spec.paths:
        for w in words[skip:]:
            place.check(w, bash=bash)
    return None


def _cmdlet(name: str, args: list[Word], place: _Place) -> None:
    known = _PWSH[name].split()
    pattern_seen = name != "select-string"
    i = 0
    while i < len(args):
        w = args[i]
        i += 1
        if w.dyn:
            raise _No
        if w.raw.startswith("-"):
            param = w.raw[1:].casefold()
            if param not in known:
                raise _No
            if param in _PWSH_SWITCHES:
                continue
            if i >= len(args) or args[i].dyn:
                raise _No
            if param in _PWSH_PATH_PARAMS:
                place.check(args[i], bash=False)
            pattern_seen = pattern_seen or param == "pattern"
            i += 1
        elif not pattern_seen:
            pattern_seen = True
        elif name not in _PWSH_NOT_PATHS:
            place.check(w, bash=False)


def _docker(args: list[Word]) -> None:
    """`docker ps` and `docker images`: what is there, not what is in it."""
    if not args or args[0].raw not in ("ps", "images", "version") or any(w.dyn or w.glob for w in args):
        raise _No
    if _options(args[1:], _Spec("aqsl", "nf", "all quiet size latest no-trunc filter format last")):
        raise _No


# Windows opens a device, not a file, for these names, whatever follows the first dot.
_DEVICE = re.compile(r"(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])\s*([.:].*)?", re.I | re.S)


def _files(name: str, args: list[Word], place: _Place, bash: bool) -> None:
    """New files and folders only: nothing that exists is replaced."""
    if not bash and name != "mkdir":
        raise _No  # cp, mv and touch are aliases or absent in PowerShell
    spec = {"mkdir": _Spec("pv", "", "parents verbose"), "touch": _Spec("c"),
            "cp": _Spec("rRapvn", "", "recursive verbose no-clobber archive"),
            "mv": _Spec("vn", "", "verbose no-clobber")}[name]
    words = [place.check(w, bash=bash, write=True) for w in _options(args, spec)]
    if not words or (name in ("cp", "mv") and len(words) < 2):
        raise _No
    for part in (part for w in words for part in re.split(r"[\\/]", w)):
        # A name that ends in a dot or a space can be made by bash, but most Windows programs
        # then can't open it.
        if _DEVICE.fullmatch(part) or (part not in (".", "..") and part != part.rstrip(". ")):
            raise _No
    if name in ("cp", "mv"):
        target = Path(place.cwd, words[-1])
        for source in words[:-1]:
            end = target / Path(source).name if target.is_dir() else target
            if os.path.lexists(end) or (len(words) > 2 and not target.is_dir()):
                raise _No
            if not place.writable(str(end), place.cwd):
                raise _No


_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}")


def _git_program(root: str) -> str | None:
    """git from an absolute PATH entry outside the folder. Not shutil.which: on Windows it
    looks in the current folder first, where the agent can put a git.exe."""
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(entry):
            continue
        for name in ("git.exe", "git") if os.name == "nt" else ("git",):
            path = Path(entry, name)
            if path.is_file() and Path(root).resolve() not in path.resolve().parents:
                return str(path)
    return None


def git_probe(root: str, *args: str) -> list[str]:
    """Command line for haltwire's read-only Git metadata queries."""
    program = _git_program(root)
    if program is None:
        raise FileNotFoundError("No Git executable outside the project")
    flags = ["--no-pager", "--no-optional-locks", "-c", "core.fsmonitor=false"]
    # config --list does not run hooks. It must report the original hooksPath
    # and all fsmonitor entries so _runs_programs can still flag them.
    if args[0] != "config":
        flags.extend(["-c", f"core.hooksPath={os.devnull}"])
    return [program, *flags, *args]


def _runs_programs(root: str, *, add: bool = False) -> bool:
    """Whether `git add`, `commit` or `checkout -b` would start anything besides git: hooks, a
    clean filter, a file monitor. Asks git itself, because the settings can come from the
    system, the user, the repository or an included file. Unsure counts as yes.

    `git add` (*add*) runs only one kind of hook, post-index-change."""
    git_dir = Path(root, ".git")
    if not git_dir.is_dir():
        return True  # no git, or a worktree or submodule: its hooks live elsewhere
    try:
        hooks = git_dir / "hooks"
        if hooks.is_dir() and any(
                f.name == "post-index-change" if add else not f.name.endswith(".sample")
                for f in hooks.iterdir()):
            return True
        done = subprocess.run(git_probe(root, "config", "--null", "--list"), cwd=root, capture_output=True,
                              timeout=5, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return True
    if done.returncode != 0:
        return True
    for item in done.stdout.decode("utf-8", "replace").split("\0"):
        key, _, value = item.partition("\n")
        key = key.casefold()
        if key == "core.hookspath":
            return True
        if key == "core.fsmonitor" and value.casefold() not in ("", "true", "false", "0", "1", "yes", "no"):
            return True
        # git-lfs only stores the file; any other filter is a program of its own.
        if key.startswith("filter.") and not key.startswith("filter.lfs."):
            return True
    return False


def _git(args: list[Word], place: _Place, bash: bool) -> str | None:
    """Local steps that lose nothing. Returns a session key if this repository's hooks run."""
    if not args:
        raise _No
    sub, rest = args[0].raw, args[1:]
    if any(w.dyn for w in args):
        raise _No
    raws = [w.raw for w in rest]
    if sub == "add":
        for w in _options(rest, _Spec("AuvnN", "", "all update verbose dry-run intent-to-add")):
            place.check(w, bash=bash)
        return "git add" if _runs_programs(place.root, add=True) else None
    if sub == "commit":
        if _options(rest, _Spec("avq", "m", "all verbose quiet message allow-empty no-edit amend signoff")):
            raise _No
        if not any(re.match(r"-[avq]*m|--message=|--no-edit$", r) for r in raws):
            raise _No  # it would wait in an editor
        return "git commit" if _runs_programs(place.root) else None
    if sub == "checkout":
        # Only a new branch from where we are: the files stay as they are.
        if len(raws) == 2 and raws[0] == "-b" and _BRANCH.fullmatch(raws[1]):
            return f"git {sub} {raws[0]}" if _runs_programs(place.root) else None  # post-checkout
        raise _No
    if sub == "branch":
        if len(raws) == 1 and _BRANCH.fullmatch(raws[0]):
            return None
        raise _No
    if sub == "fetch":
        if all(r in ("origin", "--all", "--prune", "-p", "--tags", "-q", "--quiet") for r in raws):
            return None
        raise _No
    raise _No


# Tools that check or build this project. They may load project code (a config file, a
# plugin), so they are session keys, never quiet.
_PLAIN_TOOLS = frozenset("ruff black isort flake8 pylint mypy pyright eslint prettier biome tsc jest "
                         "vitest".split())
_SUBCOMMAND_TOOLS = {
    "cargo": ({"test", "build", "check", "clippy", "fmt"}, ("config", "manifest-path", "Z")),
    "go": ({"test", "build", "vet", "fmt"}, ("exec", "toolexec", "vettool", "overlay", "modfile", "C")),
    "dotnet": ({"test", "build"}, ()),
    "mvn": ({"test", "compile", "verify"}, ("f", "s", "gs", "file", "settings")),
}
_TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*")


def _tool(seg: Segment, name: str, args: list[Word], place: _Place, bash: bool) -> str:
    """The session key of a test, build or lint tool."""
    if any(w.dyn or w.tilde for w in seg.words):
        raise _No
    raws = [w.raw for w in args]
    hit = runners.detect(seg)
    if hit is not None and hit.opt_in:
        # --basetemp empties the folder it names.
        if runners.paths_outside(hit, place.root, place.cwd) or any(r.startswith("--basetemp") for r in raws):
            raise _No
        _tool_paths(args, place, bash)
        if hit.name == "pytest":
            return "pytest"
        head = raws[:raws.index("--")] if "--" in raws else raws
        return " ".join([hit.name, *head])
    if hit is not None:
        raise _No  # npx, bun, npm install: they can fetch code
    if name in ("make", "gmake"):
        if not all(_TARGET.fullmatch(r) for r in raws):
            raise _No  # -f, -C, VAR=value
        return " ".join(["make", *raws])
    if name in _SUBCOMMAND_TOOLS:
        allowed, refused = _SUBCOMMAND_TOOLS[name]
        if not raws or raws[0] not in allowed or any(
                r.startswith("-") and r.lstrip("-").startswith(x) for r in raws for x in refused):
            raise _No
        key = f"{name} {raws[0]}"
    elif name in _PLAIN_TOOLS:
        key = name
    else:
        raise _No
    _tool_paths(args, place, bash)
    return key


def _tool_paths(args: list[Word], place: _Place, bash: bool) -> None:
    """Every argument that looks like a path must stay inside the folder."""
    for w in args:
        value = w.raw.split("=", 1)[1] if w.raw.startswith("-") and "=" in w.raw else w.raw
        if value.startswith("-") or not re.search(r"[\\/~]|^\.|^[A-Za-z]:", value):
            continue
        # A node id (`tests/a.py::test_b`) names a file before the colons.
        place.check(Word(value.split("::", 1)[0], glob=w.glob, dyn=w.dyn, tilde=w.tilde), bash=bash)


def _plain_redirects(seg: Segment) -> bool:
    for op, target in seg.redirs:
        if op.endswith("&") and target.raw.isdigit():
            continue  # 2>&1
        if target.raw.casefold() in ("/dev/null", "nul") and not target.dyn:
            continue
        return False
    return True


# The message form Claude Code writes: git commit -m "$(cat <<'EOF' ... EOF )".
_HEREDOC_MESSAGE = re.compile(
    r"""(-a?m\s+)"\$\(cat\s+<<\s*'([A-Z]{2,16})'\n(.*?)\n\2\n\s*\)\"""", re.S)


# `sed -n '10,20p' file` only prints lines. The lexer rightly calls sed a tool that carries
# code, so this one form is judged as the `head` it amounts to.
_SED_PRINT = re.compile(r"""(?<![\w./\\-])sed\s+-n\s+(?:'\d+(?:,(?:\d+|\$))?p'|"\d+(?:,\d+)?p"|\d+(?:,\d+)?p)(?=\s)""")


_SWITCH_NEW = re.compile(r"(?<![\w./\\-])git\s+switch\s+-c(?=\s)")  # the lexer reads -c as `git -c`
_NPX = re.compile(r"(?<![\w./\\-])npx\s+([a-z]+)(?![\w@./:-])")


def fold(command: str, cwd: str) -> str:
    """*command* with harmless forms the lexer can't resolve put into equal ones it can."""
    def installed(m: re.Match[str]) -> str:
        # Only a known tool this project already has; npx would download a missing one.
        tool = m.group(1)
        here = tool in _PLAIN_TOOLS and any(
            Path(cwd, "node_modules", ".bin", tool + ext).is_file() for ext in ("", ".cmd"))
        return tool if here else m.group(0)

    command = _SED_PRINT.sub("head -n 1", fold_commit_message(command))
    return _NPX.sub(installed, _SWITCH_NEW.sub("git checkout -b", command))


def fold_commit_message(command: str) -> str:
    """*command* with a quoted here-document commit message replaced by a word.

    The shell runs nothing inside a quoted here-document. Some old shells look for the end
    of ``$( )`` by counting quotes and brackets, though, so a message with a character that
    could end it early is left alone, and the command is then not quiet.
    """
    def plain(m: re.Match[str]) -> str:
        body = m.group(3)
        depth = 0
        for c in body:
            depth += (c == "(") - (c == ")")
            if c in "\"`$\\" or depth < 0:
                return m.group(0)
        # An odd apostrophe ("don't") is fine unless a later quote could pair up with it.
        if body.count("'") % 2 and re.search(r"['\"]", command[m.end():]):
            return m.group(0)
        if depth or re.search(rf"^{m.group(2)}\s*$", body, re.M):
            return m.group(0)
        return f'{m.group(1)}"message"'

    return _HEREDOC_MESSAGE.sub(plain, command, count=1) if command.count("<<") == 1 else command


def judge(
    command: str, *, shell: str, root: str, cwd: str, groups: Iterable[str], session_tools: bool,
    known: Callable[[str, str], bool], writable: Callable[[str, str], bool],
    read_prefixes: Iterable[str] = (),
) -> Verdict | None:
    """The verdict for a whole command line, or None to hold it as before.

    *known(part, cwd)* says whether one part is already covered by the folder's own allowlist.
    The caller has checked that the line can be resolved statically and hits no deny rule.
    """
    on = set(groups) & set(GROUPS)
    if not root or not (on or session_tools):
        return None
    bash = shell != "pwsh"
    place = _Place(root, cwd or root, tuple(read_prefixes), writable)
    keys: list[str] = []
    try:
        segments = shellwords.lex(command, shell).segments
        if not segments or len(segments) > 12:
            return None
        for seg in segments:
            if not seg.words or not _plain_redirects(seg):
                return None
            first = seg.words[0]
            if first.dyn or first.glob or first.tilde or re.search(r"[\\/=]", first.raw):
                return None  # ./grep or PATH=x grep is not the grep we know
            names = shellwords.bases(first.raw)
            name, args = min(names, key=len), seg.words[1:]
            if name == "cd":
                if len(args) != 1 or args[0].raw.startswith("-"):
                    return None
                place.cwd = os.path.join(place.cwd, place.check(args[0], bash=bash))
                continue
            key = _part(seg, name, args, place, bash, on, session_tools, known)
            if key and key not in keys:
                keys.append(key)
    except (_No, shellwords.Bound, shellwords.LexError, OSError, ValueError):
        return None
    return Verdict(tuple(keys))


def _part(seg: Segment, name: str, args: list[Word], place: _Place, bash: bool, on: set[str],
          session_tools: bool, known: Callable[[str, str], bool]) -> str | None:
    """None if this part is quiet, its session key if a human must agree; raises _No."""
    if known(seg.raw, place.cwd):
        return None
    if name == "git":
        if "git_local" not in on:
            raise _No
        key = _git(args, place, bash)
        if key and not session_tools:
            raise _No
        return key
    if name in ("mkdir", "touch", "cp", "mv"):
        if "files" not in on:
            raise _No
        _files(name, args, place, bash)
        return None
    if "inspect" in on and (name in _INSPECT or name in _PWSH or name in ("find", "date")):
        _inspect(name, args, place, bash)
        return None
    if "inspect" in on and name == "docker":
        _docker(args)
        return None
    if session_tools:
        return _tool(seg, name, args, place, bash)
    raise _No
