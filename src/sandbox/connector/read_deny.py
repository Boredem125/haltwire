"""``read.deny_globs``: files the agent may not read (0.1.10).

One question for every way of reading: does this path, however it is spelled, name a file
that a glob of the policy covers? The Read, Grep and Glob tools, shell commands and the
arguments of other tools all come here.

Globs are read as in ``.gitignore``: one without a ``/`` matches a name at any depth
(``.env``, ``*.pem``), one with a ``/`` counts from the folder root, and a glob that matches
a folder covers everything in it. An absolute glob matches outside the folder too.

With no globs nothing here runs. With globs, doubt means blocked: a path that can't be read
as a path, or a command with more paths than can be checked.

A search of one folder is refused when a blocked file lies directly in it. Hidden files count
only for tools that read them (``grep -r``, ``rg --hidden``).

Limits: a search or a git command over the whole project, or over a folder further up, can
still show a line of a blocked file, and a program the user approves can open anything. Hard links and copies made before
the rule are other files.
"""
from __future__ import annotations

import os
import re
import time
from urllib.parse import unquote

from sandbox.connector import keyhome, shellwords

MAX_ENTRIES = 10000  # folder entries one command's globs may look at
MAX_LOOKUPS = 10000  # link lookups per call
MAX_SECONDS = 2.0  # spent on both, per call
_MAX_DEPTH = 3
_TOO_MANY = "too many paths to check"

# Commands that print names or remove files, never contents.
_NAMES_ONLY = frozenset(
    "ls dir gci get-childitem test-path resolve-path get-item gi echo write-output pwd cd chdir "
    "set-location sl mkdir rm del erase remove-item ri rmdir which where".split())
_GREPS = frozenset("grep egrep fgrep rg".split())
_GIT_SHOWS = frozenset("diff show grep log blame".split())
_LITERAL = re.compile(r"'([^'\n]*)'|\"([^\"\n]*)\"")
_MSYS_DRIVE = re.compile(r"^/(?:cygdrive/)?([A-Za-z])(?=/|$)")
_DRIVE = re.compile(r"^[A-Za-z]:")


class _Budget:
    def __init__(self) -> None:
        self.lookups = self.entries = 0
        self.until = time.monotonic() + MAX_SECONDS

    def lookup(self) -> None:
        self.lookups += 1
        if self.lookups > MAX_LOOKUPS or time.monotonic() > self.until:
            raise _TooMany

    def entry(self) -> None:
        self.entries += 1
        if self.entries > MAX_ENTRIES or time.monotonic() > self.until:
            raise _TooMany


class _TooMany(Exception):
    pass


# ---------------------------------------------------------------------------
# one path against the globs
# ---------------------------------------------------------------------------

def _comps(path: str) -> list[str]:
    """Components without what the file system ignores (case, `.env.`, `.env::$DATA`)."""
    from sandbox.connector.classify import _norm_component

    p = keyhome.strip_device(path)
    out: list[str] = []
    for i, c in enumerate(p.split("/")):
        if not c or c == ".":
            continue
        if c == "..":
            if out:
                out.pop()
            continue
        out.append(c.casefold() if i == 0 and _DRIVE.match(c) and len(c) == 2 else _norm_component(c))
    return out


def _is_abs(path: str) -> bool:
    return path.startswith("/") or bool(_DRIVE.match(path))


class _Glob:
    def __init__(self, text: str) -> None:
        from sandbox.connector.classify import _glob_regex

        self.text = text
        g = text.strip().replace("\\", "/")
        if g.startswith("~"):
            g = os.path.expanduser(g).replace("\\", "/")
        self.absolute = _is_abs(g)
        while g.startswith("./"):
            g = g[2:]
        parts = [c for c in g.split("/") if c and c != "."]
        if not self.absolute and len(parts) == 1 and parts[0] != "**":
            parts.insert(0, "**")
        while len(parts) > 1 and parts[-1] == "**":
            parts.pop()  # `secrets/**` and `secrets` cover the same files
        self.anywhere = not self.absolute and parts[:1] == ["**"]
        self.parts = [None if c == "**" else _glob_regex(c.casefold()) for c in parts]
        self.names = [c.casefold() for c in parts]

    def covers(self, comps: list[str]) -> bool:
        """Does the glob match the path or a folder above it?"""
        reach = {0}  # how many components are used up after each part of the glob
        for part in self.parts:
            if part is None:
                reach = set(range(min(reach), len(comps) + 1)) if reach else reach
            else:
                reach = {i + 1 for i in reach if i < len(comps) and part.fullmatch(comps[i])}
        return bool(self.parts) and any(i > 0 for i in reach)


class Rules:
    """The globs of one policy, for one folder and one call."""

    def __init__(self, globs: list[str], root: str) -> None:
        self.globs = [_Glob(g) for g in globs if g.strip()]
        self.budget = _Budget()
        self.root = root
        self.roots = [_comps(root)]
        real = _comps(os.path.realpath(root))
        if real not in self.roots:
            self.roots.append(real)
        self.seen: dict[tuple[str, str], str] = {}

    def _match(self, comps: list[str]) -> str:
        rel = next((comps[len(r):] for r in self.roots if comps[:len(r)] == r), None)
        for g in self.globs:
            if g.absolute:
                hit = g.covers(comps)
            elif rel is not None:
                hit = g.covers(rel)
            else:
                hit = g.anywhere and g.covers(comps)
            if hit:
                return g.text
        return ""

    def path(self, path: str, base: str) -> str:
        """The glob that covers *path* (no shell globs in it), or ''."""
        key = (path, base)
        if key not in self.seen:
            self.seen[key] = self._path(path, base)
        return self.seen[key]

    def _path(self, path: str, base: str) -> str:
        if "\x00" in path:
            return "unreadable path"
        p = os.path.expanduser(path) if path.startswith("~") else path
        p = keyhome.strip_device(p)
        if os.name == "nt":
            p = _MSYS_DRIVE.sub(lambda m: m.group(1) + ":", p)
        full = p if _is_abs(p) else f"{base}/{p}"
        hit = self._match(_comps(full))
        if hit or keyhome.is_network_path(full) or len(full) > 4096:
            return hit
        self.budget.lookup()
        try:
            return self._match(_comps(os.path.realpath(full)))
        except (OSError, ValueError):
            return ""  # the system can't open it either; the written form was checked

    def inside(self, folder: str, base: str, dot_rule: bool, skip: frozenset[str] = frozenset()) -> str:
        """The glob that covers a file directly in *folder*, or ''. Not for the project
        folder or one above it: nobody could search the project any more."""
        p = folder if _is_abs(keyhome.strip_device(folder)) else f"{base}/{folder}"
        comps = _comps(p)
        if any(r[:len(comps)] == comps for r in self.roots):
            return ""
        return self.expand(folder.rstrip("/\\") + "/*", base, dot_rule, skip)

    def expand(self, word: str, base: str, dot_rule: bool, skip: frozenset[str] = frozenset()) -> str:
        """The glob that covers a file the shell glob *word* would become, or ''."""
        from sandbox.connector.classify import _comp_match, _norm_component

        p = keyhome.strip_device(os.path.expanduser(word) if word.startswith("~") else word)
        if os.name == "nt":
            p = _MSYS_DRIVE.sub(lambda m: m.group(1) + ":", p)
        parts = [c for c in p.split("/") if c]
        if keyhome.is_network_path(p):
            return self.path(word, base)
        if _is_abs(p):
            start = [parts.pop(0) + "/"] if _DRIVE.match(p) else ["/"]
        else:
            start = [base]
        found = start
        for part in parts:
            if not any(c in part for c in "*?["):
                found = [os.path.join(f, part) for f in found]
                continue
            pattern = _norm_component(part)
            nxt: list[str] = []
            for folder in found:
                try:
                    with os.scandir(folder) as entries:
                        for e in entries:
                            self.budget.entry()
                            name = _norm_component(e.name)
                            if name not in skip and _comp_match(pattern, name, dot_rule=dot_rule):
                                nxt.append(os.path.join(folder, e.name))
                except OSError:
                    continue
            found = nxt
        for f in found:
            hit = self.path(f, base)
            if hit:
                return hit
        return ""


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

def _rules(globs: list[str], root: str) -> Rules | None:
    return Rules(globs, root) if any(g.strip() for g in globs) else None


def path_hit(path: str, globs: list[str], root: str, base: str) -> str:
    """The glob that keeps the agent from reading *path*, or ''."""
    rules = _rules(globs, root)
    try:
        return rules.path(path, base) if rules and path else ""
    except _TooMany:
        return _TOO_MANY


def search_hit(path: str, pattern: str, globs: list[str], root: str, base: str, *,
               contents: bool = False) -> str:
    """The same for a Grep or Glob call that searches *path* for files named *pattern*.

    *contents*: the call shows what is in the files (Grep), not only their names.
    Only a pattern that singles the file out counts. ``*`` or ``*.json`` over a whole folder
    is a search of the folder, which is the limit stated above.
    """
    from sandbox.connector.classify import _brace_expand

    rules = _rules(globs, root)
    if rules is None:
        return ""
    try:
        hit = rules.path(path, base) if path else ""
        if hit:
            return hit
        if not pattern or pattern.startswith("!"):
            return rules.inside(path or ".", base, True) if contents else ""
        try:
            variants = _brace_expand(pattern.replace("\\", "/"))
        except ValueError:
            return _TOO_MANY
        for v in variants:
            hit = _pattern_hit(rules, v, path or base, base)
            if not hit and contents:
                hit = _glob_reaches(rules, v, path or base, base)
            if hit:
                return hit
    except _TooMany:
        return _TOO_MANY
    return ""


def _pattern_hit(rules: Rules, pattern: str, folder: str, base: str) -> str:
    parts = [c for c in pattern.split("/") if c and c != "."]
    if not parts:
        return ""
    where = pattern if _is_abs(pattern) else f"{folder}/{pattern}"
    fixed = [c for c in where.split("/")]
    n = next((i for i, c in enumerate(fixed) if any(ch in c for ch in "*?[")), len(fixed))
    # The part before the first wildcard is a plain path: `secrets/**`, `conf/prod.yml`.
    literal = "/".join(fixed[:n])
    if literal:
        hit = rules.path(literal, base)
        if hit:
            return hit
    # `.env*` and `**/*.pem` against the name a glob ends in.
    from sandbox.connector.classify import _comp_match

    last = parts[-1].casefold()
    if not last.strip("*?."):
        return ""
    for g in rules.globs:
        name = g.names[-1] if g.names else ""
        if g.anywhere and name and (name == last or _comp_match(last, name, dot_rule=False)):
            return g.text
    return ""


def _glob_reaches(rules: Rules, pattern: str, folder: str, base: str) -> str:
    """`conf/*.yml`, or `*.yml` in `conf`: look at the files the glob stands for."""
    where = keyhome.strip_device(pattern if _is_abs(pattern) else f"{folder}/{pattern}")
    if not _is_abs(where):
        where = f"{base}/{where}"
    parts = where.split("/")
    n = next((i for i, c in enumerate(parts) if any(ch in c for ch in "*?[")), len(parts))
    fixed = _comps("/".join(parts[:n]))
    if n == len(parts) or any(r[:len(fixed)] == fixed for r in rules.roots):
        return ""  # a search of the whole project
    # `**` also stands for no folder at all.
    for form in {"/".join(c for c in parts if c != "**"), where}:
        hit = rules.expand(form, base, True)
        if hit:
            return hit
    return ""


def _multiline_prose(value: str, base: str) -> bool:
    """Only discount a multiline sentence when it cannot name an existing file."""
    text = value.strip()
    if "\n" not in text or not any(" " in line.strip() for line in text.splitlines()):
        return False
    path = keyhome.strip_device(os.path.expanduser(value))
    if ".." in path.split("/") or keyhome.is_network_path(path) or any(c in path for c in "*?[]"):
        return False
    if os.name == "nt":  # newlines are illegal in Windows file names
        return True
    try:
        os.stat(os.path.join(base, value), follow_symlinks=False)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    return False


def argument_hit(tool_input: dict, globs: list[str], root: str, base: str) -> str:
    """The same for any argument of another tool that is a path."""
    rules = _rules(globs, root)
    if rules is None:
        return ""
    left = 2000
    todo: list[object] = [tool_input]
    try:
        while todo:
            v = todo.pop()
            if isinstance(v, dict):
                todo.extend(v.values())
            elif isinstance(v, (list, tuple)):
                todo.extend(v)
            elif isinstance(v, str) and v.strip():
                # Field names do not guarantee a tool treats this as prose.
                text = v
                if v.lower().startswith("file://"):
                    text = unquote(v[7:])
                elif re.match(r"^[A-Za-z][A-Za-z0-9+.\-]+://", v):
                    continue
                left -= 1
                if left < 0:
                    return _TOO_MANY
                # file:///C:/x leaves /C:/x
                text = re.sub(r"^/(?=[A-Za-z]:)", "", text)
                if "\n" in text and text.strip() != text and "\n" not in text.strip():
                    hit = rules.path(text.strip(), base)
                    if hit:
                        return hit
                hit = rules.path(text, base)
                if hit and not ("\n" in text and _multiline_prose(text, base)):
                    return hit
    except _TooMany:
        return _TOO_MANY
    return ""


# ---------------------------------------------------------------------------
# shell commands
# ---------------------------------------------------------------------------

def command_hit(command: str, shell: str, globs: list[str], root: str, cwd: str) -> str:
    """The glob a shell command would read past, or ''."""
    rules = _rules(globs, root)
    if rules is None:
        return ""
    try:
        return _command(rules, command, shell, [cwd or root], 0)
    except (_TooMany, shellwords.Bound):
        return _TOO_MANY
    except ValueError:  # a brace group with more than 256 results
        return _TOO_MANY


def _command(rules: Rules, command: str, shell: str, bases: list[str], depth: int) -> str:
    try:
        lexed = shellwords.lex(command, shell, time.monotonic() + 1.0)
    except shellwords.LexError:
        return ""  # refused as a whole at the top; inside a string it is not a command
    indirect = bool(lexed.reasons) or any(shellwords.segment_reasons(s) for s in lexed.segments)
    for seg in lexed.segments:
        names = shellwords.bases(seg.words[0].raw) if seg.words else set()
        words = list(seg.words[1:])
        if names & _NAMES_ONLY and not indirect:
            words = []
        elif names & _GREPS and shell != "pwsh":
            words = _without_pattern(words)
        words += [t for op, t in seg.redirs if op.startswith("<") and op not in ("<<", "<<-", "<<<", "<&")]
        for w in words:
            hit = _word(rules, w, shell, bases)
            if hit:
                return hit
        hit = _folder_search(rules, names, seg.words, words, bases)
        if hit:
            return hit
        if indirect and depth < _MAX_DEPTH and shellwords.segment_reasons(seg):
            # `bash -c "cat .env"`, `python -c "open('.env')"`: the string is code.
            for w in seg.words[1:]:
                if not re.search(r"[\s('\"]", w.raw):
                    continue
                for m in _LITERAL.finditer(w.raw):
                    text = m.group(1) or m.group(2) or ""
                    hit = rules.path(text, bases[0]) if text.strip() else ""
                    if hit:
                        return hit
                hit = _command(rules, w.raw, "bash", list(bases), depth + 1)
                if hit:
                    return hit
        if names & {"cd", "chdir", "pushd", "set-location", "sl"}:
            for w in seg.words[1:]:
                if not w.raw.startswith("-"):
                    target = os.path.expanduser(w.raw) if w.raw.startswith("~") else w.raw
                    bases += [b for b in (os.path.normpath(os.path.join(x, target)) for x in list(bases))
                              if b not in bases]
                    break
            if len(bases) > 256:
                raise _TooMany
    return ""


def _folder_search(rules: Rules, names: set[str], every: list, words: list, bases: list[str]) -> str:
    """`rg x conf`, `grep -r x conf`, `git diff conf`: the command reads the files in it."""
    options = [w.raw for w in every[1:] if w.raw.startswith("-")]
    short = "".join(o[1:] for o in options if re.fullmatch(r"-[A-Za-z.]+", o))
    folders = [w.raw for w in words if not w.raw.startswith("-")]
    skip: frozenset[str] = frozenset()
    if "rg" in names:
        dot_rule = not ("u" in short or "." in short or any(o.startswith(("--hidden", "--unr")) for o in options))
    elif names & (_GREPS | {"diff"}):
        if not (set(short) & {"r", "R"} or any(o.startswith(("--rec", "--deref")) for o in options)):
            return ""
        dot_rule = False
        skip = frozenset(o.split("=", 1)[1].casefold() for o in options if o.startswith("--exclude="))
    elif "git" in names and _GIT_SHOWS & {f.casefold() for f in folders[:2]}:
        dot_rule = True  # git shows tracked files; a `.env` seldom is one
    else:
        return ""
    if not folders:
        folders = ["."]
    for f in folders:
        for v in {f.replace("\\", "/"), f.replace("\\", "")}:
            for base in bases:
                hit = rules.inside(v, base, dot_rule, skip) if v else ""
                if hit:
                    return hit
    return ""


def _without_pattern(words: list) -> list:
    """The words of a grep without the text it looks for: `grep .env README.md`."""
    for w in words:
        if re.match(r"-[A-Za-z]*[ef]|--(regexp|file|r|f)", w.raw):
            return words  # the pattern came with an option, so every other word is a file
    for i, w in enumerate(words):
        if not w.raw.startswith("-"):
            return words[:i] + words[i + 1:]
    return words


def _word(rules: Rules, w: shellwords.Word, shell: str, bases: list[str]) -> str:
    from sandbox.connector.classify import _brace_expand

    raw = w.raw
    if not raw or re.match(r"--(exclude|ignore)", raw):
        return ""
    if "://" in raw and "file://" not in raw.lower():
        return ""  # a web address
    cands = {raw}
    cands.update(p for p in re.split(r"[=@,:]", raw) if p)  # --opt=x, HEAD:x, -Path:x, @x
    m = re.match(r"-[A-Za-z]+", raw)
    if m:  # -f.env
        cands.update(raw[i:] for i in range(2, m.end() + 1))
    for c in list(cands):  # git pathspec magic: `:(top).env`
        if c.startswith("(") and ")" in c and "exclude" not in c:
            cands.add(c.split(")", 1)[1])
    readings: set[str] = set()
    for c in cands:
        for v in {c.replace("\\", "/"), c.replace("\\", "").replace("^", "")}:
            readings.update(x for x in _brace_expand(v) if x)
    dot_rule = shell != "pwsh"
    for r in readings:
        if r.startswith("!"):
            continue
        for base in bases:
            hit = rules.path(r, base)
            if not hit and any(c in r for c in "*?["):
                hit = rules.expand(r, base, dot_rule)
            if hit:
                return hit
    return ""


__all__ = ["argument_hit", "command_hit", "path_hit", "search_hit"]
