#!/bin/sh
# haltwire badge for the status line of Claude Code (macOS and Linux, no Python).
#
#   "statusLine": {"type": "command", "refreshInterval": 2, "command":
#     "/bin/sh '<folder>/statusline.sh'"}
#
# `haltwire badge on` writes this entry.
#
# It reads Claude's input from standard input and the status file that the haltwire hook
# wrote for this session. Whatever is missing, damaged or belongs to something else gives
# [FLINCH ?]. Only fixed words and numbers are printed, never text from a file.
PATH=/usr/bin:/bin:$PATH
LC_ALL=C
export PATH LC_ALL
unset IFS CDPATH

unknown() {
    printf '\033[33m[FLINCH ?]\033[0m\n'
    exit 0
}

# A strict JSON reader for awk. It calls node(path) for every object and array and
# leaf(path, kind, text) for every other value. Paths look like /hooks/PreToolUse/[]/hooks.
# Control characters in a text become \001, which no accepted value may contain.
json='
{ text = text $0 "\n" }
function space() { while (at <= size && index(" \t\r\n", substr(text, at, 1))) at++ }
function hex(s,    i, d, n) {
    n = 0
    for (i = 1; i <= 4; i++) {
        d = index("0123456789abcdef", tolower(substr(s, i, 1)))
        if (!d || length(s) < 4) { bad = 1; return 0 }
        n = n * 16 + d - 1
    }
    return n
}
function utf8(n) {
    if (n < 32) return "\001"
    if (n < 128) return sprintf("%c", n)
    if (n < 2048) return sprintf("%c%c", 192 + int(n / 64), 128 + n % 64)
    if (n < 65536) return sprintf("%c%c%c", 224 + int(n / 4096), 128 + int(n / 64) % 64, 128 + n % 64)
    return sprintf("%c%c%c%c", 240 + int(n / 262144), 128 + int(n / 4096) % 64, 128 + int(n / 64) % 64, 128 + n % 64)
}
function string(    out, part, c, n) {
    at++
    while (!bad) {
        part = substr(text, at, 256)
        if (part == "") { bad = 1; break }
        if (!match(part, /["\\\001-\037]/)) { out = out part; at += length(part); continue }
        out = out substr(part, 1, RSTART - 1)
        at += RSTART - 1
        c = substr(text, at, 1)
        if (c == "\"") { at++; return out }
        if (c != "\\") { bad = 1; break }
        c = substr(text, at + 1, 1)
        at += 2
        if (c == "u") {
            n = hex(substr(text, at, 4)); at += 4
            if (n >= 55296 && n < 56320 && substr(text, at, 2) == "\\u") {
                n = 65536 + (n - 55296) * 1024 + hex(substr(text, at + 2, 4)) - 56320; at += 6
            }
            out = out utf8(n)
        }
        else if (c == "\"" || c == "\\" || c == "/") out = out c
        else if (c != "" && index("bfnrt", c)) out = out "\001"
        else bad = 1
    }
    return ""
}
function value(path, depth,    c, end, key) {
    if (bad || depth > 60) { bad = 1; return }
    space()
    c = substr(text, at, 1)
    if (c == "{" || c == "[") {
        end = (c == "{") ? "}" : "]"
        node(path)
        at++; space()
        if (substr(text, at, 1) == end) { at++; return }
        while (!bad) {
            key = "[]"
            if (end == "}") {
                space()
                if (substr(text, at, 1) != "\"") { bad = 1; return }
                key = string()
                if (key !~ /^[A-Za-z0-9_]+$/) key = "?"
                space()
                if (substr(text, at, 1) != ":") { bad = 1; return }
                at++
            }
            value(path "/" key, depth + 1)
            space()
            c = substr(text, at, 1); at++
            if (c == end) return
            if (c != ",") bad = 1
        }
        return
    }
    if (c == "\"") { c = string(); if (!bad) leaf(path, "string", c); return }
    if (!match(substr(text, at, 64), /^(true|false|null|-?(0|[1-9][0-9]*)([.][0-9]+)?([eE][+-]?[0-9]+)?)/)) { bad = 1; return }
    c = substr(text, at, RLENGTH); at += RLENGTH
    leaf(path, "other", c)
}
function parse() { at = 1; size = length(text); value("", 0); space(); if (at <= size) bad = 1 }
'

now=$(date +%s) || unknown
export now

# --- which session and project? ---------------------------------------------------------
call=$(awk "$json"'
    function node(p) {}
    function leaf(p, k, v) {
        if (p == "/session_id") { ns++; if (k == "string") session = v }
        if (p == "/workspace/project_dir") { np++; if (k == "string") project = v }
    }
    END {
        parse()
        if (bad || ns != 1 || np != 1 || session !~ /^[A-Za-z0-9-]+$/ || length(session) < 8 || length(session) > 80) exit 1
        if (project !~ /^\// || project ~ /[\001-\037]/) exit 1
        print session; print project
    }') || unknown
{ IFS= read -r session; IFS= read -r project; } <<EOF
$call
EOF

# --- the status file, in the same place as key_home_root() in keyhome.py ------------------
if [ -n "${SANDBOX_KEY_HOME:-}" ]; then
    keys=$SANDBOX_KEY_HOME
elif [ "$(uname -s)" = Darwin ]; then
    keys=${HOME:-}/'Library/Application Support/agg/keys'
else
    case ${XDG_DATA_HOME:-} in
        /*) keys=$XDG_DATA_HOME/agg/keys ;;
        *) keys=${HOME:-}/.local/share/agg/keys ;;
    esac
    [ -n "${HOME:-}${XDG_DATA_HOME:-}" ] || unknown
fi
case $keys in /*) ;; *) unknown ;; esac
file=$keys/status/$session.json
[ -f "$file" ] && [ -r "$file" ] || unknown
fields=$(session=$session awk "$json"'
    function node(p) { seen[p]++ }
    function leaf(p, k, v) {
        seen[p]++; kind[p] = k; val[p] = v
        if (p == "/freeze_files/[]") { flags = flags v "\n"; if (k != "string" || v !~ /^\//) bad = 1 }
        if (v ~ /[\001-\037]/) bad = 1
    }
    function need(p, k) { if (seen[p] != 1 || kind[p] != k) bad = 1 }
    END {
        parse()
        need("/format", "other"); need("/agent", "string"); need("/session", "string"); need("/root", "string")
        need("/preset", "string"); need("/blocked", "other"); need("/pending_dir", "string")
        need("/hook_file", "string"); need("/hook_marker", "string"); need("/updated", "other")
        if (seen["/freeze_files"] != 1 || flags == "") bad = 1
        if (val["/format"] != "1" || val["/agent"] != "claude" || val["/session"] != ENVIRON["session"]) bad = 1
        # Empty: the policy names no template, or one that haltwire does not know.
        if (val["/preset"] == "") val["/preset"] = "custom"
        else if (val["/preset"] !~ /^(solo|team|strict)$/) bad = 1
        if (val["/blocked"] !~ /^(0|[1-9][0-9]*)$/ || length(val["/blocked"]) > 6) bad = 1
        if (seen["/wait_seconds"]) {
            need("/wait_seconds", "other")
            if (val["/wait_seconds"] !~ /^(0|[1-9][0-9]?)$/ || val["/wait_seconds"] + 0 > 55) bad = 1
        } else val["/wait_seconds"] = 55
        if (val["/updated"] !~ /^[0-9]+([.][0-9]+)?$/ || val["/updated"] + 0 > ENVIRON["now"] + 300 || val["/updated"] < 100000000) bad = 1
        if (val["/root"] !~ /^\/./ || val["/pending_dir"] !~ /^\/./ || val["/hook_file"] !~ /^\/./) bad = 1
        if (length(val["/hook_marker"]) < 8) bad = 1
        if (bad) exit 1
        print val["/wait_seconds"]
        print val["/root"]; print val["/preset"]; print val["/blocked"]; print val["/pending_dir"]
        print val["/hook_file"]; print val["/hook_marker"]; printf "%s", flags
    }' "$file") || unknown
{
    IFS= read -r limit
    IFS= read -r root; IFS= read -r preset; IFS= read -r blocked; IFS= read -r pending
    IFS= read -r hook_file; IFS= read -r hook_marker
} <<EOF
$fields
EOF

# Claude may be started in a subfolder of the project, or through a link to it.
root=${root%/}
case $project/ in
    "$root"/*) ;;
    *)
        real=$(cd -P "$project" 2>/dev/null && pwd -P) || unknown
        case $real/ in "$root"/*) ;; *) unknown ;; esac ;;
esac
# A key home inside the project (or around it) could be the project's own invention.
case $keys/ in "$root"/*) unknown ;; esac
case $root/ in "${keys%/}"/*) unknown ;; esac

# --- is the hook still in the settings file, and are hooks still on there? ----------------
[ -f "$hook_file" ] && [ -r "$hook_file" ] || unknown
marker=$hook_marker awk "$json"'
    function node(p) { seen[p]++ }
    function leaf(p, k, v) {
        seen[p]++
        if (p == "/disableAllHooks" && v != "false") bad = 1
        if (k == "string" && index(p, "/hooks/PreToolUse/[]/hooks/[]/") == 1 && index(v, ENVIRON["marker"])) found = 1
    }
    END { parse(); exit (bad || !found || seen["/hooks"] != 1 || seen["/hooks/PreToolUse"] != 1) }' "$hook_file" || unknown

# --- frozen when any flag exists, whatever is in it ---------------------------------------
frozen=''
unsure=''
skip=7
while IFS= read -r flag; do
    if [ "$skip" -gt 0 ]; then skip=$((skip - 1)); continue; fi
    if [ -e "$flag" ] || [ -L "$flag" ]; then frozen=yes; break; fi
    # Not there, or not allowed to look?
    up=${flag%/*}
    while [ -n "$up" ] && [ ! -d "$up" ]; do up=${up%/*}; done
    [ -x "${up:-/}" ] || unsure=yes
done <<EOF
$fields
EOF
if [ -n "$frozen" ]; then
    printf '\033[1;97;41m[FLINCH FROZEN]\033[0m\n'
    exit 0
fi
[ -z "$unsure" ] || unknown

# --- every file in pending/ is one question ------------------------------------------------
[ -d "$pending" ] && [ -r "$pending" ] && [ -x "$pending" ] || unknown
waiting=''
for try in 1 2 3; do
    set -- "$pending"/*.json
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then set --; waiting=none; break; fi
    # A question answered while this runs is gone: look again.
    waiting=$(awk -v limit="$limit" '
        BEGIN {
            now = ENVIRON["now"]; oldest = now
            for (i = 1; i < ARGC; i++) {
                lines = made = retry = 0; last = ""
                while ((got = (getline line < ARGV[i])) > 0) {
                    if (++lines == 1 && line !~ /^[{]/) exit 1
                    if (line ~ /^  "kind": "tool_call",?\r?$/) retry = 1
                    if (line ~ /^  "created_at": [0-9]+([.][0-9]+)?,?\r?$/) {
                        made++
                        gsub(/[^0-9.]/, "", line)
                        if (line + 0 > now + 5 || line + 0 < 100000000) exit 1
                        created = line + 0
                    }
                    if (line ~ /[^ \t\r]/) last = line
                }
                close(ARGV[i])
                if (got < 0 || made != 1 || last !~ /[}][ \t\r]*$/) exit 1
                if (!retry && limit > 0 && now - created < limit) {
                    live = 1
                    if (created < oldest) oldest = created
                }
            }
            if (live) printf "%ds", int(now - oldest)
            else print "none"
        }' "$@" 2>/dev/null) && break
    waiting=''
done
case $waiting in
    '') unknown ;;
    none) printf '\033[32m[FLINCH %s]\033[0m %s pending \302\267 %s blocked\n' "$preset" "$#" "$blocked" ;;
    *)
        # Two frames: they change every two seconds, the refreshInterval above.
        style='1;38;5;214'
        [ $((now / 2 % 2)) = 0 ] || style='7;38;5;214'
        printf '\033[%sm[FLINCH %s] %s pending \302\267 %s blocked \302\267 WAITING %s\033[0m\n' \
            "$style" "$preset" "$#" "$blocked" "$waiting" ;;
esac
exit 0
