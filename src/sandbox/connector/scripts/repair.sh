#!/bin/sh
# haltwire repair tool for macOS and Linux. It needs no Python, only /bin/sh and the
# standard tools.
#
#   sudo /bin/sh repair.sh repair
#   sudo /bin/sh repair.sh uninstall [--yes]
#
# Exit codes: 0 done, 1 refused and nothing changed, 2 wrong arguments,
# 3 changed something, but a person still has to act (the output says what).
#
# --test-root <folder> is for haltwire's own tests. It works on made-up folders inside
# <folder> and nowhere else. It refuses to run as root, so it can only change files the
# caller could change anyway.

# This runs as root: use the system's own tools, whatever the caller's settings say.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL
unset IFS CDPATH ENV BASH_ENV GREP_OPTIONS POSIXLY_CORRECT
umask 022
set -f

changed=''
notes=''
newline='
'
checked=$newline

say() { printf '%s\n' "$*"; }

show_notes() {
    [ -z "$notes" ] || printf '%s' "$notes"
}

stop() {
    say "STOPPED: $*"
    show_notes
    if [ -n "$changed" ]; then
        say 'The changes listed above were made, the rest was not. Solve the problem and run the same command again: it goes on from here.'
        exit 3
    fi
    say 'Nothing was changed.'
    exit 1
}

note() { notes="${notes}NOTE: $*$newline"; }

did() {
    changed=yes
    say "$*"
}

there() { [ -e "$1" ] || [ -L "$1" ]; }

good_name() {
    case $1 in
        '' | . | .. | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    [ "${#1}" -le 80 ]
}

# --- rights -----------------------------------------------------------------------------

# Refuse a link, an owner who isn't root, and rights that let anyone else change the item.
check_place() {
    case $checked in *"$newline$1$newline"*) return ;; esac
    checked=$checked$1$newline
    read -r mode _ owner _ <<EOF
$(ls -ldn "$1" 2>/dev/null)
EOF
    case $mode in
        l*) stop "$1 is a link. haltwire never installs links here. Find out who made it and remove it, then start this again." ;;
        [d-]*) ;;
        *) stop "$1 can't be checked. Look at it with: ls -ld \"$1\"" ;;
    esac
    if [ "$owner" != "$trusted" ]; then
        stop "$1 belongs to an ordinary user, who could have changed it. Check what is in it. If it is right, run: sudo chown 0:0 \"$1\"   Then start this again."
    fi
    case $mode in
        ?????w* | ????????w*)
            stop "$1 can be changed by an ordinary user. Check what is in it. If it is right, run: sudo chmod go-w \"$1\"   Then start this again." ;;
    esac
    if [ "$system" = Darwin ]; then
        # macOS keeps extra rights that the mode doesn't show.
        case $(ls -lden "$1" | sed -n '2,$p' | grep ' allow ') in
            *write* | *append* | *delete* | *add_* | *chown*)
                stop "$1 has an access list that lets someone change it. Look at it with: ls -lde \"$1\"   Remove the entry with chmod -a, then start this again." ;;
        esac
    fi
}

# Every folder from / (in a test: from the test folder) down to the item.
check_chain() {
    if [ -n "$test_root" ]; then
        at=$test_root
        rest=${1#"$test_root"/}
    else
        at=''
        rest=${1#/}
        check_place /
    fi
    [ -z "$at" ] || check_place "$at"
    while [ -n "$rest" ]; do
        at=$at/${rest%%/*}
        case $rest in
            */*) rest=${rest#*/} ;;
            *) rest='' ;;
        esac
        check_place "$at"
    done
}

# Everything below a folder that is about to be used.
check_tree() {
    bad=$(find "$1" \( ! -user "$trusted" -o ! -type l \( -perm -020 -o -perm -002 \) \) -print 2>&1 | sed -n 1p)
    [ -z "$bad" ] || stop "$bad belongs to an ordinary user or can be changed by one, so $1 can't be trusted. To remove haltwire, run: $run_uninstall"
    bad=$(find "$1" -type l ! -path "*/python/*" -print 2>&1 | sed -n 1p)
    [ -z "$bad" ] || stop "$bad is a link. haltwire never installs links here. Find out who made it and remove it, then start this again."
}

# --- our own files ----------------------------------------------------------------------

# load FILE: read a file in the layout json.dumps(..., indent=2) writes: one key per line.
load() {
    fields=$newline
    state=before
    [ -f "$1" ] && [ -r "$1" ] || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        case $state:$line in
            'before:{') state=inside ;;
            'inside:}') state=after ;;
            inside:*)
                line=${line#"${line%%[! ]*}"}
                fields=$fields${line%,}$newline ;;
            *) return 1 ;;
        esac
    done <"$1"
    [ "$state" = after ] && raw_field format && [ "$field" = 1 ]
}

# raw_field KEY: sets field to what follows the key, which must be there exactly once.
raw_field() {
    mark="$newline\"$1\": "
    case $fields in
        *"$mark"*"$mark"*) return 1 ;;
        *"$mark"*) field=${fields#*"$mark"} ;;
        *) return 1 ;;
    esac
    field=${field%%"$newline"*}
}

# text_field KEY: the same for a text without quotes or backslashes in it.
text_field() {
    raw_field "$1" || return 1
    case $field in '"'*'"') ;; *) return 1 ;; esac
    field=${field#?}
    field=${field%?}
    case $field in *[\"\\]*) return 1 ;; esac
}

read_install() {
    load "$1" && text_field runtime && runtime=$field && text_field previous_runtime && older=$field &&
        text_field claude_file && claude_named=$field && text_field codex_file && codex_named=$field
}

check_hook_names() {
    if [ -n "$claude_named" ] && [ "$claude_named" != "$claude_file" ]; then
        wrong=$claude_named
        right=$claude_file
    elif [ -n "$codex_named" ] && [ "$codex_named" != "$codex_file" ] && [ "$codex_named" != "$codex_alias" ]; then
        wrong=$codex_named
        right=$codex_file
    else
        return 0
    fi
    stop "$here/install.json names $wrong as a hook file, but haltwire uses only $right. Find out who changed it. Remove the haltwire entry from that file by hand before you remove haltwire."
}

# read_active RUNTIME: sets active and previous; fails when the file can't be used.
read_active() {
    file=$here/runtime/$1/active.json
    active=''
    previous=''
    there "$file" || return 1
    check_chain "$file"
    load "$file" && text_field active && active=$field && text_field previous && previous=$field || return 1
    if ! good_name "$active" || { [ -n "$previous" ] && ! good_name "$previous"; }; then
        stop "$file contains a name that haltwire never writes. The file was changed by someone else. Find out by whom. To remove haltwire, run: $run_uninstall"
    fi
}

saved_ok() {
    there "$here/runtime/$1/launcher.saved" || return 1
    check_chain "$here/runtime/$1/launcher.saved"
    copy=$here/runtime/$1/launcher.saved
    [ -f "$copy" ] && grep -q '[^[:space:]]' "$copy" || return 1
    digest=$here/runtime/$1/launcher.sha256
    if there "$digest"; then
        check_chain "$digest"
        expected=$(cat "$digest") || stop "Cannot read $digest."
        if command -v sha256sum >/dev/null; then
            actual=$(sha256sum <"$copy") || stop "Cannot check $copy."
        elif command -v shasum >/dev/null; then
            actual=$(shasum -a 256 <"$copy") || stop "Cannot check $copy."
        else
            stop "No SHA-256 tool available to check $copy."
        fi
        [ "$expected" = "${actual%% *}" ] || stop "$copy does not match $digest. Cannot restore the launcher."
    fi
}

launcher_ok() {
    there "$here/runtime/$1/launcher.py" || return 1
    check_chain "$here/runtime/$1/launcher.py"
    cmp -s "$here/runtime/$1/launcher.py" "$here/runtime/$1/launcher.saved"
}

# --- changing files ---------------------------------------------------------------------

# Run the producer directly so a partial write never reaches put.
prepare() {
    output=$1
    shift
    tmp=$(mktemp "$output.XXXXXXXX") || stop "$output could not be staged."
    if "$@" >"$tmp" && chmod 644 "$tmp" && { [ -n "$test_root" ] || chown 0:0 "$tmp"; }; then
        return
    fi
    rm -f "$tmp"
    stop "$output could not be written."
}

# put FILE MESSAGE: replace FILE with the prepared file in one step.
put() {
    if [ -s "$tmp" ] && mv -f "$tmp" "$1" 2>/dev/null; then
        did "$2"
    else
        rm -f "$tmp"
        stop "$1 could not be replaced."
    fi
}

restore_launcher() {
    launcher_ok "$1" && return
    prepare "$here/runtime/$1/launcher.py" cat "$here/runtime/$1/launcher.saved"
    put "$here/runtime/$1/launcher.py" "Restored the launcher of runtime $1."
}

# --- repair -----------------------------------------------------------------------------

# check_hook AGENT FILE: decide what has to happen with one hook file.
check_hook() {
    if ! there "$2"; then
        note "$1 is not protected: $2 is missing. Run \"haltwire init --global\" as administrator."
        return 1
    fi
    check_chain "$2"
    [ -f "$2" ] || stop "$2 is not a file. Look at it, then start this again."
    if [ "$target" != "$runtime" ] && grep -qF "$here/runtime/$runtime/" "$2"; then return 0; fi
    grep -qF "$here/runtime/$target/" "$2" ||
        note "$1 is not protected by this runtime: $2 does not start it. Run \"haltwire init --global\" as administrator."
    return 1
}

# switch_hook AGENT FILE: replace the runtime path, nothing else.
switch_hook() {
    from=$(sed 's/[][\\.*^$|]/\\&/g' <<EOF
$here/runtime/$runtime/
EOF
    ) || stop "The old runtime path could not be prepared."
    to=$(sed 's/[\\&|]/\\&/g' <<EOF
$here/runtime/$target/
EOF
    ) || stop "The new runtime path could not be prepared."
    prepare "$2" sed "s|$from|$to|g" "$2"
    put "$2" "$1 now uses runtime $target."
}

repair() {
    nothing="Nothing can be restored. To unblock the agents, remove haltwire with: $run_uninstall"
    there "$here" || stop "haltwire is not installed for this computer: $here does not exist."
    check_chain "$here"
    config=$here/install.json
    there "$config" || stop "$config is missing, so it is not known which runtime is in use. $nothing"
    check_chain "$config"
    read_install "$config" || stop "$config is damaged, so it is not known which runtime is in use. $nothing"
    if ! good_name "$runtime" || { [ -n "$older" ] && ! good_name "$older"; }; then
        stop "$config contains a name that haltwire never writes. The file was changed by someone else. Find out by whom. $nothing"
    fi
    check_hook_names

    # What is there to go back to?
    folder=$here/runtime/$runtime
    back=''
    from_version=''
    pointer=''
    saved=''
    target=$runtime
    if there "$folder"; then
        check_chain "$folder"
        if read_active "$runtime"; then pointer=yes; fi
        if saved_ok "$runtime"; then saved=yes; fi
        if [ -n "$pointer" ] && [ -n "$saved" ] && [ -n "$previous" ] && there "$folder/versions/$previous"; then
            back=$previous
            from_version=$active
        fi
    fi
    if [ -n "$back" ]; then
        check_chain "$folder/versions/$back"
        check_tree "$folder/versions/$back"
    elif [ -n "$older" ] && [ "$older" != "$runtime" ] && there "$here/runtime/$older"; then
        # Only a complete runtime: its hook must work as soon as the path is replaced.
        check_chain "$here/runtime/$older"
        if read_active "$older" && saved_ok "$older" && [ -d "$here/runtime/$older/versions/$active" ] &&
            { [ -d "$here/runtime/$older/python" ] || [ ! -d "$folder/python" ]; }; then
            check_tree "$here/runtime/$older"
            target=$older
        fi
    fi
    if [ -z "$back" ] && [ "$target" = "$runtime" ]; then
        if [ -z "$saved" ] || [ -z "$pointer" ] || launcher_ok "$runtime"; then
            stop "There is no earlier version of haltwire here, and the launcher can't be restored either. $nothing"
        fi
    fi

    # Check the hook files before the first change.
    edit_claude=''
    edit_codex=''
    if [ -n "$claude_named" ] && check_hook Claude "$claude_file"; then edit_claude=yes; fi
    if [ -n "$codex_named" ] && check_hook Codex "$codex_file"; then edit_codex=yes; fi

    [ -z "$saved" ] || restore_launcher "$runtime"
    if [ -n "$back" ]; then
        prepare "$folder/active.json" printf '{\n  "format": 1,\n  "active": "%s",\n  "previous": ""\n}\n' "$back"
        put "$folder/active.json" "Went back from version $from_version to version $back."
    elif [ "$target" != "$runtime" ]; then
        restore_launcher "$target"
        # install.json last: until then a second run finds the same work and finishes it.
        [ -z "$edit_claude" ] || switch_hook Claude "$claude_file"
        [ -z "$edit_codex" ] || switch_hook Codex "$codex_file"
        prepare "$config" printf '{\n  "format": 1,\n  "runtime": "%s",\n  "previous_runtime": "",\n  "claude_file": "%s",\n  "codex_file": "%s"\n}\n' \
            "$target" "$claude_named" "$codex_named"
        put "$config" "Went back from runtime $runtime to runtime $target."
    fi
    say ''
    say 'Next: start a new agent session and let it read a file.'
    say "If the agent is still blocked, run repair once more, or remove haltwire with: $run_uninstall"
}

# --- uninstall --------------------------------------------------------------------------

# Succeeds only when hooks.json, in the layout haltwire writes, holds nothing but our
# entries. Every line must be one that haltwire writes; anything else counts as foreign.
only_ours() {
    sed 's|\\/|/|g' "$1" | HALTWIRE_OURS="$here/runtime/" awk '
        BEGIN { ours = ENVIRON["HALTWIRE_OURS"] }
        /^[ \t]*[]{}[]+,?[ \t]*$/ { next }
        /^[ \t]*"(hooks|SessionStart|PreToolUse|PostToolUse|PostToolUseFailure|UserPromptSubmit|Notification)": [[{]+[ \t]*$/ { next }
        /^[ \t]*"type": "command",?[ \t]*$/ { next }
        /^[ \t]*"timeout": [0-9]+,?[ \t]*$/ { next }
        /^[ \t]*"onFailure": "block",?[ \t]*$/ { next }
        /^[ \t]*"matcher": "[^"\\]*",?[ \t]*$/ { next }
        /^[ \t]*"(command|commandWindows)": "([^"\\]|\\.)*",?[ \t]*$/ && index($0, ours) { found = 1; next }
        { foreign = 1; exit }
        END { exit (foreign || !found) }'
}

# The previous installer stopped after PostToolUseFailure.
claude_only_ours() {
    HALTWIRE_ROOT="$here/runtime/" awk '
        BEGIN { base = ENVIRON["HALTWIRE_ROOT"] }
        {
            sub(/^[ \t]+/, "")
            if ($0 == "") exit 1
            text = text $0
            if ($0 ~ /^"command": "/) program = substr($0, 13, length($0)-14)
            if (index($0, "/launcher.py\",")) launcher = substr($0, 2, length($0)-3)
        }
        END {
            if (index(launcher, base) != 1) exit 1
            runtime = substr(launcher, length(base)+1)
            sub(/\/launcher\.py$/, "", runtime)
            if (runtime !~ /^[A-Za-z0-9._-]+$/ || runtime == "." || runtime == "..") exit 1
            if (program !~ /^\/[^"\\]*\/python[0-9.]*$/) exit 1
            # System Python is allowed, but never a copy from another runtime.
            if (program ~ /\/\.\.\//) exit 1
            folder = program
            sub(/python[0-9.]*$/, "", folder)
            if (index(program, base) == 1 && folder != base runtime "/python/bin/") exit 1
            handler = "{\"type\": \"command\",\"onFailure\": \"block\",\"timeout\": 120,\"command\": \"" program "\",\"args\": [\"-I\",\"-S\",\"-B\",\"" launcher "\",\"claude\"]}"
            split("SessionStart PreToolUse UserPromptSubmit PostToolUse PostToolUseFailure Notification", events, " ")
            expected = "{\"hooks\": {"
            for (i = 1; i <= 6; i++) {
                expected = expected (i == 1 ? "" : ",") "\"" events[i] "\": [{\"hooks\": [" handler "]}]"
                if (i == 5 && text == expected "}}") exit 0
            }
            exit (text != expected "}}")
        }' "$1"
}

uninstall() {
    installed=''
    if there "$here"; then
        installed=yes
        check_chain "$here"
        [ -d "$here" ] || stop "$here is not a folder. Look at it, then remove it by hand."
        if read_install "$here/install.json"; then
            check_hook_names
        else
            say "$here/install.json is missing or damaged. The hook files are looked up in their fixed places."
        fi
    fi
    claude=''
    if there "$claude_file"; then
        check_chain "$claude_file"
        [ -f "$claude_file" ] || stop "$claude_file is not a file. Remove it by hand, then start this again."
        if ! claude_only_ours "$claude_file"; then
            say "$claude_file has settings haltwire cannot remove safely. Check these launcher lines:"
            grep -nF 'launcher.py' "$claude_file" | cut -d: -f1
            stop "Remove only the haltwire handlers that start $here/runtime/ from $claude_file by hand."
        fi
        claude=yes
    fi
    codex=''
    if there "$codex_file"; then
        check_chain "$codex_file"
        if sed 's|\\/|/|g' "$codex_file" | grep -qF "$here/runtime/"; then
            if ! only_ours "$codex_file"; then
                say "$codex_file holds entries that are not from haltwire, and this script can't edit JSON safely."
                say 'Open the file as administrator and remove every entry whose command contains'
                say "    $here/runtime/"
                say 'These are the lines:'
                sed 's|\\/|/|g' "$codex_file" | grep -nF "$here/runtime/" | tr -d '\000-\010\013-\037\177'
                stop "Remove haltwire's entry from $codex_file by hand, then start this again."
            fi
            codex=yes
        elif grep -q haltwire_codex_machine "$codex_file"; then
            note "$codex_file still holds the hook of an older haltwire (haltwire_codex_machine.py). It is not part of this installation and was left alone."
        fi
    fi
    if [ -z "$installed$claude$codex" ]; then
        say 'haltwire is not installed for this computer. Nothing to remove.'
        return
    fi

    say 'WARNING: this removes haltwire for the whole computer. Every project of every user loses its protection:'
    say 'agents will read, write and run commands without any check by haltwire.'
    say 'Open Claude Code and Codex sessions may go on without protection, or block every message until they are started again.'
    if [ -z "$yes" ]; then
        printf 'Type yes to go on: '
        answer=''
        read -r answer || :
        say ''
        [ "$answer" = yes ] || stop 'Not confirmed.'
    fi

    # The entries go first: a hook whose launcher is missing blocks the agent.
    if [ -n "$claude" ]; then
        rm -f "$claude_file" 2>/dev/null && ! there "$claude_file" || stop "$claude_file could not be removed."
        did "Removed $claude_file."
    fi
    if [ -n "$codex" ]; then
        rm -f "$codex_file" 2>/dev/null && ! there "$codex_file" || stop "$codex_file could not be removed."
        did "Removed $codex_file. It held only haltwire's entry."
    fi
    if [ -n "$installed" ]; then
        # The runtime first and this script last, so it can be started again after an
        # interruption. rm doesn't follow links.
        rm -rf "$here/runtime" 2>/dev/null && ! there "$here/runtime" ||
            stop "$here/runtime could not be removed completely. Close all agents and programs that use it."
        rm -rf "$here" 2>/dev/null && ! there "$here" ||
            stop "$here could not be removed completely. Close all programs that use it."
        did "Removed $here."
    fi
    say ''
    say 'haltwire is removed. Next: start your agents again. In Claude Code, `claude --resume` in the same folder continues a conversation.'
    say 'Each user who turned the status line badge on should run: haltwire badge off'
    say 'To protect this computer again, run "haltwire init --global" as administrator.'
}

# --- start ------------------------------------------------------------------------------

usage() {
    say 'Usage: repair.sh repair | uninstall [--yes]'
    exit 2
}

main() {
    action=''
    yes=''
    test_root=''
    testing=''
    while [ $# -gt 0 ]; do
        case $1 in
            repair | uninstall)
                [ -z "$action" ] || usage
                action=$1 ;;
            --yes) yes=yes ;;
            --test-root)
                [ $# -ge 2 ] || usage
                testing=yes
                test_root=$2
                shift ;;
            *) usage ;;
        esac
        shift
    done
    [ -n "$action" ] || usage

    system=$(uname -s)
    trusted=0
    me=$(id -u)
    run_uninstall="sudo /bin/sh \"$0\" uninstall"
    codex_alias=''
    if [ -n "$testing" ]; then
        [ "$me" != 0 ] || stop '--test-root does not run as root.'
        case $test_root in
            */) false ;;
            /?*) [ -f "$test_root/haltwire-test-folder" ] ;;
            *) false ;;
        esac || stop '--test-root needs the full path of a folder that holds a file named haltwire-test-folder.'
        # These names exist in no real installation, so no spelling of the folder reaches one.
        here=$test_root/test-programs/haltwire
        claude_file=$test_root/test-claude/managed-settings.d/60-haltwire.json
        codex_file=$test_root/test-codex/hooks.json
        [ "$(cat "$test_root/haltwire-test-folder")" != trust-me ] || trusted=$me
        say "TEST in $test_root. The real haltwire is not touched."
    else
        case $system in
            Darwin)
                here='/Library/Application Support/haltwire'
                claude_file='/Library/Application Support/ClaudeCode/managed-settings.d/60-haltwire.json'
                # /etc is a link to /private/etc on macOS.
                codex_file=/private/etc/codex/hooks.json
                codex_alias=/etc/codex/hooks.json ;;
            *)
                here=/opt/haltwire
                claude_file=/etc/claude-code/managed-settings.d/60-haltwire.json
                codex_file=/etc/codex/hooks.json ;;
        esac
        [ "$me" = 0 ] || stop "Administrator rights are needed. This changes $here, $claude_file and $codex_file.
Run: sudo /bin/sh \"$0\" $action"
        case $system in
            Darwin | Linux) ;;
            *) stop 'This script is for macOS and Linux. On Windows use repair.ps1.' ;;
        esac
    fi
    "$action"
    show_notes
    [ -z "$notes" ] || exit 3
    exit 0
}

# The whole script is read before anything runs, because uninstall removes it.
main "$@"
exit
