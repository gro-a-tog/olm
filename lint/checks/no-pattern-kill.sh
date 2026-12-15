#!/bin/sh
# usage: no-pattern-kill.sh [file...]
#
# Fails when a script finds or stops processes by a name or a pattern that
# the processes of other checkouts match: `pkill` or `killall` in a shell
# script or a Python file, and in a shell script a `pgrep` that is not by a
# parent (`-P`).
#
# Agents work on olm in several checkouts at once, each running the same
# commands. On 2026-12-12 in zui, an agent ran `pkill -f` on the command
# line of `zig build test` to stop its own run, and ended the test step of
# another checkout's landing. zui's check of the same name refuses such a
# command in a file, and this one carries the rule over. Stop a process by
# the id that started it.
#
# With files named, it reads those. With none, it reads every shell script
# and Python file that git tracks or would add. Run from the repository root.
set -u

if [ $# -gt 0 ]; then
    files=$(printf '%s\n' "$@")
else
    files=$({
        git ls-files
        git ls-files --others --exclude-standard
    } | sort -u | grep -E -e '\.(sh|py)$')
fi

# In two parts, so that this script does not find itself.
kill_by_name='(^|[^A-Za-z0-9_-])(p''kill|kill''all)([^A-Za-z0-9_-]|$)'
find_by_name='(^|[^A-Za-z0-9_-])p''grep([^A-Za-z0-9_-]|$)'

hits=$(printf '%s\n' "$files" | while IFS= read -r file; do
    [ -f "$file" ] || continue
    grep -n -H -E -e "$kill_by_name" "$file" | grep -v -E '^[^:]*:[0-9]+:[[:space:]]*#'
    case $file in
    *.sh) grep -n -H -E -e "$find_by_name" "$file" | grep -v -E '^[^:]*:[0-9]+:[[:space:]]*#' | grep -v -E -e '-P[[:space:]]' ;;
    esac
done | cut -c1-160)

if [ -n "$hits" ]; then
    echo "These lines find or stop processes by a name or a pattern, which the processes of another checkout match:" >&2
    printf '%s\n' "$hits" | sed 's/^/  /' >&2
    echo "Keep the id of the process the script started (\$! in a shell) and stop that one, or find processes by their parent with p""grep -P." >&2
    exit 1
fi
