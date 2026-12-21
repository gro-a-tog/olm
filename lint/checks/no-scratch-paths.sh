#!/bin/sh
# usage: no-scratch-paths.sh [file...]
#
# Fails when a tracked file names a path in an agent session's scratch
# directory. Such a directory is emptied when the session ends or the machine
# restarts, so a document that cites it as evidence cites nothing. Evidence
# belongs in the repository, and a run's output under `.verify/`. zui keeps
# the same check.
#
# Run from the repository root.
set -u

# In two parts, so that this script does not find itself.
scratch='/tmp/''claude-'

if [ $# -gt 0 ]; then
    # Named files, for a look at one before it is committed.
    hits=$(grep -n -H -I -F -e "$scratch" "$@" | cut -c1-160)
else
    hits=$(git grep -n -I -F -e "$scratch" | cut -c1-160)
fi
if [ -n "$hits" ]; then
    echo "These lines name a session's scratch directory, which does not last:" >&2
    printf '%s\n' "$hits" | sed 's/^/  /' >&2
    echo "Copy what they cite into the repository and name that path." >&2
    exit 1
fi
