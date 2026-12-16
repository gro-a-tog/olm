#!/bin/sh
# usage: ziglint.sh <ziglint> [excluded-directory...]
#
# Runs ziglint over every Zig file in the repository that git does not
# ignore, tracked or not, except under the excluded directories. ziglint has
# no way to exclude a path itself, so this script chooses the files.
#
# Run from the repository root.
set -eu

ziglint=$1
shift

files=$(git ls-files --cached --others --exclude-standard -- '*.zig')
for directory in "$@"; do
    files=$(printf '%s\n' "$files" | grep -v "^$directory/" || true)
done
# A file that was deleted and not yet staged is still on git's list.
files=$(printf '%s\n' "$files" | while IFS= read -r file; do
    if [ -f "$file" ]; then printf '%s\n' "$file"; fi
done)
if [ -z "$files" ]; then
    exit 0
fi

# shellcheck disable=SC2086 # One argument for each file, and no file here has a space in its name.
exec "$ziglint" $files
