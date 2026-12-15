#!/bin/sh
# usage: no-function-identity.sh [file...]
#
# Fails when Zig code compares a function's address: `== &free`,
# `&render != ...`, or a field whose name ends in `Fn` on either side of
# `==` or `!=`. A release build folds into one the functions whose code is
# the same, so two such pointers compare equal there though they differ in
# a debug build. In zui, `view.Instance(V).owns` named a type by
# `header.freeFn == &free`, and a release build took a view of one type for
# a view of another while every debug test passed. olm picks its kernels by
# the processor's features and a function's address would tell no two of
# them apart, so the check carries over.
#
# It finds `&name` only for a `name` that the same file declares with
# `fn`, so a comparison with a variable's address passes.
#
# With files named, it reads those. With none, it reads every Zig file git
# tracks or would add under `src/`, `bench/` and `tests/`, and `build.zig`.
# Run from the repository root.
set -u

if [ $# -gt 0 ]; then
    files=$(printf '%s\n' "$@")
else
    files=$({
        git ls-files
        git ls-files --others --exclude-standard
    } | sort -u | grep -E -e '^(src|bench|tests)/.*\.zig$' -e '^build\.zig$')
fi

hits=$(printf '%s\n' "$files" | while IFS= read -r file; do
    [ -f "$file" ] || continue
    names=$(grep -o -E '(^|[^A-Za-z0-9_@])fn +[A-Za-z_][A-Za-z0-9_]*\(' "$file" |
        sed -E 's/.*fn +([A-Za-z0-9_]+)\(/\1/' | sort -u | paste -s -d '|')
    pattern='[A-Za-z0-9_]Fn[[:space:]]*[!=]=|[!=]=[[:space:]]*[A-Za-z0-9_.]*Fn([^A-Za-z0-9_]|$)'
    if [ -n "$names" ]; then
        pattern="$pattern|[!=]=[[:space:]]*&($names)([^A-Za-z0-9_]|\$)|&($names)[[:space:]]*[!=]="
    fi
    grep -n -H -E "$pattern" "$file" | grep -v -E '^[^:]*:[0-9]+:[[:space:]]*//'
done | cut -c1-160)

if [ -n "$hits" ]; then
    echo "These lines compare a function's address, which a release build may share with another function whose code is the same:" >&2
    printf '%s\n' "$hits" | sed 's/^/  /' >&2
    echo "Compare a value that names the thing, such as an enum tag, and not the address of a function." >&2
    exit 1
fi
