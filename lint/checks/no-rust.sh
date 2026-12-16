#!/bin/sh
# usage: no-rust.sh [file...]
#
# Fails when Rust enters what olm ships: a Rust source, a cargo manifest, a
# lock file or a toolchain file outside the directories that hold rivals,
# or a build file that runs cargo or rustc, or fetches a crate.
#
# No Rust goes into what olm ships (AGENTS.md, "Faster than Rust is the
# point"). vodozemac lives here only as the rival olm is measured and
# checked against, under `bench/vodozemac/`, and a probe's rival under
# `.audit/probes/<lane>/`. `bench/vodozemac/cargo.sh` builds it, and only
# the steps interop-vodozemac and bench-programs run that script. zui keeps
# the same check, for the same rule.
#
# With files named, it reads those. With none, it reads every file git
# tracks or would add. Run from the repository root.
set -u

# Directories where a rival may keep Rust.
rivals='^(bench|\.audit/probes)/'
# Files that make a directory a Rust crate or toolchain.
rust_files='(^|/)([^/]+\.rs|Cargo\.toml|Cargo\.lock|rust-toolchain(\.toml)?)$'

if [ $# -gt 0 ]; then
    files=$(printf '%s\n' "$@")
else
    files=$({
        git ls-files
        git ls-files --others --exclude-standard
    } | sort -u)
fi

crates=$(printf '%s\n' "$files" | grep -E -e "$rust_files" | grep -v -E -e "$rivals")
# A build file names the programs it runs and the packages it fetches.
builds=$(printf '%s\n' "$files" | grep -E -e '(^|/)build\.zig(\.zon)?$' -e '^build/.*\.zig$' | grep -v -E -e "$rivals" |
    while IFS= read -r file; do
        [ -f "$file" ] && grep -n -H -E -e '"(cargo|rustc|rustup)"' -e 'crates\.io' "$file"
    done | cut -c1-160)

status=0
if [ -n "$crates" ]; then
    echo "These files put Rust into what olm ships:" >&2
    printf '%s\n' "$crates" | sed 's/^/  /' >&2
    status=1
fi
if [ -n "$builds" ]; then
    echo "These lines of a build file run cargo or rustc, or fetch a crate:" >&2
    printf '%s\n' "$builds" | sed 's/^/  /' >&2
    status=1
fi
if [ "$status" -ne 0 ]; then
    echo "olm ships no Rust (AGENTS.md, \"Faster than Rust is the point\"). Write it in Zig, or take a Zig library from the forge as AGENTS.md says. A Rust rival that olm is measured against lives under bench/, or under .audit/probes/<lane>/ for a probe, and bench/vodozemac/cargo.sh builds it for the steps that measure or check against it." >&2
fi
exit "$status"
