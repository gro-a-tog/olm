#!/bin/sh
# Builds and runs a project that depends on olm as a fetched package, which
# holds only the files that `.paths` of build.zig.zon names. The package is
# an archive of the repository's index, so this tests what is staged. Run
# from anywhere.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
global=$(zig env | sed -n 's/^ *\.global_cache_dir = "\(.*\)",$/\1/p')
work=$(mktemp -d "${TMPDIR:-/tmp}/olm-package.XXXXXX")
hash=
# The fetch keeps a copy of the package in the global cache, one for each
# tree tested, which nothing else will read.
trap 'rm -rf "$work"; [ -z "$hash" ] || rm -f "$global/p/$hash.tar.gz"' EXIT

git -C "$root" archive --format=tar.gz --prefix=olm/ -o "$work/olm.tar.gz" "$(git -C "$root" write-tree)"
cp -R "$here/consumer" "$work/consumer"
cd "$work/consumer"
hash=$(zig fetch "$work/olm.tar.gz")
zig fetch --save=olm "$work/olm.tar.gz"
zig build --cache-dir "$root/.zig-cache/package-probe"
./zig-out/bin/consumer
