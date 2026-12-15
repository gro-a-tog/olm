#!/bin/sh
# usage: cargo.sh interop <libolm.a>
#        cargo.sh bench
#
# Builds vodozemac's side of the interoperation test, and runs it, or builds
# vodozemac's side of the benchmark. olm's build.zig runs this script from
# the two steps that check or measure against vodozemac and from no other,
# since no Rust goes into what olm ships (AGENTS.md), and
# lint/checks/no-rust.sh refuses a build file that runs cargo itself.
#
# Cargo runs in this directory, because it reads `.cargo/config.toml` from
# the directory it runs in and not from the manifest's: run from olm's
# root, it built vodozemac without the native processor that the file sets.
set -eu
cd "$(dirname "$0")"
case ${1-} in
interop)
    # Cargo takes the library's path from the environment. The linker runs
    # in another directory, so the path is made absolute.
    OLM_STATIC_LIB=$(realpath "$2")
    export OLM_STATIC_LIB
    exec cargo run --quiet --release --locked --features interop --bin interop
    ;;
bench)
    exec cargo build --quiet --release --locked --bin bench
    ;;
*)
    echo "usage: cargo.sh interop <libolm.a> | cargo.sh bench" >&2
    exit 2
    ;;
esac
