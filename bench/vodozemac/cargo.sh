#!/bin/sh
# usage: cargo.sh interop <libolm.a> <libinterop_vodozemac.a>
#        cargo.sh bench
#
# Builds vodozemac's side of the interoperation test, and runs it against
# olm's C library and the exports of tests/interop/vodozemac.zig, or builds
# vodozemac's side of the benchmark. olm's build.zig runs this script from
# the two steps that check or measure against vodozemac and from no other,
# since no Rust goes into what olm ships (AGENTS.md), and
# lint/checks/no-rust.sh refuses a build file that runs cargo itself.
#
# Cargo runs in this directory, because it reads `.cargo/config.toml` from
# the directory it runs in and not from the manifest's: run from olm's
# root, it built vodozemac without the native processor that the file sets.
set -eu
case ${1-} in
interop)
    # Cargo takes the libraries' paths from the environment. The build
    # passes them relative to where it runs this script, and the linker runs
    # in another directory, so they are made absolute before anything moves.
    OLM_STATIC_LIB=$(realpath "$2")
    OLM_INTEROP_LIB=$(realpath "$3")
    export OLM_STATIC_LIB OLM_INTEROP_LIB
    cd "$(dirname "$0")"
    exec cargo run --quiet --release --locked --features interop --bin interop
    ;;
bench)
    cd "$(dirname "$0")"
    exec cargo build --quiet --release --locked --bin bench
    ;;
*)
    echo "usage: cargo.sh interop <libolm.a> <libinterop_vodozemac.a> | cargo.sh bench" >&2
    exit 2
    ;;
esac
