#!/bin/sh
# usage: cargo.sh interop <libolm.a> <libinterop_vodozemac.a>
#        cargo.sh bench
#
# Builds vodozemac's side of the interoperation test, and runs it against
# olm's C library and the exports of tests/interop/vodozemac.zig, or builds
# vodozemac's side of the benchmark, bench and bench-v2. olm's build.zig
# runs this script from the two steps that check or measure against
# vodozemac and from no other, since no Rust goes into what olm ships
# (AGENTS.md), and lint/checks/no-rust.sh refuses a build file that runs
# cargo itself.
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
    # Two programs: bench without vodozemac's version 2, as matrix-rust-sdk
    # builds it, and bench-v2 with it, for the measures of version 2. Each
    # is built twice: for the native processor, as .cargo/config.toml sets,
    # and for a generic x86-64 into target/generic, since the native build
    # stalls in SHA-256 on some processors, which makes its times unfair to
    # it (.audit/probes/bench-vodozemac-parts/README.md). RUSTFLAGS takes
    # the place of the file's flags; --config would add to them.
    cd "$(dirname "$0")"
    cargo build --quiet --release --locked --bin bench
    cargo build --quiet --release --locked --features session-v2 --bin bench-v2
    export RUSTFLAGS="-C target-cpu=x86-64"
    cargo build --quiet --release --locked --target-dir target/generic --bin bench
    exec cargo build --quiet --release --locked --target-dir target/generic --features session-v2 --bin bench-v2
    ;;
*)
    echo "usage: cargo.sh interop <libolm.a> <libinterop_vodozemac.a> | cargo.sh bench" >&2
    exit 2
    ;;
esac
