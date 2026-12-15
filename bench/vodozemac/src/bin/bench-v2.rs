//! The program of `bench.rs`, built with vodozemac's version 2 of Olm and
//! Megolm, which its feature `experimental-session-config` turns on and
//! matrix-rust-sdk leaves off. `bench/run.sh` runs the measures of version
//! 2 on this program and every other measure on `bench`, built without the
//! feature, since the feature changes version 1: on 2026-12-15 it made a
//! session 8 bytes larger in `memory`, and added 5 to 78 instructions to
//! each of `olm-encrypt`, `olm-decrypt`, `megolm-encrypt` and
//! `megolm-decrypt`, for the branch on the version in each call.

#[path = "bench.rs"]
mod bench;

fn main() {
    bench::main();
}
