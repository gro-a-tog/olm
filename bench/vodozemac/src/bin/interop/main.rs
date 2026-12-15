//! The test that olm and vodozemac read what each other writes: messages,
//! keys and pickles, each way, and where both hold the same state, the same
//! bytes from each.
//!
//! `zig build interop-vodozemac` builds it against two static libraries of
//! olm's, its C library, libolm's API, and the exports of
//! `tests/interop/vodozemac.zig`, the parts of the Zig API that have no C
//! API yet, and runs it. It prints each check as it passes and panics on the
//! first that fails.
//!
//! Each part of olm has a module of checks, which `PARTS` lists:
//!
//! - `c_api`: Olm, Megolm, pickles, SAS and PK through libolm's C API.
//! - `versions`: version 2 of Olm and Megolm, through the Zig API.
//! - `ordering`: ordering, merging and advancing copies of a group
//!   session, through the Zig API.
//! - `pickle_json`: vodozemac's own pickle format, JSON, for the account,
//!   both group sessions and the Olm session, through the Zig API.
//!
//! To add a part, such as ECIES and HPKE, or
//! dehydrated devices: export what its checks call from
//! `tests/interop/vodozemac.zig`, declare those exports in `zig.rs` with a
//! safe call over each, write the checks in a module of their own with a
//! `CHECKS` list, and add that list to `PARTS`.

mod c_api;
mod ordering;
mod pickle_json;
mod versions;
mod zig;

/// A check: what it shows, printed when it passes, and the check, which
/// panics when it fails.
pub type Check = (&'static str, fn());

/// The checks of each part, in the order they run.
const PARTS: [&[Check]; 4] = [c_api::CHECKS, versions::CHECKS, ordering::CHECKS, pickle_json::CHECKS];

fn main() {
    let mut count = 0;
    for checks in PARTS {
        for (name, check) in checks {
            check();
            println!("ok   {name}");
            count += 1;
        }
    }
    println!("{count} checks passed against vodozemac {}", vodozemac::VERSION);
}
