//! Links two static libraries of olm's into the interop binary: its C
//! library, whose path the Zig build passes in `OLM_STATIC_LIB`, and the
//! exports of `tests/interop/vodozemac.zig`, the parts of the Zig API that
//! have no C API yet, in `OLM_INTEROP_LIB`. The benchmark needs neither.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=OLM_STATIC_LIB");
    println!("cargo:rerun-if-env-changed=OLM_INTEROP_LIB");
    if std::env::var_os("CARGO_FEATURE_INTEROP").is_none() {
        return;
    }
    for (variable, name) in [("OLM_STATIC_LIB", "olm"), ("OLM_INTEROP_LIB", "interop_vodozemac")] {
        let library = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} names one of olm's static libraries; run `zig build interop-vodozemac`"));
        let library = Path::new(&library);
        println!("cargo:rerun-if-changed={}", library.display());
        println!("cargo:rustc-link-search=native={}", library.parent().unwrap().display());
        println!("cargo:rustc-link-lib=static={name}");
    }
}
