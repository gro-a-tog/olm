//! Links this library's static C library into the interop binary. The Zig
//! build passes its path in `OLM_STATIC_LIB`; the benchmark needs nothing.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=OLM_STATIC_LIB");
    if std::env::var_os("CARGO_FEATURE_INTEROP").is_none() {
        return;
    }
    let library = std::env::var("OLM_STATIC_LIB").expect("OLM_STATIC_LIB names this library's libolm.a; run `zig build interop-vodozemac`");
    let library = Path::new(&library);
    println!("cargo:rerun-if-changed={}", library.display());
    println!("cargo:rustc-link-search=native={}", library.parent().unwrap().display());
    println!("cargo:rustc-link-lib=static=olm");
}
