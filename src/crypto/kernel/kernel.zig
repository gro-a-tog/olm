//! The code that costs, or that std speeds up only for a processor it
//! knows at build time: Curve25519's field and groups, Ed25519, X25519,
//! base64, HMAC-SHA-256 and HKDF, and AES-256-CBC. The build compiles this
//! module once for the target and, on x86-64, twice more: for x86-64-v3
//! with AES-NI, whose BMI2, AVX2 and AES instructions make it cheaper, and
//! for that with the SHA extensions. `src/crypto/dispatch.zig` picks one at
//! run time by what the processor reports. So that the compilations stay
//! apart, its files import nothing outside this directory but std, and its
//! functions take and return only arrays, slices and errors.
//!
//! The kernel leaves the stack as its calls leave it, round keys, ladders
//! and nonces and all. The public call of olm that makes them overwrites
//! it once, after all of its work, as deep as its tests measure that work
//! reaching on each build of this module (`src/crypto/stack.zig`).

pub const ed25519 = @import("ed25519.zig");
pub const x25519 = @import("montgomery.zig");
pub const base64 = @import("base64.zig");
pub const hmac = @import("hmac.zig");
pub const aes_cbc = @import("aes_cbc.zig");

test {
    _ = @import("field.zig");
    _ = @import("edwards.zig");
    _ = ed25519;
    _ = x25519;
    _ = base64;
    _ = hmac;
    _ = aes_cbc;
    _ = @import("aes.zig");
    _ = @import("aes_soft.zig");
    _ = @import("aes_bitsliced.zig");
    _ = @import("sha256.zig");
}
