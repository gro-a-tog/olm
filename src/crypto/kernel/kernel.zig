//! The arithmetic that costs: Curve25519's field and groups, Ed25519,
//! X25519 and base64. The build compiles this module once for the target
//! and, on x86-64, once more for x86-64-v3, whose BMI2 and AVX2 make it
//! cheaper, and `src/crypto/dispatch.zig` picks one at run time by what the
//! processor reports. So that the two compilations stay apart, its files
//! import nothing outside this directory but std, and its functions take
//! and return only arrays, slices and errors.

pub const ed25519 = @import("ed25519.zig");
pub const x25519 = @import("montgomery.zig");
pub const base64 = @import("base64.zig");

test {
    _ = @import("field.zig");
    _ = @import("edwards.zig");
    _ = ed25519;
    _ = x25519;
    _ = base64;
}
