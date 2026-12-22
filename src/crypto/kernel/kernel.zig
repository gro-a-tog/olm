//! The costly code: Curve25519, Ed25519, X25519, base64, HMAC-SHA-256, HKDF and
//! AES-256-CBC, built for the target and, on x86-64, for further processor
//! levels that `../dispatch.zig` picks at run time. So that the builds stay
//! apart, its files import only std and each other, and its functions pass only
//! arrays, slices and errors. olm's public calls clear the stack.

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
